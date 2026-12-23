#include "firewall.h"
#include <netfw.h>
#include <sddl.h>
#include <shellapi.h>
#include <wrl/client.h>
#include <format>
#include <vector>

using Microsoft::WRL::ComPtr;

namespace {
constexpr wchar_t kRulePrefix[] = L"Damn Simple SFTP Server (temporary) #";
constexpr DWORD kReadyTimeoutMs = 20000, kCloseTimeoutMs = 10000;

struct Bstr {
    BSTR s = nullptr;
    Bstr() = default;
    explicit Bstr(const std::wstring& t) : s(SysAllocString(t.c_str())) {}
    ~Bstr() { SysFreeString(s); }
    Bstr(const Bstr&) = delete;
    Bstr& operator=(const Bstr&) = delete;
};

std::wstring eventName(const wchar_t* what, DWORD pid) { return std::format(L"Local\\SimpleSFTP-{}-{}", what, pid); }

std::wstring programPath() {
    std::wstring path(32768, L'\0');
    path.resize(GetModuleFileNameW(nullptr, path.data(), DWORD(path.size())));
    return path;
}

bool onNetwork(const std::wstring& path) {
    return path.starts_with(L"\\\\") || GetDriveTypeW(path.substr(0, 3).c_str()) == DRIVE_REMOTE;
}

std::wstring fileName(const std::wstring& path) { return path.substr(path.find_last_of(L"\\/") + 1); }

HRESULT getRules(ComPtr<INetFwRules>& rules) {
    ComPtr<INetFwPolicy2> policy;
    const HRESULT hr = CoCreateInstance(__uuidof(NetFwPolicy2), nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&policy));
    return FAILED(hr) ? hr : policy->get_Rules(&rules);
}

template <class F> void forEachRule(INetFwRules* rules, F f) {
    ComPtr<IUnknown> unknown;
    ComPtr<IEnumVARIANT> all;
    if (FAILED(rules->get__NewEnum(&unknown)) || FAILED(unknown.As(&all))) return;
    VARIANT v;
    VariantInit(&v);
    while (all->Next(1, &v, nullptr) == S_OK) {
        ComPtr<INetFwRule> rule;
        if (v.vt == VT_DISPATCH && SUCCEEDED(v.pdispVal->QueryInterface(IID_PPV_ARGS(&rule)))) f(rule.Get());
        VariantClear(&v);
    }
}

long currentNetworks() {
    ComPtr<INetFwPolicy2> policy;
    long types = 0;
    if (FAILED(CoCreateInstance(__uuidof(NetFwPolicy2), nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&policy))) ||
        FAILED(policy->get_CurrentProfileTypes(&types))) return 0;
    return types;
}

void enableDebugPrivilege() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &token)) return;
    TOKEN_PRIVILEGES tp{ 1, {} };
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    if (LookupPrivilegeValueW(nullptr, SE_DEBUG_NAME, &tp.Privileges[0].Luid))
        AdjustTokenPrivileges(token, FALSE, &tp, 0, nullptr, nullptr);
    CloseHandle(token);
}

std::wstring processName(HANDLE process) {
    wchar_t path[32768];
    DWORD n = DWORD(std::size(path));
    return QueryFullProcessImageNameW(process, 0, path, &n) ? fileName(path) : L"";
}

void removeLeftovers(INetFwRules* rules, const std::wstring& serverName) {
    std::vector<std::wstring> stale;
    forEachRule(rules, [&](INetFwRule* rule) {
        Bstr name;
        if (FAILED(rule->get_Name(&name.s)) || !name.s) return;
        const std::wstring n = name.s;
        if (!n.starts_with(kRulePrefix)) return;
        const DWORD pid = wcstoul(n.c_str() + wcslen(kRulePrefix), nullptr, 10);
        const HANDLE p = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, pid);
        const bool alive = p && WaitForSingleObject(p, 0) == WAIT_TIMEOUT && processName(p) == serverName;
        if (p) CloseHandle(p);
        if (!alive) stale.push_back(n);
    });
    for (const auto& n : stale) rules->Remove(Bstr(n).s);
}

HRESULT addRule(INetFwRules* rules, const std::wstring& name, uint16_t port, const std::wstring& program) {
    ComPtr<INetFwRule> rule;
    HRESULT hr = CoCreateInstance(__uuidof(NetFwRule), nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&rule));
    if (FAILED(hr)) return hr;
    rule->put_Name(Bstr(name).s);
    rule->put_Description(Bstr(L"Added by Damn Simple SFTP Server while its server is running, and removed when it stops.").s);
    const long networks = currentNetworks();
    if (FAILED(hr = rule->put_Protocol(NET_FW_IP_PROTOCOL_TCP))) return hr;
    if (FAILED(hr = rule->put_LocalPorts(Bstr(std::to_wstring(port)).s))) return hr;
    if (!program.empty() && FAILED(hr = rule->put_ApplicationName(Bstr(program).s))) return hr;
    if (FAILED(hr = rule->put_Direction(NET_FW_RULE_DIR_IN))) return hr;
    if (FAILED(hr = rule->put_Action(NET_FW_ACTION_ALLOW))) return hr;
    if (FAILED(hr = rule->put_Profiles(networks ? networks : NET_FW_PROFILE2_PRIVATE | NET_FW_PROFILE2_DOMAIN))) return hr;
    if (FAILED(hr = rule->put_Enabled(VARIANT_TRUE))) return hr;
    return rules->Add(rule.Get());
}

int helper(DWORD pid, uint16_t port, const std::wstring& program) {
    enableDebugPrivilege();
    const HANDLE server = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, pid);
    const HANDLE stop = OpenEventW(SYNCHRONIZE, FALSE, eventName(L"stop", pid).c_str());
    const HANDLE ready = OpenEventW(EVENT_MODIFY_STATE, FALSE, eventName(L"ready", pid).c_str());
    if (!server || !stop || !ready) return int(GetLastError());

    ComPtr<INetFwRules> rules;
    HRESULT hr = getRules(rules);
    if (FAILED(hr)) return hr;
    removeLeftovers(rules.Get(), processName(server));
    const std::wstring name = kRulePrefix + std::to_wstring(pid);
    if (FAILED(hr = addRule(rules.Get(), name, port, program))) return hr;

    SetEvent(ready);
    const HANDLE either[] = { stop, server };
    WaitForMultipleObjects(2, either, FALSE, INFINITE);
    return rules->Remove(Bstr(name).s);
}
}

bool runFirewallHelper(int& exitCode) {
    int argc = 0;
    wchar_t** argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (!argv) return false;
    const std::vector<std::wstring> args(argv, argv + argc);
    LocalFree(argv);
    if (args.size() < 4 || args[1] != L"--firewall-helper") return false;

    const unsigned long pid = wcstoul(args[2].c_str(), nullptr, 10), port = wcstoul(args[3].c_str(), nullptr, 10);
    exitCode = ERROR_INVALID_PARAMETER;
    if (pid && port >= 1 && port <= 65535) exitCode = helper(pid, uint16_t(port), args.size() > 4 ? args[4] : L"");
    return true;
}

bool FirewallRule::open(HWND owner, uint16_t port, std::wstring& error) {
    close();
    SECURITY_ATTRIBUTES sa{ sizeof sa, nullptr, FALSE };
    ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:(A;;GA;;;OW)(A;;GA;;;BA)(A;;GA;;;SY)", SDDL_REVISION_1,
                                                         &sa.lpSecurityDescriptor, nullptr);
    const DWORD pid = GetCurrentProcessId();
    stop_ = CreateEventW(&sa, TRUE, FALSE, eventName(L"stop", pid).c_str());
    ready_ = CreateEventW(&sa, TRUE, FALSE, eventName(L"ready", pid).c_str());
    LocalFree(sa.lpSecurityDescriptor);

    std::wstring program = programPath(), args = std::format(L"--firewall-helper {} {}", pid, port);
    if (onNetwork(program)) {
        wchar_t temp[MAX_PATH + 1];
        GetTempPathW(DWORD(std::size(temp)), temp);
        tempCopy_ = std::format(L"{}DamnSimpleSFTP-firewall-{}.exe", temp, pid);
        if (!CopyFileW(program.c_str(), tempCopy_.c_str(), FALSE)) {
            error = L"could not copy the helper to the temporary folder";
            release();
            return false;
        }
        program = tempCopy_;
    } else {
        args += L" \"" + program + L"\"";
    }

    SHELLEXECUTEINFOW run{ sizeof run };
    run.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI;
    run.hwnd = owner;
#ifdef TEST_NO_ELEVATION
    run.lpVerb = L"open";
#else
    run.lpVerb = L"runas";
#endif
    run.lpFile = program.c_str();
    run.lpParameters = args.c_str();
    run.nShow = SW_HIDE;
    if (!ShellExecuteExW(&run) || !run.hProcess) {
        const DWORD e = GetLastError();
        error = e == ERROR_CANCELLED ? L"permission was not given" : std::format(L"Windows error {}", e);
        release();
        return false;
    }
    helper_ = run.hProcess;
    const HANDLE either[] = { ready_, helper_ };
    const DWORD w = WaitForMultipleObjects(2, either, FALSE, kReadyTimeoutMs);
    if (w == WAIT_OBJECT_0) return true;

    DWORD code = ERROR_TIMEOUT;
    if (w == WAIT_OBJECT_0 + 1) GetExitCodeProcess(helper_, &code);
    error = std::format(L"error 0x{:08X}", code);
    SetEvent(stop_);
    release();
    return false;
}

bool FirewallRule::close() {
    if (!helper_) return false;
    SetEvent(stop_);
    DWORD code = 1;
    const bool removed = WaitForSingleObject(helper_, kCloseTimeoutMs) == WAIT_OBJECT_0 &&
                         GetExitCodeProcess(helper_, &code) && code == 0;
    release();
    return removed;
}

void FirewallRule::release() {
    for (HANDLE* h : { &helper_, &stop_, &ready_ }) {
        if (*h) CloseHandle(*h);
        *h = nullptr;
    }
    if (!tempCopy_.empty()) DeleteFileW(tempCopy_.c_str());
    tempCopy_.clear();
}

bool onPublicNetwork() { return currentNetworks() & NET_FW_PROFILE2_PUBLIC; }

bool firewallBlocksThisProgram() {
    ComPtr<INetFwRules> rules;
    if (FAILED(getRules(rules))) return false;
    const std::wstring self = programPath();
    bool blocked = false;
    forEachRule(rules.Get(), [&](INetFwRule* rule) {
        Bstr program;
        NET_FW_ACTION action = NET_FW_ACTION_ALLOW;
        NET_FW_RULE_DIRECTION direction = NET_FW_RULE_DIR_OUT;
        VARIANT_BOOL enabled = VARIANT_FALSE;
        if (blocked || FAILED(rule->get_ApplicationName(&program.s)) || !program.s || _wcsicmp(program.s, self.c_str()) != 0) return;
        rule->get_Action(&action);
        rule->get_Direction(&direction);
        rule->get_Enabled(&enabled);
        blocked = action == NET_FW_ACTION_BLOCK && direction == NET_FW_RULE_DIR_IN && enabled == VARIANT_TRUE;
    });
    return blocked;
}
