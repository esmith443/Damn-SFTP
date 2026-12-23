#include "firewall.h"
#include "server.h"
#include <commctrl.h>
#include <iphlpapi.h>
#include <shellapi.h>
#include <shobjidl.h>
#include <wincrypt.h>
#include <windowsx.h>
#include <algorithm>
#include <deque>
#include <format>
#include <map>

namespace {
constexpr wchar_t kTitle[] = L"Damn Simple SFTP Server";
#ifdef TEST_SETTINGS
constexpr wchar_t kRegPath[] = L"Software\\SimpleSFTP-test";
#else
constexpr wchar_t kRegPath[] = L"Software\\SimpleSFTP";
#endif
constexpr UINT WM_APP_LOG = WM_APP + 1;
constexpr UINT_PTR kStatsTimer = 1;

enum : int {
    ID_START = IDOK, ID_PATH = 100, ID_FILE, ID_FOLDER, ID_PORT, ID_USER, ID_PASSWORD, ID_WRITE, ID_ADDRESS, ID_COPY,
    ID_STATUS, ID_LOG, ID_LABEL_SHARE, ID_LABEL_PORT, ID_LABEL_USER, ID_LABEL_PASSWORD, ID_LABEL_ADDRESS,
    ID_TABS, ID_CONNECTIONS, ID_KICK, ID_FIREWALL, ID_CLEAR,
};

HWND g_wnd;
HFONT g_font;
UINT g_dpi = 96;
HostKey g_hostKey;
std::unique_ptr<Server> g_server;
FirewallRule g_firewall;

class SpeedMeter {
public:
    void add(uint64_t sent, uint64_t received) {
        const ULONGLONG now = GetTickCount64();
        samples_.push_back({ now, sent, received });
        while (samples_.size() > 2 && now - samples_[1].tick >= 2000) samples_.pop_front();
    }
    double sentMbps() const { return rate(&Sample::sent); }
    double receivedMbps() const { return rate(&Sample::received); }
private:
    struct Sample { ULONGLONG tick; uint64_t sent, received; };
    double rate(uint64_t Sample::* field) const {
        if (samples_.size() < 2 || samples_.back().tick == samples_.front().tick) return 0;
        return double(samples_.back().*field - samples_.front().*field) * 8 / 1000 /
               double(samples_.back().tick - samples_.front().tick);
    }
    std::deque<Sample> samples_;
};
SpeedMeter g_totalSpeed;
std::map<uint64_t, SpeedMeter> g_clientSpeed;

std::wstring loadText(const wchar_t* name, const wchar_t* fallback) {
    wchar_t buf[4096];
    DWORD size = sizeof buf;
    return RegGetValueW(HKEY_CURRENT_USER, kRegPath, name, RRF_RT_REG_SZ, nullptr, buf, &size) == ERROR_SUCCESS ? buf : fallback;
}

void saveText(const wchar_t* name, const std::wstring& v) {
    RegSetKeyValueW(HKEY_CURRENT_USER, kRegPath, name, REG_SZ, v.c_str(), DWORD((v.size() + 1) * sizeof(wchar_t)));
}

Bytes loadSecret(const wchar_t* name) {
    BYTE buf[4096];
    DWORD size = sizeof buf;
    if (RegGetValueW(HKEY_CURRENT_USER, kRegPath, name, RRF_RT_REG_BINARY, nullptr, buf, &size) != ERROR_SUCCESS) return {};
    DATA_BLOB in{ size, buf }, out{};
    if (!CryptUnprotectData(&in, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out)) return {};
    Bytes b(out.pbData, out.pbData + out.cbData);
    LocalFree(out.pbData);
    return b;
}

bool saveSecret(const wchar_t* name, const void* p, size_t n) {
    DATA_BLOB in{ DWORD(n), static_cast<BYTE*>(const_cast<void*>(p)) }, out{};
    if (!CryptProtectData(&in, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out)) return false;
    const bool ok = RegSetKeyValueW(HKEY_CURRENT_USER, kRegPath, name, REG_BINARY, out.pbData, out.cbData) == ERROR_SUCCESS;
    LocalFree(out.pbData);
    return ok;
}

std::wstring randomPassword() {
    static constexpr wchar_t alphabet[] = L"abcdefghjkmnpqrstuvwxyz23456789";
    constexpr size_t count = std::size(alphabet) - 1;
    std::wstring s;
    while (s.size() < 12) {
        BYTE b = 0;
        if (BCryptGenRandom(nullptr, &b, 1, BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0) return {};
        if (b < 256 / count * count) s += alphabet[b % count];
    }
    return s;
}

HWND item(int id) { return GetDlgItem(g_wnd, id); }
int px(int v) { return MulDiv(v, int(g_dpi), 96); }

std::wstring text(int id) {
    std::wstring s(size_t(GetWindowTextLengthW(item(id))), L'\0');
    GetWindowTextW(item(id), s.data(), int(s.size()) + 1);
    return s;
}

void addLog(const std::wstring& line) {
    const HWND log = item(ID_LOG);
    if (GetWindowTextLengthW(log) > 200000) {
        SendMessageW(log, EM_SETSEL, 0, 100000);
        SendMessageW(log, EM_REPLACESEL, FALSE, LPARAM(L"(older entries removed)\r\n"));
    }
    SYSTEMTIME t;
    GetLocalTime(&t);
    const std::wstring s = std::format(L"{:02}:{:02}:{:02}  {}\r\n", t.wHour, t.wMinute, t.wSecond, line);
    const int end = GetWindowTextLengthW(log);
    SendMessageW(log, EM_SETSEL, end, end);
    SendMessageW(log, EM_REPLACESEL, FALSE, LPARAM(s.c_str()));
}

void complain(int id, const std::wstring& message) {
    MessageBoxW(g_wnd, message.c_str(), kTitle, MB_ICONWARNING);
    SetFocus(item(id));
    SendMessageW(item(id), EM_SETSEL, 0, -1);
}

std::wstring localAddress() {
    ULONG size = 32 * 1024;
    Bytes buf;
    ULONG rc;
    do {
        buf.resize(size);
        rc = GetAdaptersAddresses(AF_INET, GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
                                  nullptr, reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data()), &size);
    } while (rc == ERROR_BUFFER_OVERFLOW);
    std::wstring best = L"localhost";
    ULONG bestMetric = ULONG_MAX;
    if (rc != NO_ERROR) return best;
    for (auto a = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data()); a; a = a->Next) {
        if (a->OperStatus != IfOperStatusUp || a->IfType == IF_TYPE_SOFTWARE_LOOPBACK || !a->FirstUnicastAddress) continue;
        const ULONG metric = a->Ipv4Metric + (a->FirstGatewayAddress ? 0 : 1000000);
        if (metric >= bestMetric) continue;
        wchar_t host[64];
        const auto& sa = a->FirstUnicastAddress->Address;
        if (GetNameInfoW(sa.lpSockaddr, sa.iSockaddrLength, host, 64, nullptr, 0, NI_NUMERICHOST) == 0) {
            best = host;
            bestMetric = metric;
        }
    }
    return best;
}

std::wstring sizeText(uint64_t n) {
    return n < 1000000000 ? std::format(L"{:.1f} MB", double(n) / 1048576) : std::format(L"{:.2f} GB", double(n) / 1073741824);
}

std::wstring speedText(double mbps) {
    if (mbps >= 1000) return std::format(L"{:.2f} Gbps", mbps / 1000);
    return mbps >= 10 || mbps == 0 ? std::format(L"{:.0f} Mbps", mbps) : std::format(L"{:.1f} Mbps", mbps);
}

std::wstring durationText(ULONGLONG ms) {
    const ULONGLONG s = ms / 1000;
    return std::format(L"{}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60);
}

std::wstring leftText(uint64_t when) {
    const FILETIME utc{ DWORD(when), DWORD(when >> 32) };
    SYSTEMTIME st, t, now;
    FileTimeToSystemTime(&utc, &st);
    SystemTimeToTzSpecificLocalTime(nullptr, &st, &t);
    GetLocalTime(&now);
    if (t.wDay == now.wDay && t.wMonth == now.wMonth && t.wYear == now.wYear) return std::format(L"Left {:02}:{:02}", t.wHour, t.wMinute);
    return std::format(L"Left {:02}-{:02} {:02}:{:02}", t.wMonth, t.wDay, t.wHour, t.wMinute);
}

bool connectionsShown() { return TabCtrl_GetCurSel(item(ID_TABS)) == 1; }

void updateKickButton() {
    EnableWindow(item(ID_KICK), g_server->running() && ListView_GetSelectedCount(item(ID_CONNECTIONS)) > 0);
}

uint64_t rowId(HWND list, int row) {
    LVITEMW it{};
    it.mask = LVIF_PARAM;
    it.iItem = row;
    ListView_GetItem(list, &it);
    return uint64_t(it.lParam);
}

void setCell(HWND list, int row, int column, const std::wstring& value) {
    wchar_t old[128] = L"";
    ListView_GetItemText(list, row, column, old, int(std::size(old)));
    if (value != old) ListView_SetItemText(list, row, column, const_cast<wchar_t*>(value.c_str()));
}

void updateConnections(const std::vector<ClientInfo>& clients, ptrdiff_t connected) {
    const HWND list = item(ID_CONNECTIONS);
    const auto known = [&](uint64_t id) {
        return std::any_of(clients.begin(), clients.end(), [&](const ClientInfo& c) { return c.id == id; });
    };
    std::erase_if(g_clientSpeed, [&](const auto& entry) { return !known(entry.first); });
    for (int row = ListView_GetItemCount(list) - 1; row >= 0; --row)
        if (!known(rowId(list, row))) ListView_DeleteItem(list, row);

    for (int row = 0; row < int(clients.size()); ++row) {
        const ClientInfo& c = clients[size_t(row)];
        if (row >= ListView_GetItemCount(list) || rowId(list, row) != c.id) {
            LVITEMW it{};
            it.mask = LVIF_TEXT | LVIF_PARAM;
            it.iItem = row;
            it.pszText = const_cast<wchar_t*>(c.address.c_str());
            it.lParam = LPARAM(c.id);
            ListView_InsertItem(list, &it);
        }
        SpeedMeter& speed = g_clientSpeed[c.id];
        speed.add(c.sent, c.received);
        setCell(list, row, 1, std::to_wstring(c.connections));
        setCell(list, row, 2, c.connections ? durationText(GetTickCount64() - c.since) : leftText(c.left));
        setCell(list, row, 3, sizeText(c.sent));
        setCell(list, row, 4, speedText(c.connections ? speed.sentMbps() : 0));
        setCell(list, row, 5, sizeText(c.received));
        setCell(list, row, 6, speedText(c.connections ? speed.receivedMbps() : 0));
    }
    EnableWindow(item(ID_CLEAR), connected < ptrdiff_t(clients.size()));

    const std::wstring title = connected ? std::format(L"Connections ({})", connected) : L"Connections";
    wchar_t old[64] = L"";
    TCITEMW tab{};
    tab.mask = TCIF_TEXT;
    tab.pszText = old;
    tab.cchTextMax = int(std::size(old));
    TabCtrl_GetItem(item(ID_TABS), 1, &tab);
    if (title != old) {
        tab.pszText = const_cast<wchar_t*>(title.c_str());
        TabCtrl_SetItem(item(ID_TABS), 1, &tab);
    }
    updateKickButton();
}

void showTab() {
    const bool connections = connectionsShown();
    ShowWindow(item(ID_LOG), connections ? SW_HIDE : SW_SHOW);
    ShowWindow(item(ID_CONNECTIONS), connections ? SW_SHOW : SW_HIDE);
    ShowWindow(item(ID_KICK), connections ? SW_SHOW : SW_HIDE);
    ShowWindow(item(ID_CLEAR), connections ? SW_SHOW : SW_HIDE);
}

void updateStatus();

void kickSelected() {
    const HWND list = item(ID_CONNECTIONS);
    std::vector<std::wstring> addresses;
    for (int row = -1; (row = ListView_GetNextItem(list, row, LVNI_SELECTED)) != -1;) {
        wchar_t address[128] = L"";
        ListView_GetItemText(list, row, 0, address, int(std::size(address)));
        if (std::find(addresses.begin(), addresses.end(), address) == addresses.end()) addresses.push_back(address);
    }
    for (const auto& a : addresses) {
        g_server->kick(a);
        addLog(std::format(L"Kicked {}; it cannot reconnect for {} minutes", a, Server::kKickMinutes));
    }
    updateStatus();
}

void kickMenu(LPARAM position) {
    const HWND list = item(ID_CONNECTIONS);
    const int row = ListView_GetNextItem(list, -1, LVNI_SELECTED);
    if (row == -1) return;
    POINT pt{ GET_X_LPARAM(position), GET_Y_LPARAM(position) };
    if (position == -1) {
        RECT r;
        ListView_GetItemRect(list, row, &r, LVIR_LABEL);
        pt = { r.left, r.bottom };
        ClientToScreen(list, &pt);
    }
    const HMENU menu = CreatePopupMenu();
    AppendMenuW(menu, MF_STRING | (g_server->running() ? 0 : MF_GRAYED), ID_KICK, L"Kick");
    TrackPopupMenu(menu, TPM_RIGHTBUTTON, pt.x, pt.y, 0, g_wnd, nullptr);
    DestroyMenu(menu);
}

void updateStatus() {
    std::wstring s = L"Stopped";
    const std::vector<ClientInfo> clients = g_server->clients();
    const ptrdiff_t connected = std::count_if(clients.begin(), clients.end(), [](const ClientInfo& c) { return c.connections > 0; });
    if (g_server->running()) {
        const uint64_t sent = g_server->total.sent, received = g_server->total.received;
        g_totalSpeed.add(sent, received);
        s = std::format(L"Running   \u2022   {} connected   \u2022   Sent {} ({})   \u2022   Received {} ({})", connected,
                        sizeText(sent), speedText(g_totalSpeed.sentMbps()),
                        sizeText(received), speedText(g_totalSpeed.receivedMbps()));
    }
    updateConnections(clients, connected);
    if (s != text(ID_STATUS)) SetWindowTextW(item(ID_STATUS), s.c_str());
}

bool pathIsFile() {
    const DWORD a = GetFileAttributesW(text(ID_PATH).c_str());
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

void updateControls() {
    const bool on = g_server->running();
    for (const int id : { ID_PATH, ID_FILE, ID_FOLDER, ID_PORT, ID_USER, ID_PASSWORD, ID_FIREWALL }) EnableWindow(item(id), !on);
    EnableWindow(item(ID_WRITE), !on && !pathIsFile());
    EnableWindow(item(ID_COPY), on);
    SetWindowTextW(item(ID_START), on ? L"Stop" : L"Start");
    if (!on) SetWindowTextW(item(ID_ADDRESS), L"");
    updateStatus();
}

void browse(bool folder) {
    IFileOpenDialog* dlg = nullptr;
    if (FAILED(CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_ALL, IID_PPV_ARGS(&dlg)))) return;
    DWORD opts = 0;
    dlg->GetOptions(&opts);
    dlg->SetOptions(opts | FOS_FORCEFILESYSTEM | (folder ? FOS_PICKFOLDERS : FOS_FILEMUSTEXIST));
    dlg->SetTitle(folder ? L"Choose a folder to share" : L"Choose a file to share");
    IShellItem* result = nullptr;
    if (SUCCEEDED(dlg->Show(g_wnd)) && SUCCEEDED(dlg->GetResult(&result))) {
        PWSTR path = nullptr;
        if (SUCCEEDED(result->GetDisplayName(SIGDN_FILESYSPATH, &path))) {
            SetWindowTextW(item(ID_PATH), path);
            CoTaskMemFree(path);
        }
        result->Release();
    }
    dlg->Release();
}

bool ensureHostKey() {
    if (!g_hostKey.publicBlob().empty()) return true;
    const Bytes saved = loadSecret(L"HostKey");
    if (!saved.empty() && g_hostKey.load(saved)) return true;
    const Bytes fresh = HostKey::generate();
    if (!g_hostKey.load(fresh)) return false;
    if (!saveSecret(L"HostKey", fresh.data(), fresh.size()))
        addLog(L"Could not save the server key; clients will see a new fingerprint next time.");
    return true;
}

void openFirewall(uint16_t port) {
    EnableWindow(g_wnd, FALSE);
    std::wstring error;
    const bool ok = g_firewall.open(g_wnd, port, error);
    EnableWindow(g_wnd, TRUE);
    SetForegroundWindow(g_wnd);
    if (ok) {
        const bool open = onPublicNetwork();
        addLog(std::format(L"Firewall opened for port {} on {} networks until the server stops", port, open ? L"public" : L"private"));
        if (open) addLog(L"Windows treats this network as public. If it is not your own, anyone on it can try to log in.");
    }
    else addLog(L"Firewall not opened: " + error + L". Other computers may be unable to connect.");
    if (firewallBlocksThisProgram())
        addLog(L"Windows Firewall has a rule that blocks this program. Remove it, or other computers cannot connect.");
}

void closeFirewall() {
    if (!g_firewall.active()) return;
    addLog(g_firewall.close() ? L"Firewall closed again"
                              : L"The firewall rule could not be removed; the next start will clean it up");
}

void startServer() {
    ServerConfig c;
    c.path = text(ID_PATH);
    if (c.path.size() >= 2 && c.path.front() == L'"' && c.path.back() == L'"') c.path = c.path.substr(1, c.path.size() - 2);
    if (c.path.empty()) return complain(ID_PATH, L"Choose a file or folder to share first.");
    wchar_t full[32768];
    const DWORD n = GetFullPathNameW(c.path.c_str(), DWORD(std::size(full)), full, nullptr);
    if (n && n < std::size(full)) c.path = full;
    const DWORD attr = GetFileAttributesW(c.path.c_str());
    if (attr == INVALID_FILE_ATTRIBUTES) return complain(ID_PATH, L"That file or folder does not exist:\n\n" + c.path);
    SetWindowTextW(item(ID_PATH), c.path.c_str());
    c.isFile = !(attr & FILE_ATTRIBUTE_DIRECTORY);
    c.allowWrite = !c.isFile && Button_GetCheck(item(ID_WRITE)) == BST_CHECKED;

    const int port = _wtoi(text(ID_PORT).c_str());
    if (port < 1 || port > 65535) return complain(ID_PORT, L"The port must be a number from 1 to 65535.");
    c.port = uint16_t(port);
    const std::wstring user = text(ID_USER), password = text(ID_PASSWORD);
    if (user.empty()) return complain(ID_USER, L"Enter a user name.");
    if (password.empty()) return complain(ID_PASSWORD, L"Enter a password. Without one, anybody on the network could connect.");
    c.user = toUtf8(user);
    c.password = toUtf8(password);

    std::wstring error;
    try {
        if (!ensureHostKey()) error = L"Could not create the server key.";
        else if (g_server->start(c, error, [&] {
                     if (Button_GetCheck(item(ID_FIREWALL)) == BST_CHECKED) openFirewall(c.port);
                 })) error.clear();
    } catch (const std::exception& e) {
        const std::string what = e.what();
        error.assign(what.begin(), what.end());
    }
    if (!error.empty()) {
        closeFirewall();
        return complain(ID_PORT, error);
    }

    saveText(L"Path", c.path);
    saveText(L"Port", std::to_wstring(port));
    saveText(L"User", user);
    saveText(L"AllowWrite", Button_GetCheck(item(ID_WRITE)) == BST_CHECKED ? L"1" : L"0");
    saveText(L"OpenFirewall", Button_GetCheck(item(ID_FIREWALL)) == BST_CHECKED ? L"1" : L"0");
    saveSecret(L"Password", c.password.data(), c.password.size());

    SetWindowTextW(item(ID_ADDRESS), std::format(L"sftp://{}@{}:{}", user, localAddress(), port).c_str());
    addLog(std::format(L"Started on port {}, sharing {} ({})", port, c.path, c.allowWrite ? L"read and write" : L"read-only"));
    addLog(L"Server key fingerprint: " + g_hostKey.fingerprint());
    g_totalSpeed = {};
    SetTimer(g_wnd, kStatsTimer, 500, nullptr);
    updateControls();
}

void stopServer() {
    const HCURSOR old = SetCursor(LoadCursorW(nullptr, IDC_WAIT));
    g_server->stop();
    closeFirewall();
    SetCursor(old);
    KillTimer(g_wnd, kStatsTimer);
    addLog(L"Stopped");
    updateControls();
}

void copyAddress() {
    const std::wstring s = text(ID_ADDRESS);
    if (!OpenClipboard(g_wnd)) return;
    EmptyClipboard();
    const size_t bytes = (s.size() + 1) * sizeof(wchar_t);
    if (const HGLOBAL mem = GlobalAlloc(GMEM_MOVEABLE, bytes)) {
        memcpy(GlobalLock(mem), s.c_str(), bytes);
        GlobalUnlock(mem);
        if (!SetClipboardData(CF_UNICODETEXT, mem)) GlobalFree(mem);
    }
    CloseClipboard();
}

void createControls() {
    const auto make = [](const wchar_t* cls, const wchar_t* caption, DWORD style, int id, DWORD ex = 0) {
        return CreateWindowExW(ex, cls, caption, WS_CHILD | WS_VISIBLE | style, 0, 0, 0, 0, g_wnd,
                               HMENU(INT_PTR(id)), GetModuleHandleW(nullptr), nullptr);
    };
    constexpr DWORD edit = WS_TABSTOP | ES_AUTOHSCROLL;
    make(L"STATIC", L"&Share", SS_CENTERIMAGE, ID_LABEL_SHARE);
    make(L"EDIT", L"", edit, ID_PATH, WS_EX_CLIENTEDGE);
    make(L"BUTTON", L"&File\u2026", WS_TABSTOP, ID_FILE);
    make(L"BUTTON", L"F&older\u2026", WS_TABSTOP, ID_FOLDER);
    make(L"STATIC", L"&Port", SS_CENTERIMAGE, ID_LABEL_PORT);
    make(L"EDIT", L"", edit | ES_NUMBER, ID_PORT, WS_EX_CLIENTEDGE);
    make(L"STATIC", L"&User", SS_CENTERIMAGE, ID_LABEL_USER);
    make(L"EDIT", L"", edit, ID_USER, WS_EX_CLIENTEDGE);
    make(L"STATIC", L"Pass&word", SS_CENTERIMAGE, ID_LABEL_PASSWORD);
    make(L"EDIT", L"", edit, ID_PASSWORD, WS_EX_CLIENTEDGE);
    make(L"BUTTON", L"&Allow write access: upload, rename and delete (off = read-only)", WS_TABSTOP | BS_AUTOCHECKBOX, ID_WRITE);
    make(L"BUTTON", L"&Open the firewall while running (asks for administrator permission)", WS_TABSTOP | BS_AUTOCHECKBOX, ID_FIREWALL);
    make(L"BUTTON", L"Start", WS_TABSTOP | BS_DEFPUSHBUTTON, ID_START);
    make(L"STATIC", L"Address", SS_CENTERIMAGE, ID_LABEL_ADDRESS);
    make(L"EDIT", L"", edit | ES_READONLY, ID_ADDRESS, WS_EX_CLIENTEDGE);
    make(L"BUTTON", L"&Copy", WS_TABSTOP, ID_COPY);
    make(WC_TABCONTROLW, L"", WS_TABSTOP, ID_TABS);
    make(L"BUTTON", L"&Kick", WS_TABSTOP, ID_KICK);
    make(L"BUTTON", L"C&lear history", WS_TABSTOP, ID_CLEAR);
    const HWND list = make(WC_LISTVIEWW, L"", WS_TABSTOP | LVS_REPORT | LVS_SHOWSELALWAYS | LVS_NOSORTHEADER, ID_CONNECTIONS, WS_EX_CLIENTEDGE);
    ListView_SetExtendedListViewStyle(list, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER);
    int index = 0;
    for (const wchar_t* title : { L"IP address", L"Connections", L"Connected", L"Downloaded", L"Down speed", L"Uploaded", L"Up speed" }) {
        LVCOLUMNW column{};
        column.mask = LVCF_TEXT | LVCF_FMT;
        column.fmt = index ? LVCFMT_RIGHT : LVCFMT_LEFT;
        column.pszText = const_cast<wchar_t*>(title);
        ListView_InsertColumn(list, index++, &column);
    }
    index = 0;
    for (const wchar_t* title : { L"Log", L"Connections" }) {
        TCITEMW tab{};
        tab.mask = TCIF_TEXT;
        tab.pszText = const_cast<wchar_t*>(title);
        TabCtrl_InsertItem(item(ID_TABS), index++, &tab);
    }
    make(L"EDIT", L"", WS_TABSTOP | WS_VSCROLL | ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL, ID_LOG, WS_EX_CLIENTEDGE);
    make(L"STATIC", L"", SS_CENTERIMAGE | SS_ENDELLIPSIS | SS_NOPREFIX, ID_STATUS);

    SendMessageW(item(ID_PATH), EM_SETCUEBANNER, TRUE, LPARAM(L"Choose a file or folder, or drop one here"));
    SendMessageW(item(ID_ADDRESS), EM_SETCUEBANNER, TRUE, LPARAM(L"Shown here once the server is running"));
    SendMessageW(item(ID_PORT), EM_SETLIMITTEXT, 5, 0);
    SendMessageW(item(ID_LOG), EM_SETLIMITTEXT, 1000000, 0);
}

void applyFont() {
    NONCLIENTMETRICSW m{ sizeof m };
    SystemParametersInfoForDpi(SPI_GETNONCLIENTMETRICS, sizeof m, &m, 0, g_dpi);
    const HFONT font = CreateFontIndirectW(&m.lfMessageFont);
    for (HWND c = GetWindow(g_wnd, GW_CHILD); c; c = GetWindow(c, GW_HWNDNEXT)) SendMessageW(c, WM_SETFONT, WPARAM(font), TRUE);
    if (g_font) DeleteObject(g_font);
    g_font = font;
    int index = 0;
    for (const int width : { 118, 80, 88, 82, 80, 76, 74 }) ListView_SetColumnWidth(item(ID_CONNECTIONS), index++, px(width));
}

void layout() {
    RECT rc;
    GetClientRect(g_wnd, &rc);
    const int m = px(14), gap = px(8), h = px(25), label = px(64), btn = px(74), right = rc.right - m;
    const int x = m + label;
    int y = m;
    const auto place = [](int id, int left, int top, int width, int height) {
        MoveWindow(item(id), left, top, std::max(width, 0), std::max(height, 0), TRUE);
    };
    place(ID_LABEL_SHARE, m, y, label, h);
    place(ID_PATH, x, y, right - 2 * (btn + gap) - x, h);
    place(ID_FILE, right - 2 * btn - gap, y, btn, h);
    place(ID_FOLDER, right - btn, y, btn, h);
    y += h + gap;

    const int userLabel = px(38), passLabel = px(66), portWidth = px(58);
    place(ID_LABEL_PORT, m, y, label, h);
    place(ID_PORT, x, y, portWidth, h);
    int cx = x + portWidth + 2 * gap;
    const int field = (right - cx - userLabel - passLabel - 2 * gap) / 2;
    place(ID_LABEL_USER, cx, y, userLabel, h);
    cx += userLabel;
    place(ID_USER, cx, y, field, h);
    cx += field + 2 * gap;
    place(ID_LABEL_PASSWORD, cx, y, passLabel, h);
    cx += passLabel;
    place(ID_PASSWORD, cx, y, right - cx, h);
    y += h + gap;

    place(ID_WRITE, x, y, right - x, h);
    y += h;
    place(ID_FIREWALL, x, y, right - x, h);
    y += h + gap;
    place(ID_START, m, y, right - m, px(38));
    y += px(38) + px(14);

    place(ID_LABEL_ADDRESS, m, y, label, h);
    place(ID_ADDRESS, x, y, right - btn - gap - x, h);
    place(ID_COPY, right - btn, y, btn, h);
    y += h + gap;

    const int statusTop = rc.bottom - px(30);
    const int tabs = px(26);
    const int clear = px(96);
    place(ID_TABS, m, y, right - btn - clear - 2 * gap - m, tabs);
    place(ID_KICK, right - btn - gap - clear, y - px(2), btn, h);
    place(ID_CLEAR, right - clear, y - px(2), clear, h);
    y += tabs;
    place(ID_LOG, m, y, right - m, statusTop - px(3) - y);
    place(ID_CONNECTIONS, m, y, right - m, statusTop - px(3) - y);
    place(ID_STATUS, m, statusTop, right - m, h);
}

void loadSettings() {
    SetWindowTextW(item(ID_PATH), loadText(L"Path", L"").c_str());
    SetWindowTextW(item(ID_PORT), loadText(L"Port", L"2222").c_str());
    SetWindowTextW(item(ID_USER), loadText(L"User", L"user").c_str());
    Button_SetCheck(item(ID_WRITE), loadText(L"AllowWrite", L"0") == L"1" ? BST_CHECKED : BST_UNCHECKED);
    Button_SetCheck(item(ID_FIREWALL), loadText(L"OpenFirewall", L"1") == L"1" ? BST_CHECKED : BST_UNCHECKED);
    const Bytes pw = loadSecret(L"Password");
    std::wstring password;
    try { password = toWide(std::string(pw.begin(), pw.end())); } catch (const SftpError&) {}
    SetWindowTextW(item(ID_PASSWORD), (password.empty() ? randomPassword() : password).c_str());
}

LRESULT CALLBACK wndProc(HWND wnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_CREATE:
        g_wnd = wnd;
        g_dpi = GetDpiForWindow(wnd);
        createControls();
        applyFont();
        loadSettings();
        updateControls();
        showTab();
        DragAcceptFiles(wnd, TRUE);
        return 0;
    case WM_COMMAND:
        switch (LOWORD(wp)) {
        case ID_START:
            if (HIWORD(wp) == BN_CLICKED) g_server->running() ? stopServer() : startServer();
            break;
        case ID_FILE: browse(false); break;
        case ID_FOLDER: browse(true); break;
        case ID_COPY: copyAddress(); break;
        case ID_KICK: kickSelected(); break;
        case ID_CLEAR: g_server->forgetDisconnected(); updateStatus(); break;
        case ID_PATH:
            if (HIWORD(wp) == EN_CHANGE && !g_server->running()) EnableWindow(item(ID_WRITE), !pathIsFile());
            break;
        }
        return 0;
    case WM_NOTIFY: {
        const NMHDR& n = *reinterpret_cast<NMHDR*>(lp);
        if (n.idFrom == ID_TABS && n.code == TCN_SELCHANGE) showTab();
        if (n.idFrom == ID_CONNECTIONS && n.code == LVN_ITEMCHANGED) updateKickButton();
        return 0;
    }
    case WM_CONTEXTMENU:
        if (HWND(wp) != item(ID_CONNECTIONS)) break;
        kickMenu(lp);
        return 0;
    case WM_DROPFILES: {
        const HDROP drop = HDROP(wp);
        std::wstring path(size_t(DragQueryFileW(drop, 0, nullptr, 0)), L'\0');
        DragQueryFileW(drop, 0, path.data(), UINT(path.size()) + 1);
        DragFinish(drop);
        if (!g_server->running()) SetWindowTextW(item(ID_PATH), path.c_str());
        return 0;
    }
    case WM_APP_LOG: {
        const std::unique_ptr<std::wstring> line(reinterpret_cast<std::wstring*>(lp));
        addLog(*line);
        return 0;
    }
    case WM_TIMER: updateStatus(); return 0;
    case WM_SIZE: if (wp != SIZE_MINIMIZED) layout(); return 0;
    case WM_GETMINMAXINFO:
        reinterpret_cast<MINMAXINFO*>(lp)->ptMinTrackSize = { px(480), px(420) };
        return 0;
    case WM_DPICHANGED: {
        g_dpi = HIWORD(wp);
        applyFont();
        const RECT& r = *reinterpret_cast<RECT*>(lp);
        SetWindowPos(wnd, nullptr, r.left, r.top, r.right - r.left, r.bottom - r.top, SWP_NOZORDER | SWP_NOACTIVATE);
        layout();
        return 0;
    }
    case WM_ENDSESSION:
        if (wp) {
            g_server->stop();
            g_firewall.close();
        }
        return 0;
    case WM_DESTROY:
        g_server->stop();
        g_firewall.close();
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(wnd, msg, wp, lp);
}
}

int WINAPI wWinMain(HINSTANCE inst, HINSTANCE, PWSTR, int show) {
    if (FAILED(CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE))) return 1;
    if (int exitCode = 0; runFirewallHelper(exitCode)) return exitCode;
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return 1;
    const INITCOMMONCONTROLSEX icc{ sizeof icc, ICC_STANDARD_CLASSES | ICC_LISTVIEW_CLASSES | ICC_TAB_CLASSES };
    InitCommonControlsEx(&icc);

    g_server = std::make_unique<Server>(g_hostKey, [](std::wstring line) {
        auto p = new std::wstring(std::move(line));
        if (!PostMessageW(g_wnd, WM_APP_LOG, 0, LPARAM(p))) delete p;
    });

    WNDCLASSEXW wc{ sizeof wc };
    wc.lpfnWndProc = wndProc;
    wc.hInstance = inst;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = HBRUSH(COLOR_BTNFACE + 1);
    wc.lpszClassName = L"SimpleSftpWindow";
    SHSTOCKICONINFO icon{ sizeof icon };
    if (SUCCEEDED(SHGetStockIconInfo(SIID_SERVERSHARE, SHGSI_ICON | SHGSI_LARGEICON, &icon))) wc.hIcon = icon.hIcon;
    if (SUCCEEDED(SHGetStockIconInfo(SIID_SERVERSHARE, SHGSI_ICON | SHGSI_SMALLICON, &icon))) wc.hIconSm = icon.hIcon;
    RegisterClassExW(&wc);

    const UINT dpi = GetDpiForSystem();
    const HWND wnd = CreateWindowExW(WS_EX_CONTROLPARENT, wc.lpszClassName, kTitle, WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
                                     CW_USEDEFAULT, CW_USEDEFAULT, MulDiv(660, int(dpi), 96), MulDiv(540, int(dpi), 96),
                                     nullptr, nullptr, inst, nullptr);
    if (!wnd) return 1;
    ShowWindow(wnd, show);
    SetFocus(item(text(ID_PATH).empty() ? ID_FILE : ID_START));

    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        if (IsDialogMessageW(wnd, &msg)) continue;
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    g_server.reset();
    CoUninitialize();
    WSACleanup();
    return int(msg.wParam);
}
