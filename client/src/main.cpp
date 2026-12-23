#include "browser.h"
#include "downloader.h"
#include "text.h"
#include "uploader.h"
#include <commctrl.h>
#include <shellapi.h>
#include <shlobj.h>
#include <shlwapi.h>
#include <shobjidl.h>
#include <wincrypt.h>
#include <windowsx.h>
#include <algorithm>
#include <map>

namespace {
constexpr wchar_t kTitle[] = L"Damn Fast SFTP Client";
#ifdef TEST_SETTINGS
constexpr wchar_t kRegPath[] = L"Software\\DamnFastSFTP-test";
constexpr wchar_t kRegServers[] = L"Software\\DamnFastSFTP-test\\KnownServers";
#else
constexpr wchar_t kRegPath[] = L"Software\\DamnFastSFTP";
constexpr wchar_t kRegServers[] = L"Software\\DamnFastSFTP\\KnownServers";
#endif
constexpr UINT WM_APP_LISTED = WM_APP + 1;
constexpr UINT WM_APP_LOG = WM_APP + 2;
constexpr UINT WM_APP_TRUST = WM_APP + 3;
constexpr UINT_PTR kProgressTimer = 1;
constexpr int kMaxLogLines = 300;

enum : int {
    ID_HOST = 100, ID_PORT, ID_USER, ID_PASSWORD, ID_REMEMBER, ID_CONNECT, ID_PATH, ID_UP, ID_LIST, ID_SAVE, ID_BROWSE,
    ID_OPEN, ID_CONNECTIONS, ID_DOWNLOAD, ID_PROGRESS, ID_STATUS, ID_LOG,
    ID_LABEL_HOST, ID_LABEL_PORT, ID_LABEL_USER, ID_LABEL_PASSWORD, ID_LABEL_PATH, ID_LABEL_SAVE, ID_LABEL_CONNECTIONS,
    ID_UPLOAD, ID_UPLOAD_FILES, ID_UPLOAD_FOLDER,
};

struct TrustQuestion {
    std::wstring server, fingerprint;
    bool changed = false, answer = false;
    HANDLE answered = nullptr;
};

HWND g_wnd;
HFONT g_font;
UINT g_dpi = 96;
HANDLE g_quit;
std::unique_ptr<Browser> g_browser;
Account g_account;
bool g_loggedIn = false, g_busy = false;
bool g_readOnly = false, g_damnSimple = false;
std::function<void()> g_afterListing;
bool g_keepStatus = false;
uint64_t g_ticket = 0;
std::string g_path;
std::vector<RemoteFile> g_files;
int g_sortColumn = 0;
bool g_sortDown = false;

std::unique_ptr<Transfer> g_transfer;
bool g_uploading = false;
std::string g_uploadFolder;
ULONGLONG g_started = 0;
std::atomic<int> g_logLines{ 0 };
struct Sample { ULONGLONG tick; uint64_t bytes; };
std::deque<Sample> g_samples;

std::wstring loadText(const wchar_t* key, const wchar_t* name, const wchar_t* fallback) {
    wchar_t buf[4096];
    DWORD size = sizeof buf;
    return RegGetValueW(HKEY_CURRENT_USER, key, name, RRF_RT_REG_SZ, nullptr, buf, &size) == ERROR_SUCCESS ? buf : fallback;
}

void saveText(const wchar_t* key, const wchar_t* name, const std::wstring& v) {
    RegSetKeyValueW(HKEY_CURRENT_USER, key, name, REG_SZ, v.c_str(), DWORD((v.size() + 1) * sizeof(wchar_t)));
}

std::string loadPassword() {
    BYTE buf[4096];
    DWORD size = sizeof buf;
    if (RegGetValueW(HKEY_CURRENT_USER, kRegPath, L"Password", RRF_RT_REG_BINARY, nullptr, buf, &size) != ERROR_SUCCESS) return {};
    DATA_BLOB in{ size, buf }, out{};
    if (!CryptUnprotectData(&in, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out)) return {};
    std::string s(reinterpret_cast<char*>(out.pbData), out.cbData);
    LocalFree(out.pbData);
    return s;
}

void savePassword(const std::string& s) {
    DATA_BLOB in{ DWORD(s.size()), reinterpret_cast<BYTE*>(const_cast<char*>(s.data())) }, out{};
    if (!CryptProtectData(&in, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out)) return;
    RegSetKeyValueW(HKEY_CURRENT_USER, kRegPath, L"Password", REG_BINARY, out.pbData, out.cbData);
    LocalFree(out.pbData);
}

HWND item(int id) { return GetDlgItem(g_wnd, id); }
int px(int v) { return MulDiv(v, int(g_dpi), 96); }

std::wstring text(int id) {
    std::wstring s(size_t(GetWindowTextLengthW(item(id))), L'\0');
    GetWindowTextW(item(id), s.data(), int(s.size()) + 1);
    return s;
}

void setText(int id, const std::wstring& s) {
    if (text(id) != s) SetWindowTextW(item(id), s.c_str());
}

void addLog(const std::wstring& line) {
    const HWND log = item(ID_LOG);
    SYSTEMTIME t;
    GetLocalTime(&t);
    const std::wstring s = std::format(L"{:02}:{:02}:{:02}  {}\r\n", t.wHour, t.wMinute, t.wSecond, line);
    if (GetWindowTextLengthW(log) > 500000) SetWindowTextW(log, L"");
    const int end = GetWindowTextLengthW(log);
    SendMessageW(log, EM_SETSEL, end, end);
    SendMessageW(log, EM_REPLACESEL, FALSE, LPARAM(s.c_str()));
}

void complain(int id, const std::wstring& message) {
    MessageBoxW(g_wnd, message.c_str(), kTitle, MB_ICONWARNING);
    SetFocus(item(id));
}

std::wstring numberText(uint64_t n) {
    std::wstring s = std::to_wstring(n);
    for (int i = int(s.size()) - 3; i > 0; i -= 3) s.insert(size_t(i), L",");
    return s;
}

std::wstring countText(uint64_t n, const wchar_t* what) { return numberText(n) + L" " + what + (n == 1 ? L"" : L"s"); }

std::wstring durationText(uint64_t seconds) {
    if (seconds >= 3600) return std::format(L"{}:{:02}:{:02}", seconds / 3600, seconds / 60 % 60, seconds % 60);
    return std::format(L"{}:{:02}", seconds / 60, seconds % 60);
}

int automaticConnections() { return std::clamp(int(GetActiveProcessorCount(ALL_PROCESSOR_GROUPS)), 4, 16); }

bool transferring() { return g_transfer != nullptr; }

void updateControls() {
    const bool ready = g_loggedIn && !g_busy;
    for (const int id : { ID_HOST, ID_PORT, ID_USER, ID_PASSWORD, ID_REMEMBER, ID_CONNECT }) EnableWindow(item(id), !g_busy && !transferring());
    for (const int id : { ID_PATH, ID_UP, ID_LIST }) EnableWindow(item(id), ready);
    for (const int id : { ID_SAVE, ID_BROWSE, ID_CONNECTIONS }) EnableWindow(item(id), !transferring());
    EnableWindow(item(ID_DOWNLOAD), transferring() ? !g_transfer->cancelled() : ready && !g_files.empty());
    EnableWindow(item(ID_UPLOAD), ready && !transferring());
    setText(ID_UPLOAD, g_loggedIn && g_readOnly ? L"Upload\u2026 (read-only)" : L"Upload\u2026");
    const int selected = ListView_GetSelectedCount(item(ID_LIST));
    setText(ID_DOWNLOAD, transferring() ? L"Cancel" : selected ? std::format(L"Download selected ({})", selected) : L"Download everything in this folder");
}

std::wstring serverName(const Account& a) { return toWide(a.host) + L":" + std::to_wstring(a.port); }

bool checkServer(const std::wstring& server, View key) {
    TrustQuestion q;
    q.server = server;
    q.fingerprint = fingerprintOf(key);
    const std::wstring known = loadText(kRegServers, server.c_str(), L"");
    if (known == q.fingerprint) return true;
    q.changed = !known.empty();
    q.answered = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (PostMessageW(g_wnd, WM_APP_TRUST, 0, LPARAM(&q))) {
        const HANDLE either[] = { q.answered, g_quit };
        if (WaitForMultipleObjects(2, either, FALSE, INFINITE) != WAIT_OBJECT_0) q.answer = false;
    }
    CloseHandle(q.answered);
    if (q.answer) saveText(kRegServers, server.c_str(), q.fingerprint);
    return q.answer;
}

void askTrust(TrustQuestion& q) {
    const std::wstring message = q.changed
        ? L"WARNING: " + q.server + L" is not showing the same key as last time.\n\n"
          L"Either the server was reinstalled, or somebody is intercepting your connection. If you did not expect this, "
          L"choose No: your password could be stolen.\n\nNew key fingerprint:\n" + q.fingerprint + L"\n\nTrust the new key?"
        : L"This is your first connection to " + q.server + L".\n\nIts key fingerprint is:\n" + q.fingerprint +
          L"\n\nIf you can, compare it with what the server shows (Damn Simple SFTP Server prints it in its log). Trust this server?";
    q.answer = MessageBoxW(g_wnd, message.c_str(), kTitle,
                           MB_YESNO | (q.changed ? MB_ICONERROR | MB_DEFBUTTON2 : MB_ICONQUESTION)) == IDYES;
    SetEvent(q.answered);
}

void go(const std::string& path, bool newLogin) {
    g_busy = true;
    setText(ID_STATUS, newLogin ? L"Connecting\u2026" : L"Opening folder\u2026");
    g_ticket = g_browser->go(g_account, path, newLogin);
    updateControls();
}

void parseAddress(std::string& path) {
    std::wstring s = text(ID_HOST);
    while (!s.empty() && iswspace(s.back())) s.pop_back();
    while (!s.empty() && iswspace(s.front())) s.erase(0, 1);
    if (_wcsnicmp(s.c_str(), L"sftp://", 7) == 0) s.erase(0, 7);
    if (const size_t slash = s.find(L'/'); slash != s.npos) {
        path = toUtf8(s.substr(slash));
        s.erase(slash);
    }
    if (const size_t at = s.rfind(L'@'); at != s.npos) {
        setText(ID_USER, s.substr(0, at));
        s.erase(0, at + 1);
    }
    const size_t colon = s.rfind(L':');
    if (s.starts_with(L"[")) {
        const size_t end = s.find(L']');
        if (end != s.npos && end + 1 < s.size() && s[end + 1] == L':') setText(ID_PORT, s.substr(end + 2));
        s = s.substr(1, end == s.npos ? s.npos : end - 1);
    } else if (colon != s.npos && s.find(L':') == colon) {
        setText(ID_PORT, s.substr(colon + 1));
        s.erase(colon);
    }
    setText(ID_HOST, s);
}

void connect() {
    std::string path;
    parseAddress(path);
    const int port = _wtoi(text(ID_PORT).c_str());
    if (text(ID_HOST).empty()) return complain(ID_HOST, L"Enter the server's address first.");
    if (port < 1 || port > 65535) return complain(ID_PORT, L"The port must be a number from 1 to 65535.");
    if (text(ID_USER).empty()) return complain(ID_USER, L"Enter a user name.");
    g_account.host = toUtf8(text(ID_HOST));
    g_account.port = uint16_t(port);
    g_account.user = toUtf8(text(ID_USER));
    g_account.password = toUtf8(text(ID_PASSWORD));
    g_account.trust = [server = serverName(g_account)](View key) { return checkServer(server, key); };
    g_loggedIn = g_readOnly = false;
    g_afterListing = nullptr;
    g_files.clear();
    ListView_SetItemCount(item(ID_LIST), 0);
    go(path, true);
}

void sortFiles() {
    const auto less = [](const RemoteFile& a, const RemoteFile& b) {
        if (a.isDir() != b.isDir()) return a.isDir();
        int order = 0;
        if (g_sortColumn == 1) order = a.size < b.size ? -1 : a.size > b.size;
        if (g_sortColumn == 2) order = a.modified < b.modified ? -1 : a.modified > b.modified;
        if (!order) order = StrCmpLogicalW(toWide(a.name).c_str(), toWide(b.name).c_str());
        return g_sortDown ? order > 0 : order < 0;
    };
    std::sort(g_files.begin(), g_files.end(), less);
}

void showFiles() {
    const HWND list = item(ID_LIST);
    ListView_SetItemState(list, -1, 0, LVIS_SELECTED | LVIS_FOCUSED);
    ListView_SetItemCount(list, int(g_files.size()));
    ListView_EnsureVisible(list, 0, FALSE);
    InvalidateRect(list, nullptr, TRUE);
}

void saveAccount() {
    saveText(kRegPath, L"Host", toWide(g_account.host));
    saveText(kRegPath, L"Port", std::to_wstring(g_account.port));
    saveText(kRegPath, L"User", toWide(g_account.user));
    const bool remember = Button_GetCheck(item(ID_REMEMBER)) == BST_CHECKED;
    saveText(kRegPath, L"Remember", remember ? L"1" : L"0");
    if (remember) savePassword(g_account.password);
    else RegDeleteKeyValueW(HKEY_CURRENT_USER, kRegPath, L"Password");
}

void listed(Listing& l) {
    if (l.ticket != g_ticket) return;
    const bool wasLoggedIn = g_loggedIn;
    const bool keepStatus = std::exchange(g_keepStatus, false);
    const auto next = std::exchange(g_afterListing, nullptr);
    g_busy = false;
    g_loggedIn = l.loggedIn;
    if (l.error.empty()) {
        g_path = l.path;
        g_files = std::move(l.files);
        g_readOnly = l.readOnly;
        g_damnSimple = l.damnSimple;
        sortFiles();
        showFiles();
        SetWindowTextW(item(ID_PATH), toWide(g_path).c_str());
        if (!wasLoggedIn) {
            addLog(L"Connected to " + serverName(g_account) + (g_readOnly ? L" (read-only: you can download but not upload)" : L""));
            saveAccount();
        }
        uint64_t bytes = 0;
        size_t folders = 0;
        for (const auto& f : g_files) f.isDir() ? void(++folders) : void(bytes += f.size);
        if (!transferring() && !keepStatus)
            setText(ID_STATUS, std::format(L"{}, {}, {}", countText(folders, L"folder"), countText(g_files.size() - folders, L"file"), sizeText(bytes)));
        updateControls();
        SetFocus(item(ID_LIST));
        if (next) next();
        return;
    }
    if (!transferring() && !keepStatus) setText(ID_STATUS, l.loggedIn ? L"Connected" : L"Not connected");
    SetWindowTextW(item(ID_PATH), toWide(g_path).c_str());
    addLog((wasLoggedIn ? L"Could not open the folder: " : L"Could not connect: ") + toWide(l.error));
    updateControls();
    if (!wasLoggedIn) complain(ID_PASSWORD, L"Could not connect: " + toWide(l.error) + L".");
}

void openSelected() {
    const int row = ListView_GetNextItem(item(ID_LIST), -1, LVNI_FOCUSED);
    if (row >= 0 && size_t(row) < g_files.size() && g_files[size_t(row)].isDir()) go(joinRemote(g_path, g_files[size_t(row)].name), false);
}

void goUp() {
    const size_t slash = g_path.rfind('/');
    if (g_path.size() > 1 && slash != g_path.npos) go(slash ? g_path.substr(0, slash) : "/", false);
}

int iconFor(const RemoteFile& f) {
    static std::map<std::wstring, int> cache;
    const std::wstring name = toWide(f.name);
    const size_t dot = name.rfind(L'.');
    const std::wstring kind = f.isDir() ? L"/" : dot == name.npos ? L"." : name.substr(dot);
    const auto [it, isNew] = cache.try_emplace(kind, 0);
    if (isNew) {
        SHFILEINFOW info{};
        SHGetFileInfoW(f.isDir() ? L"folder" : (L"file" + kind).c_str(), f.isDir() ? FILE_ATTRIBUTE_DIRECTORY : FILE_ATTRIBUTE_NORMAL,
                       &info, sizeof info, SHGFI_USEFILEATTRIBUTES | SHGFI_SYSICONINDEX | SHGFI_SMALLICON);
        it->second = info.iIcon;
    }
    return it->second;
}

void provideCell(LVITEMW& it) {
    if (it.iItem < 0 || size_t(it.iItem) >= g_files.size()) return;
    const RemoteFile& f = g_files[size_t(it.iItem)];
    if (it.mask & LVIF_IMAGE) it.iImage = iconFor(f);
    if (!(it.mask & LVIF_TEXT)) return;
    std::wstring s;
    if (it.iSubItem == 0) s = toWide(f.name);
    if (it.iSubItem == 1 && !f.isDir()) s = sizeText(f.size);
    if (it.iSubItem == 2 && f.modified) {
        const uint64_t v = uint64_t(f.modified) * 10000000 + 116444736000000000ull;
        const FILETIME utc{ DWORD(v), DWORD(v >> 32) };
        SYSTEMTIME st, local;
        FileTimeToSystemTime(&utc, &st);
        SystemTimeToTzSpecificLocalTime(nullptr, &st, &local);
        s = std::format(L"{:04}-{:02}-{:02} {:02}:{:02}", local.wYear, local.wMonth, local.wDay, local.wHour, local.wMinute);
    }
    wcsncpy_s(it.pszText, size_t(it.cchTextMax), s.c_str(), _TRUNCATE);
}

int chosenConnections() {
    const int choice = ComboBox_GetCurSel(item(ID_CONNECTIONS));
    wchar_t count[32] = L"";
    ComboBox_GetLBText(item(ID_CONNECTIONS), choice, count);
    saveText(kRegPath, L"Connections", choice <= 0 ? L"0" : count);
    return choice <= 0 ? automaticConnections() : _wtoi(count);
}

Account transferAccount() {
    Account account = g_account;
    account.trust = [server = serverName(g_account)](View key) {
        return loadText(kRegServers, server.c_str(), L"") == fingerprintOf(key);
    };
    return account;
}

void postLog(std::wstring line) {
    const int count = ++g_logLines;
    if (count > kMaxLogLines) return;
    auto p = new std::wstring(count == kMaxLogLines ? L"(more messages left out)" : std::move(line));
    if (!PostMessageW(g_wnd, WM_APP_LOG, 0, LPARAM(p))) delete p;
}

void showTransfer(std::unique_ptr<Transfer> transfer, bool upload) {
    g_transfer = std::move(transfer);
    g_uploading = upload;
    g_samples.clear();
    g_started = GetTickCount64();
    SetTimer(g_wnd, kProgressTimer, 200, nullptr);
    updateControls();
}

void startDownload() {
    std::wstring folder = text(ID_SAVE);
    if (folder.empty()) return complain(ID_SAVE, L"Choose where to save the files first.");
    wchar_t full[32768];
    const DWORD n = GetFullPathNameW(folder.c_str(), DWORD(std::size(full)), full, nullptr);
    if (n && n < std::size(full)) folder = full;
    const int made = SHCreateDirectoryExW(g_wnd, folder.c_str(), nullptr);
    const DWORD attributes = GetFileAttributesW(folder.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES || !(attributes & FILE_ATTRIBUTE_DIRECTORY))
        return complain(ID_SAVE, std::format(L"Cannot save to this folder (Windows error {}):\n\n{}", made, folder));

    std::vector<Downloader::Item> items;
    const HWND list = item(ID_LIST);
    const bool all = ListView_GetSelectedCount(list) == 0;
    for (int row = -1; (row = ListView_GetNextItem(list, row, all ? LVNI_ALL : LVNI_SELECTED)) != -1;)
        if (size_t(row) < g_files.size()) items.push_back({ joinRemote(g_path, g_files[size_t(row)].name), g_files[size_t(row)] });
    if (items.empty()) return;

    const int connections = chosenConnections();
    saveText(kRegPath, L"SaveTo", folder);
    g_logLines = 0;
    auto download = std::make_unique<Downloader>(transferAccount(), connections, postLog);
    addLog(L"Downloading to " + folder);
    download->start(items, folder);
    showTransfer(std::move(download), false);
}

void explainReadOnly() {
    std::wstring s = L"You can download from this server, but it does not let you upload to this folder.\n\n";
    s += g_damnSimple ? L"On the computer running Damn Simple SFTP Server: press Stop, make sure a folder is shared (not a single file), "
                        L"tick \"Allow write access\" and press Start."
                      : L"Try a different folder, or ask whoever runs the server for permission to write here.";
    MessageBoxW(g_wnd, (s + L"\n\nThen just upload again; there is no need to reconnect first.").c_str(), kTitle, MB_ICONINFORMATION);
}

void whenWritable(std::function<void()> action) {
    if (transferring()) return;
    if (!g_loggedIn || g_busy) return complain(ID_HOST, L"Connect to a server first, then upload.");
    if (!g_readOnly) return action();
    go(g_path, false);
    g_afterListing = [action = std::move(action)] {
        if (!g_readOnly) return action();
        if (g_damnSimple) return explainReadOnly();
        if (MessageBoxW(g_wnd, L"The server says this folder is read-only, so uploading will probably fail.\n\nTry anyway?", kTitle,
                        MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2) == IDYES) action();
    };
}

void startUpload(const std::vector<std::wstring>& paths) {
    size_t conflicts = 0;
    for (const std::wstring& p : paths) {
        const std::wstring name = p.substr(p.find_last_of(L"\\/") + 1);
        WIN32_FILE_ATTRIBUTE_DATA a{};
        GetFileAttributesExW(longPath(p).c_str(), GetFileExInfoStandard, &a);
        const uint64_t size = uint64_t(a.nFileSizeHigh) << 32 | a.nFileSizeLow;
        conflicts += std::any_of(g_files.begin(), g_files.end(), [&](const RemoteFile& f) {
            return upper(toWide(f.name)) == upper(name) &&
                   (f.isDir() || (a.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || f.size != size || f.modified != toUnix(a.ftLastWriteTime));
        });
    }
    bool replace = false;
    if (conflicts) {
        const std::wstring s = countText(conflicts, L"item") + (conflicts == 1 ? L" already exists" : L" already exist") +
            L" in this folder on the server. What should happen to files that are different?\n\n"
            L"Yes: replace them with yours\nNo: keep both, and give yours a number\n\nIdentical files are skipped either way.";
        const int answer = MessageBoxW(g_wnd, s.c_str(), kTitle, MB_YESNOCANCEL | MB_ICONQUESTION | MB_DEFBUTTON2);
        if (answer == IDCANCEL) return;
        replace = answer == IDYES;
    }
    const int connections = chosenConnections();
    g_logLines = 0;
    g_uploadFolder = g_path;
    auto upload = std::make_unique<Uploader>(transferAccount(), connections, postLog);
    addLog(L"Uploading to " + toWide(g_path));
    upload->start(paths, g_path, replace);
    showTransfer(std::move(upload), true);
}

void pickAndUpload(bool folders) {
    IFileOpenDialog* dlg = nullptr;
    if (FAILED(CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_ALL, IID_PPV_ARGS(&dlg)))) return;
    DWORD opts = 0;
    dlg->GetOptions(&opts);
    dlg->SetOptions(opts | FOS_FORCEFILESYSTEM | FOS_ALLOWMULTISELECT | (folders ? FOS_PICKFOLDERS : FOS_FILEMUSTEXIST));
    dlg->SetTitle(folders ? L"Choose folders to upload" : L"Choose files to upload");
    std::vector<std::wstring> paths;
    IShellItemArray* results = nullptr;
    if (SUCCEEDED(dlg->Show(g_wnd)) && SUCCEEDED(dlg->GetResults(&results))) {
        DWORD count = 0;
        results->GetCount(&count);
        for (DWORD i = 0; i < count; ++i) {
            IShellItem* one = nullptr;
            PWSTR path = nullptr;
            if (FAILED(results->GetItemAt(i, &one))) continue;
            if (SUCCEEDED(one->GetDisplayName(SIGDN_FILESYSPATH, &path))) paths.push_back(path);
            CoTaskMemFree(path);
            one->Release();
        }
        results->Release();
    }
    dlg->Release();
    if (!paths.empty()) startUpload(paths);
}

void uploadMenu() {
    RECT r;
    GetWindowRect(item(ID_UPLOAD), &r);
    const HMENU menu = CreatePopupMenu();
    AppendMenuW(menu, MF_STRING, ID_UPLOAD_FILES, L"&Files\u2026");
    AppendMenuW(menu, MF_STRING, ID_UPLOAD_FOLDER, L"F&olders\u2026");
    AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(menu, MF_STRING | MF_GRAYED, 0, L"Or drop files and folders on this window");
    TrackPopupMenu(menu, TPM_LEFTALIGN | TPM_BOTTOMALIGN, r.left, r.top, 0, g_wnd, nullptr);
    DestroyMenu(menu);
}

void dropped(HDROP drop) {
    std::vector<std::wstring> paths;
    for (UINT i = 0, n = DragQueryFileW(drop, UINT_MAX, nullptr, 0); i < n; ++i) {
        std::wstring path(size_t(DragQueryFileW(drop, i, nullptr, 0)), L'\0');
        DragQueryFileW(drop, i, path.data(), UINT(path.size()) + 1);
        paths.push_back(std::move(path));
    }
    DragFinish(drop);
    if (transferring()) return addLog(L"Wait for the current transfer to finish, then drop the files again");
    if (!paths.empty()) whenWritable([paths] { startUpload(paths); });
}
void updateProgress() {
    if (!transferring()) return;
    Transfer& d = *g_transfer;
    const bool finished = d.finished();
    const uint64_t done = d.bytesDone, total = d.bytesTotal, fetched = done - std::min<uint64_t>(done, d.bytesSkipped);
    const ULONGLONG now = GetTickCount64();

    g_samples.push_back({ now, fetched });
    while (g_samples.size() > 2 && now - g_samples[1].tick >= 2000) g_samples.pop_front();
    const double ms = double(now - g_samples.front().tick);
    const double bytesPerSecond = ms > 0 ? double(fetched - g_samples.front().bytes) * 1000 / ms : 0;

    SendMessageW(item(ID_PROGRESS), PBM_SETPOS, total ? WPARAM(double(done) / double(total) * 1000) : 0, 0);
    if (!finished) {
        std::wstring s = std::format(L"{}   \u2022   {} of {}   \u2022   {} of {}   \u2022   {}", speedText(bytesPerSecond * 8 / 1e6),
                                     sizeText(done), sizeText(total), numberText(d.filesDone), countText(d.filesTotal, L"file"), countText(uint64_t(d.connected.load()), L"connection"));
        if (bytesPerSecond > 0 && total > done) s += L"   \u2022   " + durationText(uint64_t(double(total - done) / bytesPerSecond) + 1) + L" left";
        if (d.reconnecting()) s = std::format(L"Connection lost, trying again\u2026   \u2022   {} of {}", sizeText(done), sizeText(total));
        setText(ID_STATUS, d.cancelled() ? L"Stopping\u2026" : s);
        return;
    }

    KillTimer(g_wnd, kProgressTimer);
    d.wait();
    const double seconds = std::max(double(now - g_started) / 1000, 0.001);
    std::wstring s;
    if (d.cancelled()) s = std::format(L"Cancelled after {}", countText(d.filesDone, L"file"));
    else if (!d.complete()) s = L"Stopped: " + d.fatalError() + std::format(L" ({} finished)", countText(d.filesDone, L"file"));
    else s = std::format(L"Done: {}, {} in {:.1f} s ({} average)", countText(d.filesDone - d.filesSkipped, L"file"), sizeText(fetched), seconds,
                         speedText(double(fetched) * 8 / 1e6 / seconds));
    if (d.filesSkipped) s += std::format(L", {} already up to date", numberText(d.filesSkipped));
    if (d.filesFailed) s += std::format(L", {} FAILED", numberText(d.filesFailed));
    if (!d.complete()) SendMessageW(item(ID_PROGRESS), PBM_SETPOS, 0, 0);
    setText(ID_STATUS, s);
    addLog(s);
    const auto uploader = dynamic_cast<Uploader*>(g_transfer.get());
    const bool denied = uploader && uploader->denied();
    g_transfer.reset();
    updateControls();
    FlashWindow(g_wnd, TRUE);
    if (g_uploading && g_loggedIn && !g_busy && g_path == g_uploadFolder) {
        go(g_path, false);
        g_keepStatus = true;
        setText(ID_STATUS, s);
    }
    if (denied) explainReadOnly();
}

void downloadOrCancel() {
    if (!transferring()) return startDownload();
    g_transfer->cancel();
    updateControls();
}

void chooseFolder() {
    IFileOpenDialog* dlg = nullptr;
    if (FAILED(CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_ALL, IID_PPV_ARGS(&dlg)))) return;
    DWORD opts = 0;
    dlg->GetOptions(&opts);
    dlg->SetOptions(opts | FOS_FORCEFILESYSTEM | FOS_PICKFOLDERS);
    dlg->SetTitle(L"Choose where to save downloads");
    IShellItem* result = nullptr;
    if (SUCCEEDED(dlg->Show(g_wnd)) && SUCCEEDED(dlg->GetResult(&result))) {
        PWSTR path = nullptr;
        if (SUCCEEDED(result->GetDisplayName(SIGDN_FILESYSPATH, &path))) {
            SetWindowTextW(item(ID_SAVE), path);
            CoTaskMemFree(path);
        }
        result->Release();
    }
    dlg->Release();
}

void openSaveFolder() {
    const std::wstring folder = text(ID_SAVE);
    const DWORD a = GetFileAttributesW(folder.c_str());
    if (a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY)) ShellExecuteW(g_wnd, L"explore", folder.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
}

void createControls() {
    const auto make = [](const wchar_t* cls, const wchar_t* caption, DWORD style, int id, DWORD ex = 0) {
        return CreateWindowExW(ex, cls, caption, WS_CHILD | WS_VISIBLE | style, 0, 0, 0, 0, g_wnd,
                               HMENU(INT_PTR(id)), GetModuleHandleW(nullptr), nullptr);
    };
    constexpr DWORD edit = WS_TABSTOP | ES_AUTOHSCROLL;
    make(L"STATIC", L"&Server", SS_CENTERIMAGE, ID_LABEL_HOST);
    make(L"EDIT", L"", edit, ID_HOST, WS_EX_CLIENTEDGE);
    make(L"STATIC", L"&Port", SS_CENTERIMAGE, ID_LABEL_PORT);
    make(L"EDIT", L"", edit | ES_NUMBER, ID_PORT, WS_EX_CLIENTEDGE);
    make(L"STATIC", L"&User", SS_CENTERIMAGE, ID_LABEL_USER);
    make(L"EDIT", L"", edit, ID_USER, WS_EX_CLIENTEDGE);
    make(L"STATIC", L"Pass&word", SS_CENTERIMAGE, ID_LABEL_PASSWORD);
    make(L"EDIT", L"", edit | ES_PASSWORD, ID_PASSWORD, WS_EX_CLIENTEDGE);
    make(L"BUTTON", L"&Remember", WS_TABSTOP | BS_AUTOCHECKBOX, ID_REMEMBER);
    make(L"BUTTON", L"&Connect", WS_TABSTOP, ID_CONNECT);
    make(L"STATIC", L"F&older", SS_CENTERIMAGE, ID_LABEL_PATH);
    make(L"EDIT", L"", edit, ID_PATH, WS_EX_CLIENTEDGE);
    make(L"BUTTON", L"Up", WS_TABSTOP, ID_UP);
    const HWND list = make(WC_LISTVIEWW, L"", WS_TABSTOP | LVS_REPORT | LVS_OWNERDATA | LVS_SHOWSELALWAYS | LVS_SHAREIMAGELISTS, ID_LIST, WS_EX_CLIENTEDGE);
    make(L"STATIC", L"Sa&ve to", SS_CENTERIMAGE, ID_LABEL_SAVE);
    make(L"EDIT", L"", edit, ID_SAVE, WS_EX_CLIENTEDGE);
    make(L"BUTTON", L"&Browse\u2026", WS_TABSTOP, ID_BROWSE);
    make(L"BUTTON", L"Ope&n", WS_TABSTOP, ID_OPEN);
    make(L"BUTTON", L"&Download", WS_TABSTOP, ID_DOWNLOAD);
    make(L"BUTTON", L"Upload\u2026", WS_TABSTOP, ID_UPLOAD);
    make(L"STATIC", L"Connec&tions", SS_CENTERIMAGE, ID_LABEL_CONNECTIONS);
    const HWND combo = make(L"COMBOBOX", L"", WS_TABSTOP | WS_VSCROLL | CBS_DROPDOWNLIST, ID_CONNECTIONS);
    make(PROGRESS_CLASSW, L"", 0, ID_PROGRESS);
    make(L"STATIC", L"Not connected", SS_CENTERIMAGE | SS_ENDELLIPSIS | SS_NOPREFIX, ID_STATUS);
    make(L"EDIT", L"", WS_TABSTOP | WS_VSCROLL | ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL, ID_LOG, WS_EX_CLIENTEDGE);

    ListView_SetExtendedListViewStyle(list, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER);
    SHFILEINFOW info{};
    const auto icons = SHGetFileInfoW(L"folder", FILE_ATTRIBUTE_DIRECTORY, &info, sizeof info, SHGFI_USEFILEATTRIBUTES | SHGFI_SYSICONINDEX | SHGFI_SMALLICON);
    ListView_SetImageList(list, HIMAGELIST(icons), LVSIL_SMALL);
    int index = 0;
    for (const wchar_t* title : { L"Name", L"Size", L"Modified" }) {
        LVCOLUMNW column{};
        column.mask = LVCF_TEXT | LVCF_FMT;
        column.fmt = index == 1 ? LVCFMT_RIGHT : LVCFMT_LEFT;
        column.pszText = const_cast<wchar_t*>(title);
        ListView_InsertColumn(list, index++, &column);
    }
    ComboBox_AddString(combo, std::format(L"Auto ({})", automaticConnections()).c_str());
    for (const wchar_t* n : { L"1", L"2", L"4", L"8", L"12", L"16", L"24", L"32" }) ComboBox_AddString(combo, n);
    SendMessageW(item(ID_HOST), EM_SETCUEBANNER, TRUE, LPARAM(L"Address, or paste sftp://user@server:port"));
    SendMessageW(item(ID_PORT), EM_SETLIMITTEXT, 5, 0);
    SendMessageW(item(ID_PROGRESS), PBM_SETRANGE32, 0, 1000);
    SendMessageW(item(ID_LOG), EM_SETLIMITTEXT, 1000000, 0);
}

void applyFont() {
    NONCLIENTMETRICSW m{ sizeof m };
    SystemParametersInfoForDpi(SPI_GETNONCLIENTMETRICS, sizeof m, &m, 0, g_dpi);
    const HFONT font = CreateFontIndirectW(&m.lfMessageFont);
    for (HWND c = GetWindow(g_wnd, GW_CHILD); c; c = GetWindow(c, GW_HWNDNEXT)) SendMessageW(c, WM_SETFONT, WPARAM(font), TRUE);
    if (g_font) DeleteObject(g_font);
    g_font = font;
}

void layout() {
    RECT rc;
    GetClientRect(g_wnd, &rc);
    const int m = px(14), gap = px(8), h = px(25), label = px(64), btn = px(84), right = rc.right - m, x = m + label;
    int y = m;
    const auto place = [](int id, int left, int top, int width, int height) {
        MoveWindow(item(id), left, top, std::max(width, 0), std::max(height, 0), TRUE);
    };
    const int portLabel = px(34), portWidth = px(58);
    place(ID_LABEL_HOST, m, y, label, h);
    place(ID_HOST, x, y, right - portWidth - portLabel - 2 * gap - x, h);
    place(ID_LABEL_PORT, right - portWidth - portLabel, y, portLabel, h);
    place(ID_PORT, right - portWidth, y, portWidth, h);
    y += h + gap;

    const int passLabel = px(66), remember = px(90);
    const int field = (right - x - passLabel - remember - btn - 4 * gap) / 2;
    int cx = x;
    place(ID_LABEL_USER, m, y, label, h);
    place(ID_USER, cx, y, field, h);
    cx += field + 2 * gap;
    place(ID_LABEL_PASSWORD, cx, y, passLabel, h);
    cx += passLabel;
    place(ID_PASSWORD, cx, y, field, h);
    place(ID_REMEMBER, cx + field + gap, y, remember, h);
    place(ID_CONNECT, right - btn, y, btn, h);
    y += h + px(14);

    place(ID_LABEL_PATH, m, y, label, h);
    place(ID_PATH, x, y, right - btn - gap - x, h);
    place(ID_UP, right - btn, y, btn, h);
    y += h + gap;

    int b = rc.bottom - m - px(74);
    place(ID_LOG, m, b, right - m, px(74));
    b -= h + px(2);
    place(ID_STATUS, m, b, right - m, h);
    b -= px(18);
    place(ID_PROGRESS, m, b, right - m, px(16));
    b -= px(38) + gap;
    const int comboLabel = px(80), combo = px(84);
    const int buttons = right - m - comboLabel - combo - 3 * gap, upload = buttons * 2 / 5;
    place(ID_DOWNLOAD, m, b, buttons - upload, px(38));
    place(ID_UPLOAD, m + buttons - upload + gap, b, upload, px(38));
    place(ID_LABEL_CONNECTIONS, right - combo - comboLabel, b + px(6), comboLabel, h);
    place(ID_CONNECTIONS, right - combo, b + px(7), combo, px(260));
    b -= h + gap;
    place(ID_LABEL_SAVE, m, b, label, h);
    place(ID_SAVE, x, b, right - 2 * (btn + gap) - x, h);
    place(ID_BROWSE, right - 2 * btn - gap, b, btn, h);
    place(ID_OPEN, right - btn, b, btn, h);
    b -= gap;
    place(ID_LIST, m, y, right - m, b - y);

    const HWND list = item(ID_LIST);
    const int size = px(100), modified = px(130);
    ListView_SetColumnWidth(list, 1, size);
    ListView_SetColumnWidth(list, 2, modified);
    ListView_SetColumnWidth(list, 0, std::max(right - m - size - modified - px(26), px(120)));
}

void loadSettings() {
    SetWindowTextW(item(ID_HOST), loadText(kRegPath, L"Host", L"").c_str());
    SetWindowTextW(item(ID_PORT), loadText(kRegPath, L"Port", L"22").c_str());
    SetWindowTextW(item(ID_USER), loadText(kRegPath, L"User", L"").c_str());
    SetWindowTextW(item(ID_PASSWORD), toWide(loadPassword()).c_str());
    Button_SetCheck(item(ID_REMEMBER), loadText(kRegPath, L"Remember", L"0") == L"1" ? BST_CHECKED : BST_UNCHECKED);
    const std::wstring count = loadText(kRegPath, L"Connections", L"0");
    const int found = count == L"0" ? 0 : ComboBox_FindStringExact(item(ID_CONNECTIONS), -1, count.c_str());
    ComboBox_SetCurSel(item(ID_CONNECTIONS), std::max(found, 0));

    std::wstring folder = loadText(kRegPath, L"SaveTo", L"");
    PWSTR downloads = nullptr;
    if (folder.empty() && SUCCEEDED(SHGetKnownFolderPath(FOLDERID_Downloads, 0, nullptr, &downloads))) folder = downloads;
    CoTaskMemFree(downloads);
    SetWindowTextW(item(ID_SAVE), folder.c_str());
}

void enterPressed() {
    const int focus = GetDlgCtrlID(GetFocus());
    if (focus == ID_LIST) openSelected();
    else if (focus == ID_PATH && g_loggedIn && !g_busy) go(toUtf8(text(ID_PATH)), false);
    else if ((focus == ID_HOST || focus == ID_PORT || focus == ID_USER || focus == ID_PASSWORD) && !g_busy && !transferring()) connect();
}

LRESULT onNotify(NMHDR& n) {
    if (n.idFrom != ID_LIST) return 0;
    switch (n.code) {
    case LVN_GETDISPINFOW: provideCell(reinterpret_cast<NMLVDISPINFOW&>(n).item); break;
    case LVN_ITEMCHANGED: case LVN_ODSTATECHANGED: updateControls(); break;
    case NM_DBLCLK: openSelected(); break;
    case LVN_KEYDOWN:
        if (reinterpret_cast<NMLVKEYDOWN&>(n).wVKey == VK_BACK) goUp();
        if (reinterpret_cast<NMLVKEYDOWN&>(n).wVKey == 'A' && GetKeyState(VK_CONTROL) < 0)
            ListView_SetItemState(n.hwndFrom, -1, LVIS_SELECTED, LVIS_SELECTED);
        break;
    case LVN_COLUMNCLICK: {
        const int column = reinterpret_cast<NMLISTVIEW&>(n).iSubItem;
        g_sortDown = column == g_sortColumn && !g_sortDown;
        g_sortColumn = column;
        sortFiles();
        showFiles();
        break;
    }
    }
    return 0;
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
        DragAcceptFiles(wnd, TRUE);
        return 0;
    case WM_COMMAND:
        switch (LOWORD(wp)) {
        case IDOK: enterPressed(); break;
        case ID_CONNECT: connect(); break;
        case ID_UP: goUp(); break;
        case ID_BROWSE: chooseFolder(); break;
        case ID_OPEN: openSaveFolder(); break;
        case ID_DOWNLOAD: downloadOrCancel(); break;
        case ID_UPLOAD: whenWritable(uploadMenu); break;
        case ID_UPLOAD_FILES: pickAndUpload(false); break;
        case ID_UPLOAD_FOLDER: pickAndUpload(true); break;
        }
        return 0;
    case WM_NOTIFY: return onNotify(*reinterpret_cast<NMHDR*>(lp));
    case WM_APP_LISTED: {
        const std::unique_ptr<Listing> l(reinterpret_cast<Listing*>(lp));
        listed(*l);
        return 0;
    }
    case WM_APP_LOG: {
        const std::unique_ptr<std::wstring> line(reinterpret_cast<std::wstring*>(lp));
        addLog(*line);
        return 0;
    }
    case WM_APP_TRUST: askTrust(*reinterpret_cast<TrustQuestion*>(lp)); return 0;
    case WM_DROPFILES: dropped(HDROP(wp)); return 0;
    case WM_TIMER: updateProgress(); return 0;
    case WM_SIZE: if (wp != SIZE_MINIMIZED) layout(); return 0;
    case WM_GETMINMAXINFO:
        reinterpret_cast<MINMAXINFO*>(lp)->ptMinTrackSize = { px(620), px(520) };
        return 0;
    case WM_DPICHANGED: {
        g_dpi = HIWORD(wp);
        applyFont();
        const RECT& r = *reinterpret_cast<RECT*>(lp);
        SetWindowPos(wnd, nullptr, r.left, r.top, r.right - r.left, r.bottom - r.top, SWP_NOZORDER | SWP_NOACTIVATE);
        layout();
        return 0;
    }
    case WM_CLOSE:
        if (transferring() && MessageBoxW(wnd, L"A transfer is still running. Stop it and close?", kTitle, MB_YESNO | MB_ICONQUESTION) != IDYES) return 0;
        DestroyWindow(wnd);
        return 0;
    case WM_DESTROY:
        SetEvent(g_quit);
        g_transfer.reset();
        g_browser.reset();
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(wnd, msg, wp, lp);
}
}

int WINAPI wWinMain(HINSTANCE inst, HINSTANCE, PWSTR, int show) {
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return 1;
    if (FAILED(CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE))) return 1;
    const INITCOMMONCONTROLSEX icc{ sizeof icc, ICC_STANDARD_CLASSES | ICC_LISTVIEW_CLASSES | ICC_PROGRESS_CLASS };
    InitCommonControlsEx(&icc);
    g_quit = CreateEventW(nullptr, TRUE, FALSE, nullptr);

    WNDCLASSEXW wc{ sizeof wc };
    wc.lpfnWndProc = wndProc;
    wc.hInstance = inst;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = HBRUSH(COLOR_BTNFACE + 1);
    wc.lpszClassName = L"DamnFastSftpWindow";
    SHSTOCKICONINFO icon{ sizeof icon };
    if (SUCCEEDED(SHGetStockIconInfo(SIID_DRIVENET, SHGSI_ICON | SHGSI_LARGEICON, &icon))) wc.hIcon = icon.hIcon;
    if (SUCCEEDED(SHGetStockIconInfo(SIID_DRIVENET, SHGSI_ICON | SHGSI_SMALLICON, &icon))) wc.hIconSm = icon.hIcon;
    RegisterClassExW(&wc);

    const UINT dpi = GetDpiForSystem();
    const HWND wnd = CreateWindowExW(WS_EX_CONTROLPARENT, wc.lpszClassName, kTitle, WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
                                     CW_USEDEFAULT, CW_USEDEFAULT, MulDiv(760, int(dpi), 96), MulDiv(680, int(dpi), 96),
                                     nullptr, nullptr, inst, nullptr);
    if (!wnd) return 1;
    g_browser = std::make_unique<Browser>([](Listing l) {
        auto p = new Listing(std::move(l));
        if (!PostMessageW(g_wnd, WM_APP_LISTED, 0, LPARAM(p))) delete p;
    });
    ShowWindow(wnd, show);
    SetFocus(item(text(ID_HOST).empty() ? ID_HOST : text(ID_PASSWORD).empty() ? ID_PASSWORD : ID_CONNECT));

    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        if (IsDialogMessageW(wnd, &msg)) continue;
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    CoUninitialize();
    WSACleanup();
    return int(msg.wParam);
}
