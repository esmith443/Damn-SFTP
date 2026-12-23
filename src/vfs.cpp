#include "vfs.h"

void throwWin32(DWORD e) {
    switch (e) {
    case ERROR_FILE_NOT_FOUND: case ERROR_PATH_NOT_FOUND: case ERROR_INVALID_NAME: case ERROR_BAD_NETPATH:
        throw SftpError{ FX_NO_SUCH_FILE, "No such file or directory" };
    case ERROR_ACCESS_DENIED: case ERROR_WRITE_PROTECT:
        throw SftpError{ FX_PERMISSION_DENIED, "Permission denied" };
    case ERROR_SHARING_VIOLATION: case ERROR_LOCK_VIOLATION:
        throw SftpError{ FX_FAILURE, "File is in use" };
    case ERROR_FILE_EXISTS: case ERROR_ALREADY_EXISTS:
        throw SftpError{ FX_FAILURE, "File already exists" };
    case ERROR_DIR_NOT_EMPTY:
        throw SftpError{ FX_FAILURE, "Directory not empty" };
    case ERROR_DISK_FULL: case ERROR_HANDLE_DISK_FULL:
        throw SftpError{ FX_FAILURE, "Disk full" };
    default:
        throw SftpError{ FX_FAILURE, "Failure (Windows error " + std::to_string(e) + ")" };
    }
}

std::string toUtf8(std::wstring_view s) {
    const int n = WideCharToMultiByte(CP_UTF8, 0, s.data(), int(s.size()), nullptr, 0, nullptr, nullptr);
    std::string out(size_t(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, s.data(), int(s.size()), out.data(), n, nullptr, nullptr);
    return out;
}

std::wstring toWide(std::string_view s) {
    if (s.empty()) return {};
    const int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.data(), int(s.size()), nullptr, 0);
    if (n <= 0) throw SftpError{ FX_NO_SUCH_FILE, "Invalid file name" };
    std::wstring out(size_t(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), int(s.size()), out.data(), n);
    return out;
}

Vfs::Vfs(const std::wstring& path, bool isFile) : isFile_(isFile) {
    if (path.starts_with(L"\\\\?\\")) root_ = path;
    else if (path.starts_with(L"\\\\")) root_ = L"\\\\?\\UNC" + path.substr(1);
    else root_ = L"\\\\?\\" + path;
    while (root_.ends_with(L'\\')) root_.pop_back();
    if (isFile) name_ = root_.substr(root_.rfind(L'\\') + 1);
}

std::vector<std::string> Vfs::split(std::string_view path) {
    std::vector<std::string> parts;
    while (!path.empty()) {
        const size_t c = path.find('/');
        const auto part = path.substr(0, c);
        if (part == "..") {
            if (!parts.empty()) parts.pop_back();
        } else if (!part.empty() && part != ".") {
            parts.emplace_back(part);
        }
        if (c == path.npos) break;
        path.remove_prefix(c + 1);
    }
    return parts;
}

std::string Vfs::join(const std::vector<std::string>& parts) {
    std::string s;
    for (auto& p : parts) s += "/" + p;
    return s.empty() ? "/" : s;
}

Target Vfs::resolve(std::string_view path) const {
    const auto parts = split(path);
    Target t;
    t.virt = join(parts);
    t.isRoot = parts.empty();

    if (isFile_) {
        if (t.isRoot) return t;
        const std::wstring name = toWide(parts[0]);
        if (parts.size() != 1 || CompareStringOrdinal(name.c_str(), int(name.size()), name_.c_str(), int(name_.size()), TRUE) != CSTR_EQUAL)
            throw SftpError{ FX_NO_SUCH_FILE, "No such file or directory" };
        t.real = root_;
        return t;
    }

    t.real = root_;
    if (t.isRoot) t.real += L'\\';
    for (auto& part : parts) {
        const std::wstring name = toWide(part);
        for (const wchar_t c : name)
            if (c < 32 || wcschr(L"\\:*?\"<>|", c)) throw SftpError{ FX_NO_SUCH_FILE, "Invalid file name" };
        if (name.back() == L'.' || name.back() == L' ') throw SftpError{ FX_NO_SUCH_FILE, "Invalid file name" };
        t.real += L'\\' + name;

        const DWORD attr = GetFileAttributesW(t.real.c_str());
        if (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_REPARSE_POINT)) {
            WIN32_FIND_DATAW fd;
            const HANDLE h = FindFirstFileW(t.real.c_str(), &fd);
            if (h == INVALID_HANDLE_VALUE) throwWin32();
            FindClose(h);
            if (isLink(fd)) throw SftpError{ FX_PERMISSION_DENIED, "Links are not followed" };
        }
    }
    return t;
}
