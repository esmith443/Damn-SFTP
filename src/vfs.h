#pragma once
#include <windows.h>
#include <string>
#include <string_view>
#include <vector>

enum : uint32_t { FX_OK, FX_EOF, FX_NO_SUCH_FILE, FX_PERMISSION_DENIED, FX_FAILURE, FX_BAD_MESSAGE, FX_NO_CONNECTION, FX_CONNECTION_LOST, FX_UNSUPPORTED };

struct SftpError {
    uint32_t code;
    std::string message;
};
[[noreturn]] void throwWin32(DWORD error = GetLastError());

std::string toUtf8(std::wstring_view s);
std::wstring toWide(std::string_view s);

struct Target {
    std::string virt;
    std::wstring real;
    bool isRoot = false;
};

class Vfs {
public:
    Vfs(const std::wstring& path, bool isFile);

    static std::vector<std::string> split(std::string_view path);
    static std::string join(const std::vector<std::string>& parts);
    Target resolve(std::string_view path) const;

    bool singleFile() const { return isFile_; }
    const std::wstring& fileName() const { return name_; }
    const std::wstring& filePath() const { return root_; }

private:
    bool isFile_;
    std::wstring root_;
    std::wstring name_;
};

inline bool isLink(const WIN32_FIND_DATAW& fd) {
    return (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) && IsReparseTagNameSurrogate(fd.dwReserved0);
}
