#pragma once
#include <windows.h>
#include <cstdint>
#include <format>
#include <string>
#include <string_view>

inline std::string toUtf8(std::wstring_view s) {
    const int n = WideCharToMultiByte(CP_UTF8, 0, s.data(), int(s.size()), nullptr, 0, nullptr, nullptr);
    std::string out(size_t(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, s.data(), int(s.size()), out.data(), n, nullptr, nullptr);
    return out;
}

inline std::wstring toWide(std::string_view s) {
    if (s.empty()) return {};
    UINT page = CP_UTF8;
    DWORD flags = MB_ERR_INVALID_CHARS;
    int n = MultiByteToWideChar(page, flags, s.data(), int(s.size()), nullptr, 0);
    if (n <= 0) {
        page = 1252;
        flags = 0;
        n = MultiByteToWideChar(page, flags, s.data(), int(s.size()), nullptr, 0);
    }
    std::wstring out(size_t(n), L'\0');
    MultiByteToWideChar(page, flags, s.data(), int(s.size()), out.data(), n);
    return out;
}

inline std::wstring sizeText(uint64_t n) {
    if (n < 1024) return std::format(L"{} B", n);
    double v = double(n);
    const wchar_t* unit = L"";
    for (const wchar_t* u : { L"KB", L"MB", L"GB", L"TB" }) {
        v /= 1024;
        unit = u;
        if (v < 1000) break;
    }
    return std::format(L"{:.{}f} {}", v, v < 10 ? 2 : 1, unit);
}

inline std::wstring speedText(double mbps) {
    if (mbps >= 1000) return std::format(L"{:.2f} Gbps", mbps / 1000);
    return std::format(L"{:.{}f} Mbps", mbps, mbps < 10 && mbps > 0 ? 1 : 0);
}
