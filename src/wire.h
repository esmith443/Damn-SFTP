#pragma once
#include <cstdint>
#include <cstring>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

using Bytes = std::vector<uint8_t>;
using View = std::span<const uint8_t>;

struct Writer {
    Bytes b;
    Writer() = default;
    explicit Writer(uint8_t type) { u8(type); }

    Writer& u8(uint8_t v) { b.push_back(v); return *this; }
    Writer& u32(uint32_t v) {
        const uint8_t t[4] = { uint8_t(v >> 24), uint8_t(v >> 16), uint8_t(v >> 8), uint8_t(v) };
        return raw(t, 4);
    }
    Writer& u64(uint64_t v) { return u32(uint32_t(v >> 32)).u32(uint32_t(v)); }
    Writer& raw(const void* p, size_t n) {
        auto c = static_cast<const uint8_t*>(p);
        b.insert(b.end(), c, c + n);
        return *this;
    }
    Writer& str(const void* p, size_t n) { return u32(uint32_t(n)).raw(p, n); }
    Writer& str(std::string_view s) { return str(s.data(), s.size()); }
    Writer& str(const Bytes& s) { return str(s.data(), s.size()); }
    Writer& mpint(const uint8_t* p, size_t n) {
        while (n && *p == 0) { ++p; --n; }
        const bool pad = n && (*p & 0x80);
        u32(uint32_t(n + pad));
        if (pad) u8(0);
        return raw(p, n);
    }
};

struct Reader {
    const uint8_t* p;
    const uint8_t* e;
    Reader(const uint8_t* d, size_t n) : p(d), e(d + n) {}
    explicit Reader(View b) : Reader(b.data(), b.size()) {}

    size_t left() const { return size_t(e - p); }
    void need(size_t n) const { if (left() < n) throw std::runtime_error("malformed message"); }
    uint8_t u8() { need(1); return *p++; }
    uint32_t u32() {
        need(4);
        const uint32_t v = uint32_t(p[0]) << 24 | uint32_t(p[1]) << 16 | uint32_t(p[2]) << 8 | p[3];
        p += 4;
        return v;
    }
    uint64_t u64() { const uint64_t h = u32(); return h << 32 | u32(); }
    void skip(size_t n) { need(n); p += n; }
    std::string_view str() {
        const uint32_t n = u32();
        need(n);
        std::string_view s(reinterpret_cast<const char*>(p), n);
        p += n;
        return s;
    }
};
