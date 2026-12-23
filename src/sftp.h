#pragma once
#include "server.h"
#include <map>

class Sftp {
public:
    using LogFn = std::function<void(const std::wstring&)>;
    Sftp(const Vfs& vfs, bool allowWrite, Traffic& client, Traffic& total, LogFn log)
        : vfs_(vfs), allowWrite_(allowWrite), client_(client), total_(total), log_(std::move(log)) {}
    ~Sftp() { closeAll(); }
    Sftp(const Sftp&) = delete;
    Sftp& operator=(const Sftp&) = delete;

    Bytes handle(View request);
    void closeAll();

    static constexpr uint32_t kMaxPacket = 256 * 1024;

private:
    struct Handle {
        HANDLE h = INVALID_HANDLE_VALUE;
        bool isDir = false, append = false;
        bool readAhead = false;
        Bytes ahead;
        uint64_t aheadAt = 0, nextRead = 0;
        bool finished = false;
        std::vector<WIN32_FIND_DATAW> pending;
        std::string virt;
        uint64_t sent = 0, received = 0;
    };

    Bytes dispatch(uint8_t type, uint32_t id, Reader& r);
    Bytes open(uint32_t id, Reader& r);
    Bytes openDir(uint32_t id, Reader& r);
    Bytes readDir(uint32_t id, Handle& d);
    Bytes read(uint32_t id, Reader& r);
    static DWORD readFile(Handle& f, uint64_t offset, uint8_t* dst, DWORD want);
    Bytes write(uint32_t id, Reader& r);
    Bytes stat(uint32_t id, std::string_view path);
    Bytes fstat(uint32_t id, Handle& f);
    Bytes setStat(uint32_t id, HANDLE h, Reader& r);
    Bytes rename(uint32_t id, Reader& r, bool replace);

    void requireWrite() const;
    Handle& find(std::string_view id, bool wantDir);
    Bytes addHandle(uint32_t id, Handle h);
    void close(Handle& f);
    void attrs(Writer& w, DWORD attributes, uint64_t size, FILETIME access, FILETIME write) const;

    const Vfs& vfs_;
    bool allowWrite_;
    Traffic& client_;
    Traffic& total_;
    LogFn log_;
    std::map<uint32_t, Handle> handles_;
    uint32_t nextHandle_ = 1;
};
