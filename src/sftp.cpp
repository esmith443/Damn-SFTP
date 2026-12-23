#include "sftp.h"
#include <winioctl.h>
#include <algorithm>
#include <format>

namespace {
enum : uint8_t {
    FXP_INIT = 1, FXP_VERSION = 2, FXP_OPEN = 3, FXP_CLOSE = 4, FXP_READ = 5, FXP_WRITE = 6, FXP_LSTAT = 7,
    FXP_FSTAT = 8, FXP_SETSTAT = 9, FXP_FSETSTAT = 10, FXP_OPENDIR = 11, FXP_READDIR = 12, FXP_REMOVE = 13,
    FXP_MKDIR = 14, FXP_RMDIR = 15, FXP_REALPATH = 16, FXP_STAT = 17, FXP_RENAME = 18,
    FXP_STATUS = 101, FXP_HANDLE = 102, FXP_DATA = 103, FXP_NAME = 104, FXP_ATTRS = 105, FXP_EXTENDED = 200, FXP_EXTENDED_REPLY = 201,
};
enum : uint32_t { OPEN_READ = 1, OPEN_WRITE = 2, OPEN_APPEND = 4, OPEN_CREAT = 8, OPEN_TRUNC = 16, OPEN_EXCL = 32 };
enum : uint32_t { ATTR_SIZE = 1, ATTR_UIDGID = 2, ATTR_PERMISSIONS = 4, ATTR_TIMES = 8 };

constexpr uint64_t kUnixEpoch = 116444736000000000ull;
constexpr DWORD kShareAll = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
constexpr size_t kMaxHandles = 256;
constexpr DWORD kReadAhead = 1024 * 1024;
constexpr uint64_t kSparseAbove = 4 * 1024 * 1024;
constexpr std::string_view kPartSuffix = ".dfsc-part";

bool isPart(std::string_view path) { return path.ends_with(kPartSuffix); }

void setSparse(HANDLE h, bool on) {
    FILE_SET_SPARSE_BUFFER b{ BOOLEAN(on) };
    DWORD n = 0;
    DeviceIoControl(h, FSCTL_SET_SPARSE, &b, sizeof b, nullptr, 0, &n, nullptr);
}

uint32_t toUnix(FILETIME ft) {
    const uint64_t t = uint64_t(ft.dwHighDateTime) << 32 | ft.dwLowDateTime;
    return t < kUnixEpoch ? 0 : uint32_t(std::min((t - kUnixEpoch) / 10000000, uint64_t(UINT32_MAX)));
}

FILETIME fromUnix(uint32_t t) {
    const uint64_t v = uint64_t(t) * 10000000 + kUnixEpoch;
    return { DWORD(v), DWORD(v >> 32) };
}

uint64_t join64(DWORD hi, DWORD lo) { return uint64_t(hi) << 32 | lo; }

OVERLAPPED at(uint64_t offset) {
    OVERLAPPED o{};
    o.Offset = DWORD(offset);
    o.OffsetHigh = DWORD(offset >> 32);
    return o;
}

Bytes status(uint32_t id, uint32_t code, std::string_view text = "Success") {
    return Writer(FXP_STATUS).u32(id).u32(code).str(text).str("").b;
}

std::wstring sizeText(uint64_t n) {
    if (n < 1024) return std::format(L"{} bytes", n);
    double v = double(n);
    const wchar_t* unit = L"";
    for (const wchar_t* u : { L"KB", L"MB", L"GB", L"TB" }) {
        v /= 1024;
        unit = u;
        if (v < 1024) break;
    }
    return std::format(L"{:.1f} {}", v, unit);
}

struct ScopedFile {
    HANDLE h;
    ~ScopedFile() { if (h != INVALID_HANDLE_VALUE) CloseHandle(h); }
};
}

Bytes Sftp::handle(View request) {
    Reader r(request);
    const uint8_t type = r.u8();
    if (type == FXP_INIT)
        return Writer(FXP_VERSION).u32(3).str("posix-rename@openssh.com").str("1").str("limits@openssh.com").str("1").b;
    const uint32_t id = r.u32();
    try {
        return dispatch(type, id, r);
    } catch (const SftpError& e) {
        return status(id, e.code, e.message);
    }
}

Bytes Sftp::dispatch(uint8_t type, uint32_t id, Reader& r) {
    switch (type) {
    case FXP_OPEN: return open(id, r);
    case FXP_READ: return read(id, r);
    case FXP_WRITE: return write(id, r);
    case FXP_OPENDIR: return openDir(id, r);
    case FXP_READDIR: return readDir(id, find(r.str(), true));
    case FXP_STAT: case FXP_LSTAT: return stat(id, r.str());
    case FXP_FSTAT: return fstat(id, find(r.str(), false));
    case FXP_RENAME: return rename(id, r, false);

    case FXP_CLOSE: {
        const auto key = r.str();
        Handle* h = nullptr;
        try { h = &find(key, false); } catch (const SftpError&) { h = &find(key, true); }
        close(*h);
        handles_.erase(Reader(reinterpret_cast<const uint8_t*>(key.data()), key.size()).u32());
        return status(id, FX_OK);
    }
    case FXP_REALPATH: {
        const std::string p = Vfs::join(Vfs::split(r.str()));
        return Writer(FXP_NAME).u32(id).u32(1).str(p).str(p).u32(0).b;
    }
    case FXP_SETSTAT: {
        requireWrite();
        const Target t = vfs_.resolve(r.str());
        Reader look = r;
        const uint32_t flags = look.u32();
        ScopedFile f{ CreateFileW(t.real.c_str(), FILE_WRITE_ATTRIBUTES | ((flags & ATTR_SIZE) ? FILE_WRITE_DATA : 0),
                                  kShareAll, nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr) };
        if (f.h == INVALID_HANDLE_VALUE) throwWin32();
        if ((flags & ATTR_TIMES) && isPart(t.virt) && (GetFileAttributesW(t.real.c_str()) & FILE_ATTRIBUTE_SPARSE_FILE)) setSparse(f.h, false);
        return setStat(id, f.h, r);
    }
    case FXP_FSETSTAT: {
        requireWrite();
        Handle& f = find(r.str(), false);
        Reader look = r;
        if ((look.u32() & ATTR_SIZE) && isPart(f.virt) && look.u64() >= kSparseAbove) setSparse(f.h, true);
        return setStat(id, f.h, r);
    }
    case FXP_REMOVE: {
        requireWrite();
        const Target t = vfs_.resolve(r.str());
        if (!DeleteFileW(t.real.c_str())) throwWin32();
        if (!isPart(t.virt)) log_(L"Deleted " + toWide(t.virt));
        return status(id, FX_OK);
    }
    case FXP_MKDIR: {
        requireWrite();
        const Target t = vfs_.resolve(r.str());
        if (!CreateDirectoryW(t.real.c_str(), nullptr)) throwWin32();
        log_(L"Created folder " + toWide(t.virt));
        return status(id, FX_OK);
    }
    case FXP_RMDIR: {
        requireWrite();
        const Target t = vfs_.resolve(r.str());
        if (t.isRoot) throw SftpError{ FX_PERMISSION_DENIED, "Permission denied" };
        if (!RemoveDirectoryW(t.real.c_str())) throwWin32();
        log_(L"Deleted folder " + toWide(t.virt));
        return status(id, FX_OK);
    }
    case FXP_EXTENDED: {
        const auto name = r.str();
        if (name == "posix-rename@openssh.com") return rename(id, r, true);
        if (name == "limits@openssh.com")
            return Writer(FXP_EXTENDED_REPLY).u32(id).u64(kMaxPacket).u64(kMaxPacket - 1024).u64(kMaxPacket - 1024).u64(kMaxHandles).b;
        break;
    }
    }
    return status(id, FX_UNSUPPORTED, "Operation not supported");
}

void Sftp::requireWrite() const {
    if (!allowWrite_) throw SftpError{ FX_PERMISSION_DENIED, "This share is read-only" };
}

Sftp::Handle& Sftp::find(std::string_view key, bool wantDir) {
    if (key.size() == 4) {
        const auto it = handles_.find(Reader(reinterpret_cast<const uint8_t*>(key.data()), 4).u32());
        if (it != handles_.end() && it->second.isDir == wantDir) return it->second;
    }
    throw SftpError{ FX_FAILURE, "Invalid handle" };
}

Bytes Sftp::addHandle(uint32_t id, Handle h) {
    const uint32_t n = nextHandle_++;
    handles_.emplace(n, std::move(h));
    return Writer(FXP_HANDLE).u32(id).u32(4).u32(n).b;
}

void Sftp::close(Handle& f) {
    if (f.isDir) {
        if (f.h != INVALID_HANDLE_VALUE) FindClose(f.h);
    } else {
        CloseHandle(f.h);
        if (f.sent) log_(std::format(L"Sent {} of {}", sizeText(f.sent), toWide(f.virt)));
        if (f.received && !isPart(f.virt)) log_(std::format(L"Received {} into {}", sizeText(f.received), toWide(f.virt)));
    }
    f.h = INVALID_HANDLE_VALUE;
}

void Sftp::closeAll() {
    for (auto& [n, h] : handles_) close(h);
    handles_.clear();
}

Bytes Sftp::open(uint32_t id, Reader& r) {
    if (handles_.size() >= kMaxHandles) throw SftpError{ FX_FAILURE, "Too many open files" };
    const Target t = vfs_.resolve(r.str());
    const uint32_t flags = r.u32();
    if (flags & (OPEN_WRITE | OPEN_APPEND | OPEN_CREAT | OPEN_TRUNC)) requireWrite();
    if (t.isRoot) throw SftpError{ FX_FAILURE, "Is a directory" };

    const bool writing = flags & (OPEN_WRITE | OPEN_APPEND);
    DWORD access = 0;
    if (flags & OPEN_READ) access |= GENERIC_READ;
    if (writing) access |= GENERIC_WRITE;
    if (!access) throw SftpError{ FX_BAD_MESSAGE, "Invalid open mode" };

    DWORD how = OPEN_EXISTING;
    if (flags & OPEN_CREAT)
        how = (flags & OPEN_EXCL) ? CREATE_NEW : (flags & OPEN_TRUNC) && writing ? CREATE_ALWAYS : OPEN_ALWAYS;
    else if ((flags & OPEN_TRUNC) && writing)
        how = TRUNCATE_EXISTING;

    Handle f;
    f.h = CreateFileW(t.real.c_str(), access, kShareAll, nullptr, how,
                      FILE_ATTRIBUTE_NORMAL | (writing ? 0 : FILE_FLAG_SEQUENTIAL_SCAN), nullptr);
    if (f.h == INVALID_HANDLE_VALUE) throwWin32();
    f.append = flags & OPEN_APPEND;
    f.readAhead = !writing;
    f.virt = t.virt;
    if (!writing || !isPart(t.virt)) log_((writing ? L"Upload started: " : L"Download started: ") + toWide(t.virt));
    return addHandle(id, std::move(f));
}

DWORD Sftp::readFile(Handle& f, uint64_t offset, uint8_t* dst, DWORD want) {
    const auto fromDisk = [&](uint64_t pos, uint8_t* p, DWORD n) {
        OVERLAPPED o = at(pos);
        DWORD got = 0;
        if (!ReadFile(f.h, p, n, &got, &o) && GetLastError() != ERROR_HANDLE_EOF) throwWin32();
        return got;
    };
    const auto cached = [&] {
        return offset >= f.aheadAt && offset - f.aheadAt < f.ahead.size() && f.ahead.size() - (offset - f.aheadAt) >= want;
    };
    const bool sequential = offset == f.nextRead;
    f.nextRead = offset + want;
    if (!f.readAhead || want >= kReadAhead / 8 || (!cached() && !sequential)) return fromDisk(offset, dst, want);
    if (!cached()) {
        f.aheadAt = UINT64_MAX;
        f.ahead.resize(kReadAhead);
        const DWORD got = fromDisk(offset, f.ahead.data(), kReadAhead);
        f.aheadAt = offset;
        if (got < want) {
            memcpy(dst, f.ahead.data(), got);
            f.ahead.clear();
            return got;
        }
        f.ahead.resize(got);
    }
    memcpy(dst, f.ahead.data() + (offset - f.aheadAt), want);
    return want;
}

Bytes Sftp::read(uint32_t id, Reader& r) {
    Handle& f = find(r.str(), false);
    const uint64_t offset = r.u64();
    const DWORD want = std::min(r.u32(), uint32_t(kMaxPacket - 1024));

    Writer w(FXP_DATA);
    w.u32(id).u32(0);
    const size_t head = w.b.size();
    w.b.resize(head + want);
    const DWORD got = readFile(f, offset, w.b.data() + head, want);
    if (!got && want) return status(id, FX_EOF, "End of file");
    w.b.resize(head + got);
    for (int i = 0; i < 4; ++i) w.b[head - 4 + i] = uint8_t(got >> (24 - 8 * i));
    f.sent += got;
    client_.sent += got;
    total_.sent += got;
    return std::move(w.b);
}

Bytes Sftp::write(uint32_t id, Reader& r) {
    Handle& f = find(r.str(), false);
    const uint64_t offset = r.u64();
    const auto data = r.str();
    OVERLAPPED o = at(f.append ? UINT64_MAX : offset);
    DWORD done = 0;
    if (!WriteFile(f.h, data.data(), DWORD(data.size()), &done, &o)) throwWin32();
    if (done != data.size()) throw SftpError{ FX_FAILURE, "Incomplete write" };
    f.received += done;
    client_.received += done;
    total_.received += done;
    return status(id, FX_OK);
}

void Sftp::attrs(Writer& w, DWORD attributes, uint64_t size, FILETIME access, FILETIME write) const {
    const bool dir = attributes & FILE_ATTRIBUTE_DIRECTORY;
    uint32_t mode = dir ? 0040755 : 0100644;
    const bool fixed = dir ? vfs_.singleFile() : (attributes & FILE_ATTRIBUTE_READONLY) != 0;
    if (!allowWrite_ || fixed) mode &= ~0222u;
    w.u32(ATTR_SIZE | ATTR_UIDGID | ATTR_PERMISSIONS | ATTR_TIMES);
    w.u64(size).u32(0).u32(0).u32(mode).u32(toUnix(access)).u32(toUnix(write));
}

Bytes Sftp::stat(uint32_t id, std::string_view path) {
    const Target t = vfs_.resolve(path);
    Writer w(FXP_ATTRS);
    w.u32(id);
    WIN32_FILE_ATTRIBUTE_DATA a{};
    if (t.real.empty()) {
        if (!GetFileAttributesExW(vfs_.filePath().c_str(), GetFileExInfoStandard, &a)) throwWin32();
        attrs(w, FILE_ATTRIBUTE_DIRECTORY, 0, a.ftLastAccessTime, a.ftLastWriteTime);
        return std::move(w.b);
    }
    if (!GetFileAttributesExW(t.real.c_str(), GetFileExInfoStandard, &a)) throwWin32();
    attrs(w, a.dwFileAttributes, join64(a.nFileSizeHigh, a.nFileSizeLow), a.ftLastAccessTime, a.ftLastWriteTime);
    return std::move(w.b);
}

Bytes Sftp::fstat(uint32_t id, Handle& f) {
    BY_HANDLE_FILE_INFORMATION a;
    if (!GetFileInformationByHandle(f.h, &a)) throwWin32();
    Writer w(FXP_ATTRS);
    w.u32(id);
    attrs(w, a.dwFileAttributes, join64(a.nFileSizeHigh, a.nFileSizeLow), a.ftLastAccessTime, a.ftLastWriteTime);
    return std::move(w.b);
}

Bytes Sftp::setStat(uint32_t id, HANDLE h, Reader& r) {
    const uint32_t flags = r.u32();
    if (flags & ATTR_SIZE) {
        FILE_END_OF_FILE_INFO eof;
        eof.EndOfFile.QuadPart = LONGLONG(r.u64());
        if (!SetFileInformationByHandle(h, FileEndOfFileInfo, &eof, sizeof eof)) throwWin32();
    }
    if (flags & ATTR_UIDGID) r.skip(8);
    if (flags & ATTR_PERMISSIONS) r.skip(4);
    if (flags & ATTR_TIMES) {
        const FILETIME access = fromUnix(r.u32()), write = fromUnix(r.u32());
        if (!SetFileTime(h, nullptr, &access, &write)) throwWin32();
    }
    return status(id, FX_OK);
}

Bytes Sftp::openDir(uint32_t id, Reader& r) {
    if (handles_.size() >= kMaxHandles) throw SftpError{ FX_FAILURE, "Too many open files" };
    const Target t = vfs_.resolve(r.str());
    Handle d;
    d.isDir = true;
    d.virt = t.virt;
    d.pending.resize(1);
    if (vfs_.singleFile()) {
        if (!t.isRoot) throw SftpError{ FX_FAILURE, "Not a directory" };
        const HANDLE h = FindFirstFileW(vfs_.filePath().c_str(), &d.pending[0]);
        if (h == INVALID_HANDLE_VALUE) throwWin32();
        FindClose(h);
    } else {
        const std::wstring pattern = t.real + (t.isRoot ? L"*" : L"\\*");
        d.h = FindFirstFileExW(pattern.c_str(), FindExInfoBasic, &d.pending[0], FindExSearchNameMatch, nullptr,
                               FIND_FIRST_EX_LARGE_FETCH);
        if (d.h == INVALID_HANDLE_VALUE) {
            if (GetLastError() != ERROR_FILE_NOT_FOUND) throwWin32();
            d.pending.clear();
        }
    }
    return addHandle(id, std::move(d));
}

Bytes Sftp::readDir(uint32_t id, Handle& d) {
    Writer names;
    uint32_t count = 0;
    while (!d.finished && count < 128) {
        WIN32_FIND_DATAW fd;
        if (!d.pending.empty()) {
            fd = d.pending.back();
            d.pending.pop_back();
        } else if (d.h == INVALID_HANDLE_VALUE || !FindNextFileW(d.h, &fd)) {
            d.finished = true;
            break;
        }
        if (isLink(fd)) continue;

        const std::string name = toUtf8(fd.cFileName);
        const uint64_t size = join64(fd.nFileSizeHigh, fd.nFileSizeLow);
        const bool dir = fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY;
        SYSTEMTIME st{};
        FileTimeToSystemTime(&fd.ftLastWriteTime, &st);
        static constexpr const char* kMonths[] = { "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };
        const std::string longName = std::format("{}{} 1 owner group {:>12} {} {:>2}  {} {}", dir ? 'd' : '-',
            dir ? (allowWrite_ ? "rwxr-xr-x" : "r-xr-xr-x") : (allowWrite_ ? "rw-r--r--" : "r--r--r--"),
            size, kMonths[(st.wMonth + 11) % 12], st.wDay, st.wYear, name);
        names.str(name).str(longName);
        attrs(names, fd.dwFileAttributes, size, fd.ftLastAccessTime, fd.ftLastWriteTime);
        ++count;
    }
    if (!count) return status(id, FX_EOF, "End of directory");
    return Writer(FXP_NAME).u32(id).u32(count).raw(names.b.data(), names.b.size()).b;
}

Bytes Sftp::rename(uint32_t id, Reader& r, bool replace) {
    requireWrite();
    const Target from = vfs_.resolve(r.str()), to = vfs_.resolve(r.str());
    if (from.isRoot || to.isRoot) throw SftpError{ FX_PERMISSION_DENIED, "Permission denied" };
    if (!MoveFileExW(from.real.c_str(), to.real.c_str(), replace ? MOVEFILE_REPLACE_EXISTING : 0)) throwWin32();
    if (from.virt == to.virt + std::string(kPartSuffix)) log_(L"Received " + toWide(to.virt));
    else log_(std::format(L"Renamed {} to {}", toWide(from.virt), toWide(to.virt)));
    return status(id, FX_OK);
}
