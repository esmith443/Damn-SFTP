#include "downloader.h"
#include "text.h"
#include <winioctl.h>
#include <algorithm>
#include <unordered_map>

namespace {
constexpr uint32_t kBlock = 240 * 1024;
constexpr uint64_t kPipeline = 8 * 1024 * 1024;
constexpr size_t kMaxRequests = 256, kMaxOpenFiles = 128;
constexpr uint64_t kShareAbove = 4 * 1024 * 1024;
constexpr int kMaxDepth = 100, kReconnects = 5;
constexpr wchar_t kPartSuffix[] = L".dfsc-part";
constexpr uint64_t kUnixEpoch = 116444736000000000ull;

FILETIME fromUnix(uint32_t t) {
    const uint64_t v = uint64_t(t) * 10000000 + kUnixEpoch;
    return { DWORD(v), DWORD(v >> 32) };
}

std::wstring upper(std::wstring s) {
    CharUpperBuffW(s.data(), DWORD(s.size()));
    return s;
}

std::wstring safeName(const std::string& name) {
    std::wstring s = toWide(name);
    for (wchar_t& c : s)
        if (c < 32 || wcschr(L"\\/:*?\"<>|", c)) c = L'_';
    while (!s.empty() && (s.back() == L'.' || s.back() == L' ')) s.back() = L'_';
    if (s.empty()) s = L"_";
    const std::wstring stem = upper(s.substr(0, s.find(L'.')));
    static const wchar_t* const reserved[] = { L"CON", L"PRN", L"AUX", L"NUL", L"CONIN$", L"CONOUT$" };
    const bool device = std::any_of(std::begin(reserved), std::end(reserved), [&](const wchar_t* r) { return stem == r; }) ||
                        (stem.size() == 4 && (stem.starts_with(L"COM") || stem.starts_with(L"LPT")));
    if (device) s = L"_" + s;
    if (s.size() > 240) s.resize(240);
    return s;
}

std::wstring windowsError(DWORD e = GetLastError()) {
    switch (e) {
    case ERROR_DISK_FULL: case ERROR_HANDLE_DISK_FULL: return L"the disk is full";
    case ERROR_ACCESS_DENIED: return L"Windows denied access to the local file";
    case ERROR_FILE_TOO_LARGE: return L"the file is too large for this disk's file system";
    default: return std::format(L"could not write the local file (Windows error {})", e);
    }
}

std::wstring statusReason(Reader r) {
    const uint32_t code = r.u32();
    if (code == 2) return L"no such file on the server";
    if (code == 3) return L"the server denied access";
    const std::wstring text = r.left() >= 4 ? toWide(r.str()) : L"";
    return text.empty() ? std::format(L"server error {}", code) : text;
}

struct LocalError { std::wstring reason; };
}

Downloader::Job::~Job() {
    if (file == INVALID_HANDLE_VALUE) return;
    CloseHandle(file);
    DeleteFileW(part.c_str());
}

class Downloader::Worker {
public:
    Worker(Downloader& owner, Connection& c) : d_(owner), c_(c), block_(std::min(kBlock, c.maxRead())),
        maxFiles_(std::min<size_t>(kMaxOpenFiles, std::max<size_t>(c.maxHandles() * 3 / 4, 1))) {}

    void run() {
        while (!d_.cancel_) {
            fill();
            if (requests_.empty()) {
                std::unique_lock lock(d_.mutex_);
                if (!d_.openTasks_ || d_.cancel_) return;
                if (!workAvailable()) d_.changed_.wait(lock);
                continue;
            }
            handle(c_.receive());
        }
    }

    void giveBack() {
        std::lock_guard lock(d_.mutex_);
        for (auto& [id, q] : requests_) {
            if (q.kind == Kind::Read) q.open->job->retry.push_back(q.range);
            if (q.kind == Kind::OpenFolder) d_.folders_.push_front(q.folder->folder);
            if (q.kind == Kind::Stat) d_.links_.push_front(*q.link);
        }
        for (auto& f : reading_) d_.folders_.push_front(f->folder);
        for (auto& o : files_)
            if (!o->job->closed && std::find(d_.active_.begin(), d_.active_.end(), o->job) == d_.active_.end())
                d_.active_.push_back(o->job);
        d_.changed_.notify_all();
    }

private:
    struct OpenFile { JobPtr job; std::string handle; bool ready = false; int reads = 0; uint64_t reserved = 0; };
    struct OpenFolder { Folder folder; std::string handle; std::vector<RemoteFile> entries; int reads = 0; bool end = false; std::wstring error; };
    enum class Kind { OpenFile, Read, Close, OpenFolder, ReadFolder, Stat };
    struct Request {
        Kind kind;
        std::shared_ptr<OpenFile> open;
        Range range{};
        std::shared_ptr<OpenFolder> folder;
        std::shared_ptr<Link> link;
    };

    bool workAvailable() const {
        return !d_.folders_.empty() || !d_.links_.empty() || !d_.waiting_.empty() ||
               std::any_of(d_.active_.begin(), d_.active_.end(), [](const JobPtr& j) { return j->hasWork(); });
    }

    void fill() {
        while (requests_.size() < kMaxRequests && inFlight_ < kPipeline)
            if (!readMore() && !takeWork()) break;
    }

    bool readMore() {
        for (size_t i = 0; i < files_.size();) {
            const auto open = files_[i];
            if (!open->ready) { ++i; continue; }
            Range range{};
            {
                std::lock_guard lock(d_.mutex_);
                Job& j = *open->job;
                if (!j.closed && !j.retry.empty()) {
                    range = j.retry.back();
                    j.retry.pop_back();
                } else if (!j.closed && j.next < j.size) {
                    range = { j.next, uint32_t(std::min<uint64_t>(block_, j.size - j.next)) };
                    j.next += range.length;
                }
            }
            if (range.length) {
                read(open, range);
                return true;
            }
            if (open->reads) { ++i; continue; }
            requests_[c_.request(FXP_CLOSE, Writer().str(open->handle).b)] = { Kind::Close };
            files_.erase(files_.begin() + ptrdiff_t(i));
        }
        return false;
    }

    void read(const std::shared_ptr<OpenFile>& open, Range range) {
        const uint32_t id = c_.request(FXP_READ, Writer().str(open->handle).u64(range.offset).u32(range.length).b);
        requests_[id] = { Kind::Read, open, range };
        inFlight_ += range.length;
        ++open->reads;
    }

    bool takeWork() {
        std::lock_guard lock(d_.mutex_);
        if (!d_.folders_.empty() && reading_.size() < 8) {
            auto f = std::make_shared<OpenFolder>();
            f->folder = std::move(d_.folders_.front());
            d_.folders_.pop_front();
            requests_[c_.request(FXP_OPENDIR, Writer().str(f->folder.remote).b)] = { Kind::OpenFolder, nullptr, {}, f };
            return true;
        }
        if (!d_.links_.empty()) {
            auto l = std::make_shared<Link>(std::move(d_.links_.front()));
            d_.links_.pop_front();
            requests_[c_.request(FXP_STAT, Writer().str(l->remote).b)] = { Kind::Stat, nullptr, {}, nullptr, l };
            return true;
        }
        if (files_.size() >= maxFiles_) return false;

        JobPtr job;
        if (!d_.waiting_.empty()) {
            job = d_.waiting_.front();
            d_.waiting_.pop_front();
            d_.active_.push_back(job);
            if (job->size >= kShareAbove) d_.changed_.notify_all();
        } else {
            std::erase_if(d_.active_, [](const JobPtr& j) { return !j->hasWork(); });
            for (const auto& j : d_.active_) {
                const bool mine = std::any_of(files_.begin(), files_.end(), [&](const auto& o) { return o->job == j; });
                if (!mine && (j->size >= kShareAbove || !j->retry.empty())) { job = j; break; }
            }
            if (!job) return false;
        }
        auto open = std::make_shared<OpenFile>();
        open->job = job;
        open->reserved = std::min<uint64_t>(job->size - job->done, kPipeline);
        inFlight_ += open->reserved;
        files_.push_back(open);
        requests_[c_.request(FXP_OPEN, Writer().str(job->remote).u32(1).u32(0).b)] = { Kind::OpenFile, open };
        return true;
    }

    void handle(Connection::Reply r) {
        const auto it = requests_.find(r.id);
        if (it == requests_.end()) throw std::runtime_error("the server answered something we never asked");
        const Request q = it->second;
        switch (q.kind) {
        case Kind::Close: break;
        case Kind::Read: onData(q, r); break;
        case Kind::OpenFile: {
            inFlight_ -= q.open->reserved;
            q.open->reserved = 0;
            if (r.type == FXP_HANDLE) {
                q.open->handle = r.body.str();
                q.open->ready = true;
                try { d_.createLocal(*q.open->job); }
                catch (const LocalError& e) { d_.fail(q.open->job, e.reason); }
            } else {
                std::erase(files_, q.open);
                d_.fail(q.open->job, r.type == FXP_STATUS ? statusReason(r.body) : L"unexpected reply");
            }
            break;
        }
        case Kind::OpenFolder:
            if (r.type == FXP_HANDLE) {
                q.folder->handle = r.body.str();
                reading_.push_back(q.folder);
                for (int i = 0; i < 4; ++i) readFolder(q.folder);
            } else {
                d_.reportFailure(q.folder->folder.remote, r.type == FXP_STATUS ? statusReason(r.body) : L"unexpected reply");
                std::lock_guard lock(d_.mutex_);
                d_.taskDone();
            }
            break;
        case Kind::ReadFolder: onNames(q.folder, r); break;
        case Kind::Stat: {
            RemoteFile f = q.link->file;
            if (r.type == FXP_ATTRS) readAttributes(r.body, f);
            if (r.type == FXP_ATTRS && f.isRegular()) d_.addFile(q.link->remote, f, q.link->folder);
            else d_.log_(L"Skipped the link " + toWide(q.link->remote));
            std::lock_guard lock(d_.mutex_);
            d_.taskDone();
            break;
        }
        }
        requests_.erase(r.id);
    }

    void onData(const Request& q, Connection::Reply& r) {
        const JobPtr& job = q.open->job;
        uint32_t got = 0;
        std::wstring error;
        if (r.type == FXP_DATA) {
            const auto data = r.body.str();
            got = uint32_t(data.size());
            if (got == 0 || got > q.range.length) throw std::runtime_error("invalid data from the server");
            OVERLAPPED at{};
            at.Offset = DWORD(q.range.offset);
            at.OffsetHigh = DWORD(q.range.offset >> 32);
            DWORD written = 0;
            if (!WriteFile(job->file, data.data(), got, &written, &at) || written != got) error = windowsError();
            else d_.bytesDone += got;
        } else if (r.type == FXP_STATUS) {
            error = Reader(r.body).u32() == 1 ? L"the file changed on the server during the download" : statusReason(r.body);
        } else {
            throw std::runtime_error("unexpected reply");
        }
        inFlight_ -= q.range.length;
        --q.open->reads;
        if (!error.empty()) return d_.fail(job, error);

        bool all = false;
        {
            std::lock_guard lock(d_.mutex_);
            job->done += got;
            all = job->done == job->size && !job->closed;
            if (all) job->closed = true;
        }
        if (all) d_.completed(job);
        else if (got < q.range.length) read(q.open, { q.range.offset + got, q.range.length - got });
    }

    void readFolder(const std::shared_ptr<OpenFolder>& f) {
        requests_[c_.request(FXP_READDIR, Writer().str(f->handle).b)] = { Kind::ReadFolder, nullptr, {}, f };
        ++f->reads;
    }

    void onNames(const std::shared_ptr<OpenFolder>& f, Connection::Reply& r) {
        --f->reads;
        if (r.type == FXP_NAME) {
            for (uint32_t n = r.body.u32(); n; --n) {
                RemoteFile e;
                e.name = r.body.str();
                r.body.str();
                readAttributes(r.body, e);
                if (e.name != "." && e.name != "..") f->entries.push_back(std::move(e));
            }
            if (!f->end) readFolder(f);
        } else {
            f->end = true;
            if (r.type != FXP_STATUS) throw std::runtime_error("unexpected reply");
            if (Reader(r.body).u32() != 1) f->error = statusReason(r.body);
        }
        if (f->reads) return;

        if (!f->error.empty()) d_.reportFailure(f->folder.remote, f->error);
        for (const RemoteFile& e : f->entries) {
            const std::string path = joinRemote(f->folder.remote, e.name);
            if (e.isDir()) d_.addFolder(path, d_.claimName(f->folder.local, e.name), f->folder.depth + 1);
            else if (e.isRegular()) d_.addFile(path, e, f->folder.local);
            else if (e.isLink()) {
                std::lock_guard lock(d_.mutex_);
                d_.links_.push_back({ path, e, f->folder.local });
                ++d_.openTasks_;
            }
        }
        std::erase(reading_, f);
        requests_[c_.request(FXP_CLOSE, Writer().str(f->handle).b)] = { Kind::Close };
        std::lock_guard lock(d_.mutex_);
        d_.taskDone();
        d_.changed_.notify_all();
    }

    Downloader& d_;
    Connection& c_;
    const uint32_t block_;
    const size_t maxFiles_;
    std::unordered_map<uint32_t, Request> requests_;
    std::vector<std::shared_ptr<OpenFile>> files_;
    std::vector<std::shared_ptr<OpenFolder>> reading_;
    uint64_t inFlight_ = 0;
};

void Downloader::start(const std::vector<Item>& items, const std::wstring& folder) {
    std::wstring base = folder;
    if (!base.starts_with(L"\\\\?\\")) base = base.starts_with(L"\\\\") ? L"\\\\?\\UNC" + base.substr(1) : L"\\\\?\\" + base;
    while (base.ends_with(L'\\')) base.pop_back();
    for (const Item& i : items) {
        if (i.file.isDir()) addFolder(i.path, claimName(base, i.file.name), 0);
        else addFile(i.path, i.file, base);
    }
    running_ = alive_ = wanted_;
    for (int i = 0; i < wanted_; ++i) threads_.emplace_back([this, i] { workerMain(i); --running_; });
}

void Downloader::cancel() {
    std::lock_guard lock(mutex_);
    cancel_ = true;
    for (Connection* c : connections_) c->abort();
    changed_.notify_all();
}

void Downloader::wait() {
    for (auto& t : threads_) t.join();
    threads_.clear();
    std::lock_guard lock(mutex_);
    waiting_.clear();
    active_.clear();
}

bool Downloader::complete() {
    std::lock_guard lock(mutex_);
    return openTasks_ == 0;
}

std::wstring Downloader::fatalError() {
    std::lock_guard lock(mutex_);
    return fatal_;
}

void Downloader::workerMain(int index) {
    if (index) {
        std::unique_lock lock(mutex_);
        changed_.wait_for(lock, std::chrono::milliseconds(index * 15), [&] { return cancel_.load() || !openTasks_; });
    }
    std::wstring reason;
    for (int failures = 0;;) {
        {
            std::lock_guard lock(mutex_);
            if (cancel_ || !openTasks_) break;
        }
        Connection connection;
        {
            std::lock_guard lock(mutex_);
            connections_.push_back(&connection);
        }
        bool fatal = false, opened = false;
        try {
            connection.open(account_);
            opened = true;
            ++connected;
            failures = 0;
            Worker worker(*this, connection);
            try { worker.run(); }
            catch (...) { worker.giveBack(); throw; }
        } catch (const LoginError& e) {
            fatal = true;
            reason = toWide(e.what());
        } catch (const std::exception& e) {
            reason = toWide(e.what());
        }
        if (opened) --connected;

        std::unique_lock lock(mutex_);
        std::erase(connections_, &connection);
        if (cancel_ || !openTasks_) break;
        if (fatal || ++failures > kReconnects) {
            if (--alive_ == 0) {
                fatal_ = reason;
                changed_.notify_all();
            }
            return;
        }
        changed_.wait_for(lock, std::chrono::milliseconds(250 << failures), [&] { return cancel_.load() || !openTasks_; });
    }
}

void Downloader::taskDone() {
    if (--openTasks_) return;
    changed_.notify_all();
    for (Connection* c : connections_) c->abort();
}

std::wstring Downloader::claimName(const std::wstring& folder, const std::string& name) {
    const std::wstring wanted = folder + L"\\" + safeName(name);
    std::lock_guard lock(namesMutex_);
    std::wstring path = wanted;
    const size_t dot = wanted.rfind(L'.'), slash = wanted.rfind(L'\\');
    for (int n = 2; !names_.insert(upper(path)).second; ++n) {
        const bool extension = dot != wanted.npos && dot > slash + 1;
        path = extension ? std::format(L"{} ({}){}", wanted.substr(0, dot), n, wanted.substr(dot)) : std::format(L"{} ({})", wanted, n);
    }
    return path;
}

void Downloader::addFolder(const std::string& remote, const std::wstring& local, int depth) {
    if (depth > kMaxDepth) return reportFailure(remote, L"folders are nested too deeply");
    if (!CreateDirectoryW(local.c_str(), nullptr)) {
        const DWORD error = GetLastError(), a = GetFileAttributesW(local.c_str());
        if (a == INVALID_FILE_ATTRIBUTES || !(a & FILE_ATTRIBUTE_DIRECTORY)) return reportFailure(remote, windowsError(error));
    }
    std::lock_guard lock(mutex_);
    folders_.push_back({ remote, local, depth });
    ++openTasks_;
    changed_.notify_all();
}

void Downloader::addFile(const std::string& remote, const RemoteFile& f, const std::wstring& folder) {
    auto job = std::make_shared<Job>();
    job->remote = remote;
    job->size = f.size;
    job->modified = f.modified;
    job->target = claimName(folder, f.name);
    ++filesTotal;
    bytesTotal += f.size;

    const FILETIME modified = fromUnix(f.modified);
    WIN32_FILE_ATTRIBUTE_DATA a;
    while (GetFileAttributesExW(job->target.c_str(), GetFileExInfoStandard, &a)) {
        const bool same = !(a.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) && f.modified &&
                          (uint64_t(a.nFileSizeHigh) << 32 | a.nFileSizeLow) == f.size &&
                          CompareFileTime(&a.ftLastWriteTime, &modified) == 0;
        if (same) {
            ++filesSkipped;
            ++filesDone;
            bytesSkipped += f.size;
            bytesDone += f.size;
            return;
        }
        job->target = claimName(folder, f.name);
    }    job->part = job->target + kPartSuffix;

    if (!f.size) {
        try {
            createLocal(*job);
            job->closed = true;
            completed(job);
        } catch (const LocalError& e) {
            job->closed = true;
            reportFailure(remote, e.reason);
        }
        return;
    }
    std::lock_guard lock(mutex_);
    waiting_.push_back(std::move(job));
    ++openTasks_;
    changed_.notify_all();
}

void Downloader::createLocal(Job& job) {
    std::lock_guard lock(job.createMutex);
    if (job.created) return;
    const HANDLE h = CreateFileW(job.part.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) throw LocalError{ windowsError() };
    job.file = h;
    job.created = true;
    if (job.size >= kShareAbove) {
        DWORD n = 0;
        DeviceIoControl(h, FSCTL_SET_SPARSE, nullptr, 0, nullptr, 0, &n, nullptr);
    }
}

void Downloader::completed(const JobPtr& job) {
    if (job->size >= kShareAbove) {
        FILE_SET_SPARSE_BUFFER off{ FALSE };
        DWORD n = 0;
        DeviceIoControl(job->file, FSCTL_SET_SPARSE, &off, sizeof off, nullptr, 0, &n, nullptr);
    }
    if (job->modified) {
        const FILETIME t = fromUnix(job->modified);
        SetFileTime(job->file, nullptr, nullptr, &t);
    }
    CloseHandle(job->file);
    job->file = INVALID_HANDLE_VALUE;
    if (MoveFileExW(job->part.c_str(), job->target.c_str(), 0)) {
        ++filesDone;
    } else {
        const std::wstring reason = windowsError();
        DeleteFileW(job->part.c_str());
        reportFailure(job->remote, reason);
    }
    if (!job->size) return;
    std::lock_guard lock(mutex_);
    taskDone();
}

void Downloader::fail(const JobPtr& job, const std::wstring& reason) {
    {
        std::lock_guard lock(mutex_);
        if (job->closed) return;
        job->closed = true;
        taskDone();
    }
    reportFailure(job->remote, reason);
}

void Downloader::reportFailure(const std::string& remote, const std::wstring& reason) {
    ++filesFailed;
    log_(L"Failed: " + toWide(remote) + L" \u2014 " + reason);
}
