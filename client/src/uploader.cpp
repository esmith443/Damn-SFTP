#include "uploader.h"
#include "text.h"
#include <algorithm>
#include <map>
#include <unordered_map>

namespace {
enum : uint32_t { OPEN_WRITE = 2, OPEN_CREATE = 8, OPEN_TRUNCATE = 16 };
enum : uint32_t { ATTR_SIZE = 1, ATTR_TIMES = 8 };
enum : uint32_t { STATUS_OK = 0, STATUS_EOF = 1, STATUS_NO_FILE = 2, STATUS_DENIED = 3, STATUS_FAILURE = 4 };

std::wstring readError(DWORD e = GetLastError()) {
    switch (e) {
    case ERROR_ACCESS_DENIED: return L"Windows denied access to the local file";
    case ERROR_SHARING_VIOLATION: case ERROR_LOCK_VIOLATION: return L"another program is using the local file";
    case ERROR_FILE_NOT_FOUND: case ERROR_PATH_NOT_FOUND: return L"the local file is gone";
    default: return std::format(L"could not read the local file (Windows error {})", e);
    }
}

uint64_t join64(DWORD high, DWORD low) { return uint64_t(high) << 32 | low; }

std::string numbered(const std::string& name, int n, bool folder) {
    const size_t dot = folder ? name.npos : name.rfind('.');
    if (dot == name.npos || dot == 0) return std::format("{} ({})", name, n);
    return std::format("{} ({}){}", name.substr(0, dot), n, name.substr(dot));
}

const std::wstring kChanged = L"the local file changed during the upload";
}

class Uploader::Worker {
public:
    Worker(Uploader& owner, Connection& c) : u_(owner), c_(c), block_(std::min(kBlock, c.maxWrite())),
        maxFiles_(std::min<size_t>(kMaxOpenFiles, std::max<size_t>(c.maxHandles() * 3 / 4, 1))) {}

    void run() {
        while (!u_.halt_) {
            fill();
            if (requests_.empty()) {
                std::unique_lock lock(u_.mutex_);
                if (!u_.openTasks_ || u_.halt_) return;
                if (!workAvailable()) u_.changed_.wait(lock);
                continue;
            }
            handle(c_.receive());
        }
    }

    void giveBack() {
        std::lock_guard lock(u_.mutex_);
        std::set<JobPtr> jobs;
        for (auto& [id, q] : requests_) {
            if (q.kind == Kind::Write) q.job->retry.push_back(q.range);
            if (q.kind == Kind::Close) --q.job->handles;
            if (q.kind >= Kind::Probe) q.job->finishing = false;
            if (q.job) jobs.insert(q.job);
        }
        for (auto& o : files_) {
            --o->job->handles;
            jobs.insert(o->job);
        }
        for (const JobPtr& j : jobs) {
            if (j->closed) continue;
            if (!j->created) {
                if (!j->handles) u_.waiting_.push_front(j);
            } else if (j->complete()) {
                j->finishing = true;
                u_.finish_.push_back(j);
            } else if (j->hasWork() && std::find(u_.active_.begin(), u_.active_.end(), j) == u_.active_.end()) {
                u_.active_.push_back(j);
            }
        }
        for (auto& f : reading_) u_.folders_.push_front(f->folder);
        u_.changed_.notify_all();
    }

private:
    struct OpenFile {
        ~OpenFile() { if (local != INVALID_HANDLE_VALUE) CloseHandle(local); }
        JobPtr job;
        HANDLE local = INVALID_HANDLE_VALUE;
        std::string handle;
        bool ready = false, creator = false;
        uint64_t reserved = 0;
    };
    struct OpenFolder {
        Folder folder;
        std::string handle;
        std::vector<RemoteFile> entries;
        int reads = 0;
        bool end = false;
        std::wstring createError, error;
    };
    enum class Kind { OpenFile, SetSize, Write, Close, MakeFolder, OpenFolder, ReadFolder, Ignore,
                      Probe, ProbeTarget, Rename, MoveOld, PutNew, Restore, Discard };
    struct Request {
        Kind kind;
        JobPtr job;
        std::shared_ptr<OpenFile> open;
        Range range{};
        std::shared_ptr<OpenFolder> folder;
    };

    bool workAvailable() const {
        return !u_.folders_.empty() || !u_.waiting_.empty() || !u_.finish_.empty() ||
               std::any_of(u_.active_.begin(), u_.active_.end(), [](const JobPtr& j) { return j->hasWork(); });
    }

    void fill() {
        while (requests_.size() < kMaxRequests && inFlight_ < kPipeline)
            if (!writeMore() && !takeWork()) break;
    }

    bool writeMore() {
        for (size_t i = 0; i < files_.size();) {
            const auto open = files_[i];
            if (!open->ready) { ++i; continue; }
            Range range{};
            {
                std::lock_guard lock(u_.mutex_);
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
                write(open, range);
                return true;
            }
            requests_[c_.request(FXP_CLOSE, Writer().str(open->handle).b)] = { Kind::Close, open->job };
            files_.erase(files_.begin() + ptrdiff_t(i));
        }
        return false;
    }

    void write(const std::shared_ptr<OpenFile>& open, Range range) {
        std::wstring error;
        const auto id = c_.requestWrite(open->handle, range.offset, range.length, [&](uint8_t* to) {
            OVERLAPPED at{};
            at.Offset = DWORD(range.offset);
            at.OffsetHigh = DWORD(range.offset >> 32);
            DWORD got = 0;
            if (!ReadFile(open->local, to, range.length, &got, &at) && GetLastError() != ERROR_HANDLE_EOF) error = readError();
            else if (got != range.length) error = kChanged;
            return error.empty();
        });
        if (!id) return u_.fail(open->job, error);
        requests_[*id] = { Kind::Write, open->job, open, range };
        inFlight_ += range.length;
    }

    int finishing() const {
        return int(std::count_if(requests_.begin(), requests_.end(), [](const auto& r) { return r.second.kind >= Kind::Probe; }));
    }

    bool takeWork() {
        auto open = std::make_shared<OpenFile>();
        {
            std::unique_lock lock(u_.mutex_);
            if (!u_.finish_.empty() && finishing() < (16 >> std::min(u_.finish_.front()->attempts, 4))) {
                const JobPtr job = u_.finish_.front();
                u_.finish_.pop_front();
                lock.unlock();
                finish(job);
                return true;
            }
            if (!u_.folders_.empty() && reading_.size() < 8) {
                auto f = std::make_shared<OpenFolder>();
                f->folder = std::move(u_.folders_.front());
                u_.folders_.pop_front();
                reading_.push_back(f);
                if (f->folder.depth) requests_[c_.request(FXP_MKDIR, Writer().str(f->folder.remote).u32(0).b)] = { Kind::MakeFolder, nullptr, nullptr, {}, f };
                else openFolder(f);
                return true;
            }
            if (files_.size() >= maxFiles_) return false;
            if (!u_.waiting_.empty()) {
                open->job = u_.waiting_.front();
                u_.waiting_.pop_front();
                open->creator = true;
            } else {
                std::erase_if(u_.active_, [](const JobPtr& j) { return !j->hasWork(); });
                for (const auto& j : u_.active_)
                    if (std::none_of(files_.begin(), files_.end(), [&](const auto& o) { return o->job == j; })) { open->job = j; break; }
                if (!open->job) return false;
            }
            ++open->job->handles;
        }

        const JobPtr& job = open->job;
        open->local = CreateFileW(job->local.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                                  OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
        BY_HANDLE_FILE_INFORMATION info;
        if (open->local == INVALID_HANDLE_VALUE || !GetFileInformationByHandle(open->local, &info)) {
            const std::wstring reason = readError();
            {
                std::lock_guard lock(u_.mutex_);
                --job->handles;
            }
            u_.fail(job, reason);
            return true;
        }
        {
            std::lock_guard lock(u_.mutex_);
            if (open->creator) {
                const uint64_t size = join64(info.nFileSizeHigh, info.nFileSizeLow);
                u_.bytesTotal += size - job->size;
                job->size = size;
                job->modified = info.ftLastWriteTime;
                u_.parts_.insert(job->part);
            }
            open->reserved = std::min<uint64_t>(job->size - job->done, kPipeline);
        }
        inFlight_ += open->reserved;
        files_.push_back(open);
        const uint32_t flags = open->creator ? OPEN_WRITE | OPEN_CREATE | OPEN_TRUNCATE : OPEN_WRITE;
        requests_[c_.request(FXP_OPEN, Writer().str(job->part).u32(flags).u32(0).b)] = { Kind::OpenFile, job, open };
        return true;
    }

    void handle(Connection::Reply r) {
        const auto it = requests_.find(r.id);
        if (it == requests_.end()) throw std::runtime_error("the server answered something we never asked");
        const Request q = it->second;
        const bool isStatus = r.type == FXP_STATUS;
        const uint32_t code = isStatus ? statusCode(r.body) : UINT32_MAX;
        const std::wstring reason = isStatus ? statusReason(r.body) : L"unexpected reply";
        requests_.erase(it);

        switch (q.kind) {
        case Kind::Ignore: break;
        case Kind::OpenFile: onOpen(q, r, code, reason); break;
        case Kind::SetSize: {
            std::lock_guard lock(u_.mutex_);
            if (q.job->hasWork()) {
                u_.active_.push_back(q.job);
                u_.changed_.notify_all();
            }
            break;
        }
        case Kind::Write:
            inFlight_ -= q.range.length;
            if (code != STATUS_OK) { u_.fail(q.job, reason); break; }
            u_.bytesDone += q.range.length;
            {
                std::lock_guard lock(u_.mutex_);
                q.job->done += q.range.length;
            }
            finishIfComplete(q.job);
            break;
        case Kind::Close:
            {
                std::lock_guard lock(u_.mutex_);
                --q.job->handles;
            }
            if (code != STATUS_OK) u_.fail(q.job, reason);
            else finishIfComplete(q.job);
            break;
        case Kind::Probe:
            if (code == STATUS_NO_FILE || code == STATUS_FAILURE)
                requests_[c_.request(FXP_STAT, Writer().str(q.job->target).b)] = { Kind::ProbeTarget, q.job };
            else place(q.job);
            break;
        case Kind::ProbeTarget: {
            RemoteFile now;
            if (r.type == FXP_ATTRS) readAttributes(r.body, now);
            if (r.type == FXP_ATTRS && now.size == q.job->size) placed(q.job);
            else giveUp(q.job, L"the uploaded file disappeared from the server");
            break;
        }
        case Kind::Rename:
            if (code == STATUS_OK) placed(q.job);
            else if (code == STATUS_NO_FILE && q.job->attempts > 1)
                requests_[c_.request(FXP_STAT, Writer().str(q.job->target).b)] = { Kind::ProbeTarget, q.job };
            else if (q.job->replace && !c_.canReplace()) moveOld(q.job, reason);
            else giveUp(q.job, reason);
            break;
        case Kind::MoveOld:
            if (code == STATUS_OK) rename(q.job->part, q.job->target, Kind::PutNew, q.job);
            else giveUp(q.job, q.job->problem);
            break;
        case Kind::PutNew:
            if (code == STATUS_OK) placed(q.job);
            else giveUp(q.job, reason);
            break;
        case Kind::Restore:
            if (code == STATUS_OK) {
                std::lock_guard lock(u_.mutex_);
                u_.olds_.erase(q.job->old);
            }
            u_.fail(q.job, q.job->problem);
            break;
        case Kind::Discard: {
            std::lock_guard lock(u_.mutex_);
            if (code == STATUS_OK || code == STATUS_NO_FILE) u_.olds_.erase(q.job->old);
            settled(*q.job);
            break;
        }
        case Kind::MakeFolder:
            if (code == STATUS_OK) {
                u_.wroteSomething_ = true;
                folderDone(q.folder);
            } else {
                q.folder->createError = reason;
                if (code == STATUS_DENIED) q.folder->error = reason;
                openFolder(q.folder);
            }
            break;
        case Kind::OpenFolder:
            if (r.type == FXP_HANDLE) {
                q.folder->handle = r.body.str();
                q.folder->error.clear();
                for (int i = 0; i < 4; ++i) readFolder(q.folder);
            } else {
                if (!q.folder->error.empty() && u_.stopIfDenied(STATUS_DENIED, q.folder->folder.depth == 1)) break;
                const Folder& f = q.folder->folder;
                u_.reportFailure(f.depth ? f.local : toWide(f.remote), f.depth ? q.folder->createError : reason);
                std::erase(reading_, q.folder);
                std::lock_guard lock(u_.mutex_);
                u_.taskDone();
            }
            break;
        case Kind::ReadFolder: onNames(q.folder, r, code, reason); break;
        }
    }

    void onOpen(const Request& q, Connection::Reply& r, uint32_t code, const std::wstring& reason) {
        inFlight_ -= q.open->reserved;
        q.open->reserved = 0;
        if (r.type != FXP_HANDLE) {
            std::erase(files_, q.open);
            {
                std::lock_guard lock(u_.mutex_);
                --q.job->handles;
                if (q.open->creator) u_.parts_.erase(q.job->part);
            }
            if (!u_.stopIfDenied(code, q.job->topLevel)) u_.fail(q.job, reason);
            return;
        }
        q.open->handle = r.body.str();
        q.open->ready = true;
        if (!q.open->creator) return;
        u_.wroteSomething_ = true;
        {
            std::lock_guard lock(u_.mutex_);
            q.job->created = true;
        }
        if (q.job->size >= kShareAbove) {
            const Bytes body = Writer().str(q.open->handle).u32(ATTR_SIZE).u64(q.job->size).b;
            requests_[c_.request(FXP_FSETSTAT, body)] = { Kind::SetSize, q.job };
        }
    }

    void finishIfComplete(const JobPtr& job) {
        {
            std::lock_guard lock(u_.mutex_);
            if (!job->complete()) return;
            job->finishing = true;
        }
        finish(job);
    }

    void finish(const JobPtr& job) {
        WIN32_FILE_ATTRIBUTE_DATA now;
        if (!GetFileAttributesExW(job->local.c_str(), GetFileExInfoStandard, &now) ||
            join64(now.nFileSizeHigh, now.nFileSizeLow) != job->size || CompareFileTime(&now.ftLastWriteTime, &job->modified) != 0)
            return u_.fail(job, kChanged);
        {
            std::lock_guard lock(u_.mutex_);
            ++job->attempts;
        }
        if (job->attempts > 1) requests_[c_.request(FXP_STAT, Writer().str(job->part).b)] = { Kind::Probe, job };
        else place(job);
    }

    void place(const JobPtr& job) {
        const uint32_t modified = toUnix(job->modified);
        ignore(FXP_SETSTAT, Writer().str(job->part).u32(ATTR_TIMES).u32(modified).u32(modified).b);
        if (job->replace && c_.canReplace())
            requests_[c_.request(FXP_EXTENDED, Writer().str("posix-rename@openssh.com").str(job->part).str(job->target).b)] = { Kind::Rename, job };
        else rename(job->part, job->target, Kind::Rename, job);
    }

    void rename(const std::string& from, const std::string& to, Kind kind, const JobPtr& job) {
        requests_[c_.request(FXP_RENAME, Writer().str(from).str(to).b)] = { kind, job };
    }

    void moveOld(const JobPtr& job, const std::wstring& reason) {
        {
            std::lock_guard lock(u_.mutex_);
            job->moved = true;
            job->problem = reason;
            u_.olds_[job->old] = { job->target, job->size };
        }
        rename(job->target, job->old, Kind::MoveOld, job);
    }

    void giveUp(const JobPtr& job, const std::wstring& reason) {
        if (!job->moved) return u_.fail(job, reason);
        job->problem = reason;
        rename(job->old, job->target, Kind::Restore, job);
    }

    void placed(const JobPtr& job) {
        if (job->moved) {
            requests_[c_.request(FXP_REMOVE, Writer().str(job->old).b)] = { Kind::Discard, job };
            return;
        }
        std::lock_guard lock(u_.mutex_);
        settled(*job);
    }

    void settled(Job& job) {
        job.closed = true;
        u_.parts_.erase(job.part);
        ++u_.filesDone;
        u_.taskDone();
    }

    void ignore(uint8_t type, const Bytes& body) { requests_[c_.request(type, body)] = { Kind::Ignore }; }

    void openFolder(const std::shared_ptr<OpenFolder>& f) {
        requests_[c_.request(FXP_OPENDIR, Writer().str(f->folder.remote).b)] = { Kind::OpenFolder, nullptr, nullptr, {}, f };
    }

    void readFolder(const std::shared_ptr<OpenFolder>& f) {
        requests_[c_.request(FXP_READDIR, Writer().str(f->handle).b)] = { Kind::ReadFolder, nullptr, nullptr, {}, f };
        ++f->reads;
    }

    void onNames(const std::shared_ptr<OpenFolder>& f, Connection::Reply& r, uint32_t code, const std::wstring& reason) {
        --f->reads;
        if (r.type == FXP_NAME) {
            for (uint32_t n = r.body.u32(); n; --n) {
                RemoteFile e;
                e.name = r.body.str();
                r.body.str();
                readAttributes(r.body, e);
                f->entries.push_back(std::move(e));
            }
            if (!f->end) readFolder(f);
        } else {
            f->end = true;
            if (code != STATUS_EOF) f->error = reason;
        }
        if (f->reads) return;
        ignore(FXP_CLOSE, Writer().str(f->handle).b);
        if (f->error.empty()) return folderDone(f);
        u_.reportFailure(toWide(f->folder.remote), f->error);
        std::erase(reading_, f);
        std::lock_guard lock(u_.mutex_);
        u_.taskDone();
    }

    void folderDone(const std::shared_ptr<OpenFolder>& f) {
        u_.plan(f->folder, f->entries);
        std::erase(reading_, f);
        std::lock_guard lock(u_.mutex_);
        u_.taskDone();
    }

    Uploader& u_;
    Connection& c_;
    const uint32_t block_;
    const size_t maxFiles_;
    std::unordered_map<uint32_t, Request> requests_;
    std::vector<std::shared_ptr<OpenFile>> files_;
    std::vector<std::shared_ptr<OpenFolder>> reading_;
    uint64_t inFlight_ = 0;
};

Uploader::~Uploader() {
    cancel();
    for (int i = 0; i < 50 && !finished(); ++i) Sleep(100);
    skipCleanup_ = true;
    cancel();
    wait();
}

void Uploader::start(const std::vector<std::wstring>& paths, const std::string& folder, bool replace) {
    paths_ = paths;
    replace_ = replace;
    started_ = GetTickCount64();
    folders_.push_back({ L"", folder, 0 });
    openTasks_ = 1;
    launch();
}

void Uploader::work(Connection& connection) {
    Worker worker(*this, connection);
    try { worker.run(); }
    catch (...) { worker.giveBack(); throw; }
}

void Uploader::plan(const Folder& folder, const std::vector<RemoteFile>& existing) {
    struct Entry { std::wstring path, name; DWORD attributes; uint64_t size; FILETIME modified; };
    std::vector<Entry> entries;
    if (!folder.depth) {
        for (const std::wstring& p : paths_) {
            const std::wstring path = longPath(p);
            std::wstring name = path.substr(path.rfind(L'\\') + 1);
            WIN32_FILE_ATTRIBUTE_DATA a;
            const bool drive = name.size() == 2 && name[1] == L':';
            if (!GetFileAttributesExW((drive ? path + L"\\" : path).c_str(), GetFileExInfoStandard, &a)) { reportFailure(p, readError()); continue; }
            if (drive) name.pop_back();
            entries.push_back({ path, name, a.dwFileAttributes, join64(a.nFileSizeHigh, a.nFileSizeLow), a.ftLastWriteTime });
        }
    } else {
        WIN32_FIND_DATAW fd;
        const HANDLE h = FindFirstFileExW((folder.local + L"\\*").c_str(), FindExInfoBasic, &fd, FindExSearchNameMatch, nullptr, FIND_FIRST_EX_LARGE_FETCH);
        if (h == INVALID_HANDLE_VALUE) {
            if (GetLastError() != ERROR_FILE_NOT_FOUND) reportFailure(folder.local, readError());
            return;
        }
        do {
            const std::wstring name = fd.cFileName;
            if (name == L"." || name == L"..") continue;
            const std::wstring path = folder.local + L"\\" + name;
            if ((fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) && IsReparseTagNameSurrogate(fd.dwReserved0)) {
                log_(L"Skipped the link " + path.substr(4));
                continue;
            }
            entries.push_back({ path, name, fd.dwFileAttributes, join64(fd.nFileSizeHigh, fd.nFileSizeLow), fd.ftLastWriteTime });
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }

    std::map<std::wstring, const RemoteFile*> there;
    for (const RemoteFile& f : existing) there[upper(toWide(f.name))] = &f;
    std::set<std::wstring> claimed;
    std::vector<Folder> folders;
    std::vector<JobPtr> jobs;
    for (const Entry& e : entries) {
        const bool isFolder = e.attributes & FILE_ATTRIBUTE_DIRECTORY;
        const std::string name = toUtf8(e.name);
        std::string chosen = name;
        bool same = false, replace = false;
        for (int n = 2;; ++n) {
            const std::wstring key = upper(toWide(chosen));
            const auto it = there.find(key);
            const RemoteFile* old = it == there.end() ? nullptr : it->second;
            const bool mine = !claimed.contains(key);
            if (mine && !old) { claimed.insert(key); break; }
            if (mine && isFolder && old->isDir()) { chosen = old->name; claimed.insert(key); break; }
            if (mine && !isFolder && old->isRegular()) {
                same = old->size == e.size && old->modified == toUnix(e.modified);
                replace = !same && replace_;
                if (same || replace) { claimed.insert(key); break; }
            }
            chosen = numbered(name, n, isFolder);
        }
        const std::string remote = joinRemote(folder.remote, chosen);
        if (isFolder) {
            if (folder.depth >= kMaxDepth) reportFailure(e.path.substr(4), L"folders are nested too deeply");
            else folders.push_back({ e.path, remote, folder.depth + 1 });
            continue;
        }
        ++filesTotal;
        bytesTotal += e.size;
        if (same) {
            ++filesSkipped;
            ++filesDone;
            bytesSkipped += e.size;
            bytesDone += e.size;
            continue;
        }
        auto job = std::make_shared<Job>();
        job->local = e.path;
        job->target = remote;
        job->part = remote + kPartSuffix;
        job->old = std::format("{}.{:x}.dfsc-old", remote, started_);
        job->size = e.size;
        job->replace = replace;
        job->topLevel = !folder.depth;
        jobs.push_back(std::move(job));
    }

    std::lock_guard lock(mutex_);
    openTasks_ += folders.size() + jobs.size();
    folders_.insert(folders_.end(), folders.begin(), folders.end());
    waiting_.insert(waiting_.end(), jobs.begin(), jobs.end());
    changed_.notify_all();
}

void Uploader::fail(const JobPtr& job, const std::wstring& reason) {
    {
        std::lock_guard lock(mutex_);
        if (job->closed) return;
        job->closed = true;
    }
    reportFailure(job->local.substr(4), reason);
    std::lock_guard lock(mutex_);
    taskDone();
}

bool Uploader::stopIfDenied(uint32_t code, bool topLevel) {
    if (code != STATUS_DENIED || !topLevel || wroteSomething_) return false;
    denied_ = true;
    stop(L"the server does not let you write to this folder");
    return true;
}

void Uploader::lastWorker() {
    std::vector<std::string> parts;
    decltype(olds_) olds;
    {
        std::lock_guard lock(mutex_);
        if ((parts_.empty() && olds_.empty()) || skipCleanup_) return;
        parts.assign(parts_.begin(), parts_.end());
        olds = olds_;
    }
    size_t most = 100;
    for (int failures = 0; failures < 3 && !(parts.empty() && olds.empty());) {
        Sleep(300);
        const size_t before = parts.size() + olds.size();
        Connection connection;
        {
            std::lock_guard lock(mutex_);
            if (skipCleanup_) return;
            connections_.push_back(&connection);
        }
        bool broken = false;
        try {
            connection.open(account_);
            for (auto it = olds.begin(); it != olds.end();) it = putBack(connection, it->first, it->second) ? olds.erase(it) : std::next(it);
            while (!parts.empty()) {
                const size_t batch = std::min(parts.size(), most);
                for (size_t k = 1; k <= batch; ++k) connection.request(FXP_REMOVE, Writer().str(parts[parts.size() - k]).b);
                for (size_t k = 0; k < batch; ++k) {
                    connection.receive();
                    parts.pop_back();
                }
            }
        } catch (const std::exception&) {
            broken = true;
        }
        std::lock_guard lock(mutex_);
        std::erase(connections_, &connection);
        if (!broken) break;
        most = std::max<size_t>(most / 10, 1);
        failures = parts.size() + olds.size() < before ? 0 : failures + 1;
    }
    if (!parts.empty()) log_(std::format(L"Could not clean up: {} unfinished file(s) ending in .dfsc-part may be left on the server", parts.size()));
    for (const auto& [old, target] : olds) log_(L"The old version of " + toWide(target.first) + L" may still be on the server as " + toWide(old));
}

bool Uploader::putBack(Connection& connection, const std::string& old, const std::pair<std::string, uint64_t>& target) {
    const auto stat = [&](const std::string& path, RemoteFile& f) {
        connection.request(FXP_STAT, Writer().str(path).b);
        Connection::Reply r = connection.receive();
        if (r.type == FXP_ATTRS) readAttributes(r.body, f);
        return r.type == FXP_ATTRS;
    };
    connection.request(FXP_RENAME, Writer().str(old).str(target.first).b);
    const Connection::Reply r = connection.receive();
    if (r.type == FXP_STATUS && statusCode(r.body) == STATUS_OK) return true;
    RemoteFile waiting, now;
    if (!stat(old, waiting)) return true;
    if (!stat(target.first, now) || now.size != target.second) return false;
    connection.request(FXP_REMOVE, Writer().str(old).b);
    connection.receive();
    return true;
}
