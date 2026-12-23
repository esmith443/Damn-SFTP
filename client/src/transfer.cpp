#include "transfer.h"
#include "text.h"
#include <algorithm>

namespace {
constexpr int kReconnects = 5;
constexpr ULONGLONG kOutageMs = 10 * 60 * 1000;
constexpr int kMaxDelayMs = 5000;
constexpr uint64_t kUnixEpoch = 116444736000000000ull;
}

FILETIME fromUnix(uint32_t t) {
    const uint64_t v = uint64_t(t) * 10000000 + kUnixEpoch;
    return { DWORD(v), DWORD(v >> 32) };
}

uint32_t toUnix(FILETIME ft) {
    const uint64_t t = uint64_t(ft.dwHighDateTime) << 32 | ft.dwLowDateTime;
    return t < kUnixEpoch ? 0 : uint32_t(std::min<uint64_t>((t - kUnixEpoch) / 10000000, UINT32_MAX));
}

std::wstring upper(std::wstring s) {
    CharUpperBuffW(s.data(), DWORD(s.size()));
    return s;
}

std::wstring longPath(const std::wstring& path) {
    std::wstring s = path;
    if (!s.starts_with(L"\\\\?\\")) s = s.starts_with(L"\\\\") ? L"\\\\?\\UNC" + s.substr(1) : L"\\\\?\\" + s;
    while (s.ends_with(L'\\')) s.pop_back();
    return s;
}

uint32_t statusCode(Reader r) { return r.u32(); }

std::wstring statusReason(Reader r) {
    const uint32_t code = r.u32();
    if (code == 2) return L"no such file on the server";
    if (code == 3) return L"the server denied access";
    const std::wstring text = r.left() >= 4 ? toWide(r.str()) : L"";
    return text.empty() ? std::format(L"server error {}", code) : text;
}

void Transfer::launch() {
    running_ = alive_ = wanted_;
    for (int i = 0; i < wanted_; ++i)
        threads_.emplace_back([this, i] {
            workerMain(i);
            if (++exited_ == wanted_) lastWorker();
            --running_;
        });
}

void Transfer::haltAll() {
    halt_ = true;
    for (Connection* c : connections_) c->abort();
    changed_.notify_all();
}

void Transfer::cancel() {
    std::lock_guard lock(mutex_);
    cancel_ = true;
    haltAll();
}

void Transfer::stop(const std::wstring& reason) {
    std::lock_guard lock(mutex_);
    if (halt_) return;
    fatal_ = reason;
    haltAll();
}

void Transfer::wait() {
    for (auto& t : threads_) t.join();
    threads_.clear();
}

bool Transfer::complete() {
    std::lock_guard lock(mutex_);
    return openTasks_ == 0;
}

std::wstring Transfer::fatalError() {
    std::lock_guard lock(mutex_);
    return fatal_;
}

void Transfer::workerMain(int index) {
    if (index) {
        std::unique_lock lock(mutex_);
        changed_.wait_for(lock, std::chrono::milliseconds(index * 15), [&] { return halt_.load() || !openTasks_; });
    }
    std::wstring reason;
    for (int failures = 0;;) {
        Connection connection;
        {
            std::lock_guard lock(mutex_);
            if (halt_ || !openTasks_) break;
            connections_.push_back(&connection);
        }
        bool fatal = false, opened = false;
        const uint64_t before = bytesDone + dealtWith_;
        try {
            connection.open(account_);
            opened = true;
            ++connected;
            work(connection);
        } catch (const LoginError& e) {
            fatal = true;
            reason = toWide(e.what());
        } catch (const std::exception& e) {
            reason = toWide(e.what());
        }
        if (opened && bytesDone + dealtWith_ != before) {
            failures = 0;
            lastProgress_ = GetTickCount64();
        }
        if (opened) --connected;

        std::unique_lock lock(mutex_);
        std::erase(connections_, &connection);
        if (halt_ || !openTasks_) break;
        const bool outage = !connected && lastProgress_ && GetTickCount64() - lastProgress_ < kOutageMs;
        if (fatal || (++failures > kReconnects && !outage)) {
            if (--alive_ == 0) {
                fatal_ = reason;
                changed_.notify_all();
            }
            return;
        }
        changed_.wait_for(lock, std::chrono::milliseconds(std::min(250 << std::min(failures, 5), kMaxDelayMs)), [&] { return halt_.load() || !openTasks_; });
    }
}

void Transfer::taskDone() {
    ++dealtWith_;
    if (--openTasks_) return;
    changed_.notify_all();
    for (Connection* c : connections_) c->abort();
}

void Transfer::reportFailure(const std::wstring& what, const std::wstring& reason) {
    ++filesFailed;
    log_(L"Failed: " + what + L" \u2014 " + reason);
}
