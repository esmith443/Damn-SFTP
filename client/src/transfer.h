#pragma once
#include "connection.h"
#include <condition_variable>
#include <deque>
#include <mutex>
#include <thread>

constexpr uint32_t kBlock = 240 * 1024;
constexpr uint64_t kPipeline = 8 * 1024 * 1024;
constexpr size_t kMaxRequests = 256, kMaxOpenFiles = 128;
constexpr uint64_t kShareAbove = 4 * 1024 * 1024;
constexpr int kMaxDepth = 100;
constexpr char kPartSuffix[] = ".dfsc-part";

FILETIME fromUnix(uint32_t t);
uint32_t toUnix(FILETIME t);
std::wstring upper(std::wstring s);
std::wstring longPath(const std::wstring& path);
uint32_t statusCode(Reader statusBody);
std::wstring statusReason(Reader statusBody);

class Transfer {
public:
    using LogFn = std::function<void(std::wstring)>;

    Transfer(Account account, int connections, LogFn log)
        : account_(std::move(account)), wanted_(connections), log_(std::move(log)) {}
    virtual ~Transfer() = default;
    Transfer(const Transfer&) = delete;
    Transfer& operator=(const Transfer&) = delete;

    void cancel();
    virtual void wait();
    bool finished() const { return running_ == 0; }
    bool reconnecting() const { return lastProgress_ && !connected; }

    std::atomic<uint64_t> bytesDone{ 0 }, bytesTotal{ 0 }, bytesSkipped{ 0 };
    std::atomic<uint32_t> filesDone{ 0 }, filesTotal{ 0 }, filesFailed{ 0 }, filesSkipped{ 0 };
    std::atomic<int> connected{ 0 };
    bool cancelled() const { return cancel_; }
    bool complete();
    std::wstring fatalError();

protected:
    struct Range { uint64_t offset; uint32_t length; };

    virtual void work(Connection& connection) = 0;
    virtual void lastWorker() {}

    void launch();
    void stop(const std::wstring& reason);
    void taskDone();
    void reportFailure(const std::wstring& what, const std::wstring& reason);

    const Account account_;
    const int wanted_;
    const LogFn log_;
    std::atomic<bool> halt_{ false };

    std::mutex mutex_;
    std::condition_variable changed_;
    uint64_t openTasks_ = 0;
    std::vector<Connection*> connections_;

private:
    void workerMain(int index);
    void haltAll();

    std::atomic<bool> cancel_{ false };
    std::atomic<int> running_{ 0 }, exited_{ 0 };
    std::atomic<uint64_t> dealtWith_{ 0 };
    std::atomic<ULONGLONG> lastProgress_{ 0 };
    std::vector<std::thread> threads_;
    int alive_ = 0;
    std::wstring fatal_;
};
