#pragma once
#include "connection.h"
#include <condition_variable>
#include <deque>
#include <mutex>
#include <set>
#include <thread>

class Downloader {
public:
    using LogFn = std::function<void(std::wstring)>;

    Downloader(Account account, int connections, LogFn log)
        : account_(std::move(account)), wanted_(connections), log_(std::move(log)) {}
    ~Downloader() { cancel(); wait(); }
    Downloader(const Downloader&) = delete;
    Downloader& operator=(const Downloader&) = delete;

    struct Item { std::string path; RemoteFile file; };
    void start(const std::vector<Item>& items, const std::wstring& folder);
    void cancel();
    void wait();
    bool finished() const { return running_ == 0; }

    std::atomic<uint64_t> bytesDone{ 0 }, bytesTotal{ 0 }, bytesSkipped{ 0 };
    std::atomic<uint32_t> filesDone{ 0 }, filesTotal{ 0 }, filesFailed{ 0 }, filesSkipped{ 0 };
    std::atomic<int> connected{ 0 };
    bool cancelled() const { return cancel_; }
    bool complete();
    std::wstring fatalError();

private:
    struct Range { uint64_t offset; uint32_t length; };
    struct Job {
        ~Job();
        std::string remote;
        std::wstring target, part;
        uint64_t size = 0;
        uint32_t modified = 0;
        std::mutex createMutex;
        bool created = false;
        HANDLE file = INVALID_HANDLE_VALUE;
        uint64_t next = 0, done = 0;
        std::vector<Range> retry;
        bool closed = false;
        bool hasWork() const { return !closed && (next < size || !retry.empty()); }
    };
    using JobPtr = std::shared_ptr<Job>;
    struct Folder { std::string remote; std::wstring local; int depth; };
    struct Link { std::string remote; RemoteFile file; std::wstring folder; };
    class Worker;

    void workerMain(int index);
    void addFile(const std::string& remote, const RemoteFile& f, const std::wstring& folder);
    void addFolder(const std::string& remote, const std::wstring& local, int depth);
    void taskDone();
    void createLocal(Job& job);
    void completed(const JobPtr& job);
    void fail(const JobPtr& job, const std::wstring& reason);
    void reportFailure(const std::string& remote, const std::wstring& reason);
    std::wstring claimName(const std::wstring& folder, const std::string& name);

    const Account account_;
    const int wanted_;
    const LogFn log_;
    std::vector<std::thread> threads_;
    std::atomic<int> running_{ 0 };
    std::atomic<bool> cancel_{ false };

    std::mutex mutex_;
    std::condition_variable changed_;
    std::deque<Folder> folders_;
    std::deque<Link> links_;
    std::deque<JobPtr> waiting_;
    std::vector<JobPtr> active_;
    uint64_t openTasks_ = 0;
    std::vector<Connection*> connections_;
    int alive_ = 0;
    std::wstring fatal_;
    std::mutex namesMutex_;
    std::set<std::wstring> names_;
};
