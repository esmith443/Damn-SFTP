#pragma once
#include "transfer.h"
#include <set>

class Downloader : public Transfer {
public:
    using Transfer::Transfer;
    ~Downloader() override { cancel(); wait(); }

    struct Item { std::string path; RemoteFile file; };
    void start(const std::vector<Item>& items, const std::wstring& folder);
    void wait() override;

private:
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

    void work(Connection& connection) override;
    void addFile(const std::string& remote, const RemoteFile& f, const std::wstring& folder);
    void addFolder(const std::string& remote, const std::wstring& local, int depth);
    void createLocal(Job& job);
    void completed(const JobPtr& job);
    void fail(const JobPtr& job, const std::wstring& reason);
    std::wstring claimName(const std::wstring& folder, const std::string& name);

    std::deque<Folder> folders_;
    std::deque<Link> links_;
    std::deque<JobPtr> waiting_;
    std::vector<JobPtr> active_;

    std::mutex namesMutex_;
    std::set<std::wstring> names_;
};
