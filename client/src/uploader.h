#pragma once
#include "transfer.h"
#include <map>
#include <set>

class Uploader : public Transfer {
public:
    using Transfer::Transfer;
    ~Uploader() override;

    void start(const std::vector<std::wstring>& paths, const std::string& folder, bool replace);
    bool denied() const { return denied_; }

private:
    struct Job {
        std::wstring local;
        std::string target, part;
        std::string old;
        uint64_t size = 0;
        FILETIME modified{};
        bool replace = false, topLevel = false;
        uint64_t next = 0, done = 0;
        std::vector<Range> retry;
        int handles = 0;
        int attempts = 0;
        bool moved = false;
        std::wstring problem;
        bool created = false;
        bool finishing = false, closed = false;
        bool hasWork() const { return created && !closed && (next < size || !retry.empty()); }
        bool complete() const { return created && !closed && !finishing && done == size && !handles; }
    };
    using JobPtr = std::shared_ptr<Job>;
    struct Folder { std::wstring local; std::string remote; int depth; };
    class Worker;

    void work(Connection& connection) override;
    void lastWorker() override;
    static bool putBack(Connection& connection, const std::string& old, const std::pair<std::string, uint64_t>& target);
    void plan(const Folder& folder, const std::vector<RemoteFile>& existing);
    void fail(const JobPtr& job, const std::wstring& reason);
    bool stopIfDenied(uint32_t code, bool topLevel);

    std::vector<std::wstring> paths_;
    bool replace_ = false;
    uint64_t started_ = 0;
    std::atomic<bool> denied_{ false }, wroteSomething_{ false }, skipCleanup_{ false };

    std::deque<Folder> folders_;
    std::deque<JobPtr> waiting_;
    std::vector<JobPtr> active_;
    std::deque<JobPtr> finish_;
    std::set<std::string> parts_;
    std::map<std::string, std::pair<std::string, uint64_t>> olds_;
};
