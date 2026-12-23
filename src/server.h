#pragma once
#include "transport.h"
#include "vfs.h"
#include <atomic>
#include <functional>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <thread>

struct ServerConfig {
    std::wstring path;
    bool isFile = false;
    bool allowWrite = false;
    uint16_t port = 2222;
    std::string user, password;
};

struct Traffic {
    std::atomic<uint64_t> sent{ 0 }, received{ 0 };
};

struct LoginGuard {
    static constexpr int kMaxWrong = 10, kBlockMinutes = 10;
    bool blocked() const { return GetTickCount64() < blockedUntil; }
    bool remembers() const { return blocked() || (wrong && GetTickCount64() - lastWrong < kBlockMinutes * 60000ull); }
    bool addWrong(uint64_t passwordHash);
    void reset() { wrong = 0; blockedUntil = 0; previous = 0; }
    std::atomic<int> wrong{ 0 };
    std::atomic<ULONGLONG> lastWrong{ 0 }, blockedUntil{ 0 };
    std::atomic<uint64_t> previous{ 0 };
};

struct ClientInfo {
    uint64_t id;
    std::wstring address;
    int connections;
    ULONGLONG since;
    uint64_t left;
    uint64_t sent, received;
};

class Server {
public:
    using LogFn = std::function<void(std::wstring)>;
    Server(HostKey& key, LogFn log) : key_(key), log_(std::move(log)) {}
    ~Server() { stop(); }

    bool start(const ServerConfig& config, std::wstring& error, const std::function<void()>& beforeListen);
    void stop();
    bool running() const { return listener_ != INVALID_SOCKET; }

    std::vector<ClientInfo> clients();
    void forgetDisconnected();
    void kick(const std::wstring& address);
    static constexpr int kKickMinutes = 5;

    Traffic total;

private:
    struct Visitor {
        uint64_t id = 0;
        int open = 0;
        std::atomic<bool> loggedIn{ false };
        std::atomic<uint64_t> left{ 0 };
        Traffic traffic;
        LoginGuard guard;
    };
    struct Client {
        SOCKET sock = INVALID_SOCKET;
        std::wstring address;
        Visitor* visitor = nullptr;
        std::atomic<ULONGLONG> since{ 0 };
        std::atomic<bool> kicked{ false }, done{ false };
        bool dropped = false;
        std::thread thread;
    };
    void acceptLoop();
    void serve(Client& c);
    void reap(bool all);
    void makeRoom();
    static void disconnect(Client& c);

    HostKey& key_;
    LogFn log_;
    ServerConfig config_;
    std::unique_ptr<Vfs> vfs_;
    SOCKET listener_ = INVALID_SOCKET;
    std::atomic<bool> stopping_{ false };
    std::atomic<int> active_{ 0 };
    std::thread acceptThread_;
    std::mutex mutex_;
    std::map<std::wstring, Visitor> visitors_;
    std::list<Client> list_;
    std::map<std::wstring, ULONGLONG> refusedUntil_;
    uint64_t nextId_ = 1;
};
