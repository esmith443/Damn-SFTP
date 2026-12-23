#pragma once
#include "connection.h"
#include <condition_variable>
#include <mutex>
#include <optional>
#include <thread>

struct Listing {
    uint64_t ticket = 0;
    std::string path;
    std::vector<RemoteFile> files;
    std::string error;
    bool loggedIn = false;
    bool readOnly = false;
    bool damnSimple = false;
};

class Browser {
public:
    using ResultFn = std::function<void(Listing)>;
    explicit Browser(ResultFn result) : result_(std::move(result)), thread_([this] { main(); }) {}

    ~Browser() {
        {
            std::lock_guard lock(mutex_);
            quit_ = true;
            if (connection_) connection_->abort();
        }
        wake_.notify_all();
        thread_.join();
    }

    uint64_t go(const Account& account, const std::string& path, bool newLogin) {
        std::lock_guard lock(mutex_);
        const bool login = newLogin || (next_ && next_->newLogin);
        next_ = Request{ ++ticket_, account, path, login };
        if (newLogin && connection_) connection_->abort();
        wake_.notify_all();
        return ticket_;
    }

private:
    struct Request { uint64_t ticket; Account account; std::string path; bool newLogin; };

    void main() {
        while (true) {
            Request q;
            {
                std::unique_lock lock(mutex_);
                wake_.wait(lock, [&] { return quit_ || next_; });
                if (quit_) break;
                q = std::move(*next_);
                next_.reset();
            }
            if (q.newLogin) drop();
            Listing l;
            l.ticket = q.ticket;
            for (int attempt = 0; attempt < 2; ++attempt) {
                l.error.clear();
                try {
                    if (!connection_) connect(q.account);
                    l.path = connection_->realPath(q.path.empty() ? "." : q.path);
                    l.files = connection_->list(l.path);
                    l.damnSimple = connection_->isDamnSimple();
                    try {
                        const uint32_t mode = connection_->stat(l.path).mode;
                        l.readOnly = mode && !(mode & 0222);
                    } catch (const ServerError&) {}
                    break;
                } catch (const LoginError& e) {
                    l.error = e.what();
                    drop();
                    break;
                } catch (const ServerError& e) {
                    l.error = e.what();
                    break;
                } catch (const std::exception& e) {
                    l.error = e.what();
                    drop();
                    std::lock_guard lock(mutex_);
                    if (quit_ || next_) break;
                }
            }
            l.loggedIn = connection_ != nullptr;
            result_(std::move(l));
        }
        drop();
    }

    void connect(const Account& account) {
        auto c = std::make_unique<Connection>();
        Connection& fresh = *c;
        {
            std::lock_guard lock(mutex_);
            if (quit_) throw std::runtime_error("cancelled");
            connection_ = std::move(c);
        }
        fresh.open(account);
    }

    void drop() {
        std::unique_ptr<Connection> old;
        std::lock_guard lock(mutex_);
        old = std::move(connection_);
    }

    ResultFn result_;
    std::mutex mutex_;
    std::condition_variable wake_;
    std::optional<Request> next_;
    std::unique_ptr<Connection> connection_;
    uint64_t ticket_ = 0;
    bool quit_ = false;
    std::thread thread_;
};
