#include "server.h"
#include "sftp.h"
#include <algorithm>
#include <format>

namespace {
enum : uint8_t {
    MSG_USERAUTH_REQUEST = 50, MSG_USERAUTH_FAILURE = 51, MSG_USERAUTH_SUCCESS = 52,
    MSG_GLOBAL_REQUEST = 80, MSG_REQUEST_FAILURE = 82,
    MSG_CHANNEL_OPEN = 90, MSG_CHANNEL_OPEN_CONFIRMATION = 91, MSG_CHANNEL_OPEN_FAILURE = 92,
    MSG_CHANNEL_WINDOW_ADJUST = 93, MSG_CHANNEL_DATA = 94, MSG_CHANNEL_EXTENDED_DATA = 95, MSG_CHANNEL_EOF = 96,
    MSG_CHANNEL_CLOSE = 97, MSG_CHANNEL_REQUEST = 98, MSG_CHANNEL_SUCCESS = 99, MSG_CHANNEL_FAILURE = 100,
};

constexpr uint32_t kWindow = 16 * 1024 * 1024;
constexpr uint32_t kChannelPacket = 255 * 1024;
constexpr uint32_t kMaxSendPacket = 255 * 1024;
constexpr int kMaxLoginAttempts = 5;
constexpr ULONGLONG kLoginTimeoutMs = 60 * 1000;
constexpr int kMaxClients = 64;
constexpr size_t kMaxLoggingIn = 64;

std::wstring printable(std::string_view s) {
    std::wstring out;
    for (const char c : s.substr(0, 40)) out += (c >= 32 && c < 127) ? wchar_t(c) : L'?';
    return out;
}

class Session {
public:
    using LogFn = Sftp::LogFn;
    Session(SOCKET s, HostKey& key, const ServerConfig& config, const Vfs& vfs, LoginGuard& guard, Traffic& client, Traffic& total, LogFn log)
        : transport_(s, key), config_(config), vfs_(vfs), guard_(guard), client_(client), total_(total), log_(std::move(log)) {}

    void login() {
        transport_.setDeadline(GetTickCount64() + kLoginTimeoutMs);
        transport_.handshake();
        authenticate();
        transport_.clearDeadline();
    }

    void run() {
        while (true) {
            processRequests();
            if (open_ && (peerEof_ || peerClosed_)) closeChannel();
            pump();
        }
    }

private:
    void authenticate() {
        for (int failures = 0;;) {
            const View m = transport_.read();
            Reader r(m);
            const uint8_t type = r.u8();
            if (type == MSG_SERVICE_REQUEST) {
                if (r.str() != "ssh-userauth") throw std::runtime_error("unknown service requested");
                transport_.send(Writer(MSG_SERVICE_ACCEPT).str("ssh-userauth").b);
                continue;
            }
            if (type != MSG_USERAUTH_REQUEST) throw std::runtime_error("unexpected message before login");

            const auto user = r.str(), service = r.str(), method = r.str();
            if (method == "password" && service == "ssh-connection" && r.u8() == 0) {
                if (guard_.blocked()) throw std::runtime_error("too many wrong passwords from this address");
                const auto password = r.str();
                const bool userOk = constantTimeEqual(user, config_.user);
                const bool passwordOk = constantTimeEqual(password, config_.password);
                if (userOk && passwordOk) {
                    guard_.reset();
                    transport_.send(Writer(MSG_USERAUTH_SUCCESS).b);
                    return;
                }
                log_(L"Wrong user name or password (user \"" + printable(user) + L"\")");
                uint64_t id;
                memcpy(&id, sha256(Writer().str(user).str(password).b).data(), sizeof id);
                if (guard_.addWrong(id))
                    log_(std::format(L"Too many wrong passwords; refusing this address for {} minutes (or until you press Stop and Start)", LoginGuard::kBlockMinutes));
                Sleep(1000);
                if (++failures >= kMaxLoginAttempts) throw std::runtime_error("too many failed logins");
            } else if (method != "none" && ++failures >= 20) {
                throw std::runtime_error("no supported login method");
            }
            transport_.send(Writer(MSG_USERAUTH_FAILURE).str("password").u8(0).b);
        }
    }

    void pump() {
        const View m = transport_.read();
        Reader r(m);
        const uint8_t type = r.u8();
        switch (type) {
        case MSG_GLOBAL_REQUEST:
            r.str();
            if (r.u8()) transport_.send(Writer(MSG_REQUEST_FAILURE).b);
            return;
        case MSG_CHANNEL_OPEN: return openChannel(r);
        case MSG_CHANNEL_WINDOW_ADJUST: case MSG_CHANNEL_DATA: case MSG_CHANNEL_EXTENDED_DATA:
        case MSG_CHANNEL_EOF: case MSG_CHANNEL_CLOSE: case MSG_CHANNEL_REQUEST:
            break;
        case MSG_USERAUTH_REQUEST: return;
        default: throw std::runtime_error("unexpected message");
        }

        if (r.u32() != 0 || !open_) throw std::runtime_error("message for unknown channel");
        switch (type) {
        case MSG_CHANNEL_WINDOW_ADJUST: remoteWindow_ += r.u32(); break;
        case MSG_CHANNEL_EOF: peerEof_ = true; break;
        case MSG_CHANNEL_CLOSE: peerClosed_ = true; break;
        case MSG_CHANNEL_REQUEST: channelRequest(r); break;
        case MSG_CHANNEL_EXTENDED_DATA:
            r.u32();
            [[fallthrough]];
        case MSG_CHANNEL_DATA: {
            const auto data = r.str();
            if (data.size() > localWindow_) throw std::runtime_error("client overran the window");
            localWindow_ -= uint32_t(data.size());
            if (type == MSG_CHANNEL_DATA && sftp_) inbox_.insert(inbox_.end(), data.begin(), data.end());
            else consumed_ += uint32_t(data.size());
            break;
        }
        }
    }

    void openChannel(Reader& r) {
        const auto kind = r.str();
        const uint32_t id = r.u32(), window = r.u32(), maxPacket = r.u32();
        if (kind != "session" || open_ || !maxPacket) {
            transport_.send(Writer(MSG_CHANNEL_OPEN_FAILURE).u32(id).u32(kind != "session" ? 3 : 4)
                                .str("Only one SFTP session per connection").str("").b);
            return;
        }
        open_ = true;
        peerEof_ = peerClosed_ = false;
        remoteId_ = id;
        remoteWindow_ = window;
        remoteMax_ = std::min(maxPacket, kMaxSendPacket);
        localWindow_ = kWindow;
        consumed_ = 0;
        transport_.send(Writer(MSG_CHANNEL_OPEN_CONFIRMATION).u32(id).u32(0).u32(kWindow).u32(kChannelPacket).b);
    }

    void channelRequest(Reader& r) {
        const auto kind = r.str();
        const bool wantReply = r.u8() != 0;
        const bool ok = kind == "subsystem" && !sftp_ && r.str() == "sftp";
        if (ok) sftp_ = std::make_unique<Sftp>(vfs_, config_.allowWrite, client_, total_, log_);
        if (wantReply) transport_.send(Writer(ok ? MSG_CHANNEL_SUCCESS : MSG_CHANNEL_FAILURE).u32(remoteId_).b);
        if (!ok && (kind == "shell" || kind == "exec")) log_(L"Refused a command shell; this server only does SFTP");
    }

    void closeChannel() {
        const bool graceful = !peerClosed_;
        sftp_.reset();
        inbox_.clear();
        inboxPos_ = 0;
        if (graceful) {
            transport_.send(Writer(MSG_CHANNEL_REQUEST).u32(remoteId_).str("exit-status").u8(0).u32(0).b);
            transport_.send(Writer(MSG_CHANNEL_EOF).u32(remoteId_).b);
        }
        transport_.send(Writer(MSG_CHANNEL_CLOSE).u32(remoteId_).b);
        while (!peerClosed_) pump();
        open_ = false;
    }

    void processRequests() {
        while (sftp_ && !peerClosed_ && inbox_.size() - inboxPos_ >= 4) {
            const uint32_t n = Reader(inbox_.data() + inboxPos_, 4).u32();
            if (n == 0 || n > Sftp::kMaxPacket) throw std::runtime_error("invalid SFTP packet");
            if (inbox_.size() - inboxPos_ - 4 < n) break;
            const Bytes response = sftp_->handle(View(inbox_.data() + inboxPos_ + 4, n));
            inboxPos_ += 4 + n;
            consumed_ += 4 + n;
            reply(response);
            refillWindow();
        }
        inbox_.erase(inbox_.begin(), inbox_.begin() + ptrdiff_t(inboxPos_));
        inboxPos_ = 0;
        refillWindow();
    }

    void refillWindow() {
        if (!open_ || peerClosed_ || consumed_ < kWindow / 4) return;
        transport_.send(Writer(MSG_CHANNEL_WINDOW_ADJUST).u32(remoteId_).u32(consumed_).b);
        localWindow_ += consumed_;
        consumed_ = 0;
    }

    void reply(const Bytes& body) {
        const Bytes packet = Writer().str(body).b;
        for (size_t pos = 0; pos < packet.size();) {
            while (!remoteWindow_ && !peerClosed_) pump();
            if (peerClosed_) return;
            const size_t n = size_t(std::min(uint64_t(std::min(packet.size() - pos, size_t(remoteMax_))), remoteWindow_));
            transport_.send(Writer(MSG_CHANNEL_DATA).u32(remoteId_).u32(uint32_t(n)).b, View(packet.data() + pos, n));
            remoteWindow_ -= n;
            pos += n;
        }
    }

    Transport transport_;
    const ServerConfig& config_;
    const Vfs& vfs_;
    LoginGuard& guard_;
    Traffic& client_;
    Traffic& total_;
    LogFn log_;

    std::unique_ptr<Sftp> sftp_;
    bool open_ = false, peerEof_ = false, peerClosed_ = false;
    uint32_t remoteId_ = 0, remoteMax_ = 0, localWindow_ = 0, consumed_ = 0;
    uint64_t remoteWindow_ = 0;
    Bytes inbox_;
    size_t inboxPos_ = 0;
};
}

bool LoginGuard::addWrong(uint64_t passwordHash) {
    const ULONGLONG now = GetTickCount64();
    if (now - lastWrong.exchange(now) > kBlockMinutes * 60000ull) wrong = 0;
    if (previous.exchange(passwordHash) == passwordHash) return false;
    if (++wrong != kMaxWrong) return false;
    blockedUntil = now + kBlockMinutes * 60000ull;
    wrong = 0;
    return true;
}

bool Server::start(const ServerConfig& config, std::wstring& error, const std::function<void()>& beforeListen) {
    stop();
    config_ = config;
    vfs_ = std::make_unique<Vfs>(config.path, config.isFile);
    if (config.isFile) config_.allowWrite = false;

    int err = 0;
    for (const int family : { AF_INET6, AF_INET }) {
        const SOCKET s = socket(family, SOCK_STREAM, IPPROTO_TCP);
        if (s == INVALID_SOCKET) { err = WSAGetLastError(); continue; }
        const DWORD off = 0, on = 1;
        setsockopt(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, reinterpret_cast<const char*>(&on), sizeof on);
        sockaddr_storage addr{};
        int len = sizeof(sockaddr_in);
        if (family == AF_INET6) {
            setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, reinterpret_cast<const char*>(&off), sizeof off);
            auto& a = reinterpret_cast<sockaddr_in6&>(addr);
            a.sin6_family = AF_INET6;
            a.sin6_port = htons(config.port);
            len = sizeof a;
        } else {
            auto& a = reinterpret_cast<sockaddr_in&>(addr);
            a.sin_family = AF_INET;
            a.sin_port = htons(config.port);
        }
        if (bind(s, reinterpret_cast<sockaddr*>(&addr), len) == 0) {
            beforeListen();
            if (listen(s, SOMAXCONN) == 0) {
                listener_ = s;
                break;
            }
        }
        err = WSAGetLastError();
        closesocket(s);
        if (err == WSAEADDRINUSE || err == WSAEACCES) break;
    }
    if (listener_ == INVALID_SOCKET) {
        const std::wstring port = std::to_wstring(config.port);
        error = err == WSAEADDRINUSE || err == WSAEACCES
            ? L"Port " + port + L" is already in use by another program. Try a different port."
            : L"Could not listen on port " + port + L" (Windows error " + std::to_wstring(err) + L").";
        return false;
    }
    stopping_ = false;
    refusedUntil_.clear();
    for (auto& [address, v] : visitors_) v.guard.reset();
    acceptThread_ = std::thread([this] { acceptLoop(); });
    return true;
}

void Server::stop() {
    if (listener_ == INVALID_SOCKET) return;
    stopping_ = true;
    closesocket(listener_);
    acceptThread_.join();
    listener_ = INVALID_SOCKET;
    std::lock_guard lock(mutex_);
    for (auto& c : list_) disconnect(c);
    reap(true);
}

void Server::disconnect(Client& c) {
    shutdown(c.sock, SD_BOTH);
    CancelIoEx(reinterpret_cast<HANDLE>(c.sock), nullptr);
}

std::vector<ClientInfo> Server::clients() {
    std::vector<ClientInfo> out;
    std::lock_guard lock(mutex_);
    for (auto& [address, v] : visitors_) {
        if (!v.loggedIn) continue;
        ClientInfo info{ v.id, address, 0, 0, v.left, v.traffic.sent, v.traffic.received };
        for (auto& c : list_) {
            const ULONGLONG since = c.since;
            if (c.visitor != &v || !since || c.done) continue;
            info.since = info.connections++ ? std::min(info.since, since) : since;
        }
        out.push_back(std::move(info));
    }
    std::sort(out.begin(), out.end(), [](const ClientInfo& a, const ClientInfo& b) { return a.id < b.id; });
    return out;
}

void Server::forgetDisconnected() {
    std::lock_guard lock(mutex_);
    reap(false);
    for (auto& [address, v] : visitors_) {
        const bool connected = std::any_of(list_.begin(), list_.end(), [&](const Client& c) { return c.visitor == &v && c.since && !c.done; });
        if (connected) continue;
        v.loggedIn = false;
        v.traffic.sent = v.traffic.received = 0;
    }
    reap(false);
}

void Server::kick(const std::wstring& address) {
    std::lock_guard lock(mutex_);
    refusedUntil_[address] = GetTickCount64() + kKickMinutes * 60 * 1000;
    for (auto& c : list_) {
        if (c.address != address || c.done) continue;
        c.kicked = true;
        disconnect(c);
    }
}

void Server::reap(bool all) {
    for (auto it = list_.begin(); it != list_.end();) {
        if (!all && !it->done) { ++it; continue; }
        it->thread.join();
        closesocket(it->sock);
        --it->visitor->open;
        it = list_.erase(it);
    }
    std::erase_if(visitors_, [](const auto& entry) { return !entry.second.open && !entry.second.loggedIn && !entry.second.guard.remembers(); });
}

void Server::makeRoom() {
    std::map<Visitor*, size_t> waiting;
    size_t all = 0;
    const auto loggingIn = [](const Client& c) { return !c.since && !c.done && !c.dropped; };
    for (auto& c : list_)
        if (loggingIn(c)) { ++waiting[c.visitor]; ++all; }
    if (all < kMaxLoggingIn) return;
    const auto busiest = std::max_element(waiting.begin(), waiting.end(), [](const auto& a, const auto& b) { return a.second < b.second; })->first;
    const auto oldest = std::find_if(list_.begin(), list_.end(), [&](const Client& c) { return c.visitor == busiest && loggingIn(c); });
    oldest->dropped = true;
    disconnect(*oldest);
}

void Server::acceptLoop() {
    const SOCKET listener = listener_;
    while (!stopping_) {
        sockaddr_storage addr{};
        int len = sizeof addr;
        const SOCKET s = accept(listener, reinterpret_cast<sockaddr*>(&addr), &len);
        if (s == INVALID_SOCKET) {
            if (!stopping_) Sleep(50);
            continue;
        }
        wchar_t host[NI_MAXHOST] = L"?";
        GetNameInfoW(reinterpret_cast<sockaddr*>(&addr), len, host, NI_MAXHOST, nullptr, 0, NI_NUMERICHOST);
        std::wstring address = host;
        if (address.starts_with(L"::ffff:")) address.erase(0, 7);

        std::lock_guard lock(mutex_);
        reap(false);
        if (const auto it = refusedUntil_.find(address); it != refusedUntil_.end()) {
            if (GetTickCount64() < it->second) { closesocket(s); continue; }
            refusedUntil_.erase(it);
        }
        if (const auto it = visitors_.find(address); it != visitors_.end() && it->second.guard.blocked()) { closesocket(s); continue; }
        if (active_ >= kMaxClients) { closesocket(s); continue; }
        makeRoom();

        const DWORD on = 1;
        setsockopt(s, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&on), sizeof on);
        setsockopt(s, SOL_SOCKET, SO_KEEPALIVE, reinterpret_cast<const char*>(&on), sizeof on);

        Client& c = list_.emplace_back();
        c.sock = s;
        c.address = address;
        c.visitor = &visitors_[address];
        if (!c.visitor->id) c.visitor->id = nextId_++;
        ++c.visitor->open;
        try {
            c.thread = std::thread([this, &c] { serve(c); });
        } catch (const std::system_error&) {
            closesocket(s);
            --c.visitor->open;
            list_.pop_back();
        }
    }
}

void Server::serve(Client& c) {
    const auto log = [&](const std::wstring& text) { log_(c.address + L"  " + text); };
    bool loggedIn = false;
    std::string reason;
    try {
        Session session(c.sock, key_, config_, *vfs_, c.visitor->guard, c.visitor->traffic, total, log);
        session.login();
        loggedIn = true;
        if (++active_ > kMaxClients) throw std::runtime_error("too many connections");
        c.since = GetTickCount64();
        c.visitor->loggedIn = true;
        log(L"Connected");
        session.run();
    } catch (const std::exception& e) {
        reason = e.what();
    } catch (const SftpError& e) {
        reason = e.message;
    }
    if (c.kicked) {
        log(L"Kicked");
    } else if (!stopping_) {
        const bool normal = reason == "connection closed";
        const std::wstring detail(reason.begin(), reason.end());
        if (loggedIn) log(normal ? L"Disconnected" : L"Disconnected: " + detail);
        else if (!normal) log(L"Connection refused: " + detail);
    }
    if (loggedIn) {
        --active_;
        FILETIME now;
        GetSystemTimeAsFileTime(&now);
        c.visitor->left = uint64_t(now.dwHighDateTime) << 32 | now.dwLowDateTime;
    }
    shutdown(c.sock, SD_BOTH);
    c.done = true;
}
