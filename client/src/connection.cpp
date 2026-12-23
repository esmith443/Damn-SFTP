#include "connection.h"
#include <algorithm>
#include <map>

namespace {
enum : uint8_t {
    MSG_EXT_INFO = 7, MSG_USERAUTH_REQUEST = 50, MSG_USERAUTH_FAILURE = 51, MSG_USERAUTH_SUCCESS = 52,
    MSG_USERAUTH_BANNER = 53, MSG_USERAUTH_60 = 60, MSG_USERAUTH_INFO_RESPONSE = 61,
    MSG_GLOBAL_REQUEST = 80, MSG_REQUEST_FAILURE = 82, MSG_CHANNEL_OPEN = 90, MSG_CHANNEL_OPEN_CONFIRMATION = 91,
    MSG_CHANNEL_OPEN_FAILURE = 92, MSG_CHANNEL_WINDOW_ADJUST = 93, MSG_CHANNEL_DATA = 94,
    MSG_CHANNEL_EXTENDED_DATA = 95, MSG_CHANNEL_EOF = 96, MSG_CHANNEL_CLOSE = 97, MSG_CHANNEL_REQUEST = 98,
    MSG_CHANNEL_SUCCESS = 99, MSG_CHANNEL_FAILURE = 100,
};

constexpr uint32_t kWindow = 64 * 1024 * 1024;
constexpr uint32_t kChannelPacket = 255 * 1024;
constexpr int kSendBuffer = 4 * 1024 * 1024;
constexpr size_t kPack = 8 * 1024 * 1024;
constexpr uint32_t kMaxSftpPacket = 1024 * 1024;
constexpr DWORD kConnectTimeoutMs = 10000, kLoginTimeoutMs = 45000, kStallTimeoutMs = 60000;

bool contains(std::string_view list, std::string_view name) {
    while (true) {
        const size_t c = list.find(',');
        if (list.substr(0, c) == name) return true;
        if (c == list.npos) return false;
        list.remove_prefix(c + 1);
    }
}

std::string statusText(Reader r) {
    const uint32_t code = r.u32();
    std::string text;
    if (r.left() >= 4) text = r.str();
    if (code == 2) return "no such file or folder";
    if (code == 3) return "permission denied";
    return text.empty() ? "server error " + std::to_string(code) : text;
}
}

void readAttributes(Reader& r, RemoteFile& f) {
    const uint32_t flags = r.u32();
    if (flags & 1) f.size = r.u64();
    if (flags & 2) r.skip(8);
    if (flags & 4) f.mode = r.u32();
    if (flags & 8) { r.skip(4); f.modified = r.u32(); }
    if (flags & 0x80000000) {
        for (uint32_t n = r.u32(); n; --n) { r.str(); r.str(); }
    }
}

std::string joinRemote(const std::string& folder, const std::string& name) {
    return folder.ends_with('/') ? folder + name : folder + "/" + name;
}

Connection::~Connection() {
    if (sock_ != INVALID_SOCKET) closesocket(sock_);
}

void Connection::abort() {
    aborted_ = true;
    const SOCKET s = sock_;
    if (s == INVALID_SOCKET) return;
    const linger discard{ 1, 0 };
    setsockopt(s, SOL_SOCKET, SO_LINGER, reinterpret_cast<const char*>(&discard), sizeof discard);
    shutdown(s, SD_BOTH);
    CancelIoEx(reinterpret_cast<HANDLE>(s), nullptr);
}

void Connection::connectSocket(const Account& a) {
    addrinfo hints{}, *found = nullptr;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(a.host.c_str(), std::to_string(a.port).c_str(), &hints, &found) != 0)
        throw std::runtime_error("cannot find the server \"" + a.host + "\"");
    const std::unique_ptr<addrinfo, decltype(&freeaddrinfo)> list(found, freeaddrinfo);

    int error = WSAETIMEDOUT;
    for (const addrinfo* i = found; i && !aborted_; i = i->ai_next) {
        const SOCKET s = socket(i->ai_family, i->ai_socktype, i->ai_protocol);
        if (s == INVALID_SOCKET) continue;
        u_long nonBlocking = 1;
        ioctlsocket(s, FIONBIO, &nonBlocking);
        ::connect(s, i->ai_addr, int(i->ai_addrlen));
        bool connected = false;
        error = WSAETIMEDOUT;
        for (DWORD waited = 0; waited < kConnectTimeoutMs && !aborted_; waited += 100) {
            fd_set ok, bad;
            FD_ZERO(&ok);
            FD_ZERO(&bad);
            FD_SET(s, &ok);
            FD_SET(s, &bad);
            const timeval step{ 0, 100000 };
            const int n = select(0, nullptr, &ok, &bad, &step);
            if (n == 0) continue;
            connected = n > 0 && FD_ISSET(s, &ok);
            int len = sizeof error;
            if (!connected) getsockopt(s, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&error), &len);
            break;
        }
        if (connected) {
            nonBlocking = 0;
            ioctlsocket(s, FIONBIO, &nonBlocking);
            const DWORD on = 1;
            setsockopt(s, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&on), sizeof on);
            setsockopt(s, SOL_SOCKET, SO_KEEPALIVE, reinterpret_cast<const char*>(&on), sizeof on);
            setsockopt(s, SOL_SOCKET, SO_SNDBUF, reinterpret_cast<const char*>(&kSendBuffer), sizeof kSendBuffer);
            sock_ = s;
            return;
        }
        closesocket(s);
    }
    throw std::runtime_error(error == WSAECONNREFUSED ? "the server refused the connection (is it running on that port?)"
                                                      : "the server did not answer");
}

View Connection::readMessage(uint8_t& type) {
    const View m = transport_->read();
    type = m[0];
    return m.subspan(1);
}

void Connection::open(const Account& a) {
    connectSocket(a);
    if (aborted_) throw std::runtime_error("cancelled");
    bool refused = false;
    transport_ = std::make_unique<Transport>(sock_, [&](View key) {
        refused = !a.trust(key);
        transport_->setDeadline(GetTickCount64() + kLoginTimeoutMs);
        return !refused;
    });
    transport_->setDeadline(GetTickCount64() + kLoginTimeoutMs);
    try {
        transport_->handshake();
    } catch (const std::exception& e) {
        if (refused) throw LoginError(e.what());
        throw;
    }
    login(a);
    openChannel();
    transport_->clearDeadline(kStallTimeoutMs);
}

void Connection::login(const Account& a) {
    transport_->send(Writer(MSG_SERVICE_REQUEST).str("ssh-userauth").b);
    const auto tryPassword = [&] {
        transport_->send(Writer(MSG_USERAUTH_REQUEST).str(a.user).str("ssh-connection").str("password").u8(0).str(a.password).b);
    };
    bool interactive = false;
    while (true) {
        uint8_t type = 0;
        Reader r(readMessage(type));
        switch (type) {
        case MSG_EXT_INFO: case MSG_USERAUTH_BANNER: break;
        case MSG_SERVICE_ACCEPT: tryPassword(); break;
        case MSG_USERAUTH_SUCCESS: return;
        case MSG_USERAUTH_FAILURE: {
            const auto methods = r.str();
            if (!interactive && !contains(methods, "password") && contains(methods, "keyboard-interactive")) {
                interactive = true;
                transport_->send(Writer(MSG_USERAUTH_REQUEST).str(a.user).str("ssh-connection")
                                     .str("keyboard-interactive").str("").str("").b);
                break;
            }
            if (!contains(methods, "password") && !interactive)
                throw LoginError("this server does not allow logging in with a password");
            throw LoginError("wrong user name or password");
        }
        case MSG_USERAUTH_60: {
            if (!interactive) throw LoginError("the server wants the password to be changed first");
            r.str(); r.str(); r.str();
            const uint32_t prompts = r.u32();
            if (prompts > 1) throw LoginError("this server asks for more than a password");
            Writer w(MSG_USERAUTH_INFO_RESPONSE);
            w.u32(prompts);
            if (prompts) w.str(a.password);
            transport_->send(w.b);
            break;
        }
        default: throw std::runtime_error("unexpected message during login");
        }
    }
}

void Connection::openChannel() {
    transport_->send(Writer(MSG_CHANNEL_OPEN).str("session").u32(0).u32(kWindow).u32(kChannelPacket).b);
    for (bool ready = false; !ready;) {
        uint8_t type = 0;
        Reader r(readMessage(type));
        switch (type) {
        case MSG_GLOBAL_REQUEST:
            r.str();
            if (r.u8()) transport_->send(Writer(MSG_REQUEST_FAILURE).b);
            break;
        case MSG_CHANNEL_OPEN_CONFIRMATION:
            r.u32();
            remoteId_ = r.u32();
            remoteWindow_ = r.u32();
            remoteMax_ = std::min(r.u32(), kChannelPacket);
            if (remoteMax_ < 64) throw std::runtime_error("the server's packet size is too small");
            transport_->send(Writer(MSG_CHANNEL_REQUEST).u32(remoteId_).str("subsystem").u8(1).str("sftp").b);
            break;
        case MSG_CHANNEL_WINDOW_ADJUST: r.u32(); remoteWindow_ += r.u32(); break;
        case MSG_CHANNEL_SUCCESS: ready = true; break;
        case MSG_CHANNEL_OPEN_FAILURE: throw std::runtime_error("the server allows no more sessions");
        case MSG_CHANNEL_FAILURE: throw LoginError("this server does not offer SFTP");
        case MSG_EXT_INFO: case MSG_CHANNEL_REQUEST: break;
        default: throw std::runtime_error("unexpected message while opening SFTP");
        }
    }

    const Bytes init = Writer().u32(5).u8(FXP_INIT).u32(3).b;
    requests_.insert(requests_.end(), init.begin(), init.end());
    Reply v = receive();
    if (v.type != FXP_VERSION) throw std::runtime_error("the server did not start SFTP");
    bool limits = false;
    while (v.body.left()) {
        const auto name = v.body.str();
        if (name == "limits@openssh.com") limits = true;
        if (name == "posix-rename@openssh.com") canReplace_ = true;
        v.body.str();
    }
    if (limits) {
        request(FXP_EXTENDED, Writer().str("limits@openssh.com").b);
        Reply l = receive();
        if (l.type == FXP_EXTENDED_REPLY) {
            l.body.u64();
            const uint64_t read = l.body.u64(), write = l.body.u64(), handles = l.body.u64();
            if (write) maxWrite_ = uint32_t(std::clamp<uint64_t>(write, 4096, 256 * 1024));
            if (read) maxRead_ = uint32_t(std::clamp<uint64_t>(read, 4096, 256 * 1024));
            if (handles) maxHandles_ = uint32_t(std::clamp<uint64_t>(handles, 4, 1024));
        }
    }
}

uint32_t Connection::request(uint8_t type, const Bytes& body) {
    const uint32_t id = nextId_++;
    const Bytes head = Writer().u32(uint32_t(body.size() + 5)).u8(type).u32(id).b;
    requests_.insert(requests_.end(), head.begin(), head.end());
    requests_.insert(requests_.end(), body.begin(), body.end());
    return id;
}

std::optional<uint32_t> Connection::requestWrite(const std::string& handle, uint64_t offset, uint32_t length,
                                                 const std::function<bool(uint8_t*)>& fill) {
    const uint32_t id = nextId_++;
    const size_t before = requests_.size();
    const Bytes head = Writer().u32(uint32_t(21 + handle.size() + length)).u8(FXP_WRITE).u32(id).str(handle).u64(offset).u32(length).b;
    requests_.insert(requests_.end(), head.begin(), head.end());
    requests_.resize(before + head.size() + length);
    if (fill(requests_.data() + before + head.size())) return id;
    requests_.resize(before);
    return std::nullopt;
}

void Connection::sendRequests() {
    while (requestsPos_ < requests_.size() && remoteWindow_) {
        const size_t n = size_t(std::min({ uint64_t(requests_.size() - requestsPos_), uint64_t(remoteMax_), remoteWindow_ }));
        transport_->send(Writer(MSG_CHANNEL_DATA).u32(remoteId_).u32(uint32_t(n)).b, View(requests_.data() + requestsPos_, n));
        remoteWindow_ -= n;
        requestsPos_ += n;
    }
    if (requestsPos_ == requests_.size() || requestsPos_ > kPack) {
        requests_.erase(requests_.begin(), requests_.begin() + ptrdiff_t(requestsPos_));
        requestsPos_ = 0;
    }
}

void Connection::pump() {
    sendRequests();
    if (consumed_ >= kWindow / 4) {
        transport_->send(Writer(MSG_CHANNEL_WINDOW_ADJUST).u32(remoteId_).u32(consumed_).b);
        consumed_ = 0;
    }
    uint8_t type = 0;
    Reader r(readMessage(type));
    switch (type) {
    case MSG_CHANNEL_DATA: {
        r.u32();
        const auto data = r.str();
        consumed_ += uint32_t(data.size());
        current_ = View(reinterpret_cast<const uint8_t*>(data.data()), data.size());
        break;
    }
    case MSG_CHANNEL_EXTENDED_DATA:
        r.skip(8);
        consumed_ += uint32_t(r.str().size());
        break;
    case MSG_CHANNEL_WINDOW_ADJUST: r.u32(); remoteWindow_ += r.u32(); break;
    case MSG_GLOBAL_REQUEST:
        r.str();
        if (r.u8()) transport_->send(Writer(MSG_REQUEST_FAILURE).b);
        break;
    case MSG_CHANNEL_REQUEST: {
        r.u32();
        r.str();
        if (r.u8()) transport_->send(Writer(MSG_CHANNEL_FAILURE).u32(remoteId_).b);
        break;
    }
    case MSG_CHANNEL_EOF: case MSG_CHANNEL_CLOSE: throw std::runtime_error("the server ended the session");
    default: break;
    }
}

Connection::Reply Connection::parse(View p) {
    Reader r(p);
    const uint8_t type = r.u8();
    const uint32_t id = r.u32();
    return { type, id, r };
}

Connection::Reply Connection::receive() {
    const auto lengthOf = [](const uint8_t* p) {
        const uint32_t n = Reader(p, 4).u32();
        if (n < 5 || n > kMaxSftpPacket) throw std::runtime_error("invalid SFTP packet");
        return size_t(n);
    };
    const auto moveToPartial = [&](size_t n) {
        n = std::min(n, current_.size());
        partial_.insert(partial_.end(), current_.begin(), current_.begin() + ptrdiff_t(n));
        current_ = current_.subspan(n);
    };
    if (partialDelivered_) {
        partial_.clear();
        partialDelivered_ = false;
    }
    while (true) {
        if (partial_.empty() && current_.size() >= 4) {
            const size_t n = lengthOf(current_.data());
            if (current_.size() >= 4 + n) {
                const View packet = current_.subspan(4, n);
                current_ = current_.subspan(4 + n);
                return parse(packet);
            }
        }
        if (partial_.size() < 4) moveToPartial(4 - partial_.size());
        if (partial_.size() >= 4) {
            const size_t total = 4 + lengthOf(partial_.data());
            moveToPartial(total - partial_.size());
            if (partial_.size() == total) {
                partialDelivered_ = true;
                return parse(View(partial_).subspan(4));
            }
        }
        pump();
    }
}

std::string Connection::realPath(const std::string& path) {
    request(FXP_REALPATH, Writer().str(path).b);
    Reply r = receive();
    if (r.type == FXP_STATUS) throw ServerError(statusText(r.body));
    if (r.type != FXP_NAME || r.body.u32() < 1) throw std::runtime_error("unexpected reply");
    return std::string(r.body.str());
}

RemoteFile Connection::stat(const std::string& path) {
    request(FXP_STAT, Writer().str(path).b);
    Reply r = receive();
    if (r.type == FXP_STATUS) throw ServerError(statusText(r.body));
    if (r.type != FXP_ATTRS) throw std::runtime_error("unexpected reply");
    RemoteFile f;
    readAttributes(r.body, f);
    return f;
}

std::vector<RemoteFile> Connection::list(const std::string& path) {
    request(FXP_OPENDIR, Writer().str(path).b);
    Reply r = receive();
    if (r.type == FXP_STATUS) throw ServerError(statusText(r.body));
    if (r.type != FXP_HANDLE) throw std::runtime_error("unexpected reply");
    const std::string handle(r.body.str());

    std::vector<RemoteFile> files;
    const Bytes body = Writer().str(handle).b;
    int outstanding = 0;
    for (; outstanding < 8; ++outstanding) request(FXP_READDIR, body);
    bool end = false;
    while (outstanding) {
        r = receive();
        --outstanding;
        if (r.type != FXP_NAME) { end = true; continue; }
        for (uint32_t n = r.body.u32(); n; --n) {
            RemoteFile f;
            f.name = r.body.str();
            r.body.str();
            readAttributes(r.body, f);
            if (f.name != "." && f.name != "..") files.push_back(std::move(f));
        }
        if (!end) { request(FXP_READDIR, body); ++outstanding; }
    }
    request(FXP_CLOSE, body);
    receive();

    std::map<uint32_t, size_t> links;
    for (size_t i = 0; i < files.size(); ++i)
        if (files[i].isLink()) links[request(FXP_STAT, Writer().str(joinRemote(path, files[i].name)).b)] = i;
    for (size_t left = links.size(); left; --left) {
        r = receive();
        const auto it = links.find(r.id);
        if (it != links.end() && r.type == FXP_ATTRS) readAttributes(r.body, files[it->second]);
    }
    return files;
}
