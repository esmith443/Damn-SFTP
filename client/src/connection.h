#pragma once
#include "../../src/transport.h"
#include <atomic>
#include <memory>
#include <optional>

enum : uint8_t {
    FXP_INIT = 1, FXP_VERSION = 2, FXP_OPEN = 3, FXP_CLOSE = 4, FXP_READ = 5, FXP_WRITE = 6, FXP_LSTAT = 7,
    FXP_SETSTAT = 9, FXP_FSETSTAT = 10, FXP_OPENDIR = 11, FXP_READDIR = 12, FXP_REMOVE = 13, FXP_MKDIR = 14,
    FXP_REALPATH = 16, FXP_STAT = 17, FXP_RENAME = 18, FXP_STATUS = 101, FXP_HANDLE = 102, FXP_DATA = 103,
    FXP_NAME = 104, FXP_ATTRS = 105, FXP_EXTENDED = 200, FXP_EXTENDED_REPLY = 201,
};

struct Account {
    std::string host;
    uint16_t port = 22;
    std::string user, password;
    Transport::TrustFn trust;
};

struct LoginError : std::runtime_error { using runtime_error::runtime_error; };

struct ServerError : std::runtime_error { using runtime_error::runtime_error; };

struct RemoteFile {
    std::string name;
    uint64_t size = 0;
    uint32_t modified = 0, mode = 0;
    bool isDir() const { return (mode & 0170000) == 0040000; }
    bool isLink() const { return (mode & 0170000) == 0120000; }
    bool isRegular() const { return (mode & 0170000) == 0100000 || (mode & 0170000) == 0; }
};

void readAttributes(Reader& r, RemoteFile& f);
std::string joinRemote(const std::string& folder, const std::string& name);

class Connection {
public:
    struct Reply {
        uint8_t type;
        uint32_t id;
        Reader body;
    };

    ~Connection();
    Connection() = default;
    Connection(const Connection&) = delete;
    Connection& operator=(const Connection&) = delete;

    void open(const Account& account);
    void abort();

    uint32_t request(uint8_t type, const Bytes& body);
    std::optional<uint32_t> requestWrite(const std::string& handle, uint64_t offset, uint32_t length,
                                         const std::function<bool(uint8_t*)>& fill);
    Reply receive();

    uint32_t maxRead() const { return maxRead_; }
    uint32_t maxWrite() const { return maxWrite_; }
    bool canReplace() const { return canReplace_; }
    bool isDamnSimple() const { return transport_->peerVersion().find("DamnSimpleSFTP") != std::string::npos; }
    uint32_t maxHandles() const { return maxHandles_; }

    std::string realPath(const std::string& path);
    RemoteFile stat(const std::string& path);
    std::vector<RemoteFile> list(const std::string& path);

private:
    void connectSocket(const Account& account);
    void login(const Account& account);
    void openChannel();
    View readMessage(uint8_t& type);
    void sendRequests();
    void pump();
    Reply parse(View packet);

    std::atomic<SOCKET> sock_{ INVALID_SOCKET };
    std::atomic<bool> aborted_{ false };
    std::unique_ptr<Transport> transport_;
    uint32_t remoteId_ = 0, remoteMax_ = 0, consumed_ = 0, nextId_ = 0;
    uint64_t remoteWindow_ = 0;
    uint32_t maxRead_ = 32 * 1024, maxWrite_ = 32 * 1024, maxHandles_ = 64;
    bool canReplace_ = false;
    Bytes requests_;
    size_t requestsPos_ = 0;
    View current_;
    Bytes partial_;
    bool partialDelivered_ = false;
};
