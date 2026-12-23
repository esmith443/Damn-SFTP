#pragma once
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <bcrypt.h>
#include <functional>
#include <mutex>
#include "wire.h"

enum : uint8_t {
    MSG_DISCONNECT = 1, MSG_IGNORE = 2, MSG_UNIMPLEMENTED = 3, MSG_DEBUG = 4,
    MSG_SERVICE_REQUEST = 5, MSG_SERVICE_ACCEPT = 6,
    MSG_KEXINIT = 20, MSG_NEWKEYS = 21, MSG_KEX_ECDH_INIT = 30, MSG_KEX_ECDH_REPLY = 31,
};

Bytes sha256(const Bytes& data);
std::wstring fingerprintOf(View hostKeyBlob);
bool constantTimeEqual(std::string_view a, std::string_view b);

class HostKey {
public:
    ~HostKey();
    HostKey() = default;
    HostKey(const HostKey&) = delete;
    HostKey& operator=(const HostKey&) = delete;

    static Bytes generate();
    bool load(const Bytes& privateBlob);
    const Bytes& publicBlob() const { return pub_; }
    Bytes sign(const Bytes& data);
    std::wstring fingerprint() const { return fingerprintOf(pub_); }
private:
    BCRYPT_KEY_HANDLE key_ = nullptr;
    Bytes pub_;
    std::mutex mutex_;
};

class Transport {
public:
    using TrustFn = std::function<bool(View hostKeyBlob)>;
    Transport(SOCKET s, HostKey& key) : sock_(s), hostKey_(&key) {}
    Transport(SOCKET s, TrustFn trust) : sock_(s), trust_(std::move(trust)) {}
    ~Transport();
    Transport(const Transport&) = delete;
    Transport& operator=(const Transport&) = delete;

    void handshake();
    View read();
    void send(View payload, View more = {});
    void flush();
    const std::string& peerVersion() const { return peerVersion_; }
    static constexpr size_t kMaxPacket = 256 * 1024;
    void setDeadline(ULONGLONG tick) { deadline_ = tick; }
    void clearDeadline(DWORD stallTimeoutMs = 0);

private:
    enum class Mode { None, Ctr, Gcm };
    struct Direction {
        Mode mode = Mode::None;
        BCRYPT_KEY_HANDLE key = nullptr;
        uint8_t iv[16]{};
        Bytes macKey;
        uint32_t seq = 0;
        uint64_t packets = 0;
        Bytes scratch;
    };

    void setReceiveTimeout(DWORD ms);
    uint8_t* peek(size_t n);
    std::string readVersion();
    View readPacket();
    Bytes readKexMessage(uint8_t expected);
    void sendKexInit();
    void keyExchange(const Bytes& peerInit);
    Bytes serverExchange(const Bytes& peerInit, Bytes& shared);
    Bytes clientExchange(const Bytes& peerInit, std::string_view kex, std::string_view hostAlg, Bytes& shared);
    void install(Direction& d, std::string_view cipher, const Bytes& secretAndHash, char ivId, char keyId, char macId);
    static void ctr(Direction& d, uint8_t* p, size_t n);
    static void gcm(Direction& d, bool encrypt, uint8_t* lengthField, uint8_t* body, size_t n, uint8_t* tag);
    static void countPacket(Direction& d);

    SOCKET sock_;
    HostKey* hostKey_ = nullptr;
    TrustFn trust_;
    ULONGLONG deadline_ = 0;
    Direction in_, out_;
    Bytes outbox_;
    Bytes rbuf_;
    size_t rpos_ = 0, rend_ = 0;
    std::string peerVersion_;
    Bytes trustedKey_;
    Bytes myInit_, sessionId_;
};
