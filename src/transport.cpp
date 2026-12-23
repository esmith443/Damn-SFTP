#include "transport.h"
#include <wincrypt.h>
#include <algorithm>

namespace {
constexpr std::string_view kServerVersion = "SSH-2.0-DamnSimpleSFTP_1.0";
constexpr std::string_view kClientVersion = "SSH-2.0-DamnFastSFTP_1.0";
constexpr std::string_view kKex = "ecdh-sha2-nistp256";
constexpr std::string_view kClientKex = "ecdh-sha2-nistp256,curve25519-sha256,curve25519-sha256@libssh.org";
constexpr std::string_view kClientHostKeyAlgs = "ecdsa-sha2-nistp256,rsa-sha2-256,rsa-sha2-512";
constexpr std::string_view kClientCiphers = "aes128-gcm@openssh.com,aes256-gcm@openssh.com,aes128-ctr,aes256-ctr";
constexpr std::string_view kHostKeyAlg = "ecdsa-sha2-nistp256";
constexpr std::string_view kCiphers = "aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes128-ctr";
constexpr std::string_view kMacs = "hmac-sha2-256";
constexpr size_t kReceiveBuffer = 1024 * 1024, kSendBatch = 256 * 1024;
constexpr size_t kTagSize = 16, kMacSize = 32, kBlock = 16;

void check(NTSTATUS st, const char* what) {
    if (st < 0) throw std::runtime_error(std::string("crypto failure: ") + what);
}

void randomBytes(void* p, size_t n) {
    check(BCryptGenRandom(nullptr, static_cast<PUCHAR>(p), ULONG(n), BCRYPT_USE_SYSTEM_PREFERRED_RNG), "random");
}

void hmac(const Bytes& key, uint32_t seq, const uint8_t* data, size_t n, uint8_t* out) {
    struct Hash {
        BCRYPT_HASH_HANDLE h = nullptr;
        ~Hash() { if (h) BCryptDestroyHash(h); }
    } hash;
    uint8_t s[4] = { uint8_t(seq >> 24), uint8_t(seq >> 16), uint8_t(seq >> 8), uint8_t(seq) };
    check(BCryptCreateHash(BCRYPT_HMAC_SHA256_ALG_HANDLE, &hash.h, nullptr, 0, const_cast<PUCHAR>(key.data()), ULONG(key.size()), 0), "hmac");
    check(BCryptHashData(hash.h, s, sizeof s, 0), "hmac");
    check(BCryptHashData(hash.h, const_cast<PUCHAR>(data), ULONG(n), 0), "hmac");
    check(BCryptFinishHash(hash.h, out, kMacSize, 0), "hmac");
}
struct KeyHandle {
    BCRYPT_KEY_HANDLE h = nullptr;
    ~KeyHandle() { if (h) BCryptDestroyKey(h); }
};

Bytes exportPoint(BCRYPT_KEY_HANDLE key) {
    uint8_t blob[sizeof(BCRYPT_ECCKEY_BLOB) + 64];
    ULONG n = 0;
    check(BCryptExportKey(key, nullptr, BCRYPT_ECCPUBLIC_BLOB, blob, sizeof blob, &n, 0), "export key");
    if (n != sizeof blob) throw std::runtime_error("unexpected key size");
    Bytes point{ 4 };
    point.insert(point.end(), blob + sizeof(BCRYPT_ECCKEY_BLOB), blob + n);
    return point;
}

bool contains(std::string_view list, std::string_view name) {
    while (true) {
        const size_t c = list.find(',');
        if (list.substr(0, c) == name) return true;
        if (c == list.npos) return false;
        list.remove_prefix(c + 1);
    }
}

std::string_view choose(std::string_view client, std::string_view server) {
    while (true) {
        const size_t c = client.find(',');
        const auto name = client.substr(0, c);
        if (!name.empty() && contains(server, name)) return name;
        if (c == client.npos) throw std::runtime_error("no encryption method in common with the other side");
        client.remove_prefix(c + 1);
    }
}

BCRYPT_ALG_HANDLE aesProvider(const wchar_t* mode) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    check(BCryptOpenAlgorithmProvider(&alg, BCRYPT_AES_ALGORITHM, nullptr, 0), "aes");
    check(BCryptSetProperty(alg, BCRYPT_CHAINING_MODE, reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(mode)),
                            ULONG((wcslen(mode) + 1) * sizeof(wchar_t)), 0), "aes mode");
    return alg;
}

Bytes hashWith(BCRYPT_ALG_HANDLE alg, const Bytes& data, size_t size) {
    Bytes out(size);
    check(BCryptHash(alg, nullptr, 0, const_cast<PUCHAR>(data.data()), ULONG(data.size()), out.data(), ULONG(size)), "hash");
    return out;
}

class Ecdh {
public:
    explicit Ecdh(bool x25519) : x25519_(x25519) {
        check(BCryptGenerateKeyPair(algorithm(), &mine_.h, x25519 ? 255 : 256, 0), "ecdh");
        check(BCryptFinalizeKeyPair(mine_.h, 0), "ecdh");
        pub_ = exportPoint(mine_.h);
        if (x25519) pub_ = Bytes(pub_.begin() + 1, pub_.begin() + 33);
    }
    const Bytes& publicValue() const { return pub_; }

    Bytes agree(std::string_view peer) const {
        uint8_t blob[sizeof(BCRYPT_ECCKEY_BLOB) + 64]{};
        const BCRYPT_ECCKEY_BLOB header{ ULONG(x25519_ ? BCRYPT_ECDH_PUBLIC_GENERIC_MAGIC : BCRYPT_ECDH_PUBLIC_P256_MAGIC), 32 };
        memcpy(blob, &header, sizeof header);
        if (x25519_) {
            if (peer.size() != 32) throw std::runtime_error("invalid key exchange value");
            memcpy(blob + sizeof header, peer.data(), 32);
        } else {
            if (peer.size() != 65 || peer[0] != 4) throw std::runtime_error("invalid key exchange value");
            memcpy(blob + sizeof header, peer.data() + 1, 64);
        }
        KeyHandle theirs;
        check(BCryptImportKeyPair(algorithm(), nullptr, BCRYPT_ECCPUBLIC_BLOB, &theirs.h, blob, sizeof blob, 0), "peer key");
        BCRYPT_SECRET_HANDLE secret = nullptr;
        check(BCryptSecretAgreement(mine_.h, theirs.h, &secret, 0), "ecdh");
        Bytes shared(32);
        ULONG n = 0;
        const NTSTATUS st = BCryptDeriveKey(secret, BCRYPT_KDF_RAW_SECRET, nullptr, shared.data(), 32, &n, 0);
        BCryptDestroySecret(secret);
        check(st, "ecdh");
        if (n != 32) throw std::runtime_error("crypto failure: ecdh");
        std::reverse(shared.begin(), shared.end());
        if (std::all_of(shared.begin(), shared.end(), [](uint8_t b) { return b == 0; }))
            throw std::runtime_error("invalid key exchange value");
        return shared;
    }

private:
    BCRYPT_ALG_HANDLE algorithm() const {
        if (!x25519_) return BCRYPT_ECDH_P256_ALG_HANDLE;
        static const BCRYPT_ALG_HANDLE curve = [] {
            BCRYPT_ALG_HANDLE alg = nullptr;
            check(BCryptOpenAlgorithmProvider(&alg, BCRYPT_ECDH_ALGORITHM, nullptr, 0), "curve25519");
            check(BCryptSetProperty(alg, BCRYPT_ECC_CURVE_NAME, reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(BCRYPT_ECC_CURVE_25519)),
                                    sizeof BCRYPT_ECC_CURVE_25519, 0), "curve25519");
            return alg;
        }();
        return curve;
    }
    bool x25519_;
    KeyHandle mine_;
    Bytes pub_;
};

std::string_view trimZeros(std::string_view s) {
    while (!s.empty() && s[0] == 0) s.remove_prefix(1);
    return s;
}

void putNumber(uint8_t* dst, size_t size, std::string_view number) {
    number = trimZeros(number);
    if (number.size() > size) throw std::runtime_error("invalid server signature");
    memset(dst, 0, size - number.size());
    memcpy(dst + size - number.size(), number.data(), number.size());
}

void verifyHostSignature(View keyBlob, std::string_view signature, std::string_view algorithm, const Bytes& data) {
    Reader k(keyBlob), s(reinterpret_cast<const uint8_t*>(signature.data()), signature.size());
    const auto keyType = k.str();
    if (s.str() != algorithm) throw std::runtime_error("unexpected server signature type");
    const auto sig = s.str();
    KeyHandle key;
    NTSTATUS st = -1;
    if (algorithm == "ecdsa-sha2-nistp256" && keyType == algorithm) {
        const auto curve = k.str(), point = k.str();
        if (curve != "nistp256" || point.size() != 65 || point[0] != 4) throw std::runtime_error("invalid server key");
        uint8_t blob[sizeof(BCRYPT_ECCKEY_BLOB) + 64];
        const BCRYPT_ECCKEY_BLOB header{ BCRYPT_ECDSA_PUBLIC_P256_MAGIC, 32 };
        memcpy(blob, &header, sizeof header);
        memcpy(blob + sizeof header, point.data() + 1, 64);
        check(BCryptImportKeyPair(BCRYPT_ECDSA_P256_ALG_HANDLE, nullptr, BCRYPT_ECCPUBLIC_BLOB, &key.h, blob, sizeof blob, 0), "server key");
        Reader rs(reinterpret_cast<const uint8_t*>(sig.data()), sig.size());
        uint8_t raw[64];
        putNumber(raw, 32, rs.str());
        putNumber(raw + 32, 32, rs.str());
        Bytes hash = hashWith(BCRYPT_SHA256_ALG_HANDLE, data, 32);
        st = BCryptVerifySignature(key.h, nullptr, hash.data(), 32, raw, sizeof raw, 0);
    } else if (algorithm.starts_with("rsa-sha2-") && keyType == "ssh-rsa") {
        const auto e = trimZeros(k.str()), n = trimZeros(k.str());
        if (e.empty() || e.size() > 8 || n.size() < 256 || n.size() > 2048) throw std::runtime_error("invalid or too weak server key");
        const BCRYPT_RSAKEY_BLOB header{ BCRYPT_RSAPUBLIC_MAGIC, ULONG(n.size() * 8), ULONG(e.size()), ULONG(n.size()), 0, 0 };
        Bytes blob(reinterpret_cast<const uint8_t*>(&header), reinterpret_cast<const uint8_t*>(&header + 1));
        blob.insert(blob.end(), e.begin(), e.end());
        blob.insert(blob.end(), n.begin(), n.end());
        check(BCryptImportKeyPair(BCRYPT_RSA_ALG_HANDLE, nullptr, BCRYPT_RSAPUBLIC_BLOB, &key.h, blob.data(), ULONG(blob.size()), 0), "server key");
        const bool sha512 = algorithm == "rsa-sha2-512";
        Bytes hash = hashWith(sha512 ? BCRYPT_SHA512_ALG_HANDLE : BCRYPT_SHA256_ALG_HANDLE, data, sha512 ? 64 : 32), raw(n.size());
        putNumber(raw.data(), raw.size(), sig);
        BCRYPT_PKCS1_PADDING_INFO padding{ sha512 ? BCRYPT_SHA512_ALGORITHM : BCRYPT_SHA256_ALGORITHM };
        st = BCryptVerifySignature(key.h, &padding, hash.data(), ULONG(hash.size()), raw.data(), ULONG(raw.size()), BCRYPT_PAD_PKCS1);
    }
    if (st != 0) throw std::runtime_error("the server could not prove its identity");
}
}

Bytes sha256(const Bytes& data) {
    return hashWith(BCRYPT_SHA256_ALG_HANDLE, data, 32);
}

bool constantTimeEqual(std::string_view a, std::string_view b) {
    const Bytes x = sha256(Bytes(a.begin(), a.end())), y = sha256(Bytes(b.begin(), b.end()));
    uint8_t diff = 0;
    for (size_t i = 0; i < x.size(); ++i) diff |= x[i] ^ y[i];
    return diff == 0;
}

HostKey::~HostKey() { if (key_) BCryptDestroyKey(key_); }

Bytes HostKey::generate() {
    KeyHandle k;
    check(BCryptGenerateKeyPair(BCRYPT_ECDSA_P256_ALG_HANDLE, &k.h, 256, 0), "generate host key");
    check(BCryptFinalizeKeyPair(k.h, 0), "generate host key");
    Bytes blob(sizeof(BCRYPT_ECCKEY_BLOB) + 96);
    ULONG n = 0;
    check(BCryptExportKey(k.h, nullptr, BCRYPT_ECCPRIVATE_BLOB, blob.data(), ULONG(blob.size()), &n, 0), "export host key");
    blob.resize(n);
    return blob;
}

bool HostKey::load(const Bytes& blob) {
    BCRYPT_KEY_HANDLE k = nullptr;
    if (BCryptImportKeyPair(BCRYPT_ECDSA_P256_ALG_HANDLE, nullptr, BCRYPT_ECCPRIVATE_BLOB, &k,
                            const_cast<PUCHAR>(blob.data()), ULONG(blob.size()), 0) < 0)
        return false;
    if (key_) BCryptDestroyKey(key_);
    key_ = k;
    pub_ = Writer().str(kHostKeyAlg).str("nistp256").str(exportPoint(k)).b;
    return true;
}

Bytes HostKey::sign(const Bytes& data) {
    Bytes hash = sha256(data);
    uint8_t rs[64];
    ULONG n = 0;
    {
        std::lock_guard lock(mutex_);
        check(BCryptSignHash(key_, nullptr, hash.data(), ULONG(hash.size()), rs, sizeof rs, &n, 0), "sign");
    }
    const Bytes sig = Writer().mpint(rs, 32).mpint(rs + 32, 32).b;
    return Writer().str(kHostKeyAlg).str(sig).b;
}

std::wstring fingerprintOf(View hostKeyBlob) {
    const Bytes h = sha256(Bytes(hostKeyBlob.begin(), hostKeyBlob.end()));
    wchar_t text[64];
    DWORD n = 64;
    CryptBinaryToStringW(h.data(), DWORD(h.size()), CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, text, &n);
    std::wstring s(text, n);
    while (!s.empty() && s.back() == L'=') s.pop_back();
    return L"SHA256:" + s;
}

Transport::~Transport() {
    if (in_.key) BCryptDestroyKey(in_.key);
    if (out_.key) BCryptDestroyKey(out_.key);
}

uint8_t* Transport::peek(size_t n) {
    while (rend_ - rpos_ < n) {
        flush();
        if (deadline_) {
            const ULONGLONG now = GetTickCount64();
            if (now >= deadline_) throw std::runtime_error("login timed out");
            setReceiveTimeout(DWORD(deadline_ - now));
        }
        if (rbuf_.empty()) rbuf_.resize(kReceiveBuffer);
        if (rpos_ == rend_) rpos_ = rend_ = 0;
        if (rbuf_.size() - rpos_ < n) {
            memmove(rbuf_.data(), rbuf_.data() + rpos_, rend_ - rpos_);
            rend_ -= rpos_;
            rpos_ = 0;
        }
        const int got = recv(sock_, reinterpret_cast<char*>(rbuf_.data() + rend_), int(rbuf_.size() - rend_), 0);
        if (got < 0 && WSAGetLastError() == WSAETIMEDOUT) throw std::runtime_error(deadline_ ? "login timed out" : "the connection stalled");
        if (got <= 0) throw std::runtime_error("connection closed");
        rend_ += size_t(got);
    }
    return rbuf_.data() + rpos_;
}
void Transport::setReceiveTimeout(DWORD ms) {
    setsockopt(sock_, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&ms), sizeof ms);
}

void Transport::clearDeadline(DWORD stallTimeoutMs) {
    deadline_ = 0;
    setReceiveTimeout(stallTimeoutMs);
}

void Transport::flush() {
    for (size_t pos = 0; pos < outbox_.size();) {
        const int sent = ::send(sock_, reinterpret_cast<const char*>(outbox_.data() + pos), int(outbox_.size() - pos), 0);
        if (sent <= 0) throw std::runtime_error("connection closed");
        pos += size_t(sent);
    }
    outbox_.clear();
}
void Transport::ctr(Direction& d, uint8_t* p, size_t n) {
    if (d.scratch.size() < n) d.scratch.resize(n);
    uint64_t counter[2];
    memcpy(counter, d.iv, kBlock);
    uint64_t hi = _byteswap_uint64(counter[0]), lo = _byteswap_uint64(counter[1]);
    for (size_t i = 0; i < n; i += kBlock) {
        const uint64_t block[2] = { _byteswap_uint64(hi), _byteswap_uint64(lo) };
        memcpy(d.scratch.data() + i, block, kBlock);
        if (++lo == 0) ++hi;
    }
    counter[0] = _byteswap_uint64(hi);
    counter[1] = _byteswap_uint64(lo);
    memcpy(d.iv, counter, kBlock);
    ULONG out = 0;
    check(BCryptEncrypt(d.key, d.scratch.data(), ULONG(n), nullptr, nullptr, 0, d.scratch.data(), ULONG(n), &out, 0), "ctr");
    for (size_t i = 0; i < n; ++i) p[i] ^= d.scratch[i];
}

void Transport::gcm(Direction& d, bool encrypt, uint8_t* lengthField, uint8_t* body, size_t n, uint8_t* tag) {
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
    BCRYPT_INIT_AUTH_MODE_INFO(info);
    info.pbNonce = d.iv;
    info.cbNonce = 12;
    info.pbAuthData = lengthField;
    info.cbAuthData = 4;
    info.pbTag = tag;
    info.cbTag = kTagSize;
    ULONG out = 0;
    const NTSTATUS st = encrypt
        ? BCryptEncrypt(d.key, body, ULONG(n), &info, nullptr, 0, body, ULONG(n), &out, 0)
        : BCryptDecrypt(d.key, body, ULONG(n), &info, nullptr, 0, body, ULONG(n), &out, 0);
    if (st < 0) throw std::runtime_error("packet failed integrity check");
    for (int k = 11; k >= 4 && ++d.iv[k] == 0; --k) {}
}

void Transport::countPacket(Direction& d) {
    ++d.seq;
    if (++d.packets >= 0xFFFFFFF0ull) throw std::runtime_error("too much data without a key exchange");
}

void Transport::send(View payload, View more) {
    const size_t size = payload.size() + more.size();
    const size_t block = out_.mode == Mode::None ? 8 : kBlock;
    const size_t counted = (out_.mode == Mode::Gcm ? 0 : 4) + 1 + size;
    size_t pad = block - counted % block;
    if (pad < 4) pad += block;
    const size_t length = 1 + size + pad;

    const size_t start = outbox_.size();
    outbox_.reserve(kSendBatch + kMaxPacket);
    const uint8_t head[5] = { uint8_t(length >> 24), uint8_t(length >> 16), uint8_t(length >> 8), uint8_t(length), uint8_t(pad) };
    uint8_t padding[2 * kBlock];
    randomBytes(padding, pad);
    outbox_.insert(outbox_.end(), head, head + sizeof head);
    outbox_.insert(outbox_.end(), payload.begin(), payload.end());
    outbox_.insert(outbox_.end(), more.begin(), more.end());
    outbox_.insert(outbox_.end(), padding, padding + pad);

    if (out_.mode == Mode::Gcm) {
        outbox_.resize(outbox_.size() + kTagSize);
        uint8_t* p = outbox_.data() + start;
        gcm(out_, true, p, p + 4, length, p + 4 + length);
    } else if (out_.mode == Mode::Ctr) {
        outbox_.resize(outbox_.size() + kMacSize);
        uint8_t* p = outbox_.data() + start;
        hmac(out_.macKey, out_.seq, p, 4 + length, p + 4 + length);
        ctr(out_, p, 4 + length);
    }
    countPacket(out_);
    if (outbox_.size() >= kSendBatch) flush();
}

View Transport::readPacket() {
    const size_t first = in_.mode == Mode::Ctr ? kBlock : 4;
    const size_t trailer = in_.mode == Mode::Gcm ? kTagSize : in_.mode == Mode::Ctr ? kMacSize : 0;
    uint8_t* p = peek(first);
    if (in_.mode == Mode::Ctr) ctr(in_, p, first);

    const size_t length = Reader(p, 4).u32();
    const size_t aligned = in_.mode == Mode::Gcm ? length : length + 4;
    if (length < 12 || length > kMaxPacket || aligned % (in_.mode == Mode::None ? 8 : kBlock))
        throw std::runtime_error("invalid packet length");

    p = peek(4 + length + trailer);
    rpos_ += 4 + length + trailer;
    if (in_.mode == Mode::Gcm) {
        gcm(in_, false, p, p + 4, length, p + 4 + length);
    } else if (in_.mode == Mode::Ctr) {
        uint8_t want[kMacSize];
        ctr(in_, p + first, 4 + length - first);
        hmac(in_.macKey, in_.seq, p, 4 + length, want);
        const uint8_t* got = p + 4 + length;
        uint8_t diff = 0;
        for (size_t i = 0; i < kMacSize; ++i) diff |= got[i] ^ want[i];
        if (diff) throw std::runtime_error("packet failed integrity check");
    }
    countPacket(in_);

    const size_t pad = p[4];
    if (pad < 4 || pad + 2 > length) throw std::runtime_error("invalid padding");
    return View(p + 5, length - 1 - pad);
}

View Transport::read() {
    while (true) {
        const View m = readPacket();
        switch (m[0]) {
        case MSG_IGNORE: case MSG_DEBUG: case MSG_UNIMPLEMENTED: break;
        case MSG_DISCONNECT: throw std::runtime_error("connection closed");
        case MSG_KEXINIT: {
            const Bytes init(m.begin(), m.end());
            sendKexInit();
            keyExchange(init);
            break;
        }
        default: return m;
        }
    }
}
Bytes Transport::readKexMessage(uint8_t expected) {
    while (true) {
        const View m = readPacket();
        if (m[0] == expected) return Bytes(m.begin(), m.end());
        if (m[0] == MSG_DISCONNECT) throw std::runtime_error("connection closed");
        if (m[0] != MSG_IGNORE && m[0] != MSG_DEBUG && m[0] != MSG_UNIMPLEMENTED)
            throw std::runtime_error("unexpected message during key exchange");
    }
}

std::string Transport::readVersion() {
    for (int lines = 0; lines < (hostKey_ ? 1 : 50); ++lines) {
        std::string line;
        for (char c = 0; c != '\n';) {
            c = char(*peek(1));
            ++rpos_;
            if (c != '\n') line += c;
            if (line.size() > (hostKey_ ? 255u : 8192u)) break;
        }
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.starts_with("SSH-2.0-") || (!hostKey_ && line.starts_with("SSH-1.99-"))) return line;
        if (line.starts_with("SSH-")) break;
    }
    throw std::runtime_error(hostKey_ ? "not an SSH client" : "not an SSH server");
}

void Transport::handshake() {
    const std::string hello = std::string(hostKey_ ? kServerVersion : kClientVersion) + "\r\n";
    outbox_.assign(hello.begin(), hello.end());
    sendKexInit();
    peerVersion_ = readVersion();
    keyExchange(readKexMessage(MSG_KEXINIT));
}

void Transport::sendKexInit() {
    uint8_t cookie[16];
    randomBytes(cookie, sizeof cookie);
    const auto kex = hostKey_ ? kKex : kClientKex, hostKeys = hostKey_ ? kHostKeyAlg : kClientHostKeyAlgs;
    const auto ciphers = hostKey_ ? kCiphers : kClientCiphers;
    Writer w(MSG_KEXINIT);
    w.raw(cookie, 16).str(kex).str(hostKeys).str(ciphers).str(ciphers).str(kMacs).str(kMacs);
    w.str("none").str("none").str("").str("").u8(0).u32(0);
    myInit_ = w.b;
    send(myInit_);
}

void Transport::keyExchange(const Bytes& peerInit) {
    const bool server = hostKey_ != nullptr;
    Reader pr(peerInit), mr(myInit_);
    pr.skip(17);
    mr.skip(17);
    std::string_view peer[10], mine[10];
    for (auto& s : peer) s = pr.str();
    for (auto& s : mine) s = mr.str();
    const bool guessFollows = pr.u8() != 0;

    const auto pick = [&](int i) { return server ? choose(peer[i], mine[i]) : choose(mine[i], peer[i]); };
    const auto kex = pick(0), hostAlg = pick(1), toServer = pick(2), toClient = pick(3);
    if (toServer.ends_with("-ctr")) pick(4);
    if (toClient.ends_with("-ctr")) pick(5);
    pick(6);
    pick(7);
    if (guessFollows && (peer[0].substr(0, peer[0].find(',')) != mine[0].substr(0, mine[0].find(',')) ||
                         peer[1].substr(0, peer[1].find(',')) != mine[1].substr(0, mine[1].find(','))))
        readPacket();

    Bytes shared;
    const Bytes hash = server ? serverExchange(peerInit, shared) : clientExchange(peerInit, kex, hostAlg, shared);
    if (sessionId_.empty()) sessionId_ = hash;
    send(Writer(MSG_NEWKEYS).b);

    Writer kh;
    kh.mpint(shared.data(), shared.size()).raw(hash.data(), hash.size());
    SecureZeroMemory(shared.data(), shared.size());
    const auto installToClient = [&](Direction& d) { install(d, toClient, kh.b, 'B', 'D', 'F'); };
    const auto installToServer = [&](Direction& d) { install(d, toServer, kh.b, 'A', 'C', 'E'); };
    server ? installToClient(out_) : installToServer(out_);
    readKexMessage(MSG_NEWKEYS);
    server ? installToServer(in_) : installToClient(in_);
    SecureZeroMemory(kh.b.data(), kh.b.size());
}

Bytes Transport::serverExchange(const Bytes& peerInit, Bytes& shared) {
    const Bytes init = readKexMessage(MSG_KEX_ECDH_INIT);
    Reader r(init);
    r.u8();
    const auto clientPoint = r.str();
    const Ecdh ecdh(false);
    shared = ecdh.agree(clientPoint);

    Writer h;
    h.str(peerVersion_).str(kServerVersion).str(peerInit).str(myInit_).str(hostKey_->publicBlob());
    h.str(clientPoint).str(ecdh.publicValue()).mpint(shared.data(), shared.size());
    const Bytes hash = sha256(h.b);
    send(Writer(MSG_KEX_ECDH_REPLY).str(hostKey_->publicBlob()).str(ecdh.publicValue()).str(hostKey_->sign(hash)).b);
    return hash;
}

Bytes Transport::clientExchange(const Bytes& peerInit, std::string_view kex, std::string_view hostAlg, Bytes& shared) {
    const Ecdh ecdh(kex.starts_with("curve25519"));
    send(Writer(MSG_KEX_ECDH_INIT).str(ecdh.publicValue()).b);
    const Bytes reply = readKexMessage(MSG_KEX_ECDH_REPLY);
    Reader r(reply);
    r.u8();
    const auto key = r.str(), serverPoint = r.str(), signature = r.str();
    shared = ecdh.agree(serverPoint);

    Writer h;
    h.str(kClientVersion).str(peerVersion_).str(myInit_).str(peerInit).str(key);
    h.str(ecdh.publicValue()).str(serverPoint).mpint(shared.data(), shared.size());
    const Bytes hash = sha256(h.b);
    const View keyBlob(reinterpret_cast<const uint8_t*>(key.data()), key.size());
    verifyHostSignature(keyBlob, signature, hostAlg, hash);
    if (trustedKey_.empty()) {
        if (!trust_(keyBlob)) throw std::runtime_error("the server's identity was not accepted");
        trustedKey_.assign(keyBlob.begin(), keyBlob.end());
        trust_ = nullptr;
    } else if (!std::equal(keyBlob.begin(), keyBlob.end(), trustedKey_.begin(), trustedKey_.end())) {
        throw std::runtime_error("the server's identity changed during the connection");
    }
    return hash;
}
void Transport::install(Direction& d, std::string_view cipher, const Bytes& kh, char ivId, char keyId, char macId) {
    static const BCRYPT_ALG_HANDLE ecbAlg = aesProvider(BCRYPT_CHAIN_MODE_ECB);
    static const BCRYPT_ALG_HANDLE gcmAlg = aesProvider(BCRYPT_CHAIN_MODE_GCM);
    const auto derive = [&](char id) {
        return sha256(Writer().raw(kh.data(), kh.size()).u8(uint8_t(id)).raw(sessionId_.data(), sessionId_.size()).b);
    };
    d.mode = cipher.ends_with("-ctr") ? Mode::Ctr : Mode::Gcm;
    const ULONG keySize = cipher.starts_with("aes256") ? 32 : 16;
    Bytes key = derive(keyId);
    if (d.key) BCryptDestroyKey(d.key);
    d.key = nullptr;
    check(BCryptGenerateSymmetricKey(d.mode == Mode::Ctr ? ecbAlg : gcmAlg, &d.key, nullptr, 0, key.data(), keySize, 0), "aes key");
    SecureZeroMemory(key.data(), key.size());
    memcpy(d.iv, derive(ivId).data(), sizeof d.iv);
    d.macKey = derive(macId);
    d.packets = 0;
}
