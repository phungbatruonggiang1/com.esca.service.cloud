// TLS 1.2+ streams over OpenSSL for esca-cloud-client (SDD-21): the MQTT
// connection and HTTPS (client certificate optional, server verified against
// a CA file and the host name) and the onboarding server on 5500.

#pragma once

#include <chrono>
#include <cstdint>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

typedef struct ssl_ctx_st SSL_CTX;
typedef struct ssl_st SSL;

namespace esca::cloud {

struct TlsError : std::runtime_error {
    using std::runtime_error::runtime_error;
};

/// The last OpenSSL errors as text (cleared after reading).
std::string sslErrors();

struct ClientCredentials {
    std::string caFile;   ///< trust anchor for the server
    std::string certFile; ///< client certificate, empty for none
    std::string keyFile;
};

class TlsStream {
public:
    /// Connects and handshakes; checks the server name against `host`.
    static std::unique_ptr<TlsStream> connect(const std::string &host, uint16_t port, const ClientCredentials &cred,
                                              std::chrono::milliseconds timeout);
    ~TlsStream();
    TlsStream(const TlsStream &) = delete;
    TlsStream &operator=(const TlsStream &) = delete;

    int fd() const { return fd_; }
    void writeAll(const void *data, std::size_t n);
    void writeAll(const std::string &s) { writeAll(s.data(), s.size()); }
    /// Reads what is there (at most `max`); waits up to `timeout`. 0 bytes
    /// means the timeout passed; throws TlsError when the peer closed.
    std::size_t readSome(void *buf, std::size_t max, std::chrono::milliseconds timeout);
    /// Whether bytes are already decrypted and waiting (poll() would not see them).
    bool pending() const;
    /// One line without its '\n'; throws on close, timeout or a line over `max`.
    std::string readLine(std::chrono::milliseconds timeout, std::size_t max = 16384);
    void shutdown();

private:
    friend class TlsServer;
    TlsStream() = default;
    SSL_CTX *ctx_ = nullptr; ///< owned for client streams
    SSL *ssl_ = nullptr;
    int fd_ = -1;
    std::string lineBuf_;
};

class TlsServer {
public:
    TlsServer(const std::string &address, uint16_t port, const std::string &certFile, const std::string &keyFile);
    ~TlsServer();
    int fd() const { return fd_; }
    uint16_t port() const { return port_; }
    /// Waits up to `timeout` for a client and handshakes; nullptr on timeout.
    std::unique_ptr<TlsStream> accept(std::chrono::milliseconds timeout, std::string *peer = nullptr);

private:
    SSL_CTX *ctx_ = nullptr;
    int fd_ = -1;
    uint16_t port_ = 0;
};

} // namespace esca::cloud
