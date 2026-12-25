#include "tls.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

namespace esca::cloud {

namespace {

bool waitFd(int fd, short events, std::chrono::milliseconds timeout)
{
    pollfd p { fd, events, 0 };
    int r;
    do {
        r = ::poll(&p, 1, static_cast<int>(timeout.count()));
    } while (r < 0 && errno == EINTR);
    return r > 0;
}

int connectTcp(const std::string &host, uint16_t port, std::chrono::milliseconds timeout)
{
    addrinfo hints {}, *res = nullptr;
    hints.ai_socktype = SOCK_STREAM;
    const int g = getaddrinfo(host.c_str(), std::to_string(port).c_str(), &hints, &res);
    if (g != 0)
        throw TlsError("cannot resolve " + host + ": " + gai_strerror(g));
    int fd = -1;
    std::string err = "no address";
    for (addrinfo *a = res; a && fd < 0; a = a->ai_next) {
        fd = ::socket(a->ai_family, a->ai_socktype | SOCK_CLOEXEC | SOCK_NONBLOCK, a->ai_protocol);
        if (fd < 0)
            continue;
        if (::connect(fd, a->ai_addr, a->ai_addrlen) < 0 && errno != EINPROGRESS) {
            err = std::strerror(errno);
            ::close(fd);
            fd = -1;
            continue;
        }
        int soerr = 0;
        socklen_t len = sizeof soerr;
        if (!waitFd(fd, POLLOUT, timeout) || getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &len) < 0 || soerr) {
            err = soerr ? std::strerror(soerr) : "timeout";
            ::close(fd);
            fd = -1;
        }
    }
    freeaddrinfo(res);
    if (fd < 0)
        throw TlsError("cannot connect to " + host + ":" + std::to_string(port) + ": " + err);
    const int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    return fd;
}

/// Runs an SSL call that may want to read or write on a non-blocking socket.
template <typename F> int drive(SSL *ssl, int fd, F op, std::chrono::milliseconds timeout)
{
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    for (;;) {
        const int r = op();
        if (r > 0)
            return r;
        const int e = SSL_get_error(ssl, r);
        // A closed or broken connection is reported as such, never as a timeout.
        if (e == SSL_ERROR_ZERO_RETURN)
            return 0;
        if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE)
            return -1;
        const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now());
        if (left.count() <= 0)
            return -2;
        waitFd(fd, e == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT, left);
    }
}

} // namespace

std::string sslErrors()
{
    std::string out;
    unsigned long e;
    while ((e = ERR_get_error()) != 0) {
        char b[256];
        ERR_error_string_n(e, b, sizeof b);
        if (!out.empty())
            out += "; ";
        out += b;
    }
    return out.empty() ? std::string("TLS error") : out;
}

std::unique_ptr<TlsStream> TlsStream::connect(const std::string &host, uint16_t port, const ClientCredentials &cred,
                                              std::chrono::milliseconds timeout)
{
    std::unique_ptr<TlsStream> s(new TlsStream);
    s->ctx_ = SSL_CTX_new(TLS_client_method());
    if (!s->ctx_)
        throw TlsError(sslErrors());
    SSL_CTX_set_min_proto_version(s->ctx_, TLS1_2_VERSION);
    SSL_CTX_set_verify(s->ctx_, SSL_VERIFY_PEER, nullptr);
    if (SSL_CTX_load_verify_locations(s->ctx_, cred.caFile.c_str(), nullptr) != 1)
        throw TlsError("cannot load CA " + cred.caFile + ": " + sslErrors());
    if (!cred.certFile.empty()) {
        if (SSL_CTX_use_certificate_chain_file(s->ctx_, cred.certFile.c_str()) != 1 ||
            SSL_CTX_use_PrivateKey_file(s->ctx_, cred.keyFile.c_str(), SSL_FILETYPE_PEM) != 1 ||
            SSL_CTX_check_private_key(s->ctx_) != 1)
            throw TlsError("cannot load the device certificate: " + sslErrors());
    }
    s->fd_ = connectTcp(host, port, timeout);
    s->ssl_ = SSL_new(s->ctx_);
    SSL_set_fd(s->ssl_, s->fd_);
    // SNI for names; the certificate must match the name or the address.
    in6_addr a6;
    in_addr a4;
    const bool isIp = inet_pton(AF_INET, host.c_str(), &a4) == 1 || inet_pton(AF_INET6, host.c_str(), &a6) == 1;
    if (!isIp)
        SSL_set_tlsext_host_name(s->ssl_, host.c_str());
    X509_VERIFY_PARAM *param = SSL_get0_param(s->ssl_);
    if (isIp)
        X509_VERIFY_PARAM_set1_ip_asc(param, host.c_str());
    else
        X509_VERIFY_PARAM_set1_host(param, host.c_str(), 0);
    const int r = drive(s->ssl_, s->fd_, [&] { return SSL_connect(s->ssl_); }, timeout);
    if (r != 1) {
        const long v = SSL_get_verify_result(s->ssl_);
        if (v != X509_V_OK)
            throw TlsError("server certificate refused: " + std::string(X509_verify_cert_error_string(v)));
        throw TlsError(r == -2 ? "TLS handshake timed out" : "TLS handshake failed: " + sslErrors());
    }
    return s;
}

TlsStream::~TlsStream()
{
    if (ssl_)
        SSL_free(ssl_);
    if (ctx_)
        SSL_CTX_free(ctx_);
    if (fd_ >= 0)
        ::close(fd_);
}

void TlsStream::writeAll(const void *data, std::size_t n)
{
    const auto *p = static_cast<const char *>(data);
    while (n > 0) {
        std::size_t done = 0;
        const int r = drive(ssl_, fd_, [&] { return SSL_write_ex(ssl_, p, n, &done) == 1 ? 1 : -1; },
                            std::chrono::seconds(30));
        if (r <= 0)
            throw TlsError("TLS write failed");
        p += done;
        n -= done;
    }
}

bool TlsStream::pending() const
{
    return SSL_pending(ssl_) > 0 || !lineBuf_.empty();
}

std::size_t TlsStream::readSome(void *buf, std::size_t max, std::chrono::milliseconds timeout)
{
    if (!lineBuf_.empty()) {
        const std::size_t n = std::min(max, lineBuf_.size());
        std::memcpy(buf, lineBuf_.data(), n);
        lineBuf_.erase(0, n);
        return n;
    }
    std::size_t got = 0;
    const int r = drive(ssl_, fd_, [&] { return SSL_read_ex(ssl_, buf, max, &got) == 1 ? 1 : 0; }, timeout);
    if (r == -2)
        return 0;
    if (r <= 0) {
        // drive() maps a clean close to 0 and errors to -1; both end the stream.
        throw TlsError("connection closed");
    }
    return got;
}

std::string TlsStream::readLine(std::chrono::milliseconds timeout, std::size_t max)
{
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    for (;;) {
        const auto nl = lineBuf_.find('\n');
        if (nl != std::string::npos) {
            std::string line = lineBuf_.substr(0, nl);
            lineBuf_.erase(0, nl + 1);
            if (!line.empty() && line.back() == '\r')
                line.pop_back();
            return line;
        }
        if (lineBuf_.size() > max)
            throw TlsError("line too long");
        const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now());
        if (left.count() <= 0)
            throw TlsError("timeout");
        char b[4096];
        std::size_t got = 0;
        const int r = drive(ssl_, fd_, [&] { return SSL_read_ex(ssl_, b, sizeof b, &got) == 1 ? 1 : 0; }, left);
        if (r == -2)
            throw TlsError("timeout");
        if (r <= 0)
            throw TlsError("connection closed");
        lineBuf_.append(b, got);
    }
}

void TlsStream::shutdown()
{
    if (ssl_)
        SSL_shutdown(ssl_);
}

TlsServer::TlsServer(const std::string &address, uint16_t port, const std::string &certFile, const std::string &keyFile)
{
    ctx_ = SSL_CTX_new(TLS_server_method());
    if (!ctx_)
        throw TlsError(sslErrors());
    SSL_CTX_set_min_proto_version(ctx_, TLS1_2_VERSION);
    if (SSL_CTX_use_certificate_chain_file(ctx_, certFile.c_str()) != 1 ||
        SSL_CTX_use_PrivateKey_file(ctx_, keyFile.c_str(), SSL_FILETYPE_PEM) != 1)
        throw TlsError("cannot load the onboarding certificate: " + sslErrors());
    sockaddr_in a {};
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    if (inet_pton(AF_INET, address.c_str(), &a.sin_addr) != 1)
        throw TlsError("not an IPv4 address: " + address);
    fd_ = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    const int one = 1;
    setsockopt(fd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (::bind(fd_, reinterpret_cast<sockaddr *>(&a), sizeof a) < 0 || ::listen(fd_, 2) < 0) {
        const std::string e = std::strerror(errno);
        ::close(fd_);
        SSL_CTX_free(ctx_);
        throw TlsError("cannot listen on " + address + ":" + std::to_string(port) + ": " + e);
    }
    socklen_t len = sizeof a;
    getsockname(fd_, reinterpret_cast<sockaddr *>(&a), &len);
    port_ = ntohs(a.sin_port);
}

TlsServer::~TlsServer()
{
    if (fd_ >= 0)
        ::close(fd_);
    if (ctx_)
        SSL_CTX_free(ctx_);
}

std::unique_ptr<TlsStream> TlsServer::accept(std::chrono::milliseconds timeout, std::string *peer)
{
    if (!waitFd(fd_, POLLIN, timeout))
        return nullptr;
    sockaddr_in a {};
    socklen_t len = sizeof a;
    const int fd = ::accept4(fd_, reinterpret_cast<sockaddr *>(&a), &len, SOCK_CLOEXEC | SOCK_NONBLOCK);
    if (fd < 0)
        return nullptr;
    if (peer) {
        char b[INET_ADDRSTRLEN];
        *peer = inet_ntop(AF_INET, &a.sin_addr, b, sizeof b) ? b : "?";
    }
    std::unique_ptr<TlsStream> s(new TlsStream);
    s->fd_ = fd;
    s->ssl_ = SSL_new(ctx_);
    SSL_set_fd(s->ssl_, fd);
    if (drive(s->ssl_, fd, [&] { return SSL_accept(s->ssl_); }, std::chrono::seconds(10)) != 1)
        throw TlsError("onboarding handshake failed: " + sslErrors());
    return s;
}

} // namespace esca::cloud
