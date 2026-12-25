// A small HTTPS/1.1 client: one request per connection, JSON or bytes,
// Content-Length or chunked replies, optional client certificate. Enough for
// the common server (/v1/route, /v1/certs/...), the API server and firmware
// downloads.

#pragma once

#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <string>

#include "tls.hpp"

namespace esca::cloud {

struct Url {
    std::string scheme, host, path;
    uint16_t port = 443;
};
/// "https://host:8443/v1/x" (also "mqtts://host:8883"). Throws std::invalid_argument.
Url parseUrl(const std::string &url);

struct HttpResponse {
    unsigned status = 0;
    std::map<std::string, std::string> headers; ///< lower-case names
    std::string body;
};

/// Parses a whole response; false when more bytes are needed. Throws
/// std::runtime_error on a malformed one.
bool parseResponse(const std::string &raw, HttpResponse &out);

class Https {
public:
    explicit Https(ClientCredentials cred, std::chrono::milliseconds timeout = std::chrono::seconds(15))
        : cred_(std::move(cred)), timeout_(timeout) {}

    HttpResponse request(const std::string &method, const std::string &url, const std::string &body = {},
                         const std::string &contentType = "application/json");
    /// Streams the body to `sink` (for downloads); returns status and headers.
    HttpResponse download(const std::string &url, const std::function<void(const char *, std::size_t)> &sink,
                          const std::function<void(uint64_t done, uint64_t total)> &progress = {});

private:
    ClientCredentials cred_;
    std::chrono::milliseconds timeout_;
};

} // namespace esca::cloud
