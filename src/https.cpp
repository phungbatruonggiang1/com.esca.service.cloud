#include "https.hpp"

#include <algorithm>
#include <cctype>
#include <stdexcept>

namespace esca::cloud {

Url parseUrl(const std::string &url)
{
    Url u;
    const auto s = url.find("://");
    if (s == std::string::npos)
        throw std::invalid_argument("not a URL: " + url);
    u.scheme = url.substr(0, s);
    std::string rest = url.substr(s + 3);
    const auto slash = rest.find('/');
    std::string hostport = slash == std::string::npos ? rest : rest.substr(0, slash);
    u.path = slash == std::string::npos ? "/" : rest.substr(slash);
    u.port = u.scheme == "mqtts" ? 8883 : u.scheme == "http" ? 80 : 443;
    if (!hostport.empty() && hostport[0] == '[') { // [v6]:port
        const auto end = hostport.find(']');
        u.host = hostport.substr(1, end - 1);
        if (end + 1 < hostport.size() && hostport[end + 1] == ':')
            u.port = static_cast<uint16_t>(std::stoul(hostport.substr(end + 2)));
    } else if (const auto c = hostport.rfind(':'); c != std::string::npos) {
        u.host = hostport.substr(0, c);
        u.port = static_cast<uint16_t>(std::stoul(hostport.substr(c + 1)));
    } else {
        u.host = hostport;
    }
    if (u.host.empty())
        throw std::invalid_argument("no host in " + url);
    return u;
}

namespace {

bool parseHead(const std::string &raw, HttpResponse &out, std::size_t &bodyAt)
{
    const auto end = raw.find("\r\n\r\n");
    if (end == std::string::npos)
        return false;
    bodyAt = end + 4;
    const auto lineEnd = raw.find("\r\n");
    const std::string status = raw.substr(0, lineEnd);
    if (status.rfind("HTTP/1.", 0) != 0 || status.size() < 12)
        throw std::runtime_error("not an HTTP response");
    out.status = static_cast<unsigned>(std::stoul(status.substr(9, 3)));
    std::size_t at = lineEnd + 2;
    out.headers.clear();
    while (at < end) {
        const auto e = raw.find("\r\n", at);
        const std::string line = raw.substr(at, e - at);
        const auto colon = line.find(':');
        if (colon != std::string::npos) {
            std::string k = line.substr(0, colon);
            std::transform(k.begin(), k.end(), k.begin(), [](unsigned char c) { return std::tolower(c); });
            std::string v = line.substr(colon + 1);
            v.erase(0, v.find_first_not_of(" \t"));
            out.headers[k] = v;
        }
        at = e + 2;
    }
    return true;
}

/// Decodes chunked data from `in` starting at `at`; false if incomplete.
bool dechunk(const std::string &in, std::size_t at, std::string &out)
{
    out.clear();
    for (;;) {
        const auto e = in.find("\r\n", at);
        if (e == std::string::npos)
            return false;
        const std::size_t n = std::stoul(in.substr(at, e - at), nullptr, 16);
        at = e + 2;
        if (n == 0)
            return in.find("\r\n", at) != std::string::npos;
        if (in.size() < at + n + 2)
            return false;
        out.append(in, at, n);
        at += n + 2;
    }
}

std::string requestText(const std::string &method, const Url &u, const std::string &body, const std::string &type)
{
    std::string r = method + " " + u.path + " HTTP/1.1\r\nHost: " + u.host + ":" + std::to_string(u.port) +
                    "\r\nUser-Agent: esca-cloud-client\r\nAccept: */*\r\nConnection: close\r\n";
    if (!body.empty() || method == "POST" || method == "PUT")
        r += "Content-Type: " + type + "\r\nContent-Length: " + std::to_string(body.size()) + "\r\n";
    return r + "\r\n" + body;
}

} // namespace

bool parseResponse(const std::string &raw, HttpResponse &out)
{
    std::size_t bodyAt;
    if (!parseHead(raw, out, bodyAt))
        return false;
    if (out.headers.count("transfer-encoding") && out.headers["transfer-encoding"].find("chunked") != std::string::npos)
        return dechunk(raw, bodyAt, out.body);
    if (out.headers.count("content-length")) {
        const std::size_t n = std::stoul(out.headers["content-length"]);
        if (raw.size() < bodyAt + n)
            return false;
        out.body = raw.substr(bodyAt, n);
        return true;
    }
    if (out.status == 204 || out.status == 304) {
        out.body.clear();
        return true;
    }
    return false; // body until close
}

HttpResponse Https::request(const std::string &method, const std::string &url, const std::string &body, const std::string &type)
{
    const Url u = parseUrl(url);
    if (u.scheme != "https")
        throw std::invalid_argument("only https is allowed: " + url);
    auto s = TlsStream::connect(u.host, u.port, cred_, timeout_);
    s->writeAll(requestText(method, u, body, type));
    std::string raw;
    HttpResponse r;
    const auto deadline = std::chrono::steady_clock::now() + timeout_;
    for (;;) {
        char b[8192];
        std::size_t n = 0;
        try {
            n = s->readSome(b, sizeof b, std::chrono::milliseconds(500));
        } catch (const TlsError &) {
            // Closed: whatever arrived is the response (body until close).
            std::size_t at;
            if (parseHead(raw, r, at)) {
                if (!parseResponse(raw, r))
                    r.body = raw.substr(at);
                return r;
            }
            throw;
        }
        raw.append(b, n);
        if (parseResponse(raw, r))
            return r;
        if (std::chrono::steady_clock::now() > deadline)
            throw TlsError("HTTP response timed out");
    }
}

HttpResponse Https::download(const std::string &url, const std::function<void(const char *, std::size_t)> &sink,
                             const std::function<void(uint64_t, uint64_t)> &progress)
{
    const Url u = parseUrl(url);
    if (u.scheme != "https")
        throw std::invalid_argument("only https is allowed: " + url);
    auto s = TlsStream::connect(u.host, u.port, cred_, timeout_);
    s->writeAll(requestText("GET", u, {}, {}));
    std::string head;
    HttpResponse r;
    std::size_t bodyAt = 0;
    while (!parseHead(head, r, bodyAt)) {
        char b[4096];
        const std::size_t n = s->readSome(b, sizeof b, timeout_);
        if (n == 0)
            throw TlsError("HTTP response timed out");
        head.append(b, n);
    }
    if (r.status != 200)
        return r;
    if (r.headers.count("transfer-encoding"))
        throw std::runtime_error("chunked downloads are not supported");
    const uint64_t total = r.headers.count("content-length") ? std::stoull(r.headers["content-length"]) : 0;
    uint64_t done = head.size() - bodyAt;
    if (done)
        sink(head.data() + bodyAt, static_cast<std::size_t>(done));
    for (;;) {
        if (total && done >= total)
            break;
        char b[65536];
        std::size_t n;
        try {
            n = s->readSome(b, sizeof b, timeout_);
        } catch (const TlsError &) {
            if (!total)
                break;
            throw;
        }
        if (n == 0)
            throw TlsError("download stalled");
        sink(b, n);
        done += n;
        if (progress)
            progress(done, total);
    }
    return r;
}

} // namespace esca::cloud
