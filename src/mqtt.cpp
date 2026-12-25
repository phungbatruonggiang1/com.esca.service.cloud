#include "mqtt.hpp"

#include <algorithm>
#include <fcntl.h>
#include <poll.h>
#include <stdexcept>
#include <unistd.h>

namespace esca::cloud::mqtt {

namespace {

void putLength(std::vector<uint8_t> &out, std::size_t n)
{
    do {
        uint8_t b = n % 128;
        n /= 128;
        if (n)
            b |= 0x80;
        out.push_back(b);
    } while (n);
}

void putString(std::vector<uint8_t> &out, const std::string &s)
{
    out.push_back(uint8_t(s.size() >> 8));
    out.push_back(uint8_t(s.size()));
    out.insert(out.end(), s.begin(), s.end());
}

std::vector<uint8_t> frame(uint8_t first, const std::vector<uint8_t> &body)
{
    std::vector<uint8_t> out { first };
    putLength(out, body.size());
    out.insert(out.end(), body.begin(), body.end());
    return out;
}

} // namespace

std::vector<uint8_t> connectPacket(const std::string &clientId, uint16_t keepAliveS, bool cleanSession, const Will *will)
{
    std::vector<uint8_t> b;
    putString(b, "MQTT");
    b.push_back(4);
    uint8_t flags = cleanSession ? 0x02 : 0;
    if (will && !will->topic.empty())
        flags |= 0x04 | 0x08 /* will QoS 1 */ | (will->retain ? 0x20 : 0);
    b.push_back(flags);
    b.push_back(uint8_t(keepAliveS >> 8));
    b.push_back(uint8_t(keepAliveS));
    putString(b, clientId);
    if (will && !will->topic.empty()) {
        putString(b, will->topic);
        putString(b, will->payload);
    }
    return frame(0x10, b);
}

std::vector<uint8_t> publishPacket(const std::string &topic, const std::string &payload, uint8_t qos, uint16_t packetId,
                                   bool retain, bool dup)
{
    std::vector<uint8_t> b;
    putString(b, topic);
    if (qos > 0) {
        b.push_back(uint8_t(packetId >> 8));
        b.push_back(uint8_t(packetId));
    }
    b.insert(b.end(), payload.begin(), payload.end());
    return frame(uint8_t(0x30 | (dup ? 0x08 : 0) | (qos << 1) | (retain ? 1 : 0)), b);
}

std::vector<uint8_t> subscribePacket(uint16_t packetId, const std::vector<std::string> &topics, uint8_t qos)
{
    std::vector<uint8_t> b { uint8_t(packetId >> 8), uint8_t(packetId) };
    for (const auto &t : topics) {
        putString(b, t);
        b.push_back(qos);
    }
    return frame(0x82, b);
}

std::vector<uint8_t> pubackPacket(uint16_t id)
{
    return { 0x40, 0x02, uint8_t(id >> 8), uint8_t(id) };
}

std::vector<uint8_t> disconnectPacket()
{
    return { 0xE0, 0x00 };
}

std::vector<Packet> takePackets(std::vector<uint8_t> &buf)
{
    std::vector<Packet> out;
    std::size_t at = 0;
    for (;;) {
        if (buf.size() - at < 2)
            break;
        std::size_t len = 0, mul = 1, i = at + 1;
        bool complete = false;
        for (int k = 0; k < 4 && i < buf.size(); ++k, ++i) {
            len += (buf[i] & 0x7F) * mul;
            mul *= 128;
            if (!(buf[i] & 0x80)) {
                complete = true;
                ++i;
                break;
            }
            if (k == 3)
                throw std::runtime_error("malformed MQTT length");
        }
        if (!complete || buf.size() - i < len)
            break;
        Packet p;
        p.type = buf[at] >> 4;
        p.flags = buf[at] & 0x0F;
        p.body.assign(buf.begin() + static_cast<long>(i), buf.begin() + static_cast<long>(i + len));
        out.push_back(std::move(p));
        at = i + len;
    }
    buf.erase(buf.begin(), buf.begin() + static_cast<long>(at));
    return out;
}

bool parsePublish(const Packet &p, std::string &topic, std::string &payload, uint16_t &packetId)
{
    if (p.type != 3 || p.body.size() < 2)
        return false;
    const std::size_t tl = std::size_t(p.body[0]) << 8 | p.body[1];
    std::size_t at = 2 + tl;
    if (p.body.size() < at)
        return false;
    topic.assign(p.body.begin() + 2, p.body.begin() + static_cast<long>(at));
    packetId = 0;
    if ((p.flags >> 1) & 3) {
        if (p.body.size() < at + 2)
            return false;
        packetId = uint16_t(p.body[at] << 8 | p.body[at + 1]);
        at += 2;
    }
    payload.assign(p.body.begin() + static_cast<long>(at), p.body.end());
    return true;
}

std::string connackReason(uint8_t code)
{
    switch (code) {
    case 0: return "accepted";
    case 1: return "unacceptable protocol version";
    case 2: return "client id rejected";
    case 3: return "server unavailable";
    case 4: return "bad user name or password";
    case 5: return "not authorized";
    }
    return "refused (" + std::to_string(code) + ")";
}

Session::Session(SessionConfig cfg, Queue &queue, std::mutex &queueMutex, OnMessage onMessage, OnState onState)
    : cfg_(std::move(cfg)), queue_(queue), queueMutex_(queueMutex), onMessage_(std::move(onMessage)), onState_(std::move(onState))
{
    if (pipe2(wake_, O_CLOEXEC | O_NONBLOCK) < 0)
        throw std::runtime_error("pipe");
    thread_ = std::thread([this] { run(); });
}

Session::~Session()
{
    stop_ = true;
    kick();
    thread_.join();
    ::close(wake_[0]);
    ::close(wake_[1]);
}

void Session::kick()
{
    (void)!::write(wake_[1], "k", 1);
}

void Session::reconnect()
{
    reconnect_ = true;
    kick();
}

bool Session::session(std::string &reason)
{
    using namespace std::chrono;
    std::unique_ptr<TlsStream> s;
    try {
        s = TlsStream::connect(cfg_.host, cfg_.port, cfg_.cred, seconds(15));
    } catch (const std::exception &e) {
        reason = e.what();
        return false;
    }
    std::vector<uint8_t> buf;
    auto send = [&](const std::vector<uint8_t> &p) { s->writeAll(p.data(), p.size()); };
    bool everConnected = false;
    try {
        send(connectPacket(cfg_.clientId, cfg_.keepAliveS, false, &cfg_.will));
        // Wait for CONNACK.
        const auto deadline = steady_clock::now() + seconds(15);
        bool accepted = false;
        while (!accepted) {
            if (steady_clock::now() > deadline)
                throw TlsError("no CONNACK from the broker");
            uint8_t b[512];
            const std::size_t n = s->readSome(b, sizeof b, milliseconds(500));
            buf.insert(buf.end(), b, b + n);
            for (const auto &p : takePackets(buf))
                if (p.type == 2) {
                    if (p.body.size() < 2 || p.body[1] != 0) {
                        reason = "broker refused: " + connackReason(p.body.size() >= 2 ? p.body[1] : 255);
                        return false;
                    }
                    accepted = true;
                }
        }
        everConnected = true;
        if (!cfg_.subscriptions.empty())
            send(subscribePacket(1, cfg_.subscriptions, 1));
        {
            std::lock_guard<std::mutex> l(queueMutex_);
            queue_.rewind(); // unacknowledged messages go out again
        }
        connected_ = true;
        if (onState_)
            onState_(true, "");

        std::map<uint16_t, uint64_t> inflight; // packet id → queue id
        uint16_t nextPacket = 2;
        auto lastSend = steady_clock::now();
        auto lastRecv = steady_clock::now();
        bool pingOut = false;
        while (!stop_ && !reconnect_) {
            // Send what the window allows.
            while (inflight.size() < cfg_.inflight) {
                std::optional<Outgoing> m;
                {
                    std::lock_guard<std::mutex> l(queueMutex_);
                    m = queue_.next();
                }
                if (!m)
                    break;
                if (++nextPacket == 0)
                    nextPacket = 2;
                inflight[nextPacket] = m->id;
                send(publishPacket(m->topic, m->payload, 1, nextPacket, m->retain, false));
                lastSend = steady_clock::now();
            }
            pollfd p[2] = { { s->fd(), POLLIN, 0 }, { wake_[0], POLLIN, 0 } };
            if (!s->pending())
                ::poll(p, 2, 1000);
            if (p[1].revents) {
                char x[64];
                while (::read(wake_[0], x, sizeof x) > 0) {
                }
            }
            if (s->pending() || (p[0].revents & (POLLIN | POLLHUP | POLLERR))) {
                uint8_t b[8192];
                const std::size_t n = s->readSome(b, sizeof b, milliseconds(0));
                buf.insert(buf.end(), b, b + n);
                if (n > 0) {
                    lastRecv = steady_clock::now();
                    pingOut = false;
                }
                for (const auto &pk : takePackets(buf)) {
                    if (pk.type == 4 && pk.body.size() >= 2) { // PUBACK
                        const uint16_t id = uint16_t(pk.body[0] << 8 | pk.body[1]);
                        if (const auto it = inflight.find(id); it != inflight.end()) {
                            std::lock_guard<std::mutex> l(queueMutex_);
                            queue_.ack(it->second);
                            inflight.erase(it);
                        }
                    } else if (pk.type == 3) {
                        std::string topic, payload;
                        uint16_t id;
                        if (parsePublish(pk, topic, payload, id)) {
                            onMessage_(topic, payload);
                            if (id)
                                send(pubackPacket(id));
                        }
                    }
                }
            }
            const auto now = steady_clock::now();
            if (now - lastSend >= seconds(cfg_.keepAliveS) / 2 && !pingOut) {
                send({ 0xC0, 0x00 });
                lastSend = now;
                pingOut = true;
            }
            if (now - lastRecv > seconds(cfg_.keepAliveS) * 3 / 2)
                throw TlsError("broker stopped answering");
        }
        if (!stop_)
            reason = "reconnecting (uplink changed)";
        else
            send(disconnectPacket());
    } catch (const std::exception &e) {
        reason = e.what();
    }
    if (connected_.exchange(false) && onState_)
        onState_(false, reason);
    return everConnected;
}

void Session::run()
{
    int backoff = 1;
    while (!stop_) {
        std::string reason;
        reconnect_ = false;
        const bool wasUp = session(reason);
        if (stop_)
            break;
        if (wasUp)
            backoff = 1;
        else if (onState_)
            onState_(false, reason);
        if (reconnect_) {
            reconnect_ = false;
            continue;
        }
        // Back off 1, 2, 4 ... 30 s, cut short by reconnect() or stop.
        const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(backoff);
        while (!stop_ && !reconnect_ && std::chrono::steady_clock::now() < until) {
            pollfd p { wake_[0], POLLIN, 0 };
            ::poll(&p, 1, 200);
            char x[64];
            while (::read(wake_[0], x, sizeof x) > 0) {
            }
        }
        backoff = std::min(backoff * 2, 30);
    }
}

} // namespace esca::cloud::mqtt
