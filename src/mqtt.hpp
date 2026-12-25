// The device's one MQTT session with the cloud (SDD-21 Connection, TC01):
// MQTT 3.1.1 over TLS with the device certificate, client id = device id,
// persistent session, a retained last will, QoS 1 both ways, back-off
// 1–30 s. Outgoing messages come from the Queue and leave it only when the
// broker acknowledges them.

#pragma once

#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "queue.hpp"
#include "tls.hpp"

namespace esca::cloud::mqtt {

struct Packet {
    uint8_t type = 0, flags = 0;
    std::vector<uint8_t> body;
};

struct Will {
    std::string topic, payload;
    bool retain = true;
};

std::vector<uint8_t> connectPacket(const std::string &clientId, uint16_t keepAliveS, bool cleanSession, const Will *will);
std::vector<uint8_t> publishPacket(const std::string &topic, const std::string &payload, uint8_t qos, uint16_t packetId,
                                   bool retain, bool dup);
std::vector<uint8_t> subscribePacket(uint16_t packetId, const std::vector<std::string> &topics, uint8_t qos);
std::vector<uint8_t> pubackPacket(uint16_t packetId);
std::vector<uint8_t> disconnectPacket();
std::vector<Packet> takePackets(std::vector<uint8_t> &buf);
bool parsePublish(const Packet &p, std::string &topic, std::string &payload, uint16_t &packetId);
/// CONNACK return code text (0 is accepted).
std::string connackReason(uint8_t code);

struct SessionConfig {
    std::string host;
    uint16_t port = 8883;
    std::string clientId;
    ClientCredentials cred;
    Will will;
    std::vector<std::string> subscriptions;
    uint16_t keepAliveS = 30;
    unsigned inflight = 16;
};

class Session {
public:
    using OnMessage = std::function<void(const std::string &topic, const std::string &payload)>;
    using OnState = std::function<void(bool connected, const std::string &reason)>;

    /// `queue` is shared with the loop thread under `queueMutex`.
    Session(SessionConfig cfg, Queue &queue, std::mutex &queueMutex, OnMessage onMessage, OnState onState);
    ~Session();

    /// New messages are in the queue.
    void kick();
    /// Drop the connection now and reconnect (uplink changed).
    void reconnect();
    bool connected() const { return connected_; }

private:
    void run();
    bool session(std::string &reason);
    SessionConfig cfg_;
    Queue &queue_;
    std::mutex &queueMutex_;
    OnMessage onMessage_;
    OnState onState_;
    int wake_[2] = { -1, -1 };
    std::atomic<bool> stop_ { false }, connected_ { false }, reconnect_ { false };
    std::thread thread_;
};

} // namespace esca::cloud::mqtt
