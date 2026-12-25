// The offline queue (SDD-21 Queue, FR06, QA04): everything for the cloud
// goes through it, in order, and stays until the broker acknowledges it.
// Segments on disk are appended to and synced every few seconds; the latest
// status per cloud service replaces an unsent one (coalesced), events and
// responses never are. Above the size cap the oldest segment is dropped and
// counted.

#pragma once

#include <cstdint>
#include <deque>
#include <map>
#include <optional>
#include <set>
#include <string>

namespace esca::cloud {

struct Outgoing {
    uint64_t id = 0;
    std::string topic, payload;
    bool retain = false;
};

class Queue {
public:
    /// Loads what an earlier run left in `dir`.
    explicit Queue(std::string dir, uint64_t capBytes = 100ull << 20, uint64_t segmentBytes = 1ull << 20);
    ~Queue();

    uint64_t put(const std::string &topic, const std::string &payload, bool retain = false);
    /// The latest status of `key` replaces a pending one that is not in flight.
    uint64_t putCoalesced(const std::string &key, const std::string &topic, const std::string &payload);

    /// The next message not yet handed out since the last rewind().
    std::optional<Outgoing> next();
    /// The broker has it.
    void ack(uint64_t id);
    /// After a reconnection: everything unacknowledged goes out again.
    void rewind();

    /// Makes what is queued survive a crash (fsync and the head pointer).
    void flush();
    void clear();

    std::size_t size() const { return items_.size(); }
    uint64_t bytes() const { return bytes_; }
    uint64_t dropped() const { return dropped_; }

private:
    struct Item {
        Outgoing msg;
        std::string key; ///< coalescing key, empty for events
        uint64_t segment = 0;
    };
    void append(const Item &it);
    void openSegment();
    void enforceCap();
    void load();
    void removeAckedSegments();

    std::string dir_;
    uint64_t cap_, segmentBytes_;
    std::deque<Item> items_;
    std::set<uint64_t> acked_;
    std::size_t cursor_ = 0; ///< index in items_ of the next to hand out
    uint64_t nextId_ = 1;
    uint64_t bytes_ = 0, dropped_ = 0;
    uint64_t segment_ = 0, segmentSize_ = 0;
    int fd_ = -1;
    std::map<uint64_t, uint64_t> segmentBytesUsed_; ///< segment → bytes
    bool dirty_ = false;
};

} // namespace esca::cloud
