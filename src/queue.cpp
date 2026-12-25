#include "queue.hpp"

#include <algorithm>
#include <cstdio>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <unistd.h>

#include <nlohmann/json.hpp>

namespace fs = std::filesystem;
using nlohmann::json;

namespace esca::cloud {

namespace {
std::string segName(uint64_t n)
{
    char b[32];
    std::snprintf(b, sizeof b, "%012llu.q", static_cast<unsigned long long>(n));
    return b;
}
} // namespace

Queue::Queue(std::string dir, uint64_t capBytes, uint64_t segmentBytes)
    : dir_(std::move(dir)), cap_(capBytes), segmentBytes_(segmentBytes)
{
    fs::create_directories(dir_);
    load();
    openSegment();
}

Queue::~Queue()
{
    flush();
    if (fd_ >= 0)
        ::close(fd_);
}

void Queue::load()
{
    // Records: {"id", "t", "p", "r", "k"} one per line; "ack" lines mark ids done.
    uint64_t head = 0;
    if (std::ifstream h(dir_ + "/head"); h)
        h >> head;
    // Ids keep growing across restarts, even when every segment is gone.
    nextId_ = head + 1;
    std::vector<fs::path> segs;
    for (const auto &e : fs::directory_iterator(dir_))
        if (e.path().extension() == ".q")
            segs.push_back(e.path());
    std::sort(segs.begin(), segs.end());
    std::map<std::string, std::size_t> latestByKey;
    for (const auto &p : segs) {
        const uint64_t seg = std::stoull(p.stem().string());
        segment_ = std::max(segment_, seg);
        std::ifstream in(p);
        std::string line;
        while (std::getline(in, line)) {
            json j;
            try {
                j = json::parse(line);
            } catch (const json::exception &) {
                continue; // a torn last line after a crash
            }
            Item it;
            it.msg.id = j.value("id", 0ull);
            nextId_ = std::max(nextId_, it.msg.id + 1);
            if (it.msg.id <= head)
                continue;
            it.msg.topic = j.value("t", "");
            it.msg.payload = j.value("p", "");
            it.msg.retain = j.value("r", false);
            it.key = j.value("k", "");
            it.segment = seg;
            // A newer status of the same key makes the older one obsolete.
            if (!it.key.empty()) {
                if (const auto prev = latestByKey.find(it.key); prev != latestByKey.end())
                    acked_.insert(items_[prev->second].msg.id);
                latestByKey[it.key] = items_.size();
            }
            const uint64_t sz = line.size() + 1;
            bytes_ += sz;
            segmentBytesUsed_[seg] += sz;
            items_.push_back(it);
        }
    }
    // Drop the obsolete statuses found above.
    std::deque<Item> kept;
    for (auto &it : items_)
        if (!acked_.count(it.msg.id))
            kept.push_back(std::move(it));
    items_.swap(kept);
    acked_.clear();
}

void Queue::openSegment()
{
    if (fd_ >= 0)
        ::close(fd_);
    ++segment_;
    fd_ = ::open((dir_ + "/" + segName(segment_)).c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
    if (fd_ < 0)
        throw std::runtime_error("cannot open the queue in " + dir_);
    segmentSize_ = 0;
}

void Queue::append(const Item &it)
{
    json j { { "id", it.msg.id }, { "t", it.msg.topic }, { "p", it.msg.payload } };
    if (it.msg.retain)
        j["r"] = true;
    if (!it.key.empty())
        j["k"] = it.key;
    const std::string line = j.dump() + "\n";
    if (segmentSize_ + line.size() > segmentBytes_ && segmentSize_ > 0)
        openSegment();
    if (::write(fd_, line.data(), line.size()) != static_cast<ssize_t>(line.size()))
        throw std::runtime_error("cannot write the queue");
    segmentSize_ += line.size();
    segmentBytesUsed_[segment_] += line.size();
    bytes_ += line.size();
    dirty_ = true;
}

uint64_t Queue::put(const std::string &topic, const std::string &payload, bool retain)
{
    Item it;
    it.msg = { nextId_++, topic, payload, retain };
    it.segment = segment_;
    append(it);
    it.segment = segment_;
    items_.push_back(it);
    enforceCap();
    return it.msg.id;
}

uint64_t Queue::putCoalesced(const std::string &key, const std::string &topic, const std::string &payload)
{
    // An unsent one of the same key (after the cursor) is replaced in place.
    for (std::size_t i = cursor_; i < items_.size(); ++i)
        if (items_[i].key == key) {
            // Its record stays on disk; load() coalesces by key again.
            items_.erase(items_.begin() + static_cast<long>(i));
            break;
        }
    Item it;
    it.msg = { nextId_++, topic, payload, false };
    it.key = key;
    append(it);
    it.segment = segment_;
    items_.push_back(it);
    enforceCap();
    return it.msg.id;
}

std::optional<Outgoing> Queue::next()
{
    while (cursor_ < items_.size() && acked_.count(items_[cursor_].msg.id))
        ++cursor_;
    if (cursor_ >= items_.size())
        return std::nullopt;
    return items_[cursor_++].msg;
}

void Queue::ack(uint64_t id)
{
    acked_.insert(id);
    std::size_t popped = 0;
    while (!items_.empty() && acked_.count(items_.front().msg.id)) {
        acked_.erase(items_.front().msg.id);
        items_.pop_front();
        ++popped;
    }
    cursor_ = cursor_ >= popped ? cursor_ - popped : 0;
    dirty_ = true;
}

void Queue::rewind()
{
    cursor_ = 0;
}

void Queue::flush()
{
    if (!dirty_)
        return;
    if (fd_ >= 0)
        ::fsync(fd_);
    // Everything before the first unacknowledged message is done.
    const uint64_t head = items_.empty() ? nextId_ - 1 : items_.front().msg.id - 1;
    {
        std::ofstream h(dir_ + "/head.tmp", std::ios::trunc);
        h << head << '\n';
    }
    std::rename((dir_ + "/head.tmp").c_str(), (dir_ + "/head").c_str());
    removeAckedSegments();
    dirty_ = false;
}

void Queue::removeAckedSegments()
{
    const uint64_t oldestNeeded = items_.empty() ? segment_ : items_.front().segment;
    for (auto it = segmentBytesUsed_.begin(); it != segmentBytesUsed_.end();) {
        if (it->first < oldestNeeded) {
            std::error_code ec;
            fs::remove(dir_ + "/" + segName(it->first), ec);
            bytes_ -= std::min(bytes_, it->second);
            it = segmentBytesUsed_.erase(it);
        } else {
            ++it;
        }
    }
}

void Queue::enforceCap()
{
    while (bytes_ > cap_ && segmentBytesUsed_.size() > 1) {
        const uint64_t oldest = segmentBytesUsed_.begin()->first;
        std::size_t n = 0;
        while (!items_.empty() && items_.front().segment == oldest) {
            items_.pop_front();
            ++n;
        }
        dropped_ += n;
        cursor_ = cursor_ >= n ? cursor_ - n : 0;
        std::error_code ec;
        fs::remove(dir_ + "/" + segName(oldest), ec);
        bytes_ -= std::min(bytes_, segmentBytesUsed_.begin()->second);
        segmentBytesUsed_.erase(segmentBytesUsed_.begin());
        dirty_ = true;
    }
}

void Queue::clear()
{
    items_.clear();
    acked_.clear();
    cursor_ = 0;
    for (const auto &[seg, sz] : segmentBytesUsed_) {
        std::error_code ec;
        fs::remove(dir_ + "/" + segName(seg), ec);
    }
    segmentBytesUsed_.clear();
    bytes_ = 0;
    openSegment();
    dirty_ = true;
    flush();
}

} // namespace esca::cloud
