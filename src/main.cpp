// esca-cloud-client: the board's one connection to the ESCA cloud (SDD-21).
// D-Bus: vn.sparc.esca.Cloud1. Wire protocol: esca-cloud escacloud/protocol.py.
//
// Threads: the loop (D-Bus object, state, routing), the MQTT session, the
// SoftAP onboarding server while it is open, and a worker with its own D-Bus
// connection for HTTPS and calls into board services. Results come back to
// the loop through an eventfd queue.

#include <condition_variable>
#include <cstdio>
#include <deque>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <pwd.h>
#include <random>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>

#include <nlohmann/json.hpp>

#include <esca/core/core.hpp>

#include "https.hpp"
#include "identity.hpp"
#include "mqtt.hpp"
#include "onboarding.hpp"
#include "queue.hpp"
#include "router.hpp"
#include "tls.hpp"

using namespace esca;
using namespace esca::cloud;
using nlohmann::json;
namespace fs = std::filesystem;

namespace {

// Phases as the reference device reports them (the spelling of
// PRD_CERIFICATE_DOWNLOADED is the protocol's).
const char *kNotRegistered = "PRD_NOT_REGISTERED";
const char *kWaiting = "PRD_WAITING_FOR_CLIENT";
const char *kClientConnected = "PRD_CLIENT_CONNECTED";
const char *kClientDisconnected = "PRD_CLIENT_DISCONNECTED";
const char *kCertDownloading = "PRD_CERTIFICATE_DOWNLOAD_INPROGRESS";
const char *kCertDownloaded = "PRD_CERIFICATE_DOWNLOADED";
const char *kConnecting = "PRD_CLOUD_CONNECTION_INPROGRESS";
const char *kProvisioning = "PRD_PROVISIONING_INPROGRESS";
const char *kProvisioned = "PRD_PROVISIONING_COMPLETED";
const char *kRegistered = "PRD_REGISTERED";
const char *kDeleting = "PRD_DELETION_REQUESTED";

uint64_t nowMs()
{
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
}

std::string newMsgId()
{
    static std::mt19937_64 rng { std::random_device {}() };
    static const char *hex = "0123456789abcdef";
    std::string s;
    for (int i = 0; i < 32; ++i)
        s += hex[rng() & 15];
    return s;
}

json message(const std::string &type, json fields = json::object())
{
    fields["type"] = type;
    fields["msgId"] = newMsgId();
    fields["ts"] = nowMs();
    return fields;
}

std::string userOf(uid_t uid)
{
    if (const passwd *pw = getpwuid(uid))
        return pw->pw_name;
    return std::to_string(uid);
}

std::string firstLine(const std::string &path)
{
    std::ifstream in(path);
    std::string s;
    std::getline(in, s);
    while (!s.empty() && (s.back() == '\0' || s.back() == '\n' || s.back() == ' '))
        s.pop_back();
    return s;
}

std::string osVersion()
{
    std::ifstream in("/etc/os-release");
    std::string line;
    while (std::getline(in, line))
        if (line.rfind("VERSION_ID=", 0) == 0) {
            std::string v = line.substr(11);
            if (v.size() >= 2 && v.front() == '"')
                v = v.substr(1, v.size() - 2);
            return v;
        }
    return "0";
}

/// Runs `cmd` with /bin/sh; returns the exit status.
int runCommand(const std::string &cmd)
{
    const pid_t pid = fork();
    if (pid == 0) {
        execl("/bin/sh", "sh", "-c", cmd.c_str(), static_cast<char *>(nullptr));
        _exit(127);
    }
    int st = 0;
    if (pid < 0 || waitpid(pid, &st, 0) < 0)
        return -1;
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

std::string replaceAll(std::string s, const std::string &from, const std::string &to)
{
    for (std::size_t at = 0; (at = s.find(from, at)) != std::string::npos; at += to.size())
        s.replace(at, from.size(), to);
    return s;
}

sdbus::Variant toVariant(const json &v)
{
    if (v.is_boolean())
        return sdbus::Variant(v.get<bool>());
    if (v.is_number_integer())
        return sdbus::Variant(v.get<int64_t>());
    if (v.is_number())
        return sdbus::Variant(v.get<double>());
    if (v.is_string())
        return sdbus::Variant(v.get<std::string>());
    return sdbus::Variant(v.dump());
}

class LoopQueue {
public:
    LoopQueue() : fd_(eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK)) {}
    ~LoopQueue() { ::close(fd_); }
    int fd() const { return fd_; }
    void post(std::function<void()> fn)
    {
        {
            std::lock_guard<std::mutex> l(m_);
            q_.push_back(std::move(fn));
        }
        const uint64_t one = 1;
        (void)!::write(fd_, &one, sizeof one);
    }
    void drain()
    {
        uint64_t v;
        (void)!::read(fd_, &v, sizeof v);
        std::deque<std::function<void()>> q;
        {
            std::lock_guard<std::mutex> l(m_);
            q.swap(q_);
        }
        for (auto &fn : q)
            try {
                fn();
            } catch (const std::exception &e) {
                ESCA_ERROR("loop task failed: %s", e.what());
            }
    }

private:
    int fd_;
    std::mutex m_;
    std::deque<std::function<void()>> q_;
};

class Worker {
public:
    Worker() : thread_([this] { run(); }) {}
    ~Worker()
    {
        {
            std::lock_guard<std::mutex> l(m_);
            stop_ = true;
        }
        cv_.notify_one();
        thread_.join();
    }
    void post(std::function<void()> job)
    {
        {
            std::lock_guard<std::mutex> l(m_);
            jobs_.push_back(std::move(job));
        }
        cv_.notify_one();
    }

private:
    void run()
    {
        for (;;) {
            std::function<void()> job;
            {
                std::unique_lock<std::mutex> l(m_);
                cv_.wait(l, [this] { return stop_ || !jobs_.empty(); });
                if (stop_)
                    return;
                job = std::move(jobs_.front());
                jobs_.pop_front();
            }
            try {
                job();
            } catch (const std::exception &e) {
                ESCA_ERROR("worker task failed: %s", e.what());
            }
        }
    }
    std::mutex m_;
    std::condition_variable cv_;
    std::deque<std::function<void()>> jobs_;
    bool stop_ = false;
    std::thread thread_;
};

/// The SoftAP onboarding server: accepts the app until the window ends.
class SoftApServer {
public:
    SoftApServer(std::string address, uint16_t port, std::string cert, std::string key, OnboardingHooks hooks,
                 std::chrono::steady_clock::time_point until, LoopQueue &loop, std::function<void(const char *)> phase,
                 std::function<void(json)> released, std::function<void()> cancelled)
        : server_(address, port, cert, key)
    {
        thread_ = std::thread([=, &loop, this] {
            Onboarding onb(hooks);
            while (!stop_ && std::chrono::steady_clock::now() < until) {
                std::unique_ptr<TlsStream> s;
                std::string peer;
                try {
                    s = server_.accept(std::chrono::milliseconds(500), &peer);
                } catch (const std::exception &e) {
                    ESCA_WARN("onboarding connection failed: %s", e.what());
                    continue;
                }
                if (!s)
                    continue;
                loop.post([phase] { phase(kClientConnected); });
                ESCA_EVENT(log::Level::Info, "onboarding", "app connected from %s", peer.c_str());
                Onboarding::Outcome outcome = Onboarding::Outcome::Continue;
                try {
                    while (!stop_ && outcome == Onboarding::Outcome::Continue) {
                        std::string line;
                        try {
                            line = s->readLine(std::chrono::milliseconds(500));
                        } catch (const TlsError &e) {
                            if (std::string(e.what()) == "timeout")
                                continue;
                            throw;
                        }
                        s->writeAll(onb.handle(line, outcome) + "\n");
                    }
                    s->shutdown();
                } catch (const std::exception &e) {
                    ESCA_WARN("onboarding session ended: %s", e.what());
                }
                if (outcome == Onboarding::Outcome::Released) {
                    const json pending = onb.pending();
                    loop.post([released, pending] { released(pending); });
                    return;
                }
                if (outcome == Onboarding::Outcome::Cancelled) {
                    loop.post([cancelled] { cancelled(); });
                    return;
                }
                loop.post([phase] { phase(kWaiting); });
            }
            if (!stop_)
                loop.post([cancelled] { cancelled(); });
        });
    }
    ~SoftApServer()
    {
        stop_ = true;
        thread_.join();
    }
    uint16_t port() const { return server_.port(); }

private:
    TlsServer server_;
    std::atomic<bool> stop_ { false };
    std::thread thread_;
};

} // namespace

int main(int argc, char **argv)
try {
    Service svc({ "cloud", "vn.sparc.esca.Cloud1" }, argc, argv);
    const auto &cfg = svc.config();
    auto &bus = svc.bus();

    const fs::path stateDir = cfg.get("cloud.state_dir", "/var/lib/esca/cloud");
    fs::create_directories(stateDir);
    const std::string keyPath = (stateDir / "deviceKey.key").string();
    const std::string certPath = (stateDir / "deviceCert.pem").string();
    const std::string rootPath = (stateDir / "rootCa.crt").string();
    const std::string bootstrapCa = cfg.get("cloud.bootstrap_ca", "/usr/share/esca/cloud/bootstrap-ca.crt");
    const std::string mqttOverride = cfg.get("cloud.mqtt_override");
    const std::vector<std::string> transports = cfg.getList("onboarding.transport").empty()
                                                    ? std::vector<std::string> { "softap" }
                                                    : cfg.getList("onboarding.transport");
    const bool autoOnboard = cfg.getBool("onboarding.auto_start", true);
    const unsigned onboardingTimeout = static_cast<unsigned>(cfg.getInt("onboarding.timeout_s", 600));

    // Who the device is (getDeviceInfo, provision).
    auto deviceInfo = [&] {
        std::string serial = cfg.get("device.serial");
        if (serial.empty())
            serial = firstLine("/proc/device-tree/serial-number");
        if (serial.empty())
            serial = firstLine("/etc/machine-id").substr(0, 12);
        std::string mac = cfg.get("device.mac");
        if (mac.empty())
            mac = firstLine("/sys/class/net/" + cfg.get("device.mac_interface", "eth0") + "/address");
        for (auto &c : mac)
            c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
        return json { { "deviceType", cfg.get("device.type", "vehicle-gateway") },
                      { "model", cfg.get("device.model", "ESCA-DX-U2100") },
                      { "serial", serial },
                      { "mac", mac },
                      { "firmware", cfg.get("device.firmware", osVersion()) },
                      { "protocolVersion", 1 } };
    };

    json commandTable = json::object();
    {
        std::string path = cfg.get("cloud.commands");
        if (path.empty())
            path = fs::exists("/etc/esca/cloud/commands.json") ? "/etc/esca/cloud/commands.json" : "/usr/share/esca/cloud/commands.json";
        if (std::ifstream in(path); in)
            commandTable = json::parse(in);
        else
            ESCA_WARN("no command table at %s: every cloud command will be refused", path.c_str());
    }
    const Router router(commandTable);

    LoopQueue loop;
    svc.watchFd(loop.fd(), EPOLLIN, [&](uint32_t) { loop.drain(); });
    auto workerBus = svc.sessionBus() ? sdbus::createSessionBusConnection() : sdbus::createSystemBusConnection();
    Worker worker;

    auto object = sdbus::createObject(bus, svc.objectPath());
    const auto iface = svc.interfaceName();
    LevelWatcher levels(bus, [](int, int, const std::vector<std::string> &) {});

    // --- state ------------------------------------------------------------------
    json st = json::object();
    const fs::path statePath = stateDir / "state.json";
    if (std::ifstream in(statePath); in)
        try {
            st = json::parse(in);
        } catch (const json::exception &) {
            ESCA_ERROR("state.json unreadable; starting unregistered");
        }
    auto save = [&] { writeFile(statePath.string(), st.dump(2), 0600); };
    std::string lastError;
    bool connected = false;
    std::map<std::string, json> latestStatus;

    auto setPhase = [&](const char *phase) {
        if (st.value("phase", "") == phase)
            return;
        st["phase"] = phase;
        save();
        object->emitSignal("PhaseChanged").onInterface(iface).withArguments(std::string(phase));
        ESCA_EVENT(log::Level::Info, "phase", "%s", phase);
    };
    if (!st.contains("phase"))
        st["phase"] = kNotRegistered;

    std::mutex queueMutex;
    Queue queue((stateDir / "queue").string(), static_cast<uint64_t>(cfg.getInt("queue.max_mb", 100)) << 20);
    std::unique_ptr<mqtt::Session> session;
    auto deviceId = [&] { return st.value("deviceId", ""); };
    auto topic = [&](const char *kind) { return "esca/v1/" + deviceId() + "/" + kind; };
    auto publish = [&](const char *kind, const json &msg, bool retain = false, const std::string &coalesce = {}) {
        {
            std::lock_guard<std::mutex> l(queueMutex);
            if (coalesce.empty())
                queue.put(topic(kind), msg.dump(), retain);
            else
                queue.putCoalesced(coalesce, topic(kind), msg.dump());
        }
        if (session)
            session->kick();
    };
    auto reportStatus = [&](const std::string &service, const json &payload) {
        publish("d2c", message("status", { { "service", service }, { "payload", payload } }), false, "status:" + service);
    };
    auto respond = [&](const std::string &service, const std::string &inReplyTo, int result, const json &payload) {
        publish("d2c", message("response", { { "service", service }, { "inReplyTo", inReplyTo }, { "result", result }, { "payload", payload } }));
    };

    // --- onboarding transports --------------------------------------------------------
    std::unique_ptr<SoftApServer> softap;
    std::unique_ptr<Onboarding> bleOnboarding;
    auto ble = sdbus::createProxy(bus, sdbus::ServiceName { "vn.sparc.esca.Ble1" }, sdbus::ObjectPath { "/vn/sparc/esca/Ble1" });
    const sdbus::InterfaceName bleIface { "vn.sparc.esca.Ble1" };
    OnboardingHooks hooks;
    hooks.deviceInfo = deviceInfo;
    hooks.allowWired = cfg.getBool("onboarding.allow_wired", true);
    const std::string scanCmd = cfg.get("onboarding.scan_cmd");
    hooks.scanAccessPoints = [scanCmd] {
        // The DX-U2100 has no Wi-Fi of its own; a dongle's scan is a site hook.
        json aps = json::array();
        if (!scanCmd.empty())
            if (FILE *p = popen(scanCmd.c_str(), "r")) {
                char line[256];
                while (fgets(line, sizeof line, p))
                    try {
                        aps.push_back(json::parse(line));
                    } catch (const json::exception &) {
                    }
                pclose(p);
            }
        return json { { "aps", aps } };
    };

    std::function<void()> stopOnboarding = [&] {
        softap.reset();
        if (bleOnboarding) {
            bleOnboarding.reset();
            ble->callMethodAsync("CloseSetup").onInterface(bleIface).uponReplyInvoke([](std::optional<sdbus::Error>) {});
        }
    };
    std::function<void(json)> onReleased;
    std::function<void()> resetAll;
    std::function<void(unsigned)> startOnboarding = [&](unsigned timeoutS) {
        const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(timeoutS ? timeoutS : 24 * 3600);
        stopOnboarding();
        std::string failures;
        for (const auto &t : transports) {
          try {
            if (t == "softap") {
                softap = std::make_unique<SoftApServer>(
                    cfg.get("onboarding.listen", "192.168.120.254"), static_cast<uint16_t>(cfg.getInt("onboarding.port", 5500)),
                    cfg.get("onboarding.cert", "/usr/share/esca/cloud/tcp-server.crt"),
                    cfg.get("onboarding.key", "/etc/esca/cloud/tcp-server.key"), hooks, until, loop,
                    [&](const char *p) { setPhase(p); }, [&](json pending) { onReleased(pending); },
                    [&] {
                        softap.reset();
                        if (!st.value("registered", false))
                            setPhase(kNotRegistered);
                    });
                ESCA_EVENT(log::Level::Info, "onboarding", "SoftAP server on port %u", softap->port());
            } else if (t == "ble") {
                bleOnboarding = std::make_unique<Onboarding>(hooks);
                ble->callMethodAsync("OpenSetup").onInterface(bleIface).withArguments(uint32_t(timeoutS))
                    .uponReplyInvoke([&](std::optional<sdbus::Error> e) {
                        if (e)
                            ESCA_WARN("BLE set-up not opened: %s", e->getMessage().c_str());
                    });
            }
          } catch (const std::exception &e) {
            ESCA_WARN("onboarding over %s unavailable: %s", t.c_str(), e.what());
            failures += (failures.empty() ? "" : "; ") + t + ": " + e.what();
          }
        }
        if (!softap && !bleOnboarding)
            throw std::runtime_error(failures.empty() ? "no onboarding transport configured" : failures);
        setPhase(kWaiting);
    };
    ble->uponSignal("SetupData").onInterface(bleIface).call([&](const std::vector<uint8_t> &line) {
        if (!bleOnboarding)
            return;
        if (st.value("phase", "") == kWaiting)
            setPhase(kClientConnected);
        Onboarding::Outcome outcome;
        const std::string answer = bleOnboarding->handle(std::string(line.begin(), line.end()), outcome);
        ble->callMethodAsync("SetupReply").onInterface(bleIface).withArguments(std::vector<uint8_t>(answer.begin(), answer.end()))
            .uponReplyInvoke([](std::optional<sdbus::Error>) {});
        if (outcome == Onboarding::Outcome::Released)
            onReleased(bleOnboarding->pending());
        else if (outcome == Onboarding::Outcome::Cancelled) {
            stopOnboarding();
            setPhase(kNotRegistered);
        }
    });

    // --- the cloud connection -------------------------------------------------------------
    std::function<void(const std::string &, const std::string &)> onC2d;
    auto connectCloud = [&] {
        std::string url = mqttOverride.empty() ? st.value("mqttServer", "") : mqttOverride;
        Url u;
        try {
            u = parseUrl(url);
        } catch (const std::exception &e) {
            lastError = std::string("bad mqttServer: ") + e.what();
            return;
        }
        mqtt::SessionConfig sc;
        sc.host = u.host;
        sc.port = u.port;
        sc.clientId = deviceId();
        sc.cred = { rootPath, certPath, keyPath };
        sc.will = { topic("presence"), json({ { "online", false } }).dump(), true };
        sc.subscriptions = { topic("c2d") };
        sc.keepAliveS = static_cast<uint16_t>(cfg.getInt("mqtt.keepalive_s", 30));
        if (!st.value("registered", false))
            setPhase(kConnecting);
        session = std::make_unique<mqtt::Session>(
            sc, queue, queueMutex,
            [&](const std::string &t, const std::string &p) { loop.post([&, t, p] { onC2d(t, p); }); },
            [&](bool up, const std::string &reason) {
                loop.post([&, up, reason] {
                    const bool changed = up != connected;
                    connected = up;
                    if (!up)
                        lastError = reason;
                    if (changed || !up)
                        object->emitSignal("ConnectionChanged").onInterface(iface).withArguments(up, reason);
                    if (!changed)
                        return;
                    ESCA_EVENT(up ? log::Level::Info : log::Level::Warning, "connection", "%s%s%s", up ? "connected" : "offline",
                               up ? "" : ": ", reason.c_str());
                    if (!up)
                        return;
                    lastError.clear();
                    publish("presence", { { "online", true } }, true);
                    if (!st.value("registered", false)) {
                        setPhase(kProvisioning);
                        json p = deviceInfo();
                        p["otp"] = st["pending"].value("otp", "");
                        p["deviceId"] = deviceId();
                        p["services"] = router.services();
                        publish("provision", message("provision", p));
                    } else {
                        for (const auto &[service, payload] : latestStatus)
                            reportStatus(service, payload);
                    }
                });
            });
    };

    resetAll = [&] {
        session.reset();
        connected = false;
        stopOnboarding();
        for (const auto &p : { keyPath, certPath, rootPath }) {
            std::error_code ec;
            fs::remove(p, ec);
        }
        {
            std::lock_guard<std::mutex> l(queueMutex);
            queue.clear();
        }
        latestStatus.clear();
        st = json::object();
        st["phase"] = "";
        setPhase(kNotRegistered);
        if (autoOnboard)
            startOnboarding(onboardingTimeout);
    };

    // The app released the device: join the uplink, get the certificate, connect.
    onReleased = [&](json pending) {
        stopOnboarding();
        st["pending"] = pending;
        save();
        setPhase(kClientDisconnected);
        const std::string joinCmd = cfg.get("onboarding.join_cmd");
        setPhase(kCertDownloading);
        worker.post([&, pending, joinCmd] {
            std::string err;
            json route, done;
            try {
                const std::string ssid = pending["ap"].value("ssid", "");
                if (!ssid.empty() && !joinCmd.empty()) {
                    const std::string cmd = replaceAll(replaceAll(joinCmd, "%SSID%", ssid), "%PSK%", pending["ap"].value("password", ""));
                    if (runCommand(cmd) != 0)
                        throw std::runtime_error("could not join " + ssid);
                } else if (!ssid.empty()) {
                    ESCA_WARN("no Wi-Fi join hook; using the wired uplink");
                }
                Https http({ bootstrapCa, "", "" });
                const std::string common = pending.value("commonServer", "");
                auto r = http.request("GET", common + "/v1/route");
                if (r.status != 200)
                    throw std::runtime_error("route: HTTP " + std::to_string(r.status));
                route = json::parse(r.body);
                r = http.request("GET", common + "/v1/certs/root");
                if (r.status != 200)
                    throw std::runtime_error("root CA: HTTP " + std::to_string(r.status));
                const std::string root = json::parse(r.body).at("certificate").get<std::string>();
                generateKey(keyPath);
                const std::string csr = makeCsr(keyPath, pending.value("deviceId", ""));
                r = http.request("POST", common + "/v1/certs/device",
                                 json({ { "deviceId", pending["deviceId"] }, { "otp", pending["otp"] }, { "csr", csr } }).dump());
                if (r.status != 200)
                    throw std::runtime_error("certificate: HTTP " + std::to_string(r.status));
                const std::string cert = json::parse(r.body).at("certificate").get<std::string>();
                if (certificateCommonName(cert) != pending.value("deviceId", ""))
                    throw std::runtime_error("the certificate is for another device");
                writeFile(certPath, cert, 0644);
                writeFile(rootPath, root, 0644);
                if (!certificateMatchesKey(certPath, keyPath))
                    throw std::runtime_error("the certificate does not match the key");
            } catch (const std::exception &e) {
                err = e.what();
            }
            loop.post([&, err, route, pending] {
                if (!err.empty()) {
                    lastError = "registration failed: " + err;
                    ESCA_ERROR("%s", lastError.c_str());
                    resetAll();
                    return;
                }
                st["deviceId"] = pending["deviceId"];
                st["mqttServer"] = route.value("mqttServer", "");
                st["apiServer"] = route.value("apiServer", "");
                save();
                setPhase(kCertDownloaded);
                connectCloud();
            });
        });
    };

    // --- commands from the cloud ------------------------------------------------------------
    std::function<void(const json &)> handleCommand;
    std::function<void(const json &, const json &)> fota;
    onC2d = [&](const std::string &t, const std::string &payload) {
        json msg;
        try {
            msg = json::parse(payload);
        } catch (const json::exception &) {
            ESCA_WARN("unreadable message on %s", t.c_str());
            return;
        }
        const std::string type = msg.value("type", "");
        if (type == "provisionComplete") {
            setPhase(kProvisioned);
            publish("d2c", message("provisionAck"));
            st.erase("pending");
            st["registered"] = true;
            save();
            setPhase(kRegistered);
            for (const auto &[service, p] : latestStatus)
                reportStatus(service, p);
        } else if (type == "provisionFailed") {
            lastError = "provisioning refused: " + msg.value("reason", "");
            ESCA_ERROR("%s", lastError.c_str());
            resetAll();
        } else if (type == "command") {
            handleCommand(msg);
        } else if (type == "init") {
            // Deleted from the cloud: say so, then forget everything once it left.
            setPhase(kDeleting);
            publish("d2c", message("initAck", { { "inReplyTo", msg.value("msgId", "") } }));
            auto waits = std::make_shared<int>(0);
            std::shared_ptr<std::function<void()>> waitSent = std::make_shared<std::function<void()>>();
            *waitSent = [&, waits, waitSent] {
                std::size_t left;
                {
                    std::lock_guard<std::mutex> l(queueMutex);
                    left = queue.size();
                }
                if (left == 0 || ++*waits > 50) {
                    resetAll();
                    return;
                }
                svc.after(std::chrono::milliseconds(100), [waitSent] { (*waitSent)(); });
            };
            svc.after(std::chrono::milliseconds(100), [waitSent] { (*waitSent)(); });
        }
    };

    handleCommand = [&](const json &msg) {
        const std::string service = msg.value("service", "");
        const std::string id = msg.value("msgId", "");
        const json payload = msg.contains("payload") && msg["payload"].is_object() ? msg["payload"] : json::object();
        object->emitSignal("CommandReceived").onInterface(iface).withArguments(service, id);
        // QA03: the log names the command, never its body.
        ESCA_EVENT(log::Level::Info, "command", "%s %s", service.c_str(), id.c_str());
        const Route r = router.route(service, payload);
        auto answer = [&, service, id](int result, json out) {
            loop.post([&, service, id, result, out] { respond(service, id, result, out); });
        };
        switch (r.kind) {
        case Route::Kind::Unknown:
            respond(service, id, 1, { { "error", r.error } });
            return;
        case Route::Kind::Updater:
            fota(msg, payload);
            return;
        case Route::Kind::Iot:
            worker.post([&, payload, answer] {
                try {
                    auto iot = sdbus::createProxy(*workerBus, sdbus::ServiceName { "vn.sparc.esca.Iot1" }, sdbus::ObjectPath { "/vn/sparc/esca/Iot1" });
                    std::map<std::string, sdbus::Variant> args;
                    const json given = payload.value("args", json::object());
                    for (const auto &[k, v] : given.items())
                        args[k] = toVariant(v);
                    iot->callMethod("Command").onInterface("vn.sparc.esca.Iot1").withTimeout(std::chrono::seconds(10))
                        .withArguments(payload["device"].get<std::string>(), payload["command"].get<std::string>(), args);
                    answer(0, { { "device", payload["device"] }, { "command", payload["command"] } });
                } catch (const sdbus::Error &e) {
                    answer(1, { { "error", e.getMessage() }, { "code", e.getName() } });
                } catch (const std::exception &e) {
                    answer(1, { { "error", e.what() } });
                }
            });
            return;
        case Route::Kind::Preferences:
            worker.post([&, payload, answer] {
                json done = json::object();
                try {
                    auto settings = sdbus::createProxy(*workerBus, sdbus::ServiceName { "vn.sparc.esca.Settings1" },
                                                       sdbus::ObjectPath { "/vn/sparc/esca/Settings1" });
                    for (const auto &[k, v] : payload.items()) {
                        settings->callMethod("Set").onInterface("vn.sparc.esca.Settings1.Preferences").withArguments(k, v.dump());
                        done[k] = v;
                    }
                    answer(0, done);
                } catch (const sdbus::Error &e) {
                    answer(1, { { "error", e.getMessage() }, { "set", done } });
                }
            });
            return;
        case Route::Kind::DbusMethod:
            worker.post([&, r, answer] {
                try {
                    auto p = sdbus::createProxy(*workerBus, sdbus::ServiceName { r.busName }, sdbus::ObjectPath { r.objectPath });
                    auto call = p->createMethodCall(sdbus::InterfaceName { r.interface }, sdbus::MethodName { r.method });
                    for (const auto &a : r.args)
                        call << a;
                    if (!r.params.empty())
                        call << r.params;
                    p->callMethod(call, std::chrono::microseconds(std::chrono::seconds(10)).count());
                    answer(0, json::object());
                } catch (const sdbus::Error &e) {
                    answer(1, { { "error", e.getMessage() }, { "code", e.getName() } });
                }
            });
            return;
        }
    };

    // --- firmware update (FR08) -----------------------------------------------------------------
    bool fotaRunning = false;
    fota = [&](const json &msg, const json &payload) {
        const std::string id = msg.value("msgId", "");
        const std::string action = payload.value("action", "");
        if (action == "info") {
            respond("fota", id, 0, { { "firmware", deviceInfo()["firmware"] }, { "updateAvailable", false }, { "running", fotaRunning } });
            return;
        }
        if (action != "start") {
            respond("fota", id, 1, { { "error", "action must be info or start" } });
            return;
        }
        auto refuse = [&](const std::string &why) { respond("fota", id, 1, { { "accepted", false }, { "error", why } }); };
        if (fotaRunning)
            return refuse("an update is already running");
        const std::string url = payload.value("url", ""), sha = payload.value("sha256", ""), version = payload.value("version", "");
        if (url.rfind("https://", 0) != 0 || sha.size() != 64 || version.empty() || version.find('/') != std::string::npos)
            return refuse("an update needs version, an https url and its sha256");
        // Only when safe: level L0 and the ignition off (SDD-21 FR08).
        if (levels.level() != 0 && !(levels.level() < 0 && cfg.getBool("fota.allow_without_guard", false)))
            return refuse(levels.level() < 0 ? "the guard does not answer" : "protection level is L" + std::to_string(levels.level()));
        bool ignitionOff = cfg.getBool("fota.allow_without_vehicle", false);
        try {
            auto vehicle = sdbus::createProxy(bus, sdbus::ServiceName { "vn.sparc.esca.Vehicle1" }, sdbus::ObjectPath { "/vn/sparc/esca/Vehicle1" });
            sdbus::Variant v;
            uint64_t ts;
            bool stale;
            vehicle->callMethod("Get").onInterface("vn.sparc.esca.Vehicle1").withTimeout(std::chrono::milliseconds(500))
                .withArguments(std::string("ignition")).storeResultsTo(v, ts, stale);
            ignitionOff = !stale && v.get<double>() == 0;
        } catch (const sdbus::Error &) {
        }
        if (!ignitionOff)
            return refuse("the ignition is on or unknown");
        respond("fota", id, 0, { { "accepted", true } });
        fotaRunning = true;
        const fs::path dir = stateDir / "fota";
        const std::string file = (dir / ("esca-" + version + ".pkg")).string();
        const std::string publicKey = cfg.get("fota.public_key");
        const std::string installCmd = cfg.get("fota.install_cmd", "opkg install %FILE%");
        const std::string signature = payload.value("signature", "");
        auto progress = [&, version](const std::string &state, int pct, const std::string &error = {}) {
            json p { { "state", state }, { "progress", pct }, { "version", version } };
            if (!error.empty())
                p["error"] = error;
            loop.post([&, p] {
                latestStatus["fota"] = p;
                reportStatus("fota", p);
                if (p["state"] == "done" || p["state"] == "failed")
                    fotaRunning = false;
            });
        };
        worker.post([&, url, sha, file, dir, publicKey, installCmd, signature, progress] {
            try {
                progress("downloading", 0);
                fs::create_directories(dir);
                {
                    std::ofstream out(file, std::ios::binary | std::ios::trunc);
                    Https http({ rootPath, certPath, keyPath }, std::chrono::seconds(60));
                    int lastPct = 0;
                    const auto r = http.download(url, [&](const char *d, std::size_t n) { out.write(d, static_cast<std::streamsize>(n)); },
                                                 [&](uint64_t done, uint64_t total) {
                                                     const int pct = total ? int(done * 100 / total) : 0;
                                                     if (pct >= lastPct + 25 && pct < 100) {
                                                         lastPct = pct - pct % 25;
                                                         progress("downloading", lastPct);
                                                     }
                                                 });
                    if (r.status != 200)
                        throw std::runtime_error("download: HTTP " + std::to_string(r.status));
                }
                progress("verifying", 100);
                if (sha256File(file) != sha)
                    throw std::runtime_error("the package does not match its sha256");
                if (!publicKey.empty() && !verifySignature(file, signature, readFile(publicKey)))
                    throw std::runtime_error("the package signature is not valid");
                progress("installing", 100);
                if (runCommand(replaceAll(installCmd, "%FILE%", file)) != 0)
                    throw std::runtime_error("the installer failed");
                progress("done", 100);
            } catch (const std::exception &e) {
                std::error_code ec;
                fs::remove(file, ec);
                progress("failed", 0, e.what());
            }
        });
    };

    // --- Cloud1 -----------------------------------------------------------------------------------
    auto caller = [&] { return userOf(object->getCurrentlyProcessedMessage().getCredsUid()); };
    object->addVTable(
        sdbus::registerMethod("GetStatus").implementedAs([&] {
            std::size_t queued;
            uint64_t dropped;
            {
                std::lock_guard<std::mutex> l(queueMutex);
                queued = queue.size();
                dropped = queue.dropped();
            }
            return std::map<std::string, sdbus::Variant> {
                { "phase", sdbus::Variant(st.value("phase", kNotRegistered)) },
                { "device_id", sdbus::Variant(deviceId()) },
                { "connected", sdbus::Variant(connected) },
                { "registered", sdbus::Variant(st.value("registered", false)) },
                { "last_error", sdbus::Variant(lastError) },
                { "queued", sdbus::Variant(static_cast<uint32_t>(queued)) },
                { "dropped", sdbus::Variant(dropped) },
            };
        }),
        sdbus::registerMethod("StartOnboarding").implementedAs([&](uint32_t timeoutS) {
            if (st.value("registered", false) || session)
                error::raise(error::Busy, "the device is registered; Forget it first");
            ESCA_EVENT(log::Level::Info, "onboarding", "started by %s", caller().c_str());
            try {
                startOnboarding(timeoutS);
            } catch (const std::exception &e) {
                error::raise(error::Unavailable, e.what());
            }
        }),
        sdbus::registerMethod("CancelOnboarding").implementedAs([&] {
            stopOnboarding();
            if (!st.value("registered", false) && !session)
                setPhase(kNotRegistered);
        }),
        sdbus::registerMethod("ReportStatus").implementedAs([&](const std::string &service, const std::string &body) {
            json p;
            try {
                p = json::parse(body);
            } catch (const json::exception &) {
                error::raise(error::InvalidArgument, "status is not JSON");
            }
            latestStatus[service] = p;
            if (st.value("registered", false))
                reportStatus(service, p);
        }),
        sdbus::registerMethod("ReportEvent").implementedAs([&](const std::string &service, const std::string &name, const std::string &body) {
            json p;
            try {
                p = json::parse(body);
            } catch (const json::exception &) {
                error::raise(error::InvalidArgument, "event is not JSON");
            }
            if (!st.value("registered", false))
                error::raise(error::Unavailable, "the device is not registered");
            publish("d2c", message("event", { { "service", service }, { "name", name }, { "payload", p } }));
        }),
        sdbus::registerMethod("Call").implementedAs([&](sdbus::Result<uint32_t, std::vector<uint8_t>> &&result, const std::string &method,
                                                         const std::string &path, const std::vector<uint8_t> &body) {
            if (!st.value("registered", false))
                error::raise(error::Unavailable, "the device is not registered");
            // Each caller may use only its own paths on the API server.
            const std::string user = caller();
            bool allowed = false;
            for (const auto &prefix : cfg.getList("api." + user))
                allowed = allowed || path.rfind(prefix, 0) == 0;
            if (!allowed || path.find("..") != std::string::npos)
                error::raise(error::Denied, user + " may not call " + path);
            if (method != "GET" && method != "POST" && method != "PUT" && method != "DELETE")
                error::raise(error::InvalidArgument, "method must be GET, POST, PUT or DELETE");
            auto r = std::make_shared<sdbus::Result<uint32_t, std::vector<uint8_t>>>(std::move(result));
            const std::string url = st.value("apiServer", "") + path;
            worker.post([&, r, method, url, body] {
                try {
                    Https http({ rootPath, certPath, keyPath });
                    const auto resp = http.request(method, url, std::string(body.begin(), body.end()));
                    r->returnResults(resp.status, std::vector<uint8_t>(resp.body.begin(), resp.body.end()));
                } catch (const std::exception &e) {
                    r->returnError(sdbus::Error(sdbus::Error::Name { error::Unavailable }, e.what()));
                }
            });
        }),
        sdbus::registerMethod("Forget").implementedAs([&] {
            ESCA_EVENT(log::Level::Warning, "forget", "credentials removed by %s", caller().c_str());
            if (connected)
                publish("presence", { { "online", false } }, true);
            resetAll();
        }),
        sdbus::registerSignal("PhaseChanged").withParameters<std::string>(),
        sdbus::registerSignal("ConnectionChanged").withParameters<bool, std::string>(),
        sdbus::registerSignal("CommandReceived").withParameters<std::string, std::string>())
        .forInterface(iface);

    // The uplink changed: reconnect at once rather than after the keep-alive.
    auto settings = sdbus::createProxy(bus, sdbus::ServiceName { "vn.sparc.esca.Settings1" }, sdbus::ObjectPath { "/vn/sparc/esca/Settings1" });
    settings->uponSignal("UplinkChanged").onInterface("vn.sparc.esca.Settings1.Ethernet").call([&](const std::string &) {
        if (session)
            session->reconnect();
    });

    svc.every(std::chrono::seconds(cfg.getInt("queue.sync_s", 5)), [&] {
        std::lock_guard<std::mutex> l(queueMutex);
        queue.flush();
    });

    // --- start --------------------------------------------------------------------------------------
    svc.after(std::chrono::milliseconds(0), [&] {
        const bool haveCert = fs::exists(certPath) && fs::exists(keyPath) && fs::exists(rootPath);
        if (haveCert && (st.value("registered", false) || st.contains("pending")) && !deviceId().empty()) {
            connectCloud();
        } else if (autoOnboard) {
            try {
                startOnboarding(onboardingTimeout);
            } catch (const std::exception &e) {
                lastError = e.what();
                ESCA_ERROR("onboarding not started: %s", e.what());
                svc.setState(ServiceState::Degraded, "onboarding unavailable");
            }
        }
    });
    const int r = svc.run();
    if (connected) {
        // A clean stop says offline itself rather than waiting for the will.
        publish("presence", { { "online", false } }, true);
        std::this_thread::sleep_for(std::chrono::milliseconds(300));
    }
    session.reset();
    softap.reset();
    std::lock_guard<std::mutex> l(queueMutex);
    queue.flush();
    return r;
} catch (const std::exception &e) {
    std::fprintf(stderr, "esca-cloud-client: fatal: %s\n", e.what());
    return 1;
}
