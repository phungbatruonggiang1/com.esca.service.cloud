// Tests of the cloud client logic that need no cloud.

#include <filesystem>
#include <fstream>
#include <thread>

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include "check.hpp"
#include "https.hpp"
#include "identity.hpp"
#include "mqtt.hpp"
#include "onboarding.hpp"
#include "queue.hpp"
#include "router.hpp"
#include "tls.hpp"

namespace fs = std::filesystem;
using namespace esca::cloud;
using nlohmann::json;

namespace {
fs::path tempDir(const std::string &name)
{
    const fs::path p = fs::temp_directory_path() / ("esca-cloud-" + name);
    fs::remove_all(p);
    fs::create_directories(p);
    return p;
}

/// A self-signed certificate for 127.0.0.1 with the key at `keyPath`.
void selfSigned(const std::string &keyPath, const std::string &certPath)
{
    generateKey(keyPath);
    FILE *f = std::fopen(keyPath.c_str(), "r");
    EVP_PKEY *key = PEM_read_PrivateKey(f, nullptr, nullptr, nullptr);
    std::fclose(f);
    X509 *x = X509_new();
    ASN1_INTEGER_set(X509_get_serialNumber(x), 1);
    X509_gmtime_adj(X509_getm_notBefore(x), 0);
    X509_gmtime_adj(X509_getm_notAfter(x), 3600);
    X509_set_pubkey(x, key);
    X509_NAME *n = X509_get_subject_name(x);
    X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char *>("127.0.0.1"), -1, -1, 0);
    X509_set_issuer_name(x, n);
    X509V3_CTX ctx;
    X509V3_set_ctx_nodb(&ctx);
    X509V3_set_ctx(&ctx, x, x, nullptr, nullptr, 0);
    X509_EXTENSION *ext = X509V3_EXT_conf_nid(nullptr, &ctx, NID_subject_alt_name, "IP:127.0.0.1");
    X509_add_ext(x, ext, -1);
    X509_EXTENSION_free(ext);
    X509_sign(x, key, EVP_sha256());
    f = std::fopen(certPath.c_str(), "w");
    PEM_write_X509(f, x);
    std::fclose(f);
    X509_free(x);
    EVP_PKEY_free(key);
}
} // namespace

TEST("onboarding: the six commands, wired uplink, release only when complete")
{
    OnboardingHooks h;
    h.deviceInfo = [] { return json { { "serial", "S1" }, { "model", "M" } }; };
    Onboarding o(h);
    Onboarding::Outcome out;
    auto call = [&](const json &req) { return json::parse(o.handle(req.dump(), out)); };
    json r = call({ { "cmd", "getDeviceInfo" }, { "seq", 1 } });
    CHECK(r["result"] == 0 && r["seq"] == 1 && r["data"]["serial"] == "S1" && r["cmd"] == "getDeviceInfo");
    CHECK(call({ { "cmd", "releaseDev" }, { "seq", 2 } })["result"] == kErrState && out == Onboarding::Outcome::Continue);
    CHECK(call({ { "cmd", "setCertInfo" }, { "seq", 3 }, { "data", { { "otp", "1" } } } })["result"] == kErrBadRequest);
    CHECK(call({ { "cmd", "setCertInfo" }, { "seq", 3 }, { "data", { { "otp", "1" }, { "deviceId", "a/b" }, { "commonServer", "https://x" } } } })["result"] == kErrBadRequest);
    CHECK(call({ { "cmd", "setCertInfo" }, { "seq", 4 }, { "data", { { "otp", "123456" }, { "deviceId", "dev-1" }, { "commonServer", "https://c:8443" } } } })["result"] == 0);
    CHECK(call({ { "cmd", "apScanList" }, { "seq", 5 } })["data"]["aps"].is_array());
    CHECK(call({ { "cmd", "setApInfo" }, { "seq", 6 }, { "data", { { "ssid", "" } } } })["result"] == 0); // wired
    CHECK(o.pending()["ap"]["security"] == "none");
    r = call({ { "cmd", "releaseDev" }, { "seq", 7 } });
    CHECK(r["result"] == 0 && out == Onboarding::Outcome::Released && o.pending()["deviceId"] == "dev-1");
    CHECK(call({ { "cmd", "bogus" }, { "seq", 8 } })["result"] == kErrBadRequest);
    CHECK(json::parse(o.handle("not json", out))["result"] == kErrBadRequest);
    call({ { "cmd", "cancelSetup" }, { "seq", 9 } });
    CHECK(out == Onboarding::Outcome::Cancelled && o.pending().empty());
    OnboardingHooks noWired;
    noWired.allowWired = false;
    Onboarding o2(noWired);
    CHECK(json::parse(o2.handle(R"({"cmd": "setApInfo", "seq": 1, "data": {"ssid": ""}})", out))["result"] == kErrBadRequest);
}

TEST("router: the command table decides the handler")
{
    const Router r(json::parse(R"({
        "device-control": {"handler": "iot|preferences"},
        "fota": {"handler": "updater"},
        "app": {"handler": "vn.sparc.esca.AppManager1"},
        "power": {"handler": "vn.sparc.esca.Power1.Restart", "args": ["cloud request"]}})"));
    CHECK(r.route("device-control", { { "device", "relay1" }, { "command", "set" } }).kind == Route::Kind::Iot);
    CHECK(r.route("device-control", { { "device", "relay1" } }).kind == Route::Kind::Unknown);
    CHECK(r.route("device-control", { { "display.brightness", 50 } }).kind == Route::Kind::Preferences);
    CHECK(r.route("fota", { { "action", "info" } }).kind == Route::Kind::Updater);
    const Route app = r.route("app", json::parse(R"({"method": "Launch", "args": ["vn.sparc.esca.adas"], "params": {"mode": "x"}})"));
    CHECK(app.kind == Route::Kind::DbusMethod && app.busName == "vn.sparc.esca.AppManager1" && app.objectPath == "/vn/sparc/esca/AppManager1");
    CHECK(app.method == "Launch" && app.args.size() == 1 && app.params.at("mode") == "x");
    const Route p = r.route("power", json::object());
    CHECK(p.kind == Route::Kind::DbusMethod && p.busName == "vn.sparc.esca.Power1" && p.method == "Restart" && p.args.at(0) == "cloud request");
    CHECK(r.route("app", json::object()).kind == Route::Kind::Unknown); // no method
    CHECK(r.route("unknown", json::object()).error == "unknown service unknown");
    CHECK((r.services() == std::vector<std::string> { "app", "device-control", "fota", "power" }));
}

TEST("queue: order, acks, rewind, restart, coalescing")
{
    const fs::path d = tempDir("queue");
    {
        Queue q(d.string());
        q.put("t", "e1");
        q.putCoalesced("status:a", "t", "s1");
        q.put("t", "e2");
        q.putCoalesced("status:a", "t", "s2"); // replaces s1, not yet sent
        auto m1 = q.next(), m2 = q.next(), m3 = q.next();
        CHECK(m1 && m1->payload == "e1" && m2 && m2->payload == "e2" && m3 && m3->payload == "s2" && !q.next());
        q.ack(m1->id);
        CHECK(q.size() == 2);
        q.rewind(); // reconnect: e2 and s2 go out again
        auto again = q.next();
        CHECK(again && again->payload == "e2");
        // A new status while s2 is in flight is queued after it, not over it.
        q.putCoalesced("status:a", "t", "s3");
        q.flush();
    }
    {
        Queue q(d.string()); // what a restart sees: e2, then the latest status
        CHECK(q.size() == 2);
        auto a = q.next(), b = q.next();
        CHECK(a && a->payload == "e2" && b && b->payload == "s3" && !q.next());
        q.ack(a->id);
        q.ack(b->id);
        CHECK(q.size() == 0);
        q.flush();
    }
    {
        Queue q(d.string());
        CHECK(q.size() == 0 && !q.next());
        q.put("t", "later");
        CHECK(q.next()->id > 4);
    }
}

TEST("queue: 720 events survive and keep order; the cap drops the oldest")
{
    const fs::path d = tempDir("queue-many");
    {
        Queue q(d.string(), 100ull << 20, 4096);
        for (int i = 0; i < 720; ++i)
            q.put("esca/v1/x/d2c", "{\"n\":" + std::to_string(i) + "}");
        q.flush();
    }
    Queue q(d.string(), 100ull << 20, 4096);
    CHECK(q.size() == 720);
    for (int i = 0; i < 720; ++i) {
        auto m = q.next();
        if (!m || m->payload != "{\"n\":" + std::to_string(i) + "}") {
            CHECK(false);
            break;
        }
        q.ack(m->id);
    }
    q.flush();
    std::size_t segments = 0;
    for (const auto &e : fs::directory_iterator(d))
        segments += e.path().extension() == ".q";
    CHECK(segments <= 2);

    const fs::path c = tempDir("queue-cap");
    Queue small(c.string(), 8192, 2048);
    for (int i = 0; i < 400; ++i)
        small.put("t", std::string(40, 'x'));
    CHECK(small.bytes() <= 8192 + 2048 && small.dropped() > 0 && small.size() + small.dropped() == 400);
}

TEST("mqtt frames: connect with will and persistent session, QoS 1 publish")
{
    mqtt::Will w { "esca/v1/d/presence", "{\"online\":false}", true };
    const auto c = mqtt::connectPacket("d", 30, false, &w);
    CHECK(c[0] == 0x10 && c[9] == (0x04 | 0x08 | 0x20)); // will, QoS 1, retain; not clean
    const auto p = mqtt::publishPacket("t", "x", 1, 0x1234, true, false);
    CHECK((p == std::vector<uint8_t> { 0x33, 6, 0, 1, 't', 0x12, 0x34, 'x' }));
    std::vector<uint8_t> buf = mqtt::publishPacket("a/b", "hi", 1, 7, false, false);
    auto pk = mqtt::takePackets(buf);
    std::string topic, payload;
    uint16_t id;
    CHECK(pk.size() == 1 && mqtt::parsePublish(pk[0], topic, payload, id) && topic == "a/b" && payload == "hi" && id == 7);
    CHECK((mqtt::pubackPacket(7) == std::vector<uint8_t> { 0x40, 2, 0, 7 }));
    CHECK(mqtt::connackReason(5) == "not authorized");
}

TEST("urls and HTTP responses")
{
    const Url u = parseUrl("https://10.0.0.1:8443/v1/route");
    CHECK(u.host == "10.0.0.1" && u.port == 8443 && u.path == "/v1/route" && u.scheme == "https");
    CHECK(parseUrl("mqtts://broker").port == 8883 && parseUrl("https://h").path == "/");
    CHECK_THROWS(parseUrl("nonsense"));
    HttpResponse r;
    CHECK(!parseResponse("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nab", r));
    CHECK(parseResponse("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nabcde", r) && r.status == 200 && r.body == "abcde");
    CHECK(parseResponse("HTTP/1.1 201 Created\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n", r) && r.body == "abcde" && r.status == 201);
    CHECK(r.headers.at("transfer-encoding") == "chunked");
    CHECK_THROWS(parseResponse("SMTP nope\r\n\r\n", r));
}

TEST("identity: key mode 0600, CSR, certificate checks, sha256")
{
    const fs::path d = tempDir("identity");
    const std::string key = (d / "k.key").string(), cert = (d / "c.pem").string();
    selfSigned(key, cert);
    CHECK((fs::status(key).permissions() & fs::perms::all) == (fs::perms::owner_read | fs::perms::owner_write));
    const std::string csr = makeCsr(key, "dev-42");
    CHECK(csr.rfind("-----BEGIN CERTIFICATE REQUEST-----", 0) == 0);
    CHECK(certificateCommonName(readFile(cert)) == "127.0.0.1");
    CHECK(certificateMatchesKey(cert, key));
    generateKey((d / "other.key").string());
    CHECK(!certificateMatchesKey(cert, (d / "other.key").string()));
    writeFile((d / "f").string(), "abc");
    CHECK(sha256File((d / "f").string()) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
}

TEST("TLS: line protocol over a loopback server; a wrong CA is refused")
{
    const fs::path d = tempDir("tls");
    const std::string key = (d / "s.key").string(), cert = (d / "s.pem").string();
    selfSigned(key, cert);
    TlsServer server("127.0.0.1", 0, cert, key);
    std::thread t([&] {
        auto s = server.accept(std::chrono::seconds(5));
        if (!s)
            return;
        const std::string line = s->readLine(std::chrono::seconds(5));
        s->writeAll("echo " + line + "\n");
        s->shutdown();
    });
    auto c = TlsStream::connect("127.0.0.1", server.port(), { cert, "", "" }, std::chrono::seconds(5));
    c->writeAll(std::string("{\"cmd\":\"getDeviceInfo\"}\n"));
    CHECK(c->readLine(std::chrono::seconds(5)) == "echo {\"cmd\":\"getDeviceInfo\"}");
    t.join();

    const std::string otherKey = (d / "o.key").string(), otherCert = (d / "o.pem").string();
    selfSigned(otherKey, otherCert);
    std::thread t2([&] {
        try {
            server.accept(std::chrono::seconds(5));
        } catch (const std::exception &) {
        }
    });
    bool refused = false;
    try {
        TlsStream::connect("127.0.0.1", server.port(), { otherCert, "", "" }, std::chrono::seconds(5));
    } catch (const TlsError &e) {
        refused = std::string(e.what()).find("refused") != std::string::npos;
    }
    t2.join();
    CHECK(refused);
}

int main() { return check::run_all(); }
