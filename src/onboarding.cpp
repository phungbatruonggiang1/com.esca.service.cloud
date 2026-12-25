#include "onboarding.hpp"

using nlohmann::json;

namespace esca::cloud {

std::string Onboarding::handle(const std::string &line, Outcome &outcome)
{
    outcome = Outcome::Continue;
    json req;
    try {
        req = json::parse(line);
    } catch (const json::exception &) {
        return json({ { "cmd", nullptr }, { "seq", nullptr }, { "result", kErrBadRequest }, { "data", json::object() } }).dump();
    }
    const std::string cmd = req.value("cmd", "");
    const json data = req.contains("data") && req["data"].is_object() ? req["data"] : json::object();
    int result = kOk;
    json out = json::object();
    try {
        if (cmd == "getDeviceInfo") {
            out = hooks_.deviceInfo ? hooks_.deviceInfo() : json::object();
        } else if (cmd == "setCertInfo") {
            bool ok = true;
            for (const char *k : { "otp", "deviceId", "commonServer" })
                ok = ok && data.contains(k) && data[k].is_string() && !data[k].get<std::string>().empty();
            const std::string server = ok ? data["commonServer"].get<std::string>() : "";
            if (!ok || server.rfind("https://", 0) != 0 || data["deviceId"].get<std::string>().find_first_of("/+#") != std::string::npos)
                result = kErrBadRequest;
            else
                for (const char *k : { "otp", "deviceId", "commonServer" })
                    pending_[k] = data[k];
        } else if (cmd == "apScanList") {
            out = hooks_.scanAccessPoints ? hooks_.scanAccessPoints() : json { { "aps", json::array() } };
        } else if (cmd == "setApInfo") {
            const std::string ssid = data.value("ssid", "");
            if (ssid.empty() && !hooks_.allowWired)
                result = kErrBadRequest;
            else
                pending_["ap"] = { { "ssid", ssid }, { "password", data.value("password", "") },
                                   { "security", data.value("security", ssid.empty() ? "none" : "wpa2") } };
        } else if (cmd == "releaseDev") {
            const bool ok = pending_.contains("otp") && pending_.contains("deviceId") && pending_.contains("commonServer") &&
                            pending_.contains("ap");
            result = ok ? kOk : kErrState;
            if (ok)
                outcome = Outcome::Released;
        } else if (cmd == "cancelSetup") {
            reset();
            outcome = Outcome::Cancelled;
        } else {
            result = kErrBadRequest;
        }
    } catch (const std::exception &) {
        result = kErrInternal;
    }
    return json({ { "cmd", cmd }, { "seq", req.contains("seq") ? req["seq"] : json(nullptr) }, { "result", result }, { "data", out } }).dump();
}

} // namespace esca::cloud
