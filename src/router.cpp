#include "router.hpp"

#include <algorithm>
#include <cctype>

using nlohmann::json;

namespace esca::cloud {

std::string pathForBusName(const std::string &busName)
{
    std::string p = "/" + busName;
    std::replace(p.begin(), p.end(), '.', '/');
    return p;
}

Router::Router(const json &table)
{
    for (const auto &[service, entry] : table.items()) {
        handlers_[service] = entry.is_object() ? entry.value("handler", "") : entry.get<std::string>();
        if (entry.is_object() && entry.contains("args"))
            for (const auto &a : entry["args"])
                defaultArgs_[service].push_back(a.get<std::string>());
    }
}

std::vector<std::string> Router::services() const
{
    std::vector<std::string> out;
    for (const auto &[s, h] : handlers_)
        out.push_back(s);
    return out;
}

Route Router::route(const std::string &service, const json &payload) const
{
    Route r;
    const auto it = handlers_.find(service);
    if (it == handlers_.end()) {
        r.error = "unknown service " + service;
        return r;
    }
    const std::string &h = it->second;
    auto pick = [&](const std::string &name) {
        if (name == "iot") {
            if (!payload.contains("device") || !payload.contains("command")) {
                r.error = "an iot command needs device and command";
                return;
            }
            r.kind = Route::Kind::Iot;
        } else if (name == "preferences") {
            if (!payload.is_object() || payload.empty()) {
                r.error = "nothing to set";
                return;
            }
            r.kind = Route::Kind::Preferences;
        } else if (name == "updater") {
            r.kind = Route::Kind::Updater;
        } else if (name.rfind("vn.sparc.esca.", 0) == 0) {
            // "Bus.Name1" (method in the payload) or "Bus.Name1.Method".
            const auto dot = name.rfind('.');
            const std::string last = name.substr(dot + 1);
            const bool hasMethod = !last.empty() && std::isupper(static_cast<unsigned char>(last[0])) &&
                                   !std::isdigit(static_cast<unsigned char>(last.back()));
            r.busName = hasMethod ? name.substr(0, dot) : name;
            r.method = hasMethod ? last : payload.value("method", "");
            r.interface = r.busName;
            r.objectPath = pathForBusName(r.busName);
            if (r.method.empty() || !std::isupper(static_cast<unsigned char>(r.method[0]))) {
                r.error = "no method for " + name;
                return;
            }
            if (payload.contains("args"))
                for (const auto &a : payload["args"])
                    r.args.push_back(a.is_string() ? a.get<std::string>() : a.dump());
            else if (const auto d = defaultArgs_.find(service); d != defaultArgs_.end())
                r.args = d->second;
            if (payload.contains("params") && payload["params"].is_object())
                for (const auto &[k, v] : payload["params"].items())
                    r.params[k] = v.is_string() ? v.get<std::string>() : v.dump();
            r.kind = Route::Kind::DbusMethod;
        } else {
            r.error = "unknown handler " + name;
        }
    };
    if (h == "iot|preferences")
        pick(payload.contains("device") ? "iot" : "preferences");
    else
        pick(h);
    return r;
}

} // namespace esca::cloud
