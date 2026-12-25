// Cloud commands to board services (SDD-21 Router, FR04). The command table
// says which handler owns each cloud service; handlers never touch hardware,
// they call the board service that owns it, which asks the guard.
//
//   {"device-control": {"handler": "iot|preferences"},
//    "fota": {"handler": "updater"},
//    "app": {"handler": "vn.sparc.esca.AppManager1"},
//    "power": {"handler": "vn.sparc.esca.Power1.Restart"}}

#pragma once

#include <map>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

namespace esca::cloud {

/// What to do with one command, decided without calling anything.
struct Route {
    enum class Kind { Iot, Preferences, Updater, DbusMethod, Unknown } kind = Kind::Unknown;
    std::string busName, objectPath, interface, method; ///< for DbusMethod
    std::vector<std::string> args;                      ///< string arguments for DbusMethod
    std::map<std::string, std::string> params;          ///< an a{ss} after them, if "params" is given
    std::string error;                                  ///< for Unknown
};

class Router {
public:
    explicit Router(const nlohmann::json &table);
    Route route(const std::string &service, const nlohmann::json &payload) const;
    std::vector<std::string> services() const;

private:
    std::map<std::string, std::string> handlers_;
    std::map<std::string, std::vector<std::string>> defaultArgs_;
};

/// "vn.sparc.esca.Power1" → "/vn/sparc/esca/Power1".
std::string pathForBusName(const std::string &busName);

} // namespace esca::cloud
