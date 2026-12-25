// The onboarding conversation with the phone app (SDD-21 FR01), the same on
// the SoftAP TLS socket and on the BLE set-up service: one JSON object per
// line, requests {"cmd", "seq", "data"}, answers {"cmd", "seq", "result",
// "data"}. Commands: getDeviceInfo, setCertInfo, apScanList, setApInfo,
// releaseDev, cancelSetup.

#pragma once

#include <functional>
#include <string>

#include <nlohmann/json.hpp>

namespace esca::cloud {

constexpr int kOk = 0, kErrBadRequest = 1, kErrState = 2, kErrInternal = 3;

struct OnboardingHooks {
    std::function<nlohmann::json()> deviceInfo;
    std::function<nlohmann::json()> scanAccessPoints; ///< {"aps": [...]}
    /// An empty SSID means the wired uplink (TC03); false refuses it.
    bool allowWired = true;
};

class Onboarding {
public:
    enum class Outcome { Continue, Released, Cancelled };

    explicit Onboarding(OnboardingHooks hooks) : hooks_(std::move(hooks)) {}

    /// One request line → one answer line (without '\n').
    std::string handle(const std::string &line, Outcome &outcome);

    /// What the app gave: {"otp", "deviceId", "commonServer", "ap": {"ssid", "password", "security"}}.
    const nlohmann::json &pending() const { return pending_; }
    void reset() { pending_ = nlohmann::json::object(); }

private:
    OnboardingHooks hooks_;
    nlohmann::json pending_ = nlohmann::json::object();
};

} // namespace esca::cloud
