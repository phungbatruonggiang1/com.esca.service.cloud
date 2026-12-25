# com.esca.service.cloud

`esca-cloud-client` (SDD-21): the board's one connection to the ESCA cloud,
D-Bus `vn.sparc.esca.Cloud1`. The wire protocol is the esca-cloud
repository's `escacloud/protocol.py`; `escacloud/tools/device_sim.py` is the
reference device this client follows.

- **Onboarding**: the six commands over TLS on 5500 (SoftAP) and/or the same
  JSON lines over the BLE set-up service of esca-bled. An empty SSID in
  `setApInfo` means the wired uplink.
- **Identity**: an EC P-256 key made on the board (0600, never sent), a CSR
  with CN = device id, the certificate and root from the common server.
- **Connection**: MQTT 3.1.1 over TLS with the device certificate, client id =
  device id, persistent session, retained presence with a last will, QoS 1,
  back-off 1–30 s, reconnect at once on `UplinkChanged`. The MQTT, TLS and
  HTTPS code is in this repository (OpenSSL only).
- **Queue**: everything for the cloud is queued on disk until acknowledged;
  status coalesced per service, events and responses never; 100 MB cap.
- **Commands**: the command table (`commands.json`) maps cloud services to
  board services: `iot` (Iot1.Command), `preferences` (Settings1), `updater`
  (fota), or a D-Bus method. Board services ask the guard.
- **Updates**: `fota start` only at L0 with the ignition off; download over
  HTTPS, sha256 and optional signature check, install command, progress as
  `status` of `fota`.
- The journal never holds keys, OTPs or payload bodies.

Credentials are not in this repository: the image installs the bootstrap CA
and the onboarding certificate from the site PKI (see the recipe).

## Build and test

```
cmake -S . -B build && cmake --build build
build/cloud-test
test/integration.sh build <esca-cloud checkout>   # the real cloud, on this machine
```

The integration test makes its own PKI, runs mosquitto with TLS and the
common and cloud servers from the checkout's `.venv`, onboards the client
with the app simulator, then checks commands, status, a broker outage with
20 queued events, a restart, and deletion.
