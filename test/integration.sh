#!/bin/bash
# End to end against the real ESCA cloud from the esca-cloud repository, all
# on this machine: a fresh PKI, mosquitto with TLS and client certificates,
# the common and cloud servers, and the app simulator onboarding the device
# over the SoftAP TLS channel (wired uplink: empty SSID). Board services the
# client calls are pretend ones on a private session bus.
#   test/integration.sh <build dir> <esca-cloud checkout>
set -u
BUILD=$(cd "${1:?build dir}" && pwd)
CLOUD=$(cd "${2:?esca-cloud checkout}" && pwd)
SRC=$(cd "$(dirname "$0")/.." && pwd)
if [ -z "${DBUS_SESSION_BUS_ADDRESS:-}" ] || [ -z "${ESCA_IN_SESSION:-}" ]; then
    ESCA_IN_SESSION=1 exec dbus-run-session -- "$0" "$@"
fi
T=$(mktemp -d)
trap 'kill $(jobs -p) 2>/dev/null; wait 2>/dev/null; rm -rf "$T"' EXIT
pass=0 fail=0
check() { if eval "$2"; then echo "PASS $1"; pass=$((pass + 1)); else echo "FAIL $1"; fail=$((fail + 1)); fi; }
wait_for() { local n=${2:-100}; for _ in $(seq $n); do eval "$1" && return 0; sleep 0.1; done; return 1; }
free_port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }

PY="$CLOUD/.venv/bin/python"
export ESCA_PUBLIC_HOST=127.0.0.1 ESCA_PKI_DIR=$T/pki ESCA_DATA_DIR=$T/data ESCA_DATABASE_URL=sqlite:///$T/data/cloud.db
export ESCA_COMMON_PORT=$(free_port) ESCA_CLOUD_PORT=$(free_port) ESCA_MQTT_PORT=$(free_port) ESCA_FACTORY_TOKEN=test-token
export ESCA_MQTT_HOST_INTERNAL=127.0.0.1 ESCA_JWT_SECRET=test-secret
ONB_PORT=$(free_port)
mkdir -p "$T/data/mosquitto" "$T/etc/esca" "$T/state"
cd "$CLOUD"
"$PY" -m escacloud.pki init --dir "$T/pki" > /dev/null
"$PY" -c "from escacloud.db import init_db; init_db()"
sed -e "s|@PKI@|$T/pki|g" -e "s|@DATA@|$T/data/mosquitto|g" -e "s|@CONF@|$CLOUD/mosquitto|g" \
    -e "s|^listener 8883|listener $ESCA_MQTT_PORT 127.0.0.1|" mosquitto/mosquitto.conf.in > "$T/mosquitto.conf"
# The packaged broker is confined by AppArmor to its own paths; a copy of
# the binary in the test directory is not, and leaves the checkout alone.
mkdir -p "$T/bin" && cp "$(command -v mosquitto)" "$T/bin/mosquitto"
start_broker() { "$T/bin/mosquitto" -c "$T/mosquitto.conf" >> "$T/mosquitto.out" 2>&1 & BROKER=$!; }
start_broker
"$PY" -m uvicorn escacloud.common_server:app --host 127.0.0.1 --port $ESCA_COMMON_PORT \
    --ssl-keyfile "$T/pki/common-server.key" --ssl-certfile "$T/pki/common-server.crt" > "$T/common.out" 2>&1 &
"$PY" -m uvicorn escacloud.cloud_server:app --host 127.0.0.1 --port $ESCA_CLOUD_PORT \
    --ssl-keyfile "$T/pki/cloud-server.key" --ssl-certfile "$T/pki/cloud-server.crt" > "$T/cloud.out" 2>&1 &
python3 -u "$SRC/test/fake_services.py" > "$T/services.out" 2>&1 &
wait_for 'grep -q ready "$T/services.out" && grep -q "Application startup complete" "$T/common.out" && grep -q "Application startup complete" "$T/cloud.out"' 200
export HOME=$T # app_sim keeps its session in ~/.esca-app.json
A="$PY -m escacloud.tools.app_sim --cloud https://127.0.0.1:$ESCA_CLOUD_PORT --common https://127.0.0.1:$ESCA_COMMON_PORT --ca $T/pki/root-ca.crt"

QR=$($A factory --model ESCA-DX-U2100 --serial DXTEST01 --mac 02:00:00:00:00:42 --token test-token | python3 -c 'import json,sys; print(json.load(sys.stdin)["qr"])')
$A signup tester secret123 > /dev/null

cat > "$T/etc/esca/cloud.conf" <<J
[cloud]
state_dir = $T/state
bootstrap_ca = $T/pki/root-ca.crt
commands = $SRC/data/defaults/cloud/commands.json
[onboarding]
transport = softap
listen = 127.0.0.1
port = $ONB_PORT
cert = $T/pki/tcp-server.crt
key = $T/pki/tcp-server.key
[device]
serial = DXTEST01
mac = 02:00:00:00:00:42
model = ESCA-DX-U2100
firmware = 0.1.0
[mqtt]
keepalive_s = 5
[queue]
sync_s = 1
[api]
$(id -un) = /v1/health
J
export ESCA_CONFIG_ROOT=$T ESCA_LOG_STDERR=1
"$BUILD/esca-cloud-client" --session > "$T/client.out" 2>&1 &
CLIENT=$!
C="busctl --user call vn.sparc.esca.Cloud1 /vn/sparc/esca/Cloud1 vn.sparc.esca.Cloud1"
wait_for '$C GetStatus >/dev/null 2>&1'
status() { $C GetStatus | tr ' ' '\n' | grep -A2 "\"$1\"" | sed -n 3p | tr -d '"'; }

check "unregistered, waiting for the app" '[ "$(status phase)" = PRD_WAITING_FOR_CLIENT ]'
$A onboard "$QR" --device 127.0.0.1 --port $ONB_PORT --ssid "" --timeout 30 > "$T/onboard.out" 2>&1
DEV=$(sed -n 's/^device \([^ ]*\) (.*/\1/p' "$T/onboard.out")
check "the app onboards the device (wired uplink)" 'grep -q "^registered: $DEV" "$T/onboard.out"'
check "the client is registered and connected" 'wait_for "[ \"\$(status phase)\" = PRD_REGISTERED ] && [ \"\$(status connected)\" = true ]"'
check "the key stayed on the board, mode 0600" '[ "$(stat -c %a "$T/state/deviceKey.key")" = 600 ] && ! grep -rqs "PRIVATE KEY" "$T/data"'
check "the certificate is for the device id" '[ "$("$PY" "$SRC/test/cert_cn.py" "$T/state/deviceCert.pem")" = "$DEV" ]'
check "the cloud sees it online" 'wait_for "$A device $DEV | grep -q \"\\\"online\\\": true\""'

# Commands (FR04), refused ones carry the reason (QA01).
$A control $DEV device=relay1 command=set 'args={"channel": 2, "on": true}' > "$T/c1.out"
check "device-control reaches Iot1.Command" 'grep -q "iot relay1 set channel=2,on=1" "$T/services.out" && grep -q "\"status\": \"answered\"" "$T/c1.out"'
$A control $DEV device=locked command=set 'args={"on": true}' > "$T/c2.out"
check "a refused command answers result 1 with the reason" 'grep -q "\"status\": \"failed\"" "$T/c2.out" && grep -q "protection level L3" "$T/c2.out"'
$A control $DEV display.brightness=40 > "$T/c3.out"
check "preferences are set" 'grep -q "pref display.brightness 40" "$T/services.out" && grep -q answered "$T/c3.out"'
$A fota $DEV info > "$T/f1.out"
check "fota info answers" 'grep -q "\"firmware\": \"0.1.0\"" "$T/f1.out"'
$A fota $DEV start > "$T/f2.out"
check "fota start without a package is refused" 'grep -q "\"status\": \"failed\"" "$T/f2.out"'

# Status (FR05) and the offline queue (FR06).
$C ReportStatus ss iot '{"devices": 3}' > /dev/null
check "status reaches the cloud" 'wait_for "$A device $DEV | grep -q \"\\\"devices\\\": 3\""'
kill $BROKER; wait $BROKER 2>/dev/null
check "the client notices the broker is gone" 'wait_for "[ \"\$(status connected)\" = false ]" 150'
for i in $(seq 1 20); do $C ReportEvent sss iot tick "{\"n\": $i}" > /dev/null; done
$C ReportStatus ss iot '{"devices": 4}' > /dev/null
$C ReportStatus ss iot '{"devices": 5}' > /dev/null
check "events wait in the queue" '[ "$(status queued)" -ge 20 ]'
start_broker
check "reconnects after the outage" 'wait_for "[ \"\$(status connected)\" = true ]" 400'
check "the queue drains" 'wait_for "[ \"\$(status queued)\" = 0 ]" 100'
events() { $A messages $DEV | python3 -c "import json,sys; print(' '.join(str(m['body']['payload']['n']) for m in sorted(json.load(sys.stdin), key=lambda m: m['body']['ts']) if m.get('type') == 'event'))"; }
check "all 20 events arrived in order" 'wait_for "[ \"\$(events)\" = \"$(seq -s " " 1 20)\" ]" 50'
check "the status was coalesced to the latest" '$A device $DEV | grep -q "\"devices\": 5"'

# Restart: the client reconnects from its saved state.
kill $CLIENT; wait $CLIENT 2>/dev/null
"$BUILD/esca-cloud-client" --session > "$T/client2.out" 2>&1 &
CLIENT=$!
check "after a restart it reconnects as registered" 'wait_for "[ \"\$(status connected)\" = true ] && [ \"\$(status phase)\" = PRD_REGISTERED ]" 150'
check "the log has no OTP, key or payload" '! grep -qi "otp\|PRIVATE\|brightness" "$T/client.out" "$T/client2.out"'

# Deletion (FR07).
$A delete $DEV > /dev/null
check "deleted in the cloud: credentials gone, unregistered" 'wait_for "[ \"\$(status phase)\" = PRD_WAITING_FOR_CLIENT ] || [ \"\$(status phase)\" = PRD_NOT_REGISTERED ]" 100 && [ ! -e "$T/state/deviceCert.pem" ] && [ ! -e "$T/state/deviceKey.key" ]'
db() { python3 -c "import sqlite3,sys; print(sqlite3.connect('$T/data/cloud.db').execute(sys.argv[1]).fetchone()[0])" "$1"; }
check "the cloud saw the initAck and marked it deleted" 'wait_for "[ \"\$(db \"select state from devices where device_id = '"'"'$DEV'"'"'\")\" = deleted ]" 50 && [ "$(db "select count(*) from messages where type = '"'"'initAck'"'"'")" = 1 ]'

echo "$pass passed, $fail failed"
[ $fail -eq 0 ] || { for f in client client2 services onboard common cloud mosquitto; do echo "--- $f"; tail -25 "$T/$f.out" 2>/dev/null; done; }
[ $fail -eq 0 ]
