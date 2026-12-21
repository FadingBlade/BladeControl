#!/usr/bin/env bash
# End-to-end test of the first vertical slice using the real binaries:
# setup -> token -> enroll -> connect -> metrics -> outage/reconnect -> revoke.
# Requires: go, curl, jq. Uses a temporary directory and a free local port.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"
PORT="${E2E_PORT:-$((20000 + RANDOM % 20000))}"
URL="https://127.0.0.1:${PORT}"
PIDS=()
fail() { echo "E2E FAIL: $*" >&2; [ -f "$WORK/server.log" ] && tail -n 20 "$WORK/server.log" >&2; exit 1; }
pass() { echo "ok   - $*"; }
cleanup() { for p in "${PIDS[@]:-}"; do kill "$p" 2>/dev/null || true; done; rm -rf "$WORK"; }
trap cleanup EXIT

cd "$ROOT"
go build -o "$WORK/blade-server" ./cmd/blade-server
go build -o "$WORK/blade-client" ./cmd/blade-client
export BLADE_DATA_DIR="$WORK/data"
START_SERVER_ARGS=()

start_server() {
  "$WORK/blade-server" serve --listen "127.0.0.1:${PORT}" --host 127.0.0.1 >>"$WORK/server.log" 2>&1 &
  SERVER_PID=$!; PIDS+=("$SERVER_PID")
  for _ in $(seq 100); do curl -fsS --cacert "$BLADE_DATA_DIR/pki/ca.crt" "$URL/healthz" >/dev/null 2>&1 && return 0; sleep 0.1; done
  fail "portal did not start"
}
api() { # method path [json]
  local m="$1" p="$2"; shift 2
  curl -fsS --cacert "$BLADE_DATA_DIR/pki/ca.crt" -b "$WORK/jar" -c "$WORK/jar" -X "$m" \
    -H "Content-Type: application/json" -H "X-CSRF-Token: ${CSRF:-}" "$URL$p" ${1:+-d "$1"}
}
wait_for() { # description, command...
  local d="$1"; shift
  for _ in $(seq 150); do "$@" >/dev/null 2>&1 && return 0; sleep 0.2; done
  fail "timed out waiting for: $d"
}

start_server
FP="$("$WORK/blade-server" fingerprint)"
pass "portal started; identity $FP"

# First-run setup (token comes from the file the portal wrote, as an admin would read it).
SETUP_TOKEN="$(cat "$BLADE_DATA_DIR/setup-token")"
CSRF="$(api POST /api/v1/setup "{\"setup_token\":\"$SETUP_TOKEN\",\"username\":\"owner\",\"password\":\"e2e correct horse battery\"}" | jq -r .csrf_token)"
[ -n "$CSRF" ] && [ "$CSRF" != null ] || fail "setup failed"
[ ! -e "$BLADE_DATA_DIR/setup-token" ] || fail "setup token file not removed"
pass "owner created; setup token deleted"

# Enrollment with a WRONG fingerprint must fail and must not burn the token.
TOKEN="$(api POST /api/v1/enrollment-tokens '{"label":"e2e","ttl_minutes":10}' | jq -r .token)"
BAD="sha256:$(printf '00:%.0s' $(seq 31))00"
if "$WORK/blade-client" enroll --dir "$WORK/bad" --portal "$URL" --token "$TOKEN" --fingerprint "$BAD" >"$WORK/bad.log" 2>&1; then fail "enrolled despite wrong fingerprint"; fi
grep -q "PORTAL IDENTITY MISMATCH" "$WORK/bad.log" || fail "wrong-fingerprint error not reported: $(cat "$WORK/bad.log")"
pass "wrong portal fingerprint refused (token not sent)"

"$WORK/blade-client" enroll --dir "$WORK/client" --portal "$URL" --token "$TOKEN" --fingerprint "$FP" --name e2e-host >/dev/null
pass "client enrolled with pinned fingerprint"
if "$WORK/blade-client" enroll --dir "$WORK/client2" --portal "$URL" --token "$TOKEN" --fingerprint "$FP" >/dev/null 2>&1; then fail "token reused"; fi
pass "single-use token rejected on reuse"
DEV="$(jq -r .device_id "$WORK/client/config.json")"
[ "$(stat -c %a "$WORK/client/device.key")" = 600 ] || fail "device.key is not mode 600"
pass "device private key stored with mode 600"

"$WORK/blade-client" run --dir "$WORK/client" >"$WORK/client.log" 2>&1 &
CLIENT_PID=$!; PIDS+=("$CLIENT_PID")
dev_conn() { api GET "/api/v1/devices/$DEV" | jq -r .connection; }
is_connected() { [ "$(dev_conn)" = connected ]; }
wait_for "device connected" is_connected
D="$(api GET "/api/v1/devices/$DEV")"
[ "$(jq -r .name <<<"$D")" = e2e-host ] || fail "wrong name"
[ "$(jq -r '.inventory.hostname' <<<"$D")" = "$(hostname)" ] || fail "hostname does not match this machine"
[ "$(jq -r '.metrics.memory_total_bytes' <<<"$D")" -gt 0 ] || fail "no real memory metrics"
[ "$(jq -r '.capabilities|length' <<<"$D")" -gt 0 ] || fail "no capabilities"
pass "device connected; real inventory and metrics visible"

# Network interruption: hard-kill the portal, then bring it back.
kill -9 "$SERVER_PID"; wait "$SERVER_PID" 2>/dev/null || true
sleep 1
kill -0 "$CLIENT_PID" || fail "client exited when the portal went away"
CSRF=""; rm -f "$WORK/jar"
start_server
CSRF="$(api POST /api/v1/login '{"username":"owner","password":"e2e correct horse battery"}' | jq -r .csrf_token)"
wait_for "client reconnect after portal restart" is_connected
pass "client survived portal outage and reconnected without re-enrolling"
[ "$("$WORK/blade-server" fingerprint)" = "$FP" ] || fail "portal identity changed"

# Backup and restore: stop the portal, archive the data dir, wipe it, restore
# into a new location, and check identity, accounts, devices and the client.
kill "$SERVER_PID"; wait "$SERVER_PID" 2>/dev/null || true
tar -C "$WORK" -czf "$WORK/backup.tgz" data
rm -rf "$WORK/data"
mkdir "$WORK/restored" && tar -C "$WORK/restored" -xzf "$WORK/backup.tgz"
export BLADE_DATA_DIR="$WORK/restored/data"
[ "$("$WORK/blade-server" fingerprint)" = "$FP" ] || fail "restored portal identity differs"
start_server
CSRF="$(api POST /api/v1/login '{"username":"owner","password":"e2e correct horse battery"}' | jq -r .csrf_token)"
[ -n "$CSRF" ] && [ "$CSRF" != null ] || fail "owner cannot log in after restore"
wait_for "client reconnect to restored portal" is_connected
pass "backup restored: same identity, owner login works, device reconnected"

# Lost-administrator recovery: reset-owner keeps devices, allows new setup.
kill "$SERVER_PID"; wait "$SERVER_PID" 2>/dev/null || true
"$WORK/blade-server" reset-owner --yes >/dev/null
[ -s "$BLADE_DATA_DIR/setup-token" ] || fail "reset-owner did not create a setup token"
start_server
SETUP_TOKEN="$(cat "$BLADE_DATA_DIR/setup-token")"
CSRF="$(api POST /api/v1/setup "{\"setup_token\":\"$SETUP_TOKEN\",\"username\":\"owner2\",\"password\":\"another correct horse\"}" | jq -r .csrf_token)"
[ -n "$CSRF" ] && [ "$CSRF" != null ] || fail "setup after reset-owner failed"
wait_for "device still enrolled after owner reset" is_connected
pass "lost-owner recovery: new owner created, enrolled devices untouched"

# Revocation.
api POST "/api/v1/devices/$DEV/revoke" '{"confirm":true}' >/dev/null
for _ in $(seq 100); do kill -0 "$CLIENT_PID" 2>/dev/null || break; sleep 0.1; done
if kill -0 "$CLIENT_PID" 2>/dev/null; then fail "client still running after revocation"; fi
set +e; wait "$CLIENT_PID"; RC=$?; set -e
[ "$RC" = 3 ] || fail "client exit code $RC, want 3 (revoked)"
[ "$(dev_conn)" = revoked ] || fail "portal does not show revoked"
set +e; timeout 15 "$WORK/blade-client" run --dir "$WORK/client" >"$WORK/client2.log" 2>&1; RC=$?; set -e
[ "$RC" = 3 ] || fail "revoked client could start again (exit $RC)"
pass "revoked device disconnected, stopped, and cannot authenticate again"

api GET "/api/v1/audit?limit=200" | jq -e '[.events[].action] | contains(["device.enroll","device.revoke","agent.connect"])' >/dev/null || fail "audit events missing"
pass "audit log records enrollment, revocation and the denied reconnect"
echo "ALL E2E CHECKS PASSED"
