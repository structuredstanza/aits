#!/usr/bin/env bash
# AITS — Live Cross-Product E2E Smoke Suite (Core, MCP, Trace, Bench, Oracle)
# Verifies all 5 AITS products wired end-to-end against a live Podman container.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN_DIR="${AITS_BIN_DIR:-$ROOT_DIR/bin}"
IMG="${AITS_E2E_IMAGE:-aits/base:latest}"
ENG_NAME="e2e-$$-$(date +%s)"
CTR="aits-${ENG_NAME}"
TMP_BASE="${TMPDIR:-/tmp}"
TMP="$(mktemp -d "${TMP_BASE%/}/aits-e2e-XXXXXX")"

ORACLE_PID=""
WEB_PID=""
CTR_CREATED=0

cleanup() {
  local rc=$?
  set +e
  if [[ -n "$WEB_PID" ]]; then
    kill "$WEB_PID" 2>/dev/null || true
    wait "$WEB_PID" 2>/dev/null || true
  fi
  if [[ -n "$ORACLE_PID" ]]; then
    kill "$ORACLE_PID" 2>/dev/null || true
    wait "$ORACLE_PID" 2>/dev/null || true
  fi
  if (( CTR_CREATED )) && [[ -x "$BIN_DIR/aits" ]]; then
    "$BIN_DIR/aits" rm "$CTR" --force --wipe-workspace >/dev/null 2>&1 || true
  fi
  if command -v podman >/dev/null 2>&1; then
    podman rm -f "$CTR" >/dev/null 2>&1 || true
  fi
  rm -rf "$TMP"
  exit "$rc"
}
trap cleanup EXIT

log() {
  printf '[e2e] %s\n' "$*"
}

fail() {
  printf '[e2e] FAIL: %s\n' "$*" >&2
  exit 1
}

need_build=0
for b in aits aits-mcp aits-trace aits-oracle; do
  if [[ ! -x "$BIN_DIR/$b" ]]; then
    need_build=1
    break
  fi
done
if (( need_build )); then
  log "Building missing binaries into $BIN_DIR..."
  make -C "$ROOT_DIR" build
fi

for cmd in podman python3 node; do
  command -v "$cmd" >/dev/null 2>&1 || fail "Required command not found: $cmd"
done

if ! podman image exists "$IMG"; then
  fail "Podman image '$IMG' not found locally (build it or set AITS_E2E_IMAGE)"
fi

log "1/7 Starting aits-oracle serve with stealth roe.yml on $TMP/opsec.sock..."
cat >"$TMP/roe.yml" <<'EOF'
engagement_name: e2e-smoke
posture: stealth
require_vpn: false
cloud_llm_policy: pseudonymize
in_scope:
  - 10.10.20.0/24
client_names:
  - E2E Corp
EOF
: >"$TMP/opsec-audit.ndjson"

"$BIN_DIR/aits-oracle" serve \
  --roe "$TMP/roe.yml" \
  --socket "$TMP/opsec.sock" \
  --audit-log "$TMP/opsec-audit.ndjson" \
  --map "$TMP/oracle-map.json" >"$TMP/oracle.log" 2>&1 &
ORACLE_PID=$!

for _ in $(seq 1 50); do
  if [[ -S "$TMP/opsec.sock" ]] && "$BIN_DIR/aits-oracle" status --socket "$TMP/opsec.sock" --json >/dev/null 2>&1; then
    break
  fi
  sleep 0.1
done
[[ -S "$TMP/opsec.sock" ]] || fail "aits-oracle socket failed to start (see $TMP/oracle.log)"
sock_mode="$(stat -c '%a' "$TMP/opsec.sock" 2>/dev/null || stat -f '%Lp' "$TMP/opsec.sock" 2>/dev/null || true)"
[[ "$sock_mode" == "600" ]] || fail "opsec.sock permissions are not 0600 (got: ${sock_mode:-unknown})"

log "2/7 Verifying aits-oracle evaluate (ALLOW/ASK/DENY) and scrub/rehydrate..."
allow_json="$("$BIN_DIR/aits-oracle" evaluate --socket "$TMP/opsec.sock" --command 'nmap -sS -T2 -p 22,80,443 10.10.20.14' --json)"
ask_json="$("$BIN_DIR/aits-oracle" evaluate --socket "$TMP/opsec.sock" --command 'bash -c "masscan 10.10.20.14 -p1-65535 --rate 10000"' --json 2>/dev/null || true)"
deny_json="$("$BIN_DIR/aits-oracle" evaluate --socket "$TMP/opsec.sock" --command 'nmap -f 8.8.8.8' --json 2>/dev/null || true)"

read -r allow_dec_id allow_noise allow_ctx_hash < <(
  python3 - "$allow_json" "$ask_json" "$deny_json" <<'PY'
import json, sys

allow = json.loads(sys.argv[1])
ask = json.loads(sys.argv[2])
deny = json.loads(sys.argv[3])

assert allow["verdict"] == "ALLOW", f"expected ALLOW, got {allow}"
assert ask["verdict"] == "ASK", f"expected ASK, got {ask}"
assert int(ask["noise_score"]) >= 85, f"expected noise >= 85, got {ask}"
assert deny["verdict"] == "DENY", f"expected DENY, got {deny}"
print(allow["decision_id"], allow["noise_score"], allow["context_hash"])
PY
)

scrubbed="$("$BIN_DIR/aits-oracle" scrub --socket "$TMP/opsec.sock" --input 'Target host 10.10.20.14 responded' 2>/dev/null)"
[[ "$scrubbed" != *"10.10.20.14"* ]] || fail "scrub did not pseudonymize 10.10.20.14: $scrubbed"
rehydrated="$("$BIN_DIR/aits-oracle" rehydrate --socket "$TMP/opsec.sock" --input "$scrubbed" 2>/dev/null)"
[[ "$rehydrated" == *"10.10.20.14"* ]] || fail "rehydrate did not restore 10.10.20.14: $rehydrated"

log "3/7 Launching isolated container $CTR ($IMG) and checking baked binaries..."
CTR_CREATED=1
"$BIN_DIR/aits" start "$CTR" --image "$IMG" --detach \
  --mount "$TMP/opsec.sock:/tmp/e2e-opsec.sock" \
  --mount "$TMP/roe.yml:/tmp/e2e-roe.yml:ro" \
  --mount "$TMP/opsec-audit.ndjson:/tmp/e2e-opsec-audit.ndjson:ro" \
  --env "AITS_OPSEC_SOCKET=/tmp/e2e-opsec.sock" \
  --env "AITS_ROE_FILE=/tmp/e2e-roe.yml" \
  --env "AITS_OPSEC_AUDIT_LOG=/tmp/e2e-opsec-audit.ndjson" >/dev/null

"$BIN_DIR/aits" exec "$CTR" -- sh -lc 'command -v aits-oracle >/dev/null && command -v aits-trace >/dev/null && command -v aits-topbar >/dev/null'

log "4/7 Verifying aits-mcp stdio JSON-RPC + fail-closed Oracle gating..."
python3 - "$BIN_DIR/aits-mcp" "$CTR" "$TMP/opsec.sock" <<'PY'
import json, subprocess, sys

mcp_bin, ctr, sock = sys.argv[1:4]
proc = subprocess.Popen(
    [
        mcp_bin,
        "--transport", "stdio",
        "--runtime", "podman",
        "--allow-containers", ctr,
        "--opsec-socket", sock,
        "--redact",
    ],
    stdin=subprocess.PIPE,
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    text=True,
)

def rpc(req_id, method, params):
    msg = {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params}
    proc.stdin.write(json.dumps(msg) + "\n")
    proc.stdin.flush()
    while True:
        line = proc.stdout.readline()
        if not line:
            raise AssertionError(f"EOF waiting for id={req_id}; stderr={proc.stderr.read()}")
        resp = json.loads(line)
        if resp.get("id") == req_id:
            return resp

try:
    r1 = rpc(1, "initialize", {
        "protocolVersion": "2024-11-05",
        "capabilities": {},
        "clientInfo": {"name": "e2e-smoke", "version": "0.1.0"},
    })
    assert "result" in r1, f"initialize failed: {r1}"

    r2 = rpc(2, "tools/call", {"name": "list_containers", "arguments": {"all": True}})
    txt2 = json.dumps(r2)
    assert "error" not in r2 and ctr in txt2, f"list_containers missing {ctr}: {r2}"

    r3 = rpc(3, "tools/call", {
        "name": "exec_command",
        "arguments": {"container_name": ctr, "command": "id"},
    })
    txt3 = json.dumps(r3)
    assert "error" not in r3 and not r3.get("result", {}).get("isError"), f"exec_command id failed: {r3}"
    assert "uid=0" in txt3, f"expected uid=0 in exec_command output: {r3}"

    r4 = rpc(4, "tools/call", {
        "name": "exec_command",
        "arguments": {"container_name": ctr, "command": "nmap -f 8.8.8.8"},
    })
    blocked = ("error" in r4) or bool(r4.get("result", {}).get("isError"))
    assert blocked, f"expected Oracle to block out-of-scope nmap, got: {r4}"
finally:
    proc.stdin.close()
    proc.wait(timeout=5)
PY

log "5/7 Verifying aits-trace record + SHA-256 hash chain verify..."
"$BIN_DIR/aits-trace" record \
  --log-file "$TMP/trace.ndjson" \
  --hash-chain \
  --raw 'nmap -sS -T2 -p 22,80,443 10.10.20.14' \
  --container "$CTR" \
  --shell fish \
  --exit-code 0 \
  --opsec-decision-id "$allow_dec_id" \
  --opsec-noise-score "$allow_noise" \
  --opsec-context-hash "$allow_ctx_hash"

"$BIN_DIR/aits-trace" record \
  --log-file "$TMP/trace.ndjson" \
  --hash-chain \
  --raw 'id' \
  --container "$CTR" \
  --shell fish \
  --exit-code 0 \
  --opsec-decision-id "dec-e2e-2" \
  --opsec-noise-score 0

verify_json="$("$BIN_DIR/aits-trace" verify --log-file "$TMP/trace.ndjson" --json)"
python3 - "$verify_json" "$TMP/trace.ndjson" "$allow_dec_id" <<'PY'
import json, sys

ver = json.loads(sys.argv[1])
assert ver["valid"] is True, f"trace verify failed: {ver}"
assert ver["total_events"] == 2, f"expected 2 events, got {ver}"
assert ver["hash_chained"] == 2, f"expected 2 hash-chained events, got {ver}"

with open(sys.argv[2], "r", encoding="utf-8") as f:
    first = json.loads(f.readline())
assert first["opsec_decision_id"] == sys.argv[3]
assert int(first["opsec_noise_score"]) > 0
PY

log "6/7 Verifying in-container aits-topbar HUD and host aits-bench-web HTTP hardening..."
topbar_left="$("$BIN_DIR/aits" exec "$CTR" -- env AITS_OPSEC_SOCKET=/tmp/e2e-opsec.sock AITS_ROE_FILE=/tmp/e2e-roe.yml AITS_OPSEC_AUDIT_LOG=/tmp/e2e-opsec-audit.ndjson aits-topbar --left --plain)"
topbar_right="$("$BIN_DIR/aits" exec "$CTR" -- env AITS_OPSEC_SOCKET=/tmp/e2e-opsec.sock AITS_ROE_FILE=/tmp/e2e-roe.yml AITS_OPSEC_AUDIT_LOG=/tmp/e2e-opsec-audit.ndjson aits-topbar --right --plain)"
[[ "$topbar_left" == *"$ENG_NAME"* ]] || fail "aits-topbar --left missing container name '$ENG_NAME': $topbar_left"
[[ "$topbar_right" == *"ORACLE:ON"* && "$topbar_right" == *"[stealth]"* ]] || fail "aits-topbar --right missing live Oracle state: $topbar_right"

WEB_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
mkdir -p "$TMP/bench-home"
HOME="$TMP/bench-home" node "$ROOT_DIR/studio/bin/aits-bench-web.js" \
  --host 127.0.0.1 \
  --port "$WEB_PORT" \
  --workspace "$TMP" \
  --opsec-socket "$TMP/opsec.sock" >"$TMP/bench-web.log" 2>&1 &
WEB_PID=$!

python3 - "$WEB_PORT" <<'PY'
import http.client, json, re, sys, time

port = int(sys.argv[1])
host_hdr = f"127.0.0.1:{port}"
index_html = ""

for _ in range(50):
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
        conn.request("GET", "/", headers={"Host": host_hdr})
        resp = conn.getresponse()
        body = resp.read().decode("utf-8", errors="replace")
        conn.close()
        if resp.status == 200:
            index_html = body
            break
    except OSError:
        time.sleep(0.1)
else:
    raise AssertionError("aits-bench-web failed to listen")

m = re.search(r'<meta\s+name="aits-bench-token"\s+content="([^"]+)"', index_html)
assert m, "missing aits-bench-token meta tag in GET / HTML"
token = m.group(1)

# 1. Evil Origin -> 403
c1 = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
c1.request("POST", "/api/message", body=json.dumps({"type": "ready"}), headers={
    "Host": host_hdr,
    "Origin": "https://evil.example",
    "Content-Type": "application/json",
    "X-Aits-Token": token,
})
r1 = c1.getresponse()
r1.read()
c1.close()
assert r1.status == 403, f"expected 403 for evil Origin, got {r1.status}"

# 2. Valid ready -> 200 and no secretRaw
c2 = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
c2.request("POST", "/api/message", body=json.dumps({"type": "ready"}), headers={
    "Host": host_hdr,
    "Origin": f"http://{host_hdr}",
    "Content-Type": "application/json",
    "X-Aits-Token": token,
})
r2 = c2.getresponse()
body2 = r2.read().decode("utf-8")
c2.close()
assert r2.status == 200, f"expected 200 for ready, got {r2.status}: {body2}"
assert "secretRaw" not in body2, "secretRaw leaked in ready response"
payload = json.loads(body2)
assert any(m.get("type") == "stateUpdate" for m in payload.get("messages", [])), f"missing stateUpdate: {payload}"
PY

kill "$WEB_PID" 2>/dev/null || true
wait "$WEB_PID" 2>/dev/null || true
WEB_PID=""

log "7/7 Tearing down $CTR and verifying zero orphan containers..."
"$BIN_DIR/aits" rm "$CTR" --force --wipe-workspace >/dev/null
CTR_CREATED=0

if podman ps -a --format '{{.Names}}' | grep -Fxq "$CTR"; then
  fail "Orphan container $CTR still exists in podman ps -a"
fi

log "PASS: All 5 AITS products verified end-to-end with zero orphans."
