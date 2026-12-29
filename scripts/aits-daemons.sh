#!/usr/bin/env bash
# Unified AITS host daemon manager: sidecar (optional), oracle, mcp, bench.
set -euo pipefail

_src="${BASH_SOURCE[0]}"
while [[ -L "$_src" ]]; do
  _dir="$(cd -P "$(dirname "$_src")" && pwd)"
  _src="$(readlink "$_src")"
  [[ "$_src" != /* ]] && _src="$_dir/$_src"
done
SCRIPT_DIR="$(cd -P "$(dirname "$_src")" && pwd)"
REPO_ROOT="$(cd -P "$SCRIPT_DIR/.." && pwd)"
unset _src _dir

AITS_HOME="${AITS_HOME:-$HOME/.aits}"
RUN_DIR="${AITS_HOME}/run"

MODELS_DIR="${AITS_MODELS_DIR:-$AITS_HOME/opsec-models}"
JUDGE_SOCK="${AITS_JUDGE_SOCKET:-$AITS_HOME/opsec-judge.sock}"
OPSEC_SOCK="${AITS_OPSEC_SOCKET:-$AITS_HOME/opsec.sock}"
OPSEC_CONTAINER_SOCK="${AITS_OPSEC_CONTAINER_SOCKET:-$AITS_HOME/opsec-container.sock}"
MCP_LISTEN="${AITS_MCP_LISTEN:-127.0.0.1:8787}"
BENCH_HOST="${AITS_BENCH_HOST:-127.0.0.1}"
BENCH_PORT="${AITS_BENCH_PORT:-8788}"
WORKSPACE="${AITS_WORKSPACE:-$AITS_HOME/workspaces}"

require_curl() {
  command -v curl >/dev/null 2>&1 || {
    echo "error: curl is required to probe daemon sockets and endpoints" >&2
    exit 1
  }
}

ensure_run_dir() {
  mkdir -p "$AITS_HOME" "$RUN_DIR"
  chmod 700 "$RUN_DIR"
}

is_pid_alive() {
  local pid_file="$1" pid
  [[ -f "$pid_file" ]] || return 1
  pid="$(cat "$pid_file" 2>/dev/null || true)"
  [[ "$pid" =~ ^[0-9]+$ ]] && kill -0 "$pid" 2>/dev/null
}

read_pid() {
  local pid_file="$1"
  if is_pid_alive "$pid_file"; then
    cat "$pid_file" 2>/dev/null || echo "-"
  else
    echo "-"
  fi
}

clean_stale_socket() {
  local sock="$1"
  require_curl
  [[ -S "$sock" ]] || return 0
  if curl --unix-socket "$sock" -fsS -m 0.5 http://localhost/v1/status >/dev/null 2>&1 \
     || curl --unix-socket "$sock" -fsS -m 0.5 http://localhost/v1/health >/dev/null 2>&1; then
    return 0
  fi
  rm -f "$sock"
}

probe_sidecar() {
  [[ -S "$JUDGE_SOCK" ]] && curl --unix-socket "$JUDGE_SOCK" -fsS -m 0.5 http://localhost/v1/health >/dev/null 2>&1
}

probe_oracle() {
  [[ -S "$OPSEC_SOCK" ]] && curl --unix-socket "$OPSEC_SOCK" -fsS -m 0.5 http://localhost/v1/status >/dev/null 2>&1
}

probe_mcp() {
  local addr="${MCP_LISTEN/#0.0.0.0:/127.0.0.1:}"
  addr="${addr/#:/127.0.0.1:}"
  curl -fsS -m 0.5 "http://${addr}/healthz" >/dev/null 2>&1
}

probe_bench() {
  local host="$BENCH_HOST"
  [[ "$host" == "0.0.0.0" ]] && host="127.0.0.1"
  [[ "$host" == "::" ]] && host="::1"
  if [[ "$host" == *:* && "$host" != \[*\] ]]; then
    host="[${host}]"
  fi
  curl -fsS -m 0.5 "http://${host}:${BENCH_PORT}/" >/dev/null 2>&1
}

wait_for() {
  local probe_fn="$1" iters="$2" i
  for ((i = 0; i < iters; i++)); do
    "$probe_fn" && return 0
    sleep 0.1
  done
  "$probe_fn"
}

has_onnx_models() {
  [[ -d "$MODELS_DIR" ]] || return 1
  [[ -f "$MODELS_DIR/modernbert-encoder-int8.onnx" ]] && return 0
  compgen -G "$MODELS_DIR/*.onnx" >/dev/null 2>&1
}

find_sidecar_python() {
  local candidates=() py
  [[ -n "${AITS_SIDECAR_PYTHON:-}" ]] && candidates+=("$AITS_SIDECAR_PYTHON")
  candidates+=(
    "$AITS_HOME/oracle-sidecar/.venv/bin/python"
    "python3"
  )
  for py in "${candidates[@]}"; do
    if command -v "$py" >/dev/null 2>&1 && "$py" -c "import onnxruntime" >/dev/null 2>&1; then
      printf '%s\n' "$py"
      return 0
    fi
  done
  return 1
}

find_roe_file() {
  local f
  for f in \
    "${AITS_ROE_FILE:-}" \
    "$AITS_HOME/roe.yml" \
    "$AITS_HOME/roe-review.yml" \
    "$REPO_ROOT/opsec/kb/example-roe.yml"; do
    if [[ -n "$f" && -r "$f" ]]; then
      printf '%s\n' "$f"
      return 0
    fi
  done
  return 1
}

start_sidecar() {
  if probe_sidecar; then
    return 0
  fi
  has_onnx_models || return 0
  local py
  py="$(find_sidecar_python)" || return 0
  clean_stale_socket "$JUDGE_SOCK"
  nohup "$py" "$REPO_ROOT/opsec/sidecar/server.py" \
    --socket "$JUDGE_SOCK" \
    --model-dir "$MODELS_DIR" \
    >"$RUN_DIR/sidecar.log" 2>&1 </dev/null &
  echo $! >"$RUN_DIR/sidecar.pid"
  if ! wait_for probe_sidecar 50; then
    echo "warn: sidecar did not become healthy within 5s (see $RUN_DIR/sidecar.log)" >&2
  fi
}

abort_start() {
  local pid="$1" pid_file="$2"
  kill "$pid" 2>/dev/null || true
  rm -f "$pid_file"
}

start_oracle() {
  if probe_oracle; then
    return 0
  fi
  [[ -x "$REPO_ROOT/bin/aits-oracle" ]] || { echo "error: missing $REPO_ROOT/bin/aits-oracle" >&2; return 1; }
  clean_stale_socket "$OPSEC_SOCK"
  clean_stale_socket "$OPSEC_CONTAINER_SOCK"
  local args=(
    serve
    --socket "$OPSEC_SOCK"
    --telemetry
    --audit-log "$AITS_HOME/opsec-audit.ndjson"
    --map "$AITS_HOME/opsec-map.json"
  )
  if [[ -n "${OPSEC_CONTAINER_SOCK:-}" ]]; then
    args+=(--container-socket "$OPSEC_CONTAINER_SOCK")
  fi
  local roe
  if roe="$(find_roe_file)"; then
    args+=(--roe "$roe")
  fi
  if [[ -r "$AITS_HOME/opsec-kb/compiled-kb.json" ]]; then
    args+=(--kb-dir "$AITS_HOME/opsec-kb/compiled-kb.json")
  fi
  if probe_sidecar; then
    args+=(--judge-socket "$JUDGE_SOCK" --judge-enabled)
  fi
  nohup "$REPO_ROOT/bin/aits-oracle" "${args[@]}" \
    >"$RUN_DIR/oracle.log" 2>&1 </dev/null &
  local pid=$!
  echo "$pid" >"$RUN_DIR/oracle.pid"
  if ! wait_for probe_oracle 30; then
    abort_start "$pid" "$RUN_DIR/oracle.pid"
    echo "error: oracle failed to start (see $RUN_DIR/oracle.log)" >&2
    return 1
  fi
}

start_mcp() {
  if probe_mcp; then
    return 0
  fi
  [[ -x "$REPO_ROOT/bin/aits-mcp" ]] || { echo "error: missing $REPO_ROOT/bin/aits-mcp" >&2; return 1; }
  nohup "$REPO_ROOT/bin/aits-mcp" \
    --transport http \
    --listen "$MCP_LISTEN" \
    --opsec-socket "$OPSEC_SOCK" \
    --runtime "${AITS_RUNTIME:-auto}" \
    --redact \
    --audit-log "$AITS_HOME/mcp-audit.jsonl" \
    >"$RUN_DIR/mcp.log" 2>&1 </dev/null &
  local pid=$!
  echo "$pid" >"$RUN_DIR/mcp.pid"
  if ! wait_for probe_mcp 20; then
    abort_start "$pid" "$RUN_DIR/mcp.pid"
    echo "error: mcp failed to start (see $RUN_DIR/mcp.log)" >&2
    return 1
  fi
}

start_bench() {
  if probe_bench; then
    return 0
  fi
  command -v node >/dev/null 2>&1 || { echo "error: node not found in PATH" >&2; return 1; }
  [[ -f "$REPO_ROOT/studio/bin/aits-bench-web.js" ]] || { echo "error: missing studio/bin/aits-bench-web.js" >&2; return 1; }
  mkdir -p "$WORKSPACE"
  nohup node "$REPO_ROOT/studio/bin/aits-bench-web.js" \
    --host "$BENCH_HOST" \
    --port "$BENCH_PORT" \
    --workspace "$WORKSPACE" \
    --opsec-socket "$OPSEC_SOCK" \
    >"$RUN_DIR/bench.log" 2>&1 </dev/null &
  local pid=$!
  echo "$pid" >"$RUN_DIR/bench.pid"
  if ! wait_for probe_bench 20; then
    abort_start "$pid" "$RUN_DIR/bench.pid"
    echo "error: bench failed to start (see $RUN_DIR/bench.log)" >&2
    return 1
  fi
}

daemon_pattern() {
  case "$1" in
    sidecar) echo "server.py" ;;
    oracle)  echo "aits-oracle" ;;
    mcp)     echo "aits-mcp" ;;
    bench)   echo "aits-bench-web" ;;
    *)       return 1 ;;
  esac
}

pid_matches_daemon() {
  local pid="$1" name="$2" pat cmdline=""
  pat="$(daemon_pattern "$name")" || return 1
  cmdline="$(ps -p "$pid" -o command= 2>/dev/null || true)"
  if [[ -z "$cmdline" && -r "/proc/${pid}/cmdline" ]]; then
    cmdline="$(tr '\0' ' ' < "/proc/${pid}/cmdline" 2>/dev/null || true)"
  fi
  [[ -n "$cmdline" && "$cmdline" == *"$pat"* ]]
}

stop_daemon() {
  local name="$1" pid_file="$RUN_DIR/${1}.pid"
  if is_pid_alive "$pid_file"; then
    local pid i
    pid="$(cat "$pid_file")"
    if ! pid_matches_daemon "$pid" "$name"; then
      echo "warn: stale pidfile $pid_file (pid $pid does not match $name); skipping kill" >&2
      rm -f "$pid_file"
      return 0
    fi
    kill -TERM "$pid" 2>/dev/null || true
    for ((i = 0; i < 20; i++)); do
      kill -0 "$pid" 2>/dev/null || break
      sleep 0.1
    done
    if kill -0 "$pid" 2>/dev/null && pid_matches_daemon "$pid" "$name"; then
      kill -KILL "$pid" 2>/dev/null || true
    fi
  fi
  rm -f "$pid_file"
}

cmd_up() {
  require_curl
  ensure_run_dir
  start_sidecar
  start_oracle
  start_mcp
  start_bench
  cmd_status
}

cmd_down() {
  local name
  require_curl
  for name in bench mcp oracle sidecar; do
    stop_daemon "$name"
  done
  clean_stale_socket "$OPSEC_SOCK"
  clean_stale_socket "$OPSEC_CONTAINER_SOCK"
  clean_stale_socket "$JUDGE_SOCK"
}

cmd_status() {
  local rc=0 state
  require_curl
  if probe_sidecar; then state="OK"; else state="OPTIONAL"; fi
  printf '%-8s pid=%-7s %-8s (%s)\n' "sidecar" "$(read_pid "$RUN_DIR/sidecar.pid")" "$state" "$JUDGE_SOCK"

  if probe_oracle; then state="OK"; else state="DOWN"; rc=1; fi
  printf '%-8s pid=%-7s %-8s (%s)\n' "oracle" "$(read_pid "$RUN_DIR/oracle.pid")" "$state" "$OPSEC_SOCK"

  if probe_mcp; then state="OK"; else state="DOWN"; rc=1; fi
  printf '%-8s pid=%-7s %-8s (%s)\n' "mcp" "$(read_pid "$RUN_DIR/mcp.pid")" "$state" "$MCP_LISTEN"

  if probe_bench; then state="OK"; else state="DOWN"; rc=1; fi
  printf '%-8s pid=%-7s %-8s (http://%s:%s)\n' "bench" "$(read_pid "$RUN_DIR/bench.pid")" "$state" "$BENCH_HOST" "$BENCH_PORT"

  return "$rc"
}

case "${1:-}" in
  up)      cmd_up ;;
  down)    cmd_down ;;
  status)  cmd_status ;;
  restart) cmd_down; cmd_up ;;
  *)
    echo "Usage: $0 {up|down|status|restart}" >&2
    exit 2
    ;;
esac
