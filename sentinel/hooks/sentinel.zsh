# AITS Trace — Zsh Interactive Instrumentation Hook
# Captures structured NDJSON audit events via `aits-trace record` with
# negligible latency and zero workflow friction for interactive TUIs.
#
# Environment configuration:
#   AITS_SENTINEL_LOG        Path to NDJSON log (default: /var/log/aits/sentinel/logs.json)
#   AITS_SENTINEL_ARTIFACTS  Path to artifact store (default: /var/log/aits/sentinel/artifacts)
#   AITS_SENTINEL_TRIGGERS   Path to Trigger-Action YAML profile (optional)
#   AITS_SENTINEL_HASH_CHAIN Enable SHA-256 hash chaining: 1|0 (default: 1)
#   AITS_SENTINEL_REDACT     Enable sensitive env-var redaction: 1|0 (default: 1)
#   AITS_SENTINEL_BIN        Override binary name/path (default: aits-trace)

# Guard against non-interactive shells and double-sourcing.
[[ -o interactive ]] || return 0
(( ${_AITS_SENTINEL_ZSH_LOADED:-0} )) && return 0
typeset -g _AITS_SENTINEL_ZSH_LOADED=1

# Load zsh/datetime for fork-free nanosecond timestamps when available.
zmodload -F zsh/datetime p:EPOCHREALTIME p:EPOCHSECONDS 2>/dev/null || true

# Cache static session/host metadata once to avoid per-command forks.
if [[ -z "${AITS_SENTINEL_SESSION_ID:-}" ]]; then
  if [[ -r /proc/sys/kernel/random/uuid ]]; then
    read -r AITS_SENTINEL_SESSION_ID < /proc/sys/kernel/random/uuid
  else
    AITS_SENTINEL_SESSION_ID="zsh-$$-${EPOCHSECONDS:-0}-${RANDOM}"
  fi
  export AITS_SENTINEL_SESSION_ID
fi

typeset -g _AITS_SENTINEL_HOST="${AITS_CONTAINER_NAME:-${AITS_CONTAINER:-$(hostname -s 2>/dev/null || print -r -- unknown)}}"
typeset -g _AITS_SENTINEL_ACTIVE=0
typeset -g _AITS_SENTINEL_RAW=""
typeset -g _AITS_SENTINEL_RESOLVED=""
typeset -g _AITS_SENTINEL_START_NS="0"

_aits_sentinel_now_ns() {
  if [[ -n "${EPOCHREALTIME:-}" ]]; then
    local _rt="${EPOCHREALTIME}"
    local _sec="${_rt%%.*}"
    local _frac="${_rt#*.}"
    _frac="${_frac}000000000"
    REPLY="${_sec}${_frac[1,9]}"
  else
    REPLY="$(command date +%s%N 2>/dev/null || print -r -- "$(( ${EPOCHSECONDS:-0} * 1000000000 ))")"
  fi
}

_aits_sentinel_preexec() {
  # $1 = raw command typed by operator
  # $3 = full command text after alias expansion
  local _raw="${1:-}"
  local _resolved="${3:-${_raw}}"

  # Ignore empty/whitespace-only inputs.
  [[ -z "${_raw//[[:space:]]/}" ]] && return 0

  _aits_sentinel_now_ns
  _AITS_SENTINEL_START_NS="${REPLY}"
  _AITS_SENTINEL_RAW="${_raw}"
  _AITS_SENTINEL_RESOLVED="${_resolved}"
  _AITS_SENTINEL_ACTIVE=1
}

_aits_sentinel_precmd() {
  # Capture exit status immediately before running anything else.
  local _rc=$?

  # Skip if no command ran (empty prompt, initial prompt, or Ctrl-C on blank line).
  if (( ! ${_AITS_SENTINEL_ACTIVE:-0} )); then
    return "${_rc}"
  fi

  _AITS_SENTINEL_ACTIVE=0
  local _raw="${_AITS_SENTINEL_RAW}"
  local _resolved="${_AITS_SENTINEL_RESOLVED}"
  local _start_ns="${_AITS_SENTINEL_START_NS}"
  _AITS_SENTINEL_RAW=""
  _AITS_SENTINEL_RESOLVED=""
  _AITS_SENTINEL_START_NS="0"

  # Prefer AITS_SENTINEL_BIN if set, otherwise aits-trace on PATH.
  local _bin=""
  if [[ -n "${AITS_SENTINEL_BIN:-}" ]]; then
    command -v "${AITS_SENTINEL_BIN}" >/dev/null 2>&1 && _bin="${AITS_SENTINEL_BIN}"
  elif command -v aits-trace >/dev/null 2>&1; then
    _bin="aits-trace"
  fi
  if [[ -z "${_bin}" ]]; then
    return "${_rc}"
  fi

  _aits_sentinel_now_ns
  local _end_ns="${REPLY}"

  local _log_file="${AITS_SENTINEL_LOG:-/var/log/aits/sentinel/logs.json}"
  local _artifacts_dir="${AITS_SENTINEL_ARTIFACTS:-/var/log/aits/sentinel/artifacts}"
  local _triggers="${AITS_SENTINEL_TRIGGERS:-}"
  case "${_triggers}" in
    none|NONE|off|OFF)
      _triggers=""
      ;;
    "")
      if [[ -r /etc/aits/default-triggers.yml ]]; then
        _triggers="/etc/aits/default-triggers.yml"
      fi
      ;;
  esac

  local _hash_flag="--hash-chain=true"
  case "${AITS_SENTINEL_HASH_CHAIN:-1}" in
    0|false|FALSE|no|NO) _hash_flag="--hash-chain=false" ;;
  esac

  local _redact_flag="--redact=true"
  case "${AITS_SENTINEL_REDACT:-1}" in
    0|false|FALSE|no|NO) _redact_flag="--redact=false" ;;
  esac

  local -a _args=(
    record
    --raw "${_raw}"
    --resolved "${_resolved}"
    --exit-code "${_rc}"
    --start-ns "${_start_ns}"
    --end-ns "${_end_ns}"
    --shell "zsh"
    --session-id "${AITS_SENTINEL_SESSION_ID}"
    --pid "$$"
    --cwd "${PWD}"
    --container "${AITS_CONTAINER_NAME:-${AITS_CONTAINER:-${_AITS_SENTINEL_HOST}}}"
    --image "${AITS_IMAGE_TAG:-${AITS_IMAGE:-unknown}}"
    --operator "${AITS_OPERATOR_USER:-${AITS_OPERATOR:-${USER:-unknown}}}"
    --log-file "${_log_file}"
    --artifacts-dir "${_artifacts_dir}"
    "${_hash_flag}"
    "${_redact_flag}"
  )

  if [[ -n "${_triggers}" ]]; then
    _args+=(--triggers "${_triggers}")
  fi

  # Suppress all output and never fail the interactive prompt.
  command "${_bin}" "${_args[@]}" >/dev/null 2>&1 || true

  return "${_rc}"
}

autoload -Uz add-zsh-hook
add-zsh-hook preexec _aits_sentinel_preexec
add-zsh-hook precmd _aits_sentinel_precmd
