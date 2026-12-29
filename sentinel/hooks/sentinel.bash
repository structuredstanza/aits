# AITS Trace — Bash Interactive Instrumentation Hook
# Captures structured NDJSON audit events via `aits-trace record` using
# DEBUG trap + PROMPT_COMMAND while preserving exit codes and avoiding
# re-triggering on PROMPT_COMMAND or multi-command pipelines.
#
# Environment configuration:
#   AITS_SENTINEL_LOG        Path to NDJSON log (default: /var/log/aits/sentinel/logs.json)
#   AITS_SENTINEL_ARTIFACTS  Path to artifact store (default: /var/log/aits/sentinel/artifacts)
#   AITS_SENTINEL_TRIGGERS   Path to Trigger-Action YAML profile (optional)
#   AITS_SENTINEL_HASH_CHAIN Enable SHA-256 hash chaining: 1|0 (default: 1)
#   AITS_SENTINEL_REDACT     Enable sensitive env-var redaction: 1|0 (default: 1)
#   AITS_SENTINEL_BIN        Override binary name/path (default: aits-trace)

# Only instrument interactive shells.
case $- in
  *i*) ;;
  *) return 0 2>/dev/null || true ;;
esac

# Guard against double-sourcing.
if [[ "${_AITS_SENTINEL_BASH_LOADED:-0}" == "1" ]]; then
  return 0 2>/dev/null || true
fi
_AITS_SENTINEL_BASH_LOADED=1

# Initialize persistent per-shell session ID.
if [[ -z "${AITS_SENTINEL_SESSION_ID:-}" ]]; then
  if [[ -r /proc/sys/kernel/random/uuid ]]; then
    IFS= read -r AITS_SENTINEL_SESSION_ID < /proc/sys/kernel/random/uuid
  else
    AITS_SENTINEL_SESSION_ID="bash-$$-${SECONDS:-0}-${RANDOM}"
  fi
  export AITS_SENTINEL_SESSION_ID
fi

_AITS_SENTINEL_HOST="${AITS_CONTAINER_NAME:-${AITS_CONTAINER:-$(hostname -s 2>/dev/null || echo unknown)}}"
_AITS_SENTINEL_ACTIVE=0
_AITS_SENTINEL_IN_PROMPT=0
_AITS_SENTINEL_RAW=""
_AITS_SENTINEL_RESOLVED=""
_AITS_SENTINEL_START_NS="0"
_AITS_SENTINEL_LAST_RC=0
_AITS_SENTINEL_LAST_HISTCMD="${HISTCMD:-}"

_aits_sentinel_now_ns() {
  if [[ -n "${EPOCHREALTIME:-}" ]]; then
    local _rt="${EPOCHREALTIME}"
    local _sec="${_rt%%.*}"
    local _frac="${_rt#*.}"
    _frac="${_frac}000000000"
    printf '%s%s\n' "${_sec}" "${_frac:0:9}"
  else
    command date +%s%N 2>/dev/null || printf '%s000000000\n' "${EPOCHSECONDS:-$(command date +%s 2>/dev/null || echo 0)}"
  fi
}

_aits_sentinel_debug() {
  local _rc=$?

  # Ignore while inside PROMPT_COMMAND or if already armed for this command line
  # (prevents overwriting state during pipelines or compound command lists).
  if [[ "${_AITS_SENTINEL_IN_PROMPT:-0}" == "1" || "${_AITS_SENTINEL_ACTIVE:-0}" == "1" ]]; then
    return "${_rc}"
  fi

  # Ignore subshells so $(...) substitutions and pipeline stages do not interfere.
  if (( ${BASH_SUBSHELL:-0} > 0 )); then
    return "${_rc}"
  fi

  local _cmd="${BASH_COMMAND:-}"
  case "${_cmd}" in
    ""|_aits_sentinel_prompt_command*|_aits_sentinel_prompt_done*)
      return "${_rc}"
      ;;
  esac

  if [[ -n "${PROMPT_COMMAND:-}" && "${_cmd}" == "${PROMPT_COMMAND}" ]]; then
    return "${_rc}"
  fi

  # Ignore whitespace-only commands.
  if [[ -z "${_cmd//[[:space:]]/}" ]]; then
    return "${_rc}"
  fi

  _AITS_SENTINEL_ACTIVE=1
  _AITS_SENTINEL_START_NS="$(_aits_sentinel_now_ns)"

  local _raw="${_cmd}"
  local _cur_histcmd="${HISTCMD:-}"
  if [[ $- == *i* && -n "${_cur_histcmd}" && "${_cur_histcmd}" != "${_AITS_SENTINEL_LAST_HISTCMD:-}" ]]; then
    _AITS_SENTINEL_LAST_HISTCMD="${_cur_histcmd}"
    local _hist_line=""
    _hist_line="$(HISTTIMEFORMAT= builtin history 1 2>/dev/null || true)"
    if [[ -n "${_hist_line}" ]]; then
      # Strip leading history index and whitespace (no extglob required).
      _hist_line="${_hist_line#"${_hist_line%%[![:space:]]*}"}"
      _hist_line="${_hist_line#"${_hist_line%%[!0-9]*}"}"
      _hist_line="${_hist_line#"${_hist_line%%[![:space:]]*}"}"
      if [[ -n "${_hist_line}" ]]; then
        _raw="${_hist_line}"
      fi
    fi
  fi

  _AITS_SENTINEL_RAW="${_raw}"
  _AITS_SENTINEL_RESOLVED="${_cmd}"

  return "${_rc}"
}

_aits_sentinel_prompt_command() {
  # Capture exit status of the preceding command before anything else runs.
  local _rc=$?
  _AITS_SENTINEL_LAST_RC="${_rc}"
  _AITS_SENTINEL_IN_PROMPT=1

  if [[ "${_AITS_SENTINEL_ACTIVE:-0}" != "1" ]]; then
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

  local _end_ns
  _end_ns="$(_aits_sentinel_now_ns)"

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
    --shell "bash"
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

  command "${_bin}" "${_args[@]}" >/dev/null 2>&1 || true

  return "${_rc}"
}

_aits_sentinel_prompt_done() {
  _AITS_SENTINEL_IN_PROMPT=0
  return "${_AITS_SENTINEL_LAST_RC:-0}"
}

_aits_sentinel_run_user_pc() {
  eval "${_AITS_SENTINEL_USER_PC}"
}

# Preserve existing PROMPT_COMMAND (string or bash 5.1+ array) while ensuring
# _aits_sentinel_prompt_command runs first (to capture $?) and
# _aits_sentinel_prompt_done always runs last (even if an intervening hook returns early).
if [[ "$(declare -p PROMPT_COMMAND 2>/dev/null)" == "declare -a "* ]]; then
  _aits_pc_wrapped=()
  for _aits_item in "${PROMPT_COMMAND[@]}"; do
    [[ -n "${_aits_item}" ]] && _aits_pc_wrapped+=("${_aits_item}")
  done
  PROMPT_COMMAND=(_aits_sentinel_prompt_command "${_aits_pc_wrapped[@]}" _aits_sentinel_prompt_done)
  unset _aits_pc_wrapped _aits_item
elif [[ -n "${PROMPT_COMMAND:-}" ]]; then
  _aits_pc="${PROMPT_COMMAND}"
  while [[ "${_aits_pc}" == *[[:space:]\;] ]]; do
    _aits_pc="${_aits_pc%?}"
  done
  if [[ -n "${_aits_pc}" ]]; then
    _AITS_SENTINEL_USER_PC="${_aits_pc}"
    PROMPT_COMMAND="_aits_sentinel_prompt_command; { _aits_sentinel_run_user_pc || true; }; _aits_sentinel_prompt_done"
  else
    PROMPT_COMMAND="_aits_sentinel_prompt_command; _aits_sentinel_prompt_done"
  fi
  unset _aits_pc
else
  PROMPT_COMMAND="_aits_sentinel_prompt_command; _aits_sentinel_prompt_done"
fi

trap '_aits_sentinel_debug' DEBUG
