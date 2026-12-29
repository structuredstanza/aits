#!/usr/bin/env bash
# AITS Core Container Entrypoint
# Responsibilities:
#   1. Start isolated OpenVPN or WireGuard inside the container netns (AITS_VPN_CONFIG)
#   2. Execute /opt/my-resources/setup.sh once on first container boot
#   3. Start XFCE + TigerVNC + noVNC with PAM auth if AITS_DESKTOP=1
#   4. Clean signal forwarding and keepalive for smooth `aits exec` attachment

set -euo pipefail

LOG_DIR="/var/log/aits"
RUN_DIR="/var/run/aits"
STATE_DIR="/var/lib/aits"
VPN_LOG="${LOG_DIR}/vpn.log"
SETUP_LOG="${LOG_DIR}/setup.log"
DESKTOP_LOG="${LOG_DIR}/desktop.log"

mkdir -p "${LOG_DIR}" "${RUN_DIR}" "${STATE_DIR}" /workspace

log_info() {
  printf '[aits-entrypoint] %s %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$*"
}

log_err() {
  printf '[aits-entrypoint] %s ERROR: %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$*" >&2
}

# ---------------------------------------------------------------------------
# Signal handling & graceful shutdown
# ---------------------------------------------------------------------------
CHILD_PID=""
WG_CONF_TMP=""

cleanup() {
  log_info "Received shutdown signal; cleaning up services..."

  if [[ -n "${CHILD_PID}" ]] && kill -0 "${CHILD_PID}" 2>/dev/null; then
    kill -TERM "${CHILD_PID}" 2>/dev/null || true
    wait "${CHILD_PID}" 2>/dev/null || true
  fi

  if [[ -f "${RUN_DIR}/novnc.pid" ]]; then
    kill -TERM "$(cat "${RUN_DIR}/novnc.pid")" 2>/dev/null || true
    rm -f "${RUN_DIR}/novnc.pid"
  fi

  if [[ -f "${RUN_DIR}/vnc.pid" ]]; then
    kill -TERM "$(cat "${RUN_DIR}/vnc.pid")" 2>/dev/null || true
    rm -f "${RUN_DIR}/vnc.pid"
  fi

  if [[ -f "${RUN_DIR}/vpn.pid" ]]; then
    kill -TERM "$(cat "${RUN_DIR}/vpn.pid")" 2>/dev/null || true
    rm -f "${RUN_DIR}/vpn.pid"
  fi

  if [[ -n "${WG_CONF_TMP}" && -f "${WG_CONF_TMP}" ]]; then
    wg-quick down "${WG_CONF_TMP}" >>"${VPN_LOG}" 2>&1 || true
    rm -f "${WG_CONF_TMP}"
  fi

  exit 0
}

trap cleanup SIGTERM SIGINT SIGHUP

# ---------------------------------------------------------------------------
# 1. Isolated Container VPN (OpenVPN / WireGuard)
# ---------------------------------------------------------------------------
is_wireguard_config() {
  local cfg="$1"
  if grep -qE '^\s*\[Interface\]' "${cfg}" 2>/dev/null && grep -qE '^\s*\[Peer\]' "${cfg}" 2>/dev/null; then
    return 0
  fi
  return 1
}

wait_for_vpn_iface() {
  local pattern="$1"
  local timeout="${AITS_VPN_TIMEOUT:-20}"
  local elapsed=0

  while (( elapsed < timeout )); do
    local iface_info
    iface_info="$(ip -4 -o addr show 2>/dev/null | awk -v pat="${pattern}" '$2 ~ pat {print $2, $4; exit}')"
    if [[ -n "${iface_info}" ]]; then
      log_info "VPN interface active: ${iface_info}"
      printf '%s\n' "${iface_info}" > "${RUN_DIR}/vpn.iface"
      return 0
    fi
    sleep 1
    elapsed=$((elapsed + 1))
  done

  log_err "Timed out after ${timeout}s waiting for VPN interface (${pattern}). Check ${VPN_LOG}."
  return 1
}

start_vpn() {
  local cfg="${AITS_VPN_CONFIG:-}"
  if [[ -z "${cfg}" ]]; then
    return 0
  fi

  if [[ ! -r "${cfg}" ]]; then
    log_err "AITS_VPN_CONFIG is set to '${cfg}' but file is missing or unreadable."
    return 1
  fi

  : > "${VPN_LOG}"
  chmod 0640 "${VPN_LOG}"

  if is_wireguard_config "${cfg}"; then
    log_info "Starting isolated WireGuard tunnel from ${cfg}..."
    WG_CONF_TMP="${RUN_DIR}/wg0.conf"
    cp "${cfg}" "${WG_CONF_TMP}"
    chmod 0600 "${WG_CONF_TMP}"

    # Strip DNS lines if resolvconf is absent in minimal containers, applying extracted nameservers to /etc/resolv.conf
    local wg_dns_ns=()
    local wg_dns_search=()
    if ! command -v resolvconf >/dev/null 2>&1; then
      local dns_vals dns_line token
      local -a dns_tokens=()
      dns_vals="$(awk '/^[[:space:]]*[Dd][Nn][Ss][[:space:]]*=/{sub(/^[[:space:]]*[Dd][Nn][Ss][[:space:]]*=[[:space:]]*/, ""); sub(/#.*/, ""); gsub(/,/, " "); print}' "${WG_CONF_TMP}")"
      while IFS= read -r dns_line; do
        read -r -a dns_tokens <<< "${dns_line}"
        for token in "${dns_tokens[@]}"; do
          if [[ "${token}" =~ ^[0-9]+(\.[0-9]+){3}$ || "${token}" == *:* ]]; then
            wg_dns_ns+=("${token}")
          elif [[ -n "${token}" ]]; then
            wg_dns_search+=("${token}")
          fi
        done
      done <<< "${dns_vals}"
      sed -i '/^[[:space:]]*[Dd][Nn][Ss][[:space:]]*=/d' "${WG_CONF_TMP}"
    fi

    if ! wg-quick up "${WG_CONF_TMP}" >>"${VPN_LOG}" 2>&1; then
      log_err "WireGuard startup failed; see ${VPN_LOG}"
      return 1
    fi
    if (( ${#wg_dns_ns[@]} > 0 )); then
      {
        if (( ${#wg_dns_search[@]} > 0 )); then
          printf 'search %s\n' "${wg_dns_search[*]}"
        fi
        local ns
        for ns in "${wg_dns_ns[@]}"; do
          printf 'nameserver %s\n' "${ns}"
        done
      } > /etc/resolv.conf
      log_info "Configured WireGuard DNS in /etc/resolv.conf: ${wg_dns_ns[*]}"
    fi
    wait_for_vpn_iface '^wg[0-9]+'
  else
    log_info "Starting isolated OpenVPN tunnel from ${cfg}..."
    if [[ ! -c /dev/net/tun ]]; then
      log_err "/dev/net/tun is not available. Start container with --vpn (adds /dev/net/tun and NET_ADMIN)."
      return 1
    fi

    local ovpn_args=(
      --config "${cfg}"
      --daemon aits-vpn
      --log "${VPN_LOG}"
      --writepid "${RUN_DIR}/vpn.pid"
    )
    if [[ -n "${AITS_VPN_AUTH:-}" && -r "${AITS_VPN_AUTH}" ]]; then
      ovpn_args+=(--auth-user-pass "${AITS_VPN_AUTH}")
    fi

    if ! openvpn "${ovpn_args[@]}"; then
      log_err "OpenVPN failed to launch; see ${VPN_LOG}"
      return 1
    fi
    wait_for_vpn_iface '^(tun|tap)[0-9]+'
  fi
}

# ---------------------------------------------------------------------------
# 2. First-boot user customization hook (/opt/my-resources/setup.sh)
# ---------------------------------------------------------------------------
run_first_boot_setup() {
  local setup_script="/opt/my-resources/setup.sh"
  local sentinel="${STATE_DIR}/.setup-done"

  if [[ -f "${sentinel}" ]]; then
    return 0
  fi

  if [[ -r "${setup_script}" ]]; then
    log_info "Running first-boot customization script: ${setup_script}"
    if bash "${setup_script}" >"${SETUP_LOG}" 2>&1; then
      touch "${sentinel}"
      log_info "First-boot setup completed successfully."
    else
      log_err "First-boot setup failed; inspect ${SETUP_LOG}."
      # Do not block container startup so the operator can debug inside the shell.
    fi
  fi
}

# ---------------------------------------------------------------------------
# 3. Containerized Desktop Mode (XFCE + TigerVNC + noVNC with PAM auth)
# ---------------------------------------------------------------------------
start_desktop() {
  if [[ "${AITS_DESKTOP:-0}" != "1" ]]; then
    return 0
  fi

  if ! command -v Xvnc >/dev/null 2>&1 || ! command -v websockify >/dev/null 2>&1; then
    log_err "AITS_DESKTOP=1 requested, but Xvnc/websockify are not installed. Rebuild image with --build-arg INSTALL_DESKTOP=true."
    return 1
  fi

  local desktop_user="${AITS_DESKTOP_USER:-root}"
  local desktop_pass="${AITS_DESKTOP_PASSWORD:-}"
  local vnc_port="${AITS_VNC_PORT:-5901}"
  local novnc_port="${AITS_NOVNC_PORT:-6080}"
  local geometry="${AITS_DESKTOP_GEOMETRY:-1920x1080}"
  local display_num=":1"

  if [[ -z "${desktop_pass}" ]]; then
    if command -v python3 >/dev/null 2>&1; then
      desktop_pass="$(python3 -c 'import secrets; print(secrets.token_urlsafe(12))')"
    else
      desktop_pass="$(od -An -tx1 -N12 /dev/urandom | tr -d ' \n')"
    fi
  fi

  # Configure PAM password for the desktop user
  printf '%s:%s\n' "${desktop_user}" "${desktop_pass}" | chpasswd

  # Record non-world-readable desktop metadata for inspection
  {
    printf 'USER=%s\n' "${desktop_user}"
    printf 'VNC_PORT=%s\n' "${vnc_port}"
    printf 'NOVNC_PORT=%s\n' "${novnc_port}"
    printf 'DISPLAY=%s\n' "${display_num}"
  } > "${RUN_DIR}/desktop.info"
  chmod 0600 "${RUN_DIR}/desktop.info"

  : > "${DESKTOP_LOG}"
  chmod 0640 "${DESKTOP_LOG}"

  log_info "Starting TigerVNC (${display_num}, port ${vnc_port}) with PAM auth for user '${desktop_user}'..."
  Xvnc "${display_num}" \
    -rfbport "${vnc_port}" \
    -geometry "${geometry}" \
    -depth 24 \
    -localhost yes \
    -SecurityTypes Plain,TLSPlain \
    -PlainUsers "${desktop_user}" \
    -PAMService login \
    >>"${DESKTOP_LOG}" 2>&1 &
  printf '%s\n' "$!" > "${RUN_DIR}/vnc.pid"

  # Wait briefly for X display socket
  local tries=0
  while (( tries < 20 )); do
    if [[ -S "/tmp/.X11-unix/X1" ]]; then
      break
    fi
    sleep 0.25
    tries=$((tries + 1))
  done

  log_info "Starting XFCE4 session on ${display_num}..."
  DISPLAY="${display_num}" dbus-launch --exit-with-session startxfce4 >>"${DESKTOP_LOG}" 2>&1 &

  local novnc_web="/usr/share/novnc"
  log_info "Starting noVNC/websockify on port ${novnc_port} -> 127.0.0.1:${vnc_port}..."
  websockify --web="${novnc_web}" "0.0.0.0:${novnc_port}" "127.0.0.1:${vnc_port}" >>"${DESKTOP_LOG}" 2>&1 &
  printf '%s\n' "$!" > "${RUN_DIR}/novnc.pid"
}

# ---------------------------------------------------------------------------
# Main execution flow
# ---------------------------------------------------------------------------
start_vpn
run_first_boot_setup
start_desktop

if [[ $# -eq 0 || "$1" == "keepalive" ]]; then
  log_info "AITS Core container ready (profile: ${AITS_IMAGE:-unknown})."
  tail -f /dev/null &
  CHILD_PID=$!
  wait "${CHILD_PID}"
else
  "$@" &
  CHILD_PID=$!
  wait "${CHILD_PID}"
fi
