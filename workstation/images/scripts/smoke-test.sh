#!/usr/bin/env bash
# AITS Core — Container Image Smoke Test Suite
# Verifies core binaries, entrypoint/zshrc syntax, PATH hygiene, and profile tools.

set -euo pipefail

usage() {
  cat <<'EOF'
Usage:
  smoke-test.sh <image> [base|web|ad|osint|full]
  smoke-test.sh --inside [base|web|ad|osint|full]

Environment:
  CONTAINER_RUNTIME   Container engine to use (default: auto-detect podman or docker)
EOF
}

detect_runtime() {
  if [[ -n "${CONTAINER_RUNTIME:-}" ]]; then
    printf '%s' "${CONTAINER_RUNTIME}"
    return 0
  fi
  if command -v podman >/dev/null 2>&1; then
    printf 'podman'
  elif command -v docker >/dev/null 2>&1; then
    printf 'docker'
  else
    echo "ERROR: Neither podman nor docker found in PATH." >&2
    exit 1
  fi
}

run_checks_inside() {
  local profile="${1:-${AITS_IMAGE:-base}}"
  local failures=0

  check_cmd() {
    local bin="$1"
    if command -v "${bin}" >/dev/null 2>&1; then
      printf '  [OK]   %s (%s)\n' "${bin}" "$(command -v "${bin}")"
    else
      printf '  [FAIL] missing binary: %s\n' "${bin}" >&2
      failures=$((failures + 1))
    fi
  }

  check_any() {
    local label="$1"
    shift
    local bin
    for bin in "$@"; do
      if command -v "${bin}" >/dev/null 2>&1; then
        printf '  [OK]   %s (%s)\n' "${label}" "$(command -v "${bin}")"
        return 0
      fi
    done
    printf '  [FAIL] missing binary for %s (checked: %s)\n' "${label}" "$*" >&2
    failures=$((failures + 1))
  }

  printf '=== AITS Smoke Test (profile: %s) ===\n' "${profile}"

  echo "-- Checking PATH hygiene --"
  case ":${PATH}:" in
    *:/opt/tools/bin:*)
      printf '  [OK]   /opt/tools/bin in PATH\n'
      ;;
    *)
      printf '  [FAIL] /opt/tools/bin missing from PATH (%s)\n' "${PATH}" >&2
      failures=$((failures + 1))
      ;;
  esac

  if bash -lc 'case ":$PATH:" in *:/opt/tools/bin:*) exit 0;; *) exit 1;; esac'; then
    printf '  [OK]   /opt/tools/bin preserved in login shell PATH\n'
  else
    printf '  [FAIL] /opt/tools/bin missing from login shell PATH\n' >&2
    failures=$((failures + 1))
  fi

  echo "-- Checking core base binaries --"
  for bin in fish zsh tmux fzf rg jq nvim curl git openvpn wg ip iptables asciinema script python3 uv go aits-hist aih aits-oracle aits-trace aits-topbar aits-net; do
    check_cmd "${bin}"
  done

  echo "-- Checking runtime scripts & AITS binary execution --"
  for cfg in /etc/aits/sentinel.zsh /etc/aits/sentinel.bash /etc/aits/default-triggers.yml; do
    if [[ -r "${cfg}" ]]; then
      printf '  [OK]   %s readable\n' "${cfg}"
    else
      printf '  [FAIL] missing or unreadable config: %s\n' "${cfg}" >&2
      failures=$((failures + 1))
    fi
  done

  if bash -n /usr/local/bin/aits-entrypoint.sh; then
    printf '  [OK]   entrypoint.sh syntax valid\n'
  else
    printf '  [FAIL] entrypoint.sh syntax error\n' >&2
    failures=$((failures + 1))
  fi

  if zsh -n /etc/aits/zshrc; then
    printf '  [OK]   zshrc syntax valid\n'
  else
    printf '  [FAIL] zshrc syntax error\n' >&2
    failures=$((failures + 1))
  fi

  if fish -n /etc/aits/config.fish; then
    printf '  [OK]   config.fish syntax valid\n'
  else
    printf '  [FAIL] config.fish syntax error\n' >&2
    failures=$((failures + 1))
  fi

  if aits-hist --help >/dev/null 2>&1; then
    printf '  [OK]   aits-hist executes cleanly\n'
  else
    printf '  [FAIL] aits-hist --help failed\n' >&2
    failures=$((failures + 1))
  fi

  for bin in aits-oracle aits-trace; do
    if "${bin}" version >/dev/null 2>&1; then
      printf '  [OK]   %s executes cleanly\n' "${bin}"
    else
      printf '  [FAIL] %s version failed\n' "${bin}" >&2
      failures=$((failures + 1))
    fi
  done

  check_web() {
    echo "-- Checking web profile tools --"
    for bin in nmap sqlmap nikto whatweb feroxbuster mitmproxy ffuf nuclei httpx katana dalfox arjun dirsearch; do
      check_cmd "${bin}"
    done
  }

  check_ad() {
    echo "-- Checking AD profile tools --"
    for bin in nmap smbclient ldapsearch evil-winrm chisel ligolo-proxy ligolo-agent certipy bloodyAD bloodhound-python; do
      check_cmd "${bin}"
    done
    check_any "netexec" nxc netexec
    check_any "impacket-secretsdump" secretsdump.py impacket-secretsdump
  }

  check_osint() {
    echo "-- Checking OSINT profile tools --"
    for bin in nmap whois dnsrecon exiftool subfinder dnsx assetfinder gau sherlock holehe shodan; do
      check_cmd "${bin}"
    done
  }

  case "${profile}" in
    base)
      ;;
    web)
      check_web
      ;;
    ad)
      check_ad
      ;;
    osint)
      check_osint
      ;;
    full)
      check_web
      check_ad
      check_osint
      ;;
    *)
      printf '  [FAIL] unknown profile: %s\n' "${profile}" >&2
      failures=$((failures + 1))
      ;;
  esac

  if (( failures > 0 )); then
    printf '=== SMOKE TEST FAILED (%d failure(s)) ===\n' "${failures}" >&2
    return 1
  fi
  printf '=== SMOKE TEST PASSED (%s) ===\n' "${profile}"
  return 0
}

main() {
  if [[ $# -lt 1 || "$1" == "-h" || "$1" == "--help" ]]; then
    usage
    exit 0
  fi

  if [[ "$1" == "--inside" ]]; then
    run_checks_inside "${2:-}"
    exit $?
  fi

  local image="$1"
  local profile="${2:-}"
  local runtime
  runtime="$(detect_runtime)"

  local script_path
  script_path="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")"

  printf 'Running smoke test on image %s via %s...\n' "${image}" "${runtime}"
  "${runtime}" run --rm \
    --entrypoint /usr/bin/env \
    -v "${script_path}:/tmp/aits-smoke-test.sh:ro" \
    "${image}" \
    bash /tmp/aits-smoke-test.sh --inside "${profile}"
}

main "$@"
