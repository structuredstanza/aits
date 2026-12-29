#!/usr/bin/env bash
# AITS Core — Offline Resources Sync Script
# Syncs curated offline resources (PEASS-ng, wordlists, helper scripts) into ~/.aits/resources.
# Mounted read-only at /opt/resources inside AITS containers.

set -euo pipefail

RESOURCES_DIR="${AITS_RESOURCES_DIR:-${HOME}/.aits/resources}"
DRY_RUN=0
SKIP_WORDLISTS=0
ONLY_CATEGORY=""

usage() {
  cat <<'EOF'
Usage: resources-sync.sh [options]

Sync curated offline resources into ~/.aits/resources (mounted at /opt/resources).

Options:
  --dir <path>         Target directory (default: ~/.aits/resources)
  --only <category>    Sync only one category: peass | wordlists | helpers
  --skip-wordlists     Skip large SecLists wordlist repository sync
  --dry-run            Show actions without downloading or modifying files
  -h, --help           Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dir)
      [[ $# -ge 2 ]] || { echo "ERROR: --dir requires a path" >&2; exit 2; }
      RESOURCES_DIR="$2"
      shift 2
      ;;
    --only)
      [[ $# -ge 2 ]] || { echo "ERROR: --only requires a category (peass|wordlists|helpers)" >&2; exit 2; }
      ONLY_CATEGORY="$2"
      shift 2
      ;;
    --skip-wordlists)
      SKIP_WORDLISTS=1
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "ERROR: Unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

log() {
  printf '[resources-sync] %s\n' "$*"
}

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "ERROR: Required command '$1' is not installed." >&2
    exit 1
  fi
}

download_file() {
  local url="$1"
  local dest="$2"
  if (( DRY_RUN )); then
    log "[dry-run] download ${url} -> ${dest}"
    return 0
  fi
  mkdir -p "$(dirname "${dest}")"
  local tmp="${dest}.tmp.$$"
  if curl -fsSL --retry 3 --retry-delay 2 -o "${tmp}" "${url}"; then
    mv "${tmp}" "${dest}"
    log "Updated ${dest}"
  else
    rm -f "${tmp}"
    echo "ERROR: Failed to download ${url}" >&2
    return 1
  fi
}

sync_git_repo() {
  local repo_url="$1"
  local dest_dir="$2"
  if (( DRY_RUN )); then
    log "[dry-run] git sync ${repo_url} -> ${dest_dir}"
    return 0
  fi
  if [[ -d "${dest_dir}/.git" ]]; then
    log "Updating ${dest_dir}..."
    git -C "${dest_dir}" pull --ff-only --depth 1
  else
    mkdir -p "$(dirname "${dest_dir}")"
    log "Cloning ${repo_url} -> ${dest_dir}..."
    git clone --depth 1 "${repo_url}" "${dest_dir}"
  fi
}

sync_peass() {
  log "Syncing PEASS-ng privilege escalation scripts & binaries..."
  local base_url="https://github.com/peass-ng/PEASS-ng/releases/latest/download"
  local peass_dir="${RESOURCES_DIR}/peass-ng"

  download_file "${base_url}/linpeas.sh" "${peass_dir}/linux/linpeas.sh"
  download_file "${base_url}/winPEASany_ofs.exe" "${peass_dir}/windows/winPEASany_ofs.exe"
  download_file "${base_url}/winPEASx64_ofs.exe" "${peass_dir}/windows/winPEASx64_ofs.exe"
  download_file "${base_url}/winPEAS.bat" "${peass_dir}/windows/winPEAS.bat"

  if (( ! DRY_RUN )); then
    chmod 0755 "${peass_dir}/linux/linpeas.sh"
  fi
}

sync_wordlists() {
  if (( SKIP_WORDLISTS )); then
    log "Skipping wordlists (--skip-wordlists)."
    return 0
  fi
  log "Syncing SecLists wordlists..."
  sync_git_repo "https://github.com/danielmiessler/SecLists.git" "${RESOURCES_DIR}/wordlists/SecLists"
}

sync_helpers() {
  log "Syncing helper enumeration & post-exploitation scripts..."
  local helpers_dir="${RESOURCES_DIR}/helpers"

  # pspy (unprivileged Linux process monitor)
  download_file \
    "https://github.com/DominicBreuker/pspy/releases/latest/download/pspy64" \
    "${helpers_dir}/linux/pspy64"
  download_file \
    "https://github.com/DominicBreuker/pspy/releases/latest/download/pspy32" \
    "${helpers_dir}/linux/pspy32"

  # Linux Smart Enumeration
  download_file \
    "https://raw.githubusercontent.com/diego-treitos/linux-smart-enumeration/master/lse.sh" \
    "${helpers_dir}/linux/lse.sh"

  # PayloadsAllTheThings (shallow clone)
  sync_git_repo \
    "https://github.com/swisskyrepo/PayloadsAllTheThings.git" \
    "${helpers_dir}/PayloadsAllTheThings"

  if (( ! DRY_RUN )); then
    chmod 0755 "${helpers_dir}/linux/pspy64" "${helpers_dir}/linux/pspy32" "${helpers_dir}/linux/lse.sh"
  fi
}

write_manifest() {
  if (( DRY_RUN )); then
    log "[dry-run] write ${RESOURCES_DIR}/MANIFEST.txt"
    return 0
  fi
  local manifest="${RESOURCES_DIR}/MANIFEST.txt"
  local -a hash_cmd=()
  if command -v sha256sum >/dev/null 2>&1; then
    hash_cmd=(sha256sum)
  elif command -v shasum >/dev/null 2>&1; then
    hash_cmd=(shasum -a 256)
  fi
  {
    printf '# AITS Offline Resources Manifest\n'
    printf '# Updated: %s\n\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    if [[ ${#hash_cmd[@]} -gt 0 ]]; then
      while IFS= read -r f; do
        "${hash_cmd[@]}" "${f}"
      done < <(find "${RESOURCES_DIR}" -maxdepth 3 -type f \
        ! -path '*/.git/*' \
        ! -name 'MANIFEST.txt' \
        | LC_ALL=C sort)
    fi
  } > "${manifest}"
  log "Wrote manifest to ${manifest}"
}

main() {
  require_cmd curl
  require_cmd git

  if (( ! DRY_RUN )); then
    mkdir -p "${RESOURCES_DIR}"
  fi

  case "${ONLY_CATEGORY}" in
    "")
      sync_peass
      sync_helpers
      sync_wordlists
      ;;
    peass)
      sync_peass
      ;;
    helpers)
      sync_helpers
      ;;
    wordlists)
      sync_wordlists
      ;;
    *)
      echo "ERROR: Invalid --only category '${ONLY_CATEGORY}'. Use: peass | wordlists | helpers" >&2
      exit 2
      ;;
  esac

  write_manifest
  log "Resources sync complete: ${RESOURCES_DIR}"
}

main
