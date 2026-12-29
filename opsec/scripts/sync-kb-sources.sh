#!/usr/bin/env bash
# sync-kb-sources.sh — Optionally sync offline MITRE ATT&CK STIX JSON and SigmaHQ
# YAML rule packs into a local sources directory for AITS Oracle KB compilation.
#
# Usage:
#   ./opsec/scripts/sync-kb-sources.sh [--dest DIR] [--dry-run] [--skip-mitre] [--skip-sigma]
#
# Environment overrides:
#   MITRE_STIX_URL  - Override Enterprise ATT&CK STIX JSON download URL
#   SIGMA_REPO_URL  - Override SigmaHQ git repository URL

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OPSEC_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
DEST_DIR="${OPSEC_DIR}/kb/sources"
DRY_RUN="false"
SKIP_MITRE="false"
SKIP_SIGMA="false"

MITRE_STIX_URL="${MITRE_STIX_URL:-https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json}"
SIGMA_REPO_URL="${SIGMA_REPO_URL:-https://github.com/SigmaHQ/sigma.git}"

usage() {
  cat <<'EOF'
Usage: sync-kb-sources.sh [options]

Sync optional upstream MITRE ATT&CK STIX JSON and SigmaHQ YAML rules into a local
directory so AITS Oracle can compile them into an offline JSON bundle.

Options:
  --dest DIR      Target directory for downloaded sources (default: opsec/kb/sources)
  --dry-run       Print planned actions without downloading files
  --skip-mitre    Skip downloading MITRE ATT&CK STIX JSON
  --skip-sigma    Skip cloning/updating SigmaHQ YAML rules
  -h, --help      Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dest)
      if [[ $# -lt 2 ]]; then
        echo "error: --dest requires a directory path" >&2
        exit 1
      fi
      DEST_DIR="$2"
      shift 2
      ;;
    --dry-run)
      DRY_RUN="true"
      shift
      ;;
    --skip-mitre)
      SKIP_MITRE="true"
      shift
      ;;
    --skip-sigma)
      SKIP_SIGMA="true"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown argument '$1'" >&2
      usage >&2
      exit 1
      ;;
  esac
done

run_cmd() {
  if [[ "${DRY_RUN}" == "true" ]]; then
    echo "[dry-run] $*"
  else
    "$@"
  fi
}

echo "Syncing AITS OPSEC KB sources into: ${DEST_DIR}"
run_cmd mkdir -p "${DEST_DIR}/mitre" "${DEST_DIR}/sigma"

# Copy local curated AITS YAML profiles into the sources tree if not already present.
if [[ -f "${OPSEC_DIR}/kb/tool-profiles.yml" ]]; then
  run_cmd cp "${OPSEC_DIR}/kb/tool-profiles.yml" "${DEST_DIR}/tool-profiles.yml"
fi
if [[ -f "${OPSEC_DIR}/kb/sigma-core.yml" ]]; then
  run_cmd cp "${OPSEC_DIR}/kb/sigma-core.yml" "${DEST_DIR}/sigma-core.yml"
fi

if [[ "${SKIP_MITRE}" == "false" ]]; then
  if ! command -v curl >/dev/null 2>&1; then
    echo "error: curl is required to fetch MITRE ATT&CK STIX JSON (or pass --skip-mitre)" >&2
    exit 1
  fi
  echo "Fetching MITRE ATT&CK Enterprise STIX JSON..."
  run_cmd curl -fsSL --retry 3 --connect-timeout 15 \
    -o "${DEST_DIR}/mitre/enterprise-attack.json" \
    "${MITRE_STIX_URL}"
fi

if [[ "${SKIP_SIGMA}" == "false" ]]; then
  if ! command -v git >/dev/null 2>&1; then
    echo "error: git is required to sync SigmaHQ rules (or pass --skip-sigma)" >&2
    exit 1
  fi
  SIGMA_CLONE="${DEST_DIR}/sigma/repo"
  if [[ -d "${SIGMA_CLONE}/.git" ]]; then
    echo "Updating existing SigmaHQ sparse checkout..."
    run_cmd git -C "${SIGMA_CLONE}" pull --ff-only --depth 1
  else
    echo "Cloning SigmaHQ rules (shallow sparse checkout)..."
    run_cmd git clone --depth 1 --filter=blob:none --sparse "${SIGMA_REPO_URL}" "${SIGMA_CLONE}"
    run_cmd git -C "${SIGMA_CLONE}" sparse-checkout set rules/windows/process_creation rules/linux/process_creation
  fi
fi

echo "KB sources synced to ${DEST_DIR}."
echo "Compile offline bundle via: aits-oracle kb compile --src \"${DEST_DIR}\" --out \"${OPSEC_DIR}/kb/compiled-kb.json\""
echo "Then load via: aits-oracle serve --kb-bundle \"${OPSEC_DIR}/kb/compiled-kb.json\""
