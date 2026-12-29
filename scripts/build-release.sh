#!/usr/bin/env bash
# Build cross-platform static AITS release tarballs, AITS Bench VSIX, and SHA256SUMS.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

VERSION="0.1.0"
OUT_DIR="./dist/release"
TARGETS="linux/amd64,linux/arm64,darwin/arm64"

usage() {
  cat <<'EOF'
Usage: build-release.sh [--version <ver>] [--out <dir>] [--targets <os/arch,...>]

Options:
  --version <ver>      Release version (default: 0.1.0; leading 'v' is stripped)
  --out <dir>          Output directory (default: ./dist/release)
  --targets <csv>      Comma-separated GOOS/GOARCH targets
                       (default: linux/amd64,linux/arm64,darwin/arm64)
  -h, --help           Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version)
      [[ $# -ge 2 && -n "${2:-}" ]] || { echo "error: --version requires a value" >&2; exit 2; }
      VERSION="$2"
      shift 2
      ;;
    --out)
      [[ $# -ge 2 && -n "${2:-}" ]] || { echo "error: --out requires a value" >&2; exit 2; }
      OUT_DIR="$2"
      shift 2
      ;;
    --targets)
      [[ $# -ge 2 && -n "${2:-}" ]] || { echo "error: --targets requires a value" >&2; exit 2; }
      TARGETS="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

VERSION="${VERSION#v}"
[[ -n "$VERSION" ]] || { echo "error: version cannot be empty" >&2; exit 2; }

mkdir -p "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"

export TMPDIR="${TMPDIR:-/tmp}"
STAGE_ROOT="$(mktemp -d "${TMPDIR%/}/aits-release.XXXXXX")"
trap 'rm -rf "$STAGE_ROOT"' EXIT

BIN_SPECS=(
  "workstation|./cmd/aits|aits"
  "workstation|./cmd/aits-hist|aits-hist"
  "mcp|./cmd/aits-mcp|aits-mcp"
  "sentinel|./cmd/aits-trace|aits-trace"
  "opsec|./cmd/aits-oracle|aits-oracle"
)

built_artifacts=()
if [[ -z "${TARGETS//[,[:space:]]/}" ]]; then
  echo "error: --targets cannot be empty" >&2
  exit 2
fi
IFS=',' read -r -a target_list <<< "$TARGETS"
for raw_target in "${target_list[@]}"; do
  target="${raw_target//[[:space:]]/}"
  [[ -n "$target" ]] || continue
  if [[ "$target" != */* ]]; then
    echo "error: invalid target '$target' (expected <os>/<arch>)" >&2
    exit 2
  fi
  os="${target%%/*}"
  arch="${target#*/}"
  if [[ -z "$os" || -z "$arch" || "$arch" == */* ]]; then
    echo "error: invalid target '$target' (expected <os>/<arch>)" >&2
    exit 2
  fi

  stage_name="aits-${VERSION}-${os}-${arch}"
  stage_dir="${STAGE_ROOT}/${stage_name}"
  mkdir -p "$stage_dir"

  echo "==> Building ${stage_name} (CGO_ENABLED=0 GOOS=${os} GOARCH=${arch})"
  for spec in "${BIN_SPECS[@]}"; do
    IFS='|' read -r mod pkg bin_name <<< "$spec"
    (
      cd "${REPO_ROOT}/${mod}"
      CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" \
        go build -trimpath -ldflags="-s -w -X main.Version=${VERSION}" -o "${stage_dir}/${bin_name}" "$pkg"
    )
  done
  chmod +x "${stage_dir}/"*

  mkdir -p "${stage_dir}/mcp/workflows" "${stage_dir}/opsec/kb" "${stage_dir}/opsec/sidecar"
  cp "${REPO_ROOT}/mcp/workflows/"*.yml "${stage_dir}/mcp/workflows/"
  cp "${REPO_ROOT}/opsec/kb/example-roe.yml" "${stage_dir}/opsec/kb/example-roe.yml"
  cp "${REPO_ROOT}/opsec/sidecar/server.py" "${stage_dir}/opsec/sidecar/server.py"
  [[ -f "${REPO_ROOT}/README.md" ]] && cp "${REPO_ROOT}/README.md" "${stage_dir}/README.md"
  [[ -f "${REPO_ROOT}/LICENSE" ]] && cp "${REPO_ROOT}/LICENSE" "${stage_dir}/LICENSE"

  COPYFILE_DISABLE=1 tar -C "$STAGE_ROOT" -czf "${OUT_DIR}/${stage_name}.tar.gz" "$stage_name"
  built_artifacts+=("${stage_name}.tar.gz")
  echo "    Created ${OUT_DIR}/${stage_name}.tar.gz"
done

echo "==> Packaging AITS Bench VSIX"
python3 "${REPO_ROOT}/scripts/package-bench.py"

vsix_src="${REPO_ROOT}/dist/aits-bench-${VERSION}.vsix"
if [[ ! -f "$vsix_src" ]]; then
  shopt -s nullglob
  vsix_candidates=("${REPO_ROOT}"/dist/aits-bench-*.vsix)
  shopt -u nullglob
  if [[ -z "${vsix_candidates[*]:-}" ]]; then
    echo "error: no .vsix found in ${REPO_ROOT}/dist" >&2
    exit 1
  fi
  vsix_src="${vsix_candidates[0]}"
fi
cp "$vsix_src" "${OUT_DIR}/aits-bench-${VERSION}.vsix"
built_artifacts+=("aits-bench-${VERSION}.vsix")
echo "    Copied ${OUT_DIR}/aits-bench-${VERSION}.vsix"

echo "==> Generating and verifying SHA256SUMS"
if [[ -z "${built_artifacts[*]:-}" ]]; then
  echo "error: no release artifacts built" >&2
  exit 1
fi
(
  cd "$OUT_DIR"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "${built_artifacts[@]}" > SHA256SUMS
    sha256sum -c SHA256SUMS
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "${built_artifacts[@]}" > SHA256SUMS
    shasum -a 256 -c SHA256SUMS
  else
    echo "error: neither sha256sum nor shasum found" >&2
    exit 1
  fi
)

echo "==> Release artifacts ready in ${OUT_DIR}"
