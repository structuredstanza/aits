#!/usr/bin/env bash
# AITS (Attacker In The Shell) — Generalized Permanent Installer
# Usage:
#   curl -fsSL https://exploit.computer/install.sh | bash
#   curl -fsSL https://raw.githubusercontent.com/structuredstanza/aits/main/install.sh | bash -s -- [flags]
set -euo pipefail

AITS_TMP_FILE=""
cleanup_tmp() {
  if [[ -n "${AITS_TMP_FILE:-}" ]]; then
    rm -f -- "$AITS_TMP_FILE"
    AITS_TMP_FILE=""
  fi
}
trap 'cleanup_tmp' EXIT
trap 'cleanup_tmp; exit 130' INT
trap 'cleanup_tmp; exit 143' TERM

main() {
  local REPO_URL="${AITS_REPO_URL:-https://github.com/structuredstanza/aits.git}"
  local BRANCH="${AITS_BRANCH:-main}"
  local INSTALL_DIR="${AITS_INSTALL_DIR:-$HOME/.local/share/aits}"
  local BIN_DIR="${AITS_BIN_DIR:-$HOME/.local/bin}"
  local HOME_DIR="${AITS_HOME:-$HOME/.aits}"

  local PREFIX_SET=0
  local BIN_DIR_SET=0
  local FROM_LOCAL=""
  local SYSTEM_MODE=0
  local NO_RC=0
  local INSTALL_CODIUM=0
  local INSTALL_VSCODE=0
  local UNINSTALL=0
  local DRY_RUN=0
  local ASSUME_YES=0

  local USE_COLOR=0
  if [[ -t 1 && -z "${NO_COLOR:-}" ]]; then
    USE_COLOR=1
  fi

  c_bold()   { [[ "$USE_COLOR" -eq 1 ]] && printf '\033[1m%s\033[0m' "$1" || printf '%s' "$1"; }
  c_green()  { [[ "$USE_COLOR" -eq 1 ]] && printf '\033[32m%s\033[0m' "$1" || printf '%s' "$1"; }
  c_yellow() { [[ "$USE_COLOR" -eq 1 ]] && printf '\033[33m%s\033[0m' "$1" || printf '%s' "$1"; }
  c_red()    { [[ "$USE_COLOR" -eq 1 ]] && printf '\033[31m%s\033[0m' "$1" || printf '%s' "$1"; }
  c_cyan()   { [[ "$USE_COLOR" -eq 1 ]] && printf '\033[36m%s\033[0m' "$1" || printf '%s' "$1"; }

  info() { printf '%s %s\n' "$(c_cyan '==>')" "$*"; }
  ok()   { printf '%s %s\n' "$(c_green '✓')" "$*"; }
  warn() { printf '%s %s\n' "$(c_yellow 'warn:')" "$*" >&2; }
  err()  { printf '%s %s\n' "$(c_red 'error:')" "$*" >&2; }

  run_cmd() {
    if [[ "$DRY_RUN" -eq 1 ]]; then
      printf '[dry-run] %s\n' "$*"
      return 0
    fi
    "$@"
  }

  sh_quote() {
    local s="$1" out="" i ch
    for ((i = 0; i < ${#s}; i++)); do
      ch="${s:i:1}"
      if [[ "$ch" == "'" ]]; then
        out+="'\\''"
      else
        out+="$ch"
      fi
    done
    printf "'%s'" "$out"
  }

  fish_quote() {
    local s="$1" out="" i ch
    for ((i = 0; i < ${#s}; i++)); do
      ch="${s:i:1}"
      if [[ "$ch" == "\\" ]]; then
        out+="\\\\"
      elif [[ "$ch" == "'" ]]; then
        out+="\\'"
      else
        out+="$ch"
      fi
    done
    printf "'%s'" "$out"
  }

  strip_trailing_slashes() {
    local p="$1"
    while [[ "$p" != "/" && "$p" == */ ]]; do
      p="${p%/}"
    done
    printf '%s' "$p"
  }

  resolve_abs_path() {
    local p
    p="$(strip_trailing_slashes "$1")"
    [[ -n "$p" ]] || return 0
    if [[ "$p" != /* ]]; then
      p="${PWD%/}/$p"
    fi
    if [[ -d "$p" ]]; then
      (cd "$p" 2>/dev/null && pwd -P) && return 0
    fi
    local cur="$p" suffix="" base parent
    while [[ ! -d "$cur" ]]; do
      base="${cur##*/}"
      parent="${cur%/*}"
      [[ -z "$parent" ]] && parent="/"
      if [[ -z "$suffix" ]]; then
        suffix="$base"
      else
        suffix="$base/$suffix"
      fi
      if [[ "$cur" == "/" || "$cur" == "$parent" ]]; then
        break
      fi
      cur="$parent"
    done
    local base_abs
    if [[ -d "$cur" ]]; then
      base_abs="$(cd "$cur" 2>/dev/null && pwd -P)" || base_abs="$cur"
    else
      base_abs="$cur"
    fi
    if [[ -z "$suffix" ]]; then
      printf '%s' "$base_abs"
    elif [[ "$base_abs" == "/" ]]; then
      printf '/%s' "$suffix"
    else
      printf '%s/%s' "$base_abs" "$suffix"
    fi
  }

  resolve_symlink_target() {
    local cur="$1" raw dir hops=0
    while [[ -L "$cur" && "$hops" -lt 16 ]]; do
      raw="$(readlink "$cur" 2>/dev/null || true)"
      [[ -n "$raw" ]] || return 1
      if [[ "$raw" != /* ]]; then
        dir="$(dirname "$cur")"
        cur="$dir/$raw"
      else
        cur="$raw"
      fi
      hops=$((hops + 1))
    done
    resolve_abs_path "$cur"
  }

  is_dangerous_install_dir() {
    local d
    d="$(strip_trailing_slashes "${1:-}")"
    local raw_home abs_home raw_local abs_local
    raw_home="$(strip_trailing_slashes "${HOME:-}")"
    abs_home="$(resolve_abs_path "${HOME:-}")"
    raw_local="${raw_home}/.local"
    abs_local="${abs_home}/.local"
    case "$d" in
      ""|"/"|"."|".."|"/usr"|"/usr/local"|"/opt"|"$raw_home"|"$abs_home"|"$raw_local"|"$abs_local")
        return 0
        ;;
    esac
    return 1
  }

  usage() {
    cat <<EOF
AITS (Attacker In The Shell) — Permanent Installer

Usage:
  curl -fsSL https://exploit.computer/install.sh | bash
  curl -fsSL https://exploit.computer/install.sh | bash -s -- [options]
  ./install.sh [options]

Options:
  --prefix <dir>      Install repository directory (default: ~/.local/share/aits, or /opt/aits with --system)
  --bin-dir <dir>     Binary symlink directory (default: ~/.local/bin, or /usr/local/bin with --system)
  --home-dir <dir>    AITS runtime/config directory (default: ~/.aits)
  --branch <ref>      Git branch, tag, or ref to install (default: main)
  --from-local <path> Install offline from a local AITS checkout instead of cloning
  --system            System-wide install into /opt/aits and /usr/local/bin (requires root/sudo)
  --no-rc             Skip shell RC (~/.bashrc, ~/.zshrc, fish conf.d) integration
  --codium            Symlink AITS Bench extension into VSCodium (~/.vscode-oss/extensions)
  --vscode            Symlink AITS Bench extension into VS Code (~/.vscode/extensions)
  --uninstall         Remove binaries, RC blocks, and install dir (preserves AITS_HOME data)
  --dry-run           Print planned actions without making any filesystem changes
  -y, --yes           Non-interactive mode; skip confirmation prompts
  -h, --help          Show this help message

Environment overrides:
  AITS_INSTALL_DIR, AITS_BIN_DIR, AITS_HOME, AITS_REPO_URL, AITS_BRANCH
EOF
  }

  require_arg() {
    if [[ $# -lt 2 || -z "$2" ]]; then
      err "option $1 requires a value"
      exit 2
    fi
  }

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --prefix)     require_arg "$1" "${2:-}"; INSTALL_DIR="$2"; PREFIX_SET=1; shift 2 ;;
      --prefix=*)   require_arg "${1%%=*}" "${1#*=}"; INSTALL_DIR="${1#*=}"; PREFIX_SET=1; shift ;;
      --bin-dir)    require_arg "$1" "${2:-}"; BIN_DIR="$2"; BIN_DIR_SET=1; shift 2 ;;
      --bin-dir=*)  require_arg "${1%%=*}" "${1#*=}"; BIN_DIR="${1#*=}"; BIN_DIR_SET=1; shift ;;
      --home-dir)   require_arg "$1" "${2:-}"; HOME_DIR="$2"; shift 2 ;;
      --home-dir=*) require_arg "${1%%=*}" "${1#*=}"; HOME_DIR="${1#*=}"; shift ;;
      --branch)     require_arg "$1" "${2:-}"; BRANCH="$2"; shift 2 ;;
      --branch=*)   require_arg "${1%%=*}" "${1#*=}"; BRANCH="${1#*=}"; shift ;;
      --from-local) require_arg "$1" "${2:-}"; FROM_LOCAL="$2"; shift 2 ;;
      --from-local=*) require_arg "${1%%=*}" "${1#*=}"; FROM_LOCAL="${1#*=}"; shift ;;
      --system)     SYSTEM_MODE=1; shift ;;
      --no-rc)      NO_RC=1; shift ;;
      --codium)     INSTALL_CODIUM=1; shift ;;
      --vscode)     INSTALL_VSCODE=1; shift ;;
      --uninstall)  UNINSTALL=1; shift ;;
      --dry-run)    DRY_RUN=1; shift ;;
      -y|--yes)     ASSUME_YES=1; shift ;;
      -h|--help)    usage; exit 0 ;;
      *)
        err "unknown option: $1 (run with --help for usage)"
        exit 2
        ;;
    esac
  done

  if [[ "$SYSTEM_MODE" -eq 1 ]]; then
    if [[ "$PREFIX_SET" -eq 0 ]]; then INSTALL_DIR="/opt/aits"; fi
    if [[ "$BIN_DIR_SET" -eq 0 ]]; then BIN_DIR="/usr/local/bin"; fi
  fi

  # Canonicalize all path inputs to absolute paths before creating symlinks or RC entries
  INSTALL_DIR="$(resolve_abs_path "$INSTALL_DIR")"
  BIN_DIR="$(resolve_abs_path "$BIN_DIR")"
  HOME_DIR="$(resolve_abs_path "$HOME_DIR")"
  if [[ -n "$FROM_LOCAL" ]]; then
    FROM_LOCAL="$(resolve_abs_path "$FROM_LOCAL")"
  fi

  local IS_ROOT=0
  if [[ "$(id -u)" -eq 0 ]]; then
    IS_ROOT=1
  fi

  if [[ "$SYSTEM_MODE" -eq 1 && "$IS_ROOT" -ne 1 ]]; then
    if [[ "$DRY_RUN" -eq 1 ]]; then
      warn "--system requires root privileges (re-run with sudo when applying)"
    else
      err "--system requires root privileges; re-run with sudo"
      exit 1
    fi
  fi

  is_system_install() {
    [[ "$SYSTEM_MODE" -eq 1 && ( "$IS_ROOT" -eq 1 || "$DRY_RUN" -eq 1 ) ]]
  }

  # --- Shell RC helpers ---
  has_complete_rc_block() {
    awk '
      /^# >>> aits >>>$/ { seen_start = 1; next }
      /^# <<< aits <<<$/ { if (seen_start) { ok = 1; exit 0 } }
      END { exit(ok ? 0 : 1) }
    ' "$1" 2>/dev/null
  }

  strip_rc_block() {
    awk '
      BEGIN { in_block = 0; pending_blank = 0; buf_n = 0 }
      /^# >>> aits >>>$/ {
        if (!in_block) {
          in_block = 1
          buf_n = 0
          buf[++buf_n] = $0
          next
        }
      }
      /^# <<< aits <<<$/ {
        if (in_block) {
          in_block = 0
          buf_n = 0
          pending_blank = 0
          next
        }
      }
      in_block {
        buf[++buf_n] = $0
        next
      }
      /^[[:space:]]*$/ {
        if (pending_blank) print ""
        pending_blank = 1
        next
      }
      {
        if (pending_blank) { print ""; pending_blank = 0 }
        print
      }
      END {
        if (pending_blank) print ""
        if (in_block) {
          for (i = 1; i <= buf_n; i++) print buf[i]
        }
      }
    ' "$1"
  }

  remove_rc_block() {
    local file="$1"
    [[ -f "$file" ]] || return 0
    grep -qF '# >>> aits >>>' "$file" 2>/dev/null || return 0
    if ! has_complete_rc_block "$file"; then
      warn "Skipping $file: found '# >>> aits >>>' without closing '# <<< aits <<<' marker"
      return 0
    fi
    if [[ "$DRY_RUN" -eq 1 ]]; then
      printf '[dry-run] remove AITS block from %s\n' "$file"
      return 0
    fi
    local tmp
    tmp="$(mktemp "${TMPDIR:-/tmp}/aits-install.XXXXXX")"
    AITS_TMP_FILE="$tmp"
    strip_rc_block "$file" > "$tmp"
    cat "$tmp" > "$file"
    rm -f "$tmp"
    AITS_TMP_FILE=""
    ok "Removed AITS block from $file"
  }

  upsert_rc_block() {
    local file="$1" block="$2"
    if [[ -f "$file" ]] && grep -qF '# >>> aits >>>' "$file" 2>/dev/null && ! has_complete_rc_block "$file"; then
      warn "Skipping $file: found '# >>> aits >>>' without closing '# <<< aits <<<' marker"
      return 0
    fi
    if [[ "$DRY_RUN" -eq 1 ]]; then
      printf '[dry-run] configure AITS shell block in %s\n' "$file"
      return 0
    fi
    mkdir -p "$(dirname "$file")"
    local tmp
    tmp="$(mktemp "${TMPDIR:-/tmp}/aits-install.XXXXXX")"
    AITS_TMP_FILE="$tmp"
    if [[ -f "$file" ]]; then
      strip_rc_block "$file" > "$tmp"
      if [[ -s "$tmp" ]]; then
        printf '\n' >> "$tmp"
      fi
    fi
    printf '%s\n' "$block" >> "$tmp"
    if [[ -f "$file" ]]; then
      cat "$tmp" > "$file"
      rm -f "$tmp"
    else
      mv "$tmp" "$file"
    fi
    AITS_TMP_FILE=""
    ok "Configured shell integration in $file"
  }

  # --- Uninstall ---
  if [[ "$UNINSTALL" -eq 1 ]]; then
    info "Uninstalling AITS"
    printf '  Install dir: %s\n' "$INSTALL_DIR"
    printf '  Bin dir:     %s\n' "$BIN_DIR"
    printf '  Preserved:   %s (engagement data & config)\n' "$HOME_DIR"

    if [[ "$ASSUME_YES" -eq 0 && "$DRY_RUN" -eq 0 ]]; then
      local reply=""
      if [[ -t 0 && -t 1 ]]; then
        printf 'Proceed with uninstall? [y/N] '
        read -r reply || true
      elif [[ -t 1 ]] && { : < /dev/tty; } 2>/dev/null; then
        printf 'Proceed with uninstall? [y/N] '
        read -r reply < /dev/tty || true
      else
        err "non-interactive uninstall requires confirmation; re-run with -y or --yes"
        exit 1
      fi
      case "$reply" in
        [yY]|[yY][eE][sS]) ;;
        *) info "Uninstall cancelled."; exit 0 ;;
      esac
    fi

    local bin target resolved_target
    for bin in aits aits-hist aih aits-mcp aits-trace aits-oracle aits-bench-web; do
      target="$BIN_DIR/$bin"
      if [[ -L "$target" ]]; then
        resolved_target="$(resolve_symlink_target "$target" || true)"
        if [[ "$resolved_target" == "$INSTALL_DIR/"* ]]; then
          run_cmd rm -f "$target"
          if [[ "$DRY_RUN" -eq 0 ]]; then ok "Removed symlink $target"; fi
        else
          warn "Leaving unrelated symlink untouched: $target -> ${resolved_target:-unknown}"
        fi
      fi
    done

    if ! is_system_install; then
      local ext_dir ext_entry ext_target
      for ext_dir in "$HOME/.vscode-oss/extensions" "$HOME/.vscode/extensions"; do
        [[ -d "$ext_dir" ]] || continue
        for ext_entry in "$ext_dir"/aits.aits-bench-*; do
          [[ -L "$ext_entry" ]] || continue
          ext_target="$(resolve_symlink_target "$ext_entry" || true)"
          if [[ "$ext_target" == "$INSTALL_DIR/studio" || "$ext_target" == "$INSTALL_DIR/"* ]]; then
            run_cmd rm -f "$ext_entry"
            if [[ "$DRY_RUN" -eq 0 ]]; then ok "Removed extension symlink $ext_entry"; fi
          fi
        done
      done
    fi

    if [[ "$NO_RC" -eq 0 ]]; then
      if is_system_install; then
        local sys_profile="/etc/profile.d/aits.sh"
        if [[ -f "$sys_profile" ]] && has_complete_rc_block "$sys_profile"; then
          run_cmd rm -f "$sys_profile"
          if [[ "$DRY_RUN" -eq 0 ]]; then ok "Removed $sys_profile"; fi
        fi
      else
        remove_rc_block "$HOME/.bashrc"
        remove_rc_block "$HOME/.zshrc"
        local fish_conf="$HOME/.config/fish/conf.d/aits.fish"
        if [[ -f "$fish_conf" ]] && has_complete_rc_block "$fish_conf"; then
          run_cmd rm -f "$fish_conf"
          if [[ "$DRY_RUN" -eq 0 ]]; then ok "Removed $fish_conf"; fi
        fi
      fi
    fi

    if [[ -d "$INSTALL_DIR" ]]; then
      if is_dangerous_install_dir "$INSTALL_DIR"; then
        err "refusing to remove unsafe install path: $INSTALL_DIR"
        exit 1
      fi
      if [[ -f "$INSTALL_DIR/workstation/go.mod" || -f "$INSTALL_DIR/scripts/aits-daemons.sh" || -x "$INSTALL_DIR/bin/aits" ]]; then
        run_cmd rm -rf "$INSTALL_DIR"
        if [[ "$DRY_RUN" -eq 0 ]]; then ok "Removed $INSTALL_DIR"; fi
      else
        warn "$INSTALL_DIR does not look like an AITS install directory; leaving untouched"
      fi
    else
      info "Install directory $INSTALL_DIR not found; nothing to remove"
    fi

    printf '\n'
    ok "AITS uninstalled. Engagement data and config preserved in $HOME_DIR"
    printf '  To delete runtime data too, run manually: rm -rf %s\n' "$(sh_quote "$HOME_DIR")"
    exit 0
  fi

  # --- Preflight dependency checks ---
  preflight() {
    info "Checking dependencies"
    local missing_req=0

    if [[ -n "$FROM_LOCAL" ]]; then
      ok "git: skipped (--from-local mode)"
    elif command -v git >/dev/null 2>&1; then
      ok "git: $(git --version 2>/dev/null | head -n1)"
    else
      err "git not found (required for cloning). Install via your package manager (e.g. apt/dnf/pacman/brew install git)"
      missing_req=1
    fi

    if command -v go >/dev/null 2>&1; then
      local go_raw go_major=0 go_minor=0
      go_raw="$(go version 2>/dev/null || true)"
      if [[ "$go_raw" =~ go([0-9]+)\.([0-9]+) ]]; then
        go_major="${BASH_REMATCH[1]}"
        go_minor="${BASH_REMATCH[2]}"
      fi
      if (( go_major > 1 || (go_major == 1 && go_minor >= 24) )); then
        ok "go: $go_raw"
      else
        err "go >= 1.24 is required (found: ${go_raw:-unknown}). Upgrade from https://go.dev/dl/"
        missing_req=1
      fi
    else
      err "go >= 1.24 not found (required to build AITS binaries). Install from https://go.dev/dl/"
      missing_req=1
    fi

    if command -v node >/dev/null 2>&1; then
      local node_raw node_major=0
      node_raw="$(node -v 2>/dev/null || true)"
      if [[ "$node_raw" =~ ^v?([0-9]+) ]]; then
        node_major="${BASH_REMATCH[1]}"
      fi
      if (( node_major >= 18 )); then
        ok "node: $node_raw (aits-bench-web supported)"
      else
        warn "node >= 18 recommended for aits-bench-web (found: ${node_raw:-unknown}); install from https://nodejs.org/"
      fi
    else
      warn "node not found (optional; needed for aits-bench-web standalone cockpit — install Node.js >= 18)"
    fi

    if command -v podman >/dev/null 2>&1; then
      ok "container runtime: $(podman --version 2>/dev/null | head -n1)"
    elif command -v docker >/dev/null 2>&1; then
      ok "container runtime: $(docker --version 2>/dev/null | head -n1)"
    else
      warn "podman/docker not found (optional for CLI install; required to launch isolated engagement containers)"
    fi

    if command -v python3 >/dev/null 2>&1; then
      ok "python3: $(python3 --version 2>/dev/null | head -n1) (.vsix packaging enabled)"
    else
      warn "python3 not found (optional; .vsix packaging will be skipped)"
    fi

    if [[ "$missing_req" -ne 0 ]]; then
      if [[ "$DRY_RUN" -eq 1 ]]; then
        warn "missing required dependencies (continuing because --dry-run is active)"
      else
        err "aborting due to missing required dependencies"
        exit 1
      fi
    fi
  }

  # --- Sync / Clone repository ---
  sync_source() {
    if is_dangerous_install_dir "$INSTALL_DIR"; then
      err "refusing to install into dangerous directory: $INSTALL_DIR (choose a dedicated subdirectory via --prefix)"
      exit 1
    fi

    if [[ -n "$FROM_LOCAL" ]]; then
      if [[ ! -d "$FROM_LOCAL" || ! -f "$FROM_LOCAL/workstation/go.mod" ]]; then
        err "--from-local path '$FROM_LOCAL' does not look like an AITS repository (missing workstation/go.mod)"
        exit 1
      fi
      local src_abs dst_abs=""
      src_abs="$(cd "$FROM_LOCAL" && pwd -P)"
      if [[ -d "$INSTALL_DIR" ]]; then
        dst_abs="$(cd "$INSTALL_DIR" && pwd -P)"
      fi
      if [[ -n "$dst_abs" ]] && is_dangerous_install_dir "$dst_abs"; then
        err "refusing to install into dangerous directory: $dst_abs (choose a dedicated subdirectory via --prefix)"
        exit 1
      fi
      if [[ -e "$INSTALL_DIR" && ! -d "$INSTALL_DIR" ]]; then
        err "$INSTALL_DIR already exists and is not a directory (choose another --prefix)"
        exit 1
      fi
      if [[ -d "$INSTALL_DIR" ]] && [[ -n "$(ls -A "$INSTALL_DIR" 2>/dev/null || true)" ]] && [[ ! -f "$INSTALL_DIR/workstation/go.mod" ]]; then
        err "refusing to sync into non-empty directory '$INSTALL_DIR' that is not an existing AITS checkout (missing workstation/go.mod); choose an empty --prefix or remove it manually"
        exit 1
      fi
      info "Syncing local checkout ($src_abs -> $INSTALL_DIR)"
      if [[ -n "$dst_abs" && "$src_abs" == "$dst_abs" ]]; then
        ok "Source and install directory are identical; building in place"
        return 0
      fi
      run_cmd mkdir -p "$INSTALL_DIR"
      if command -v rsync >/dev/null 2>&1; then
        run_cmd rsync -a --delete \
          --exclude='/.git' \
          --exclude='/bin' \
          --exclude='/dist' \
          --exclude='/.wrangler' \
          --exclude='node_modules' \
          --exclude='__pycache__' \
          "$src_abs/" "$INSTALL_DIR/"
      elif [[ "$DRY_RUN" -eq 1 ]]; then
        printf '[dry-run] tar copy %s -> %s\n' "$src_abs" "$INSTALL_DIR"
      else
        tar -C "$src_abs" \
          --exclude='./.git' \
          --exclude='./bin' \
          --exclude='./dist' \
          --exclude='./.wrangler' \
          --exclude='node_modules' \
          --exclude='__pycache__' \
          -cf - . | tar -C "$INSTALL_DIR" -xf -
      fi
      if [[ "$DRY_RUN" -eq 0 ]]; then ok "Synced source into $INSTALL_DIR"; fi
      return 0
    fi

    if [[ -d "$INSTALL_DIR/.git" ]]; then
      info "Updating existing AITS checkout in $INSTALL_DIR (ref: $BRANCH)"
      if [[ "$DRY_RUN" -eq 1 ]]; then
        printf '[dry-run] git -C %s fetch origin %s && fast-forward update\n' "$INSTALL_DIR" "$BRANCH"
        return 0
      fi
      if [[ -n "$(git -C "$INSTALL_DIR" status --porcelain 2>/dev/null || true)" ]]; then
        warn "$INSTALL_DIR has uncommitted local changes; skipping git pull and building current tree"
        return 0
      fi
      git -C "$INSTALL_DIR" fetch origin "$BRANCH"
      local current_branch
      current_branch="$(git -C "$INSTALL_DIR" symbolic-ref --short HEAD 2>/dev/null || true)"
      if [[ "$current_branch" == "$BRANCH" ]]; then
        git -C "$INSTALL_DIR" merge --ff-only FETCH_HEAD
      elif git -C "$INSTALL_DIR" show-ref --verify --quiet "refs/remotes/origin/$BRANCH"; then
        git -C "$INSTALL_DIR" checkout -B "$BRANCH" "origin/$BRANCH"
      else
        git -C "$INSTALL_DIR" checkout --detach FETCH_HEAD
      fi
      ok "Updated $INSTALL_DIR to $(git -C "$INSTALL_DIR" rev-parse --short HEAD)"
    elif [[ -d "$INSTALL_DIR" ]] && [[ -n "$(ls -A "$INSTALL_DIR" 2>/dev/null || true)" ]]; then
      err "$INSTALL_DIR already exists and is not a git repository (use --from-local, --prefix, or --uninstall first)"
      exit 1
    else
      info "Cloning AITS ($REPO_URL @ $BRANCH) into $INSTALL_DIR"
      run_cmd mkdir -p "$(dirname "$INSTALL_DIR")"
      if [[ "$DRY_RUN" -eq 1 ]]; then
        printf '[dry-run] git clone --branch %s --single-branch %s %s\n' "$BRANCH" "$REPO_URL" "$INSTALL_DIR"
      else
        if ! git clone --branch "$BRANCH" --single-branch "$REPO_URL" "$INSTALL_DIR" 2>/dev/null; then
          # Fallback when BRANCH is a commit SHA or non-branch ref
          rm -rf "$INSTALL_DIR"
          git clone "$REPO_URL" "$INSTALL_DIR"
          git -C "$INSTALL_DIR" checkout "$BRANCH"
        fi
        ok "Cloned $INSTALL_DIR ($(git -C "$INSTALL_DIR" rev-parse --short HEAD))"
      fi
    fi
  }

  # --- Build binaries & package VSIX ---
  build_all() {
    info "Building AITS Go binaries"
    local out_bin="$INSTALL_DIR/bin"
    run_cmd mkdir -p "$out_bin"

    local specs=(
      "workstation|./cmd/aits|aits"
      "workstation|./cmd/aits-hist|aits-hist"
      "mcp|./cmd/aits-mcp|aits-mcp"
      "sentinel|./cmd/aits-trace|aits-trace"
      "opsec|./cmd/aits-oracle|aits-oracle"
    )
    local spec mod pkg bin_name
    for spec in "${specs[@]}"; do
      IFS='|' read -r mod pkg bin_name <<< "$spec"
      if [[ "$DRY_RUN" -eq 1 ]]; then
        printf '[dry-run] (cd %s/%s && go build -trimpath -ldflags="-s -w" -o %s/%s %s)\n' \
          "$INSTALL_DIR" "$mod" "$out_bin" "$bin_name" "$pkg"
      else
        (cd "$INSTALL_DIR/$mod" && go build -trimpath -ldflags="-s -w" -o "$out_bin/$bin_name" "$pkg")
        ok "Built $out_bin/$bin_name"
      fi
    done

    if command -v python3 >/dev/null 2>&1; then
      if [[ "$DRY_RUN" -eq 1 ]]; then
        printf '[dry-run] python3 %s/scripts/package-bench.py\n' "$INSTALL_DIR"
      elif [[ -f "$INSTALL_DIR/scripts/package-bench.py" ]]; then
        info "Packaging AITS Bench .vsix"
        python3 "$INSTALL_DIR/scripts/package-bench.py"
      fi
    fi

    if [[ "$DRY_RUN" -eq 0 ]]; then
      chmod +x "$out_bin"/*
      if [[ -f "$INSTALL_DIR/studio/bin/aits-bench-web.js" ]]; then chmod +x "$INSTALL_DIR/studio/bin/aits-bench-web.js"; fi
      if [[ -f "$INSTALL_DIR/scripts/aits-daemons.sh" ]]; then chmod +x "$INSTALL_DIR/scripts/aits-daemons.sh"; fi
      if [[ "$SYSTEM_MODE" -eq 1 ]]; then
        chmod -R a+rX "$INSTALL_DIR"
      fi
    fi
  }

  # --- Symlinks ---
  install_symlinks() {
    info "Installing symlinks into $BIN_DIR"
    run_cmd mkdir -p "$BIN_DIR"

    local b
    for b in aits aits-hist aits-mcp aits-trace aits-oracle; do
      run_cmd ln -sf "$INSTALL_DIR/bin/$b" "$BIN_DIR/$b"
    done
    run_cmd ln -sf "$INSTALL_DIR/bin/aits-hist" "$BIN_DIR/aih"
    run_cmd ln -sf "$INSTALL_DIR/studio/bin/aits-bench-web.js" "$BIN_DIR/aits-bench-web"
    if [[ "$DRY_RUN" -eq 0 ]]; then
      ok "Installed symlinks: aits, aits-hist, aih, aits-mcp, aits-trace, aits-oracle, aits-bench-web"
    fi
  }

  # --- Optional editor extensions ---
  bench_version() {
    local pkg_json="$INSTALL_DIR/studio/package.json" ver=""
    if [[ -f "$pkg_json" ]]; then
      ver="$(sed -n 's/^[[:space:]]*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$pkg_json" | head -n1)"
    fi
    printf '%s' "${ver:-0.1.0}"
  }

  link_editor_ext() {
    local label="$1" ext_dir="$2" ver="$3"
    local link_path="$ext_dir/aits.aits-bench-$ver"
    info "Installing AITS Bench extension for $label"
    run_cmd mkdir -p "$ext_dir"
    if [[ -d "$ext_dir" ]]; then
      local ext_entry ext_target
      for ext_entry in "$ext_dir"/aits.aits-bench-*; do
        [[ -L "$ext_entry" && "$ext_entry" != "$link_path" ]] || continue
        ext_target="$(resolve_symlink_target "$ext_entry" || true)"
        if [[ "$ext_target" == "$INSTALL_DIR/studio" ]]; then
          run_cmd rm -f "$ext_entry"
          if [[ "$DRY_RUN" -eq 0 ]]; then ok "Removed old extension symlink $ext_entry"; fi
        fi
      done
    fi
    run_cmd ln -sfn "$INSTALL_DIR/studio" "$link_path"
    if [[ "$DRY_RUN" -eq 0 ]]; then ok "Linked $link_path"; fi
  }

  install_editor_extensions() {
    [[ "$INSTALL_CODIUM" -eq 1 || "$INSTALL_VSCODE" -eq 1 ]] || return 0
    if is_system_install; then
      warn "Skipping per-user editor extension symlinks in --system mode; link as your normal user"
      return 0
    fi
    local ver
    ver="$(bench_version)"
    if [[ "$INSTALL_CODIUM" -eq 1 ]]; then
      link_editor_ext "VSCodium" "$HOME/.vscode-oss/extensions" "$ver"
    fi
    if [[ "$INSTALL_VSCODE" -eq 1 ]]; then
      link_editor_ext "VS Code" "$HOME/.vscode/extensions" "$ver"
    fi
  }

  # --- Config initialization ---
  init_config() {
    if is_system_install; then
      info "Skipping per-user config initialization in --system mode (regular users should run 'aits init' as their normal user)"
      return 0
    fi
    local cfg_file="$HOME_DIR/config.yml"
    if [[ -f "$cfg_file" ]]; then
      ok "Preserving existing AITS config at $cfg_file"
      return 0
    fi
    info "Initializing AITS config at $cfg_file"
    if [[ "$DRY_RUN" -eq 1 ]]; then
      printf '[dry-run] AITS_HOME=%s %s/bin/aits config init\n' "$(sh_quote "$HOME_DIR")" "$INSTALL_DIR"
    else
      AITS_HOME="$HOME_DIR" "$INSTALL_DIR/bin/aits" config init
    fi
  }

  # --- Shell integration ---
  configure_shells() {
    if [[ "$NO_RC" -eq 1 ]]; then
      info "Skipping shell RC integration (--no-rc)"
      return 0
    fi

    local q_home q_install q_bin
    q_home="$(sh_quote "$HOME_DIR")"
    q_install="$(sh_quote "$INSTALL_DIR")"
    q_bin="$(sh_quote "$BIN_DIR")"

    if is_system_install; then
      info "Configuring system-wide shell integration"
      local sys_profile="/etc/profile.d/aits.sh"
      local sys_block
      sys_block="# >>> aits >>>
export AITS_INSTALL_DIR=${q_install}
case \":\${PATH}:\" in
  *:${q_bin}:*) ;;
  *) export PATH=${q_bin}:\"\${PATH}\" ;;
esac
alias aits-up='bash \"\$AITS_INSTALL_DIR/scripts/aits-daemons.sh\" up'
alias aits-down='bash \"\$AITS_INSTALL_DIR/scripts/aits-daemons.sh\" down'
alias aits-status='bash \"\$AITS_INSTALL_DIR/scripts/aits-daemons.sh\" status'
# <<< aits <<<"
      if [[ -d /etc/profile.d ]]; then
        if [[ "$DRY_RUN" -eq 1 ]]; then
          printf '[dry-run] write %s (mode 0644)\n' "$sys_profile"
        else
          local tmp
          tmp="$(mktemp "${TMPDIR:-/tmp}/aits-install.XXXXXX")"
          AITS_TMP_FILE="$tmp"
          printf '%s\n' "$sys_block" > "$tmp"
          chmod 0644 "$tmp"
          mv "$tmp" "$sys_profile"
          AITS_TMP_FILE=""
          ok "Configured system-wide shell integration in $sys_profile (0644)"
        fi
      else
        warn "/etc/profile.d not found; regular users should add $BIN_DIR to PATH and export AITS_INSTALL_DIR=$q_install"
      fi
      info "Note: regular users should run 'aits init' (or set AITS_INSTALL_DIR=$q_install) as their normal user."
      return 0
    fi

    info "Configuring shell integration"
    local active_shell=""
    if [[ -n "${SHELL:-}" ]]; then
      active_shell="$(basename "$SHELL")"
    fi

    local posix_block
    posix_block="# >>> aits >>>
export AITS_HOME=${q_home}
export AITS_INSTALL_DIR=${q_install}
case \":\${PATH}:\" in
  *:${q_bin}:*) ;;
  *) export PATH=${q_bin}:\"\${PATH}\" ;;
esac
alias aits-up='bash \"\$AITS_INSTALL_DIR/scripts/aits-daemons.sh\" up'
alias aits-down='bash \"\$AITS_INSTALL_DIR/scripts/aits-daemons.sh\" down'
alias aits-status='bash \"\$AITS_INSTALL_DIR/scripts/aits-daemons.sh\" status'
# <<< aits <<<"

    local updated=0
    if [[ -f "$HOME/.bashrc" || "$active_shell" == "bash" || -z "$active_shell" ]]; then
      upsert_rc_block "$HOME/.bashrc" "$posix_block"
      updated=1
    fi
    if [[ -f "$HOME/.zshrc" || "$active_shell" == "zsh" ]]; then
      upsert_rc_block "$HOME/.zshrc" "$posix_block"
      updated=1
    fi
    if [[ -d "$HOME/.config/fish" || "$active_shell" == "fish" ]] || command -v fish >/dev/null 2>&1; then
      local fq_home fq_install fq_bin fish_conf fish_block
      fq_home="$(fish_quote "$HOME_DIR")"
      fq_install="$(fish_quote "$INSTALL_DIR")"
      fq_bin="$(fish_quote "$BIN_DIR")"
      fish_conf="$HOME/.config/fish/conf.d/aits.fish"
      fish_block="# >>> aits >>>
set -gx AITS_HOME ${fq_home}
set -gx AITS_INSTALL_DIR ${fq_install}
if not contains -- ${fq_bin} \$PATH
    set -gx PATH ${fq_bin} \$PATH
end
alias aits-up 'bash \"\$AITS_INSTALL_DIR/scripts/aits-daemons.sh\" up'
alias aits-down 'bash \"\$AITS_INSTALL_DIR/scripts/aits-daemons.sh\" down'
alias aits-status 'bash \"\$AITS_INSTALL_DIR/scripts/aits-daemons.sh\" status'
# <<< aits <<<"
      if [[ "$DRY_RUN" -eq 1 ]]; then
        printf '[dry-run] write %s\n' "$fish_conf"
      else
        mkdir -p "$(dirname "$fish_conf")"
        printf '%s\n' "$fish_block" > "$fish_conf"
        ok "Configured fish integration in $fish_conf"
      fi
      updated=1
    fi

    if [[ "$updated" -eq 0 ]]; then
      upsert_rc_block "$HOME/.bashrc" "$posix_block"
    fi
  }

  # --- Execute install plan ---
  printf '%s\n' "$(c_bold 'AITS Installer')"
  printf '  Install dir: %s\n' "$INSTALL_DIR"
  printf '  Bin dir:     %s\n' "$BIN_DIR"
  printf '  AITS home:   %s\n' "$HOME_DIR"
  if [[ -n "$FROM_LOCAL" ]]; then
    printf '  Source:      %s (local)\n' "$FROM_LOCAL"
  else
    printf '  Source:      %s (%s)\n' "$REPO_URL" "$BRANCH"
  fi
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '  Mode:        dry-run\n'
  fi
  printf '\n'

  preflight
  sync_source
  build_all
  install_symlinks
  install_editor_extensions
  init_config
  configure_shells

  printf '\n'
  if [[ "$DRY_RUN" -eq 1 ]]; then
    ok "Dry run complete (no files were modified)."
  else
    ok "AITS installed successfully!"
    printf '\nNext steps:\n'
    printf '  1. Open a new shell (or source your rc file) so %s is on PATH\n' "$BIN_DIR"
    printf '  2. Start host daemons:  aits-up   (check with: aits-status)\n'
    printf '  3. Build base image:    make -C %s image-base\n' "$(sh_quote "$INSTALL_DIR")"
    printf '  4. Launch an env:       aits up demo web\n'
  fi
}

main "$@"
