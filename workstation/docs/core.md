# AITS Core User Guide

AITS Core replaces monolithic offensive security VMs with isolated, reproducible, container-based environments managed by a single zero-dependency CLI (`aits`) and companion credential/host manager (`aits-hist` / `aih`).

---

## 1. Architecture

```mermaid
flowchart TD
    User["Operator (Host Shell)"] --> CLI["aits CLI"]
    CLI --> Runtime["Podman (Rootless OCI / Docker-compatible)"]
    CLI --> Config["~/.aits/config.yml"]
    CLI --> Profiles["~/.aits/profiles/<source>/<name>.yml"]

    Runtime --> Container["Engagement Container (base / web / ad / osint / full)"]
    Container --> WS["/workspace ← ~/.aits/workspaces/<name>"]
    Container --> MyRes["/opt/my-resources ← ~/.aits/my-resources"]
    Container --> OffRes["/opt/resources ← ~/.aits/resources (ro)"]
    Container --> Hist["aits-hist / aih (/workspace/.aits-history.json)"]
    Container --> VPN["Isolated Container VPN (OpenVPN / WireGuard)"]
    Container --> GUI["Wayland / X11 Passthrough or XFCE + noVNC"]
```

### Storage & Isolation Model

| Host Path | Container Path | Mode | Purpose |
| --- | --- | --- | --- |
| `~/.aits/workspaces/<name>` (or `--cwd`) | `/workspace` | `rw` | Per-engagement workspace, loot, `.fish_history`, `.zsh_history`, `.aits-history.json`, and `logs/` |
| `~/.aits/my-resources` | `/opt/my-resources` | `rw` | Persistent operator dotfiles (`config.fish`, `zshrc`, `tmux.conf`) and first-boot `setup.sh` |
| `~/.aits/resources` | `/opt/resources` | `ro` | Shared offline binaries, scripts, and wordlists synced via `resources-sync.sh` |
| `~/.aits/opsec.sock` *(if present)* | `/run/aits/opsec.sock` | `rw` | Auto-mounted AITS Oracle UDS for live `aits-topbar` HUD & in-container `aits-oracle` CLI |
| `~/.aits/opsec-audit.ndjson` & `~/.aits/roe.yml` *(if present)* | `/var/log/aits/opsec-audit.ndjson`, `/etc/aits/roe.yml` | `ro` | Read-only audit trail and RoE policy for `aits-topbar` noise meter & window countdown |
| `~/.aits/config.yml` | — | host | Global defaults (container runtime, default image, shell, logging, timezone) |
| `~/.aits/profiles/<source>/<name>.yml` | — | host | Shareable, secret-free declarative container profiles |

---

## 2. Quickstart

### Build & Install

```bash
# Recommended: permanent one-line install (~/.local/share/aits + ~/.local/bin + shell aliases)
curl -fsSL https://exploit.computer/install.sh | bash

# Or build manually from a local clone
make build
make vet
make test
make install
```

### Initialize Configuration & Sync Offline Resources

```bash
aits config init
bash workstation/images/scripts/resources-sync.sh --skip-wordlists
# Omit --skip-wordlists to also sync SecLists into ~/.aits/resources/wordlists/
```

### Build Local Images

```bash
make image-base
make image-web      # Web testing tools
make image-ad       # Active Directory & pivoting tools
make image-osint    # Reconnaissance & OSINT tools
make image-full     # Combined superset

# Optional: build base image with XFCE + TigerVNC + noVNC desktop support
make image-base INSTALL_DESKTOP=true
```

### Run Smoke Tests

```bash
bash workstation/images/scripts/smoke-test.sh localhost/aits/base:latest base
bash workstation/images/scripts/smoke-test.sh localhost/aits/ad:latest ad
make test-e2e   # Full cross-product E2E smoke suite against Podman
```

### Manage Host Daemons

```bash
make up         # Starts sidecar (if models exist), aits-oracle, aits-mcp (:8787), aits-bench-web (:8788)
make status     # Check PIDs & live health probes
make down       # Gracefully stop all daemons & clean stale sockets
```

---

## 3. CLI Reference (`aits`)

### Container Lifecycle

| Command | Description |
| --- | --- |
| `aits up [name] [alias] [flags]` | Idempotent create, start, and attach (auto-detects `./roe.yml` and single `./*.ovpn` or `./*.conf`; supports `--rm` ephemeral `<base>-temp` boxes) |
| `aits down [name] [--wipe] [--all] [-y]` | Stop and remove one or all AITS containers (with optional workspace wipe) |
| `aits start <name> [flags]` | Create (if needed) and start an engagement container (supports `--rm` for ephemeral boxes and `--no-tmux` for raw shell) |
| `aits stop <name>` | Gracefully stop a running container |
| `aits restart <name>` | Restart an engagement container |
| `aits exec <name> [-- <cmd>]` | Attach an interactive Fish/`tmux` HUD shell or execute a command inside `<name>` |
| `aits ui` | Launch the interactive inline container watch TUI (`Enter` attach, `n` new, `d` stop/rm, `/` filter, `r` refresh) |
| `aits rm <name> [--wipe-workspace]` | Remove a container (and optionally delete its host workspace) |
| `aits ls` | List all AITS-managed containers |
| `aits commit <ctr> <image> [--clean]` | Snapshot a managed container into a new image (`--clean=true` scrubs `/tmp`, `/var/tmp`, WG keys, and shell histories without touching `/workspace`) |
| `aits halt [--reason "..."]` / `aits resume` | Emergency stop: locks `aits-oracle` to `DENY` and pauses all running managed containers (`resume` unpauses and unlocks) |
| `aits report <name> [--format md\|csv\|html\|all]` | Export SOC deconfliction CSV and engagement dossier (hosts, masked creds, MITRE ATT&CK rollup, trace chain status) |
| `aits closeout <name> [--archive ...] [--passphrase-env VAR] [--wipe]` | Verify Trace chain, bundle SHA-256 manifest + evidence into `.tar.gz`/AES-256-GCM `.tar.gz.enc`, and zero-wipe sensitive files |
| `aits sync <init\|push\|pull> <name> [--remote ...]` | AES-256-GCM encrypted Git-backed team sync for `.aits-history.json` (zero plaintext in Git, union merge on pull) |
| `aits info [<name> \| --profile <name>]` | Inspect container metadata (workspace, VPN, desktop URL/creds) or a profile |

#### Common `aits start` / `aits up` Flags

- `--image <ref>` — Container image or short alias (`base`, `ad`, `web`, `osint`, `full`)
- `--profile <name>` — Apply a YAML container profile from `~/.aits/profiles/`
- `--vpn <path>` — Mount an OpenVPN (`.ovpn`) or WireGuard (`wg*.conf`) config read-only and start an isolated tunnel inside the container
- `--rm` — Ephemeral container (`<base>-temp`): auto-removes container and workspace on shell exit
- `--no-tmux` — Attach raw shell without the persistent `tmux` `aits-topbar` HUD
- `--gui` — Auto-detect and pass through host Wayland or X11 sockets for native GUI apps
- `--desktop` — Start containerized XFCE + TigerVNC + noVNC with PAM authentication
- `--log` — Record interactive shell sessions to `/workspace/logs/` (`--log-method script|asciinema`, `--log-compress`)
- `--network <mode>` — Container network mode (`bridge`, `host`, or custom lab network such as `goad`)
- `--cwd` — Mount the current working directory as `/workspace` instead of `~/.aits/workspaces/<name>`
- `--mount <src:dst[:ro]>` — Additional bind mounts (repeatable)
- `--device <path>` — Pass through host devices such as USB/SDR/wireless adapters (repeatable)
- `--env <KEY=VAL>` — Extra environment variables (repeatable)
- `--shell <path>` — Override container shell (default `/usr/bin/fish`; `/usr/bin/zsh` also preconfigured)

### Image, Profile & Config Management

```bash
aits image ls
aits image create custom-web --from web --apt nikto --uv impacket --go github.com/projectdiscovery/katana/cmd/katana@latest
aits image recipes
aits image build --recipe custom-web [--dry-run]
aits image pull ghcr.io/structuredstanza/aits-ad:latest
aits image build -f workstation/images/base/Dockerfile -t aits/base:latest workstation
aits image rm aits/base:latest
aits commit my-box aits/my-box:snap --clean

aits profile init internal-ad --source team
aits profile validate team/internal-ad
aits profile show team/internal-ad
aits profile ls

aits config init
aits config show
aits config path
aits version
```

---

## 4. Declarative YAML Container Profiles

Profiles live under `~/.aits/profiles/<source>/<name>.yml`. Every key is optional, allowing teams to version-control engagement templates in Git.

```yaml
# ~/.aits/profiles/team/internal-ad.yml
image: aits/ad:latest
network: bridge
vpn_path: ~/vpns/lab-internal.ovpn
gui: false
desktop: false
shell: /usr/bin/zsh
log: true
log_method: asciinema
timezone: UTC
caps:
  - NET_RAW
env:
  TARGET_SCOPE: internal
mounts:
  - ~/shared-tools:/opt/shared:ro
devices: []
```

> **Security Rule (Zero Inline Secrets):** Profiles are strictly validated by `aits profile validate` and `aits start`. Inline passwords, API tokens, private keys (`-----BEGIN ... PRIVATE KEY-----`), and inline OpenVPN certificates/keys are rejected. Always reference local files via paths (e.g., `vpn_path`).

---

## 5. Isolated VPN Networking

Passing `--vpn <path.ovpn|wg.conf>`:

1. Mounts the VPN config **read-only** inside the container and sets `AITS_VPN_CONFIG`.
2. Grants `CAP_NET_ADMIN` and passes `/dev/net/tun` strictly to that container.
3. `aits-entrypoint.sh` detects OpenVPN vs. WireGuard automatically, brings the tunnel up inside the container's network namespace (never modifying host routing tables), verifies the `tun*` / `wg*` interface receives an IPv4 address, and logs output to `/var/log/aits/vpn.log`.
4. The container `fish`/`zsh` prompt and persistent `tmux` `aits-topbar` HUD automatically display the active VPN IP (`[vpn:10.10.14.5]`), live RX/TX throughput, OPSEC Oracle noise meter + runtime alert badge (`RT:<n>!`), RoE time-window countdown, and Trace recording status.

Inside the container, all Go and `uv` tool binaries live in `/opt/tools/bin` (preserved across interactive Fish/Zsh shells and login `/bin/bash -l` via `/etc/profile.d/aits-path.sh`), alongside static `aits-hist` (`aih`), `aits-oracle`, and `aits-trace` binaries and baked `/etc/aits/sentinel.{zsh,bash}` + `/etc/aits/default-triggers.yml`.

To inspect VPN logs inside the container:

```zsh
vpnlog   # alias for: tail -f /var/log/aits/vpn.log
```

---

## 6. GUI Forwarding & Containerized Desktop Mode

### Native App Forwarding (`--gui`)

`aits start <name> --gui` automatically detects your host display server:
- **Wayland:** Passes `WAYLAND_DISPLAY` and the Wayland socket from `$XDG_RUNTIME_DIR`.
- **X11:** Passes `DISPLAY`, `/tmp/.X11-unix`, and `Xauthority`.

### Containerized Desktop (`--desktop`)

For images built with `INSTALL_DESKTOP=true`:
1. `aits start <name> --desktop` sets `AITS_DESKTOP=1` with a generated per-container PAM password and publishes the noVNC port (default `6080`).
2. `aits-entrypoint.sh` configures PAM auth via `chpasswd`, starts TigerVNC (`Xvnc` bound to localhost with `-SecurityTypes Plain,TLSPlain -PAMService login`), launches `xfce4`, and exposes it over HTTP via `noVNC`/`websockify`.
3. Run `aits info <name>` to view the noVNC URL and credentials.

---

## 7. Session Logging (`--log`)

When a container runs with `AITS_LOG=1` (via `--log` or a profile):
- Every interactive `zsh` session automatically records to `/workspace/logs/<timestamp>_<container>.<log|cast>`.
- Supported methods: `AITS_LOG_METHOD=asciinema` (CLI default, replayable `.cast` recording) or `AITS_LOG_METHOD=script` (plain terminal typescript, also used as the shell fallback when `AITS_LOG_METHOD` is unset or `asciinema` is unavailable).
- Set `AITS_LOG_COMPRESS=1` (or `--log-compress`) to automatically `gzip` recordings when the shell exits.
- Active recording is indicated by a red `[REC]` badge in the shell prompt.

---

## 8. Credential & Host Management (`aits-hist` / `aih`)

`aits-hist` stores engagement credentials and hosts in an atomic, file-locked JSON file (`/workspace/.aits-history.json`, `0600` permissions) so sensitive data stays isolated per workspace.

Inside AITS containers, `aih` is a shell wrapper around `aits-hist` that automatically `eval`s `set` and `unset` output into your live shell.

```zsh
# Add targets and credentials
aih add hosts --ip 10.10.10.5 -n dc01.corp.local -r dc --os "Windows Server 2022"
aih add creds -u administrator -H aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0 -d corp.local

# List entries (passwords masked by default; pass --reveal to show)
aih ls hosts
aih ls creds
aih ls creds --reveal --filter corp

# Select active target/creds interactively (updates $IP, $DC_IP, $USER, $PASSWORD, $NT_HASH, $DOMAIN)
aih set hosts
aih set creds

# Inspect active target variables in your shell
aih env

# Export /etc/hosts entries
aih export hosts --etc-hosts

# Auto-ingest recon output (Nmap XML, gnmap, or NetExec stdout)
nmap -sV -oX - 10.10.20.0/24 | aih import --nmap -
aih import --nxc /workspace/nxc.log

# Track SOCKS/Ligolo pivots & Kerberos ccache + generate proxychains4.conf
aih add pivots --name corp-socks --kind socks5 --listen 127.0.0.1:1080 --target 10.10.20.0/24 --krb5 /workspace/admin.ccache
aih set pivots
aih export pivots --proxychains

# Clear active target variables
aih unset
```

Active `$IP`, `$USER`, and `$DOMAIN` values appear automatically in the `zsh` prompt for immediate visual confirmation before running commands.

---

## 9. Operator Customizations (`/opt/my-resources`)

Files placed in `~/.aits/my-resources` on the host are mounted at `/opt/my-resources` in every container:

- **`/opt/my-resources/setup.sh`**: Executed once on first container boot (tracked via `/var/lib/aits/.setup-done`, logged to `/var/log/aits/setup.log`).
- **`/opt/my-resources/config.fish`**: Sourced automatically at the end of `/etc/aits/config.fish`.
- **`/opt/my-resources/zshrc`**: Sourced automatically at the end of `/etc/aits/zshrc`.
- **`/opt/my-resources/tmux.conf`**: Sourced automatically at the end of `/etc/aits/tmux.conf`.
