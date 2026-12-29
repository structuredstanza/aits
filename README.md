# AITS — Attacker In The Shell

**AITS** is a modular, container-native offensive security workstation suite built around three core values:

- **Efficiency:** Zero-dependency static Go binaries (`aits`, `aits-hist`, `aits-mcp`, `aits-trace`, `aits-oracle`), fast cached container spin-up, sub-10ms shell audit hooks, token-aware tool output parsers, and clean layered images.
- **Isolation:** Per-engagement workspaces, isolated container-namespace VPN tunnels (OpenVPN & WireGuard), dependency-isolated Python (`uv tool`) and Go toolchains, and zero host pollution outside `~/.aits`.
- **Usability:** High-ergonomics `fish` (default) + `zsh` + `tmux` `aits-topbar` HUD with live Oracle noise meter & runtime alerts, automatic live-shell target exports via `aih`, inline `pkg/tui` watch views (`aits ui`, `aits-trace tui`, `aits-oracle tui`), declarative secret-free YAML profiles, native GUI forwarding, and on-demand XFCE/noVNC desktop mode.

## Suite Products & Components

| Product / Component | Status | Path | Description |
| --- | --- | --- | --- |
| **Product 1: AITS Core** (`aits`, `aits-hist` / `aih`) | **Available** | `workstation/` | Container lifecycle (`aits up`/`down`/`ui`), layered Kali images (`base`, `web`, `ad`, `osint`, `full`), Fish/Zsh + `tmux` `aits-topbar` HUD, YAML profiles, isolated VPN, GUI/noVNC desktop, session logging, and per-workspace credential/host manager. |
| **Product 2: AITS MCP** (`aits-mcp`) | **Available** | `mcp/` | Zero-dependency Model Context Protocol (JSON-RPC 2.0) server (`stdio` + Streamable HTTP) bridging Claude Desktop, Cursor, Windsurf, and custom agents to isolated AITS containers with live `~/.aits/opsec.sock` auto-detection, guardrails, async jobs, token-aware parsers (`nmap`, `ffuf`, `nuclei`, `netexec`), and declarative YAML workflows. |
| **Product 3: AITS Trace** (`aits-trace`) | **Available** | `sentinel/` | Structured NDJSON interactive command auditing (`fish`, `zsh`, and `bash` hooks baked into `/etc/aits/`), `aits-trace tui` live watch/inspector, SHA-256 tamper-evident hash chaining, OPSEC receipt correlation, configurable secret redaction, host-mirrored SIEM forwarder templates (`Vector`, `Filebeat`, `Splunk UF`, `Wazuh`), and a disk-backed Trigger-Action artifact engine. |
| **Product 4: AITS Bench** (`aits-bench`) | **Available** | `studio/` | Zero-dependency VS Code / VSCodium / Cursor / Windsurf `.vsix` extension + standalone local web UI (`aits-bench-web`) backed by `aits-mcp` and `aits-oracle` — parallel Rooms & Sessions, Cloud + local (`Ollama`/`LM Studio`) LLM routing with live model probing & `SecretStorage`, Target Environment Map, Kill-Chain tracker, `/oracle` controls, and offline Atlas knowledge base. |
| **Product 5: AITS Oracle** (`aits-oracle`) | **Available** | `opsec/` | Zero-dependency fail-closed Rules of Engagement (`roe.yml`) policy engine, VPN kill-switch, offline MITRE ATT&CK / Sigma / Kali detection-awareness KB (~4,945 compiled rules), local `0600` UDS daemon, rootless container runtime behavioral telemetry (`/v1/telemetry`), 3-head ModernBERT INT8 ONNX Tier-2 judge sidecar, SARIF linter, interactive `aits-oracle tui`, SHA-256 hash-chained receipts, and reversible Cloud LLM scrubber/pseudonymizer. |

## Quickstart

### 1. Install the CLI Tools

```bash
# Permanent install (~/.local/share/aits + ~/.local/bin + Bash/Zsh/Fish PATH & aliases)
curl -fsSL https://exploit.computer/install.sh | bash
# GitHub mirror:
curl -fsSL https://raw.githubusercontent.com/structuredstanza/aits/main/install.sh | bash
# System-wide (/opt/aits + /usr/local/bin), editor extensions, or clean uninstall:
curl -fsSL https://exploit.computer/install.sh | bash -s -- --codium --vscode
curl -fsSL https://exploit.computer/install.sh | sudo bash -s -- --system
curl -fsSL https://exploit.computer/install.sh | bash -s -- --uninstall   # Preserves ~/.aits data
```

The permanent installer sets up `$AITS_INSTALL_DIR` (`~/.local/share/aits` or `/opt/aits`), symlinks all 7 commands (`aits`, `aits-hist`, `aih`, `aits-mcp`, `aits-trace`, `aits-oracle`, `aits-bench-web`), initializes `~/.aits/config.yml`, and installs idempotent shell aliases (`aits-up`, `aits-down`, `aits-status`) across Bash, Zsh, and Fish.

**Packages & Releases:** Prebuilt static archives (`linux/amd64`, `linux/arm64`, `darwin/arm64` + `SHA256SUMS` + `aits-bench-*.vsix`) are published on GitHub Releases, alongside Homebrew ([`packaging/homebrew/aits.rb`](packaging/homebrew/aits.rb)) and Arch AUR ([`packaging/aur/PKGBUILD`](packaging/aur/PKGBUILD)).

Or build manually from a local clone:

```bash
git clone https://github.com/structuredstanza/aits.git && cd aits
make build
make install   # Installs aits, aits-hist, aih, aits-mcp, aits-trace, aits-oracle, and aits-bench-web into ~/.local/bin
make up        # Starts the host stack: sidecar (optional), aits-oracle, aits-mcp (:8787), aits-bench-web (:8788)
make status    # Live health check across all host daemons (use `make down` to stop)
```

### 2. Initialize Global Config & Build an Image

```bash
aits config init
make image-base
make image-ad   # or image-web, image-osint, image-full
```

### 3. Launch an Isolated Engagement Container

```bash
# Fast idempotent workflow: create/start/attach (auto-detects ./roe.yml & single .ovpn/.conf)
aits up client-acme ad

# Ephemeral disposable box (auto-removed on exit)
aits up web --rm

# Explicit start with isolated VPN tunnel and session logging
aits start client-acme --image aits/ad:latest --vpn ~/vpns/acme.ovpn --log

# Attach to the container shell or open the live container TUI
aits exec client-acme
aits ui
```

### 4. Track Credentials & Targets Inside the Container

```zsh
aih add hosts --ip 10.10.10.10 -n dc01.acme.local -r dc
aih add creds -u jdoe -p 'Winter2026!' -d acme.local
aih set hosts   # Interactive selector -> exports $IP, $TARGET, $HOSTNAME, $DC_IP
aih set creds   # Interactive selector -> exports $USER, $PASSWORD, $NT_HASH, $DOMAIN
```

### 5. Connect an AI Client via AITS MCP

```bash
# Run over stdio (Claude Desktop, Cursor, Windsurf) locked to a specific engagement container
aits-mcp --allow-containers aits-client-acme --max-concurrency 5

# Or run over Streamable HTTP with Bearer authentication
aits-mcp --transport http --listen 127.0.0.1:8787 --auth-token "$AITS_MCP_TOKEN"
```

### 6. Audit & Verify Engagement Telemetry with AITS Trace

```bash
# Initialize least-privilege host-mirrored Trace directory
aits-trace init-dir --path ~/.aits/sentinel/client-acme

# Verify SHA-256 hash-chain integrity across an engagement log
aits-trace verify --log-file ~/.aits/sentinel/client-acme/logs.json

# Query events with collected Trigger-Action artifacts or watch live
aits-trace query --log-file ~/.aits/sentinel/client-acme/logs.json --artifacts-only
aits-trace tui --log-file ~/.aits/sentinel/client-acme/logs.json
```

### 7. Launch AITS Bench (VSCodium / VS Code `.vsix` or Standalone Web)

```bash
# Package .vsix or install directly into VSCodium (~/.vscode-oss/extensions)
make package-bench
make install-codium

# Or launch the standalone local web UI (also started by `make up`)
aits-bench-web --host 127.0.0.1 --port 8788 --workspace "$(pwd)"

# Run AITS Bench syntax checks and unit tests
make lint-studio
make test-studio
```

### 8. Enforce Rules of Engagement, Runtime Telemetry & Scrubbing with AITS Oracle

```bash
# Generate and validate an authoritative engagement roe.yml
aits-oracle init-roe --out roe.yml --name client-acme
aits-oracle validate-roe --file opsec/kb/example-roe.yml

# Evaluate a command against RoE scope, VPN kill-switch, and offline OPSEC KB
aits-oracle evaluate --roe opsec/kb/example-roe.yml --command "nmap -sS -T2 10.10.20.14"

# Inspect running daemon status, container runtime behavioral telemetry, or live audit TUI
aits-oracle status
aits-oracle telemetry
aits-oracle tui

# Search the offline MITRE ATT&CK / Sigma / Kali detection-awareness KB
aits-oracle kb search T1046
```

## Repository Layout

```text
.
├── Makefile
├── PLANNED.md
├── .github/workflows/     # CI image builds (workstation-images.yml) & Cloudflare Pages site deploy
├── pkg/tui/               # Shared zero-dependency inline TUI primitives (tables, pickers, meters)
├── scripts/               # Host daemon manager (aits-daemons.sh), E2E smoke suite, .vsix packager
├── site/                  # Static Cloudflare Pages product site (exploit.computer)
├── workstation/
│   ├── go.mod
│   ├── cmd/
│   │   ├── aits/          # AITS Core CLI entrypoint
│   │   └── aits-hist/     # Credential & host manager entrypoint
│   ├── internal/          # Core Go packages (stdlib + pkg/tui)
│   ├── images/
│   │   ├── base/          # Base Dockerfile, entrypoint.sh, config.fish, zshrc, aits-topbar, tmux.conf
│   │   ├── web/           # Web application testing profile
│   │   ├── ad/            # Active Directory & internal network profile
│   │   ├── osint/         # Reconnaissance & OSINT profile
│   │   ├── full/          # Combined superset profile
│   │   └── scripts/       # resources-sync.sh & smoke-test.sh
│   └── docs/
│       └── core.md        # Full AITS Core User Guide
├── mcp/
│   ├── go.mod
│   ├── cmd/aits-mcp/      # AITS MCP server entrypoint (stdio & Streamable HTTP)
│   ├── internal/          # Protocol, guardrails, exec pool, parsers, workflow engine (stdlib only)
│   ├── workflows/         # Built-in YAML workflows (web_recon, subdomain_enum, smb_enum, ad_bloodhound_collect)
│   └── docs/
│       └── mcp.md         # AITS MCP User Guide & Client Configs
├── sentinel/
│   ├── go.mod
│   ├── cmd/aits-trace/    # AITS Trace CLI (tui, record, verify, query, triggers, init-dir)
│   ├── internal/          # NDJSON event engine, hash-chain verifier, Trigger-Action engine
│   ├── hooks/             # Interactive zsh & bash hooks (baked into /etc/aits/; fish built into config.fish)
│   ├── profiles/          # Built-in Trigger-Action YAML profile (default-triggers.yml)
│   ├── siem/              # Host-side SIEM configs (vector.toml, filebeat.yml, splunk-inputs.conf, wazuh-localfile.xml)
│   └── docs/
│       └── trace.md       # AITS Trace User Guide & SIEM Integration
├── studio/
│   ├── package.json       # AITS Bench VS Code / VSCodium / Cursor / Windsurf extension manifest (zero deps)
│   ├── bin/               # Standalone local web server (aits-bench-web.js)
│   ├── src/               # Extension host, BenchCore, Webview CSP, MCP/Oracle bridges, Target Map, Atlas
│   ├── media/             # Minimal precision Cockpit stylesheet, Webview script, and Activity Bar icon
│   ├── atlas/             # Curated offline Markdown offensive knowledge base
│   ├── test/              # Built-in node:test unit tests
│   └── docs/
│       └── bench.md       # AITS Bench User Guide
└── opsec/
    ├── go.mod
    ├── cmd/aits-oracle/   # AITS Oracle CLI, UDS daemon (0600), telemetry CLI, and live TUI
    ├── internal/          # RoE parser, VPN kill-switch, evaluator, telemetry collector, scrubber, KB & compiler
    ├── kb/                # Curated tool profiles, SigmaHQ-format core rules, and example-roe.yml
    ├── sidecar/           # Pure ONNX INT8 Tier-2 UDS judge sidecar (3-head ModernBERT-base)
    ├── scripts/           # sync-kb-sources.sh & Kali Rolling taxonomy coverage auditor
    └── docs/
        └── oracle.md      # AITS Oracle User Guide
```

## Documentation

- **[AITS Core User Guide](workstation/docs/core.md)** — Architecture, CLI reference, YAML profiles, VPN/GUI/desktop setup, session logging, and image building.
- **[AITS MCP User Guide](mcp/docs/mcp.md)** — Claude Desktop/Cursor/Windsurf JSON configs, CLI flags, security/OpSec guardrails, tool reference, parsers, and custom YAML workflow schema.
- **[AITS Trace User Guide](sentinel/docs/trace.md)** — Shell instrumentation hooks, NDJSON schema, SHA-256 hash-chain verification, Trigger-Action artifact profiles, and host-side SIEM forwarder setup.
- **[AITS Bench User Guide](studio/docs/bench.md)** — VS Code/VSCodium/Cursor/Windsurf installation, parallel Rooms & Sessions, Cloud vs. Local Ollama OpSec, guardrails, Kill-Chain tracker, and offline Atlas search.
- **[AITS Oracle User Guide](opsec/docs/oracle.md)** — Fail-closed `roe.yml` policy enforcement, VPN kill-switch, offline MITRE ATT&CK / Sigma knowledge base & compiler, local `0600` UDS daemon, and reversible Cloud LLM scrubbing.
- **[AITS Oracle Engineering Deep-Dive](opsec/docs/deep-dive.md)** — Full architecture postmortem, 7,265-rule KB compiler, Conformal Risk Control, Hauls 1–4 runtime telemetry / `CaMeL` taint separation / build-time auto-taxonomy, blind holdout benchmarks, and reproducible verification commands.

Source repository: [github.com/structuredstanza/aits](https://github.com/structuredstanza/aits) · Showcase: [exploit.computer](https://exploit.computer)
