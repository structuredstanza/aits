# AITS — Attacker In The Shell

**AITS** is a modular, container-native offensive security workstation suite built around three core values:

- **Efficiency:** Zero-dependency static Go binaries (`aits`, `aits-hist`, `aits-mcp`, `aits-trace`, `aits-oracle`), fast cached container spin-up, sub-10ms shell audit hooks, token-aware tool output parsers, and clean layered images.
- **Isolation:** Per-engagement workspaces, isolated container-namespace VPN tunnels (OpenVPN & WireGuard), dependency-isolated Python (`uv tool`) and Go toolchains, and zero host pollution outside `~/.aits`.
- **Usability:** High-ergonomics `zsh` + `tmux` operator shell, automatic live-shell target exports via `aih`, declarative secret-free YAML profiles, native GUI forwarding, and on-demand XFCE/noVNC desktop mode.

## Suite Products & Components

| Product / Component | Status | Path | Description |
| --- | --- | --- | --- |
| **Product 1: AITS Core** (`aits`, `aits-hist` / `aih`) | **Available** | `workstation/` | Container lifecycle, layered Kali images (`base`, `web`, `ad`, `osint`, `full`), YAML profiles, isolated VPN, GUI/noVNC desktop, session logging, and per-workspace credential/host manager. |
| **Product 2: AITS MCP** (`aits-mcp`) | **Available** | `mcp/` | Zero-dependency Model Context Protocol (JSON-RPC 2.0) server (`stdio` + Streamable HTTP) bridging Claude Desktop, Cursor, Windsurf, and custom agents to isolated AITS containers with guardrails, async jobs, token-aware parsers (`nmap`, `ffuf`, `nuclei`, `netexec`), and declarative YAML workflows. |
| **Product 3: AITS Trace** (`aits-trace`) | **Available** | `sentinel/` | Structured NDJSON interactive command auditing (`zsh` & `bash` hooks), SHA-256 tamper-evident hash chaining, configurable secret redaction, host-mirrored SIEM forwarder templates (`Vector`, `Filebeat`, `Splunk UF`, `Wazuh`), and a disk-backed Trigger-Action artifact engine. |
| **Product 4: AITS Bench** (`aits-studio`) | **Available** | `studio/` | Zero-dependency VS Code / VSCodium / Cursor / Windsurf Integrated Hacking Environment backed by `aits-mcp` — parallel Rooms & Sessions, Cloud + local (`Ollama`/`LM Studio`) LLM routing with OS keychain `SecretStorage`, non-bypassable execution guardrails, Kill-Chain tracker, and offline Atlas knowledge base. |
| **Product 5: AITS Oracle** (`aits-oracle`) | **Available** | `opsec/` | Zero-dependency fail-closed Rules of Engagement (`roe.yml`) policy engine, VPN kill-switch, offline MITRE ATT&CK / Sigma detection-awareness knowledge base, local `0600` Unix Domain Socket daemon, SHA-256 decision receipts, and reversible Cloud LLM scrubber/pseudonymizer. |

## Quickstart

### 1. Build & Install the CLI Tools

```bash
git clone https://github.com/structuredstanza/aits.git && cd aits
make build
make install   # Installs aits, aits-hist, aih, aits-mcp, aits-trace, and aits-oracle into ~/.local/bin
```

### 2. Initialize Global Config & Build an Image

```bash
aits config init
make image-base
make image-ad   # or image-web, image-osint, image-full
```

### 3. Launch an Isolated Engagement Container

```bash
# Start an AD engagement with an isolated VPN tunnel and session logging
aits start client-acme --image aits/ad:latest --vpn ~/vpns/acme.ovpn --log

# Attach to the container shell
aits exec client-acme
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
aits-mcp --transport http --http-addr 127.0.0.1:8787 --auth-token "$AITS_MCP_TOKEN"
```

### 6. Audit & Verify Engagement Telemetry with AITS Trace

```bash
# Initialize least-privilege host-mirrored Trace directory
aits-trace init-dir --path ~/.aits/sentinel/client-acme

# Verify SHA-256 hash-chain integrity across an engagement log
aits-trace verify --log-file ~/.aits/sentinel/client-acme/logs.json

# Query events with collected Trigger-Action artifacts
aits-trace query --log-file ~/.aits/sentinel/client-acme/logs.json --artifacts-only
```

### 7. Launch AITS Bench in VS Code, VSCodium, Cursor, or Windsurf

```bash
# Load the zero-dependency AITS Bench extension directly
code --extensionDevelopmentPath="$(pwd)/studio"

# Run AITS Bench syntax checks and unit tests
make lint-studio
make test-studio
```

### 8. Enforce Rules of Engagement & Scrub Cloud LLM Payloads with AITS Oracle

```bash
# Generate and validate an authoritative engagement roe.yml
aits-oracle init-roe --out roe.yml --name client-acme
aits-oracle validate-roe --file opsec/kb/example-roe.yml

# Evaluate a command against RoE scope, VPN kill-switch, and offline OPSEC KB
aits-oracle evaluate --roe opsec/kb/example-roe.yml --command "nmap -sS -T2 10.10.20.14"

# Search the offline MITRE ATT&CK / Sigma detection-awareness KB
aits-oracle kb search T1046
```

## Repository Layout

```text
.
├── Makefile
├── .github/workflows/workstation-images.yml
├── workstation/
│   ├── go.mod
│   ├── cmd/
│   │   ├── aits/          # AITS Core CLI entrypoint
│   │   └── aits-hist/     # Credential & host manager entrypoint
│   ├── internal/          # Core Go packages (stdlib only)
│   ├── images/
│   │   ├── base/          # Base Dockerfile, entrypoint.sh, zshrc, tmux.conf
│   │   ├── web/           # Web application testing profile
│   │   ├── ad/            # Active Directory & internal network profile
│   │   ├── osint/         # Reconnaissance & OSINT profile
│   │   ├── full/          # Combined superset profile
│   │   └── scripts/       # resources-sync.sh & smoke-test.sh
│   └── docs/
│       └── workstation.md # Full AITS Core User Guide
├── mcp/
│   ├── go.mod
│   ├── cmd/aits-mcp/      # AITS MCP server entrypoint (stdio & Streamable HTTP)
│   ├── internal/          # Protocol, guardrails, exec pool, parsers, workflow engine (stdlib only)
│   ├── workflows/         # Built-in YAML workflows (web_recon, subdomain_enum, smb_enum, ad_bloodhound_collect)
│   └── docs/
│       └── mcp.md         # AITS MCP User Guide & Client Configs
└── sentinel/
    ├── go.mod
    ├── cmd/aits-sentinel/ # AITS Trace (aits-trace) CLI (record, verify, query, triggers, init-dir)
    ├── internal/          # NDJSON event engine, hash-chain verifier, Trigger-Action engine (stdlib only)
    ├── hooks/             # Interactive zsh (preexec/precmd) and bash (DEBUG/PROMPT_COMMAND) hooks
    ├── profiles/          # Built-in Trigger-Action YAML profile (default-triggers.yml)
    ├── siem/              # Host-side SIEM configs (vector.toml, filebeat.yml, splunk-inputs.conf, wazuh-localfile.xml)
    └── docs/
        └── sentinel.md    # AITS Trace User Guide & SIEM Integration
└── studio/
    ├── package.json       # AITS Bench VS Code / VSCodium / Cursor / Windsurf extension manifest (zero deps)
    ├── src/               # Extension host, Webview CSP, MCP bridge, LLM router, guardrails, store, personas, Atlas
    ├── media/             # Minimal precision Cockpit stylesheet, Webview script, and Activity Bar icon
    ├── atlas/             # Curated offline Markdown offensive knowledge base
    ├── test/              # Built-in node:test unit tests (engine + extension)
    └── docs/
        └── studio.md      # AITS Bench User Guide
└── opsec/
    ├── go.mod
    ├── cmd/aits-opsec/    # AITS Oracle (aits-oracle) CLI & local-only UDS daemon (0600)
    ├── internal/          # RoE parser, VPN kill-switch, evaluator, scrubber, offline KB & compiler (stdlib only)
    ├── kb/                # Curated tool profiles, SigmaHQ-format core rules, and example-roe.yml
    ├── scripts/           # sync-kb-sources.sh for optional MITRE STIX / SigmaHQ offline sync
    └── docs/
        └── opsec.md       # AITS Oracle User Guide
```

## Documentation

- **[AITS Core User Guide](workstation/docs/workstation.md)** — Architecture, CLI reference, YAML profiles, VPN/GUI/desktop setup, session logging, and image building.
- **[AITS MCP User Guide](mcp/docs/mcp.md)** — Claude Desktop/Cursor/Windsurf JSON configs, CLI flags, security/OpSec guardrails, tool reference, parsers, and custom YAML workflow schema.
- **[AITS Trace User Guide](sentinel/docs/sentinel.md)** — Shell instrumentation hooks, NDJSON schema, SHA-256 hash-chain verification, Trigger-Action artifact profiles, and host-side SIEM forwarder setup.
- **[AITS Bench User Guide](studio/docs/studio.md)** — VS Code/VSCodium/Cursor/Windsurf installation, parallel Rooms & Sessions, Cloud vs. Local Ollama OpSec, guardrails, Kill-Chain tracker, and offline Atlas search.
- **[AITS Oracle User Guide](opsec/docs/opsec.md)** — Fail-closed `roe.yml` policy enforcement, VPN kill-switch, offline MITRE ATT&CK / Sigma knowledge base & compiler, local `0600` UDS daemon, and reversible Cloud LLM scrubbing.

Source repository: [github.com/structuredstanza/aits](https://github.com/structuredstanza/aits) · Showcase: [exploit.computer](https://exploit.computer)
