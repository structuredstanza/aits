# AITS Trace (`aits-trace`)

**AITS Trace** is Product 3 of the **AITS (Attacker In The Shell)** suite. It provides tamper-evident, structured NDJSON auditing and automated evidence collection for interactive offensive security engagements—built for **SOC deconfliction**, **enterprise compliance**, and **zero operator friction**.

- **Efficiency:** Sub-10ms Go binary with zero external dependencies; fork-free nanosecond timing in `zsh`.
- **Isolation:** Host-mirrored group-readable logs (`log_group_gid`) allow host SIEM forwarders to ingest telemetry without root privileges or container exec access; artifacts live strictly on disk (never stuffed inline into SIEM streams).
- **Usability:** Non-invasive `fish`, `zsh`, and `bash` hooks baked into `aits/base` that preserve exit codes, emit zero stdout/stderr noise, and never interfere with interactive TUIs (`vim`, `tmux`, `fzf`, `rlwrap`, `msfconsole`), plus an inline `aits-trace tui` live-tail & event inspector.

---

## Architecture

```mermaid
flowchart LR
    Shell["Interactive Shell (config.fish / sentinel.zsh / sentinel.bash)"] --> Collector["aits-trace record"]
    Collector --> NDJSON["/var/log/aits/sentinel/logs.json (NDJSON)"]
    Collector --> Trigger["Trigger-Action Engine (default-triggers.yml)"]
    Trigger --> Artifacts["/var/log/aits/sentinel/artifacts/{artifact_id}/"]

    NDJSON -. "Bind Mount (0640 / log_group_gid)" .-> HostLogs["~/.aits/sentinel/{container}/logs.json"]
    Artifacts -. "Bind Mount (0750)" .-> HostArt["~/.aits/sentinel/{container}/artifacts/"]

    HostLogs --> Agent["Host SIEM Forwarder (Vector / Filebeat / Splunk UF / Wazuh)"]
    Agent --> SIEM["Enterprise SIEM"]
```

1. **Shell Instrumentation:** Built-in Fish (`fish_preexec`/`fish_postexec` in `config.fish`, toggleable via `aits-trace-toggle`), `/etc/aits/sentinel.zsh` (`preexec`/`precmd`), or `/etc/aits/sentinel.bash` (`DEBUG`/`PROMPT_COMMAND`) captures the raw command, alias-expanded command, nanosecond timestamps, and exact exit status `$?`.
2. **Atomic NDJSON Logging:** `aits-trace record` acquires an `flock` lock, extracts and optionally redacts referenced environment variables, links the SHA-256 hash chain (`prev_event_hash` -> `event_hash`), and appends a single newline-delimited JSON event.
3. **Trigger-Action Artifact Engine:** Matching rules execute under a strict per-rule timeout (`timeout_ms`, default 1500ms) to snapshot files, capture redacted environment dumps, or run read-only diagnostics into `artifacts/{artifact_id}/` with a `manifest.json`.
4. **Host-Mirrored SIEM Streaming:** Because `/var/log/aits/sentinel/` is bind-mounted from `~/.aits/sentinel/{container}/` with `0750`/`0640` permissions and optional `log_group_gid`, host-side SIEM agents tail `logs.json` directly without root access.

---

## Quickstart

### Build & Install

```bash
# Permanent suite install (includes aits-trace + shell integration)
curl -fsSL https://exploit.computer/install.sh | bash

# Or build from a local clone
make build-trace      # Builds ./bin/aits-trace (zero external Go deps)
make install          # Installs aits, aits-hist, aih, aits-mcp, aits-trace, aits-oracle, and aits-bench-web into ~/.local/bin
```

### Initialize a Host-Mirrored Directory

```bash
# Create host directory with 0750 permissions (and optional SIEM group GID)
aits-trace init-dir --path ~/.aits/sentinel/client-acme --group-gid 999
```

### Validate Trigger-Action Profiles

```bash
aits-trace triggers validate --file sentinel/profiles/default-triggers.yml
aits-trace triggers ls --file sentinel/profiles/default-triggers.yml
```

### Query & Verify Audit Logs

```bash
# Verify NDJSON schema, event_id uniqueness, and SHA-256 hash-chain integrity
aits-trace verify --log-file ~/.aits/sentinel/client-acme/logs.json

# Query events by substring/regex, exit code, or artifact presence
aits-trace query --log-file ~/.aits/sentinel/client-acme/logs.json --filter "getTGT"
aits-trace query --log-file ~/.aits/sentinel/client-acme/logs.json --exit-code 0 --artifacts-only --json

# Live inline tail, search, and event inspector (G: tail, /: filter, Enter/i: inspect)
aits-trace tui --log-file ~/.aits/sentinel/client-acme/logs.json
```

---

## NDJSON Event Schema

Every completed interactive command writes one atomic NDJSON line:

```json
{
  "event_id": "9f2c8b14-4d7e-4c9a-8a3f-12e5b8c7d901",
  "timestamp_start": "2026-12-09T23:05:10.114203000Z",
  "timestamp_end": "2026-12-09T23:05:11.402819000Z",
  "duration_ms": 1288,
  "container_name": "aits-client-acme",
  "image_tag": "aits/ad:latest",
  "operator_host_user": "operator",
  "shell_type": "zsh",
  "session_id": "4e1b0a72-8c53-4a91-b2f0-991a2c3d4e5f",
  "pid": 142,
  "cwd": "/workspace/ad",
  "raw_command": "impacket-getTGT $DOMAIN/$USER:$PASSWORD -dc-ip $DC_IP",
  "resolved_command": "impacket-getTGT acme.local/jdoe:[REDACTED] -dc-ip 10.10.10.10",
  "referenced_env_vars": {
    "DOMAIN": "acme.local",
    "USER": "jdoe",
    "PASSWORD": "[REDACTED]",
    "DC_IP": "10.10.10.10"
  },
  "exit_code": 0,
  "artifact_id": "art-7c3f1a90-2b4d-4e8a-91c2-0a1b2c3d4e5f",
  "prev_event_hash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  "event_hash": "4a8f19c0d7e2b3a4f5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8"
}
```

| Field | Type | Description |
| --- | --- | --- |
| `event_id` | string (UUIDv4) | Globally unique identifier for idempotent SIEM deduplication across forwarder restarts. |
| `timestamp_start` / `timestamp_end` | string (RFC3339Nano UTC) | Command start and completion timestamps. |
| `duration_ms` | int64 | Elapsed wall-clock execution time in milliseconds. |
| `container_name` / `image_tag` | string | AITS Core container name and image tag. |
| `operator_host_user` | string | Operator username attribution. |
| `shell_type` / `session_id` / `pid` / `cwd` | string / int | Shell (`fish`/`zsh`/`bash`), persistent session UUID, shell PID, and working directory. |
| `raw_command` | string | Exact command line typed by the operator. |
| `resolved_command` | string | Post-alias and referenced env-var expanded command (redacted when `--redact` is enabled). |
| `referenced_env_vars` | map[string]string | Environment variables referenced in `raw_command`; sensitive keys (`PASSWORD`, `PASS`, `NT_HASH`, `HASH`, `TOKEN`, `SECRET`, `API_KEY`, `PRIVATE_KEY`) are masked to `[REDACTED]` by default. |
| `exit_code` | int | Process exit status (`$?`). |
| `artifact_id` | string (optional) | Join key linking to disk-backed evidence in `artifacts/{artifact_id}/manifest.json`. |
| `prev_event_hash` / `event_hash` | string (hex SHA-256) | Cryptographic hash chain linking each event to the preceding record. |
| `opsec_decision_id` / `opsec_noise_score` / `opsec_context_hash` | string / int (optional) | OPSEC Oracle correlation fields populated from `AITS_OPSEC_*` env vars or flags. |
| `agent_id` | string (optional) | Calling AI agent identifier (`--agent-id` / `AITS_AGENT_ID`), filterable via `aits-trace query --agent-id` and displayed in `aits-trace tui`. |

---

## Host-Mirrored SIEM Ingestion (`log_group_gid`)

To avoid granting SIEM agents root privileges or Docker socket access:

1. Create a dedicated log reader group on the host (e.g., `aits-logs`, GID `999`) and add your SIEM forwarder service user (`vector`, `filebeat`, `splunk`, or `wazuh`) to it.
2. Initialize each container's AITS Trace host directory with `aits-trace init-dir --path ~/.aits/sentinel/<container> --group-gid 999`. Directories are created with mode `0750` and `logs.json` with mode `0640`.
3. Deploy one of the ready-to-use forwarder configs in `sentinel/siem/`:
   - **Vector:** [vector.toml](../siem/vector.toml) — parses NDJSON via VRL, deduplicates on `event_id`, preserves `artifact_id`, and ships to Splunk HEC (or any Vector sink).
   - **Elastic Filebeat:** [filebeat.yml](../siem/filebeat.yml) — uses `filestream` + `ndjson` parser, maps `event_id` to `@metadata._id` for idempotent Elasticsearch indexing, and tags events with `has_artifact`.
   - **Splunk Universal Forwarder:** [splunk-inputs.conf](../siem/splunk-inputs.conf) — monitors `/home/*/.aits/sentinel/*/logs.json` with companion `props.conf` JSON extraction and `dedup event_id`.
   - **Wazuh Agent:** [wazuh-localfile.xml](../siem/wazuh-localfile.xml) — native `<log_format>json</log_format>` ingestion into Wazuh Indexer.

---

## Trigger-Action Profile Format

Trigger-Action rules are declared in YAML (see [default-triggers.yml](../profiles/default-triggers.yml)):

```yaml
rules:
  - name: kerberos-ticket-capture
    description: Snapshot active Kerberos credential cache ($KRB5CCNAME) and ticket listing
    command_regex: "(getTGT|getST|certipy|kinit|impacket|nxc|netexec)"
    binaries:
      - getTGT.py
      - impacket-getTGT
      - certipy
      - kinit
      - nxc
      - netexec
    timeout_ms: 1500
    snapshot_files:
      - "$KRB5CCNAME"
    env_dump: false
    run_command: "klist"
```

### Built-in Rules

| Rule | Matches | Collected Disk Artifacts (`artifacts/{artifact_id}/`) |
| --- | --- | --- |
| `kerberos-ticket-capture` | `getTGT`, `getST`, `certipy`, `kinit`, `impacket`, `nxc`, `netexec` | Copies `$KRB5CCNAME` into `files/` and saves `klist` output to `cmd_kerberos-ticket-capture.txt`. |
| `vpn-network-change` | `openvpn`, `wg`, `wg-quick`, `ip route` | Copies `/etc/hosts` into `files/` and saves `ip -br addr` output to `cmd_vpn-network-change.txt`. |
| `credential-access` | `secretsdump`, `lsassy`, `bloodyAD`, `aits-hist`, `aih` | Writes redacted environment snapshot to `env.json`. |

Every artifact bundle includes a `manifest.json` recording matched rule names, UTC timestamp, and collected file paths. If any trigger fails or exceeds `timeout_ms`, `aits-trace record` degrades cleanly without hanging or printing to the operator's terminal.

---

## Tamper-Evident Hash-Chain Verification

When `--hash-chain` is enabled (the default in both hooks), each NDJSON event computes a SHA-256 `event_hash` covering its canonical fields and `prev_event_hash`. Run `aits-trace verify` at any point during or after an engagement:

```bash
aits-trace verify --log-file ~/.aits/sentinel/client-acme/logs.json
```

`verify` checks:
- Every line parses as valid NDJSON.
- All `event_id` values are unique (no duplicate injections).
- Every `prev_event_hash` matches the preceding line's `event_hash` and every recomputed `event_hash` matches (detecting line edits, deletions, or reordering).

---

## AITS Core Integration

`workstation/images/base/Dockerfile` bakes the static `aits-trace` binary plus `/etc/aits/sentinel.zsh`, `/etc/aits/sentinel.bash`, and `/etc/aits/default-triggers.yml` directly into every AITS image:
- **Fish (default container shell):** Built-in `fish_preexec`/`fish_postexec` hooks in `/etc/aits/config.fish` activate when `AITS_SENTINEL=1` (or toggle interactively with `aits-trace-toggle`).
- **Zsh:** `/etc/aits/zshrc` automatically sources `/etc/aits/sentinel.zsh` whenever `AITS_SENTINEL=1`.
- **Bash:** Source `/etc/aits/sentinel.bash` manually or from `~/.bashrc`.

### Hook Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `AITS_SENTINEL` | `0` | Set to `1` in container environment to enable automatic sourcing in `zshrc`. |
| `AITS_SENTINEL_LOG` | `/var/log/aits/sentinel/logs.json` | Target NDJSON log path inside the container. |
| `AITS_SENTINEL_ARTIFACTS` | `/var/log/aits/sentinel/artifacts` | Disk-backed artifact directory inside the container. |
| `AITS_SENTINEL_TRIGGERS` | `/etc/aits/default-triggers.yml` (if readable) | Path to Trigger-Action YAML profile. |
| `AITS_SENTINEL_HASH_CHAIN` | `1` | Set to `0` to disable SHA-256 hash chaining. |
| `AITS_SENTINEL_REDACT` | `1` | Set to `0` to disable sensitive env-var redaction. |
| `AITS_SENTINEL_BIN` | `aits-trace` | Override path to the `aits-trace` binary. |

### Manual Activation (Bash or Standalone Zsh)

```bash
# Zsh
source /path/to/aits/sentinel/hooks/sentinel.zsh

# Bash
source /path/to/aits/sentinel/hooks/sentinel.bash
```
