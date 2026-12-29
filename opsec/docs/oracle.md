# AITS Oracle (`aits-oracle`) User Guide

**AITS Oracle** is the fail-closed compliance, Rules of Engagement (RoE) enforcement, detection-awareness, and Cloud LLM scrubbing engine for the open-source AITS suite. It is built as a zero-dependency static Go binary (`github.com/aits/opsec`).

## Architecture & Fail-Closed Principles

1. **Authoritative `roe.yml` Enforcement:** Every evaluated command is checked against `in_scope` CIDRs/hosts/domains, `out_of_scope` exclusions, authorized testing `time_window`, and engagement noise `posture` (`stealth <= 40`, `standard <= 75`, `loud <= 100`). Missing or invalid `roe.yml` results in a strict `DENY`.
2. **VPN / Egress Kill-Switch:** When `require_vpn: true` is set, active network commands are denied unless an authorized tunnel interface (`tun0`, `wg0`, etc.) is up.
3. **Offline Detection-Awareness Knowledge Base (`internal/kb`):** Compiled-in rules plus optional compiled external bundles (`~4,945` total rules across SigmaHQ, Atomic Red Team, Elastic, LOLBAS, GTFOBins, WADComs, HijackLibs, and `100%` of Kali Rolling's 185 host-interacting tools via a `540`-entry taxonomy) score command detectability (0–100) with recursive POSIX subshell unwrapping, case-sensitive short-flag matching, and zero external network calls.
4. **Rootless Container Runtime Behavioral Telemetry (`internal/telemetry`):** Polls running `label=aits.managed=true` Podman containers every `2s` (`--telemetry=true` default) by reading `/proc/<pid>/net/{tcp,tcp6,udp,udp6,dev}` under the host UID with zero privilege escalation. Tracks rolling 60-second remote IP fan-out, port sweeps, `SYN_SENT` bursts, sensitive AD/lateral ports (`53/88/135/389/445/636/3389/5985/5986`), RX/TX rates, and live out-of-scope remote IPs (`score=95` critical), escalating live noise and emitting rate-limited hash-chained receipts.
5. **Cloud LLM Scrubber & Local Pseudonymization (`internal/scrub`):** 222 Gitleaks + 126 Presidio RE2 patterns redact secrets/keys unconditionally (hard-blocking PEM private keys) and pseudonymize client names, internal domains, and target IPs (with OID/version-quad and IPv6 boundary guards) using a local `0600` mapping file (`.aits-oracle-map.json`).
6. **Optional Pure-ONNX INT8 Tier-2 Judge Sidecar (`opsec/sidecar`):** A single shared 3-head `ModernBERT-base` INT8 ONNX model (`143 MiB`, `~327 MiB` RSS) over a `0600` UDS (`~/.aits/opsec-judge.sock`) with sliding-window head+tail chunking and post-quantization Conformal Risk Control (`ALLOW` / `ASK` / `DENY`) for `command_noise_tier`, `indirect_prompt_injection`, and `unstructured_sensitive_data`.
7. **Local-Only Unix Domain Socket (`0600`):** `aits-oracle serve` listens exclusively on a `0600` Unix Domain Socket (`~/.aits/opsec.sock` by default) and writes `Flock`-synchronized, 64 KiB tail-seeded SHA-256 hash-chained decision receipts.

## Quickstart

### 1. Build & Install

```bash
# Permanent suite install (includes aits-oracle + shell aliases)
curl -fsSL https://exploit.computer/install.sh | bash

# Or build from a local clone
make build-oracle
make install   # Installs aits, aits-hist, aih, aits-mcp, aits-trace, aits-oracle, and aits-bench-web
```

### 2. Generate & Validate `roe.yml`

```bash
# Generate a starter policy file (0600 permissions)
aits-oracle init-roe --out roe.yml --name acme-internal-2026

# Validate an existing RoE file
aits-oracle validate-roe --file opsec/kb/example-roe.yml
```

### 3. Run the Local UDS Daemon (or `make up`)

```bash
# Recommended: start the full host stack (sidecar + oracle + mcp + bench)
make up && make status

# Or run aits-oracle serve directly
aits-oracle serve \
  --roe ./opsec/kb/example-roe.yml \
  --kb-dir ~/.aits/opsec-kb/compiled-kb.json \
  --audit-log ~/.aits/opsec-audit.ndjson \
  --judge-socket ~/.aits/opsec-judge.sock \
  --judge-enabled \
  --telemetry
```

### 4. Evaluate Commands & Query the Offline KB

```bash
# Direct CLI evaluation (exit codes: 0=ALLOW, 2=ASK, 1=DENY)
aits-oracle evaluate --roe ./opsec/kb/example-roe.yml --command "nmap -sS -T2 10.10.20.14"

# Search built-in or custom KB rules by keyword or MITRE ATT&CK ID
aits-oracle kb search T1046
aits-oracle kb search --kb-dir ./opsec/kb psexec
```

### 5. Scrub & Rehydrate Cloud LLM Payloads

```bash
# Pseudonymize targets/domains and redact secrets before sending to a Cloud LLM
aits-oracle scrub --roe ./opsec/kb/example-roe.yml --input "Host 10.10.20.14 (dc01.acme.local) for Acme Corp"

# Restore pseudonymized host/domain aliases locally (secrets are never restored)
aits-oracle rehydrate --input "Review findings on HOST_01 (DOMAIN_01)"
```

## CLI Reference

| Subcommand | Description |
| --- | --- |
| `aits-oracle serve` | Run the local-only Unix Domain Socket daemon (`0600`) with optional `--judge-enabled` and `--telemetry`. |
| `aits-oracle evaluate` | Evaluate a command against `roe.yml`, VPN kill-switch, OPSEC KB, runtime telemetry, and Tier-2 judge. |
| `aits-oracle lint` | Statically lint shell scripts and YAML workflows (`--format sarif\|json\|text`). |
| `aits-oracle scrub` | Scrub and pseudonymize text before sending to a Cloud LLM. |
| `aits-oracle rehydrate` | Restore local pseudonymized aliases from `.aits-oracle-map.json`. |
| `aits-oracle validate-roe` | Strictly validate a `roe.yml` engagement policy file. |
| `aits-oracle init-roe` | Generate a starter `roe.yml` policy file with `0600` permissions. |
| `aits-oracle kb search` | Search the offline OPSEC Knowledge Base by keyword or MITRE ATT&CK ID. |
| `aits-oracle status` | Query a running `aits-oracle` UDS daemon for engagement, KB, judge, pending approvals, and runtime telemetry summary. |
| `aits-oracle telemetry` | Display live per-container runtime network behavioral telemetry (`GET /v1/telemetry`). |
| `aits-oracle approvals` | List, approve, or deny queued taint/operator approval requests (`ls`, `approve <decision_id>`, `deny <decision_id>`). |
| `aits-oracle session` | Toggle live daemon settings (`on \| off \| status \| tier2 on\|off`). |
| `aits-oracle halt` / `resume` | Emergency global `DENY` lock (`POST /v1/halt`) blocking all evaluations regardless of posture or approvals until resumed. |
| `aits-oracle tui` | Launch inline live audit-log & status TUI (`o`: oracle, `t`: judge, `f`: verdict filter, `/`: search, `Enter`: inspect, `p`: pending approvals, `a`/`x`: approve/deny). |
| `aits-oracle version` | Print `aits-oracle` version information. |

### UDS HTTP/JSON Endpoints (`~/.aits/opsec.sock`, `0600`)

- `POST /v1/evaluate` — Pre-flight command policy, scope, VPN, KB, runtime telemetry, CaMeL taint-capability gating (`agent_id`, `taint_ids`, `approval_id`), and Tier-2 evaluation
- `GET /v1/approvals` / `POST /v1/approvals/decide` — Inspect pending/decided approval queue and issue single-use, hash-bound operator approvals or denials
- `POST /v1/screen` — Untrusted tool-output screening (`indirect_prompt_injection` / `unstructured_sensitive_data`)
- `POST /v1/scrub` / `POST /v1/rehydrate` — Cloud LLM redaction & reversible local pseudonymization
- `GET|POST /v1/kb/search` — Offline detection-awareness KB search
- `GET /v1/status` — Daemon health, RoE posture, O(1) KB rule count, judge telemetry, and runtime summary
- `GET /v1/telemetry` — Per-container rolling 60s behavioral socket & byte-rate snapshot
- `POST /v1/config` — Runtime toggle for `oracle_enabled` and `judge_enabled` (host UDS only)
- `POST /v1/halt` — Emergency global `DENY` lock/resume (host UDS only)
- **Restricted Container UDS (`~/.aits/opsec-container.sock`, `0600`):** Served alongside `opsec.sock` and auto-mounted into AITS Core containers. Allows read/evaluate routes while returning `403 Forbidden` on `/v1/config`, `/v1/rehydrate`, `/v1/approvals/decide`, and `/v1/halt`.
- **Pre-Flight DNS-to-CIDR Scope Resolution (`resolve_dns: true` / `--resolve-dns`):** Optional RoE setting resolving in-scope domains before `ALLOW` to catch out-of-scope IP or CDN spillover.

## Offline Knowledge Base & Compiler

`aits-oracle` ships with compiled-in rules (`kb.DefaultIndex()`) and curated YAML sources in `opsec/kb/`:

- `opsec/kb/tool-profiles.yml` — Tool and flag noise profiles for standard authorized assessment tools (`nmap`, `masscan`, `impacket-*`, `netexec`/`nxc`, `certipy`, `bloodhound-python`, `ffuf`, `nuclei`, `sqlmap`, `ligolo-ng`, `chisel`).
- `opsec/kb/sigma-core.yml` — Curated SigmaHQ-format YAML detection awareness rules.
- `opsec/kb/example-roe.yml` — Reference `roe.yml` engagement policy file.

### Syncing Optional Upstream Sources

To pull MITRE ATT&CK Enterprise STIX JSON and SigmaHQ YAML rules for offline bundle compilation (`kb.CompileBundle`):

```bash
# Preview actions without downloading
./opsec/scripts/sync-kb-sources.sh --dry-run

# Sync into opsec/kb/sources
./opsec/scripts/sync-kb-sources.sh --dest ./opsec/kb/sources
```

Load any directory of `.yml`/`.yaml`/`.json` rules or compiled bundles via `--kb-dir`. Custom image tool manifests (`/etc/aits/tool-manifest.json` inside containers and `~/.aits/tool-manifests/*.json` on the host, or `--tool-manifest <path>` / `AITS_TOOL_MANIFEST`) are merged automatically as command-position rules without overwriting existing KB/taxonomy entries:

```bash
aits-oracle serve --roe ./roe.yml --kb-dir ./opsec/kb --tool-manifest ~/.aits/tool-manifests/custom-web.json
```

## Testing & Verification

```bash
make vet-opsec
make test-opsec
make lint-scripts
```
