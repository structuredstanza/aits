# AITS Oracle (`aits-oracle`) User Guide

**AITS Oracle** is the fail-closed compliance, Rules of Engagement (RoE) enforcement, detection-awareness, and Cloud LLM scrubbing engine for the open-source AITS suite. It is built as a zero-dependency static Go binary (`github.com/aits/opsec`).

## Architecture & Fail-Closed Principles

1. **Authoritative `roe.yml` Enforcement:** Every evaluated command is checked against `in_scope` CIDRs/hosts/domains, `out_of_scope` exclusions, authorized testing `time_window`, and engagement noise `posture` (`stealth <= 40`, `standard <= 75`, `loud <= 100`). Missing or invalid `roe.yml` results in a strict `DENY`.
2. **VPN / Egress Kill-Switch:** When `require_vpn: true` is set, active network commands are denied unless an authorized tunnel interface (`tun0`, `wg0`, etc.) is up.
3. **Offline Detection-Awareness Knowledge Base (`internal/kb`):** Compiled-in descriptive metadata rules score command detectability (0–100) against standard blue-team telemetry (MITRE ATT&CK IDs, Sigma detection levels, and lower-noise authorized assessment alternatives) with zero external network calls required.
4. **Cloud LLM Scrubber & Local Pseudonymization (`internal/scrub`):** Redacts secrets/keys unconditionally (hard-blocking PEM private keys) and pseudonymizes client names, internal domains, and target IPs using a local `0600` mapping file (`.aits-oracle-map.json`) so responses can be rehydrated locally without exposing sensitive client data.
5. **Local-Only Unix Domain Socket (`0600`):** `aits-oracle serve` listens exclusively on a `0600` Unix Domain Socket (`~/.aits/opsec.sock` by default) and emits SHA-256 signed decision receipts.

## Quickstart

### 1. Build & Install

```bash
make build-oracle
make install   # Installs aits, aits-hist, aih, aits-mcp, aits-trace, and aits-oracle
```

### 2. Generate & Validate `roe.yml`

```bash
# Generate a starter policy file (0600 permissions)
aits-oracle init-roe --out roe.yml --name acme-internal-2026

# Validate an existing RoE file
aits-oracle validate-roe --file opsec/kb/example-roe.yml
```

### 3. Run the Local UDS Daemon

```bash
aits-oracle serve \
  --roe ./opsec/kb/example-roe.yml \
  --kb-dir ./opsec/kb \
  --audit-log ~/.aits/opsec-audit.jsonl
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
| `aits-oracle serve` | Run the local-only Unix Domain Socket daemon (`0600`). |
| `aits-oracle evaluate` | Evaluate a command against `roe.yml`, VPN kill-switch, and OPSEC KB. |
| `aits-oracle scrub` | Scrub and pseudonymize text before sending to a Cloud LLM. |
| `aits-oracle rehydrate` | Restore local pseudonymized aliases from `.aits-oracle-map.json`. |
| `aits-oracle validate-roe` | Strictly validate a `roe.yml` engagement policy file. |
| `aits-oracle init-roe` | Generate a starter `roe.yml` policy file with `0600` permissions. |
| `aits-oracle kb search` | Search the offline OPSEC Knowledge Base by keyword or MITRE ATT&CK ID. |
| `aits-oracle status` | Query a running `aits-oracle` UDS daemon for engagement status. |
| `aits-oracle version` | Print `aits-oracle` version information. |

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

Load any directory of `.yml`/`.yaml`/`.json` rules or compiled bundles via `--kb-dir`:

```bash
aits-oracle serve --roe ./roe.yml --kb-dir ./opsec/kb
```

## Testing & Verification

```bash
make vet-opsec
make test-opsec
make lint-scripts
```
