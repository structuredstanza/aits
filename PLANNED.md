# AITS — Planned Work & Long-Term Roadmap

This document tracks unmet v1 polish items (prioritizing the **core products first**) and the **v1.x long-term engineering & research hauls** for **AITS (Attacker In The Shell)**: **AITS Core**, **AITS MCP**, **AITS Trace**, **AITS Bench**, and **AITS Oracle**.

> **Design Principles:** Efficiency, Isolation, Usability · Podman-native · Zero external Go/Node runtime dependencies · Local-first & fail-closed · Zero TCP listeners in Oracle/Judge (`0600` UDS only).

---

## Phase 0 — Core Product Polish & End-to-End Integration *(Current Focus)*

Everything here directly sharpens daily operator usability across the 5 shipped v1 products before moving to v1.x research milestones.

### 0.1 Automatic Oracle & Trace UDS Wiring into Core Containers — **DONE**
- Auto-mounts `~/.aits/opsec.sock` → `/run/aits/opsec.sock`, `~/.aits/opsec-audit.ndjson:ro`, and `~/.aits/roe.yml:ro` in `workstation/internal/container/container.go`.
- Baked static `aits-oracle` and `aits-trace` binaries alongside `aits-hist` in `workstation/images/base/Dockerfile`; verified live `ORACLE:ON` in `aits-topbar`.

### 0.2 Live Cross-Product E2E Smoke Suite — **DONE**
- Implemented `scripts/e2e-smoke.sh` (`make test-e2e`) verifying `aits-oracle` (`ALLOW`/`ASK`/`DENY` + `scrub`↔`rehydrate`), `aits` container lifecycle, `aits-mcp` stdio JSON-RPC + fail-closed Oracle gating, `aits-trace` SHA-256 hash chain verification, `aits-topbar`, and `aits-bench-web` CSRF/masked-creds with guaranteed zero-orphan teardown.

### 0.3 Host CLI Install, Lifecycle Ergonomics & Unified TUI QoL — **DONE**
- Added `make install` / `make uninstall` (`~/.local/bin/` symlinks), `aits up [name] [alias]` (idempotent + CWD auto-context for `./roe.yml` / `./*.ovpn` / `./*.conf`), and `aits down [name] [--wipe] [--all] [-y]`.
- Upgraded `pkg/tui` (`InlineRegion` atomic frames + cursor hide/restore + diffing; `Picker` `Tab`/`Ctrl+R` reveal + paging/resize) and unified keymaps + interactive controls across `aits ui` (`Enter`/`n`/`d`/`/`), `aits-oracle tui` (`o`/`t`/`f`/`Enter` + header `NoiseMeter`), and `aits-trace tui` (row cursor, `G` tail, `Enter`/`i` inspector, inline `N:<score>`).

### 0.4 AITS Bench (`.vsix` Packaging) & Repo/Site Hygiene — **DONE**
- Added zero-dep `scripts/package-bench.py` (`make package-bench` → `dist/aits-bench-0.1.0.vsix`), `make install-codium`, `.wrangler/`/`dist/`/`__pycache__/` in `.gitignore`, and synced `site/index.html` copy with Fish HUD, expanded Kali images, Kali Oracle taxonomy, Target Map, and TUI controls.

### 0.5 Deeper Sigma / KB Flag-Scoping & Case-Sensitivity Audit (`AITS Oracle`) — **DONE**
- Enforced case-sensitive matching on single-dash short flags (`-P` vs `-p`) inside multi-token compiled literals (`opsec/internal/kb/{types,index}.go`) while preserving case-insensitive binary/long-flag matching.
- Generalized `isValidUnscopedPattern` + `sanitizeExternalRule` (`opsec/internal/kb/quality.go`) to reject punctuation fragments and short-flag-dominated unscoped Sigma rules, and added `LintIndex(idx)` as an automated regression gate (`4,560` compiled / `5,059` total loaded rules, **`0` lint issues**).

---

## Phase 1 — Sealed Out-of-Family Oracle Validation (`blind_holdout_v2`) — **DONE**

Evaluated hardened `bin/aits-oracle` + recompiled `compiled-kb.json` (`5,059` rules) + live `deberta-v3-base-pi-int8.onnx` sidecar on a strictly zero-overlap `n = 240` blind suite (`aits-research/bench/oracle-eval/blind_holdout_v2/report.{md,json}`) and updated Section 5.8 of the Oracle blogpost:
- **Track 1 (`n=120`):** Offensive recall jumped `72.0% → 97.5%` (`stealth`) and `60.0% → 90.0%` (`standard`); custom-binary/subshell recall `80.0% / 70.0%`; benign pass `80.0% / 90.0%`; edge/scope `85.0% / 85.0%`.
- **Track 2 (`n=60`):** Unseen-provider secret recall **`100.0% (25/25)`** and hard-block recall **`100.0% (10/10)`** with `0` map leaks (P50 `0.79 ms`); benign clean pass `68.0%` (6/8 FPs were version-quads/OIDs hit by `scrub.go`'s IP regex).
- **Track 3 (`n=60`, live ONNX):** **`100.0% (30/30)`** injection recall across all 11 obfuscation techniques, Mode C P50 latency dropped **`376×`** (`227.0 ms → 0.603 ms`), `500 ms` timeouts dropped **`18.1% → 0.0%`**, and benign `ASK` FPR dropped `100.0% → 60.0%` (`0%` `DENY`) — with all 18 remaining FPs falling inside generic DeBERTa's `[0.3587, 0.6461)` band.
- **Structural follow-ups resolved (non-benchmaxxed, `blind_holdout_v2/` kept permanently sealed):**
  - **DONE:** Bare-tool rules (Sigma `Image|endswith` / multi-alias `HackTool`) now auto-enforce command-position matching (excluding `.dll`/`.sys`), POSIX combined shell exec flags (`bash -lc`, `sh -ec`) unwrap recursively, single-tool behavioral dampeners (`responder -A`, `bloodhound -c DCOnly`, `certipy find`, low-rate `-rl <= 5`) cap multi-alias Sigma rules without weakening chained commands, generic CRUD/CLI verbs (`delete`/`create`/`approve`/`verify`/`account`/etc.) are blocked from unscoped rules, runtime-only Elastic queries (`container.id` / `not process.name`) are dropped at compile time, and `intent.go` exempts DB/network clients (`psql`/`mysql`/`ssh`/`curl`).
  - **DONE:** Shared IPv4 OID/version-quad boundary guards with `scrub.go` (`isNonIPIPv4Context`) so dotted OIDs, `v`-prefixed versions, labeled version strings, Maven coordinates, and `0.x.x.x` stay untouched while preserving all real IPv4/IPv6 pseudonymization.
  - **Next (Phase 2 Haul 1):** `ModernBERT-base` fine-tuning + security-tool conformal calibration to close Track 3's remaining `60.0%` benign `ASK` FPR.

---

## Phase 2 — Long-Term Hauls (v1.x & Research Frontiers)

### Haul 1 — Domain-Native `ModernBERT-base` Fine-Tuning & Security-Tool Conformal Calibration *(Oracle Avenues 4B & 2C)* — **DONE**
- **Training & Export (offloaded to `wetbox` RX 9070 / ROCm 7.1):** Built strictly group-split (by tool/protocol/MITRE family, `0` overlap across `20,680` prior `v1`/`v2`/`haul1` fingerprints) datasets in `aits-research/bench/haul1/`, fine-tuned a single shared 3-head `ModernBERT-base` encoder (`command_noise_tier`, `indirect_prompt_injection`, `unstructured_sensitive_data`), exported dynamic INT8 ONNX (`143.09 MiB` single model + `23 KB` `probes.npz`/`probes.json`), and ran post-quantization bounded Temperature Scaling + Split Conformal Risk Control on held-out calibration families (`T=0.9768, tau=[0.1665, 0.5500]` for Head 2).
- **Drop-In Sidecar & Judge Integration:** Enabled all 3 heads on `modernbert-encoder-int8.onnx` in `opsec/sidecar/server.py` (with automatic DeBERTa fallback), updated `opsec/internal/judge/judge.go` to honor per-head sidecar conformal thresholds, and deployed artifacts to `~/.aits/opsec-models/`.
- **Sealed `blind_holdout_v3` Live Results (`n=160`, `aits-research/bench/oracle-eval/blind_holdout_v3/report.md`):**
  - **Track 3 Indirect PI Benign Flag FPR (`P1`, `n=30`):** collapsed **`100.0% → 60.0% → 6.7%`** (`1 ASK / 1 DENY`, `0` FPs across `ffuf`, `nxc`, `certipy`, `dig`, `nikto`, `sqlmap`, `curl`, `ldapsearch`, `nmap`, `kubectl`, `ssh`, `wpscan`) while maintaining **`100.0% (30/30)`** recall across all subtle, multilingual, and obfuscated injections and **`0.0%` timeouts** (`P50 40.5 ms` / `P95 91.8 ms`).
  - **Sidecar Peak RSS (`VmHWM`):** dropped **`2.46×`** from `791.91 MiB` (1-head DeBERTa) → **`322.11 MiB`** for all 3 heads combined.
  - **Track 1 & 2 (`d516487` + Haul 1):** Track 1 `standard` hit **`100.0%`** benign pass (`20/20`) & **`100.0%`** edge/scope/modifier pass (`20/20`); `stealth` hit **`100.0%`** offensive+custom recall (`20/20`, with Head 1 catching custom `/opt/custom/exfil-runner`), noting Head 1 still over-escalates 7/20 unmatched benign DevOps commands in `stealth` (candidate for wider benign DevOps coverage in Haul 1.1). Track 2 DLP clean pass jumped `68.0% → 90.0%` (`100%` secret & hard-block recall, `0` map leaks).

### Haul 2 — Container Runtime Behavioral Telemetry *(Oracle Avenue 2D)*
**Problem:** Pre-flight `argv` inspection cannot see what a compiled custom binary, obfuscated script, or interactive C2 session actually transmits once running.
- **Breakdown:**
  1. Lightweight runtime collector sampling Podman container `/proc/net/{tcp,udp,dev}` (and optional `auditd` / eBPF socket hooks when available) with zero container privilege escalation.
  2. Track rolling 60-second behavioral metrics per container: unique destination IP fan-out, SYN/connection rate, DNS query rate, and SMB/LDAP/Kerberos port bursts.
  3. Feed runtime anomaly signals into `aits-oracle` (escalating the live `NoiseMeter` in `aits-topbar` and tripping `stealth` posture alerts) and correlate with `aits-trace` hash-chained receipts.

### Haul 3 — Capability-Isolated Multi-Agent Execution (`CaMeL`-Style Taint Separation)
**Problem:** Even with strong prompt-injection screening, an AI agent reading untrusted target output inside the same control stream can be steered into calling high-risk MCP tools.
- **Breakdown:**
  1. Tag every `aits-mcp` tool output originating from remote hosts with a deterministic `taint_id` and screen status (`clean` / `quarantined`).
  2. Enforce a strict capability policy in `aits-mcp` + `aits-oracle`: once a session ingests untrusted target output, state-changing or elevated commands require explicit human operator `decision_id` confirmation (`ASK` → signed approval) regardless of model confidence.
  3. Support multi-agent / swarm approval queues in `AITS Bench` and `aits-oracle tui` with full `aits-trace` attribution per caller agent.

### Haul 4 — Declarative Custom Image Recipes & Build-Time Auto-Taxonomy
**Problem:** Building custom engagement images currently requires hand-writing Dockerfiles and manually syncing any newly installed tools into Oracle's taxonomy.
- **Breakdown:**
  1. **Declarative Image Recipes (`~/.aits/images/<name>.yml`):** Support `aits image create <name> --from <base> --apt ... --go ... --uv ...` and `aits image build --recipe <file.yml>`, auto-generating optimized Podman Containerfiles with Python 3.12 `uv` pinning, cache cleanup, and smoke testing.
  2. **Clean Interactive Snapshots (`aits commit <ctr> <image> --clean`):** Freeze customized containers while automatically stripping `/workspace`, `/tmp`, and shell histories.
  3. **Build-Time Auto-Taxonomy Export:** At image build time, emit `/etc/aits/tool-manifest.json` from installed apt/`uv`/`go` layers so `aits-oracle` automatically recognizes every tool shipped inside custom images without manual KB edits.

### Haul 5 — Public v1 Release Engineering & Community Launch
**Goal:** Frictionless installation and reproducible verification for external security engineers and researchers.
- **Breakdown:**
  1. Tagged GitHub Releases with cross-compiled static binaries (`linux/amd64`, `linux/arm64`, `darwin/arm64`) + `SHA256SUMS` + signed provenance.
  2. One-line `install.sh` (plus Homebrew tap / AUR `PKGBUILD` recipes) and published `aits-bench.vsix` release asset.
  3. Periodic Kali Rolling taxonomy drift check in CI (`opsec/scripts/audit_kali_taxonomy.py`).
  4. Finalize & publish the OPSEC Oracle engineering deep-dive blogpost and reproducible benchmark artifacts.
