# AITS — Planned Work & Long-Term Roadmap

This document tracks unmet v1 polish items (prioritizing the **core products first**) and the **v1.x long-term engineering & research hauls** for **AITS (Attacker In The Shell)**: **AITS Core**, **AITS MCP**, **AITS Trace**, **AITS Bench**, and **AITS Oracle**.

> **Design Principles:** Efficiency, Isolation, Usability · Podman-native · Zero external Go/Node runtime dependencies · Local-first & fail-closed · Zero TCP listeners in Oracle/Judge (`0600` UDS only).

---

## Phase 0 — Core Product Polish & End-to-End Integration *(Current Focus)*

Everything here directly sharpens daily operator usability across the 5 shipped v1 products before moving to v1.x research milestones.

### 0.1 Automatic Oracle & Trace UDS Wiring into Core Containers
**Goal:** When `aits-oracle serve` is running on the host (or started per-engagement), every `aits start` container should automatically see live Oracle telemetry in `aits-topbar` and `/oracle` without manual bind-mount flags.
- **Breakdown:**
  - Auto-bind `~/.aits/opsec.sock` → `/run/aits/opsec.sock` (when present) and `~/.aits/opsec-audit.jsonl` (read-only) inside `workstation/internal/container/container.go`.
  - Auto-detect `./roe.yml` (or `~/.aits/roe.yml`) and mount read-only at `/workspace/roe.yml` if not already present so `aits-topbar` renders live `ORACLE:ON [posture] <NoiseMeter> b:<N>/12m` and `RoE:<NhMm>` immediately.
  - Copy `aits-oracle` and `aits-trace` static binaries into `workstation/images/base/Dockerfile` alongside `aits-hist` so `/oracle`, `aits-oracle`, and `aits-trace` work natively inside containers as well as on the host.
- **Done when:** Launching `aits start full --rm` with host `aits-oracle serve` running renders live `ORACLE:ON`, noise meter updates on commands, `RoE:` countdown, and `● REC` chain count in `aits-topbar` with zero extra flags.

### 0.2 Live Cross-Product E2E Smoke Suite
**Goal:** One reproducible integration script verifying all 5 products wired together against a live Podman `aits/full:latest` container.
- **Breakdown:**
  - Start host `aits-oracle serve` (UDS `0600`) with a test `roe.yml`.
  - Launch an ephemeral `aits/full:latest` container via `aits start full --rm` / `--detach`.
  - Verify `aits-mcp --opsec-socket` gates commands fail-closed (`ALLOW` quiet scan, `ASK`/`DENY` loud/out-of-scope, `scrub`↔`rehydrate`).
  - Verify `aits-trace` records `opsec_decision_id`, `opsec_noise_score`, and `opsec_context_hash` in a valid SHA-256 hash chain (`aits-trace verify`).
  - Verify `aits-topbar --left --plain` and `--right --plain` show live `ORACLE:ON`, `● REC`, `TGT:`, `MCP:ON`, and egress traffic.
  - Verify ephemeral teardown leaves zero orphan containers or temp workspaces.

### 0.3 Host CLI Install & Operator Lifecycle Ergonomics (`AITS Core`)
**Goal:** Zero-friction global CLI usage and faster daily container spin-up/teardown.
- **Breakdown:**
  - Add `make install` / `make uninstall` (symlinking or copying `bin/{aits,aits-hist,aits-mcp,aits-trace,aits-oracle}` into `~/.local/bin`) so operators run `aits` from any directory.
  - Add shorthand lifecycle verbs:
    - `aits up [name] [alias]` — idempotent create/start/attach (reuses `ResolveImageAlias` + `EnsureImage`).
    - `aits down [name] [--wipe] [--all]` — single-command stop + remove (preserving workspace by default; `--wipe` deletes managed workspace with `[y/N]` prompt).
  - Add interactive `[n]` (new container via inline image picker) and `[x]` (stop / remove / remove+wipe confirm) keys inside `aits ui`.
  - Add optional CWD engagement auto-context: running `aits up` inside an engagement directory with `./roe.yml` or `./*.ovpn`/`*.conf` auto-names the box after the folder, mounts `.` as `/workspace`, and offers VPN/RoE wiring.

### 0.4 AITS Bench (`.vsix` Packaging) & Repo/Site Hygiene
**Goal:** Clean editor installation and clean repo/showcase alignment.
- **Breakdown:**
  - Add `make package-bench` to package `studio/` into a distributable `aits-bench-0.1.0.vsix` and verify installation in VS Code / VSCodium / Cursor.
  - Add `.wrangler/` to `.gitignore`.
  - Confirm `exploit.computer` custom domain routing to Cloudflare Pages (`aits-site.pages.dev`) and sync site feature copy with the Fish HUD, expanded Kali images, and Kali Oracle taxonomy.

### 0.5 Deeper Sigma / KB Flag-Scoping & Case-Sensitivity Audit (`AITS Oracle`)
**Goal:** Eliminate residual cross-tool false positives in compiled Sigma/KB patterns beyond the surgical short-flag port-pair filter (`-P 22`/`-P 443`).
- **Breakdown:**
  - Audit all compiled Sigma rules with unscoped 1–2 token CLI flag patterns (e.g., `-P`, `-p`, `-L`, `-R`, `-u`) that currently match case-insensitively across unrelated binaries.
  - Preserve case sensitivity on single-dash short flags during pattern matching (distinguishing `plink -P 443` from `nmap -p 443`) and enforce tool/binary scoping whenever a Sigma rule originates from a tool-specific detection (e.g., PuTTY/Plink, WinRM, PowerShell).
  - Add a KB lint gate in `opsec/internal/kb/` rejecting any newly compiled unscoped short-flag pattern without a paired binary or protocol token.

---

## Phase 1 — Sealed Out-of-Family Oracle Validation (`blind_holdout_v2`)

**Goal:** Measure true post-hardening generalization of **AITS Oracle** without contaminating the original sealed `faca7e3` holdout (`blind_holdout/`).
- **Breakdown:**
  - Synthesize a brand-new `n >= 220` blind evaluation suite split strictly by **unseen tool family**, **unseen HTTP/APM vendor header family**, **unseen secret provider**, and **obfuscation family**:
    - Track 1 (`n=120` commands): unseen DevOps/SRE commands (including common-word Kali binaries in argument position, archives, JSONPath, SNMP OIDs), unseen Kali & non-Kali tools, renamed custom binaries (testing Avenue 2A intent heuristics), and behavioral flag modifiers.
    - Track 2 (`n=60` outputs): novel APM/CDN headers, bare digests, benign Base64 JSON, colon-hex fingerprints, dotted quads, plus unseen secret providers, `-u`/`-U` CLI creds, and generic credential-dump clusters.
    - Track 3 (`n=60` real security CLI outputs through live ONNX sidecar): measure Avenue 4A's exact impact on Track 3's `100%` benign `ASK` rate, obfuscated `P3` recall (ZWSP/homoglyph/HTML-entity/Base64), and `500 ms` timeout rate.
  - Report in-family, blind out-of-family, and worst-stratum numbers side by side and update Section 5.7 of the Oracle blogpost.

---

## Phase 2 — Long-Term Hauls (v1.x & Research Frontiers)

### Haul 1 — Domain-Native `ModernBERT-base` Fine-Tuning & Security-Tool Conformal Calibration *(Oracle Avenues 4B & 2C)*
**Problem:** Generic prompt-injection classifiers (`DeBERTa-v3-base-PI`) calibrated on `BIPIA`/`InjecAgent` suffer severe OOD shift on structured security CLI outputs (`100%` benign `ASK`, `0.6035` ROC-AUC, `0%` Tier-2 `DENY` due to `T=8.12` logit compression).
- **Breakdown:**
  1. **Dataset Construction (Group-Split by Tool Family):** Curate real/synthetic clean security tool outputs (`nmap`, `curl`, `ffuf`, `nxc`, `ldapsearch`, `certipy`, `dig`, `sqlmap`, `nikto`) as hard negatives + subtle social-engineering, multilingual, and protocol-embedded indirect prompt injections as positives, strictly holding out 30% of tool families for validation.
  2. **Multi-Head Training (`ModernBERT-base` INT8 ONNX `<200 MiB`):**
     - Head 1 (`command_noise`): 3-class (`quiet` / `moderate` / `loud`) trained with GroupKFold across tool families for zero-shot scoring of brand-new tools.
     - Head 2 (`indirect_prompt_injection`): trained on Avenue 4A extracted free-text slots + security tool outputs.
     - Head 3 (`unstructured_sensitive_data`): secondary semantic DLP verifier for unstructured credential/PII leaks.
  3. **Security-Tool Conformal Calibration:** Fit bounded Temperature Scaling / Isotonic Calibration + Split Conformal Risk Control exclusively on a held-out security-tool calibration split so calibrated risk scores span `[0, 1]` cleanly and Tier-2 emits real `ALLOW` / `ASK` / `DENY` decisions.
  4. **Drop-In Deployment:** Export INT8 ONNX straight into `opsec/sidecar/` with zero changes to Go UDS transport or `aits-oracle`.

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
