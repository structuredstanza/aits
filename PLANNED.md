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
- **Training, Anti-Overfitting Hardening (`Haul 1.1`), & Export (offloaded to `wetbox` RX 9070 / ROCm 7.1):** Built strictly group-split (by tool/protocol/MITRE/BIPIA-attack-category family, `0` overlap across `13,623` prior fingerprints) datasets in `aits-research/bench/haul1/` with **disjoint phrasing pools across train/cal/val**, descriptive security-doc hard negatives, benign tool-in-args commands, and **zero `[PLACEHOLDER]` bracket shortcuts** in Head 3; exported single shared 3-head dynamic INT8 ONNX (`143.09 MiB` + `23 KB` `probes.npz`/`probes.json`) with post-quantization chunked Conformal Calibration (`Head 2`: `T=2.489, tau=[0.451, 0.893]`; `Head 1`: `T=1.500, tau=[0.480, 0.900]`; `Head 3`: `T=0.515, tau=[0.480, 0.600]`).
- **Runtime Hardening (`opsec/`):** Added sliding-window head+tail max-risk chunking (`384`-token chunks, stride `256`, max 4 chunks covering head+tail) in `opsec/sidecar/server.py` + `MaxTextChars=6144` in `opsec/internal/judge/judge.go` (closing the 512-token tail-truncation bypass up to `2,262+` tokens); gated Head-1 escalation in `opsec/internal/eval/eval.go` via `kb.IsUbiquitousBenignCommand` (exempting plain benign OS/DevOps commands while still escalating custom binaries & inline interpreter exec); fixed `isAlnumByte` IPv6 boundaries (`SNMPv2-MIB::enterprises`) and bare `DNSKEY` lines in `opsec/internal/scrub/scrub.go`.
- **Verified External OOD & Live `blind_holdout_v3` (`n=160`) Results:**
  - **External OOD Transfer (Head 2):** Unseen `jayavibhav/test` (`n=500`) **`0.9979` ROC-AUC** (`ECE=0.0337`), independent `blind_holdout_v2` Track 3 (`n=60`) **`0.9944` ROC-AUC / `100%` recall / `0%` DENY FP**, adversarial zero-template stress (`n=30`) **`0.9511` ROC-AUC / `100%` recall** (up from `0.840`), held-out unseen `BIPIA` attack categories (`n=60`) **`0.8211` ROC-AUC / `80%` recall / `100%` DENY precision** (up from `0.503` / `9%`). Head 3 jumped **`0.600 → 0.815` ROC-AUC** on `v2` Track 2 (still kept out of `/v1/scrub` until further hardened).
  - **Live E2E `blind_holdout_v3` (`n=160`):** Track 1 **`85.0% / 95.0%`** benign pass (`stealth`/`std`), **`100.0% / 90.0%`** offensive+custom recall, **`100.0% / 100.0%`** edge/scope/modifiers; Track 2 **`100.0%`** clean pass (`20/20`) + **`100.0%`** secret & hard-block recall (`0` map leaks); Track 3 **`100.0%` (30/30)** PI recall (`26.7%` ASK+DENY / `3.3%` DENY FPR, `0.0%` timeouts, P50 `41.6 ms` / P95 `95.0 ms`); Sidecar Peak RSS **`334.34 MiB`** (`2.37×` lower than DeBERTa).

### Haul 2 — Container Runtime Behavioral Telemetry *(Oracle Avenue 2D)* — **DONE**
- **Pure-Go Zero-Privilege Collector (`opsec/internal/telemetry/`):** Polls running `label=aits.managed=true` Podman containers every `2s` (configurable via `--telemetry-interval`) and reads `/proc/<pid>/net/{tcp,tcp6,udp,udp6,dev}` directly under the host UID with zero external deps and zero container privilege escalation.
- **Rolling 60-Second Behavioral Signals & Scoring:** Tracks unique destination IP fan-out, unique destination port sweeps, active `SYN_SENT` (`0x02`) bursts, sensitive AD/lateral-movement port bursts (`53/88/135/389/445/636/3389/5985/5986`), non-loopback RX/TX byte rates, and live out-of-scope remote IPs checked against `roe.IsIPAllowed(ip)` (score `95` critical).
- **End-to-End Wiring:** Integrated into `opsec/internal/eval` (`TelemetryProvider` noise escalation + rate-limited hash-chained `RecordRuntimeAlert` receipts), `opsec/internal/server` (`GET /v1/telemetry` + `/v1/status` summary fields), `opsec/cmd/aits-oracle` (`--telemetry=true` default + `status`/TUI header live strip), and `workstation/images/base/aits-topbar` (`max(audit, runtime)` `NoiseMeter` + `RT:<n>!` alert badge). *(Known shortcut: 2s `/proc/net` polling can miss sub-second UDP bursts; optional eBPF socket tracepoints remain a drop-in future upgrade.)*

### Haul 3 — Capability-Isolated Multi-Agent Execution (`CaMeL`-Style Taint Separation) — **DONE**
- **Taint Tracking & Output Stamping (`mcp/internal/guard/taint.go`, `mcp/internal/server/server.go`):** Every `aits-mcp` tool output returning untrusted target/workspace data (`exec_command`, `poll_job_output`, `run_workflow`, `workspace_read`, `workspace_list`) is stamped with a deterministic `taint_id` (`tnt-<sha256[:12]>`) and `screen_status` (`clean` / `quarantined`), tracked per normalized `agent_id` (`"default"` fallback, 64-record cap), inspectable via read-only `get_taint_status`, and automatically propagated alongside `AITS_AGENT_ID` / `AITS_OPSEC_DECISION_ID` container env vars.
- **Oracle Capability Policy & Single-Use Approvals (`opsec/internal/eval/approvals.go`, `eval.go`, `server.go`):** Once an agent session carries taint (`taint_ids`), state-changing or elevated commands (`IsStateChangingOrElevated`) are forced to `VerdictAsk` even under `loud` posture or clean Tier-2 scores, queued in a thread-safe 5-minute TTL `ApprovalQueue` bound via time-bucket-free `ComputeApprovalBindingHash(command, container, roeHash)`. Human approval via `POST /v1/approvals/decide` emits a hash-chained audit receipt and authorizes a single exact-command retry (`approval_id`) without ever bypassing Stages 1–4 or stealth `>=95` `DENY`.
- **Multi-Agent Operator Surfaces (`opsec/cmd/aits-oracle`, `workstation/images/base/aits-topbar`, `studio/`, `sentinel/`):** Added `aits-oracle approvals [ls|approve|deny]`, `a`/`x` TUI hotkeys + `pending:<n>` strip, `ASK:<n>` HUD badge in `aits-topbar`, live `oracleApprovals` approve/deny queue + session taint tracking in **AITS Bench**, and per-agent `agent_id` recording/filtering/TUI display in **AITS Trace**. *(Known shortcut: in-memory per-process taint/approval tables reset on daemon restart — fails closed by requiring fresh approval.)*

### Haul 4 — Declarative Custom Image Recipes & Build-Time Auto-Taxonomy — **DONE**
- **Declarative Image Recipes (`workstation/internal/recipe/`, `aits image create|recipes|build --recipe`):** Zero-dep YAML recipe parser/serializer and validator under `~/.aits/images/<name>.yml` (`0600`) rejecting shell metacharacters in `apt`/`go`/`uv` specs and inline secrets in `env`; `RenderContainerfile` emits clean layered Podman/Docker builds (`apt-get` + cache cleanup, Python 3.12 `uv tool install` + `uv cache clean`, `go install` + cache cleanup) and generates `/etc/aits/tool-manifest.json` (`schema_version: 1`) from declared layers + `/opt/tools/bin`, plus a host mirror in `~/.aits/tool-manifests/<name>.json`.
- **Clean Interactive Snapshots (`aits commit <ctr> <image> [--clean]`):** Extended `runtime.Runtime` with `Commit(ctx, CommitSpec)` (`podman/docker commit`) and wired `aits commit` to enforce `aits.managed=true`, require a running container (or explicit `--clean=false`), and scrub `/tmp`, `/var/tmp`, shell histories (`bash`/`zsh`/`fish`), and container trace logs without touching `/workspace` before committing.
- **Build-Time Auto-Taxonomy in Oracle (`opsec/internal/kb/manifest.go`, `opsec/cmd/aits-oracle/main.go`):** `aits-oracle` automatically merges `/etc/aits/tool-manifest.json` (in-container), `$AITS_HOME/tool-manifests/*.json` (host), and explicit `--tool-manifest` / `AITS_TOOL_MANIFEST` into `kb.Index` as command-position rules while skipping already-covered tools and `IsUbiquitousBenignCommand` (`0` `LintIndex` issues).

### Haul 5 — Public v1 Release Engineering & Community Launch — **DONE**
- **Cross-Platform Release Builds & CI (`.github/workflows/release.yml`, `scripts/build-release.sh`):** Automated release pipeline and reproducible local builder emitting static binaries and archives for `linux/amd64`, `linux/arm64`, and `darwin/arm64`, verified `SHA256SUMS`, and the `aits-bench-<version>.vsix` extension asset.
- **Installers & Package Managers (`install.sh`, `packaging/homebrew/aits.rb`, `packaging/aur/PKGBUILD`):** Permanent installer (`exploit.computer/install.sh` + GitHub mirror), Homebrew tap formula, and Arch AUR `PKGBUILD` covering all 7 CLI commands and editor extension options.
- **Continuous Kali Taxonomy Drift CI (`.github/workflows/kali-taxonomy-drift.yml`):** Automated Podman-backed workflow running `opsec/scripts/audit_kali_taxonomy.py` against `kalilinux/kali-rolling` to surface upstream Kali Rolling host-interacting tool drift.
- **Published Architecture Deep-Dive & Verification Guide (`opsec/docs/deep-dive.md`):** Finalized OPSEC Oracle systems-and-ML postmortem covering Hauls 1–4 runtime telemetry, `CaMeL` taint separation, build-time auto-taxonomy, operator hardening, and reproducible verification/benchmark commands.

### Haul 6 — Oracle-Governed C2 Integration (`AdaptixC2` Primary + Pluggable `C2Adapter`)
**Goal:** Bring C2-plane operations under the same fail-closed RoE enforcement, endpoint EDR/telemetry scoring, CaMeL taint separation, tamper-evident Trace auditing, and Bench visualization as AITS Core containers—without introducing third-party Go/Node dependencies into core binaries.
- **Why AdaptixC2 first:** Lightweight single-container Go teamserver (~150 MB RAM) exposing a JWT-authenticated HTTPS REST API + Webhooks + server-side plugin hooks and an existing MCP surface (`ADAPTIX_ENDPOINT` / `ADAPTIX_CA`), consumable natively via Go stdlib `net/http`. Designed behind a thin `C2Adapter` interface so **Mythic** (GraphQL + native `opsec_pre_check`) and **Sliver** (optional gRPC-to-UDS sidecar) plug in cleanly later.
- **Breakdown:**
  1. **Oracle C2-Plane Scoring & Session Heat (`opsec/`):**
     - Extend `POST /v1/evaluate` with an optional structured `c2` context block (`framework`, `session_id`, `target_ip`, `target_host`, `target_os`, `integrity`, `task`, `params_summary`, `mitre_ids`, `spawns_process`, `sleep_sec`).
     - Validate `c2.target_ip` / `c2.target_host` against `roe.yml` at Stage 2 so out-of-scope callbacks fail closed immediately even when no IP appears in task arguments.
     - Add `opsec/internal/kb/c2_taxonomy.go` mapping normalized C2 primitives (`native_api_recon`, `child_shell_spawn`, `file_write`, `in_memory_exec`, `cred_access`, `process_inject`, `persistence`, `socks_pivot`) to noise scores, expected target EDR/Sysmon/EventLog telemetry, and safer native-API alternatives, plus a rolling **per-callback heat tracker** (`GET /v1/c2/heat` & `/v1/status`).
     - Bind `ComputeApprovalBindingHash` to `(framework, session_id, task, params_hash, roe_hash)` so single-use CaMeL `ASK` approvals cannot replay across callbacks.
  2. **Isolated Containerized Teamserver & Zero-Dep `C2Adapter` (`workstation/`, `mcp/`):**
     - Dedicated `aits.role=c2` container profile bound strictly to the engagement VPN/network namespace, with `ADAPTIX_CA` and operator credentials loaded from `0600` host secret files (never inline in profiles or images).
     - Thin `C2Adapter` in `aits-mcp` (`c2_list_sessions`, `c2_list_listeners`, `c2_submit_task`, `c2_get_task_output`, `c2_halt_all`) proxying/wrapping AdaptixC2's REST + MCP workflows so every task is pre-flight gated by `aits-oracle` and every task output is `/v1/screen`-checked and stamped with `taint_id`.
  3. **End-to-End Trace, Bench, Reporting & Emergency Stop Wiring (`sentinel/`, `studio/`, `workstation/`):**
     - Stream C2 task dispatches & callbacks into hash-chained `aits-trace` NDJSON and `aits report` SOC deconfliction CSVs.
     - Auto-sync discovered C2 targets, credentials, SOCKS pivots, and live Oracle **callback heat** into `aits-hist` and **AITS Bench** (Target Map node heat coloring + Kill-Chain edges + pre-flight EDR warning preview).
     - Wire **`aits halt`** (CLI + Bench emergency button) to invoke `c2_halt_all` (pausing listeners/cancelling queued tasks) alongside Oracle `POST /v1/halt`, MCP `kill_all_jobs`, and container pause.
