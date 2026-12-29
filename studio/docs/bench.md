# AITS Bench — Integrated Hacking Environment

**AITS Bench** (`aits-bench`) is the zero-dependency VS Code / VSCodium / Cursor / Windsurf extension (`.vsix`) and standalone local web cockpit (`aits-bench-web`) backed by `aits-mcp` and `aits-oracle`.

Built around AITS core values:

- **Efficiency:** Pure Node.js CommonJS with zero runtime npm dependencies, sub-50ms extension activation, and lightweight Webview DOM rendering.
- **Isolation:** Commands execute inside isolated AITS Core containers over `aits-mcp` (`stdio` JSON-RPC 2.0) with fail-closed AITS Oracle (`~/.aits/opsec.sock`) gating; API keys live exclusively in OS keychain `SecretStorage` (or `0600` local store in standalone web mode); local LLM providers (`Ollama`, `LM Studio`) keep all engagement data off the internet.
- **Usability:** Parallel closeable **Rooms & Sessions**, live provider model probing, per-session model/mode/persona controls, non-bypassable execution guardrails, interactive **Target Environment Map**, **Kill-Chain** timeline, `/oracle` slash commands with live runtime telemetry alerts, and an offline **Atlas** offensive knowledge base.

---

## 1. Installing & Running

AITS Bench requires Node.js `>= 18` and an editor supporting VS Code Extension API `^1.85.0` (VS Code, VSCodium, Cursor, or Windsurf).

### Permanent Installer, `.vsix` Packaging, or Standalone Web Mode

```bash
# Recommended: permanent suite install + link AITS Bench into VSCodium / VS Code
curl -fsSL https://exploit.computer/install.sh | bash -s -- --codium --vscode

# Or from a local clone: package zero-dep dist/aits-bench-0.1.0.vsix
make package-bench

# Symlink directly into VSCodium (~/.vscode-oss/extensions/aits.aits-bench-0.1.0)
make install-codium

# Or run standalone local web cockpit (also started by `aits-up` / `make up`)
aits-bench-web --host 127.0.0.1 --port 8788 --workspace /path/to/engagement
```

### Development / Unpacked Load

```bash
# 1. Ensure aits-mcp is built and on PATH
make build && make install

# 2. Launch your editor with the AITS Bench extension loaded directly from ./studio
code --extensionDevelopmentPath=/path/to/aits/studio
# or VSCodium / Cursor / Windsurf:
codium --extensionDevelopmentPath=/path/to/aits/studio
cursor --extensionDevelopmentPath=/path/to/aits/studio
windsurf --extensionDevelopmentPath=/path/to/aits/studio
```

### Symlink into User Extensions Directory

```bash
# VS Code
ln -s /path/to/aits/studio ~/.vscode/extensions/aits.aits-bench-0.1.0

# VSCodium
ln -s /path/to/aits/studio ~/.vscode-oss/extensions/aits.aits-bench-0.1.0

# Cursor
ln -s /path/to/aits/studio ~/.cursor/extensions/aits.aits-bench-0.1.0

# Windsurf
ln -s /path/to/aits/studio ~/.windsurf/extensions/aits.aits-bench-0.1.0
```

Reload the window and open the **AITS Bench** icon in the Activity Bar, or run `AITS Bench: Open Cockpit` from the Command Palette (`Ctrl+Shift+P` / `Cmd+Shift+P`).

---

## 2. Configuration

Configure AITS Bench in your editor's `settings.json`:

```json
{
  "aitsBench.mcpBinaryPath": "aits-mcp",
  "aitsBench.defaultProvider": "ollama",
  "aitsBench.defaultModel": "llama3.1",
  "aitsBench.ollamaUrl": "http://127.0.0.1:11434",
  "aitsBench.lmStudioUrl": "http://127.0.0.1:1234",
  "aitsBench.redactCloudOutput": true,
  "aitsBench.atlasDir": ""
}
```

### API Keys & SecretStorage

Cloud LLM API keys are **never** stored in `settings.json` or workspace files. Run **`AITS Bench: Set Provider API Key`** (or click **API Key** in the Cockpit top bar) to store keys exclusively in the editor's OS keychain (`vscode.SecretStorage` under `aits.key.<provider>`).

---

## 3. Rooms & Parallel Sessions

AITS Bench organizes engagement work into **Projects → Rooms → Sessions**, persisted atomically with `0600` permissions under the extension's global storage directory:

- **Projects** bind one or more AITS Core containers, engagement scope (`inScope` / `outOfScope` IPs, CIDRs, domains), rooms, and kill-chain nodes.
- **Rooms** provide a multi-pane split grid where you can run **2–4 parallel AI sessions side-by-side** (for example, Session 1 performing AD enumeration while Session 2 audits an internal web application), with close (`×`) controls on every session and room.
- **Per-Session Settings** let each pane independently select:
  - **Provider & Live-Probed Models** (`ollama`, `lmstudio`, `anthropic`, `openai`, `gemini`, `openrouter` — automatically probes available models from configured endpoints)
  - **Execution Mode:**
    - `PLAN` — Analysis and planning only; every suggested command requires explicit operator approval.
    - `ASK` — Interactive approval gate before running any command in the container.
    - `AUTO` — Automatically executes in-scope commands via `aits-mcp`; pauses for approval if a target falls outside declared scope.
    - `BYPASS` — Executes commands without prompting, **still enforced by the non-bypassable Hard Safety Floor**.
  - **Persona:** `OPERATOR` (concise, action-oriented), `MENTOR` (explains methodology, tool flags, and remediation), or `STEALTH` (low-noise tradecraft & passive-first bias).

---

## 4. Cloud vs. Local LLM OpSec

Every session pane displays an explicit OpSec badge in its header:

- **`LOCAL · AIR-GAP`** (`ollama`, `lmstudio`): All prompts and tool outputs stay on localhost/LAN. Ideal for strict-NDA or air-gapped client engagements.
- **`CLOUD · REDACTED`** (`anthropic`, `openai`, `gemini`, `openrouter`): When `aitsBench.redactCloudOutput` is enabled (default `true`), AITS Bench automatically redacts API keys, private keys, JWTs, bearer tokens, and NTLM hashes — or delegates reversible `scrub` ↔ `rehydrate` to AITS Oracle when `opsec.sock` is wired.

AITS Bench sends **zero telemetry** by default.

---

## 5. Execution Guardrails, AITS Oracle & Runtime Telemetry

Before any command reaches `aits-mcp`, AITS Bench evaluates it through `guardrails.evaluateCommandWithOracle`:

1. **Non-Bypassable Hard Safety Floor:** Commands matching host-escape or catastrophic destruction patterns (`nsenter`, `docker.sock`, `--privileged`, `rm -rf /`, fork bombs, raw disk `mkfs`/`dd`) are **unconditionally blocked** even in `BYPASS` mode and cannot be approved.
2. **Scope, AITS Oracle & CaMeL Taint Enforcement:** IPs, CIDRs, and domains extracted from commands are checked against active scope rules and, when `~/.aits/opsec.sock` is configured, fail-closed `POST /v1/evaluate` (with per-session `agent_id`, tracked `taint_ids`, and single-use `approval_id`) and `POST /v1/screen` (indirect prompt-injection quarantine).
3. **`/oracle` Slash Commands, Runtime Telemetry & Multi-Agent Approval Queue:** Run `/oracle status`, `/oracle on`, `/oracle off`, or `/oracle tier2 on|off` directly inside any Room chat. The cockpit header syncs `oracle_enabled`, posture, KB count, Haul 2 runtime telemetry alerts (`RT:<n>!`), and Haul 3 pending approvals (`ASK:<n>`), with an inline multi-agent approval banner to approve or deny queued `decision_id` requests.

---

## 6. Personas, Rules, Skills, Briefs & Hooks

Drop markdown and JSON customizations inside your workspace's `.aits/` directory to tailor AI sessions per engagement:

```text
.aits/
├── brief.md          # Engagement context, objectives, and rules of engagement
├── rules/*.md        # Hard constraints injected into every session system prompt
├── skills/*.md       # Reusable offensive procedures and checklists
└── hooks.json        # Optional pre/post-tool hook definitions
```

Run **`AITS Bench: Refresh`** to reload workspace customizations at any time.

---

## 7. Target Environment Map & Kill-Chain Tracker

Visualize discovered **target environment** hosts, subnets, services, and credentials (`targetMap.js`) alongside compromise stages (`recon`, `initial-access`, `execution`, `credential-access`, `lateral-movement`, `privilege-escalation`, `domain-dominance`) in both:

- The **Kill-Chain** sidebar tree view (`aitsBench.killchain`)
- The Cockpit **Target Map** & **Kill-Chain Timeline** panels, where operators can record new nodes and inspect masked credentials on demand.

---

## 8. Offline Atlas Knowledge Base

AITS Bench bundles an offline Markdown knowledge base (`studio/atlas/`) covering Active Directory, Web Exploitation, Linux Privilege Escalation, and Pivoting & Tunneling, indexed locally with zero external dependencies using BM25/TF-IDF scoring.

- Press **`AITS Bench: Search Offline Atlas`** or open the **Atlas** drawer in the Cockpit to search techniques completely offline.
- Point `aitsBench.atlasDir` at your own Markdown notes or team wiki directory to index custom playbooks alongside the built-in references.

---

## 9. Testing & Linting

From the repository root:

```bash
make lint-studio   # Syntax-checks all AITS Bench JS files (src/*.js, media/*.js, bin/*.js, test/*.test.js)
make test-studio   # Runs node --test across studio/test/*.test.js
```
