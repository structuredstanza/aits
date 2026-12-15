# AITS Bench — Integrated Hacking Environment

**AITS Bench** (`aits-studio`) is the zero-dependency VS Code extension (compatible with **VS Code**, **VSCodium**, **Cursor**, and **Windsurf**) that turns your editor into a container-native offensive security cockpit backed by `aits-mcp`.

Built around AITS core values:

- **Efficiency:** Pure Node.js CommonJS with zero runtime npm dependencies, sub-50ms extension activation, and lightweight Webview DOM rendering.
- **Isolation:** Commands execute inside isolated AITS Core containers over `aits-mcp` (`stdio` JSON-RPC 2.0); API keys live exclusively in OS keychain `SecretStorage`; local LLM providers (`Ollama`, `LM Studio`) keep all engagement data off the internet.
- **Usability:** Parallel **Rooms & Sessions**, per-session model/mode/persona controls, non-bypassable execution guardrails, a **Kill-Chain** timeline, and an offline **Atlas** offensive knowledge base.

---

## 1. Installing & Running

AITS Bench requires Node.js `>= 18` and an editor supporting VS Code Extension API `^1.85.0` (VS Code, VSCodium, Cursor, or Windsurf).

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
ln -s /path/to/aits/studio ~/.vscode/extensions/aits.aits-studio-0.1.0

# VSCodium
ln -s /path/to/aits/studio ~/.vscode-oss/extensions/aits.aits-studio-0.1.0

# Cursor
ln -s /path/to/aits/studio ~/.cursor/extensions/aits.aits-studio-0.1.0

# Windsurf
ln -s /path/to/aits/studio ~/.windsurf/extensions/aits.aits-studio-0.1.0
```

Reload the window and open the **AITS Bench** icon in the Activity Bar, or run `AITS Bench: Open Cockpit` from the Command Palette (`Ctrl+Shift+P` / `Cmd+Shift+P`).

---

## 2. Configuration

Configure AITS Bench in your editor's `settings.json`:

```json
{
  "aitsStudio.mcpBinaryPath": "aits-mcp",
  "aitsStudio.defaultProvider": "ollama",
  "aitsStudio.defaultModel": "llama3.1",
  "aitsStudio.ollamaUrl": "http://127.0.0.1:11434",
  "aitsStudio.lmStudioUrl": "http://127.0.0.1:1234",
  "aitsStudio.redactCloudOutput": true,
  "aitsStudio.atlasDir": ""
}
```

### API Keys & SecretStorage

Cloud LLM API keys are **never** stored in `settings.json` or workspace files. Run **`AITS Bench: Set Provider API Key`** (or click **API Key** in the Cockpit top bar) to store keys exclusively in the editor's OS keychain (`vscode.SecretStorage` under `aits.key.<provider>`).

---

## 3. Rooms & Parallel Sessions

AITS Bench organizes engagement work into **Projects → Rooms → Sessions**, persisted atomically with `0600` permissions under the extension's global storage directory:

- **Projects** bind one or more AITS Core containers, engagement scope (`inScope` / `outOfScope` IPs, CIDRs, domains), rooms, and kill-chain nodes.
- **Rooms** provide a multi-pane split grid where you can run **2–4 parallel AI sessions side-by-side** (for example, Session 1 performing AD enumeration while Session 2 audits an internal web application).
- **Per-Session Settings** let each pane independently select:
  - **Provider & Model** (`ollama`, `lmstudio`, `anthropic`, `openai`, `gemini`, `openrouter`)
  - **Execution Mode:**
    - `PLAN` — Analysis and planning only; every suggested command requires explicit operator approval.
    - `ASK` — Interactive approval gate before running any command in the container.
    - `AUTO` — Automatically executes in-scope commands via `aits-mcp`; pauses for approval if a target falls outside declared scope.
    - `BYPASS` — Executes commands without prompting, **still enforced by the non-bypassable Hard Safety Floor**.
  - **Persona:** `OPERATOR` (concise, action-oriented) or `MENTOR` (explains methodology, tool flags, and remediation).

---

## 4. Cloud vs. Local LLM OpSec

Every session pane displays an explicit OpSec badge in its header:

- **`LOCAL · AIR-GAP`** (`ollama`, `lmstudio`): All prompts and tool outputs stay on localhost/LAN. Ideal for strict-NDA or air-gapped client engagements.
- **`CLOUD · REDACTED`** (`anthropic`, `openai`, `gemini`, `openrouter`): When `aitsStudio.redactCloudOutput` is enabled (default `true`), Studio automatically redacts API keys, private keys, JWTs, bearer tokens, and NTLM hashes before sending payloads to external APIs.

Studio sends **zero telemetry** by default.

---

## 5. Execution Guardrails & Hard Safety Floor

Before any command reaches `aits-mcp`, Studio evaluates it through `guardrails.evaluateCommand`:

1. **Non-Bypassable Hard Safety Floor:** Commands matching host-escape or catastrophic destruction patterns (`nsenter`, `docker.sock`, `--privileged`, `rm -rf /`, fork bombs, raw disk `mkfs`/`dd`) are **unconditionally blocked** even in `BYPASS` mode and cannot be approved.
2. **Scope Enforcement:** IPs, CIDRs, and domains extracted from commands are checked against the active project's `inScope` and `outOfScope` rules. Out-of-scope targets trigger a scope warning and require explicit operator confirmation.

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

## 7. Kill-Chain Tracker

Track discovered hosts, services, credentials, pivot points, and compromise stages (`recon`, `initial-access`, `execution`, `credential-access`, `lateral-movement`, `privilege-escalation`, `domain-dominance`) in both:

- The **Kill-Chain** sidebar tree view (`aitsStudio.killchain`)
- The Cockpit **Kill-Chain Timeline** panel, where operators can record new nodes directly during an engagement.

---

## 8. Offline Atlas Knowledge Base

Studio bundles an offline Markdown knowledge base (`studio/atlas/`) covering Active Directory, Web Exploitation, Linux Privilege Escalation, and Pivoting & Tunneling, indexed locally with zero external dependencies using BM25/TF-IDF scoring.

- Press **`AITS Bench: Search Offline Atlas`** or open the **Atlas** drawer in the Cockpit to search techniques completely offline.
- Point `aitsStudio.atlasDir` at your own Markdown notes or team wiki directory to index custom playbooks alongside the built-in references.

---

## 9. Testing & Linting

From the repository root:

```bash
make lint-studio   # Syntax-checks all Studio JS files (src/*.js and media/studio.js)
make test-studio   # Runs node --test across studio/test/*.test.js
```
