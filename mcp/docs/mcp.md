# AITS MCP Server (`aits-mcp`)

**AITS MCP** is Product 2 of the **AITS (Attacker In The Shell)** suite. It exposes a standardized **Model Context Protocol (JSON-RPC 2.0)** server that bridges AI clients (Claude Desktop, Cursor, Windsurf, or custom LLM agents) to isolated **AITS Core** containers.

Every command executes strictly inside a labeled, allowlisted engagement container (`aits.managed=true`)—never on the operator's host OS—with hard timeouts, concurrency limits, structured audit logging, token-aware output parsers, and declarative multi-step YAML workflows.

---

## Quickstart

### Build & Install

```bash
# Permanent suite install (includes aits-mcp + shell integration)
curl -fsSL https://exploit.computer/install.sh | bash

# Or build from a local clone
make build-mcp      # Builds ./bin/aits-mcp (zero external Go deps)
make install        # Installs aits, aits-hist, aih, aits-mcp, aits-trace, aits-oracle, and aits-bench-web into ~/.local/bin
```

### Start an Engagement Container

```bash
aits start client-acme --image aits/web:latest --log
```

### Run `aits-mcp`

```bash
# Default stdio transport (for Claude Desktop, Cursor, Windsurf)
aits-mcp --allow-containers aits-client-acme

# Streamable HTTP transport with Bearer token authentication
aits-mcp \
  --transport http \
  --listen 127.0.0.1:8787 \
  --auth-token "replace-with-strong-secret" \
  --allow-containers aits-client-acme
```

---

## AI Client Configuration

### Claude Desktop

Add `aits-mcp` to `~/.config/Claude/claude_desktop_config.json` (Linux) or `~/Library/Application Support/Claude/claude_desktop_config.json` (macOS):

```json
{
  "mcpServers": {
    "aits": {
      "command": "/home/operator/.local/bin/aits-mcp",
      "args": [
        "--allow-containers", "aits-client-acme",
        "--max-concurrency", "5",
        "--redact"
      ]
    }
  }
}
```

### Cursor

Add to `.cursor/mcp.json` in your workspace (or `~/.cursor/mcp.json` globally):

```json
{
  "mcpServers": {
    "aits": {
      "command": "aits-mcp",
      "args": [
        "--allow-containers", "aits-client-acme",
        "--workflows-dir", "/path/to/aits/mcp/workflows"
      ]
    }
  }
}
```

### Windsurf

Add to `~/.codeium/windsurf/mcp_config.json`:

```json
{
  "mcpServers": {
    "aits": {
      "command": "aits-mcp",
      "args": [
        "--allow-containers", "aits-client-acme",
        "--max-concurrency", "5"
      ]
    }
  }
}
```

### Remote / Multi-Client (Streamable HTTP)

Start the HTTP server bound to localhost (or behind a trusted tunnel) with a bearer token:

```bash
aits-mcp --transport http --listen 127.0.0.1:8787 --auth-token "$AITS_MCP_TOKEN"
```

Clients send JSON-RPC requests to `POST http://127.0.0.1:8787/mcp` with header `Authorization: Bearer <token>`.

---

## CLI Flags

| Flag | Default | Description |
| --- | --- | --- |
| `--transport` | `stdio` | Transport mode: `stdio` or `http` (Streamable HTTP). |
| `--listen` | `127.0.0.1:8787` | Listen address when `--transport http` is active. |
| `--auth-token` | *(empty)* | Bearer token required for Streamable HTTP requests (`AITS_MCP_AUTH_TOKEN` env fallback). |
| `--allow-containers` | *(all AITS)* | Comma-separated container allowlist (matches full name or `aits.name` label). |
| `--max-concurrency` | `5` | Maximum concurrent in-container executions across the server. |
| `--default-timeout` | `600s` | Default per-command execution timeout. |
| `--max-timeout` | `3600s` | Hard upper bound on per-command timeouts. |
| `--workflows-dir` | `./workflows` | Directory containing declarative `.yml`/`.yaml` workflow definitions. |
| `--audit-log` | *(stderr/file)* | Path to structured JSONL audit log for all tool invocations. |
| `--redact` | `false` | Enable OpSec regex redaction (API keys, private keys, hashes, tokens) before returning output to LLM clients. |
| `--denylist` | *(none)* | Additional regex pattern(s) to block on top of the non-disableable safety floor. |
| `--opsec-socket` | *(auto-detect `~/.aits/opsec.sock`)* | Path to AITS Oracle Unix domain socket for fail-closed RoE gating (`AITS_OPSEC_SOCKET` env fallback). |
| `--no-opsec` | `false` | Disable automatic detection of `~/.aits/opsec.sock`. |

---

## Security & OpSec Model

1. **Zero Host Execution:** `aits-mcp` never runs shell commands on the host OS. Every execution is routed through `podman exec` (or `docker exec`) into a target container namespace.
2. **Mandatory Container Ownership (`aits.managed=true`):** Non-AITS containers on the host are invisible and unreachable to MCP tools.
3. **Optional Container Allowlist:** `--allow-containers` locks the MCP server to specific engagement container(s).
4. **Non-Disableable Safety Floor:** Hardcoded regex guardrails block container-escape and host-destructive patterns (`nsenter`, `--privileged`, `docker.sock` / `podman.sock`, `unshare`, `chroot /host`, `release_agent`, `rm -rf /`, raw `/dev/` writes, fork bombs). Custom `--denylist` patterns stack on top.
5. **Strict `/workspace` File Scoping:** File read/write/list tools canonicalize paths and reject any traversal outside `/workspace`.
6. **Workflow Variable Injection Defense:** `{{var}}` substitutions reject shell metacharacters (`;`, `|`, `&`, `$`, `` ` ``, `(`, `)`, `{`, `}`, `<`, `>`, quotes, newlines, NUL) unless a variable explicitly sets `allow_shell_meta: true`.
7. **Process-Group Cleanup & Hard Timeouts:** Timed-out or cancelled commands terminate their process group cleanly so orphaned scanners never linger inside containers.
8. **Automatic AITS Oracle Fail-Closed Gating & CaMeL Taint Separation (`~/.aits/opsec.sock`):** When `--opsec-socket` (or `AITS_OPSEC_SOCKET`) is configured—or when a live `~/.aits/opsec.sock` daemon is auto-detected at startup (disable with `--no-opsec`)—every command is evaluated via `POST /v1/evaluate` with per-agent `agent_id`, `taint_ids`, and single-use `approval_id`, while untrusted outputs are screened via `POST /v1/screen` and stamped with deterministic `taint_id` + `screen_status`. Once an agent ingests untrusted output, state-changing or elevated commands require explicit human operator approval (`decision_id`).
9. **Optional OpSec Redaction & JSON Audit Logging:** Sensitive tokens/hashes can be redacted before leaving the machine, and every call (caller, container, command, exit code, duration) is recorded to the JSON audit log.

---

## MCP Tool Reference

### Container & Image Lifecycle
| Tool | Description |
| --- | --- |
| `list_containers` | List AITS-managed containers (`aits.managed=true`) with status, image, network, and workspace metadata. |
| `get_container_info` | Inspect a single allowed AITS container. |
| `start_container` | Start a stopped AITS container. |
| `stop_container` | Stop a running AITS container. |
| `list_images` | List locally installed AITS/container images. |

### Sandboxed Execution & Async Jobs
| Tool | Description |
| --- | --- |
| `exec_command` | Execute a command inside a target container with timeout, concurrency slot, optional `agent_id`/`approval_id`, and token-aware `parser` (`auto`, `nmap`, `ffuf`, `nuclei`, `netexec`, `raw`). Stamps `taint_id` and `screen_status`. |
| `start_job` | Start a long-running command asynchronously (with optional `agent_id`/`approval_id`) and return a `job_id`. |
| `poll_job_output` | Read incremental stdout/stderr and status for a background job (stamps `taint_id`). |
| `kill_job` | Terminate a running background job and its process group. |
| `get_taint_status` | Read-only inspection of an agent's current CaMeL taint state (`tainted`, `taint_ids`, `records`). |

### Scoped Workspace File Operations
| Tool | Description |
| --- | --- |
| `workspace_list` | List files and directories strictly under `/workspace` inside a container. |
| `workspace_read` | Read a file strictly under `/workspace` inside a container. |
| `workspace_write` | Write a file strictly under `/workspace` inside a container. |

### Declarative Workflows
| Tool | Description |
| --- | --- |
| `list_workflows` | List all loaded YAML workflows with their descriptions and variable schemas. |
| `run_workflow` | Execute a named workflow inside a target container with validated variable substitution, sequential/parallel step blocks, and parsed summaries. |

---

## Token-Aware Output Parsers

To keep LLM context windows lean, `internal/parser` compacts noisy security tool output into structured summaries while respecting a strict `maxBytes` ceiling:

| Parser | Input Format | Summary Output |
| --- | --- | --- |
| `nmap` | Nmap XML (`-oX -`) | Up hosts, open ports/services/versions table, and concise NSE script output. |
| `ffuf` | ffuf JSON (`-of json`) | Match count and status-sorted table (`STATUS`, `LENGTH`, `WORDS`, `LINES`, `URL`, redirect). |
| `nuclei` | Nuclei JSONL (`-jsonl`) | Findings grouped by severity (`CRITICAL` → `HIGH` → `MEDIUM` → `LOW` → `INFO`). |
| `netexec` | NetExec (`nxc`) stdout | ANSI-stripped, deduplicated `[+]`/`[-]`/`[*]`/`Pwn3d!`/`signing:` lines with summary counts. |
| `auto` | Auto-detected | Inspects payload content to pick the right parser, falling back to `raw`. |
| `raw` | Arbitrary text | Smart head (60%) + tail (40%) line-boundary truncation with omitted-byte marker. |

---

## Built-in Workflows

Located in `mcp/workflows/`:

| Workflow | File | Purpose |
| --- | --- | --- |
| `web_recon` | `workflows/web_recon.yml` | Nmap service scan followed by parallel `ffuf` directory discovery and `nuclei` template scan. |
| `subdomain_enum` | `workflows/subdomain_enum.yml` | `subfinder` passive discovery → `httpx` live probing → `nuclei` surface scan. |
| `smb_enum` | `workflows/smb_enum.yml` | Nmap SMB security-mode scan followed by parallel NetExec host audit and share inventory. |
| `ad_bloodhound_collect` | `workflows/ad_bloodhound_collect.yml` | DC service check, NetExec LDAP check, and `bloodhound-python` collection. |

---

## Custom Workflow YAML Schema

Create any `.yml` or `.yaml` file in your `--workflows-dir`:

```yaml
name: custom_http_audit
description: Check service banners and run targeted nuclei templates.

variables:
  - name: target
    description: Target URL (e.g. https://app.example.local)
    required: true
  - name: severity
    description: Comma-separated nuclei severities
    required: false
    default: medium,high,critical

steps:
  - name: headers
    command: "curl -sSI {{target}}"
    timeout_sec: 30
    parser: raw

  - name: nuclei_check
    command: "nuclei -u {{target}} -severity {{severity}} -jsonl -silent"
    parallel: false
    continue_on_error: true
    timeout_sec: 180
    parser: nuclei
    save_artifact: /workspace/recon/nuclei.jsonl
```

### Step Fields
- `name` *(required)*: Unique step identifier.
- `command` *(required)*: Shell command executed inside the container; supports `{{var}}` placeholders.
- `parallel` *(bool, default `false`)*: Consecutive steps with `parallel: true` execute concurrently as a batch.
- `continue_on_error` *(bool, default `false`)*: Continue subsequent steps even if this step returns a non-zero exit code.
- `timeout_sec` *(int, default `300`)*: Per-step execution timeout in seconds.
- `parser` *(string, optional)*: Output summarizer (`auto`, `nmap`, `ffuf`, `nuclei`, `netexec`, `raw`).
- `save_artifact` *(string, optional)*: Workspace artifact path recorded in the step result (supports `{{var}}`).
