package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/aits/mcp/internal/exec"
	"github.com/aits/mcp/internal/guard"
	"github.com/aits/mcp/internal/parser"
	"github.com/aits/mcp/internal/protocol"
	"github.com/aits/mcp/internal/workflow"
)

// Version is the server version reported in MCP initialize.
var Version = "0.1.0"

// Options configures the AITS MCP Server.
type Options struct {
	Runtime        *exec.Runtime
	Pool           *exec.Pool
	Jobs           *exec.JobManager
	Policy         *guard.Policy
	Redactor       *guard.Redactor
	Audit          *guard.AuditLogger
	Opsec          *guard.OpsecClient
	Workflows      []workflow.Workflow
	MaxOutputBytes int
}

// Server wires MCP protocol handlers to AITS container execution, guardrails, workflows, and parsers.
type Server struct {
	dispatcher     *protocol.Dispatcher
	rt             *exec.Runtime
	pool           *exec.Pool
	jobs           *exec.JobManager
	policy         *guard.Policy
	redactor       *guard.Redactor
	audit          *guard.AuditLogger
	opsec          *guard.OpsecClient
	taint          *guard.TaintTracker
	workflows      map[string]workflow.Workflow
	workflowList   []workflow.Workflow
	maxOutputBytes int
}

// New constructs a configured AITS MCP Server and registers all tools, resources, and prompts.
func New(opts Options) *Server {
	maxOut := opts.MaxOutputBytes
	if maxOut <= 0 {
		maxOut = 32768
	}
	if opts.Pool == nil {
		opts.Pool = exec.NewPool(5, 600*time.Second, 3600*time.Second)
	}
	if opts.Jobs == nil && opts.Runtime != nil {
		opts.Jobs = exec.NewJobManager(opts.Runtime, opts.Pool, 256*1024)
	}
	if opts.Policy == nil {
		opts.Policy, _ = guard.NewPolicy(guard.Config{})
	}
	if opts.Redactor == nil {
		opts.Redactor, _ = guard.NewRedactor(false, nil)
	}
	if opts.Audit == nil {
		opts.Audit = &guard.AuditLogger{}
	}

	wfMap := make(map[string]workflow.Workflow, len(opts.Workflows))
	for _, wf := range opts.Workflows {
		wfMap[wf.Name] = wf
	}

	s := &Server{
		dispatcher: protocol.NewDispatcher(
			"aits-mcp",
			Version,
			"Sandboxed AITS offensive security MCP server. All commands execute strictly inside allowed aits.managed=true containers.",
		),
		rt:             opts.Runtime,
		pool:           opts.Pool,
		jobs:           opts.Jobs,
		policy:         opts.Policy,
		redactor:       opts.Redactor,
		audit:          opts.Audit,
		opsec:          opts.Opsec,
		taint:          guard.NewTaintTracker(),
		workflows:      wfMap,
		workflowList:   opts.Workflows,
		maxOutputBytes: maxOut,
	}

	s.registerTools()
	s.registerResources()
	s.registerPrompts()
	return s
}

// Dispatcher returns the underlying MCP JSON-RPC 2.0 dispatcher.
func (s *Server) Dispatcher() *protocol.Dispatcher {
	return s.dispatcher
}

// Close releases server resources and kills running background jobs.
func (s *Server) Close() {
	if s.jobs != nil {
		s.jobs.Close()
	}
	if s.audit != nil {
		_ = s.audit.Close()
	}
}

func (s *Server) authorizeContainer(ctx context.Context, tool, containerName string) (*exec.ContainerDetail, error) {
	if err := s.policy.ValidateContainerName(containerName); err != nil {
		s.audit.Log(guard.AuditEvent{Tool: tool, Container: containerName, Blocked: true, BlockedReason: err.Error()})
		return nil, err
	}
	detail, err := s.rt.InspectContainer(ctx, containerName)
	if err != nil {
		s.audit.Log(guard.AuditEvent{Tool: tool, Container: containerName, Error: err.Error()})
		return nil, err
	}
	if err := s.policy.ValidateContainer(detail.Name, detail.Labels); err != nil {
		s.audit.Log(guard.AuditEvent{Tool: tool, Container: containerName, Blocked: true, BlockedReason: err.Error()})
		return nil, err
	}
	return detail, nil
}

func (s *Server) jsonResult(v any) (protocol.ToolCallResult, error) {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return protocol.ToolCallResult{}, err
	}
	return protocol.TextResult(s.redactor.Redact(string(b))), nil
}

func traceEnv(agentID, decisionID string) []string {
	var env []string
	if id := strings.TrimSpace(agentID); id != "" {
		env = append(env, "AITS_AGENT_ID="+id)
	}
	if decisionID != "" {
		env = append(env, "AITS_OPSEC_DECISION_ID="+decisionID)
	}
	return env
}

func (s *Server) preFlightOpsec(ctx context.Context, tool, container, command, agentID, approvalID string) (string, error) {
	if s.opsec == nil {
		return "", nil
	}
	taintIDs := s.taint.TaintIDs(agentID)
	resp, err := s.opsec.Evaluate(ctx, guard.EvalRequest{
		Caller:     "aits-mcp",
		Container:  container,
		Command:    command,
		Tool:       tool,
		Mode:       "strict",
		AgentID:    agentID,
		TaintIDs:   taintIDs,
		ApprovalID: approvalID,
	})
	if err != nil {
		msg := fmt.Sprintf("OPSEC DENY (fail-closed): oracle unreachable: %v", err)
		s.audit.Log(guard.AuditEvent{
			Tool:          tool,
			Container:     container,
			Command:       command,
			Blocked:       true,
			BlockedReason: msg,
		})
		return "", fmt.Errorf("%s", msg)
	}
	switch resp.Verdict {
	case guard.VerdictAllow:
		return resp.DecisionID, nil
	case guard.VerdictAsk:
		msg := fmt.Sprintf("OPSEC ASK BLOCKED (AI/MCP): operator approval required [decision_id=%s] reason=%s", resp.DecisionID, resp.Reason)
		s.audit.Log(guard.AuditEvent{
			Tool:          tool,
			Container:     container,
			Command:       command,
			Blocked:       true,
			BlockedReason: msg,
		})
		return "", fmt.Errorf("%s", msg)
	default:
		msg := fmt.Sprintf(
			"OPSEC DENY: %s [decision_id=%s noise_score=%d mitre_ids=%s safer_alternatives=%s]",
			resp.Reason,
			resp.DecisionID,
			resp.NoiseScore,
			strings.Join(resp.MitreIDs, ","),
			strings.Join(resp.SaferAlternatives, "; "),
		)
		s.audit.Log(guard.AuditEvent{
			Tool:          tool,
			Container:     container,
			Command:       command,
			Blocked:       true,
			BlockedReason: msg,
		})
		return "", fmt.Errorf("%s", msg)
	}
}

func (s *Server) postUntrustedJSONResult(ctx context.Context, agentID, container, tool string, v any) (protocol.ToolCallResult, error) {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return protocol.ToolCallResult{}, err
	}
	text := s.redactor.Redact(string(b))
	if s.opsec != nil {
		scrubResp, err := s.opsec.Scrub(ctx, text)
		if err != nil || scrubResp.Blocked {
			reason := scrubResp.Reason
			if err != nil {
				reason = err.Error()
			}
			return protocol.ErrorResult(fmt.Sprintf("[AITS ORACLE BLOCKED] Output blocked by OPSEC scrubber (fail-closed): %s", reason)), nil
		}
		text = scrubResp.Scrubbed

		screenResp, err := s.opsec.Screen(ctx, "indirect_prompt_injection", text)
		if err != nil {
			rec := s.taint.Record(agentID, container, tool, text, "quarantined")
			return protocol.ErrorResult(fmt.Sprintf("[AITS ORACLE QUARANTINE] Indirect prompt injection screening failed (fail-closed) [taint_id=%s screen_status=quarantined]: %v", rec.TaintID, err)), nil
		}
		if screenResp.Blocked || screenResp.Verdict != guard.VerdictAllow {
			rec := s.taint.Record(agentID, container, tool, text, "quarantined")
			return protocol.ErrorResult(fmt.Sprintf("[AITS ORACLE QUARANTINE] Indirect prompt injection detected in target output [decision_id=%s] reason=%s [taint_id=%s screen_status=quarantined]", screenResp.DecisionID, screenResp.Reason, rec.TaintID)), nil
		}
	}

	rec := s.taint.Record(agentID, container, tool, text, "clean")
	var obj map[string]any
	if err := json.Unmarshal([]byte(text), &obj); err == nil && obj != nil {
		obj["taint_id"] = rec.TaintID
		obj["screen_status"] = rec.ScreenStatus
		if tagged, err := json.MarshalIndent(obj, "", "  "); err == nil {
			text = string(tagged)
		}
	}
	return protocol.TextResult(text), nil
}

func (s *Server) registerTools() {
	s.dispatcher.RegisterTool(protocol.Tool{
		Name:        "list_containers",
		Description: "List AITS-managed containers (filtered by aits.managed=true and any configured allowlist).",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"all": map[string]any{"type": "boolean", "description": "Include stopped containers (default true)."},
			},
		},
	}, s.toolListContainers)

	s.dispatcher.RegisterTool(protocol.Tool{
		Name:        "get_container_info",
		Description: "Inspect a single allowed AITS container (status, mounts, network IP, workspace, VPN).",
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"container_name"},
			"properties": map[string]any{
				"container_name": map[string]any{"type": "string", "description": "Target AITS container name."},
			},
		},
	}, s.toolGetContainerInfo)

	s.dispatcher.RegisterTool(protocol.Tool{
		Name:        "start_container",
		Description: "Start a stopped allowed AITS container.",
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"container_name"},
			"properties": map[string]any{
				"container_name": map[string]any{"type": "string"},
				"agent_id":       map[string]any{"type": "string", "description": "Optional agent session identifier for taint tracking."},
				"approval_id":    map[string]any{"type": "string", "description": "Optional operator approval ID for gated actions."},
			},
		},
	}, s.toolStartContainer)

	s.dispatcher.RegisterTool(protocol.Tool{
		Name:        "stop_container",
		Description: "Stop a running allowed AITS container.",
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"container_name"},
			"properties": map[string]any{
				"container_name": map[string]any{"type": "string"},
				"agent_id":       map[string]any{"type": "string", "description": "Optional agent session identifier for taint tracking."},
				"approval_id":    map[string]any{"type": "string", "description": "Optional operator approval ID for gated actions."},
			},
		},
	}, s.toolStopContainer)

	s.dispatcher.RegisterTool(protocol.Tool{
		Name:        "list_images",
		Description: "List locally installed container images.",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
	}, s.toolListImages)

	s.dispatcher.RegisterTool(protocol.Tool{
		Name:        "exec_command",
		Description: "Execute a command strictly inside an allowed AITS container with concurrency pooling, hard timeout, safety guardrails, and token-aware output parsing.",
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"container_name", "command"},
			"properties": map[string]any{
				"container_name":   map[string]any{"type": "string", "description": "Target AITS container name."},
				"command":          map[string]any{"type": "string", "description": "Shell command to run inside the container."},
				"working_dir":      map[string]any{"type": "string", "description": "Optional working directory inside container (default /workspace)."},
				"timeout_sec":      map[string]any{"type": "integer", "description": "Optional timeout in seconds."},
				"parser":           map[string]any{"type": "string", "enum": []string{"auto", "nmap", "ffuf", "nuclei", "netexec", "raw"}, "description": "Output parser format (default auto)."},
				"max_output_bytes": map[string]any{"type": "integer", "description": "Max output bytes returned before smart truncation."},
				"agent_id":         map[string]any{"type": "string", "description": "Optional agent session identifier for taint tracking."},
				"approval_id":      map[string]any{"type": "string", "description": "Optional operator approval ID for gated actions."},
			},
		},
	}, s.toolExecCommand)

	s.dispatcher.RegisterTool(protocol.Tool{
		Name:        "start_job",
		Description: "Start a long-running background command inside an allowed AITS container and return a job_id.",
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"container_name", "command"},
			"properties": map[string]any{
				"container_name": map[string]any{"type": "string"},
				"command":        map[string]any{"type": "string"},
				"working_dir":    map[string]any{"type": "string"},
				"timeout_sec":    map[string]any{"type": "integer"},
				"agent_id":       map[string]any{"type": "string", "description": "Optional agent session identifier for taint tracking."},
				"approval_id":    map[string]any{"type": "string", "description": "Optional operator approval ID for gated actions."},
			},
		},
	}, s.toolStartJob)

	s.dispatcher.RegisterTool(protocol.Tool{
		Name:        "poll_job_output",
		Description: "Poll status and incremental stdout/stderr output for a background job.",
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"job_id"},
			"properties": map[string]any{
				"job_id":        map[string]any{"type": "string"},
				"offset":        map[string]any{"type": "integer", "description": "Byte offset for stdout (default 0)."},
				"stderr_offset": map[string]any{"type": "integer", "description": "Byte offset for stderr (default 0)."},
				"agent_id":      map[string]any{"type": "string", "description": "Optional agent session identifier for taint tracking."},
			},
		},
	}, s.toolPollJobOutput)

	s.dispatcher.RegisterTool(protocol.Tool{
		Name:        "kill_job",
		Description: "Terminate a running background job and its process group.",
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"job_id"},
			"properties": map[string]any{
				"job_id": map[string]any{"type": "string"},
			},
		},
	}, s.toolKillJob)

	s.dispatcher.RegisterTool(protocol.Tool{
		Name:        "workspace_read",
		Description: "Read a file scoped strictly inside /workspace of an allowed AITS container.",
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"container_name", "path"},
			"properties": map[string]any{
				"container_name": map[string]any{"type": "string"},
				"path":           map[string]any{"type": "string", "description": "Path inside /workspace (relative or /workspace/...)."},
				"max_bytes":      map[string]any{"type": "integer"},
				"agent_id":       map[string]any{"type": "string", "description": "Optional agent session identifier for taint tracking."},
			},
		},
	}, s.toolWorkspaceRead)

	s.dispatcher.RegisterTool(protocol.Tool{
		Name:        "workspace_write",
		Description: "Write a file scoped strictly inside /workspace of an allowed AITS container.",
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"container_name", "path", "content"},
			"properties": map[string]any{
				"container_name": map[string]any{"type": "string"},
				"path":           map[string]any{"type": "string"},
				"content":        map[string]any{"type": "string"},
				"agent_id":       map[string]any{"type": "string", "description": "Optional agent session identifier for taint tracking."},
				"approval_id":    map[string]any{"type": "string", "description": "Optional operator approval ID for gated actions."},
			},
		},
	}, s.toolWorkspaceWrite)

	s.dispatcher.RegisterTool(protocol.Tool{
		Name:        "workspace_list",
		Description: "List files in a directory scoped strictly inside /workspace of an allowed AITS container.",
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"container_name"},
			"properties": map[string]any{
				"container_name": map[string]any{"type": "string"},
				"path":           map[string]any{"type": "string", "description": "Subdirectory inside /workspace (default /workspace)."},
				"agent_id":       map[string]any{"type": "string", "description": "Optional agent session identifier for taint tracking."},
			},
		},
	}, s.toolWorkspaceList)

	s.dispatcher.RegisterTool(protocol.Tool{
		Name:        "list_workflows",
		Description: "List available declarative YAML pentesting workflows and their required variables.",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
	}, s.toolListWorkflows)

	s.dispatcher.RegisterTool(protocol.Tool{
		Name:        "run_workflow",
		Description: "Run a predefined multi-step YAML pentesting workflow inside an allowed AITS container.",
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"container_name", "workflow_name"},
			"properties": map[string]any{
				"container_name": map[string]any{"type": "string"},
				"workflow_name":  map[string]any{"type": "string"},
				"variables":      map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}},
				"agent_id":       map[string]any{"type": "string", "description": "Optional agent session identifier for taint tracking."},
				"approval_id":    map[string]any{"type": "string", "description": "Optional operator approval ID for gated actions."},
			},
		},
	}, s.toolRunWorkflow)

	s.dispatcher.RegisterTool(protocol.Tool{
		Name:        "get_taint_status",
		Description: "Inspect CaMeL-style session taint status and active taint records for an agent session.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"agent_id": map[string]any{"type": "string", "description": "Optional agent session identifier (defaults to \"default\")."},
			},
		},
	}, s.toolGetTaintStatus)
}

func (s *Server) toolListContainers(ctx context.Context, raw json.RawMessage) (protocol.ToolCallResult, error) {
	start := time.Now()
	args := struct {
		All *bool `json:"all"`
	}{}
	_ = json.Unmarshal(raw, &args)
	all := true
	if args.All != nil {
		all = *args.All
	}
	containers, err := s.rt.ListContainers(ctx, all)
	if err != nil {
		s.audit.Log(guard.AuditEvent{Tool: "list_containers", DurationMs: time.Since(start).Milliseconds(), Error: err.Error()})
		return protocol.ToolCallResult{}, err
	}
	allowed := make([]exec.ContainerInfo, 0, len(containers))
	for _, c := range containers {
		if s.policy.IsContainerAllowed(c.Name, c.Labels) {
			allowed = append(allowed, c)
		}
	}
	s.audit.Log(guard.AuditEvent{Tool: "list_containers", DurationMs: time.Since(start).Milliseconds()})
	return s.jsonResult(map[string]any{"containers": allowed, "count": len(allowed)})
}

func (s *Server) toolGetContainerInfo(ctx context.Context, raw json.RawMessage) (protocol.ToolCallResult, error) {
	start := time.Now()
	var args struct {
		ContainerName string `json:"container_name"`
	}
	if err := json.Unmarshal(raw, &args); err != nil {
		return protocol.ToolCallResult{}, err
	}
	detail, err := s.authorizeContainer(ctx, "get_container_info", args.ContainerName)
	if err != nil {
		return protocol.ToolCallResult{}, err
	}
	s.audit.Log(guard.AuditEvent{Tool: "get_container_info", Container: detail.Name, DurationMs: time.Since(start).Milliseconds()})
	return s.jsonResult(detail)
}

func (s *Server) toolStartContainer(ctx context.Context, raw json.RawMessage) (protocol.ToolCallResult, error) {
	start := time.Now()
	var args struct {
		ContainerName string `json:"container_name"`
		AgentID       string `json:"agent_id"`
		ApprovalID    string `json:"approval_id"`
	}
	if err := json.Unmarshal(raw, &args); err != nil {
		return protocol.ToolCallResult{}, err
	}
	detail, err := s.authorizeContainer(ctx, "start_container", args.ContainerName)
	if err != nil {
		return protocol.ToolCallResult{}, err
	}
	if _, err := s.preFlightOpsec(ctx, "start_container", detail.Name, "start "+detail.Name, args.AgentID, args.ApprovalID); err != nil {
		return protocol.ToolCallResult{}, err
	}
	if err := s.rt.StartContainer(ctx, detail.Name); err != nil {
		s.audit.Log(guard.AuditEvent{Tool: "start_container", Container: detail.Name, DurationMs: time.Since(start).Milliseconds(), Error: err.Error()})
		return protocol.ToolCallResult{}, err
	}
	s.audit.Log(guard.AuditEvent{Tool: "start_container", Container: detail.Name, DurationMs: time.Since(start).Milliseconds()})
	return s.jsonResult(map[string]any{"container": detail.Name, "status": "started"})
}

func (s *Server) toolStopContainer(ctx context.Context, raw json.RawMessage) (protocol.ToolCallResult, error) {
	start := time.Now()
	var args struct {
		ContainerName string `json:"container_name"`
		AgentID       string `json:"agent_id"`
		ApprovalID    string `json:"approval_id"`
	}
	if err := json.Unmarshal(raw, &args); err != nil {
		return protocol.ToolCallResult{}, err
	}
	detail, err := s.authorizeContainer(ctx, "stop_container", args.ContainerName)
	if err != nil {
		return protocol.ToolCallResult{}, err
	}
	if _, err := s.preFlightOpsec(ctx, "stop_container", detail.Name, "stop "+detail.Name, args.AgentID, args.ApprovalID); err != nil {
		return protocol.ToolCallResult{}, err
	}
	if err := s.rt.StopContainer(ctx, detail.Name); err != nil {
		s.audit.Log(guard.AuditEvent{Tool: "stop_container", Container: detail.Name, DurationMs: time.Since(start).Milliseconds(), Error: err.Error()})
		return protocol.ToolCallResult{}, err
	}
	s.audit.Log(guard.AuditEvent{Tool: "stop_container", Container: detail.Name, DurationMs: time.Since(start).Milliseconds()})
	return s.jsonResult(map[string]any{"container": detail.Name, "status": "stopped"})
}

func (s *Server) toolListImages(ctx context.Context, _ json.RawMessage) (protocol.ToolCallResult, error) {
	start := time.Now()
	imgs, err := s.rt.ListImages(ctx)
	if err != nil {
		s.audit.Log(guard.AuditEvent{Tool: "list_images", DurationMs: time.Since(start).Milliseconds(), Error: err.Error()})
		return protocol.ToolCallResult{}, err
	}
	s.audit.Log(guard.AuditEvent{Tool: "list_images", DurationMs: time.Since(start).Milliseconds()})
	return s.jsonResult(map[string]any{"images": imgs, "count": len(imgs)})
}

func (s *Server) toolExecCommand(ctx context.Context, raw json.RawMessage) (protocol.ToolCallResult, error) {
	var args struct {
		ContainerName  string `json:"container_name"`
		Command        string `json:"command"`
		WorkingDir     string `json:"working_dir"`
		TimeoutSec     int    `json:"timeout_sec"`
		Parser         string `json:"parser"`
		MaxOutputBytes int    `json:"max_output_bytes"`
		AgentID        string `json:"agent_id"`
		ApprovalID     string `json:"approval_id"`
	}
	if err := json.Unmarshal(raw, &args); err != nil {
		return protocol.ToolCallResult{}, err
	}
	if err := s.policy.ValidateCommand(args.Command); err != nil {
		s.audit.Log(guard.AuditEvent{
			Tool:          "exec_command",
			Container:     args.ContainerName,
			Command:       args.Command,
			Blocked:       true,
			BlockedReason: err.Error(),
		})
		return protocol.ToolCallResult{}, err
	}
	detail, err := s.authorizeContainer(ctx, "exec_command", args.ContainerName)
	if err != nil {
		return protocol.ToolCallResult{}, err
	}
	decisionID, err := s.preFlightOpsec(ctx, "exec_command", detail.Name, args.Command, args.AgentID, args.ApprovalID)
	if err != nil {
		return protocol.ToolCallResult{}, err
	}

	release, err := s.pool.Acquire(ctx)
	if err != nil {
		return protocol.ToolCallResult{}, fmt.Errorf("concurrency pool: %w", err)
	}
	defer release()

	timeout := s.pool.ClampTimeout(time.Duration(args.TimeoutSec) * time.Second)
	workDir := args.WorkingDir
	if workDir == "" {
		workDir = guard.WorkspaceRoot
	}

	res, err := s.rt.Exec(ctx, exec.ExecRequest{
		Container:  detail.Name,
		Command:    args.Command,
		WorkingDir: workDir,
		Timeout:    timeout,
		Env:        traceEnv(args.AgentID, decisionID),
	})
	if err != nil {
		ev := guard.AuditEvent{
			Tool:      "exec_command",
			Container: detail.Name,
			Command:   args.Command,
			Error:     err.Error(),
		}
		if res != nil {
			ev.DurationMs = res.DurationMs
			ev.ExitCode = res.ExitCode
		}
		s.audit.Log(ev)
		return protocol.ToolCallResult{}, err
	}

	maxBytes := args.MaxOutputBytes
	if maxBytes <= 0 {
		maxBytes = s.maxOutputBytes
	}
	parseFmt := args.Parser
	if parseFmt == "" {
		parseFmt = "auto"
	}

	summary := parser.Summarize(parseFmt, res.Stdout, maxBytes)
	var logPath string
	if summary.Truncated {
		if saved, saveErr := s.rt.SaveLog(ctx, detail.Name, "exec-"+shortRandHex(), res.Stdout); saveErr == nil {
			logPath = saved
		}
	}

	stderrSummary := parser.Summarize("raw", res.Stderr, maxBytes/4+1024)

	s.audit.Log(guard.AuditEvent{
		Tool:       "exec_command",
		Container:  detail.Name,
		Command:    args.Command,
		DurationMs: res.DurationMs,
		ExitCode:   res.ExitCode,
	})

	payload := map[string]any{
		"container":   detail.Name,
		"exit_code":   res.ExitCode,
		"duration_ms": res.DurationMs,
		"format":      summary.Format,
		"truncated":   summary.Truncated,
		"raw_bytes":   summary.RawBytes,
		"output":      s.redactor.Redact(summary.Text),
		"stderr":      s.redactor.Redact(stderrSummary.Text),
	}
	if len(summary.Metadata) > 0 {
		payload["metadata"] = summary.Metadata
	}
	if logPath != "" {
		payload["raw_log_path"] = logPath
	}
	return s.postUntrustedJSONResult(ctx, args.AgentID, detail.Name, "exec_command", payload)
}

func (s *Server) toolStartJob(ctx context.Context, raw json.RawMessage) (protocol.ToolCallResult, error) {
	var args struct {
		ContainerName string `json:"container_name"`
		Command       string `json:"command"`
		WorkingDir    string `json:"working_dir"`
		TimeoutSec    int    `json:"timeout_sec"`
		AgentID       string `json:"agent_id"`
		ApprovalID    string `json:"approval_id"`
	}
	if err := json.Unmarshal(raw, &args); err != nil {
		return protocol.ToolCallResult{}, err
	}
	if err := s.policy.ValidateCommand(args.Command); err != nil {
		s.audit.Log(guard.AuditEvent{
			Tool:          "start_job",
			Container:     args.ContainerName,
			Command:       args.Command,
			Blocked:       true,
			BlockedReason: err.Error(),
		})
		return protocol.ToolCallResult{}, err
	}
	detail, err := s.authorizeContainer(ctx, "start_job", args.ContainerName)
	if err != nil {
		return protocol.ToolCallResult{}, err
	}
	decisionID, err := s.preFlightOpsec(ctx, "start_job", detail.Name, args.Command, args.AgentID, args.ApprovalID)
	if err != nil {
		return protocol.ToolCallResult{}, err
	}

	workDir := args.WorkingDir
	if workDir == "" {
		workDir = guard.WorkspaceRoot
	}
	jobID, err := s.jobs.StartJob(ctx, exec.ExecRequest{
		Container:  detail.Name,
		Command:    args.Command,
		WorkingDir: workDir,
		Timeout:    time.Duration(args.TimeoutSec) * time.Second,
		Env:        traceEnv(args.AgentID, decisionID),
	})
	if err != nil {
		s.audit.Log(guard.AuditEvent{Tool: "start_job", Container: detail.Name, Command: args.Command, Error: err.Error()})
		return protocol.ToolCallResult{}, err
	}
	s.audit.Log(guard.AuditEvent{Tool: "start_job", Container: detail.Name, Command: args.Command, JobID: jobID})
	return s.jsonResult(map[string]any{"job_id": jobID, "container": detail.Name, "state": exec.JobRunning})
}

func (s *Server) toolPollJobOutput(ctx context.Context, raw json.RawMessage) (protocol.ToolCallResult, error) {
	var args struct {
		JobID        string `json:"job_id"`
		Offset       int64  `json:"offset"`
		StderrOffset int64  `json:"stderr_offset"`
		AgentID      string `json:"agent_id"`
	}
	if err := json.Unmarshal(raw, &args); err != nil {
		return protocol.ToolCallResult{}, err
	}
	res, err := s.jobs.PollJob(args.JobID, args.Offset, args.StderrOffset)
	if err != nil {
		return protocol.ToolCallResult{}, err
	}
	res.Stdout = s.redactor.Redact(res.Stdout)
	res.Stderr = s.redactor.Redact(res.Stderr)
	return s.postUntrustedJSONResult(ctx, args.AgentID, res.Container, "poll_job_output", res)
}

func (s *Server) toolKillJob(_ context.Context, raw json.RawMessage) (protocol.ToolCallResult, error) {
	var args struct {
		JobID string `json:"job_id"`
	}
	if err := json.Unmarshal(raw, &args); err != nil {
		return protocol.ToolCallResult{}, err
	}
	if err := s.jobs.KillJob(args.JobID); err != nil {
		return protocol.ToolCallResult{}, err
	}
	s.audit.Log(guard.AuditEvent{Tool: "kill_job", JobID: args.JobID})
	return s.jsonResult(map[string]any{"job_id": args.JobID, "status": "killed"})
}

func (s *Server) toolWorkspaceRead(ctx context.Context, raw json.RawMessage) (protocol.ToolCallResult, error) {
	var args struct {
		ContainerName string `json:"container_name"`
		Path          string `json:"path"`
		MaxBytes      int    `json:"max_bytes"`
		AgentID       string `json:"agent_id"`
	}
	if err := json.Unmarshal(raw, &args); err != nil {
		return protocol.ToolCallResult{}, err
	}
	if _, err := guard.ValidateWorkspacePath(args.Path); err != nil {
		s.audit.Log(guard.AuditEvent{Tool: "workspace_read", Container: args.ContainerName, Blocked: true, BlockedReason: err.Error()})
		return protocol.ToolCallResult{}, err
	}
	detail, err := s.authorizeContainer(ctx, "workspace_read", args.ContainerName)
	if err != nil {
		return protocol.ToolCallResult{}, err
	}
	maxBytes := args.MaxBytes
	if maxBytes <= 0 {
		maxBytes = s.maxOutputBytes
	}
	content, truncated, err := s.rt.WorkspaceRead(ctx, detail.Name, args.Path, maxBytes)
	if err != nil {
		return protocol.ToolCallResult{}, err
	}
	s.audit.Log(guard.AuditEvent{Tool: "workspace_read", Container: detail.Name, Command: args.Path})
	return s.postUntrustedJSONResult(ctx, args.AgentID, detail.Name, "workspace_read", map[string]any{
		"container": detail.Name,
		"path":      args.Path,
		"truncated": truncated,
		"content":   s.redactor.Redact(content),
	})
}

func (s *Server) toolWorkspaceWrite(ctx context.Context, raw json.RawMessage) (protocol.ToolCallResult, error) {
	var args struct {
		ContainerName string `json:"container_name"`
		Path          string `json:"path"`
		Content       string `json:"content"`
		AgentID       string `json:"agent_id"`
		ApprovalID    string `json:"approval_id"`
	}
	if err := json.Unmarshal(raw, &args); err != nil {
		return protocol.ToolCallResult{}, err
	}
	if _, err := guard.ValidateWorkspacePath(args.Path); err != nil {
		s.audit.Log(guard.AuditEvent{Tool: "workspace_write", Container: args.ContainerName, Blocked: true, BlockedReason: err.Error()})
		return protocol.ToolCallResult{}, err
	}
	detail, err := s.authorizeContainer(ctx, "workspace_write", args.ContainerName)
	if err != nil {
		return protocol.ToolCallResult{}, err
	}
	if _, err := s.preFlightOpsec(ctx, "workspace_write", detail.Name, "workspace_write "+args.Path, args.AgentID, args.ApprovalID); err != nil {
		return protocol.ToolCallResult{}, err
	}
	writtenPath, err := s.rt.WorkspaceWrite(ctx, detail.Name, args.Path, args.Content)
	if err != nil {
		return protocol.ToolCallResult{}, err
	}
	s.audit.Log(guard.AuditEvent{Tool: "workspace_write", Container: detail.Name, Command: writtenPath})
	return s.jsonResult(map[string]any{
		"container": detail.Name,
		"path":      writtenPath,
		"bytes":     len(args.Content),
	})
}

func (s *Server) toolWorkspaceList(ctx context.Context, raw json.RawMessage) (protocol.ToolCallResult, error) {
	var args struct {
		ContainerName string `json:"container_name"`
		Path          string `json:"path"`
		AgentID       string `json:"agent_id"`
	}
	if err := json.Unmarshal(raw, &args); err != nil {
		return protocol.ToolCallResult{}, err
	}
	if _, err := guard.ValidateWorkspacePath(args.Path); err != nil {
		s.audit.Log(guard.AuditEvent{Tool: "workspace_list", Container: args.ContainerName, Blocked: true, BlockedReason: err.Error()})
		return protocol.ToolCallResult{}, err
	}
	detail, err := s.authorizeContainer(ctx, "workspace_list", args.ContainerName)
	if err != nil {
		return protocol.ToolCallResult{}, err
	}
	listing, err := s.rt.WorkspaceList(ctx, detail.Name, args.Path)
	if err != nil {
		return protocol.ToolCallResult{}, err
	}
	s.audit.Log(guard.AuditEvent{Tool: "workspace_list", Container: detail.Name, Command: args.Path})
	return s.postUntrustedJSONResult(ctx, args.AgentID, detail.Name, "workspace_list", map[string]any{
		"container": detail.Name,
		"listing":   s.redactor.Redact(listing),
	})
}

func (s *Server) toolListWorkflows(_ context.Context, _ json.RawMessage) (protocol.ToolCallResult, error) {
	items := make([]map[string]any, 0, len(s.workflowList))
	for _, wf := range s.workflowList {
		items = append(items, map[string]any{
			"name":        wf.Name,
			"description": wf.Description,
			"variables":   wf.Variables,
			"step_count":  len(wf.Steps),
		})
	}
	return s.jsonResult(map[string]any{"workflows": items, "count": len(items)})
}

func (s *Server) toolRunWorkflow(ctx context.Context, raw json.RawMessage) (protocol.ToolCallResult, error) {
	var args struct {
		ContainerName string            `json:"container_name"`
		WorkflowName  string            `json:"workflow_name"`
		Variables     map[string]string `json:"variables"`
		AgentID       string            `json:"agent_id"`
		ApprovalID    string            `json:"approval_id"`
	}
	if err := json.Unmarshal(raw, &args); err != nil {
		return protocol.ToolCallResult{}, err
	}
	wf, ok := s.workflows[args.WorkflowName]
	if !ok {
		return protocol.ToolCallResult{}, fmt.Errorf("unknown workflow %q", args.WorkflowName)
	}
	detail, err := s.authorizeContainer(ctx, "run_workflow", args.ContainerName)
	if err != nil {
		return protocol.ToolCallResult{}, err
	}

	execFn := func(stepCtx context.Context, command string, timeout time.Duration) (string, string, int, error) {
		if err := s.policy.ValidateCommand(command); err != nil {
			s.audit.Log(guard.AuditEvent{
				Tool:          "run_workflow:" + wf.Name,
				Container:     detail.Name,
				Command:       command,
				Blocked:       true,
				BlockedReason: err.Error(),
			})
			return "", "", -1, err
		}
		decisionID, err := s.preFlightOpsec(stepCtx, "run_workflow:"+wf.Name, detail.Name, command, args.AgentID, args.ApprovalID)
		if err != nil {
			return "", "", -1, err
		}
		release, err := s.pool.Acquire(stepCtx)
		if err != nil {
			return "", "", -1, err
		}
		defer release()

		res, err := s.rt.Exec(stepCtx, exec.ExecRequest{
			Container:  detail.Name,
			Command:    command,
			WorkingDir: guard.WorkspaceRoot,
			Timeout:    s.pool.ClampTimeout(timeout),
			Env:        traceEnv(args.AgentID, decisionID),
		})
		if err != nil {
			s.audit.Log(guard.AuditEvent{
				Tool:      "run_workflow:" + wf.Name,
				Container: detail.Name,
				Command:   command,
				Error:     err.Error(),
			})
			if res != nil {
				return res.Stdout, res.Stderr, res.ExitCode, err
			}
			return "", "", -1, err
		}
		s.audit.Log(guard.AuditEvent{
			Tool:       "run_workflow:" + wf.Name,
			Container:  detail.Name,
			Command:    command,
			DurationMs: res.DurationMs,
			ExitCode:   res.ExitCode,
		})
		return res.Stdout, res.Stderr, res.ExitCode, nil
	}

	runRes, stepErr := workflow.Run(ctx, wf, args.Variables, execFn)
	if runRes == nil {
		return protocol.ToolCallResult{}, stepErr
	}

	// Save truncated step logs and redact outputs before returning to LLM.
	for i := range runRes.Steps {
		st := &runRes.Steps[i]
		if st.Summary != nil && st.Summary.Truncated && st.Stdout != "" {
			if saved, saveErr := s.rt.SaveLog(ctx, detail.Name, fmt.Sprintf("wf-%s-%s-%s", wf.Name, st.Name, shortRandHex()), st.Stdout); saveErr == nil && st.Artifact == "" {
				st.Artifact = saved
			}
		}
		if st.Summary != nil {
			st.Summary.Text = s.redactor.Redact(st.Summary.Text)
			// Avoid duplicating full raw stdout when a token-aware summary is already present.
			if len(st.Stdout) > s.maxOutputBytes {
				st.Stdout = ""
			}
		} else if len(st.Stdout) > s.maxOutputBytes {
			sum := parser.Summarize("auto", st.Stdout, s.maxOutputBytes)
			if sum.Truncated {
				if saved, saveErr := s.rt.SaveLog(ctx, detail.Name, fmt.Sprintf("wf-%s-%s-%s", wf.Name, st.Name, shortRandHex()), st.Stdout); saveErr == nil && st.Artifact == "" {
					st.Artifact = saved
				}
			}
			st.Stdout = sum.Text
		}
		st.Stdout = s.redactor.Redact(st.Stdout)
		st.Stderr = s.redactor.Redact(st.Stderr)
	}

	res, err := s.postUntrustedJSONResult(ctx, args.AgentID, detail.Name, "run_workflow:"+wf.Name, runRes)
	if err != nil {
		return protocol.ToolCallResult{}, err
	}
	if stepErr != nil {
		res.IsError = true
	}
	return res, nil
}

func (s *Server) toolGetTaintStatus(_ context.Context, raw json.RawMessage) (protocol.ToolCallResult, error) {
	var args struct {
		AgentID string `json:"agent_id"`
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &args); err != nil {
			return protocol.ToolCallResult{}, err
		}
	}
	agentID := guard.NormalizeAgentID(args.AgentID)
	return s.jsonResult(map[string]any{
		"agent_id":  agentID,
		"tainted":   s.taint.IsTainted(agentID),
		"taint_ids": s.taint.TaintIDs(agentID),
		"records":   s.taint.Records(agentID),
	})
}

func (s *Server) registerResources() {
	s.dispatcher.RegisterResource(protocol.Resource{
		URI:         "aits://containers",
		Name:        "Allowed AITS Containers",
		Description: "JSON list of AITS-managed containers accessible to this MCP server.",
		MimeType:    "application/json",
	}, func(ctx context.Context, uri string) ([]protocol.ResourceContents, error) {
		containers, err := s.rt.ListContainers(ctx, true)
		if err != nil {
			return nil, err
		}
		allowed := make([]exec.ContainerInfo, 0, len(containers))
		for _, c := range containers {
			if s.policy.IsContainerAllowed(c.Name, c.Labels) {
				allowed = append(allowed, c)
			}
		}
		b, _ := json.MarshalIndent(allowed, "", "  ")
		return []protocol.ResourceContents{{URI: uri, MimeType: "application/json", Text: string(b)}}, nil
	})

	s.dispatcher.RegisterResource(protocol.Resource{
		URI:         "aits://workflows",
		Name:        "Available Workflows",
		Description: "JSON catalog of loaded AITS pentesting workflows.",
		MimeType:    "application/json",
	}, func(_ context.Context, uri string) ([]protocol.ResourceContents, error) {
		b, _ := json.MarshalIndent(s.workflowList, "", "  ")
		return []protocol.ResourceContents{{URI: uri, MimeType: "application/json", Text: string(b)}}, nil
	})

	s.dispatcher.SetDynamicResourceHandlers(
		func(_ context.Context) ([]protocol.Resource, error) {
			out := make([]protocol.Resource, 0, len(s.workflowList))
			for _, wf := range s.workflowList {
				out = append(out, protocol.Resource{
					URI:         "aits://workflows/" + wf.Name,
					Name:        "Workflow: " + wf.Name,
					Description: wf.Description,
					MimeType:    "application/json",
				})
			}
			return out, nil
		},
		func(_ context.Context, uri string) ([]protocol.ResourceContents, error) {
			const prefix = "aits://workflows/"
			if strings.HasPrefix(uri, prefix) {
				name := strings.TrimPrefix(uri, prefix)
				if wf, ok := s.workflows[name]; ok {
					b, _ := json.MarshalIndent(wf, "", "  ")
					return []protocol.ResourceContents{{URI: uri, MimeType: "application/json", Text: string(b)}}, nil
				}
			}
			return nil, fmt.Errorf("resource not found: %s", uri)
		},
	)
}

func (s *Server) registerPrompts() {
	s.dispatcher.RegisterPrompt(protocol.Prompt{
		Name:        "pentest_recon",
		Description: "Guide the AI assistant through sandboxed reconnaissance inside an AITS container.",
		Arguments: []protocol.PromptArgument{
			{Name: "container", Description: "Target AITS container name", Required: true},
			{Name: "target", Description: "Target IP, CIDR, or URL in scope", Required: true},
		},
	}, func(_ context.Context, args map[string]string) (*protocol.PromptGetResult, error) {
		container := args["container"]
		target := args["target"]
		if container == "" || target == "" {
			return nil, fmt.Errorf("pentest_recon requires container and target arguments")
		}
		text := fmt.Sprintf(
			"Perform authorized reconnaissance against %s strictly inside AITS container %s. "+
				"First inspect available workflows with list_workflows, then run an appropriate workflow or targeted exec_command calls, "+
				"saving artifacts under /workspace.",
			target, container,
		)
		return &protocol.PromptGetResult{
			Description: "Sandboxed AITS reconnaissance workflow",
			Messages: []protocol.PromptMessage{{
				Role:    "user",
				Content: protocol.ContentBlock{Type: "text", Text: text},
			}},
		}, nil
	})

	for _, wf := range s.workflowList {
		wfCopy := wf
		pArgs := []protocol.PromptArgument{
			{Name: "container", Description: "Target AITS container name", Required: true},
		}
		for _, v := range wfCopy.Variables {
			pArgs = append(pArgs, protocol.PromptArgument{
				Name:        v.Name,
				Description: v.Description,
				Required:    v.Required,
			})
		}
		s.dispatcher.RegisterPrompt(protocol.Prompt{
			Name:        "workflow:" + wfCopy.Name,
			Description: wfCopy.Description,
			Arguments:   pArgs,
		}, func(_ context.Context, args map[string]string) (*protocol.PromptGetResult, error) {
			varsCopy := make(map[string]string, len(args))
			for k, v := range args {
				if k != "container" {
					varsCopy[k] = v
				}
			}
			vb, _ := json.Marshal(varsCopy)
			text := fmt.Sprintf(
				"Run AITS workflow %q inside container %q using tool run_workflow with variables=%s and summarize key security findings.",
				wfCopy.Name, args["container"], string(vb),
			)
			return &protocol.PromptGetResult{
				Description: wfCopy.Description,
				Messages: []protocol.PromptMessage{{
					Role:    "user",
					Content: protocol.ContentBlock{Type: "text", Text: text},
				}},
			}, nil
		})
	}
}

func shortRandHex() string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
