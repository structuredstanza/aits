package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/aits/mcp/internal/exec"
	"github.com/aits/mcp/internal/guard"
	"github.com/aits/mcp/internal/parser"
	"github.com/aits/mcp/internal/protocol"
	"github.com/aits/mcp/internal/workflow"
)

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
		Name:        "kill_all_jobs",
		Description: "Emergency stop: terminate all running background jobs and their process groups.",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
	}, s.toolKillAllJobs)

	s.dispatcher.RegisterTool(protocol.Tool{
		Name:        "list_jobs",
		Description: "List active and recently completed background jobs (read-only).",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"state": map[string]any{"type": "string", "description": "Optional state filter (running, completed, failed, killed, timed_out)."},
			},
		},
	}, s.toolListJobs)

	s.dispatcher.RegisterTool(protocol.Tool{
		Name:        "import_findings",
		Description: "Import recon findings (nmap, gnmap, or nxc output, max 2 MiB) directly into /workspace/.aits-history.json via aits-hist.",
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"container_name", "format", "content"},
			"properties": map[string]any{
				"container_name": map[string]any{"type": "string", "description": "Target AITS container name."},
				"format":         map[string]any{"type": "string", "enum": []string{"nmap", "gnmap", "nxc"}, "description": "Scan/tool output format (nmap, gnmap, or nxc)."},
				"content":        map[string]any{"type": "string", "description": "Raw output text to import via stdin (max 2 MiB)."},
				"agent_id":       map[string]any{"type": "string", "description": "Optional agent session identifier for taint tracking."},
				"approval_id":    map[string]any{"type": "string", "description": "Optional operator approval ID for gated actions."},
			},
		},
	}, s.toolImportFindings)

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

func decodeArgs(raw json.RawMessage, dst any) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		trimmed = []byte("{}")
	}
	return json.Unmarshal(trimmed, dst)
}

func (s *Server) toolListContainers(ctx context.Context, raw json.RawMessage) (protocol.ToolCallResult, error) {
	start := time.Now()
	args := struct {
		All *bool `json:"all"`
	}{}
	if err := decodeArgs(raw, &args); err != nil {
		return protocol.ToolCallResult{}, err
	}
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
	if err := decodeArgs(raw, &args); err != nil {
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
	if err := decodeArgs(raw, &args); err != nil {
		return protocol.ToolCallResult{}, err
	}
	detail, err := s.authorizeContainer(ctx, "start_container", args.ContainerName)
	if err != nil {
		return protocol.ToolCallResult{}, err
	}
	if _, _, err := s.preFlightOpsec(ctx, "start_container", detail.Name, "start "+detail.Name, args.AgentID, args.ApprovalID); err != nil {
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
	if err := decodeArgs(raw, &args); err != nil {
		return protocol.ToolCallResult{}, err
	}
	detail, err := s.authorizeContainer(ctx, "stop_container", args.ContainerName)
	if err != nil {
		return protocol.ToolCallResult{}, err
	}
	if _, _, err := s.preFlightOpsec(ctx, "stop_container", detail.Name, "stop "+detail.Name, args.AgentID, args.ApprovalID); err != nil {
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
	if err := decodeArgs(raw, &args); err != nil {
		return protocol.ToolCallResult{}, err
	}
	parseFmt := strings.ToLower(strings.TrimSpace(args.Parser))
	switch parseFmt {
	case "", "auto", "nmap", "ffuf", "nuclei", "netexec", "nxc", "crackmapexec", "raw":
	default:
		return protocol.ToolCallResult{}, fmt.Errorf("invalid parser %q (expected auto, nmap, ffuf, nuclei, netexec, or raw)", args.Parser)
	}
	if parseFmt == "" {
		parseFmt = "auto"
	}
	if err := s.policy.ValidateCommand(args.Command); err != nil {
		s.audit.Log(guard.AuditEvent{
			Tool:          "exec_command",
			Container:     args.ContainerName,
			Command:       s.redactAuditCommand(args.Command),
			Blocked:       true,
			BlockedReason: err.Error(),
		})
		return protocol.ToolCallResult{}, err
	}
	workDir, err := guard.ValidateWorkspacePath(args.WorkingDir)
	if err != nil {
		s.audit.Log(guard.AuditEvent{
			Tool:          "exec_command",
			Container:     args.ContainerName,
			Command:       s.redactAuditCommand(args.Command),
			Blocked:       true,
			BlockedReason: err.Error(),
		})
		return protocol.ToolCallResult{}, err
	}
	detail, err := s.authorizeContainer(ctx, "exec_command", args.ContainerName)
	if err != nil {
		return protocol.ToolCallResult{}, err
	}
	normAgent := guard.NormalizeAgentID(args.AgentID)
	opsecCmd := opsecCommandWithWorkDir(workDir, args.Command)
	decisionID, _, err := s.preFlightOpsec(ctx, "exec_command", detail.Name, opsecCmd, normAgent, args.ApprovalID)
	if err != nil {
		return protocol.ToolCallResult{}, err
	}

	release, err := s.pool.Acquire(ctx)
	if err != nil {
		return protocol.ToolCallResult{}, fmt.Errorf("concurrency pool: %w", err)
	}
	defer release()

	timeout := s.pool.ClampTimeout(time.Duration(args.TimeoutSec) * time.Second)

	res, execErr := s.rt.Exec(ctx, exec.ExecRequest{
		Container:  detail.Name,
		Command:    args.Command,
		WorkingDir: workDir,
		Timeout:    timeout,
		Env:        traceEnv(normAgent, decisionID),
	})
	if execErr != nil {
		ev := guard.AuditEvent{
			Tool:      "exec_command",
			Container: detail.Name,
			Command:   s.redactAuditCommand(args.Command),
			Error:     execErr.Error(),
		}
		if res != nil {
			ev.DurationMs = res.DurationMs
			ev.ExitCode = res.ExitCode
		}
		s.audit.Log(ev)
		if res == nil || !res.TimedOut {
			return protocol.ToolCallResult{}, execErr
		}
	}

	maxBytes := args.MaxOutputBytes
	if maxBytes <= 0 || maxBytes > s.maxOutputBytes {
		maxBytes = s.maxOutputBytes
	}

	summary := parser.Summarize(parseFmt, res.Stdout, maxBytes)
	var logPath string
	if summary.Truncated {
		cleanedLog, blockedJSON, screenErr := s.scrubAndScreenText(ctx, normAgent, detail.Name, "exec_command", res.Stdout)
		if screenErr != nil {
			return protocol.ErrorResult(blockedJSON), nil
		}
		if saved, saveErr := s.rt.SaveLog(ctx, detail.Name, "exec-"+shortRandHex(), cleanedLog); saveErr == nil {
			logPath = saved
		}
	}

	stderrSummary := parser.Summarize("raw", res.Stderr, maxBytes/4+1024)

	if execErr == nil {
		s.audit.Log(guard.AuditEvent{
			Tool:       "exec_command",
			Container:  detail.Name,
			Command:    s.redactAuditCommand(args.Command),
			DurationMs: res.DurationMs,
			ExitCode:   res.ExitCode,
		})
	}

	payload := map[string]any{
		"container":   detail.Name,
		"exit_code":   res.ExitCode,
		"duration_ms": res.DurationMs,
		"format":      summary.Format,
		"truncated":   summary.Truncated,
		"raw_bytes":   summary.RawBytes,
		"output":      summary.Text,
		"stderr":      stderrSummary.Text,
	}
	if res.TimedOut {
		payload["timed_out"] = true
		if execErr != nil {
			payload["error"] = execErr.Error()
		}
	}
	if len(summary.Metadata) > 0 {
		payload["metadata"] = summary.Metadata
	}
	if logPath != "" {
		payload["raw_log_path"] = logPath
	}
	toolRes, err := s.postUntrustedJSONResult(ctx, normAgent, detail.Name, "exec_command", payload)
	if err != nil {
		return protocol.ToolCallResult{}, err
	}
	if res.TimedOut {
		toolRes.IsError = true
	}
	return toolRes, nil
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
	if err := decodeArgs(raw, &args); err != nil {
		return protocol.ToolCallResult{}, err
	}
	if err := s.policy.ValidateCommand(args.Command); err != nil {
		s.audit.Log(guard.AuditEvent{
			Tool:          "start_job",
			Container:     args.ContainerName,
			Command:       s.redactAuditCommand(args.Command),
			Blocked:       true,
			BlockedReason: err.Error(),
		})
		return protocol.ToolCallResult{}, err
	}
	workDir, err := guard.ValidateWorkspacePath(args.WorkingDir)
	if err != nil {
		s.audit.Log(guard.AuditEvent{
			Tool:          "start_job",
			Container:     args.ContainerName,
			Command:       s.redactAuditCommand(args.Command),
			Blocked:       true,
			BlockedReason: err.Error(),
		})
		return protocol.ToolCallResult{}, err
	}
	detail, err := s.authorizeContainer(ctx, "start_job", args.ContainerName)
	if err != nil {
		return protocol.ToolCallResult{}, err
	}
	normAgent := guard.NormalizeAgentID(args.AgentID)
	opsecCmd := opsecCommandWithWorkDir(workDir, args.Command)
	decisionID, _, err := s.preFlightOpsec(ctx, "start_job", detail.Name, opsecCmd, normAgent, args.ApprovalID)
	if err != nil {
		return protocol.ToolCallResult{}, err
	}

	jobID, err := s.jobs.StartJob(ctx, exec.ExecRequest{
		Container:  detail.Name,
		Command:    args.Command,
		WorkingDir: workDir,
		Timeout:    time.Duration(args.TimeoutSec) * time.Second,
		Env:        traceEnv(normAgent, decisionID),
	})
	if err != nil {
		s.audit.Log(guard.AuditEvent{Tool: "start_job", Container: detail.Name, Command: s.redactAuditCommand(args.Command), Error: err.Error()})
		return protocol.ToolCallResult{}, err
	}
	s.audit.Log(guard.AuditEvent{Tool: "start_job", Container: detail.Name, Command: s.redactAuditCommand(args.Command), JobID: jobID})
	return s.jsonResult(map[string]any{"job_id": jobID, "container": detail.Name, "state": exec.JobRunning})
}

func (s *Server) toolPollJobOutput(ctx context.Context, raw json.RawMessage) (protocol.ToolCallResult, error) {
	var args struct {
		JobID        string `json:"job_id"`
		Offset       int64  `json:"offset"`
		StderrOffset int64  `json:"stderr_offset"`
		AgentID      string `json:"agent_id"`
	}
	if err := decodeArgs(raw, &args); err != nil {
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
	if err := decodeArgs(raw, &args); err != nil {
		return protocol.ToolCallResult{}, err
	}
	if err := s.jobs.KillJob(args.JobID); err != nil {
		return protocol.ToolCallResult{}, err
	}
	s.audit.Log(guard.AuditEvent{Tool: "kill_job", JobID: args.JobID})
	return s.jsonResult(map[string]any{"job_id": args.JobID, "status": "killed"})
}

func (s *Server) toolKillAllJobs(_ context.Context, _ json.RawMessage) (protocol.ToolCallResult, error) {
	killed := 0
	if s.jobs != nil {
		killed = s.jobs.KillAll()
	}
	s.audit.Log(guard.AuditEvent{Tool: "kill_all_jobs", Command: fmt.Sprintf("killed=%d", killed)})
	return s.jsonResult(map[string]any{"killed": killed})
}

const maxImportFindingsBytes = 2 * 1024 * 1024

func (s *Server) toolImportFindings(ctx context.Context, raw json.RawMessage) (protocol.ToolCallResult, error) {
	var args struct {
		ContainerName string `json:"container_name"`
		Format        string `json:"format"`
		Content       string `json:"content"`
		AgentID       string `json:"agent_id"`
		ApprovalID    string `json:"approval_id"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return protocol.ToolCallResult{}, err
	}
	format := strings.ToLower(strings.TrimSpace(args.Format))
	switch format {
	case "nmap", "gnmap", "nxc":
	default:
		err := fmt.Errorf("unsupported format %q (expected nmap, gnmap, or nxc)", args.Format)
		s.audit.Log(guard.AuditEvent{Tool: "import_findings", Container: args.ContainerName, Blocked: true, BlockedReason: err.Error()})
		return protocol.ToolCallResult{}, err
	}
	if len(args.Content) > maxImportFindingsBytes {
		err := fmt.Errorf("content exceeds max size of %d bytes", maxImportFindingsBytes)
		s.audit.Log(guard.AuditEvent{Tool: "import_findings", Container: args.ContainerName, Blocked: true, BlockedReason: err.Error()})
		return protocol.ToolCallResult{}, err
	}
	if strings.TrimSpace(args.Content) == "" {
		err := fmt.Errorf("content must not be empty")
		s.audit.Log(guard.AuditEvent{Tool: "import_findings", Container: args.ContainerName, Blocked: true, BlockedReason: err.Error()})
		return protocol.ToolCallResult{}, err
	}

	detail, err := s.authorizeContainer(ctx, "import_findings", args.ContainerName)
	if err != nil {
		return protocol.ToolCallResult{}, err
	}
	normAgent := guard.NormalizeAgentID(args.AgentID)
	cmdDesc := "aits-hist import --" + format + " -"
	decisionID, _, err := s.preFlightOpsec(ctx, "import_findings", detail.Name, cmdDesc, normAgent, args.ApprovalID)
	if err != nil {
		return protocol.ToolCallResult{}, err
	}

	release, err := s.pool.Acquire(ctx)
	if err != nil {
		return protocol.ToolCallResult{}, fmt.Errorf("concurrency pool: %w", err)
	}
	defer release()

	res, execErr := s.rt.ExecWithStdin(
		ctx,
		detail.Name,
		guard.WorkspaceRoot,
		strings.NewReader(args.Content),
		s.pool.ClampTimeout(30*time.Second),
		traceEnv(normAgent, decisionID),
		"aits-hist", "import", "--"+format, "-",
	)
	if execErr != nil {
		ev := guard.AuditEvent{Tool: "import_findings", Container: detail.Name, Command: cmdDesc, Error: execErr.Error()}
		if res != nil {
			ev.DurationMs = res.DurationMs
			ev.ExitCode = res.ExitCode
		}
		s.audit.Log(ev)
		return protocol.ToolCallResult{}, execErr
	}
	if res.ExitCode != 0 {
		errDetail := strings.TrimSpace(res.Stderr)
		if errDetail == "" {
			errDetail = strings.TrimSpace(res.Stdout)
		}
		errMsg := fmt.Sprintf("aits-hist import --%s failed (exit %d): %s", format, res.ExitCode, errDetail)
		return s.postUntrustedErrorResult(ctx, normAgent, detail.Name, "import_findings", errMsg, guard.AuditEvent{
			Tool:       "import_findings",
			Container:  detail.Name,
			Command:    cmdDesc,
			DurationMs: res.DurationMs,
			ExitCode:   res.ExitCode,
		})
	}

	s.audit.Log(guard.AuditEvent{
		Tool:       "import_findings",
		Container:  detail.Name,
		Command:    cmdDesc,
		DurationMs: res.DurationMs,
		ExitCode:   res.ExitCode,
	})
	return s.postUntrustedJSONResult(ctx, normAgent, detail.Name, "import_findings", map[string]any{
		"container":    detail.Name,
		"format":       format,
		"bytes":        len(args.Content),
		"history_path": guard.WorkspaceRoot + "/.aits-history.json",
		"exit_code":    res.ExitCode,
		"duration_ms":  res.DurationMs,
		"output":       res.Stdout,
		"stderr":       res.Stderr,
	})
}

func (s *Server) toolListJobs(_ context.Context, raw json.RawMessage) (protocol.ToolCallResult, error) {
	start := time.Now()
	var args struct {
		State string `json:"state"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return protocol.ToolCallResult{}, err
	}
	filterState := strings.ToLower(strings.TrimSpace(args.State))
	switch exec.JobState(filterState) {
	case "", exec.JobRunning, exec.JobCompleted, exec.JobFailed, exec.JobKilled, exec.JobTimedOut:
	default:
		return protocol.ToolCallResult{}, fmt.Errorf("invalid state %q (expected running, completed, failed, killed, or timed_out)", args.State)
	}
	all := s.jobs.ListJobs()
	items := make([]exec.JobSummary, 0, len(all))
	for _, j := range all {
		if filterState == "" || string(j.State) == filterState {
			items = append(items, j)
		}
	}
	s.audit.Log(guard.AuditEvent{Tool: "list_jobs", DurationMs: time.Since(start).Milliseconds()})
	return s.jsonResult(map[string]any{"jobs": items, "count": len(items)})
}

func (s *Server) toolWorkspaceRead(ctx context.Context, raw json.RawMessage) (protocol.ToolCallResult, error) {
	var args struct {
		ContainerName string `json:"container_name"`
		Path          string `json:"path"`
		MaxBytes      int    `json:"max_bytes"`
		AgentID       string `json:"agent_id"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return protocol.ToolCallResult{}, err
	}
	if strings.TrimSpace(args.Path) == "" {
		err := fmt.Errorf("path must not be empty")
		s.audit.Log(guard.AuditEvent{Tool: "workspace_read", Container: args.ContainerName, Blocked: true, BlockedReason: err.Error()})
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
	if maxBytes <= 0 || maxBytes > s.maxOutputBytes {
		maxBytes = s.maxOutputBytes
	}
	release, err := s.pool.Acquire(ctx)
	if err != nil {
		return protocol.ToolCallResult{}, fmt.Errorf("concurrency pool: %w", err)
	}
	defer release()

	opCtx, cancel := context.WithTimeout(ctx, s.pool.ClampTimeout(30*time.Second))
	defer cancel()
	content, truncated, err := s.rt.WorkspaceRead(opCtx, detail.Name, args.Path, maxBytes)
	if err != nil {
		return s.postUntrustedErrorResult(ctx, args.AgentID, detail.Name, "workspace_read", err.Error(), guard.AuditEvent{
			Tool:      "workspace_read",
			Container: detail.Name,
			Command:   args.Path,
		})
	}
	s.audit.Log(guard.AuditEvent{Tool: "workspace_read", Container: detail.Name, Command: args.Path})
	return s.postUntrustedJSONResult(ctx, args.AgentID, detail.Name, "workspace_read", map[string]any{
		"container": detail.Name,
		"path":      args.Path,
		"truncated": truncated,
		"content":   content,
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
	if err := decodeArgs(raw, &args); err != nil {
		return protocol.ToolCallResult{}, err
	}
	if strings.TrimSpace(args.Path) == "" {
		err := fmt.Errorf("path must not be empty")
		s.audit.Log(guard.AuditEvent{Tool: "workspace_write", Container: args.ContainerName, Blocked: true, BlockedReason: err.Error()})
		return protocol.ToolCallResult{}, err
	}
	if _, err := guard.ValidateWorkspacePath(args.Path); err != nil {
		s.audit.Log(guard.AuditEvent{Tool: "workspace_write", Container: args.ContainerName, Blocked: true, BlockedReason: err.Error()})
		return protocol.ToolCallResult{}, err
	}
	if len(args.Content) > exec.MaxWorkspaceWriteBytes {
		err := fmt.Errorf("workspace_write content exceeds max size of %d bytes", exec.MaxWorkspaceWriteBytes)
		s.audit.Log(guard.AuditEvent{Tool: "workspace_write", Container: args.ContainerName, Blocked: true, BlockedReason: err.Error()})
		return protocol.ToolCallResult{}, err
	}
	detail, err := s.authorizeContainer(ctx, "workspace_write", args.ContainerName)
	if err != nil {
		return protocol.ToolCallResult{}, err
	}
	if _, _, err := s.preFlightOpsec(ctx, "workspace_write", detail.Name, "workspace_write "+args.Path, args.AgentID, args.ApprovalID); err != nil {
		return protocol.ToolCallResult{}, err
	}
	release, err := s.pool.Acquire(ctx)
	if err != nil {
		return protocol.ToolCallResult{}, fmt.Errorf("concurrency pool: %w", err)
	}
	defer release()

	opCtx, cancel := context.WithTimeout(ctx, s.pool.ClampTimeout(30*time.Second))
	defer cancel()
	writtenPath, err := s.rt.WorkspaceWrite(opCtx, detail.Name, args.Path, args.Content)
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
	if err := decodeArgs(raw, &args); err != nil {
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
	release, err := s.pool.Acquire(ctx)
	if err != nil {
		return protocol.ToolCallResult{}, fmt.Errorf("concurrency pool: %w", err)
	}
	defer release()

	opCtx, cancel := context.WithTimeout(ctx, s.pool.ClampTimeout(30*time.Second))
	defer cancel()
	listing, err := s.rt.WorkspaceList(opCtx, detail.Name, args.Path)
	if err != nil {
		return s.postUntrustedErrorResult(ctx, args.AgentID, detail.Name, "workspace_list", err.Error(), guard.AuditEvent{
			Tool:      "workspace_list",
			Container: detail.Name,
			Command:   args.Path,
		})
	}
	s.audit.Log(guard.AuditEvent{Tool: "workspace_list", Container: detail.Name, Command: args.Path})
	return s.postUntrustedJSONResult(ctx, args.AgentID, detail.Name, "workspace_list", map[string]any{
		"container": detail.Name,
		"listing":   listing,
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

func isBenignLocalPrepCommand(cmd string) bool {
	trimmed := strings.TrimSpace(cmd)
	if !strings.HasPrefix(trimmed, "mkdir ") {
		return false
	}
	if strings.ContainsAny(trimmed, ";|&$`(){}<>\n\r") {
		return false
	}
	fields := strings.Fields(trimmed)
	if len(fields) < 2 {
		return false
	}
	sawPath := false
	for _, f := range fields[1:] {
		if f == "-p" {
			continue
		}
		clean, err := guard.ValidateWorkspacePath(f)
		if err != nil || !strings.HasPrefix(clean, guard.WorkspaceRoot+"/") {
			return false
		}
		sawPath = true
	}
	return sawPath
}

func (s *Server) toolRunWorkflow(ctx context.Context, raw json.RawMessage) (protocol.ToolCallResult, error) {
	var args struct {
		ContainerName string            `json:"container_name"`
		WorkflowName  string            `json:"workflow_name"`
		Variables     map[string]string `json:"variables"`
		AgentID       string            `json:"agent_id"`
		ApprovalID    string            `json:"approval_id"`
	}
	if err := decodeArgs(raw, &args); err != nil {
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

	var (
		wfMu              sync.Mutex
		remainingApproval = strings.TrimSpace(args.ApprovalID)
		quarantinedJSON   string
	)
	normAgent := guard.NormalizeAgentID(args.AgentID)

	execFn := func(stepCtx context.Context, command string, timeout time.Duration) (string, string, int, error) {
		wfMu.Lock()
		qJSON := quarantinedJSON
		wfMu.Unlock()
		if qJSON != "" {
			return "", "", -1, fmt.Errorf("%s", qJSON)
		}

		if err := s.policy.ValidateCommand(command); err != nil {
			s.audit.Log(guard.AuditEvent{
				Tool:          "run_workflow:" + wf.Name,
				Container:     detail.Name,
				Command:       s.redactAuditCommand(command),
				Blocked:       true,
				BlockedReason: err.Error(),
			})
			return "", "", -1, err
		}

		var (
			decisionID       string
			approvalConsumed string
			opsecErr         error
		)
		if isBenignLocalPrepCommand(command) {
			decisionID, _, opsecErr = s.preFlightOpsec(stepCtx, "run_workflow:"+wf.Name, detail.Name, command, normAgent, "")
		} else {
			wfMu.Lock()
			approvalToSend := remainingApproval
			if approvalToSend != "" {
				// Serialize while a single-use approval_id is pending so parallel steps never reuse it.
				decisionID, approvalConsumed, opsecErr = s.preFlightOpsec(stepCtx, "run_workflow:"+wf.Name, detail.Name, command, normAgent, approvalToSend)
				if opsecErr == nil && approvalConsumed != "" {
					remainingApproval = ""
				}
				wfMu.Unlock()
			} else {
				wfMu.Unlock()
				decisionID, _, opsecErr = s.preFlightOpsec(stepCtx, "run_workflow:"+wf.Name, detail.Name, command, normAgent, "")
			}
		}
		if opsecErr != nil {
			return "", "", -1, opsecErr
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
			Env:        traceEnv(normAgent, decisionID),
		})
		if err != nil {
			s.audit.Log(guard.AuditEvent{
				Tool:      "run_workflow:" + wf.Name,
				Container: detail.Name,
				Command:   s.redactAuditCommand(command),
				Error:     err.Error(),
			})
			if res != nil {
				cleanOut, bJSON, sErr := s.scrubAndScreenText(stepCtx, normAgent, detail.Name, "run_workflow:"+wf.Name, res.Stdout)
				if sErr != nil {
					wfMu.Lock()
					if quarantinedJSON == "" {
						quarantinedJSON = bJSON
					}
					wfMu.Unlock()
					return "", "", -1, sErr
				}
				cleanErr, bJSON, sErr := s.scrubAndScreenText(stepCtx, normAgent, detail.Name, "run_workflow:"+wf.Name, res.Stderr)
				if sErr != nil {
					wfMu.Lock()
					if quarantinedJSON == "" {
						quarantinedJSON = bJSON
					}
					wfMu.Unlock()
					return "", "", -1, sErr
				}
				return cleanOut, cleanErr, res.ExitCode, err
			}
			return "", "", -1, err
		}

		// Screen and taint each step's output BEFORE allowing any subsequent workflow step to run.
		cleanOut, bJSON, sErr := s.scrubAndScreenText(stepCtx, normAgent, detail.Name, "run_workflow:"+wf.Name, res.Stdout)
		if sErr != nil {
			wfMu.Lock()
			if quarantinedJSON == "" {
				quarantinedJSON = bJSON
			}
			wfMu.Unlock()
			return "", "", -1, sErr
		}
		cleanErr := res.Stderr
		if cleanErr != "" {
			var errScreen error
			cleanErr, bJSON, errScreen = s.scrubAndScreenText(stepCtx, normAgent, detail.Name, "run_workflow:"+wf.Name, res.Stderr)
			if errScreen != nil {
				wfMu.Lock()
				if quarantinedJSON == "" {
					quarantinedJSON = bJSON
				}
				wfMu.Unlock()
				return "", "", -1, errScreen
			}
		}

		s.audit.Log(guard.AuditEvent{
			Tool:       "run_workflow:" + wf.Name,
			Container:  detail.Name,
			Command:    s.redactAuditCommand(command),
			DurationMs: res.DurationMs,
			ExitCode:   res.ExitCode,
		})
		return cleanOut, cleanErr, res.ExitCode, nil
	}

	runRes, stepErr := workflow.Run(ctx, wf, args.Variables, execFn)
	if quarantinedJSON != "" {
		return protocol.ErrorResult(quarantinedJSON), nil
	}
	if runRes == nil {
		return protocol.ToolCallResult{}, stepErr
	}

	// Save truncated step logs (already scrubbed/screened per step) and bound stdout/stderr before returning to LLM.
	stderrLimit := s.maxOutputBytes/4 + 1024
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
		if len(st.Stderr) > stderrLimit {
			st.Stderr = parser.Summarize("raw", st.Stderr, stderrLimit).Text
		}
		st.Stdout = s.redactor.Redact(st.Stdout)
		st.Stderr = s.redactor.Redact(st.Stderr)
	}

	res, err := s.postUntrustedJSONResult(ctx, normAgent, detail.Name, "run_workflow:"+wf.Name, runRes)
	if err != nil {
		return protocol.ToolCallResult{}, err
	}
	if stepErr != nil {
		res.IsError = true
	}
	return res, nil
}

func (s *Server) toolGetTaintStatus(ctx context.Context, raw json.RawMessage) (protocol.ToolCallResult, error) {
	var args struct {
		AgentID string `json:"agent_id"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return protocol.ToolCallResult{}, err
	}
	agentID := guard.NormalizeAgentID(args.AgentID)
	taintIDs := s.taint.TaintIDs(agentID)
	records := s.taint.Records(agentID)
	sessionTainted := s.taint.IsSessionTainted()
	if s.singleSession {
		taintIDs = s.taintIDsFor(ctx, agentID)
		records = s.taintRecordsFor(ctx, agentID)
	} else if sessKey, ok := protocol.ClientSessionFromContext(ctx); ok {
		sessIDs := s.taint.SessionKeyTaintIDs(sessKey)
		sessionTainted = len(sessIDs) > 0
	}
	return s.jsonResult(map[string]any{
		"agent_id":        agentID,
		"tainted":         len(taintIDs) > 0,
		"session_tainted": sessionTainted,
		"taint_ids":       taintIDs,
		"records":         records,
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
			if strings.TrimSpace(args["container"]) == "" {
				return nil, fmt.Errorf("workflow:%s requires container argument", wfCopy.Name)
			}
			for _, v := range wfCopy.Variables {
				if v.Required && strings.TrimSpace(args[v.Name]) == "" && strings.TrimSpace(v.Default) == "" {
					return nil, fmt.Errorf("workflow:%s requires %s argument", wfCopy.Name, v.Name)
				}
			}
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
