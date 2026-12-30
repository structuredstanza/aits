package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/aits/mcp/internal/exec"
	"github.com/aits/mcp/internal/guard"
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
	TaintTracker   *guard.TaintTracker
	Workflows      []workflow.Workflow
	MaxOutputBytes int
	SingleSession  bool // When true (stdio), propagate taint across the whole server session regardless of self-reported agent_id.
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
	singleSession  bool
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
	if opts.TaintTracker == nil {
		opts.TaintTracker = guard.NewTaintTracker()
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
		taint:          opts.TaintTracker,
		singleSession:  opts.SingleSession,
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

func marshalJSONNoEscape(v any) (string, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return "", err
	}
	return strings.TrimSuffix(buf.String(), "\n"), nil
}

func structuredErrorString(payload map[string]any, fallback string) string {
	if s, err := marshalJSONNoEscape(payload); err == nil {
		return s
	}
	return fallback
}

func (s *Server) jsonResult(v any) (protocol.ToolCallResult, error) {
	text, err := marshalJSONNoEscape(v)
	if err != nil {
		return protocol.ToolCallResult{}, err
	}
	return protocol.TextResult(s.redactor.Redact(text)), nil
}

func traceEnv(agentID, decisionID string) []string {
	env := []string{"AITS_AGENT_ID=" + guard.NormalizeAgentID(agentID)}
	if decisionID != "" {
		env = append(env, "AITS_OPSEC_DECISION_ID="+decisionID)
	}
	return env
}

func opsecCommandWithWorkDir(workDir, command string) string {
	if workDir != "" && workDir != guard.WorkspaceRoot {
		return fmt.Sprintf("cd %s && %s", workDir, command)
	}
	return command
}

func (s *Server) redactAuditCommand(cmd string) string {
	return s.redactor.Redact(guard.RedactDefault(cmd))
}

func (s *Server) recordTaint(ctx context.Context, agentID, container, tool, output, screenStatus string) guard.TaintRecord {
	sessKey, _ := protocol.ClientSessionFromContext(ctx)
	rec, err := s.taint.RecordWithSession(agentID, sessKey, container, tool, output, screenStatus)
	if err != nil {
		fmt.Fprintf(os.Stderr, "aits-mcp: warning: persist taint state: %v\n", err)
	}
	return rec
}

// taintIDsFor unions caller agent_id taint with session taint when in SingleSession (stdio)
// mode or when scoped to an HTTP client session, preventing self-reported agent_id rotation
// from clearing accrued taint while preserving per-agent status in trusted multi-agent mode.
func (s *Server) taintIDsFor(ctx context.Context, agentID string) []string {
	agentIDs := s.taint.TaintIDs(agentID)
	var sessionIDs []string
	if s.singleSession {
		sessionIDs = s.taint.SessionTaintIDs()
	} else if sessKey, ok := protocol.ClientSessionFromContext(ctx); ok {
		sessionIDs = s.taint.SessionKeyTaintIDs(sessKey)
	}
	if len(sessionIDs) == 0 {
		return agentIDs
	}
	seen := make(map[string]struct{}, len(agentIDs)+len(sessionIDs))
	out := make([]string, 0, len(agentIDs)+len(sessionIDs))
	for _, id := range agentIDs {
		if _, ok := seen[id]; !ok {
			seen[id] = struct{}{}
			out = append(out, id)
		}
	}
	for _, id := range sessionIDs {
		if _, ok := seen[id]; !ok {
			seen[id] = struct{}{}
			out = append(out, id)
		}
	}
	return out
}

func (s *Server) taintRecordsFor(ctx context.Context, agentID string) []guard.TaintRecord {
	agentRecs := s.taint.Records(agentID)
	var sessionRecs []guard.TaintRecord
	if s.singleSession {
		sessionRecs = s.taint.SessionRecords()
	} else if sessKey, ok := protocol.ClientSessionFromContext(ctx); ok {
		sessionRecs = s.taint.SessionKeyRecords(sessKey)
	}
	if len(sessionRecs) == 0 {
		return agentRecs
	}
	seen := make(map[string]struct{}, len(agentRecs)+len(sessionRecs))
	out := make([]guard.TaintRecord, 0, len(agentRecs)+len(sessionRecs))
	for _, rec := range agentRecs {
		if _, ok := seen[rec.TaintID]; !ok {
			seen[rec.TaintID] = struct{}{}
			out = append(out, rec)
		}
	}
	for _, rec := range sessionRecs {
		if _, ok := seen[rec.TaintID]; !ok {
			seen[rec.TaintID] = struct{}{}
			out = append(out, rec)
		}
	}
	return out
}

func shortRandHex() string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
