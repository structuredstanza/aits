package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aits/mcp/internal/exec"
	"github.com/aits/mcp/internal/guard"
	"github.com/aits/mcp/internal/protocol"
	"github.com/aits/mcp/internal/workflow"
)

type mockRunner struct {
	mu      sync.Mutex
	calls   [][]string
	written map[string]string
	runFn   func(ctx context.Context, stdin io.Reader, name string, args ...string) ([]byte, []byte, int, error)
}

func (m *mockRunner) Run(ctx context.Context, name string, args ...string) ([]byte, []byte, int, error) {
	return m.RunWithStdin(ctx, nil, name, args...)
}

func (m *mockRunner) RunWithStdin(ctx context.Context, stdin io.Reader, name string, args ...string) ([]byte, []byte, int, error) {
	m.mu.Lock()
	m.calls = append(m.calls, append([]string{name}, args...))
	if m.written == nil {
		m.written = make(map[string]string)
	}
	var stdinStr string
	if stdin != nil {
		b, _ := io.ReadAll(stdin)
		stdinStr = string(b)
	}
	// Record workspace tee writes
	for i, a := range args {
		if a == "tee" && i+2 < len(args) {
			m.written[args[i+2]] = stdinStr
		}
	}
	m.mu.Unlock()
	if m.runFn != nil {
		return m.runFn(ctx, strings.NewReader(stdinStr), name, args...)
	}
	return nil, nil, 0, nil
}

func (m *mockRunner) Start(ctx context.Context, stdout, stderr io.Writer, name string, args ...string) (exec.Process, error) {
	_, _ = stdout.Write([]byte("bg-output\n"))
	return &dummyProc{done: make(chan struct{})}, nil
}

type dummyProc struct {
	done chan struct{}
	once sync.Once
}

func (d *dummyProc) Wait() (int, error) {
	<-d.done
	return 0, nil
}

func (d *dummyProc) Kill() error {
	d.once.Do(func() { close(d.done) })
	return nil
}

func newMockServer(t *testing.T, redact bool) (*Server, *mockRunner, *bytes.Buffer) {
	t.Helper()
	mr := &mockRunner{}
	mr.runFn = func(ctx context.Context, stdin io.Reader, name string, args ...string) ([]byte, []byte, int, error) {
		if len(args) == 0 {
			return nil, nil, 0, nil
		}
		switch args[0] {
		case "ps":
			return []byte(strings.Join([]string{
				`{"ID":"111","Names":"aits-acme","Image":"aits/web:latest","State":"running","Status":"Up 1h","Labels":"aits.managed=true,aits.name=acme,aits.workspace=/tmp/acme"}`,
				`{"ID":"222","Names":"aits-other","Image":"aits/ad:latest","State":"running","Status":"Up 2h","Labels":"aits.managed=true,aits.name=other"}`,
				`{"ID":"333","Names":"postgres","Image":"postgres:16","State":"running","Status":"Up 5d","Labels":"app=db"}`,
			}, "\n")), nil, 0, nil
		case "inspect":
			switch args[1] {
			case "aits-acme":
				return []byte(`[{"Id":"111","Name":"/aits-acme","State":{"Status":"running","Running":true},"Config":{"Image":"aits/web:latest","Labels":{"aits.managed":"true","aits.name":"acme","aits.workspace":"/tmp/acme"}}}]`), nil, 0, nil
			case "postgres":
				return []byte(`[{"Id":"333","Name":"/postgres","State":{"Status":"running","Running":true},"Config":{"Image":"postgres:16","Labels":{"app":"db"}}}]`), nil, 0, nil
			default:
				return []byte(`[{"Id":"222","Name":"/aits-other","State":{"Status":"running","Running":true},"Config":{"Image":"aits/ad:latest","Labels":{"aits.managed":"true","aits.name":"other"}}}]`), nil, 0, nil
			}
		case "images":
			return []byte(`{"ID":"img1","Repository":"aits/web","Tag":"latest","Size":"1GB"}`), nil, 0, nil
		case "exec":
			// Handle realpath/head/ls/mkdir/tee
			for _, a := range args {
				if a == "realpath" {
					return []byte(args[len(args)-1] + "\n"), nil, 0, nil
				}
				if a == "head" {
					return []byte("secret=TopSecret999\nhello"), nil, 0, nil
				}
				if a == "ls" {
					return []byte("total 0\n-rw-r--r-- 1 root root 10 scan.xml\n"), nil, 0, nil
				}
			}
			cmdStr := args[len(args)-1]
			if strings.Contains(cmdStr, "FAIL_STEP") {
				return []byte("partial-stdout"), []byte("fatal-stderr"), 2, nil
			}
			if strings.Contains(cmdStr, "BIG_OUTPUT") {
				return []byte(strings.Repeat("A", 5000)), nil, 0, nil
			}
			if strings.Contains(cmdStr, "LEAK_SECRET") {
				return []byte("key=AKIA1234567890ABCDEF"), nil, 0, nil
			}
			return []byte("ok:" + cmdStr), nil, 0, nil
		default:
			return nil, nil, 0, nil
		}
	}

	policy, err := guard.NewPolicy(guard.Config{AllowContainers: []string{"aits-acme"}})
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}
	redactor, err := guard.NewRedactor(redact, nil)
	if err != nil {
		t.Fatalf("NewRedactor: %v", err)
	}
	var auditBuf bytes.Buffer
	audit := guard.NewAuditLoggerWithWriter(&auditBuf)

	rt := exec.NewRuntime("docker", mr)
	pool := exec.NewPool(4, 30*time.Second, 60*time.Second)
	wf := workflow.Workflow{
		Name:        "quick_recon",
		Description: "Quick test workflow",
		Variables:   []workflow.VarSpec{{Name: "target", Required: true}},
		Steps: []workflow.Step{
			{Name: "ping_target", Command: "echo scanning {{target}}", TimeoutSec: 10},
		},
	}

	srv := New(Options{
		Runtime:        rt,
		Pool:           pool,
		Policy:         policy,
		Redactor:       redactor,
		Audit:          audit,
		Workflows:      []workflow.Workflow{wf},
		MaxOutputBytes: 512,
	})
	return srv, mr, &auditBuf
}

func callTool(t *testing.T, d *protocol.Dispatcher, name string, args map[string]any) protocol.ToolCallResult {
	t.Helper()
	ab, _ := json.Marshal(args)
	pb, _ := json.Marshal(protocol.ToolCallParams{Name: name, Arguments: ab})
	resp := d.Handle(context.Background(), &protocol.Request{
		JSONRPC: protocol.JSONRPCVersion,
		ID:      json.RawMessage("1"),
		Method:  "tools/call",
		Params:  pb,
	})
	if resp == nil || resp.Error != nil {
		t.Fatalf("RPC error calling %s: %+v", name, resp)
	}
	rb, _ := json.Marshal(resp.Result)
	var res protocol.ToolCallResult
	_ = json.Unmarshal(rb, &res)
	return res
}

func TestServerAllToolsAndGuardrails(t *testing.T) {
	srv, mr, auditBuf := newMockServer(t, true)
	defer srv.Close()
	d := srv.Dispatcher()

	// Verify all 14 tools are registered
	resp := d.Handle(context.Background(), &protocol.Request{
		JSONRPC: protocol.JSONRPCVersion,
		ID:      json.RawMessage("1"),
		Method:  "tools/list",
	})
	rb, _ := json.Marshal(resp.Result)
	var tl protocol.ToolsListResult
	_ = json.Unmarshal(rb, &tl)
	if len(tl.Tools) != 14 {
		t.Fatalf("expected 14 tools, got %d", len(tl.Tools))
	}

	// list_containers only returns allowed aits-acme
	res := callTool(t, d, "list_containers", map[string]any{"all": true})
	if res.IsError || !strings.Contains(res.Content[0].Text, "aits-acme") || strings.Contains(res.Content[0].Text, "postgres") || strings.Contains(res.Content[0].Text, "aits-other") {
		t.Fatalf("unexpected list_containers output: %+v", res)
	}

	// Non-AITS container rejected on exec_command
	res = callTool(t, d, "exec_command", map[string]any{"container_name": "postgres", "command": "id"})
	if !res.IsError || !strings.Contains(res.Content[0].Text, "not managed by AITS") {
		t.Fatalf("expected non-AITS rejection, got: %+v", res)
	}

	// Dangerous command blocked by safety floor
	res = callTool(t, d, "exec_command", map[string]any{"container_name": "aits-acme", "command": "nsenter -t 1 sh"})
	if !res.IsError || !strings.Contains(res.Content[0].Text, "safety floor") {
		t.Fatalf("expected safety floor block, got: %+v", res)
	}

	// Redaction works on exec_command
	res = callTool(t, d, "exec_command", map[string]any{"container_name": "aits-acme", "command": "echo LEAK_SECRET"})
	if res.IsError || strings.Contains(res.Content[0].Text, "AKIA1234567890ABCDEF") {
		t.Fatalf("expected secret redacted, got: %+v", res)
	}

	// Truncation saves raw output to /workspace/mcp-logs/<id>.log
	res = callTool(t, d, "exec_command", map[string]any{"container_name": "aits-acme", "command": "echo BIG_OUTPUT"})
	if res.IsError || !strings.Contains(res.Content[0].Text, "/workspace/mcp-logs/") {
		t.Fatalf("expected raw_log_path in truncated response, got: %+v", res)
	}
	mr.mu.Lock()
	savedCount := len(mr.written)
	mr.mu.Unlock()
	if savedCount == 0 {
		t.Fatal("expected truncated output to be saved via workspace write")
	}

	// Workspace traversal rejected
	res = callTool(t, d, "workspace_read", map[string]any{"container_name": "aits-acme", "path": "../../etc/passwd"})
	if !res.IsError {
		t.Fatalf("expected traversal rejection, got: %+v", res)
	}

	// Workspace valid read/write/list
	res = callTool(t, d, "workspace_write", map[string]any{"container_name": "aits-acme", "path": "notes.txt", "content": "hi"})
	if res.IsError {
		t.Fatalf("workspace_write failed: %+v", res)
	}
	res = callTool(t, d, "workspace_read", map[string]any{"container_name": "aits-acme", "path": "notes.txt"})
	if res.IsError || strings.Contains(res.Content[0].Text, "TopSecret999") {
		t.Fatalf("workspace_read failed or leaked secret: %+v", res)
	}
	res = callTool(t, d, "workspace_list", map[string]any{"container_name": "aits-acme", "path": "."})
	if res.IsError {
		t.Fatalf("workspace_list failed: %+v", res)
	}

	// Background job lifecycle
	res = callTool(t, d, "start_job", map[string]any{"container_name": "aits-acme", "command": "sleep 5"})
	if res.IsError {
		t.Fatalf("start_job failed: %+v", res)
	}
	var startOut struct {
		JobID string `json:"job_id"`
	}
	_ = json.Unmarshal([]byte(res.Content[0].Text), &startOut)
	res = callTool(t, d, "poll_job_output", map[string]any{"job_id": startOut.JobID})
	if res.IsError || !strings.Contains(res.Content[0].Text, "bg-output") {
		t.Fatalf("poll_job_output failed: %+v", res)
	}
	res = callTool(t, d, "kill_job", map[string]any{"job_id": startOut.JobID})
	if res.IsError {
		t.Fatalf("kill_job failed: %+v", res)
	}

	// Workflows
	res = callTool(t, d, "list_workflows", nil)
	if res.IsError || !strings.Contains(res.Content[0].Text, "quick_recon") {
		t.Fatalf("list_workflows failed: %+v", res)
	}
	res = callTool(t, d, "run_workflow", map[string]any{
		"container_name": "aits-acme",
		"workflow_name":  "quick_recon",
		"variables":      map[string]string{"target": "10.10.10.5"},
	})
	if res.IsError || !strings.Contains(res.Content[0].Text, "scanning 10.10.10.5") {
		t.Fatalf("run_workflow failed: %+v", res)
	}

	// Resources & Prompts
	rResp := d.Handle(context.Background(), &protocol.Request{
		JSONRPC: protocol.JSONRPCVersion,
		ID:      json.RawMessage("2"),
		Method:  "resources/read",
		Params:  json.RawMessage(`{"uri":"aits://workflows/quick_recon"}`),
	})
	if rResp.Error != nil {
		t.Fatalf("resources/read failed: %+v", rResp.Error)
	}
	pResp := d.Handle(context.Background(), &protocol.Request{
		JSONRPC: protocol.JSONRPCVersion,
		ID:      json.RawMessage("3"),
		Method:  "prompts/get",
		Params:  json.RawMessage(`{"name":"workflow:quick_recon","arguments":{"container":"aits-acme","target":"10.10.10.5"}}`),
	})
	if pResp.Error != nil {
		t.Fatalf("prompts/get failed: %+v", pResp.Error)
	}

	// Audit log recorded blocked events
	if !strings.Contains(auditBuf.String(), `"blocked":true`) {
		t.Fatalf("expected blocked audit events in log:\n%s", auditBuf.String())
	}
}

func TestServerRunWorkflowFailureDiagnosticsAndUniqueLogs(t *testing.T) {
	srv, mr, _ := newMockServer(t, false)
	defer srv.Close()
	d := srv.Dispatcher()

	// Failing step preserves runRes diagnostics (stdout/stderr/exit_code) with IsError=true.
	res := callTool(t, d, "run_workflow", map[string]any{
		"container_name": "aits-acme",
		"workflow_name":  "quick_recon",
		"variables":      map[string]string{"target": "FAIL_STEP"},
	})
	if !res.IsError {
		t.Fatalf("expected IsError=true on failing workflow step, got: %+v", res)
	}
	txt := res.Content[0].Text
	for _, want := range []string{"partial-stdout", "fatal-stderr", `"exit_code": 2`, `"success": false`} {
		if !strings.Contains(txt, want) {
			t.Fatalf("expected %q in failing workflow diagnostics, got:\n%s", want, txt)
		}
	}

	// Truncated workflow runs produce unique log paths (with random hex suffix).
	callTool(t, d, "run_workflow", map[string]any{
		"container_name": "aits-acme",
		"workflow_name":  "quick_recon",
		"variables":      map[string]string{"target": "BIG_OUTPUT"},
	})
	callTool(t, d, "run_workflow", map[string]any{
		"container_name": "aits-acme",
		"workflow_name":  "quick_recon",
		"variables":      map[string]string{"target": "BIG_OUTPUT"},
	})
	mr.mu.Lock()
	wfLogs := 0
	for p := range mr.written {
		if strings.HasPrefix(p, "/workspace/mcp-logs/wf-quick_recon-ping_target-") {
			wfLogs++
		}
	}
	mr.mu.Unlock()
	if wfLogs != 2 {
		t.Fatalf("expected 2 distinct workflow log files with random hex suffix, got %d (%v)", wfLogs, mr.written)
	}
}
