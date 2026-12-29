package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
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
	mu       sync.Mutex
	calls    [][]string
	stdinLog []string
	written  map[string]string
	runFn    func(ctx context.Context, stdin io.Reader, name string, args ...string) ([]byte, []byte, int, error)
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
		m.stdinLog = append(m.stdinLog, stdinStr)
	}
	// Record atomic workspace writes (`exec -i <container> sh -c <script> _ <path>`)
	if len(args) >= 6 && args[0] == "exec" && args[1] == "-i" && args[3] == "sh" {
		m.written[args[len(args)-1]] = stdinStr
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
			// Handle atomic workspace_write (`exec -i <container> sh -c <script> _ <path>`)
			if len(args) >= 6 && args[1] == "-i" && args[3] == "sh" {
				return []byte(args[len(args)-1] + "\n"), nil, 0, nil
			}
			// Handle aits-hist import (`exec -i -w /workspace ... <container> aits-hist import --<fmt> -`)
			for i, a := range args {
				if a == "aits-hist" && i+3 < len(args) && args[i+1] == "import" {
					return []byte("imported " + args[i+2] + "\n"), nil, 0, nil
				}
			}
			// Handle realpath/head/ls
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

	// Verify all 18 tools are registered (including kill_all_jobs and import_findings)
	resp := d.Handle(context.Background(), &protocol.Request{
		JSONRPC: protocol.JSONRPCVersion,
		ID:      json.RawMessage("1"),
		Method:  "tools/list",
	})
	rb, _ := json.Marshal(resp.Result)
	var tl protocol.ToolsListResult
	_ = json.Unmarshal(rb, &tl)
	if len(tl.Tools) != 18 {
		t.Fatalf("expected 18 tools, got %d", len(tl.Tools))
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
	res = callTool(t, d, "list_jobs", map[string]any{"state": "running"})
	if res.IsError || !strings.Contains(res.Content[0].Text, startOut.JobID) {
		t.Fatalf("list_jobs failed: %+v", res)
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

func TestServerTaintTaggingPropagationAndStatus(t *testing.T) {
	var (
		mu       sync.Mutex
		evalReqs []guard.EvalRequest
	)
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/evaluate", func(w http.ResponseWriter, r *http.Request) {
		var req guard.EvalRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		evalReqs = append(evalReqs, req)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(guard.EvalResponse{
			Verdict:          guard.VerdictAllow,
			DecisionID:       "dec-taint-01",
			AgentID:          req.AgentID,
			Tainted:          len(req.TaintIDs) > 0,
			TaintIDs:         req.TaintIDs,
			ApprovalConsumed: req.ApprovalID,
			Reason:           "allowed",
		})
	})
	mux.HandleFunc("/v1/scrub", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Text string `json:"text"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(guard.ScrubResponse{Blocked: false, Scrubbed: req.Text})
	})
	mux.HandleFunc("/v1/screen", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(guard.ScreenResponse{Verdict: guard.VerdictAllow, Allow: true})
	})

	sock := startMockOracleServer(t, mux)
	client, err := guard.NewOpsecClient(sock, 2*time.Second)
	if err != nil {
		t.Fatalf("NewOpsecClient: %v", err)
	}
	srv, mr := newOpsecTestServer(t, client)
	defer srv.Close()
	d := srv.Dispatcher()

	// 1. exec_command output gets taint_id + screen_status="clean" and marks agent-1 tainted.
	res := callTool(t, d, "exec_command", map[string]any{
		"container_name": "aits-acme",
		"command":        "id",
		"agent_id":       "agent-1",
	})
	if res.IsError {
		t.Fatalf("exec_command failed: %+v", res)
	}
	var execOut map[string]any
	if err := json.Unmarshal([]byte(res.Content[0].Text), &execOut); err != nil {
		t.Fatalf("unmarshal exec_command output: %v", err)
	}
	taintID, _ := execOut["taint_id"].(string)
	if !strings.HasPrefix(taintID, "tnt-") || execOut["screen_status"] != "clean" {
		t.Fatalf("expected taint_id and screen_status=clean, got: %v", execOut)
	}

	// Verify AITS_AGENT_ID and AITS_OPSEC_DECISION_ID were injected into container exec args.
	mr.mu.Lock()
	var sawAgentEnv, sawDecisionEnv bool
	for _, call := range mr.calls {
		joined := strings.Join(call, " ")
		if strings.Contains(joined, "AITS_AGENT_ID=agent-1") && strings.Contains(joined, "AITS_OPSEC_DECISION_ID=dec-taint-01") {
			sawAgentEnv = true
			sawDecisionEnv = true
		}
	}
	mr.mu.Unlock()
	if !sawAgentEnv || !sawDecisionEnv {
		t.Fatalf("expected AITS_AGENT_ID and AITS_OPSEC_DECISION_ID env flags in exec calls: %+v", mr.calls)
	}

	// 2. Subsequent exec_command and workspace_write send taint_ids, agent_id, and approval_id to Oracle.
	res = callTool(t, d, "exec_command", map[string]any{
		"container_name": "aits-acme",
		"command":        "uname -a",
		"agent_id":       "agent-1",
		"approval_id":    "appr-42",
	})
	if res.IsError {
		t.Fatalf("second exec_command failed: %+v", res)
	}
	var execOut2 map[string]any
	_ = json.Unmarshal([]byte(res.Content[0].Text), &execOut2)
	taintID2, _ := execOut2["taint_id"].(string)

	res = callTool(t, d, "workspace_write", map[string]any{
		"container_name": "aits-acme",
		"path":           "report.txt",
		"content":        "done",
		"agent_id":       "agent-1",
		"approval_id":    "appr-99",
	})
	if res.IsError {
		t.Fatalf("workspace_write failed: %+v", res)
	}

	mu.Lock()
	if len(evalReqs) != 3 {
		mu.Unlock()
		t.Fatalf("expected 3 evaluate requests, got %d", len(evalReqs))
	}
	second := evalReqs[1]
	third := evalReqs[2]
	mu.Unlock()

	if second.AgentID != "agent-1" || second.ApprovalID != "appr-42" || len(second.TaintIDs) != 1 || second.TaintIDs[0] != taintID {
		t.Fatalf("unexpected second evaluate request: %+v (want taintID=%s)", second, taintID)
	}
	if third.Tool != "workspace_write" || third.AgentID != "agent-1" || third.ApprovalID != "appr-99" || len(third.TaintIDs) != 2 || third.TaintIDs[0] != taintID || third.TaintIDs[1] != taintID2 {
		t.Fatalf("unexpected third evaluate request: %+v", third)
	}

	// 3. get_taint_status reports active taint IDs for agent-1 and clean for untainted peer agent-2.
	status1 := callTool(t, d, "get_taint_status", map[string]any{"agent_id": "agent-1"})
	if status1.IsError {
		t.Fatalf("get_taint_status(agent-1) failed: %+v", status1)
	}
	var s1 struct {
		AgentID  string              `json:"agent_id"`
		Tainted  bool                `json:"tainted"`
		TaintIDs []string            `json:"taint_ids"`
		Records  []guard.TaintRecord `json:"records"`
	}
	if err := json.Unmarshal([]byte(status1.Content[0].Text), &s1); err != nil {
		t.Fatalf("unmarshal get_taint_status: %v", err)
	}
	if s1.AgentID != "agent-1" || !s1.Tainted || len(s1.TaintIDs) != 2 || s1.TaintIDs[0] != taintID || s1.TaintIDs[1] != taintID2 || len(s1.Records) != 2 {
		t.Fatalf("unexpected agent-1 taint status: %+v", s1)
	}

	status2 := callTool(t, d, "get_taint_status", map[string]any{"agent_id": "agent-2"})
	if status2.IsError {
		t.Fatalf("get_taint_status(agent-2) failed: %+v", status2)
	}
	var s2 struct {
		AgentID  string   `json:"agent_id"`
		Tainted  bool     `json:"tainted"`
		TaintIDs []string `json:"taint_ids"`
	}
	_ = json.Unmarshal([]byte(status2.Content[0].Text), &s2)
	if s2.AgentID != "agent-2" || s2.Tainted || len(s2.TaintIDs) != 0 {
		t.Fatalf("expected clean peer agent-2, got: %+v", s2)
	}
}

func TestServerKillAllJobsAndImportFindings(t *testing.T) {
	srv, mr, auditBuf := newMockServer(t, false)
	defer srv.Close()
	d := srv.Dispatcher()

	// 1. Start two background jobs and terminate all with kill_all_jobs.
	res1 := callTool(t, d, "start_job", map[string]any{"container_name": "aits-acme", "command": "sleep 60"})
	res2 := callTool(t, d, "start_job", map[string]any{"container_name": "aits-acme", "command": "sleep 60"})
	if res1.IsError || res2.IsError {
		t.Fatalf("start_job failed: res1=%+v res2=%+v", res1, res2)
	}

	kRes := callTool(t, d, "kill_all_jobs", nil)
	if kRes.IsError {
		t.Fatalf("kill_all_jobs failed: %+v", kRes)
	}
	var kOut struct {
		Killed int `json:"killed"`
	}
	if err := json.Unmarshal([]byte(kRes.Content[0].Text), &kOut); err != nil {
		t.Fatalf("unmarshal kill_all_jobs: %v", err)
	}
	if kOut.Killed != 2 {
		t.Fatalf("expected killed=2, got %+v", kOut)
	}
	if !strings.Contains(auditBuf.String(), `"tool":"kill_all_jobs"`) {
		t.Fatalf("expected kill_all_jobs audit event, got:\n%s", auditBuf.String())
	}

	kRes2 := callTool(t, d, "kill_all_jobs", map[string]any{})
	var kOut2 struct {
		Killed int `json:"killed"`
	}
	_ = json.Unmarshal([]byte(kRes2.Content[0].Text), &kOut2)
	if kOut2.Killed != 0 {
		t.Fatalf("expected second kill_all_jobs killed=0, got %+v", kOut2)
	}

	// 2. import_findings rejects unsupported formats before touching container runtime.
	mr.mu.Lock()
	callsBefore := len(mr.calls)
	mr.mu.Unlock()

	for _, badFmt := range []string{"", "xml", "json", "nmap;id"} {
		badRes := callTool(t, d, "import_findings", map[string]any{
			"container_name": "aits-acme",
			"format":         badFmt,
			"content":        "Host: 10.10.20.14 ()\tPorts: 22/open/tcp//ssh///",
		})
		if !badRes.IsError || !strings.Contains(badRes.Content[0].Text, "unsupported format") {
			t.Fatalf("expected format rejection for %q, got: %+v", badFmt, badRes)
		}
	}

	// Oversized content (> 2 MiB) is rejected before container runtime.
	bigRes := callTool(t, d, "import_findings", map[string]any{
		"container_name": "aits-acme",
		"format":         "nmap",
		"content":        strings.Repeat("A", maxImportFindingsBytes+1),
	})
	if !bigRes.IsError || !strings.Contains(bigRes.Content[0].Text, "exceeds max size") {
		t.Fatalf("expected max size rejection, got: %+v", bigRes)
	}

	mr.mu.Lock()
	callsAfterInvalid := len(mr.calls)
	mr.mu.Unlock()
	if callsAfterInvalid != callsBefore {
		t.Fatalf("expected zero container calls on invalid format/size, got %d", callsAfterInvalid-callsBefore)
	}

	// Non-AITS container rejected.
	nonAits := callTool(t, d, "import_findings", map[string]any{
		"container_name": "postgres",
		"format":         "nmap",
		"content":        "Nmap scan report for 10.10.20.14",
	})
	if !nonAits.IsError || !strings.Contains(nonAits.Content[0].Text, "not managed by AITS") {
		t.Fatalf("expected non-AITS rejection, got: %+v", nonAits)
	}

	// Valid imports for nmap, gnmap, and nxc pass stdin directly to `aits-hist import --<fmt> -`.
	for _, tc := range []struct {
		fmtName string
		payload string
	}{
		{"nmap", "Nmap scan report for 10.10.20.14\n22/tcp open ssh"},
		{"gnmap", "Host: 10.10.20.15 ()\tPorts: 80/open/tcp//http///"},
		{"nxc", "SMB 10.10.20.10 445 DC01 [+] corp.local\\svc_sql:Pass123!"},
	} {
		impRes := callTool(t, d, "import_findings", map[string]any{
			"container_name": "aits-acme",
			"format":         tc.fmtName,
			"content":        tc.payload,
		})
		if impRes.IsError {
			t.Fatalf("import_findings(%s) failed: %+v", tc.fmtName, impRes)
		}
		var out map[string]any
		if err := json.Unmarshal([]byte(impRes.Content[0].Text), &out); err != nil {
			t.Fatalf("unmarshal import_findings(%s): %v", tc.fmtName, err)
		}
		if out["format"] != tc.fmtName || out["history_path"] != "/workspace/.aits-history.json" {
			t.Fatalf("unexpected import_findings(%s) output: %+v", tc.fmtName, out)
		}
	}

	mr.mu.Lock()
	defer mr.mu.Unlock()
	if len(mr.stdinLog) < 3 {
		t.Fatalf("expected stdin passed for all 3 imports, got %d", len(mr.stdinLog))
	}
	var sawNmap, sawGnmap, sawNxc bool
	for _, c := range mr.calls {
		joined := strings.Join(c, " ")
		if strings.Contains(joined, "exec -i -w /workspace") && strings.Contains(joined, "aits-acme aits-hist import --nmap -") {
			sawNmap = true
		}
		if strings.Contains(joined, "exec -i -w /workspace") && strings.Contains(joined, "aits-acme aits-hist import --gnmap -") {
			sawGnmap = true
		}
		if strings.Contains(joined, "exec -i -w /workspace") && strings.Contains(joined, "aits-acme aits-hist import --nxc -") {
			sawNxc = true
		}
	}
	if !sawNmap || !sawGnmap || !sawNxc {
		t.Fatalf("expected direct aits-hist import calls for nmap/gnmap/nxc, got calls: %+v", mr.calls)
	}
}

func TestServerImportFindingsOpsecPreFlight(t *testing.T) {
	var evalReqs []guard.EvalRequest
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/evaluate", func(w http.ResponseWriter, r *http.Request) {
		var req guard.EvalRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		evalReqs = append(evalReqs, req)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(guard.EvalResponse{Verdict: guard.VerdictAllow, DecisionID: "dec-imp-1"})
	})
	mux.HandleFunc("/v1/scrub", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Text string `json:"text"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(guard.ScrubResponse{Blocked: false, Scrubbed: req.Text})
	})
	mux.HandleFunc("/v1/screen", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(guard.ScreenResponse{Verdict: guard.VerdictAllow, Allow: true})
	})

	sock := startMockOracleServer(t, mux)
	client, err := guard.NewOpsecClient(sock, 2*time.Second)
	if err != nil {
		t.Fatalf("NewOpsecClient: %v", err)
	}
	srv, _ := newOpsecTestServer(t, client)
	defer srv.Close()

	res := callTool(t, srv.Dispatcher(), "import_findings", map[string]any{
		"container_name": "aits-acme",
		"format":         "nmap",
		"content":        "Nmap scan report for 10.10.20.14\n22/tcp open ssh",
		"agent_id":       "agent-import",
	})
	if res.IsError {
		t.Fatalf("import_findings with Oracle failed: %+v", res)
	}
	if len(evalReqs) != 1 || evalReqs[0].Tool != "import_findings" || evalReqs[0].Command != "aits-hist import --nmap -" {
		t.Fatalf("expected preFlightOpsec for import_findings, got: %+v", evalReqs)
	}
}

func TestServerArgumentAndPromptValidation(t *testing.T) {
	srv, _, _ := newMockServer(t, true)
	defer srv.Close()
	d := srv.Dispatcher()

	// Empty arguments across tools return clear field errors instead of "unexpected end of JSON input".
	for _, tc := range []struct {
		tool string
		want string
	}{
		{"get_container_info", "container_name is required"},
		{"exec_command", "command must not be empty"},
		{"workspace_read", "path must not be empty"},
		{"workspace_write", "path must not be empty"},
	} {
		resp := d.HandleRaw(context.Background(), []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"`+tc.tool+`"}}`))
		if resp == nil || resp.Error != nil {
			t.Fatalf("%s: unexpected RPC error: %+v", tc.tool, resp)
		}
		b, _ := json.Marshal(resp.Result)
		var res protocol.ToolCallResult
		_ = json.Unmarshal(b, &res)
		if !res.IsError || len(res.Content) == 0 || !strings.Contains(res.Content[0].Text, tc.want) {
			t.Fatalf("%s: expected error containing %q, got %+v", tc.tool, tc.want, res)
		}
		if strings.Contains(res.Content[0].Text, "unexpected end of JSON input") {
			t.Fatalf("%s: leaked JSON unmarshal error: %+v", tc.tool, res)
		}
	}

	// workspace_read / workspace_write reject empty path BEFORE authorizeContainer (even with unauthorized container).
	for _, toolName := range []string{"workspace_read", "workspace_write"} {
		res := callTool(t, d, toolName, map[string]any{
			"container_name": "not-allowed-container",
			"path":           "   ",
			"content":        "hi",
		})
		if !res.IsError || len(res.Content) == 0 || !strings.Contains(res.Content[0].Text, "path must not be empty") {
			t.Fatalf("%s empty path: expected 'path must not be empty' before container auth, got %+v", toolName, res)
		}
	}

	// exec_command rejects invalid parser; list_jobs rejects invalid state.
	badParser := callTool(t, d, "exec_command", map[string]any{
		"container_name": "aits-acme",
		"command":        "echo hi",
		"parser":         "bogus_fmt",
	})
	if !badParser.IsError || !strings.Contains(badParser.Content[0].Text, "invalid parser") {
		t.Fatalf("expected invalid parser error, got %+v", badParser)
	}

	badState := callTool(t, d, "list_jobs", map[string]any{"state": "bogus_state"})
	if !badState.IsError || !strings.Contains(badState.Content[0].Text, "invalid state") {
		t.Fatalf("expected invalid state error, got %+v", badState)
	}

	// workflow:* prompt handler validates container and required variables.
	pMissingContainer := d.HandleRaw(context.Background(), []byte(`{"jsonrpc":"2.0","id":2,"method":"prompts/get","params":{"name":"workflow:quick_recon","arguments":{"target":"10.10.10.5"}}}`))
	if pMissingContainer == nil || pMissingContainer.Error == nil || !strings.Contains(pMissingContainer.Error.Message, "container") {
		t.Fatalf("expected missing container prompt error, got %+v", pMissingContainer)
	}
	pMissingTarget := d.HandleRaw(context.Background(), []byte(`{"jsonrpc":"2.0","id":3,"method":"prompts/get","params":{"name":"workflow:quick_recon","arguments":{"container":"aits-acme"}}}`))
	if pMissingTarget == nil || pMissingTarget.Error == nil || !strings.Contains(pMissingTarget.Error.Message, "target") {
		t.Fatalf("expected missing required variable prompt error, got %+v", pMissingTarget)
	}
}
