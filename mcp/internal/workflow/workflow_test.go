package workflow

import (
	"context"
	"errors"
	"os"
	osexec "os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const sampleWorkflowYAML = `
# Sample web recon workflow
name: web_recon
description: "Fast web reconnaissance playbook"

variables:
  - name: target
    description: Target URL or hostname
    required: true
  - name: wordlist
    description: Fuzzing wordlist path
    required: false
    default: /usr/share/wordlists/dirb/common.txt

steps:
  - name: port_scan
    command: "nmap -sV -oX - {{target}}"
    timeout_sec: 120
    parser: nmap
    save_artifact: /workspace/recon/nmap.xml
  - name: dir_fuzz
    command: 'ffuf -u {{target}}/FUZZ -w {{wordlist}} -of json -o -'
    parallel: true
    continue_on_error: true
    timeout_sec: 180
    parser: ffuf
  - name: vuln_scan
    command: |
      nuclei -u {{target}} -jsonl -silent
    parallel: true
    timeout_sec: 180
    parser: nuclei
`

func TestParseYAML(t *testing.T) {
	wf, err := ParseYAML([]byte(sampleWorkflowYAML))
	if err != nil {
		t.Fatalf("ParseYAML failed: %v", err)
	}
	if wf.Name != "web_recon" {
		t.Errorf("want name web_recon, got %q", wf.Name)
	}
	if wf.Description != "Fast web reconnaissance playbook" {
		t.Errorf("unexpected description: %q", wf.Description)
	}
	if len(wf.Variables) != 2 {
		t.Fatalf("want 2 variables, got %d", len(wf.Variables))
	}
	if !wf.Variables[0].Required || wf.Variables[1].Default != "/usr/share/wordlists/dirb/common.txt" {
		t.Errorf("unexpected variables: %#v", wf.Variables)
	}
	if len(wf.Steps) != 3 {
		t.Fatalf("want 3 steps, got %d", len(wf.Steps))
	}
	if wf.Steps[0].TimeoutSec != 120 || wf.Steps[0].Parser != "nmap" || wf.Steps[0].SaveArtifact != "/workspace/recon/nmap.xml" {
		t.Errorf("unexpected step 0: %#v", wf.Steps[0])
	}
	if !wf.Steps[1].Parallel || !wf.Steps[1].ContinueOnError {
		t.Errorf("unexpected step 1 flags: %#v", wf.Steps[1])
	}
	if wf.Steps[2].Command != "nuclei -u {{target}} -jsonl -silent" {
		t.Errorf("unexpected block scalar command: %q", wf.Steps[2].Command)
	}
}

func TestParseYAMLValidationErrors(t *testing.T) {
	cases := []struct {
		name string
		yaml string
	}{
		{"missing_name", "steps:\n  - name: s1\n    command: echo hi\n"},
		{"no_steps", "name: empty\nsteps: []\n"},
		{"bad_timeout", "name: bad\nsteps:\n  - name: s1\n    command: echo hi\n    timeout_sec: -5\n"},
		{"bad_bool", "name: bad\nsteps:\n  - name: s1\n    command: echo hi\n    parallel: maybe\n"},
		{"missing_command", "name: bad\nsteps:\n  - name: s1\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseYAML([]byte(tc.yaml)); err == nil {
				t.Errorf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestLoadDir(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "b_second.yaml"), []byte("name: second\nsteps:\n  - name: s1\n    command: echo 2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "a_first.yml"), []byte("name: first\nsteps:\n  - name: s1\n    command: echo 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "README.txt"), []byte("ignored"), 0o644); err != nil {
		t.Fatal(err)
	}

	wfs, err := LoadDir(dir)
	if err != nil {
		t.Fatalf("LoadDir failed: %v", err)
	}
	if len(wfs) != 2 || wfs[0].Name != "first" || wfs[1].Name != "second" {
		t.Fatalf("unexpected loaded workflows: %#v", wfs)
	}
}

func TestRunVariableValidationAndInjectionRejection(t *testing.T) {
	wf := Workflow{
		Name: "inject_test",
		Variables: []VarSpec{
			{Name: "target", Required: true},
			{Name: "raw_filter", Required: false, AllowShellMeta: true},
		},
		Steps: []Step{
			{Name: "scan", Command: "nmap {{target}}"},
		},
	}

	called := false
	execFn := func(ctx context.Context, cmd string, timeout time.Duration) (string, string, int, error) {
		called = true
		return "ok", "", 0, nil
	}

	// Missing required var.
	if _, err := Run(context.Background(), wf, map[string]string{}, execFn); err == nil {
		t.Fatalf("expected error for missing required var")
	}

	// Shell metacharacter injections must be rejected before executing anything.
	injections := []string{
		"10.10.10.10; id",
		"10.10.10.10 | cat /etc/passwd",
		"$(whoami)",
		"`id`",
		"10.10.10.10 && rm -rf /",
		"10.10.10.10\nid",
		"10.10.10.10' ; echo pwn",
	}
	for _, bad := range injections {
		if _, err := Run(context.Background(), wf, map[string]string{"target": bad}, execFn); err == nil {
			t.Errorf("expected injection %q to be rejected", bad)
		}
	}
	if called {
		t.Fatalf("executor should never have been invoked on invalid variables")
	}

	// Valid target + explicitly allowed shell meta var should succeed.
	res, err := Run(context.Background(), wf, map[string]string{
		"target":     "https://app.acme.local:8443/api/v1",
		"raw_filter": "status=200|301",
	}, execFn)
	if err != nil {
		t.Fatalf("expected valid vars to pass, got: %v", err)
	}
	if !res.Success || !called {
		t.Fatalf("expected workflow success")
	}
}

func TestWorkflowSingleQuoteEscapeFlagInjectionAndWorkspaceConfinement(t *testing.T) {
	// 1. Flag injection (leading '-'), whitespace, and globs rejected in standard vars.
	wf := Workflow{
		Name: "hardening_test",
		Variables: []VarSpec{
			{Name: "target", Required: true},
			{Name: "out_dir", Default: "/workspace/recon/test"},
		},
		Steps: []Step{
			{Name: "scan", Command: "nmap -oX {{out_dir}}/out.xml {{target}}", SaveArtifact: "{{out_dir}}/out.xml"},
		},
	}
	nopExec := func(ctx context.Context, cmd string, timeout time.Duration) (string, string, int, error) {
		return "ok", "", 0, nil
	}

	for _, bad := range []string{"-oX", "--script=vuln", "10.0.0.1 --script=evil", "10.0.0.1\t-p80", "10.0.0.*", "host?.local", "host[0-9]"} {
		if _, err := Run(context.Background(), wf, map[string]string{"target": bad}, nopExec); err == nil {
			t.Errorf("expected standard variable %q to be rejected", bad)
		}
	}

	// 2. out_dir outside /workspace rejected.
	for _, badDir := range []string{"/tmp/pwn", "/etc", "/workspace/../etc"} {
		if _, err := Run(context.Background(), wf, map[string]string{"target": "10.0.0.1", "out_dir": badDir}, nopExec); err == nil {
			t.Errorf("expected out_dir %q outside /workspace to be rejected", badDir)
		}
	}

	// 3. save_artifact outside /workspace rejected even with non-out_dir variable.
	badArtWF := Workflow{
		Name:      "bad_art",
		Variables: []VarSpec{{Name: "dir", Required: true}},
		Steps:     []Step{{Name: "s1", Command: "echo hi", SaveArtifact: "{{dir}}/loot.txt"}},
	}
	if _, err := Run(context.Background(), badArtWF, map[string]string{"dir": "/tmp/escape"}, nopExec); err == nil {
		t.Fatal("expected save_artifact outside /workspace to be rejected")
	}

	// 4. Built-in ad_bloodhound_collect safely escapes single quotes inside '...' for allow_shell_meta password.
	rawYAML, err := os.ReadFile(filepath.Join("..", "..", "workflows", "ad_bloodhound_collect.yml"))
	if err != nil {
		t.Fatalf("read ad_bloodhound_collect.yml: %v", err)
	}
	bhWF, err := ParseYAML(rawYAML)
	if err != nil {
		t.Fatalf("ParseYAML ad_bloodhound_collect: %v", err)
	}
	evilPass := "P@ss'w0rd$(id)'"
	var cmds []string
	_, err = Run(context.Background(), bhWF, map[string]string{
		"domain":   "corp.local",
		"dc_ip":    "10.10.10.5",
		"username": "svc_audit",
		"password": evilPass,
	}, func(ctx context.Context, cmd string, timeout time.Duration) (string, string, int, error) {
		cmds = append(cmds, cmd)
		return "ok", "", 0, nil
	})
	if err != nil {
		t.Fatalf("ad_bloodhound_collect failed with single-quote password: %v", err)
	}
	wantEscaped := `-p 'P@ss'\''w0rd$(id)'\'''`
	if len(cmds) < 4 || !strings.Contains(cmds[2], wantEscaped) || !strings.Contains(cmds[3], wantEscaped) {
		t.Fatalf("expected safely escaped password %s in ldap_check & bloodhound_collect, got:\n%v", wantEscaped, cmds)
	}

	// Confirm POSIX sh parses the escaped single-quoted literal back to the exact password with zero command execution.
	renderedExpr := strings.TrimPrefix(wantEscaped, "-p ")
	out, err := osexec.Command("sh", "-c", "printf '%s' "+renderedExpr).Output()
	if err != nil || string(out) != evilPass {
		t.Fatalf("sh parsed escaped password as %q (err=%v), want %q", string(out), err, evilPass)
	}
}

func TestRunSequentialAndParallelAndParser(t *testing.T) {
	wf, err := ParseYAML([]byte(sampleWorkflowYAML))
	if err != nil {
		t.Fatalf("ParseYAML failed: %v", err)
	}

	var mu sync.Mutex
	var order []string
	var activeParallel atomic.Int32
	var maxParallel atomic.Int32
	barrier := make(chan struct{})
	var arrived atomic.Int32

	nmapXML := `<?xml version="1.0"?><nmaprun scanner="nmap"><host><status state="up"/><address addr="10.10.10.10" addrtype="ipv4"/><ports><port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port></ports></host></nmaprun>`
	ffufJSON := `{"commandline":"ffuf","results":[{"status":200,"length":100,"words":10,"lines":2,"url":"http://10.10.10.10/login"}]}`
	nucleiJSONL := `{"template-id":"test-cve","host":"http://10.10.10.10","matched-at":"http://10.10.10.10","info":{"name":"Test CVE","severity":"high"}}`

	execFn := func(ctx context.Context, cmd string, timeout time.Duration) (string, string, int, error) {
		switch {
		case strings.HasPrefix(cmd, "nmap"):
			mu.Lock()
			order = append(order, "nmap")
			mu.Unlock()
			return nmapXML, "", 0, nil
		case strings.HasPrefix(cmd, "ffuf"):
			cur := activeParallel.Add(1)
			if cur > maxParallel.Load() {
				maxParallel.Store(cur)
			}
			if arrived.Add(1) == 2 {
				close(barrier)
			}
			select {
			case <-barrier:
			case <-time.After(2 * time.Second):
			}
			activeParallel.Add(-1)
			return ffufJSON, "", 0, nil
		case strings.HasPrefix(cmd, "nuclei"):
			cur := activeParallel.Add(1)
			if cur > maxParallel.Load() {
				maxParallel.Store(cur)
			}
			if arrived.Add(1) == 2 {
				close(barrier)
			}
			select {
			case <-barrier:
			case <-time.After(2 * time.Second):
			}
			activeParallel.Add(-1)
			return nucleiJSONL, "", 0, nil
		default:
			return "", "unknown cmd", 1, nil
		}
	}

	res, err := Run(context.Background(), wf, map[string]string{"target": "http://10.10.10.10"}, execFn)
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if !res.Success {
		t.Fatalf("expected Success=true")
	}
	if maxParallel.Load() < 2 {
		t.Errorf("expected parallel steps to run concurrently (maxParallel=%d)", maxParallel.Load())
	}
	if len(res.Steps) != 3 {
		t.Fatalf("want 3 step results, got %d", len(res.Steps))
	}
	if res.Steps[0].Name != "port_scan" || res.Steps[1].Name != "dir_fuzz" || res.Steps[2].Name != "vuln_scan" {
		t.Errorf("step results out of order: %#v", res.Steps)
	}
	if res.Steps[0].Summary == nil || res.Steps[0].Summary.Format != "nmap" || !strings.Contains(res.Steps[0].Summary.Text, "443/tcp") {
		t.Errorf("expected parsed nmap summary, got: %#v", res.Steps[0].Summary)
	}
	if res.Steps[1].Summary == nil || res.Steps[1].Summary.Format != "ffuf" {
		t.Errorf("expected parsed ffuf summary, got: %#v", res.Steps[1].Summary)
	}
	if res.Steps[2].Summary == nil || res.Steps[2].Summary.Format != "nuclei" {
		t.Errorf("expected parsed nuclei summary, got: %#v", res.Steps[2].Summary)
	}
}

func TestRunContinueOnError(t *testing.T) {
	wf := Workflow{
		Name: "continue_test",
		Steps: []Step{
			{Name: "soft_fail", Command: "cmd1", ContinueOnError: true},
			{Name: "succeed", Command: "cmd2"},
			{Name: "hard_fail", Command: "cmd3", ContinueOnError: false},
			{Name: "never_runs", Command: "cmd4"},
		},
	}

	var ran []string
	execFn := func(ctx context.Context, cmd string, timeout time.Duration) (string, string, int, error) {
		ran = append(ran, cmd)
		switch cmd {
		case "cmd1":
			return "", "non-fatal err", 1, nil
		case "cmd2":
			return "ok", "", 0, nil
		case "cmd3":
			return "", "fatal err", 2, nil
		default:
			return "ok", "", 0, nil
		}
	}

	res, err := Run(context.Background(), wf, nil, execFn)
	if err == nil {
		t.Fatalf("expected fatal error from hard_fail")
	}
	if res == nil || res.Success {
		t.Fatalf("expected non-nil failed result")
	}
	if len(ran) != 3 || ran[0] != "cmd1" || ran[1] != "cmd2" || ran[2] != "cmd3" {
		t.Errorf("expected cmd1, cmd2, cmd3 to run and cmd4 to be skipped; ran=%v", ran)
	}
	if res.Steps[0].Error == "" || res.Steps[1].Error != "" || res.Steps[2].Error == "" {
		t.Errorf("unexpected step error states: %#v", res.Steps)
	}
}

func TestRunCancellation(t *testing.T) {
	wf := Workflow{
		Name: "cancel_test",
		Steps: []Step{
			{Name: "step1", Command: "cmd1"},
			{Name: "step2", Command: "cmd2"},
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	execFn := func(ctx context.Context, cmd string, timeout time.Duration) (string, string, int, error) {
		if cmd == "cmd1" {
			cancel()
			return "done", "", 0, nil
		}
		return "", "", 1, errors.New("should not run after cancel")
	}

	res, err := Run(ctx, wf, nil, execFn)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if res == nil || res.Success || len(res.Steps) != 1 {
		t.Fatalf("unexpected cancel result: %#v", res)
	}
}

func TestLoadBuiltinWorkflows(t *testing.T) {
	wfs, err := LoadDir(filepath.Join("..", "..", "workflows"))
	if err != nil {
		t.Fatalf("LoadDir built-in workflows failed: %v", err)
	}
	want := map[string]bool{
		"web_recon":             false,
		"subdomain_enum":        false,
		"smb_enum":              false,
		"ad_bloodhound_collect": false,
	}
	for _, wf := range wfs {
		if _, ok := want[wf.Name]; ok {
			want[wf.Name] = true
		}
		if len(wf.Steps) == 0 {
			t.Errorf("workflow %q has no steps", wf.Name)
		}
	}
	for name, found := range want {
		if !found {
			t.Errorf("built-in workflow %q not loaded", name)
		}
	}
}
