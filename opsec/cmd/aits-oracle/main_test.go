package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aits/opsec/internal/eval"
	"github.com/aits/opsec/internal/judge"
	"github.com/aits/opsec/internal/kb"
	"github.com/aits/opsec/internal/roe"
	"github.com/aits/opsec/internal/scrub"
	"github.com/aits/opsec/internal/server"
	"github.com/aits/tui"
)

func TestCLI_InitAndValidateRoE(t *testing.T) {
	dir := t.TempDir()
	roePath := filepath.Join(dir, "roe.yml")

	if code := run([]string{"init-roe", "--out", roePath, "--name", "cli-test"}); code != 0 {
		t.Fatalf("init-roe exited %d, want 0", code)
	}
	fi, err := os.Stat(roePath)
	if err != nil {
		t.Fatalf("roe.yml not created: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("roe.yml perms = %o, want 0600", fi.Mode().Perm())
	}

	if code := run([]string{"validate-roe", "--file", roePath}); code != 0 {
		t.Fatalf("validate-roe exited %d, want 0", code)
	}

	// Missing roe.yml must fail
	if code := run([]string{"validate-roe", "--file", filepath.Join(dir, "missing.yml")}); code == 0 {
		t.Fatal("validate-roe on missing file should exit non-zero")
	}
}

func TestCLI_EvaluateFailClosedOnMissingRoEAndUnreachableSocket(t *testing.T) {
	dir := t.TempDir()
	if code := run([]string{"evaluate", "--roe", filepath.Join(dir, "missing.yml"), "--command", "nmap -sS 10.10.20.14"}); code != 1 {
		t.Fatalf("evaluate with missing roe.yml exited %d, want 1 (DENY)", code)
	}
	if code := run([]string{"evaluate", "--socket", filepath.Join(dir, "missing.sock"), "--command", "nmap -sS 10.10.20.14"}); code != 1 {
		t.Fatalf("evaluate with unreachable socket exited %d, want 1 (DENY)", code)
	}
}

func TestCLI_ScrubHardBlockAndVersion(t *testing.T) {
	if code := run([]string{"version"}); code != 0 {
		t.Fatalf("version exited %d, want 0", code)
	}
	if code := run([]string{"scrub", "--input", "-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----"}); code != 1 {
		t.Fatalf("scrub on PEM private key exited %d, want 1 (blocked)", code)
	}
}

func TestCLI_LintSARIFAndText(t *testing.T) {
	dir := t.TempDir()
	wf := filepath.Join(dir, "wf.yml")
	if err := os.WriteFile(wf, []byte("name: t\nsteps:\n  - name: s1\n    command: \"impacket-psexec acme.local/u@10.10.20.14\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := run([]string{"lint", "--format", "sarif", wf}); code != 0 {
		t.Fatalf("lint sarif exited %d, want 0", code)
	}
	if code := run([]string{"lint", "--format", "text", wf}); code != 0 {
		t.Fatalf("lint text exited %d, want 0", code)
	}
	if code := run([]string{"lint"}); code != 1 {
		t.Fatalf("lint with no files exited %d, want 1", code)
	}
}

func TestCLI_AskVerdictAgentVsHuman(t *testing.T) {
	resp := eval.Response{
		Verdict:    eval.VerdictAsk,
		DecisionID: "dec-ask-1234",
		NoiseScore: 78,
		Reason:     "noise score 78 exceeds stealth posture threshold 40",
	}

	// Agent callers (mcp, agent, studio) must fail-closed with exit code 2 and emit decision_id
	for _, caller := range []string{"mcp", "agent", "studio"} {
		var errBuf bytes.Buffer
		code := handleAskVerdictWithTTY(resp, caller, true, false, "", strings.NewReader("y\n"), &errBuf, false)
		if code != 2 {
			t.Fatalf("caller %q: expected exit 2, got %d", caller, code)
		}
		if !strings.Contains(errBuf.String(), resp.DecisionID) {
			t.Fatalf("caller %q: expected decision_id %s in stderr %q", caller, resp.DecisionID, errBuf.String())
		}
	}

	// Non-interactive flag for human caller must also fail-closed with exit code 2
	var nonIntErr bytes.Buffer
	if code := handleAskVerdictWithTTY(resp, "cli", false, true, "", strings.NewReader("y\n"), &nonIntErr, false); code != 2 {
		t.Fatalf("non-interactive human: expected exit 2, got %d", code)
	}

	// Interactive human approval with reason -> exit 0 and audit log entry
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	var approveErr bytes.Buffer
	if code := handleAskVerdictWithTTY(resp, "cli", true, false, auditPath, strings.NewReader("y approved for DC check\n"), &approveErr, false); code != 0 {
		t.Fatalf("human approve: expected exit 0, got %d", code)
	}
	data, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	if !strings.Contains(string(data), "approved") || !strings.Contains(string(data), "approved for DC check") {
		t.Fatalf("audit log missing operator approval/reason: %s", string(data))
	}

	// Interactive human denial -> exit 2
	var denyErr bytes.Buffer
	if code := handleAskVerdictWithTTY(resp, "cli", true, false, auditPath, strings.NewReader("n too noisy\n"), &denyErr, false); code != 2 {
		t.Fatalf("human deny: expected exit 2, got %d", code)
	}
}

func TestCLI_FormatEvaluateTTY_80And120Cols_AndNoColor(t *testing.T) {
	resp := eval.Response{
		Verdict:           eval.VerdictAsk,
		DecisionID:        "dec-7f2a9c10",
		RoEHash:           "sha256:9f3a1c8e77001122",
		ContextHash:       "sha256:aa11bb22cc33dd44",
		NoiseScore:        82,
		BurstRate1m:       12,
		CoverageStatus:    "unmatched_unknown_risk",
		Posture:           "standard",
		Threshold:         75,
		MitreIDs:          []string{"T1046"},
		MatchedDetections: []string{"sigma:net_port_scan_high_rate", "kb:nmap_aggressive"},
		SaferAlternatives: []string{"nmap -sS -T2 --top-ports 100 10.10.10.12"},
		Reason:            "Noise score 82 exceeds standard threshold (75)",
		Receipt: eval.DecisionReceipt{
			ReceiptHash: "sha256:4b8e91d0c2a7f319",
		},
	}

	// Plain / NO_COLOR theme at 80 and 120 cols
	for _, width := range []int{80, 120} {
		out := formatEvaluateTTY(resp, width, tui.PlainTheme())
		if strings.Contains(out, "\x1b[") {
			t.Fatalf("width %d PlainTheme leaked ANSI escapes: %q", width, out)
		}
		for _, line := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
			if vw := tui.VisibleWidth(line); vw > width {
				t.Fatalf("width %d: line visible width %d exceeds %d: %q", width, vw, width, line)
			}
		}
		// Plain NoiseMeter uses '#' and '-'
		if !strings.Contains(out, "[########--] 82/75") {
			t.Fatalf("width %d: missing plain NoiseMeter in %q", width, out)
		}
		for _, want := range []string{"ASK", "aits-oracle", "posture=standard", "reason", "mitre", "T1046", "detections", "coverage", "unmatched_unknown_risk", "burst", "12/min", "safer", "receipt"} {
			if !strings.Contains(out, want) {
				t.Fatalf("width %d: missing %q in output:\n%s", width, want, out)
			}
		}
	}

	// TrueColor theme at 120 cols + NO_COLOR env check
	colorOut := formatEvaluateTTY(resp, 120, tui.NewTheme(true, true))
	if !strings.Contains(colorOut, "\x1b[") {
		t.Fatalf("expected ANSI sequences in color mode, got %q", colorOut)
	}
	if !strings.Contains(colorOut, "████████░░") {
		t.Fatalf("expected Unicode NoiseMeter bar in color mode, got %q", colorOut)
	}
	for _, line := range strings.Split(strings.TrimSuffix(colorOut, "\n"), "\n") {
		if vw := tui.VisibleWidth(line); vw > 120 {
			t.Fatalf("color 120: line visible width %d exceeds 120: %q", vw, line)
		}
	}

	t.Setenv("NO_COLOR", "1")
	if tui.DetectTheme(os.Stdout).Color() {
		t.Fatal("NO_COLOR=1 should disable color in DetectTheme")
	}
}

func TestCLI_FormatStatusTTY(t *testing.T) {
	st := server.StatusResponse{
		Status:         "ok",
		Version:        "0.1.0",
		Socket:         "/home/user/.aits/opsec.sock",
		RoELoaded:      true,
		Engagement:     "acme-2026",
		Posture:        "stealth",
		RoEHash:        "sha256:deadbeef1234",
		RequireVPN:     true,
		VPNActiveIface: "tun0",
		VPNOK:          true,
		KBRuleCount:    42,
		BurstRate1m:    5,
		JudgeEnabled:   true,
		CloudLLMPolicy: "pseudonymize",
	}

	for _, width := range []int{80, 120} {
		out := formatStatusTTY(st, width, tui.PlainTheme())
		for _, line := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
			if vw := tui.VisibleWidth(line); vw > width {
				t.Fatalf("status width %d: line visible width %d exceeds %d: %q", width, vw, width, line)
			}
		}
		for _, want := range []string{"OK", "0600", "acme-2026", "stealth", "tun0", "42", "5", "on", "pseudonymize", "sha256:deadbeef1234"} {
			if !strings.Contains(out, want) {
				t.Fatalf("status width %d: missing %q in:\n%s", width, want, out)
			}
		}
	}
}

func TestCLI_FormatValidateRoEAndKBSearchTTY(t *testing.T) {
	r := &roe.RoE{
		EngagementName: "acme-internal",
		Posture:        roe.PostureStandard,
		InScope:        []string{"10.10.20.0/24"},
		OutOfScope:     []string{"10.10.99.0/24"},
		RequireVPN:     true,
		CloudLLMPolicy: roe.CloudPolicyPseudonymize,
		RoEHash:        "sha256:abcdef0123456789",
	}
	roeOut := formatValidateRoETTY("roe.yml", r, 100, tui.PlainTheme())
	for _, want := range []string{"PASS", "acme-internal", "standard", "75", "1 in-scope, 1 out-of-scope", "true", "pseudonymize"} {
		if !strings.Contains(roeOut, want) {
			t.Fatalf("validate-roe TTY missing %q in:\n%s", want, roeOut)
		}
	}

	matches := []kb.Match{
		{
			ID:                "kb_nmap_all_ports",
			Name:              "Full-port SYN scan",
			Tool:              "nmap",
			Severity:          "high",
			NoiseScore:        82,
			MitreIDs:          []string{"T1046"},
			Telemetry:         []string{"network"},
			Detections:        []string{"sigma:net_port_scan"},
			SaferAlternatives: []string{"nmap -sS -T2 --top-ports 100 10.10.10.12"},
		},
	}
	kbOut := formatKBSearchTTY(matches, 100, tui.PlainTheme(), true)
	for _, want := range []string{"ID", "NAME", "NOISE", "kb_nmap_all_ports", "safer [kb_nmap_all_ports]: nmap -sS -T2 --top-ports 100 10.10.10.12"} {
		if !strings.Contains(kbOut, want) {
			t.Fatalf("kb search TTY missing %q in:\n%s", want, kbOut)
		}
	}
}

func captureStdout(t *testing.T, fn func() int) (int, string) {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	code := fn()
	_ = w.Close()
	os.Stdout = old
	var buf bytes.Buffer
	_, _ = io.Copy(&buf, r)
	_ = r.Close()
	return code, buf.String()
}

func TestCLI_NonTTYAndJSONBackwardCompatibility(t *testing.T) {
	dir := t.TempDir()
	roePath := filepath.Join(dir, "roe.yml")
	if code := run([]string{"init-roe", "--out", roePath, "--name", "compat-test"}); code != 0 {
		t.Fatalf("init-roe exited %d", code)
	}

	// validate-roe on non-TTY stdout (pipe) must emit valid JSON even without --json
	code, out := captureStdout(t, func() int {
		return run([]string{"validate-roe", "--file", roePath})
	})
	if code != 0 {
		t.Fatalf("validate-roe exited %d, want 0", code)
	}
	var roeSummary map[string]any
	if err := json.Unmarshal([]byte(out), &roeSummary); err != nil {
		t.Fatalf("validate-roe non-TTY did not emit valid JSON: %v\noutput:\n%s", err, out)
	}
	if roeSummary["valid"] != true {
		t.Fatalf("validate-roe JSON valid != true: %v", roeSummary)
	}

	// evaluate with --json and missing roe.yml must emit valid JSON and exit 1
	code, evalOut := captureStdout(t, func() int {
		return run([]string{"evaluate", "--json", "--roe", filepath.Join(dir, "missing.yml"), "--command", "nmap -sS 10.10.20.14"})
	})
	if code != 1 {
		t.Fatalf("evaluate --json exited %d, want 1", code)
	}
	var evalResp eval.Response
	if err := json.Unmarshal([]byte(evalOut), &evalResp); err != nil {
		t.Fatalf("evaluate --json did not emit valid JSON: %v\noutput:\n%s", err, evalOut)
	}
	if evalResp.Verdict != eval.VerdictDeny {
		t.Fatalf("expected DENY verdict, got %q", evalResp.Verdict)
	}

	// kb search --json on unmatched query must emit [] rather than null
	code, kbOut := captureStdout(t, func() int {
		return run([]string{"kb", "search", "--json", "zzznonexistentquery9999"})
	})
	if code != 0 {
		t.Fatalf("kb search --json exited %d, want 0", code)
	}
	if strings.TrimSpace(kbOut) != "[]" {
		t.Fatalf("kb search --json empty result = %q, want []", strings.TrimSpace(kbOut))
	}
}

func TestCLI_RenderOracleTUILines(t *testing.T) {
	st := &server.StatusResponse{
		Status:         "ok",
		Posture:        "standard",
		VPNOK:          true,
		VPNActiveIface: "tun0",
		KBRuleCount:    18,
		JudgeEnabled:   true,
	}
	receipts := []eval.DecisionReceipt{
		{
			DecisionID: "dec-7f2a9c10",
			Timestamp:  "2026-12-15T23:30:12Z",
			Caller:     "cli",
			Verdict:    eval.VerdictAsk,
			NoiseScore: 82,
			MitreIDs:   []string{"T1046"},
		},
	}
	lines := renderOracleTUILines(st, nil, receipts, "/tmp/opsec.sock", 1, 100, 12, tui.PlainTheme())
	joined := strings.Join(lines, "\n")
	for _, want := range []string{"aits-oracle tui", "uds:/tmp/opsec.sock (0600)", "roe:standard", "vpn:tun0", "kb:18", "judge:on", "dec-7f2a9c10", "T1046", "receipts:1"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("renderOracleTUILines missing %q in:\n%s", want, joined)
		}
	}
	for _, line := range lines {
		if vw := tui.VisibleWidth(line); vw > 100 {
			t.Fatalf("TUI line visible width %d exceeds 100: %q", vw, line)
		}
	}
}

func TestCLI_AskVerdictWithRenderedTTY(t *testing.T) {
	resp := eval.Response{
		Verdict:    eval.VerdictAsk,
		DecisionID: "dec-ask-9999",
		NoiseScore: 82,
		Reason:     "noise score 82 exceeds standard posture threshold 75",
	}

	var ttyErr bytes.Buffer
	code := handleAskVerdictWithTTY(resp, "cli", true, false, "", strings.NewReader("n\n"), &ttyErr, true)
	if code != 2 {
		t.Fatalf("expected exit 2, got %d", code)
	}
	if strings.Contains(ttyErr.String(), "OPSEC ASK [") {
		t.Fatalf("renderedTTY=true should skip redundant OPSEC ASK header, got: %q", ttyErr.String())
	}
	if !strings.Contains(ttyErr.String(), "Proceed with ASK override? [y/N/reason]: ") {
		t.Fatalf("renderedTTY=true missing crisp prompt, got: %q", ttyErr.String())
	}

	var nonTTYErr bytes.Buffer
	code = handleAskVerdictWithTTY(resp, "cli", true, false, "", strings.NewReader("n\n"), &nonTTYErr, false)
	if code != 2 {
		t.Fatalf("expected exit 2, got %d", code)
	}
	if !strings.Contains(nonTTYErr.String(), "OPSEC ASK [decision_id=dec-ask-9999, noise=82]:") {
		t.Fatalf("renderedTTY=false should include OPSEC ASK header, got: %q", nonTTYErr.String())
	}
}

func TestCLI_TUINonTTYOfflineFallback(t *testing.T) {
	missingSock := "/tmp/aits-missing-test.sock"
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")

	origStdout := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	os.Stdout = w
	code := cmdTUI([]string{"--socket", missingSock, "--audit-log", auditPath})
	_ = w.Close()
	os.Stdout = origStdout

	var buf bytes.Buffer
	_, _ = buf.ReadFrom(r)
	_ = r.Close()

	if code != 0 {
		t.Fatalf("cmdTUI non-TTY offline expected exit 0, got %d (out=%q)", code, buf.String())
	}
	out := buf.String()
	for _, want := range []string{"aits-oracle tui", "roe:offline", "(no decision receipts in audit log)", "receipts:0"} {
		if !strings.Contains(out, want) {
			t.Fatalf("cmdTUI offline output missing %q in:\n%s", want, out)
		}
	}
}

func TestCLI_SessionSubcommand(t *testing.T) {
	dir := t.TempDir()
	r, err := roe.Parse([]byte(roe.Template("cli-session")))
	if err != nil {
		t.Fatal(err)
	}
	ev := eval.NewEvaluator(r, nil, nil)
	jc, err := judge.NewClient(judge.Config{
		Enabled:    false,
		SocketPath: filepath.Join(dir, "judge.sock"),
	})
	if err != nil {
		t.Fatal(err)
	}
	ev.Judge = jc

	sc, err := scrub.New(scrub.Options{RoE: r, MapPath: filepath.Join(dir, "map.json")})
	if err != nil {
		t.Fatal(err)
	}

	sock := filepath.Join(dir, "opsec.sock")
	srv := server.NewServer(sock, Version, ev, sc, nil)
	if err := srv.Listen(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Serve(ctx) }()

	// Wait briefly for server readiness
	client := server.NewClient(sock, time.Second)
	for i := 0; i < 20; i++ {
		if _, err := client.Status(ctx); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	if code := run([]string{"session", "off", "--socket", sock, "--json"}); code != 0 {
		t.Fatalf("session off exited %d, want 0", code)
	}
	st, err := client.Status(ctx)
	if err != nil || st.OracleEnabled {
		t.Fatalf("expected oracle_enabled=false after session off, got %+v (err=%v)", st, err)
	}

	if code := run([]string{"session", "--socket", sock, "on", "--json"}); code != 0 {
		t.Fatalf("session on exited %d, want 0", code)
	}
	st, err = client.Status(ctx)
	if err != nil || !st.OracleEnabled {
		t.Fatalf("expected oracle_enabled=true after session on, got %+v (err=%v)", st, err)
	}

	if code := run([]string{"session", "tier2", "on", "--socket", sock, "--json"}); code != 0 {
		t.Fatalf("session tier2 on exited %d, want 0", code)
	}
	st, err = client.Status(ctx)
	if err != nil || !st.JudgeEnabled {
		t.Fatalf("expected judge_enabled=true after session tier2 on, got %+v (err=%v)", st, err)
	}

	if code := run([]string{"session", "tier2", "off", "--socket", sock, "--json"}); code != 0 {
		t.Fatalf("session tier2 off exited %d, want 0", code)
	}
	st, err = client.Status(ctx)
	if err != nil || st.JudgeEnabled {
		t.Fatalf("expected judge_enabled=false after session tier2 off, got %+v (err=%v)", st, err)
	}

	if code := run([]string{"session", "status", "--socket", sock, "--json"}); code != 0 {
		t.Fatalf("session status exited %d, want 0", code)
	}

	// Invalid usage
	if code := run([]string{"session"}); code != 1 {
		t.Fatalf("session with no args exited %d, want 1", code)
	}
	if code := run([]string{"session", "tier2"}); code != 1 {
		t.Fatalf("session tier2 with no arg exited %d, want 1", code)
	}
}

func TestCLI_ServeRejectsTCPJudgeSocket(t *testing.T) {
	dir := t.TempDir()
	roePath := filepath.Join(dir, "roe.yml")
	if err := os.WriteFile(roePath, []byte(roe.Template("tcp-reject")), 0o600); err != nil {
		t.Fatal(err)
	}
	code := run([]string{
		"serve",
		"--roe", roePath,
		"--socket", filepath.Join(dir, "opsec.sock"),
		"--judge-socket", "http://127.0.0.1:8080",
		"--judge-enabled",
	})
	if code != 1 {
		t.Fatalf("expected serve with TCP judge-socket to fail with exit 1, got %d", code)
	}
}

func TestCLI_EvaluateFailClosedKBDirAndJudgeWiring(t *testing.T) {
	dir := t.TempDir()
	roePath := filepath.Join(dir, "roe.yml")
	if err := os.WriteFile(roePath, []byte("engagement_name: cli-kb\nposture: stealth\nin_scope: [10.10.20.0/24]\nrequire_vpn: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Explicit --kb-dir that fails to load must fail closed (exit 1).
	code := run([]string{"evaluate", "--roe", roePath, "--kb-dir", filepath.Join(dir, "missing-kb"), "--command", "echo hi"})
	if code != 1 {
		t.Fatalf("evaluate with invalid --kb-dir exited %d, want 1", code)
	}

	// Direct evaluate with judge enabled in roe.yml wires ev.Judge (unreachable socket -> ASK -> exit 2 non-interactive).
	roeJudgePath := filepath.Join(dir, "roe-judge.yml")
	roeJudge := "engagement_name: cli-judge\nposture: stealth\nin_scope: [10.10.20.0/24]\nrequire_vpn: false\njudge_enabled: true\njudge_socket: " + filepath.Join(dir, "missing-judge.sock") + "\njudge_timeout_ms: 50\n"
	if err := os.WriteFile(roeJudgePath, []byte(roeJudge), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out := captureStdout(t, func() int {
		return run([]string{"evaluate", "--json", "--roe", roeJudgePath, "--command", "echo unmatched-cmd"})
	})
	if code != 2 {
		t.Fatalf("evaluate with enabled unreachable judge exited %d, want 2 (ASK); out=%s", code, out)
	}
	var resp eval.Response
	if err := json.Unmarshal([]byte(out), &resp); err != nil {
		t.Fatalf("unmarshal evaluate JSON: %v", err)
	}
	if !resp.JudgeEnabled || resp.Verdict != eval.VerdictAsk {
		t.Fatalf("expected judge_enabled=true and ASK verdict, got %+v", resp)
	}
}
