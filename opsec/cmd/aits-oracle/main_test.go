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
	"github.com/aits/opsec/internal/telemetry"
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
		// Plain NoiseMeter uses '#' and '-' scaled against threshold (82/75 -> full bar)
		if !strings.Contains(out, "[##########] 82/75") {
			t.Fatalf("width %d: missing plain NoiseMeter in %q", width, out)
		}
		for _, want := range []string{"ASK", "aits-oracle", "posture=standard", "dec-7f2a9c10", "reason", "mitre", "T1046", "detections", "coverage", "unmatched_unknown_risk", "burst", "12/min", "safer", "aits-oracle approvals approve dec-7f2a9c10", "receipt"} {
			if !strings.Contains(out, want) {
				t.Fatalf("width %d: missing %q in output:\n%s", width, want, out)
			}
		}
	}

	// Verify 20-char decision_id is NOT clipped at 80 cols, burst 1/min is not warned, and taint/judge fields render.
	richResp := eval.Response{
		Verdict:         eval.VerdictAsk,
		DecisionID:      "dec-0123456789abcdef",
		Posture:         "stealth",
		NoiseScore:      20,
		Threshold:       40,
		BurstRate1m:     1,
		Tainted:         true,
		TaintIDs:        []string{"taint-web-1"},
		JudgeVerdict:    "ASK",
		JudgeLatencyMS:  19,
		JudgeConfidence: 0.77,
		Reason:          "CaMeL taint policy",
	}
	richPlain80 := formatEvaluateTTY(richResp, 80, tui.PlainTheme())
	for _, want := range []string{"dec-0123456789abcdef", "taint-web-1", "ASK", "19ms", "conf=0.77", "aits-oracle approvals approve dec-0123456789abcdef"} {
		if !strings.Contains(richPlain80, want) {
			t.Fatalf("rich evaluate 80-col missing %q in:\n%s", want, richPlain80)
		}
	}
	richColor := formatEvaluateTTY(richResp, 80, tui.NewTheme(true, true))
	warn1m := tui.NewTheme(true, true).Warn("1/min")
	if strings.Contains(richColor, warn1m) {
		t.Fatalf("burst 1/min must NOT be colored with Warn: %q", richColor)
	}

	// TrueColor theme at 120 cols + NO_COLOR env check
	colorOut := formatEvaluateTTY(resp, 120, tui.NewTheme(true, true))
	if !strings.Contains(colorOut, "\x1b[") {
		t.Fatalf("expected ANSI sequences in color mode, got %q", colorOut)
	}
	if !strings.Contains(colorOut, "██████████") {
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
		Status:           "ok",
		Version:          "0.1.0",
		Socket:           "/home/user/.aits/opsec.sock",
		RoELoaded:        true,
		Engagement:       "acme-2026",
		Posture:          "stealth",
		RoEHash:          "sha256:deadbeef1234",
		RequireVPN:       true,
		VPNActiveIface:   "tun0",
		VPNOK:            true,
		KBRuleCount:      42,
		BurstRate1m:      5,
		OracleEnabled:    true,
		JudgeEnabled:     true,
		JudgeLatencyMS:   14,
		JudgeConfidence:  0.93,
		PendingApprovals: 3,
		CloudLLMPolicy:   "pseudonymize",
	}

	for _, width := range []int{80, 120} {
		out := formatStatusTTY(st, width, tui.PlainTheme())
		for _, line := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
			if vw := tui.VisibleWidth(line); vw > width {
				t.Fatalf("status width %d: line visible width %d exceeds %d: %q", width, vw, width, line)
			}
		}
		for _, want := range []string{"OK", "oracle", "0600", "acme-2026", "stealth", "tun0", "42", "5", "pending_approvals", "3", "on (14ms, conf=0.93)", "pseudonymize", "sha256:deadbeef1234"} {
			if !strings.Contains(out, want) {
				t.Fatalf("status width %d: missing %q in:\n%s", width, want, out)
			}
		}
	}

	// Oracle disabled -> top badge flips to OFF and oracle line shows off.
	stOff := st
	stOff.OracleEnabled = false
	offOut := formatStatusTTY(stOff, 80, tui.PlainTheme())
	if !strings.HasPrefix(offOut, "OFF ") || !strings.Contains(offOut, "off (bypassed)") {
		t.Fatalf("expected OFF badge and oracle off line, got:\n%s", offOut)
	}

	// Missing RoE -> top badge flips to DEGRADED and roe_error renders.
	stDeg := st
	stDeg.RoELoaded = false
	stDeg.RoEError = "roe.yml not found"
	degOut := formatStatusTTY(stDeg, 80, tui.PlainTheme())
	if !strings.HasPrefix(degOut, "DEGRADED ") || !strings.Contains(degOut, "roe_error") || !strings.Contains(degOut, "roe.yml not found") {
		t.Fatalf("expected DEGRADED badge and roe_error line, got:\n%s", degOut)
	}

	// Halted -> top badge flips to HALTED (red in color mode) and halt_reason renders.
	stHalt := st
	stHalt.Halted = true
	stHalt.HaltReason = "exfil anomaly detected"
	haltPlain := formatStatusTTY(stHalt, 80, tui.PlainTheme())
	if !strings.HasPrefix(haltPlain, "HALTED ") || !strings.Contains(haltPlain, "halt_reason") || !strings.Contains(haltPlain, "exfil anomaly detected") {
		t.Fatalf("expected HALTED badge and halt_reason line, got:\n%s", haltPlain)
	}
	haltColor := formatStatusTTY(stHalt, 80, tui.NewTheme(true, true))
	if !strings.Contains(haltColor, tui.NewTheme(true, true).Badge("HALTED", "err")) {
		t.Fatalf("expected red HALTED badge in color mode, got:\n%s", haltColor)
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
		return run([]string{"evaluate", "--json", "--roe", roeJudgePath, "--command", "custom-unmatched-bin --probe 10.10.20.14"})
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

func makeTestReceipts(n int) []eval.DecisionReceipt {
	verdicts := []eval.Verdict{eval.VerdictDeny, eval.VerdictAsk, eval.VerdictAllow}
	out := make([]eval.DecisionReceipt, 0, n)
	for i := 0; i < n; i++ {
		v := verdicts[i%len(verdicts)]
		caller := "cli"
		if i%2 == 1 {
			caller = "agent"
		}
		out = append(out, eval.DecisionReceipt{
			DecisionID:  "dec-" + string(rune('a'+i%26)) + "-" + time.Date(2026, 12, 24, 0, 0, i, 0, time.UTC).Format("05"),
			Timestamp:   time.Date(2026, 12, 24, 0, 0, i, 0, time.UTC).Format(time.RFC3339),
			RoEHash:     "sha256:roe" + string(rune('0'+i%10)),
			ContextHash: "sha256:ctx" + string(rune('0'+i%10)),
			Caller:      caller,
			Verdict:     v,
			NoiseScore:  20 + i*5,
			MitreIDs:    []string{"T1046"},
			ReceiptHash: "sha256:rcpt" + string(rune('0'+i%10)),
		})
	}
	return out
}

func TestCLI_OracleTUIState_NavigationAndDetail(t *testing.T) {
	receipts := makeTestReceipts(10)
	st := &server.StatusResponse{
		Status:         "ok",
		Posture:        "stealth",
		VPNOK:          true,
		VPNActiveIface: "wg0",
		KBRuleCount:    42,
		BurstRate1m:    7,
		OracleEnabled:  true,
		JudgeEnabled:   false,
	}
	s := oracleTUIState{
		sockPath:      "/tmp/test.sock",
		status:        st,
		receipts:      receipts,
		totalReceipts: len(receipts),
	}

	// Render header NoiseMeter + status strip + active row prefix + [start-end/total]
	lines := s.render(120, 10, tui.PlainTheme()) // pageSize = 10 - 6 = 4
	joined := strings.Join(lines, "\n")
	for _, want := range []string{
		"noise [##########] 65/40",
		"oracle:on",
		"roe:stealth",
		"vpn:wg0",
		"kb:42",
		"judge:off",
		"burst:7/m",
		"› ",
		"[1-4/10]",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %q in:\n%s", want, joined)
		}
	}

	// Down / j / Up / k / PgDn / PgUp / End / Home
	s.handleKey(tui.Key{Kind: tui.KeyDown}, 10)
	s.handleKey(tui.Key{Kind: tui.KeyRune, Rune: 'j'}, 10)
	if s.cursor != 2 {
		t.Fatalf("cursor = %d, want 2", s.cursor)
	}
	s.handleKey(tui.Key{Kind: tui.KeyRune, Rune: 'k'}, 10)
	if s.cursor != 1 {
		t.Fatalf("cursor = %d, want 1", s.cursor)
	}
	s.handleKey(tui.Key{Kind: tui.KeyPageDown}, 10) // +4 -> 5
	if s.cursor != 5 {
		t.Fatalf("after PgDn cursor = %d, want 5", s.cursor)
	}
	s.handleKey(tui.Key{Kind: tui.KeyPageUp}, 10)
	if s.cursor != 1 {
		t.Fatalf("after PgUp cursor = %d, want 1", s.cursor)
	}
	s.handleKey(tui.Key{Kind: tui.KeyEnd}, 10)
	if s.cursor != 9 {
		t.Fatalf("after End cursor = %d, want 9", s.cursor)
	}
	s.handleKey(tui.Key{Kind: tui.KeyHome}, 10)
	if s.cursor != 0 {
		t.Fatalf("after Home cursor = %d, want 0", s.cursor)
	}

	// Toggle detail inspector with Enter and i
	s.handleKey(tui.Key{Kind: tui.KeyDown}, 24)
	s.handleKey(tui.Key{Kind: tui.KeyEnter}, 24)
	if !s.showDetail {
		t.Fatal("expected showDetail=true after Enter")
	}
	detailOut := strings.Join(s.render(120, 24, tui.PlainTheme()), "\n")
	sel := receipts[1]
	for _, want := range []string{
		"decision_id", sel.DecisionID,
		"verdict", string(sel.Verdict),
		"noise_score", "25",
		"caller", sel.Caller,
		"timestamp", sel.Timestamp,
		"mitre_ids", "T1046",
		"roe_hash", sel.RoEHash,
		"context_hash", sel.ContextHash,
		"receipt_hash", sel.ReceiptHash,
	} {
		if !strings.Contains(detailOut, want) {
			t.Fatalf("detail inspector missing %q in:\n%s", want, detailOut)
		}
	}
	s.handleKey(tui.Key{Kind: tui.KeyRune, Rune: 'i'}, 24)
	if s.showDetail {
		t.Fatal("expected showDetail=false after i")
	}
}

func TestCLI_OracleTUIState_FiltersConfigAndLayeredEsc(t *testing.T) {
	receipts := []eval.DecisionReceipt{
		{DecisionID: "dec-1", Caller: "cli", Verdict: eval.VerdictDeny, NoiseScore: 90, MitreIDs: []string{"T1046"}},
		{DecisionID: "dec-2", Caller: "agent", Verdict: eval.VerdictAsk, NoiseScore: 55, MitreIDs: []string{"T1059"}},
		{DecisionID: "dec-3", Caller: "cli", Verdict: eval.VerdictAllow, NoiseScore: 10, MitreIDs: []string{"T1082"}},
	}
	st := &server.StatusResponse{Status: "ok", Posture: "standard", OracleEnabled: true, JudgeEnabled: false}

	var calls []server.ConfigRequest
	s := oracleTUIState{
		status:        st,
		receipts:      receipts,
		totalReceipts: len(receipts),
		setConfigFn: func(req server.ConfigRequest) (*server.StatusResponse, error) {
			calls = append(calls, req)
			next := *st
			if req.OracleEnabled != nil {
				next.OracleEnabled = *req.OracleEnabled
			}
			if req.JudgeEnabled != nil {
				next.JudgeEnabled = *req.JudgeEnabled
			}
			st = &next
			return st, nil
		},
	}

	// Verdict filter cycle: ALL -> DENY -> ASK -> ALLOW -> ALL
	for _, want := range []string{"DENY", "ASK", "ALLOW", ""} {
		s.handleKey(tui.Key{Kind: tui.KeyRune, Rune: 'f'}, 20)
		if s.verdictFilter != want {
			t.Fatalf("verdictFilter = %q, want %q", s.verdictFilter, want)
		}
		if want != "" {
			if got := len(s.filteredReceipts()); got != 1 {
				t.Fatalf("filtered len for %s = %d, want 1", want, got)
			}
			rendered := strings.Join(s.render(100, 20, tui.PlainTheme()), "\n")
			if !strings.Contains(rendered, "["+want+"]") {
				t.Fatalf("header missing [%s] badge in:\n%s", want, rendered)
			}
		}
	}

	// Live inline filter / matching decision_id, caller, verdict, or mitre_ids
	s.handleKey(tui.Key{Kind: tui.KeyRune, Rune: '/'}, 20)
	for _, ch := range "T1059" {
		s.handleKey(tui.Key{Kind: tui.KeyRune, Rune: ch}, 20)
	}
	if !s.filtering || len(s.filteredReceipts()) != 1 || s.filteredReceipts()[0].DecisionID != "dec-2" {
		t.Fatalf("live filter failed: filtering=%v filtered=%+v", s.filtering, s.filteredReceipts())
	}
	s.handleKey(tui.Key{Kind: tui.KeyEnter}, 20)
	if s.filtering || s.filter != "T1059" {
		t.Fatalf("after Enter: filtering=%v filter=%q", s.filtering, s.filter)
	}
	rendered := strings.Join(s.render(100, 20, tui.PlainTheme()), "\n")
	if !strings.Contains(rendered, `filter:"T1059"`) {
		t.Fatalf("header missing filter:\"T1059\" in:\n%s", rendered)
	}

	// Esc while filtering cancels/clears without quitting
	s.handleKey(tui.Key{Kind: tui.KeyRune, Rune: '/'}, 20)
	s.handleKey(tui.Key{Kind: tui.KeyRune, Rune: 'x'}, 20)
	if quit := s.handleKey(tui.Key{Kind: tui.KeyEsc}, 20); quit || s.filtering || s.filter != "" {
		t.Fatalf("Esc during filtering: quit=%v filtering=%v filter=%q", quit, s.filtering, s.filter)
	}

	// Toggle oracle (o) and judge (t)
	s.handleKey(tui.Key{Kind: tui.KeyRune, Rune: 'o'}, 20)
	if len(calls) != 1 || calls[0].OracleEnabled == nil || *calls[0].OracleEnabled != false || s.statusMsg != "oracle:off" {
		t.Fatalf("oracle toggle mismatch: calls=%+v msg=%q", calls, s.statusMsg)
	}
	s.handleKey(tui.Key{Kind: tui.KeyRune, Rune: 't'}, 20)
	if len(calls) != 2 || calls[1].JudgeEnabled == nil || *calls[1].JudgeEnabled != true || s.statusMsg != "judge:on" {
		t.Fatalf("judge toggle mismatch: calls=%+v msg=%q", calls, s.statusMsg)
	}

	// Layered Esc: applied filter -> detail inspector -> quit
	s.filter = "cli"
	s.showDetail = true
	if quit := s.handleKey(tui.Key{Kind: tui.KeyEsc}, 20); quit || s.filter != "" || !s.showDetail {
		t.Fatalf("Esc #1 should clear filter only: quit=%v filter=%q showDetail=%v", quit, s.filter, s.showDetail)
	}
	if quit := s.handleKey(tui.Key{Kind: tui.KeyEsc}, 20); quit || s.showDetail {
		t.Fatalf("Esc #2 should close detail inspector: quit=%v showDetail=%v", quit, s.showDetail)
	}
	if quit := s.handleKey(tui.Key{Kind: tui.KeyEsc}, 20); !quit {
		t.Fatal("Esc #3 should quit")
	}

	// q and Ctrl+C quit immediately even if filter/detail open
	s.showDetail = true
	if !s.handleKey(tui.Key{Kind: tui.KeyRune, Rune: 'q'}, 20) {
		t.Fatal("q should quit immediately")
	}
	if !s.handleKey(tui.Key{Kind: tui.KeyCtrlC}, 20) {
		t.Fatal("Ctrl+C should quit immediately")
	}
}

func TestCLI_ReadRecentReceiptsTail_StatGatedAndSeek(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.ndjson")

	// Write > 256 KiB of receipts so Seek(size - 256 KiB) exercises partial first-line discard.
	var sb strings.Builder
	for i := 0; i < 1600; i++ {
		r := eval.DecisionReceipt{
			DecisionID:  "dec-tail",
			Timestamp:   "2026-12-24T00:00:00Z",
			Caller:      strings.Repeat("x", 120),
			Verdict:     eval.VerdictAllow,
			NoiseScore:  10,
			ReceiptHash: "sha256:abc",
		}
		if i == 1599 {
			r.DecisionID = "dec-latest"
			r.NoiseScore = 88
		}
		b, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		sb.Write(b)
		sb.WriteByte('\n')
	}
	if sb.Len() <= int(auditTailBytes) {
		t.Fatalf("test log size %d must exceed %d", sb.Len(), auditTailBytes)
	}
	if err := os.WriteFile(logPath, []byte(sb.String()), 0o600); err != nil {
		t.Fatal(err)
	}

	s := oracleTUIState{auditLog: logPath}
	if !s.readRecentReceiptsTail(0) {
		t.Fatal("first readRecentReceiptsTail should read from disk")
	}
	if !s.hasStat || len(s.receipts) == 0 || len(s.receipts) >= 1600 {
		t.Fatalf("expected tail subset of receipts, got %d (hasStat=%v)", len(s.receipts), s.hasStat)
	}
	last := s.receipts[len(s.receipts)-1]
	if last.DecisionID != "dec-latest" || last.NoiseScore != 88 {
		t.Fatalf("latest receipt mismatch: %+v", last)
	}

	// Second call with unchanged size + modTime must skip re-reading
	if s.readRecentReceiptsTail(0) {
		t.Fatal("expected second readRecentReceiptsTail with unchanged stat to skip re-reading")
	}

	// Append a new receipt -> size/modTime changes -> re-reads
	f, err := os.OpenFile(logPath, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	extra, _ := json.Marshal(eval.DecisionReceipt{DecisionID: "dec-appended", Verdict: eval.VerdictDeny, NoiseScore: 95})
	_, _ = f.Write(append(extra, '\n'))
	_ = f.Close()

	if !s.readRecentReceiptsTail(0) {
		t.Fatal("expected readRecentReceiptsTail after append to re-read")
	}
	if got := s.receipts[len(s.receipts)-1]; got.DecisionID != "dec-appended" || got.NoiseScore != 95 {
		t.Fatalf("appended receipt mismatch: %+v", got)
	}
}

func TestCLI_TelemetrySubcommandAndFormatTTY(t *testing.T) {
	// 1. Empty formatTelemetryTTY
	emptyOut := formatTelemetryTTY(nil, 80, tui.PlainTheme())
	if strings.TrimSpace(emptyOut) != "(no active managed containers)" {
		t.Fatalf("unexpected empty formatTelemetryTTY output: %q", emptyOut)
	}

	// 2. Populated formatTelemetryTTY at 80 and 120 cols
	sample := []telemetry.ContainerMetrics{
		{
			Container:            "aits-op1",
			PID:                  4242,
			UniqueDestIPs60s:     3,
			UniqueDestPorts60s:   80,
			ActiveSYNSent:        12,
			SensitivePortHits60s: 2,
			TxBytesPerSec:        2048,
			RxBytesPerSec:        4096,
			RuntimeNoiseScore:    85,
			Alerts:               []string{"SYN scan burst"},
		},
	}
	for _, width := range []int{80, 120} {
		out := formatTelemetryTTY(sample, width, tui.PlainTheme())
		for _, line := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
			if vw := tui.VisibleWidth(line); vw > width {
				t.Fatalf("telemetry width %d: line visible width %d exceeds %d: %q", width, vw, width, line)
			}
		}
		for _, want := range []string{"CONTAINER", "PID", "IPS", "PORTS", "SYN", "SENS", "TX/S", "RX/S", "NOISE", "ALERTS", "aits-op1", "4242", "2.0KB/s", "4.0KB/s", "85", "SYN scan burst"} {
			if !strings.Contains(out, want) {
				t.Fatalf("telemetry width %d: missing %q in:\n%s", width, want, out)
			}
		}
	}
	// Color mode highlights NOISE and ALERTS and formats MB/s.
	sampleMB := []telemetry.ContainerMetrics{{
		Container:         "aits-exfil",
		PID:               5000,
		TxBytesPerSec:     14 * 1024 * 1024,
		RxBytesPerSec:     512,
		RuntimeNoiseScore: 95,
		OutOfScopeIPs:     []string{"1.1.1.1"},
		Alerts:            []string{"out-of-scope live socket: 1.1.1.1"},
	}}
	colorTel := formatTelemetryTTY(sampleMB, 100, tui.NewTheme(true, true))
	if !strings.Contains(colorTel, "14.0MB/s") || !strings.Contains(colorTel, "512B/s") || !strings.Contains(colorTel, "\x1b[") || !strings.Contains(colorTel, "1.1.1.1") {
		t.Fatalf("unexpected colored telemetry output:\n%s", colorTel)
	}

	// 3. Live UDS round-trip via `aits-oracle telemetry --socket <sock> --json`
	dir := t.TempDir()
	procRoot := filepath.Join(dir, "proc")
	netDir := filepath.Join(procRoot, "777", "net")
	if err := os.MkdirAll(netDir, 0o755); err != nil {
		t.Fatal(err)
	}
	tcpContent := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		"   0: 0100007F:C350 01010101:01BB 01 00000000:00000000 00:00000000 00000000 1000 0 1\n"
	if err := os.WriteFile(filepath.Join(netDir, "tcp"), []byte(tcpContent), 0o644); err != nil {
		t.Fatal(err)
	}

	r, err := roe.Parse([]byte(roe.Template("cli-telemetry")))
	if err != nil {
		t.Fatal(err)
	}
	ev := eval.NewEvaluator(r, nil, nil)
	col := telemetry.NewCollector(telemetry.Config{
		ProcRoot: procRoot,
		RoE:      r,
		ListContainers: func(context.Context) ([]telemetry.ContainerTarget, error) {
			return []telemetry.ContainerTarget{{Name: "aits-rt", PID: 777}}, nil
		},
	})
	col.PollOnce(context.Background())

	sock := filepath.Join(dir, "opsec.sock")
	srv := server.NewServer(sock, Version, ev, nil, nil)
	srv.Telemetry = col
	if err := srv.Listen(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Serve(ctx) }()

	client := server.NewClient(sock, time.Second)
	for i := 0; i < 20; i++ {
		if _, err := client.Status(ctx); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	code, jsonOut := captureStdout(t, func() int {
		return run([]string{"telemetry", "--socket", sock, "--json"})
	})
	if code != 0 {
		t.Fatalf("telemetry --json exited %d, want 0 (out=%q)", code, jsonOut)
	}
	var got []telemetry.ContainerMetrics
	if err := json.Unmarshal([]byte(jsonOut), &got); err != nil {
		t.Fatalf("unmarshal telemetry JSON: %v\noutput:\n%s", err, jsonOut)
	}
	if len(got) != 1 || got[0].Container != "aits-rt" || got[0].PID != 777 || len(got[0].OutOfScopeIPs) != 1 || got[0].OutOfScopeIPs[0] != "1.1.1.1" {
		t.Fatalf("unexpected telemetry JSON result: %+v", got)
	}
}

func TestCLI_ApprovalsSubcommandAndTUIHotkeys(t *testing.T) {
	// 1. formatApprovalsTTY empty & populated
	if out := formatApprovalsTTY(nil, 80, tui.PlainTheme()); strings.TrimSpace(out) != "(no approval requests)" {
		t.Fatalf("unexpected empty formatApprovalsTTY: %q", out)
	}
	origNow := presentationNow
	presentationNow = func() time.Time { return time.Date(2026, 12, 29, 2, 15, 48, 0, time.UTC) }
	t.Cleanup(func() { presentationNow = origNow })

	sample := []eval.ApprovalRecord{
		{
			DecisionID: "dec-0123456789abcdef",
			Caller:     "mcp",
			AgentID:    "agent-1",
			Container:  "kali-1",
			Command:    "curl -X POST http://10.10.20.14/api",
			TaintIDs:   []string{"taint-1"},
			Status:     eval.ApprovalPending,
			Reason:     "CaMeL taint policy",
			ExpiresAt:  "2026-12-29T02:20:00Z",
		},
		{
			DecisionID: "dec-app-1",
			Caller:     "mcp",
			AgentID:    "agent-2",
			Command:    "rm /tmp/old",
			Status:     eval.ApprovalPending,
			Reason:     "expired test",
			ExpiresAt:  "2026-12-29T02:10:00Z",
		},
	}
	for _, width := range []int{80, 120} {
		out := formatApprovalsTTY(sample, width, tui.PlainTheme())
		if strings.Contains(out, "\x1b[") {
			t.Fatalf("PlainTheme leaked ANSI escapes: %q", out)
		}
		for _, line := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
			if vw := tui.VisibleWidth(line); vw > width {
				t.Fatalf("width %d: line visible width %d exceeds %d: %q", width, vw, width, line)
			}
		}
		for _, want := range []string{"DECISION_ID", "STATUS", "CONTAINER", "dec-0123456789abcdef", "dec-app-1", "PENDING", "agent-1", "kali-1", "taint:1", "in 4m12s", "expired"} {
			if !strings.Contains(out, want) {
				t.Fatalf("width %d: missing %q in:\n%s", width, want, out)
			}
		}
	}

	// 2. Live UDS `approvals ls / approve / deny`
	dir := t.TempDir()
	loudYAML := strings.Replace(roe.Template("cli-approvals"), "posture: stealth", "posture: loud", 1)
	r, err := roe.Parse([]byte(loudYAML))
	if err != nil {
		t.Fatal(err)
	}
	ev := eval.NewEvaluator(r, nil, nil)
	ev.VPN = alwaysUpVPNCLI{}
	ev.Now = func() time.Time { return time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC) }

	sock := filepath.Join(dir, "opsec.sock")
	srv := server.NewServer(sock, Version, ev, nil, nil)
	if err := srv.Listen(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Serve(ctx) }()

	client := server.NewClient(sock, time.Second)
	for i := 0; i < 20; i++ {
		if _, err := client.Status(ctx); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	ask1 := client.Evaluate(ctx, eval.Request{
		Caller:   "mcp",
		AgentID:  "cli-agent",
		Command:  "curl -X POST -d 'hi' http://10.10.20.14/api",
		TaintIDs: []string{"t-1"},
	})
	ask2 := client.Evaluate(ctx, eval.Request{
		Caller:   "mcp",
		AgentID:  "cli-agent",
		Command:  "rm /tmp/old",
		TaintIDs: []string{"t-2"},
	})
	if ask1.Verdict != eval.VerdictAsk || ask2.Verdict != eval.VerdictAsk {
		t.Fatalf("expected ASK verdicts, got %s and %s", ask1.Verdict, ask2.Verdict)
	}

	code, lsOut := captureStdout(t, func() int {
		return run([]string{"approvals", "ls", "--socket", sock, "--json"})
	})
	if code != 0 {
		t.Fatalf("approvals ls exited %d: %s", code, lsOut)
	}
	var recs []eval.ApprovalRecord
	if err := json.Unmarshal([]byte(lsOut), &recs); err != nil || len(recs) != 2 {
		t.Fatalf("unexpected approvals ls JSON: err=%v out=%s", err, lsOut)
	}

	code, appOut := captureStdout(t, func() int {
		return run([]string{"approvals", "approve", ask1.DecisionID, "--reason", "looks good", "--socket", sock, "--json"})
	})
	if code != 0 {
		t.Fatalf("approvals approve exited %d: %s", code, appOut)
	}
	var appRec eval.ApprovalRecord
	if err := json.Unmarshal([]byte(appOut), &appRec); err != nil || appRec.Status != eval.ApprovalApproved || appRec.OperatorReason != "looks good" {
		t.Fatalf("unexpected approvals approve JSON: err=%v out=%s", err, appOut)
	}

	code, denyOut := captureStdout(t, func() int {
		return run([]string{"approvals", "deny", ask2.DecisionID, "--reason", "unsafe", "--socket", sock, "--json"})
	})
	if code != 0 {
		t.Fatalf("approvals deny exited %d: %s", code, denyOut)
	}
	var denyRec eval.ApprovalRecord
	if err := json.Unmarshal([]byte(denyOut), &denyRec); err != nil || denyRec.Status != eval.ApprovalDenied || denyRec.OperatorReason != "unsafe" {
		t.Fatalf("unexpected approvals deny JSON: err=%v out=%s", err, denyOut)
	}

	// 3. TUI statusLine pending:<n>, footer hint, and a/x hotkeys
	var decidedCalls []string
	tuiState := oracleTUIState{
		sockPath: sock,
		status: &server.StatusResponse{
			Status:           "ok",
			Posture:          "stealth",
			OracleEnabled:    true,
			PendingApprovals: 2,
		},
		receipts: []eval.DecisionReceipt{
			{DecisionID: "dec-tui-1", Caller: "mcp", Verdict: eval.VerdictAsk, NoiseScore: 60},
		},
		totalReceipts: 1,
		decideApprovalFn: func(decisionID, decision, reason string) (eval.ApprovalRecord, error) {
			decidedCalls = append(decidedCalls, decisionID+":"+decision)
			st := eval.ApprovalApproved
			if decision == "deny" {
				st = eval.ApprovalDenied
			}
			return eval.ApprovalRecord{DecisionID: decisionID, Status: st}, nil
		},
	}
	rendered := strings.Join(tuiState.render(120, 12, tui.PlainTheme()), "\n")
	for _, want := range []string{"pending:2", "a/x:approve/deny"} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("TUI render missing %q in:\n%s", want, rendered)
		}
	}
	tuiState.handleKey(tui.Key{Kind: tui.KeyRune, Rune: 'a'}, 12)
	tuiState.handleKey(tui.Key{Kind: tui.KeyRune, Rune: 'x'}, 12)
	if len(decidedCalls) != 2 || decidedCalls[0] != "dec-tui-1:approve" || decidedCalls[1] != "dec-tui-1:deny" {
		t.Fatalf("unexpected TUI hotkey calls: %v", decidedCalls)
	}

	// 4. TUI 'p' Pending Approvals view, detail height clamp on small terminals, auto-follow, and Surface highlight.
	tuiState.approvalsFn = func() ([]eval.ApprovalRecord, error) {
		return []eval.ApprovalRecord{
			{
				DecisionID: "dec-pend-abcdef01234",
				Caller:     "mcp",
				AgentID:    "recon-1",
				Container:  "kali-1",
				Command:    "curl -X POST http://10.10.20.14/api",
				TaintIDs:   []string{"taint-9"},
				Reason:     "CaMeL taint policy",
				Status:     eval.ApprovalPending,
				ExpiresAt:  "2026-12-29T02:20:00Z",
			},
		}, nil
	}
	tuiState.refresh()
	tuiState.handleKey(tui.Key{Kind: tui.KeyRune, Rune: 'p'}, 12)
	if !tuiState.approvalsView {
		t.Fatal("expected approvalsView=true after pressing p")
	}
	pendLines := tuiState.render(120, 12, tui.PlainTheme())
	pendOut := strings.Join(pendLines, "\n")
	for _, want := range []string{"[PENDING]", "dec-pend-abcdef01234", "curl -X POST http://10.10.20.14/api", "in 4m12s"} {
		if !strings.Contains(pendOut, want) {
			t.Fatalf("pending view missing %q in:\n%s", want, pendOut)
		}
	}
	// Pressing 'a' in pending view approves the selected pending record.
	tuiState.handleKey(tui.Key{Kind: tui.KeyRune, Rune: 'a'}, 12)
	if len(decidedCalls) != 3 || decidedCalls[2] != "dec-pend-abcdef01234:approve" {
		t.Fatalf("expected pending view 'a' to approve dec-pend-abcdef01234, got %v", decidedCalls)
	}

	// Detail panel clamped to maxRows (12 rows) — never overflows InlineRegion.
	tuiState.showDetail = true
	clampedLines := tuiState.render(80, 12, tui.PlainTheme())
	if len(clampedLines) > 12 {
		t.Fatalf("detail view overflowed maxRows=12: got %d lines", len(clampedLines))
	}

	// Color mode applies Surface highlight on selected row.
	colorLines := tuiState.render(100, 12, tui.NewTheme(true, true))
	if !strings.Contains(strings.Join(colorLines, "\n"), "\x1b[48;2;16;16;16;") {
		t.Fatalf("expected Surface highlight on selected row in color mode, got:\n%s", strings.Join(colorLines, "\n"))
	}

	// Auto-follow when cursor is pinned at bottom during refresh().
	logPath := filepath.Join(dir, "autofollow.ndjson")
	r1, _ := json.Marshal(eval.DecisionReceipt{DecisionID: "dec-af-1", Verdict: eval.VerdictAllow})
	if err := os.WriteFile(logPath, append(r1, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	afState := oracleTUIState{auditLog: logPath}
	afState.refresh()
	if afState.cursor != 0 {
		t.Fatalf("expected cursor=0 on first receipt, got %d", afState.cursor)
	}
	r2, _ := json.Marshal(eval.DecisionReceipt{DecisionID: "dec-af-2", Verdict: eval.VerdictAsk})
	f, err := os.OpenFile(logPath, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.Write(append(r2, '\n'))
	_ = f.Close()
	afState.hasStat = false
	afState.refresh()
	if afState.cursor != 1 {
		t.Fatalf("expected auto-follow cursor=1 when pinned at bottom, got %d", afState.cursor)
	}
}

type alwaysUpVPNCLI struct{}

func (alwaysUpVPNCLI) CheckVPN(_ []string) (string, bool, error) {
	return "tun0", true, nil
}

func TestCLI_EvaluateAndKBWithToolManifest(t *testing.T) {
	dir := t.TempDir()
	roePath := filepath.Join(dir, "roe.yml")
	if err := os.WriteFile(roePath, []byte("engagement_name: cli-manifest\nposture: stealth\nin_scope: [10.10.20.0/24]\nrequire_vpn: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	manifestPath := filepath.Join(dir, "tool-manifest.json")
	manifestJSON := `{
  "schema_version": 1,
  "image": "aits/custom-web:latest",
  "base": "aits/base:latest",
  "generated_at": "2026-12-28T22:00:00Z",
  "tools": [
    {
      "name": "customprobe-h4",
      "source": "go",
      "package": "example.com/customprobe-h4@latest",
      "binary_path": "/opt/tools/bin/customprobe-h4",
      "category": "custom",
      "noise_score": 55
    }
  ]
}`
	if err := os.WriteFile(manifestPath, []byte(manifestJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	// Explicit --tool-manifest flag on evaluate recognizes customprobe-h4 (noise 55 > stealth 40 -> ASK exit 2).
	code, out := captureStdout(t, func() int {
		return run([]string{"evaluate", "--json", "--roe", roePath, "--tool-manifest", manifestPath, "--command", "customprobe-h4 -t 10.10.20.5"})
	})
	if code != 2 {
		t.Fatalf("evaluate --tool-manifest exited %d, want 2 (ASK); out=%s", code, out)
	}
	var resp eval.Response
	if err := json.Unmarshal([]byte(out), &resp); err != nil {
		t.Fatalf("unmarshal evaluate JSON: %v\nout=%s", err, out)
	}
	if resp.NoiseScore != 55 || resp.CoverageStatus != "matched" {
		t.Fatalf("unexpected evaluate response for custom manifest tool: %+v", resp)
	}
	if len(resp.MatchedDetections) == 0 || !strings.Contains(resp.MatchedDetections[0], "customprobe-h4") {
		t.Fatalf("expected customprobe-h4 detection in MatchedDetections, got %+v", resp.MatchedDetections)
	}

	// Explicit invalid/missing --tool-manifest must fail closed (exit 1).
	if failCode := run([]string{"evaluate", "--roe", roePath, "--tool-manifest", filepath.Join(dir, "missing.json"), "--command", "echo hi"}); failCode != 1 {
		t.Fatalf("evaluate with missing --tool-manifest exited %d, want 1", failCode)
	}

	// AITS_TOOL_MANIFEST env var works when --tool-manifest flag is omitted.
	t.Setenv("AITS_TOOL_MANIFEST", manifestPath)
	code, envOut := captureStdout(t, func() int {
		return run([]string{"evaluate", "--json", "--roe", roePath, "--command", "customprobe-h4 -t 10.10.20.5"})
	})
	if code != 2 {
		t.Fatalf("evaluate with AITS_TOOL_MANIFEST exited %d, want 2; out=%s", code, envOut)
	}
	var envResp eval.Response
	if err := json.Unmarshal([]byte(envOut), &envResp); err != nil || envResp.NoiseScore != 55 || envResp.CoverageStatus != "matched" {
		t.Fatalf("unexpected AITS_TOOL_MANIFEST evaluate response: err=%v resp=%+v", err, envResp)
	}
	t.Setenv("AITS_TOOL_MANIFEST", "")

	// Host $AITS_HOME/tool-manifests auto-merge + `kb search --tool-manifest` work.
	aitsHome := filepath.Join(dir, "aits-home")
	hostDir := filepath.Join(aitsHome, "tool-manifests")
	if err := os.MkdirAll(hostDir, 0o700); err != nil {
		t.Fatal(err)
	}
	hostManifest := `{"schema_version":1,"image":"aits/host:v1","tools":[{"name":"hostprobe-h4","source":"cargo","noise_score":68}]}`
	if err := os.WriteFile(filepath.Join(hostDir, "host.json"), []byte(hostManifest), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AITS_HOME", aitsHome)

	code, kbOut := captureStdout(t, func() int {
		return run([]string{"kb", "search", "--tool-manifest", manifestPath, "--json", "customprobe-h4"})
	})
	if code != 0 {
		t.Fatalf("kb search exited %d, want 0; out=%s", code, kbOut)
	}
	var matches []kb.Match
	if err := json.Unmarshal([]byte(kbOut), &matches); err != nil || len(matches) == 0 || matches[0].Tool != "customprobe-h4" {
		t.Fatalf("expected customprobe-h4 in kb search output, err=%v out=%s", err, kbOut)
	}

	code, hostOut := captureStdout(t, func() int {
		return run([]string{"evaluate", "--json", "--roe", roePath, "--command", "hostprobe-h4 10.10.20.5"})
	})
	if code != 2 {
		t.Fatalf("evaluate with AITS_HOME/tool-manifests exited %d, want 2; out=%s", code, hostOut)
	}
	var hostResp eval.Response
	if err := json.Unmarshal([]byte(hostOut), &hostResp); err != nil || hostResp.NoiseScore != 68 || hostResp.CoverageStatus != "matched" {
		t.Fatalf("unexpected AITS_HOME host manifest evaluate response: err=%v resp=%+v", err, hostResp)
	}
}

func TestCLI_HaltResumeAndTUIHaltedBadge(t *testing.T) {
	dir := t.TempDir()
	loudYAML := strings.Replace(roe.Template("cli-halt"), "posture: stealth", "posture: loud", 1)
	r, err := roe.Parse([]byte(loudYAML))
	if err != nil {
		t.Fatal(err)
	}
	ev := eval.NewEvaluator(r, nil, nil)
	ev.VPN = alwaysUpVPNCLI{}
	ev.Now = func() time.Time { return time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC) }

	sock := filepath.Join(dir, "opsec.sock")
	srv := server.NewServer(sock, Version, ev, nil, nil)
	if err := srv.Listen(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Serve(ctx) }()

	client := server.NewClient(sock, time.Second)
	for i := 0; i < 20; i++ {
		if _, err := client.Status(ctx); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	// 1. aits-oracle halt --socket ... --reason "..."
	code, haltOut := captureStdout(t, func() int {
		return run([]string{"halt", "--socket", sock, "--reason", "operator panic stop", "--json"})
	})
	if code != 0 {
		t.Fatalf("halt exited %d: %s", code, haltOut)
	}
	var stHalt server.StatusResponse
	if err := json.Unmarshal([]byte(haltOut), &stHalt); err != nil || !stHalt.Halted || stHalt.HaltReason != "operator panic stop" {
		t.Fatalf("unexpected halt output: err=%v out=%s", err, haltOut)
	}

	// Evaluation via daemon must DENY with panic_halt while halted.
	evalCode, evalOut := captureStdout(t, func() int {
		return run([]string{"evaluate", "--socket", sock, "--json", "--command", "nmap -sS -T2 10.10.20.14"})
	})
	if evalCode != 1 {
		t.Fatalf("evaluate while halted exited %d, want 1", evalCode)
	}
	var evResp eval.Response
	if err := json.Unmarshal([]byte(evalOut), &evResp); err != nil || evResp.Verdict != eval.VerdictDeny || evResp.Stage != "panic_halt" {
		t.Fatalf("expected panic_halt DENY JSON, got err=%v out=%s", err, evalOut)
	}

	// TUI top header strip renders red HALTED badge when halted.
	tuiLines := renderOracleTUILines(&stHalt, nil, nil, sock, 0, 100, 10, tui.NewTheme(true, true))
	if !strings.Contains(tuiLines[0], tui.NewTheme(true, true).Badge("HALTED", "err")) {
		t.Fatalf("expected red HALTED badge in TUI top header, got %q", tuiLines[0])
	}

	// 2. aits-oracle resume --socket ...
	code, resOut := captureStdout(t, func() int {
		return run([]string{"resume", "--socket", sock, "--json"})
	})
	if code != 0 {
		t.Fatalf("resume exited %d: %s", code, resOut)
	}
	var stRes server.StatusResponse
	if err := json.Unmarshal([]byte(resOut), &stRes); err != nil || stRes.Halted || stRes.HaltReason != "" {
		t.Fatalf("unexpected resume output: err=%v out=%s", err, resOut)
	}

	// Evaluation succeeds again after resume.
	evalCode2, _ := captureStdout(t, func() int {
		return run([]string{"evaluate", "--socket", sock, "--json", "--command", "nmap -sS -T2 10.10.20.14"})
	})
	if evalCode2 != 0 {
		t.Fatalf("evaluate after resume exited %d, want 0", evalCode2)
	}
}

func TestCLI_ScrubRejectsInvalidPolicy(t *testing.T) {
	if code := run([]string{"scrub", "--policy", "local-only", "--input", "hello"}); code != 2 {
		t.Fatalf("scrub with invalid --policy local-only exited %d, want 2", code)
	}
}

func TestCLI_Waves3And4Ergonomics(t *testing.T) {
	dir := t.TempDir()
	r, err := roe.Parse([]byte(roe.Template("cli-ergo")))
	if err != nil {
		t.Fatal(err)
	}
	ev := eval.NewEvaluator(r, nil, nil)
	ev.VPN = alwaysUpVPNCLI{}
	ev.Now = func() time.Time { return time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC) }

	sock := filepath.Join(dir, "opsec.sock")
	srv := server.NewServer(sock, Version, ev, nil, nil)
	if err := srv.Listen(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Serve(ctx) }()

	client := server.NewClient(sock, time.Second)
	for i := 0; i < 20; i++ {
		if _, err := client.Status(ctx); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	// M1.8: evaluate forwards --approval-id, --agent-id, --taint-ids in eval.Request.
	evCode, evOut := captureStdout(t, func() int {
		return run([]string{
			"evaluate", "--socket", sock, "--json",
			"--caller", "mcp",
			"--agent-id", "agent-42",
			"--taint-ids", "taint-a, taint-b",
			"--command", "nxc smb 10.10.20.14 --shares",
		})
	})
	if evCode != 2 {
		t.Fatalf("expected ASK (exit 2) for noisy command under stealth, got %d: %s", evCode, evOut)
	}
	var evResp eval.Response
	if err := json.Unmarshal([]byte(evOut), &evResp); err != nil {
		t.Fatalf("unmarshal evaluate json: %v", err)
	}
	if evResp.AgentID != "agent-42" || !evResp.Tainted || len(evResp.TaintIDs) != 2 {
		t.Fatalf("expected agent-42 + 2 taint_ids forwarded, got agent=%q tainted=%v taint_ids=%v", evResp.AgentID, evResp.Tainted, evResp.TaintIDs)
	}
	if _, err := client.DecideApproval(ctx, evResp.DecisionID, "approve", "ok"); err != nil {
		t.Fatalf("DecideApproval: %v", err)
	}
	evCode2, evOut2 := captureStdout(t, func() int {
		return run([]string{
			"evaluate", "--socket", sock, "--json",
			"--caller", "mcp",
			"--agent-id", "agent-42",
			"--taint-ids", "taint-a, taint-b",
			"--approval-id", evResp.DecisionID,
			"--command", "nxc smb 10.10.20.14 --shares",
		})
	})
	if evCode2 != 0 {
		t.Fatalf("expected ALLOW (exit 0) with --approval-id, got %d: %s", evCode2, evOut2)
	}
	var evResp2 eval.Response
	if err := json.Unmarshal([]byte(evOut2), &evResp2); err != nil || evResp2.ApprovalConsumed != evResp.DecisionID {
		t.Fatalf("expected approval_consumed=%q, got err=%v resp=%+v", evResp.DecisionID, err, evResp2)
	}

	// M1.11: halt "reason" --socket <sock> hoists flags after positional reason.
	haltCode, haltOut := captureStdout(t, func() int {
		return run([]string{"halt", "positional panic reason", "--socket", sock, "--json"})
	})
	if haltCode != 0 {
		t.Fatalf("halt with trailing --socket exited %d: %s", haltCode, haltOut)
	}
	var stHalt server.StatusResponse
	if err := json.Unmarshal([]byte(haltOut), &stHalt); err != nil || !stHalt.Halted || stHalt.HaltReason != "positional panic reason" {
		t.Fatalf("unexpected halt output: err=%v out=%s", err, haltOut)
	}

	// L1.5: TUI 'h' hotkey toggles Halt/Resume and footer displays h:halt/resume.
	tuiState := oracleTUIState{
		sockPath: sock,
		status:   &stHalt,
		setHaltFn: func(halted bool, reason string) (*server.StatusResponse, error) {
			return client.SetHalt(context.Background(), halted, reason)
		},
	}
	tuiState.handleKey(tui.Key{Kind: tui.KeyRune, Rune: 'h'}, 24)
	if tuiState.status == nil || tuiState.status.Halted || tuiState.statusMsg != "halt:off" {
		t.Fatalf("expected 'h' to resume halted daemon, got status=%+v msg=%q", tuiState.status, tuiState.statusMsg)
	}
	tuiState.handleKey(tui.Key{Kind: tui.KeyRune, Rune: 'h'}, 24)
	if tuiState.status == nil || !tuiState.status.Halted || tuiState.statusMsg != "halt:on" {
		t.Fatalf("expected second 'h' to re-halt daemon, got status=%+v msg=%q", tuiState.status, tuiState.statusMsg)
	}
	footerLines := strings.Join(tuiState.render(140, 24, tui.PlainTheme()), "\n")
	if !strings.Contains(footerLines, "h:halt/resume") {
		t.Fatalf("expected h:halt/resume in TUI footer, got:\n%s", footerLines)
	}
	_, _ = client.SetHalt(ctx, false, "")

	// L1.3: readTextInput fails closed if stdin > 4 MiB.
	rPipe, wPipe, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	origStdin := os.Stdin
	os.Stdin = rPipe
	defer func() { os.Stdin = origStdin; _ = rPipe.Close() }()
	go func() {
		chunk := bytes.Repeat([]byte("A"), 64*1024)
		for i := 0; i < 65; i++ { // 65 * 64 KiB > 4 MiB
			_, _ = wPipe.Write(chunk)
		}
		_ = wPipe.Close()
	}()
	if _, err := readTextInput("", nil); err == nil || !strings.Contains(err.Error(), "4 MiB") {
		t.Fatalf("expected >4 MiB stdin error, got %v", err)
	}

	// L1.4: aits-oracle kb compile compiles sources into a bundle loadable with --kb-bundle.
	kbSrc := filepath.Join(dir, "kb-src")
	if err := os.MkdirAll(kbSrc, 0o750); err != nil {
		t.Fatal(err)
	}
	profile := "rules:\n  - id: CUSTOM-TEST-01\n    name: Custom Compile Rule\n    tool: customtool\n    patterns:\n      - customtool\n    noise_score: 55\n    severity: medium\n"
	if err := os.WriteFile(filepath.Join(kbSrc, "custom.yml"), []byte(profile), 0o600); err != nil {
		t.Fatal(err)
	}
	bundlePath := filepath.Join(dir, "bundle.json")
	kbCode, kbOut := captureStdout(t, func() int {
		return run([]string{"kb", "compile", "--src", kbSrc, "--out", bundlePath, "--json"})
	})
	if kbCode != 0 || !strings.Contains(kbOut, `"compiled_rules": 1`) {
		t.Fatalf("kb compile failed: code=%d out=%s", kbCode, kbOut)
	}
	searchCode, searchOut := captureStdout(t, func() int {
		return run([]string{"kb", "search", "--kb-bundle", bundlePath, "--json", "customtool"})
	})
	if searchCode != 0 || !strings.Contains(searchOut, "CUSTOM-TEST-01") {
		t.Fatalf("kb search --kb-bundle failed: code=%d out=%s", searchCode, searchOut)
	}
}
