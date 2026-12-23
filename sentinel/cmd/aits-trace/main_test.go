package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aits/sentinel/internal/event"
	"github.com/aits/sentinel/internal/trigger"
	"github.com/aits/tui"
)

func TestCLIVersionAndInitDir(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := run([]string{"version"}, &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), "aits-trace") {
		t.Fatalf("version failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	tmp := t.TempDir()
	target := filepath.Join(tmp, "sentinel-dir")
	out.Reset()
	errBuf.Reset()
	code = run([]string{"init-dir", "--path", target}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("init-dir failed: code=%d err=%q", code, errBuf.String())
	}
	if _, err := os.Stat(filepath.Join(target, "artifacts")); err != nil {
		t.Fatalf("expected artifacts subdir: %v", err)
	}
}

func TestCLITriggersSubcommands(t *testing.T) {
	tmp := t.TempDir()
	trigPath := filepath.Join(tmp, "triggers.yml")
	yamlContent := `
rules:
  - name: kerb-capture
    binaries: [getTGT.py, kinit]
    snapshot_files: ["$KRB5CCNAME"]
    env_dump: true
`
	if err := os.WriteFile(trigPath, []byte(yamlContent), 0o640); err != nil {
		t.Fatalf("write triggers: %v", err)
	}

	var out, errBuf bytes.Buffer
	if code := run([]string{"triggers", "validate", "--file", trigPath}, &out, &errBuf); code != 0 {
		t.Fatalf("triggers validate failed: code=%d err=%q", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "VALID:") {
		t.Errorf("unexpected validate output: %q", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"triggers", "ls", "--file", trigPath}, &out, &errBuf); code != 0 {
		t.Fatalf("triggers ls failed: code=%d err=%q", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "kerb-capture") {
		t.Errorf("expected rule name in ls output: %q", out.String())
	}

	// Invalid YAML returns exit code 1.
	badPath := filepath.Join(tmp, "bad.yml")
	_ = os.WriteFile(badPath, []byte("rules: []\n"), 0o640)
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"triggers", "validate", "--file", badPath}, &out, &errBuf); code == 0 {
		t.Fatalf("expected invalid trigger profile to exit non-zero")
	}
}

func TestCLIRecordVerifyQueryEndToEnd(t *testing.T) {
	tmp := t.TempDir()
	sentinelDir := filepath.Join(tmp, "sentinel")
	logPath := filepath.Join(sentinelDir, "logs.json")
	artDir := filepath.Join(sentinelDir, "artifacts")
	trigPath := filepath.Join(tmp, "triggers.yml")
	ccachePath := filepath.Join(tmp, "op.ccache")

	_ = os.WriteFile(ccachePath, []byte("TICKET-BYTES"), 0o600)
	_ = os.WriteFile(trigPath, []byte(`
rules:
  - name: kerberos-ticket-capture
    binaries: [getTGT.py]
    snapshot_files: ["$KRB5CCNAME"]
    env_dump: true
`), 0o640)

	t.Setenv("KRB5CCNAME", ccachePath)
	t.Setenv("PASSWORD", "Hunter2!")
	t.Setenv("TARGET", "10.10.10.10")

	var out, errBuf bytes.Buffer
	if code := run([]string{"init-dir", "--path", sentinelDir}, &out, &errBuf); code != 0 {
		t.Fatalf("init-dir failed: %s", errBuf.String())
	}

	// Record command 1 (triggers artifact capture + password redaction + hash chain).
	out.Reset()
	errBuf.Reset()
	code := run([]string{
		"record",
		"--raw", "getTGT.py corp.local/admin:$PASSWORD@$TARGET",
		"--resolved", "getTGT.py corp.local/admin",
		"--exit-code", "0",
		"--shell", "zsh",
		"--session-id", "s1",
		"--container", "redbox-01",
		"--log-file", logPath,
		"--artifacts-dir", artDir,
		"--triggers", trigPath,
		"--redact",
		"--hash-chain",
	}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("record 1 exited %d", code)
	}
	if out.Len() != 0 {
		t.Fatalf("record must produce zero stdout noise, got %q", out.String())
	}

	// Record command 2 (non-zero exit code, no trigger match).
	code = run([]string{
		"record",
		"--raw", "nmap -sn 10.0.0.1",
		"--exit-code", "1",
		"--shell", "zsh",
		"--container", "redbox-01",
		"--log-file", logPath,
		"--artifacts-dir", artDir,
		"--triggers", trigPath,
		"--redact",
		"--hash-chain",
	}, &out, &errBuf)
	if code != 0 || out.Len() != 0 {
		t.Fatalf("record 2 failed: code=%d out=%q", code, out.String())
	}

	// Verify PASS.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"verify", "--log-file", logPath}, &out, &errBuf); code != 0 {
		t.Fatalf("verify failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "PASS  ") {
		t.Errorf("expected PASS output, got %q", out.String())
	}

	// Query --artifacts-only --json.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"query", "--log-file", logPath, "--artifacts-only", "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("query failed: %s", errBuf.String())
	}
	var events []event.Event
	if err := json.Unmarshal(out.Bytes(), &events); err != nil {
		t.Fatalf("unmarshal query json: %v\nraw: %s", err, out.String())
	}
	if len(events) != 1 {
		t.Fatalf("expected 1 artifact event, got %d", len(events))
	}
	ev := events[0]
	if ev.ReferencedEnvVars["PASSWORD"] != event.RedactedPlaceholder {
		t.Errorf("PASSWORD not redacted: %+v", ev.ReferencedEnvVars)
	}
	if ev.ReferencedEnvVars["TARGET"] != "10.10.10.10" {
		t.Errorf("TARGET = %q, want 10.10.10.10", ev.ReferencedEnvVars["TARGET"])
	}
	if ev.ArtifactID == "" {
		t.Fatalf("expected non-empty artifact_id")
	}

	// Verify disk-backed manifest exists.
	manBytes, err := os.ReadFile(filepath.Join(artDir, ev.ArtifactID, "manifest.json"))
	if err != nil {
		t.Fatalf("read artifact manifest: %v", err)
	}
	var man trigger.Manifest
	if err := json.Unmarshal(manBytes, &man); err != nil {
		t.Fatalf("unmarshal manifest: %v", err)
	}
	if man.ArtifactID != ev.ArtifactID {
		t.Errorf("manifest artifact_id mismatch: %q vs %q", man.ArtifactID, ev.ArtifactID)
	}

	// Query --exit-code 1.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"query", "--log-file", logPath, "--exit-code", "1", "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("query exit-code 1 failed: %s", errBuf.String())
	}
	events = nil
	if err := json.Unmarshal(out.Bytes(), &events); err != nil {
		t.Fatalf("unmarshal query json: %v", err)
	}
	if len(events) != 1 || events[0].ExitCode != 1 {
		t.Fatalf("expected 1 event with exit_code=1, got %+v", events)
	}

	// Tamper log and confirm verify exits 1.
	rawLog, _ := os.ReadFile(logPath)
	tampered := strings.Replace(string(rawLog), "nmap -sn 10.0.0.1", "nmap -sn 192.168.1.1", 1)
	_ = os.WriteFile(logPath, []byte(tampered), 0o640)

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"verify", "--log-file", logPath}, &out, &errBuf); code == 0 {
		t.Fatalf("expected verify to FAIL on tampered log")
	}
}

func TestCLIRecordNeverDisruptsShellOnFailure(t *testing.T) {
	var out, errBuf bytes.Buffer
	// Missing/broken trigger file and invalid flag must still exit 0 with zero stdout.
	code := run([]string{
		"record",
		"--raw", "echo hi",
		"--triggers", "/nonexistent/triggers.yml",
		"--log-file", "/nonexistent-root-dir/cannot-write/logs.json",
	}, &out, &errBuf)
	if code != 0 || out.Len() != 0 {
		t.Fatalf("record disrupted shell: code=%d out=%q", code, out.String())
	}
}

func TestUsageIncludesTUIAndBranding(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run([]string{"help"}, &out, &errBuf); code != 0 {
		t.Fatalf("help failed: code=%d err=%q", code, errBuf.String())
	}
	help := out.String()
	if !strings.Contains(help, "aits-trace") {
		t.Errorf("expected aits-trace branding in help, got:\n%s", help)
	}
	if !strings.Contains(help, "tui") {
		t.Errorf("expected tui subcommand in help, got:\n%s", help)
	}
}

func TestQueryTableWidthsAndNoColor(t *testing.T) {
	events := []event.Event{
		{
			TimestampStart: "2026-12-15T23:14:02Z",
			DurationMS:     45,
			ContainerName:  "ad-corp",
			RawCommand:     "nxc smb 10.10.10.12 -u $USER -p $PASSWORD --shares --continue-on-success",
			ExitCode:       0,
			ArtifactID:     "art-81c4f0",
		},
		{
			TimestampStart: "2026-12-15T23:15:49Z",
			DurationMS:     2400,
			ContainerName:  "ad-corp",
			RawCommand:     "bloodhound-python -c All -d corp.local -u $USER -p $PASSWORD",
			ExitCode:       1,
		},
	}

	for _, width := range []int{80, 120} {
		// Colored TTY theme.
		rendered := renderQueryTable(events, width, tui.NewTheme(true, true))
		lines := strings.Split(rendered, "\n")
		if len(lines) < 4 {
			t.Fatalf("width=%d expected header+rule+2 rows, got %d lines", width, len(lines))
		}
		for i, line := range lines {
			if w := tui.VisibleWidth(line); w > width {
				t.Errorf("width=%d line %d exceeds width (%d > %d): %q", width, i, w, width, line)
			}
		}
		header := tui.StripANSI(lines[0])
		if width == 120 && !strings.Contains(header, "DUR") {
			t.Errorf("width=120 expected DUR column in header %q", header)
		}
		if width == 80 && !strings.Contains(rendered, "…") {
			t.Errorf("width=80 expected truncated command with ellipsis, got:\n%s", rendered)
		}

		// Plain / NO_COLOR theme must emit zero ANSI escapes.
		plain := renderQueryTable(events, width, tui.PlainTheme())
		if strings.Contains(plain, "\x1b[") {
			t.Errorf("width=%d plain theme leaked ANSI escape: %q", width, plain)
		}
		for i, line := range strings.Split(plain, "\n") {
			if w := tui.VisibleWidth(line); w > width {
				t.Errorf("width=%d plain line %d exceeds width (%d > %d)", width, i, w, width)
			}
		}
	}
}

func TestQueryCLILimitAndNoColor(t *testing.T) {
	tmp := t.TempDir()
	logPath := filepath.Join(tmp, "logs.json")
	for _, cmd := range []string{"echo one", "echo two", "echo three"} {
		var out, errBuf bytes.Buffer
		if code := run([]string{"record", "--raw", cmd, "--log-file", logPath, "--hash-chain"}, &out, &errBuf); code != 0 {
			t.Fatalf("record failed: %d", code)
		}
	}

	t.Setenv("NO_COLOR", "1")
	t.Setenv("COLUMNS", "80")

	var out, errBuf bytes.Buffer
	if code := run([]string{"query", "--log-file", logPath, "--limit", "2"}, &out, &errBuf); code != 0 {
		t.Fatalf("query failed: code=%d err=%q", code, errBuf.String())
	}
	res := out.String()
	if strings.Contains(res, "\x1b[") {
		t.Errorf("NO_COLOR mode emitted ANSI escapes: %q", res)
	}
	if strings.Contains(res, "echo one") || !strings.Contains(res, "echo two") || !strings.Contains(res, "echo three") {
		t.Errorf("expected --limit 2 to return latest 2 events, got:\n%s", res)
	}
}

func TestVerifyOutputAndJSONPreservation(t *testing.T) {
	tmp := t.TempDir()
	logPath := filepath.Join(tmp, "logs.json")
	var out, errBuf bytes.Buffer
	_ = run([]string{"record", "--raw", "id", "--exit-code", "0", "--log-file", logPath, "--hash-chain"}, &out, &errBuf)

	// Text PASS.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"verify", "--log-file", logPath}, &out, &errBuf); code != 0 {
		t.Fatalf("verify PASS failed: code=%d err=%q", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "PASS  1 events verified (1 hash-chained)") {
		t.Errorf("unexpected verify PASS output: %q", out.String())
	}

	// JSON PASS.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"verify", "--log-file", logPath, "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("verify --json failed: code=%d err=%q", code, errBuf.String())
	}
	var vr event.VerifyResult
	if err := json.Unmarshal(out.Bytes(), &vr); err != nil {
		t.Fatalf("unmarshal verify json: %v", err)
	}
	if !vr.Valid || vr.TotalEvents != 1 || vr.HashChained != 1 {
		t.Fatalf("unexpected verify json result: %+v", vr)
	}

	// Tamper -> Text FAIL + exit 1 + indented error details.
	raw, _ := os.ReadFile(logPath)
	_ = os.WriteFile(logPath, []byte(strings.Replace(string(raw), `"id"`, `"whoami"`, 1)), 0o640)

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"verify", "--log-file", logPath}, &out, &errBuf); code != 1 {
		t.Fatalf("expected verify FAIL exit code 1, got %d", code)
	}
	if !strings.Contains(out.String(), "FAIL  1 events checked (1 hash-chained), ") {
		t.Errorf("unexpected verify FAIL output: %q", out.String())
	}
	if !strings.Contains(errBuf.String(), "  - ") {
		t.Errorf("expected indented error details on stderr, got %q", errBuf.String())
	}
}

func TestTUINonTTYDegradationAndState(t *testing.T) {
	tmp := t.TempDir()
	logPath := filepath.Join(tmp, "logs.json")
	var out, errBuf bytes.Buffer
	_ = run([]string{"record", "--raw", "nmap -sn 10.0.0.1", "--exit-code", "0", "--container", "box1", "--log-file", logPath, "--hash-chain"}, &out, &errBuf)
	_ = run([]string{"record", "--raw", "curl http://10.0.0.2", "--exit-code", "1", "--container", "box1", "--log-file", logPath, "--hash-chain"}, &out, &errBuf)

	// Non-TTY stdout degrades to a single query table snapshot.
	t.Setenv("COLUMNS", "80")
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"tui", "--log-file", logPath}, &out, &errBuf); code != 0 {
		t.Fatalf("tui non-TTY failed: code=%d err=%q", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "nmap -sn 10.0.0.1") || !strings.Contains(out.String(), "curl http://10.0.0.2") {
		t.Errorf("expected snapshot table output, got:\n%s", out.String())
	}

	// Interactive state transitions.
	st := &tuiState{logFile: logPath}
	st.reload(true)
	if len(st.events) != 2 || !st.verifyRes.Valid {
		t.Fatalf("unexpected initial state: events=%d valid=%v", len(st.events), st.verifyRes.Valid)
	}

	// Toggle 'e' (non-zero exit filter).
	if st.handleKey(tui.Key{Kind: tui.KeyRune, Rune: 'e'}, 10) {
		t.Fatal("unexpected quit on 'e'")
	}
	if len(st.events) != 1 || st.events[0].ExitCode != 1 {
		t.Fatalf("expected 1 non-zero event after 'e', got %+v", st.events)
	}
	st.handleKey(tui.Key{Kind: tui.KeyRune, Rune: 'e'}, 10)

	// Inline '/' filter.
	st.handleKey(tui.Key{Kind: tui.KeyRune, Rune: '/'}, 10)
	for _, r := range "nmap" {
		st.handleKey(tui.Key{Kind: tui.KeyRune, Rune: r}, 10)
	}
	st.handleKey(tui.Key{Kind: tui.KeyEnter}, 10)
	if len(st.events) != 1 || !strings.Contains(st.events[0].RawCommand, "nmap") {
		t.Fatalf("expected filtered nmap event, got %+v", st.events)
	}

	// Width clamping at 80 & 120 cols.
	for _, w := range []int{80, 120} {
		lines := st.renderLines(w, 24, tui.PlainTheme())
		for i, line := range lines {
			if vw := tui.VisibleWidth(line); vw > w {
				t.Errorf("tui renderLines width=%d line %d exceeds width (%d > %d)", w, i, vw, w)
			}
		}
	}

	// Quit keys.
	if !st.handleKey(tui.Key{Kind: tui.KeyRune, Rune: 'q'}, 10) {
		t.Error("expected 'q' to quit")
	}
	if !st.handleKey(tui.Key{Kind: tui.KeyEsc}, 10) {
		t.Error("expected Esc to quit")
	}
	if !st.handleKey(tui.Key{Kind: tui.KeyCtrlC}, 10) {
		t.Error("expected Ctrl-C to quit")
	}
}

func TestCLIRecordOpsecCorrelationFlagsEnvAndTamper(t *testing.T) {
	tmp := t.TempDir()
	logPath := filepath.Join(tmp, "logs.json")

	// 1. Explicit flags override env vars and persist via record.
	t.Setenv("AITS_OPSEC_DECISION_ID", "env-dec-000")
	t.Setenv("AITS_OPSEC_NOISE_SCORE", "11")
	t.Setenv("AITS_OPSEC_CONTEXT_HASH", "env-ctx-000")

	var out, errBuf bytes.Buffer
	code := run([]string{
		"record",
		"--raw", "nxc smb 10.10.10.5",
		"--opsec-decision-id", "flag-dec-123",
		"--opsec-noise-score", "85",
		"--opsec-context-hash", "flag-ctx-456",
		"--log-file", logPath,
		"--hash-chain",
	}, &out, &errBuf)
	if code != 0 || out.Len() != 0 {
		t.Fatalf("record with flags failed: code=%d out=%q", code, out.String())
	}

	// 2. Omitted flags fall back to AITS_OPSEC_* env vars.
	code = run([]string{
		"record",
		"--raw", "bloodhound-python -c All",
		"--log-file", logPath,
		"--hash-chain",
	}, &out, &errBuf)
	if code != 0 || out.Len() != 0 {
		t.Fatalf("record with env fallback failed: code=%d out=%q", code, out.String())
	}

	// Verify PASS cleanly.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"verify", "--log-file", logPath}, &out, &errBuf); code != 0 {
		t.Fatalf("verify failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "PASS  2 events verified (2 hash-chained)") {
		t.Errorf("unexpected verify PASS output: %q", out.String())
	}

	// Query --json confirms both events persisted OPSEC fields.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"query", "--log-file", logPath, "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("query failed: code=%d err=%q", code, errBuf.String())
	}
	var events []event.Event
	if err := json.Unmarshal(out.Bytes(), &events); err != nil {
		t.Fatalf("unmarshal query json: %v", err)
	}
	if len(events) != 2 {
		t.Fatalf("expected 2 events, got %d", len(events))
	}
	if events[0].OpsecDecisionID != "flag-dec-123" || events[0].OpsecNoiseScore != 85 || events[0].OpsecContextHash != "flag-ctx-456" {
		t.Errorf("event[0] OPSEC mismatch: %+v", events[0])
	}
	if events[1].OpsecDecisionID != "env-dec-000" || events[1].OpsecNoiseScore != 11 || events[1].OpsecContextHash != "env-ctx-000" {
		t.Errorf("event[1] OPSEC env fallback mismatch: %+v", events[1])
	}

	// Tampering with opsec_decision_id breaks SHA-256 chain (verify detects FAIL).
	rawLog, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read log: %v", err)
	}
	tamperDecPath := filepath.Join(tmp, "tamper-dec.json")
	if err := os.WriteFile(tamperDecPath, []byte(strings.Replace(string(rawLog), "flag-dec-123", "flag-dec-999", 1)), 0o640); err != nil {
		t.Fatalf("write tamper-dec: %v", err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"verify", "--log-file", tamperDecPath}, &out, &errBuf); code == 0 {
		t.Fatalf("expected verify FAIL on tampered opsec_decision_id, got code=0 out=%q", out.String())
	}
	if !strings.Contains(out.String(), "FAIL  ") {
		t.Errorf("expected FAIL output on tampered opsec_decision_id, got %q", out.String())
	}

	// Tampering with opsec_context_hash breaks SHA-256 chain (verify detects FAIL).
	tamperCtxPath := filepath.Join(tmp, "tamper-ctx.json")
	if err := os.WriteFile(tamperCtxPath, []byte(strings.Replace(string(rawLog), "env-ctx-000", "env-ctx-evil", 1)), 0o640); err != nil {
		t.Fatalf("write tamper-ctx: %v", err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"verify", "--log-file", tamperCtxPath}, &out, &errBuf); code == 0 {
		t.Fatalf("expected verify FAIL on tampered opsec_context_hash, got code=0 out=%q", out.String())
	}
	if !strings.Contains(out.String(), "FAIL  ") {
		t.Errorf("expected FAIL output on tampered opsec_context_hash, got %q", out.String())
	}
}

func TestBashHookPromptCommandTrailingSemicolonAndSpace(t *testing.T) {
	hookPath, err := filepath.Abs(filepath.Join("..", "..", "hooks", "sentinel.bash"))
	if err != nil {
		t.Fatalf("resolve hook path: %v", err)
	}
	script := `PROMPT_COMMAND="history -a; "
source "$1"
bash -n -c "$PROMPT_COMMAND"
printf '%s' "$PROMPT_COMMAND"`
	cmd := exec.Command("bash", "-c", script, "_", hookPath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("sentinel.bash failed with trailing '; ' in PROMPT_COMMAND: %v\noutput: %s", err, string(out))
	}
	got := string(out)
	if strings.Contains(got, "; ;") || got != "_aits_sentinel_prompt_command; history -a; _aits_sentinel_prompt_done" {
		t.Fatalf("unexpected PROMPT_COMMAND: %q", got)
	}
}

func TestTUIReloadIfChangedSkipsUnchangedAndReverify(t *testing.T) {
	tmp := t.TempDir()
	logPath := filepath.Join(tmp, "logs.json")
	var out, errBuf bytes.Buffer
	_ = run([]string{"record", "--raw", "id", "--log-file", logPath, "--hash-chain"}, &out, &errBuf)

	st := &tuiState{logFile: logPath}
	st.reload(true)
	if len(st.events) != 1 || st.verifyRes == nil || st.verifyRes.TotalEvents != 1 {
		t.Fatalf("unexpected initial reload: events=%d verify=%+v", len(st.events), st.verifyRes)
	}

	// Unchanged file skips reload.
	if st.reloadIfChanged() {
		t.Fatal("expected reloadIfChanged=false when file unchanged")
	}

	// Appending a second event triggers reload without re-running VerifyChain.
	_ = run([]string{"record", "--raw", "whoami", "--log-file", logPath, "--hash-chain"}, &out, &errBuf)
	if !st.reloadIfChanged() {
		t.Fatal("expected reloadIfChanged=true after new event appended")
	}
	if len(st.events) != 2 {
		t.Fatalf("expected 2 events after reloadIfChanged, got %d", len(st.events))
	}
	if st.verifyRes.TotalEvents != 1 {
		t.Fatalf("expected VerifyChain not to re-run on tick reload, got TotalEvents=%d", st.verifyRes.TotalEvents)
	}

	// Manual 'v' re-runs VerifyChain.
	st.handleKey(tui.Key{Kind: tui.KeyRune, Rune: 'v'}, 10)
	if st.verifyRes.TotalEvents != 2 || !st.verifyRes.Valid {
		t.Fatalf("expected manual 'v' to re-verify 2 events, got %+v", st.verifyRes)
	}
}
