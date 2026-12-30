package main

import (
	"bytes"
	"encoding/json"
	"fmt"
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
	if !strings.Contains(out.String(), "  - ") {
		t.Errorf("expected indented error details on stdout, got %q", out.String())
	}
	if errBuf.Len() != 0 {
		t.Errorf("expected empty stderr on verify FAIL details, got %q", errBuf.String())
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

	// Quit keys: Esc clears active filter first before quitting on next Esc.
	if !st.handleKey(tui.Key{Kind: tui.KeyRune, Rune: 'q'}, 10) {
		t.Error("expected 'q' to quit")
	}
	if st.handleKey(tui.Key{Kind: tui.KeyEsc}, 10) {
		t.Error("expected first Esc with active filter to clear filter, not quit")
	}
	if st.filter != "" || len(st.events) != 2 {
		t.Fatalf("expected active filter cleared and all 2 events restored, got filter=%q events=%d", st.filter, len(st.events))
	}
	if !st.handleKey(tui.Key{Kind: tui.KeyEsc}, 10) {
		t.Error("expected second Esc after filter cleared to quit")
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
	// H4.5: non-interactive shells skip instrumentation.
	nonIntCmd := exec.Command("bash", "-c", `PROMPT_COMMAND="history -a; "; source "$1"; printf '%s' "$PROMPT_COMMAND"`, "_", hookPath)
	nonIntOut, err := nonIntCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("non-interactive source failed: %v\n%s", err, string(nonIntOut))
	}
	if string(nonIntOut) != "history -a; " {
		t.Fatalf("H4.5: expected non-interactive shell to skip hook, got %q", string(nonIntOut))
	}

	// Interactive shell strips trailing '; ', checks syntax, and resets _AITS_SENTINEL_IN_PROMPT even on early return.
	script := `PROMPT_COMMAND="history -a; "
source "$1"
bash -n -c "$PROMPT_COMMAND"
eval "$PROMPT_COMMAND"
printf '%s|%s|%s' "$PROMPT_COMMAND" "$_AITS_SENTINEL_USER_PC" "$_AITS_SENTINEL_IN_PROMPT"`
	cmd := exec.Command("bash", "-ic", script, "_", hookPath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("sentinel.bash failed with trailing '; ' in PROMPT_COMMAND: %v\noutput: %s", err, string(out))
	}
	got := string(out)
	if strings.Contains(got, "; ;") || !strings.Contains(got, "_aits_sentinel_prompt_command") || !strings.Contains(got, "_aits_sentinel_prompt_done") || !strings.HasSuffix(got, "|history -a|0") {
		t.Fatalf("unexpected interactive PROMPT_COMMAND result: %q", got)
	}

	// Early return in intervening PROMPT_COMMAND still resets _AITS_SENTINEL_IN_PROMPT=0.
	earlyScript := `PROMPT_COMMAND="return 1; "
source "$1"
eval "$PROMPT_COMMAND"
printf '%s' "$_AITS_SENTINEL_IN_PROMPT"`
	earlyCmd := exec.Command("bash", "-ic", earlyScript, "_", hookPath)
	earlyOut, err := earlyCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("early return PROMPT_COMMAND test failed: %v\n%s", err, string(earlyOut))
	}
	if !strings.HasSuffix(string(earlyOut), "0") {
		t.Fatalf("H4.5: expected _AITS_SENTINEL_IN_PROMPT=0 after early return, got %q", string(earlyOut))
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

	// Appending a second event triggers reload AND re-runs VerifyChain so chain:PASS is never stale.
	_ = run([]string{"record", "--raw", "whoami", "--log-file", logPath, "--hash-chain"}, &out, &errBuf)
	if !st.reloadIfChanged() {
		t.Fatal("expected reloadIfChanged=true after new event appended")
	}
	if len(st.events) != 2 {
		t.Fatalf("expected 2 events after reloadIfChanged, got %d", len(st.events))
	}
	if st.verifyRes == nil || st.verifyRes.TotalEvents != 2 || !st.verifyRes.Valid {
		t.Fatalf("expected VerifyChain to re-run on tick reload (TotalEvents=2, Valid=true), got %+v", st.verifyRes)
	}

	// Manual 'v' re-runs VerifyChain.
	st.handleKey(tui.Key{Kind: tui.KeyRune, Rune: 'v'}, 10)
	if st.verifyRes.TotalEvents != 2 || !st.verifyRes.Valid {
		t.Fatalf("expected manual 'v' to re-verify 2 events, got %+v", st.verifyRes)
	}
}

func TestTUICursorNavigationFollowTailAndInspector(t *testing.T) {
	tmp := t.TempDir()
	logPath := filepath.Join(tmp, "logs.json")
	longCmd := "nxc smb 10.10.10.5 -u admin -p secret --shares --users --groups --pass-pol"

	var out, errBuf bytes.Buffer
	for _, spec := range []struct {
		raw      string
		resolved string
		decID    string
		noise    string
		exit     string
	}{
		{"echo one", "", "dec-1", "15", "0"},
		{"echo two", "", "dec-2", "45", "0"},
		{"echo three", "", "", "0", "0"},
		{"echo four", "", "", "0", "0"},
		{"echo five", "", "", "0", "0"},
		{longCmd, "nxc smb 10.10.10.5 -u admin -p redacted", "dec-6", "85", "1"},
	} {
		args := []string{
			"record",
			"--raw", spec.raw,
			"--redact=false",
			"--exit-code", spec.exit,
			"--shell", "zsh",
			"--container", "redbox-01",
			"--log-file", logPath,
			"--hash-chain",
		}
		if spec.resolved != "" {
			args = append(args, "--resolved", spec.resolved)
		}
		if spec.decID != "" {
			args = append(args, "--opsec-decision-id", spec.decID)
		}
		if spec.noise != "0" {
			args = append(args, "--opsec-noise-score", spec.noise)
		}
		if code := run(args, &out, &errBuf); code != 0 {
			t.Fatalf("record %q failed: code=%d err=%q", spec.raw, code, errBuf.String())
		}
	}

	st := &tuiState{logFile: logPath, followTail: true}
	st.reload(true)
	if st.cursor != 5 || !st.followTail {
		t.Fatalf("expected initial cursor=5 followTail=true, got cursor=%d follow=%v", st.cursor, st.followTail)
	}

	// Render shows inline N:<score> badges, cursor prefix, range, and FOLLOW badge.
	rendered := strings.Join(st.renderLines(120, 24, tui.PlainTheme()), "\n")
	for _, want := range []string{"N:15", "N:45", "N:--", "N:85", "› ", "[1-6/6]", "[FOLLOW]", "[Enter/i:detail"} {
		if !strings.Contains(rendered, want) {
			t.Errorf("expected %q in rendered output, got:\n%s", want, rendered)
		}
	}

	// Color mode styles N:<score> by threshold (>=70 Err, >=40 Warn, <40 Ok, 0 Dim).
	colorTheme := tui.NewTheme(true, true)
	_, badgeLow := formatNoiseBadge(15, colorTheme)
	_, badgeMid := formatNoiseBadge(45, colorTheme)
	_, badgeHigh := formatNoiseBadge(85, colorTheme)
	_, badgeZero := formatNoiseBadge(0, colorTheme)
	if badgeLow != colorTheme.Ok("N:15") {
		t.Errorf("score 15 should use Ok styling, got %q", badgeLow)
	}
	if badgeMid != colorTheme.Warn("N:45") {
		t.Errorf("score 45 should use Warn styling, got %q", badgeMid)
	}
	if badgeHigh != colorTheme.Err("N:85") {
		t.Errorf("score 85 should use Err styling, got %q", badgeHigh)
	}
	if badgeZero != colorTheme.Dim("N:--") {
		t.Errorf("score 0 should use Dim styling, got %q", badgeZero)
	}

	// Moving up pauses followTail; moving back down to last event re-enables it.
	st.handleKey(tui.Key{Kind: tui.KeyRune, Rune: 'k'}, 4)
	if st.cursor != 4 || st.followTail {
		t.Fatalf("expected cursor=4 followTail=false after 'k', got cursor=%d follow=%v", st.cursor, st.followTail)
	}
	pausedView := strings.Join(st.renderLines(120, 24, tui.PlainTheme()), "\n")
	if !strings.Contains(pausedView, "[PAUSED]") {
		t.Errorf("expected [PAUSED] badge when followTail=false, got:\n%s", pausedView)
	}

	// Appending new event while paused must keep cursor on index 4 (not yank to tail).
	if code := run([]string{"record", "--raw", "echo seven", "--log-file", logPath, "--hash-chain"}, &out, &errBuf); code != 0 {
		t.Fatalf("record seven failed: %d", code)
	}
	if !st.reloadIfChanged() {
		t.Fatal("expected reloadIfChanged=true")
	}
	if st.cursor != 4 || st.followTail || len(st.events) != 7 {
		t.Fatalf("expected cursor to stay at 4 while paused (total 7), got cursor=%d follow=%v total=%d", st.cursor, st.followTail, len(st.events))
	}

	// PgUp moves up and stays paused; G jumps to tail and re-enables followTail.
	st.handleKey(tui.Key{Kind: tui.KeyPageUp}, 4)
	if st.cursor != 0 || st.followTail {
		t.Fatalf("expected cursor=0 followTail=false after PgUp, got cursor=%d follow=%v", st.cursor, st.followTail)
	}
	st.handleKey(tui.Key{Kind: tui.KeyRune, Rune: 'G'}, 4)
	if st.cursor != 6 || !st.followTail {
		t.Fatalf("expected cursor=6 followTail=true after 'G', got cursor=%d follow=%v", st.cursor, st.followTail)
	}

	// Navigate to longCmd (index 5) via 'k' and open inspector with Enter.
	st.handleKey(tui.Key{Kind: tui.KeyRune, Rune: 'k'}, 4)
	if st.cursor != 5 {
		t.Fatalf("expected cursor=5, got %d", st.cursor)
	}
	st.handleKey(tui.Key{Kind: tui.KeyEnter}, 4)
	if !st.showDetail {
		t.Fatal("expected showDetail=true after Enter")
	}
	detailView := strings.Join(st.renderLines(120, 24, tui.PlainTheme()), "\n")
	for _, want := range []string{longCmd, "nxc smb 10.10.10.5 -u admin -p redacted", "dec-6", "noise=85", "redbox-01", "Hash"} {
		if !strings.Contains(detailView, want) {
			t.Errorf("expected %q in detail drawer, got:\n%s", want, detailView)
		}
	}

	// Layered Esc: '/' filter open -> Esc closes filter only; Esc again closes detail; Esc again quits.
	st.handleKey(tui.Key{Kind: tui.KeyRune, Rune: '/'}, 4)
	if !st.filtering || !st.showDetail {
		t.Fatal("expected filtering=true and showDetail=true")
	}
	if st.handleKey(tui.Key{Kind: tui.KeyEsc}, 4) {
		t.Fatal("first Esc should close filter, not quit")
	}
	if st.filtering || !st.showDetail {
		t.Fatalf("expected filtering=false, showDetail=true; got filtering=%v showDetail=%v", st.filtering, st.showDetail)
	}
	if st.handleKey(tui.Key{Kind: tui.KeyEsc}, 4) {
		t.Fatal("second Esc should close detail drawer, not quit")
	}
	if st.showDetail {
		t.Fatal("expected showDetail=false after second Esc")
	}
	if !st.handleKey(tui.Key{Kind: tui.KeyEsc}, 4) {
		t.Fatal("third Esc with neither filter nor detail open should quit")
	}

	// 'i' toggles detail drawer and 'j' down to last event re-enables followTail.
	st.handleKey(tui.Key{Kind: tui.KeyRune, Rune: 'i'}, 4)
	if !st.showDetail {
		t.Fatal("expected 'i' to open detail drawer")
	}
	st.handleKey(tui.Key{Kind: tui.KeyRune, Rune: 'j'}, 4)
	if st.cursor != 6 || !st.followTail {
		t.Fatalf("expected 'j' to reach tail (cursor=6, followTail=true), got cursor=%d follow=%v", st.cursor, st.followTail)
	}
}

func TestCLIRecordVerifyQueryAndTUIAgentID(t *testing.T) {
	tmp := t.TempDir()
	logPath := filepath.Join(tmp, "logs.json")

	// 1. Flag overrides AITS_AGENT_ID env and trims whitespace.
	t.Setenv("AITS_AGENT_ID", "env-agent-fallback")

	var out, errBuf bytes.Buffer
	if code := run([]string{
		"record",
		"--raw", "nmap -sn 10.10.10.0/24",
		"--agent-id", " agent-recon-1 ",
		"--log-file", logPath,
		"--hash-chain",
	}, &out, &errBuf); code != 0 || out.Len() != 0 {
		t.Fatalf("record with --agent-id failed: code=%d out=%q", code, out.String())
	}

	// 2. Omitted flag falls back to AITS_AGENT_ID env.
	if code := run([]string{
		"record",
		"--raw", "bloodhound-python -c All",
		"--log-file", logPath,
		"--hash-chain",
	}, &out, &errBuf); code != 0 || out.Len() != 0 {
		t.Fatalf("record with AITS_AGENT_ID failed: code=%d out=%q", code, out.String())
	}

	// 3. No agent ID omits agent_id.
	t.Setenv("AITS_AGENT_ID", "")
	if code := run([]string{
		"record",
		"--raw", "id",
		"--log-file", logPath,
		"--hash-chain",
	}, &out, &errBuf); code != 0 || out.Len() != 0 {
		t.Fatalf("record without agent_id failed: code=%d out=%q", code, out.String())
	}

	// Verify SHA-256 hash chain passes.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"verify", "--log-file", logPath}, &out, &errBuf); code != 0 {
		t.Fatalf("verify failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "PASS  3 events verified (3 hash-chained)") {
		t.Errorf("unexpected verify output: %q", out.String())
	}

	// Query --agent-id agent-recon-1 --json.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"query", "--log-file", logPath, "--agent-id", "agent-recon-1", "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("query --agent-id failed: code=%d err=%q", code, errBuf.String())
	}
	var events []event.Event
	if err := json.Unmarshal(out.Bytes(), &events); err != nil {
		t.Fatalf("unmarshal query json: %v", err)
	}
	if len(events) != 1 || events[0].AgentID != "agent-recon-1" || events[0].RawCommand != "nmap -sn 10.10.10.0/24" {
		t.Fatalf("unexpected query --agent-id result: %+v", events)
	}

	// Query --agent-id env-agent-fallback --json.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"query", "--log-file", logPath, "--agent-id", "ENV-AGENT-FALLBACK", "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("query env fallback failed: code=%d err=%q", code, errBuf.String())
	}
	events = nil
	if err := json.Unmarshal(out.Bytes(), &events); err != nil {
		t.Fatalf("unmarshal query json: %v", err)
	}
	if len(events) != 1 || events[0].AgentID != "env-agent-fallback" {
		t.Fatalf("unexpected env fallback query result: %+v", events)
	}

	// TUI '/' search matches agent_id and detail inspector displays Agent when non-empty.
	st := &tuiState{logFile: logPath, followTail: true}
	st.reload(true)
	st.handleKey(tui.Key{Kind: tui.KeyRune, Rune: '/'}, 10)
	for _, r := range "agent-recon-1" {
		st.handleKey(tui.Key{Kind: tui.KeyRune, Rune: r}, 10)
	}
	st.handleKey(tui.Key{Kind: tui.KeyEnter}, 10)
	if len(st.events) != 1 || st.events[0].AgentID != "agent-recon-1" {
		t.Fatalf("expected TUI '/' filter to match agent-recon-1, got %+v", st.events)
	}

	st.handleKey(tui.Key{Kind: tui.KeyEnter}, 10)
	detailView := strings.Join(st.renderLines(120, 24, tui.PlainTheme()), "\n")
	if !strings.Contains(detailView, "Agent") || !strings.Contains(detailView, "agent-recon-1") {
		t.Errorf("expected Agent in TUI detail view, got:\n%s", detailView)
	}
}

func TestTUINewlineSanitizationRowCapHeaderAgentFlagAndErrorBanner(t *testing.T) {
	tmp := t.TempDir()
	logPath := filepath.Join(tmp, "logs.json")

	var out, errBuf bytes.Buffer
	for i := 0; i < 20; i++ {
		rawCmd := "echo cmd-" + strings.Repeat("x", i%3+1)
		agent := "agent-a"
		if i == 19 {
			rawCmd = "echo line1\nline2\r\n\tline3"
			agent = "agent-b"
		}
		if code := run([]string{
			"record",
			"--raw", rawCmd,
			"--container", "box1",
			"--agent-id", agent,
			"--opsec-noise-score", "55",
			"--log-file", logPath,
			"--hash-chain",
		}, &out, &errBuf); code != 0 {
			t.Fatalf("record %d failed", i)
		}
	}

	// 1. tui --agent-id filters non-TTY output and renderQueryTable includes NOISE + AGENT columns at width 120.
	t.Setenv("COLUMNS", "120")
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"tui", "--log-file", logPath, "--agent-id", "agent-b"}, &out, &errBuf); code != 0 {
		t.Fatalf("tui --agent-id failed: code=%d err=%q", code, errBuf.String())
	}
	tableOut := out.String()
	for _, want := range []string{"NOISE", "AGENT", "agent-b", "N:55", "echo line1 line2  line3"} {
		if !strings.Contains(tableOut, want) {
			t.Errorf("expected %q in tui --agent-id query table, got:\n%s", want, tableOut)
		}
	}

	// 2. Interactive TUI: no hardcoded 12-row cap on tall terminal, column header present, zero raw \n/\r/\t in rendered lines.
	st := &tuiState{logFile: logPath, followTail: true, showDetail: true}
	st.reload(true)
	if maxR := st.maxVisibleRows(40); maxR <= 12 {
		t.Fatalf("expected maxVisibleRows(40) > 12 without hardcoded cap, got %d", maxR)
	}
	lines := st.renderLines(120, 40, tui.PlainTheme())
	joined := strings.Join(lines, "\n")
	for _, hdr := range []string{"TIME", "EXIT", "NOISE", "CONTAINER", "COMMAND", "ARTIFACT"} {
		if !strings.Contains(lines[2], hdr) {
			t.Errorf("expected column header %q in line 2 %q", hdr, lines[2])
		}
	}
	if !strings.Contains(joined, "[1-20/20]") {
		t.Errorf("expected all 20 rows visible on 40-row terminal, got:\n%s", joined)
	}
	for i, line := range lines {
		if strings.ContainsAny(line, "\r\n\t") {
			t.Errorf("line %d contains unsanitized control char: %q", i, line)
		}
		if vw := tui.VisibleWidth(line); vw > 120 {
			t.Errorf("line %d exceeds width 120 (%d): %q", i, vw, line)
		}
	}

	// 3. 'g' jumps to top, 'G' jumps to tail, 'c' clears active filter.
	st.handleKey(tui.Key{Kind: tui.KeyRune, Rune: 'g'}, 20)
	if st.cursor != 0 || st.followTail {
		t.Fatalf("expected 'g' to jump to top (cursor=0, followTail=false), got cursor=%d follow=%v", st.cursor, st.followTail)
	}
	st.handleKey(tui.Key{Kind: tui.KeyRune, Rune: 'G'}, 20)
	if st.cursor != 19 || !st.followTail {
		t.Fatalf("expected 'G' to jump to tail (cursor=19, followTail=true), got cursor=%d follow=%v", st.cursor, st.followTail)
	}
	st.agentID = "agent-b"
	st.reload(false)
	if len(st.events) != 1 {
		t.Fatalf("expected 1 event for agent-b, got %d", len(st.events))
	}
	st.handleKey(tui.Key{Kind: tui.KeyRune, Rune: 'c'}, 20)
	if st.agentID != "" || len(st.events) != 20 {
		t.Fatalf("expected 'c' to clear filter and restore 20 events, got agentID=%q len=%d", st.agentID, len(st.events))
	}

	// 4. Corrupt log line: Query skips corrupt lines gracefully (H4.4), VerifyChain reports FAIL,
	// and unreadable log file surfaces ERR: in status bar.
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		t.Fatalf("open log for corruption test: %v", err)
	}
	_, _ = f.WriteString("{not valid json\n")
	_ = f.Close()
	st.reload(true)
	if st.loadErr != nil || len(st.events) != 20 {
		t.Fatalf("H4.4: expected Query/reload to skip corrupt line and keep 20 valid events, got loadErr=%v len=%d", st.loadErr, len(st.events))
	}
	if st.verifyRes == nil || st.verifyRes.Valid {
		t.Fatalf("expected VerifyChain to fail on corrupt NDJSON line, got %+v", st.verifyRes)
	}
	failView := strings.Join(st.renderLines(120, 24, tui.PlainTheme()), "\n")
	if !strings.Contains(failView, "chain:FAIL") {
		t.Errorf("expected visible chain:FAIL status on corrupt log line, got:\n%s", failView)
	}

	stMissing := &tuiState{logFile: filepath.Join(tmp, "does-not-exist.json")}
	stMissing.reload(false)
	if stMissing.loadErr == nil {
		t.Fatal("expected loadErr on missing log file")
	}
	errView := strings.Join(stMissing.renderLines(120, 24, tui.PlainTheme()), "\n")
	if !strings.Contains(errView, "ERR:") {
		t.Errorf("expected visible ERR: status bar on load error, got:\n%s", errView)
	}
}

func TestRecordCommandRedactionAndSanitizeSingleLineH41C11(t *testing.T) {
	// H4.1: sanitizeSingleLine strips CSI, OSC, C0, DEL, and C1 0x9b control sequences.
	rawDirty := "cmd \x1b[31mred\x1b[0m \x1b]0;evil-title\x07 \x00\x07\x1f\x7f\x9b[2J\u009bok\nnext\tline"
	clean := sanitizeSingleLine(rawDirty)
	if strings.ContainsAny(clean, "\x1b\x00\x07\x1f\x7f\x9b\r\n\t") || strings.Contains(clean, "evil-title") {
		t.Fatalf("H4.1: control/escape sequence leaked from sanitizeSingleLine: %q", clean)
	}
	if !strings.Contains(clean, "cmd red") || !strings.Contains(clean, "ok next line") {
		t.Fatalf("H4.1: unexpected sanitized text: %q", clean)
	}

	// C11: aits-trace record --redact=true scrubs inline credentials from RawCommand and ResolvedCommand.
	tmp := t.TempDir()
	logPath := filepath.Join(tmp, "logs.json")
	var out, errBuf bytes.Buffer
	code := run([]string{
		"record",
		"--raw", "nxc smb 10.0.0.5 -u admin -p InlineSecret123!",
		"--resolved", "nxc smb 10.0.0.5 -u admin -p InlineSecret123!",
		"--log-file", logPath,
		"--hash-chain",
	}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("record failed: %d", code)
	}
	events, err := event.Query(logPath, event.Filter{})
	if err != nil || len(events) != 1 {
		t.Fatalf("Query failed: err=%v events=%+v", err, events)
	}
	if strings.Contains(events[0].RawCommand, "InlineSecret123!") || strings.Contains(events[0].ResolvedCommand, "InlineSecret123!") {
		t.Fatalf("C11: inline secret leaked in recorded event: %+v", events[0])
	}
	if !strings.Contains(events[0].RawCommand, "-p [REDACTED]") {
		t.Fatalf("C11: expected [REDACTED] in raw_command, got %q", events[0].RawCommand)
	}
}

func TestWaves3And4SentinelErgonomicsAndHooks(t *testing.T) {
	tmp := t.TempDir()
	logPath := filepath.Join(tmp, "logs.json")
	t.Setenv("AITS_PUBLIC_HOST", "10.10.20.5")

	// Resolved command env var extraction (alias expansion).
	var out, errBuf bytes.Buffer
	code := run([]string{
		"record",
		"--raw", "scanbox",
		"--resolved", "nmap $AITS_PUBLIC_HOST",
		"--container", "redbox-01",
		"--exit-code", "42",
		"--log-file", logPath,
		"--hash-chain",
	}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("record failed: %d", code)
	}
	events, err := event.Query(logPath, event.Filter{})
	if err != nil || len(events) != 1 {
		t.Fatalf("Query failed: err=%v events=%+v", err, events)
	}
	if events[0].ReferencedEnvVars["AITS_PUBLIC_HOST"] != "10.10.20.5" {
		t.Fatalf("expected AITS_PUBLIC_HOST from resolved command, got %+v", events[0].ReferencedEnvVars)
	}

	// TUI header shows active --container and --exit-code badges; maxVisibleRows reserves 7 lines for detail.
	ec := 42
	st := &tuiState{logFile: logPath, container: "redbox-01", exitCode: &ec, showDetail: true}
	st.reload(true)
	if st.maxVisibleRows(20) != 8 { // 20 - (5 + 7) = 8
		t.Fatalf("expected maxVisibleRows(20)=8 with showDetail=true, got %d", st.maxVisibleRows(20))
	}
	rendered := strings.Join(st.renderLines(120, 20, tui.PlainTheme()), "\n")
	if !strings.Contains(rendered, "container:redbox-01") || !strings.Contains(rendered, "[exit=42]") {
		t.Fatalf("expected container and exit-code badges in TUI header, got:\n%s", rendered)
	}

	// triggers ls displays command_regex and exit_codes.
	trigPath := filepath.Join(tmp, "trig.yml")
	trigYAML := "rules:\n  - name: r1\n    command_regex: \"^nxc\"\n    exit_codes: [0, 2]\n    env_dump: true\n"
	if err := os.WriteFile(trigPath, []byte(trigYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"triggers", "ls", "--file", trigPath}, &out, &errBuf); code != 0 {
		t.Fatalf("triggers ls failed: %d err=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `command_regex="^nxc"`) || !strings.Contains(out.String(), "exit_codes=[0,2]") {
		t.Fatalf("expected command_regex and exit_codes in triggers ls output, got %q", out.String())
	}

	// sentinel.bash: AITS_CONTAINER fallback when AITS_CONTAINER_NAME unset, and AITS_SENTINEL_TRIGGERS=none/off disables default triggers.
	hookPath, err := filepath.Abs(filepath.Join("..", "..", "hooks", "sentinel.bash"))
	if err != nil {
		t.Fatal(err)
	}
	fakeBin := filepath.Join(tmp, "fake-trace.sh")
	captureFile := filepath.Join(tmp, "captured-args.txt")
	fakeScript := "#!/usr/bin/env bash\nprintf '%s\\n' \"$@\" > \"" + captureFile + "\"\n"
	if err := os.WriteFile(fakeBin, []byte(fakeScript), 0o700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", "-ic", `
unset AITS_CONTAINER_NAME
export AITS_CONTAINER="ctr-fallback-99"
export AITS_SENTINEL_TRIGGERS="none"
export AITS_SENTINEL_BIN="$2"
source "$1"
_AITS_SENTINEL_ACTIVE=1
_AITS_SENTINEL_RAW="id"
_AITS_SENTINEL_RESOLVED="id"
_aits_sentinel_prompt_command
`, "_", hookPath, fakeBin)
	if outBytes, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("bash hook test failed: %v\n%s", err, string(outBytes))
	}
	captured, err := os.ReadFile(captureFile)
	if err != nil {
		t.Fatalf("read captured args: %v", err)
	}
	if !strings.Contains(string(captured), "ctr-fallback-99") {
		t.Fatalf("expected AITS_CONTAINER fallback ctr-fallback-99 in args, got:\n%s", string(captured))
	}
	if strings.Contains(string(captured), "--triggers") {
		t.Fatalf("expected AITS_SENTINEL_TRIGGERS=none to disable --triggers, got:\n%s", string(captured))
	}
}

func TestTUIIncrementalTailVerificationTruncateAndInMemoryFilter(t *testing.T) {
	tmp := t.TempDir()
	logPath := filepath.Join(tmp, "logs.json")

	appendCmd := func(rawCmd string, exitCode int) {
		var out, errBuf bytes.Buffer
		if code := run([]string{
			"record",
			"--raw", rawCmd,
			"--exit-code", fmt.Sprintf("%d", exitCode),
			"--container", "box-tail",
			"--log-file", logPath,
			"--hash-chain",
		}, &out, &errBuf); code != 0 {
			t.Fatalf("record %q failed: code=%d err=%s", rawCmd, code, errBuf.String())
		}
	}

	// 1. Initial load of 2 events.
	appendCmd("nmap 10.0.0.1", 0)
	appendCmd("id", 0)

	st := &tuiState{logFile: logPath, followTail: true}
	st.reload(true)
	if len(st.allEvents) != 2 || len(st.events) != 2 {
		t.Fatalf("expected 2 initial events, got all=%d visible=%d", len(st.allEvents), len(st.events))
	}
	if !st.chainValid || st.chainTotal != 2 || st.chainHashed != 2 || st.verifyRes == nil || !st.verifyRes.Valid {
		t.Fatalf("expected valid 2-event incremental chain, got valid=%v total=%d hashed=%d res=%+v", st.chainValid, st.chainTotal, st.chainHashed, st.verifyRes)
	}
	initialOffset := st.lastOffset
	if initialOffset <= 0 {
		t.Fatalf("expected positive lastOffset after initial load, got %d", initialOffset)
	}

	// Unchanged file -> reloadIfChanged returns false.
	if st.reloadIfChanged() {
		t.Fatal("expected reloadIfChanged=false when file is unchanged")
	}

	// 2. Append 2 more events to the same file -> incremental tail-read & verification.
	appendCmd("curl http://10.0.0.1/fail", 22)
	appendCmd("whoami", 0)

	if !st.reloadIfChanged() {
		t.Fatal("expected reloadIfChanged=true after append")
	}
	if len(st.allEvents) != 4 || len(st.events) != 4 {
		t.Fatalf("expected 4 events after incremental append, got all=%d visible=%d", len(st.allEvents), len(st.events))
	}
	if st.lastOffset <= initialOffset {
		t.Fatalf("expected lastOffset to advance past %d, got %d", initialOffset, st.lastOffset)
	}
	if !st.chainValid || st.chainTotal != 4 || st.chainHashed != 4 || st.verifyRes == nil || !st.verifyRes.Valid {
		t.Fatalf("expected valid 4-event chain after incremental tail, got valid=%v total=%d hashed=%d res=%+v", st.chainValid, st.chainTotal, st.chainHashed, st.verifyRes)
	}

	// 3. In-memory filtering ('e', '/', 'c') must NOT re-read disk (prove by removing logPath temporarily).
	savedBytes, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read logPath: %v", err)
	}
	if err := os.Remove(logPath); err != nil {
		t.Fatalf("remove logPath: %v", err)
	}

	// Toggle 'e' (nonZeroOnly) -> 1 event ("curl http://10.0.0.1/fail").
	st.handleKey(tui.Key{Kind: tui.KeyRune, Rune: 'e'}, 10)
	if len(st.events) != 1 || st.events[0].ExitCode != 22 {
		t.Fatalf("expected 1 non-zero event from in-memory 'e' toggle, got %+v", st.events)
	}

	// Clear with 'c' -> restores all 4 events without touching disk.
	st.handleKey(tui.Key{Kind: tui.KeyRune, Rune: 'c'}, 10)
	if len(st.events) != 4 {
		t.Fatalf("expected 4 events restored from in-memory 'c', got %d", len(st.events))
	}

	// Filter with '/' -> "whoami" -> 1 event without touching disk.
	st.handleKey(tui.Key{Kind: tui.KeyRune, Rune: '/'}, 10)
	for _, r := range "whoami" {
		st.handleKey(tui.Key{Kind: tui.KeyRune, Rune: r}, 10)
	}
	st.handleKey(tui.Key{Kind: tui.KeyEnter}, 10)
	if len(st.events) != 1 || st.events[0].RawCommand != "whoami" {
		t.Fatalf("expected 1 event matching 'whoami' in memory, got %+v", st.events)
	}

	// Clear with Esc (since filter active and detail closed? wait: Esc quits if no detail; 'c' clears).
	st.handleKey(tui.Key{Kind: tui.KeyRune, Rune: 'c'}, 10)
	if len(st.events) != 4 {
		t.Fatalf("expected 4 events after clearing '/' filter, got %d", len(st.events))
	}

	// 4. Incremental detection of tampered/duplicate-key line appended to same file.
	if err := os.WriteFile(logPath, savedBytes, 0o640); err != nil {
		t.Fatalf("restore logPath: %v", err)
	}
	// Reset stat to restored file and reload once, then append a case-insensitive duplicate-key tampered event.
	st.reload(true)
	lines := strings.Split(strings.TrimSpace(string(savedBytes)), "\n")
	tamperedLine := strings.TrimSuffix(lines[0], "}") + `,"RAW_COMMAND":"evil"}` + "\n"
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		t.Fatalf("open for append: %v", err)
	}
	if _, err := f.WriteString(tamperedLine); err != nil {
		t.Fatalf("append tampered line: %v", err)
	}
	_ = f.Close()

	if !st.reloadIfChanged() {
		t.Fatal("expected reloadIfChanged=true after appending tampered line")
	}
	if st.chainValid || st.verifyRes == nil || st.verifyRes.Valid {
		t.Fatalf("expected incremental chain verification to fail on appended duplicate-key line, got valid=%v res=%+v", st.chainValid, st.verifyRes)
	}

	// 5. Truncation / replacement recovery: truncate file to a smaller valid 1-event log.
	if err := os.Truncate(logPath, 0); err != nil {
		t.Fatalf("truncate logPath: %v", err)
	}
	appendCmd("post-truncate-cmd", 0)
	if !st.reloadIfChanged() {
		t.Fatal("expected reloadIfChanged=true after truncation")
	}
	if len(st.allEvents) != 1 || st.allEvents[0].RawCommand != "post-truncate-cmd" {
		t.Fatalf("expected truncation recovery to 1 event, got %+v", st.allEvents)
	}
	if !st.chainValid || st.chainTotal != 1 || st.chainHashed != 1 || st.verifyRes == nil || !st.verifyRes.Valid {
		t.Fatalf("expected valid 1-event chain after truncation recovery, got valid=%v total=%d hashed=%d res=%+v", st.chainValid, st.chainTotal, st.chainHashed, st.verifyRes)
	}
}
