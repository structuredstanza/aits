package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aits/sentinel/internal/event"
	"github.com/aits/sentinel/internal/trigger"
)

func TestCLIVersionAndInitDir(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := run([]string{"version"}, &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), "aits-sentinel") {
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
	if !strings.Contains(out.String(), "PASS:") {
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
