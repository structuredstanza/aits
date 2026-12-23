package trigger

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aits/sentinel/internal/event"
)

const sampleYAML = `
# Sample AITS Trace Trigger-Action Profile
version: 1
rules:
  - name: kerberos-ticket-capture
    description: "Capture Kerberos .ccache ticket and klist output"
    command_regex: "(?i)(getTGT|getST|certipy|kinit)"
    binaries:
      - getTGT.py
      - kinit
      - nxc
    exit_codes: [0]
    timeout_ms: 1200
    snapshot_files:
      - "$KRB5CCNAME"
    run_command:
      - name: klist
        command: "echo klist-ok"

  - name: vpn-network-change
    description: 'Snapshot /etc/hosts and interfaces # not a comment'
    command_regex: "ip\\s+route"
    binaries: [openvpn, wg, wg-quick]
    timeout_ms: 5000
    snapshot_files: ["/etc/hosts"]
    run_command: "echo ip-addr-ok"

  - name: credential-access
    description: Capture redacted env dump
    binaries:
      - secretsdump.py
      - lsassy
    env_dump: true
`

func TestParseYAMLAndValidate(t *testing.T) {
	rules, err := ParseYAML([]byte(sampleYAML))
	if err != nil {
		t.Fatalf("ParseYAML failed: %v", err)
	}
	if len(rules) != 3 {
		t.Fatalf("len(rules) = %d, want 3", len(rules))
	}

	r0 := rules[0]
	if r0.Name != "kerberos-ticket-capture" {
		t.Errorf("r0.Name = %q", r0.Name)
	}
	if len(r0.Binaries) != 3 || r0.Binaries[0] != "getTGT.py" {
		t.Errorf("r0.Binaries = %v", r0.Binaries)
	}
	if len(r0.ExitCodes) != 1 || r0.ExitCodes[0] != 0 {
		t.Errorf("r0.ExitCodes = %v", r0.ExitCodes)
	}
	if r0.EffectiveTimeoutMS() != 1200 {
		t.Errorf("r0.EffectiveTimeoutMS() = %d, want 1200", r0.EffectiveTimeoutMS())
	}
	if len(r0.RunCommands) != 1 || r0.RunCommands[0].Name != "klist" || r0.RunCommands[0].Command != "echo klist-ok" {
		t.Errorf("r0.RunCommands = %+v", r0.RunCommands)
	}

	r1 := rules[1]
	if !strings.Contains(r1.Description, "# not a comment") {
		t.Errorf("inline # inside quotes should be preserved, got %q", r1.Description)
	}
	if r1.EffectiveTimeoutMS() != DefaultTimeoutMS {
		t.Errorf("timeout > 1500 should be capped to %d, got %d", DefaultTimeoutMS, r1.EffectiveTimeoutMS())
	}

	r2 := rules[2]
	if !r2.EnvDump {
		t.Errorf("r2.EnvDump should be true")
	}
}

func TestParseYAMLValidationErrors(t *testing.T) {
	cases := []struct {
		name string
		yaml string
	}{
		{"empty", "rules: []"},
		{"invalid_regex", "rules:\n  - name: bad\n    command_regex: \"[unclosed\"\n    env_dump: true\n"},
		{"no_matcher", "rules:\n  - name: nomatch\n    env_dump: true\n"},
		{"no_action", "rules:\n  - name: noact\n    binaries: [kinit]\n"},
		{"duplicate_name", "rules:\n  - name: dup\n    binaries: [a]\n    env_dump: true\n  - name: dup\n    binaries: [b]\n    env_dump: true\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseYAML([]byte(tc.yaml)); err == nil {
				t.Fatalf("expected error for case %s, got nil", tc.name)
			}
		})
	}
}

func TestMatchRules(t *testing.T) {
	rules, err := ParseYAML([]byte(sampleYAML))
	if err != nil {
		t.Fatalf("ParseYAML: %v", err)
	}

	// Matches kerberos rule on exit code 0.
	m := Match(rules, "KRB5CCNAME=/tmp/t.ccache proxychains4 getTGT.py corp/user", "", 0)
	if len(m) != 1 || m[0].Name != "kerberos-ticket-capture" {
		t.Fatalf("got %+v, want kerberos-ticket-capture", m)
	}

	// Fails exit_codes filter when exitCode == 1.
	m = Match(rules, "getTGT.py corp/user", "", 1)
	if len(m) != 0 {
		t.Fatalf("expected 0 matches on exit code 1, got %+v", m)
	}

	// Matches vpn-network-change via regex ("ip route") OR binary ("openvpn").
	m = Match(rules, "sudo ip route add 10.10.0.0/16 dev tun0", "", 0)
	if len(m) != 1 || m[0].Name != "vpn-network-change" {
		t.Fatalf("expected vpn-network-change via regex, got %+v", m)
	}
	m = Match(rules, "openvpn --config client.ovpn", "", 0)
	if len(m) != 1 || m[0].Name != "vpn-network-change" {
		t.Fatalf("expected vpn-network-change via binary, got %+v", m)
	}

	// Non-matching command.
	m = Match(rules, "ls -la", "ls --color=auto -la", 0)
	if len(m) != 0 {
		t.Fatalf("expected 0 matches for ls, got %+v", m)
	}
}

func TestExecuteArtifactCapture(t *testing.T) {
	tmp := t.TempDir()
	ccachePath := filepath.Join(tmp, "admin.ccache")
	if err := os.WriteFile(ccachePath, []byte("FAKE-KRB5-TICKET-DATA"), 0o600); err != nil {
		t.Fatalf("write ccache: %v", err)
	}

	t.Setenv("KRB5CCNAME", "FILE:"+ccachePath)
	t.Setenv("TEST_PASSWORD", "should-be-redacted")
	t.Setenv("TEST_PUBLIC_VAR", "visible-value")

	rules, err := ParseYAML([]byte(`
rules:
  - name: full-capture
    binaries: [getTGT.py]
    timeout_ms: 1000
    snapshot_files:
      - "$KRB5CCNAME"
    env_dump: true
    run_command:
      - name: diag
        command: "echo diag-output-123"
`))
	if err != nil {
		t.Fatalf("ParseYAML: %v", err)
	}

	artDir := filepath.Join(tmp, "artifacts")
	manifest, err := Execute(context.Background(), rules, artDir, true, nil)
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	if manifest == nil || manifest.ArtifactID == "" {
		t.Fatalf("expected non-empty artifact manifest")
	}

	artRoot := filepath.Join(artDir, manifest.ArtifactID)

	// 1. Check snapshotted file.
	snapBytes, err := os.ReadFile(filepath.Join(artRoot, "files", "admin.ccache"))
	if err != nil {
		t.Fatalf("read snapshotted ccache: %v", err)
	}
	if string(snapBytes) != "FAKE-KRB5-TICKET-DATA" {
		t.Errorf("snapshotted content = %q", string(snapBytes))
	}

	// 2. Check redacted env.json.
	envBytes, err := os.ReadFile(filepath.Join(artRoot, "env.json"))
	if err != nil {
		t.Fatalf("read env.json: %v", err)
	}
	var envMap map[string]string
	if err := json.Unmarshal(envBytes, &envMap); err != nil {
		t.Fatalf("unmarshal env.json: %v", err)
	}
	if envMap["TEST_PASSWORD"] != event.RedactedPlaceholder {
		t.Errorf("TEST_PASSWORD in env.json = %q, want %q", envMap["TEST_PASSWORD"], event.RedactedPlaceholder)
	}
	if envMap["TEST_PUBLIC_VAR"] != "visible-value" {
		t.Errorf("TEST_PUBLIC_VAR in env.json = %q, want visible-value", envMap["TEST_PUBLIC_VAR"])
	}

	// 3. Check command output.
	cmdBytes, err := os.ReadFile(filepath.Join(artRoot, "cmd_diag.txt"))
	if err != nil {
		t.Fatalf("read cmd_diag.txt: %v", err)
	}
	if strings.TrimSpace(string(cmdBytes)) != "diag-output-123" {
		t.Errorf("cmd_diag.txt = %q", string(cmdBytes))
	}

	// 4. Check manifest.json on disk.
	manBytes, err := os.ReadFile(filepath.Join(artRoot, "manifest.json"))
	if err != nil {
		t.Fatalf("read manifest.json: %v", err)
	}
	var diskManifest Manifest
	if err := json.Unmarshal(manBytes, &diskManifest); err != nil {
		t.Fatalf("unmarshal manifest.json: %v", err)
	}
	if diskManifest.ArtifactID != manifest.ArtifactID || len(diskManifest.CollectedFiles) != 3 {
		t.Errorf("unexpected disk manifest: %+v", diskManifest)
	}
}

func TestExecuteTimeoutSafety(t *testing.T) {
	tmp := t.TempDir()
	rules, err := ParseYAML([]byte(`
rules:
  - name: slow-trigger
    binaries: [slowcmd]
    timeout_ms: 150
    run_command:
      - name: sleeper
        command: "sleep 5"
`))
	if err != nil {
		t.Fatalf("ParseYAML: %v", err)
	}

	start := time.Now()
	manifest, err := Execute(context.Background(), rules, filepath.Join(tmp, "artifacts"), true, nil)
	elapsed := time.Since(start)

	if err != nil {
		t.Fatalf("Execute should not fail hard on command timeout: %v", err)
	}
	if elapsed > 1200*time.Millisecond {
		t.Fatalf("Execute took %v, expected bounded timeout near 150ms", elapsed)
	}
	if manifest == nil || len(manifest.Errors) == 0 {
		t.Fatalf("expected timeout error recorded in manifest, got %+v", manifest)
	}
}

func TestRunBoundedCommandKillsProcessGroupOnTimeout(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, err := runBoundedCommand(ctx, "sleep 30 | cat")
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("expected error when subshell pipeline times out")
	}
	if elapsed > 1200*time.Millisecond {
		t.Fatalf("runBoundedCommand hung on pipeline timeout: elapsed=%v", elapsed)
	}
}
