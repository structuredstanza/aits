package event

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
)

func TestNewUUIDUniquenessAndFormat(t *testing.T) {
	uuidRe := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	seen := make(map[string]bool, 500)
	for i := 0; i < 500; i++ {
		id, err := NewUUID()
		if err != nil {
			t.Fatalf("NewUUID failed: %v", err)
		}
		if !uuidRe.MatchString(id) {
			t.Fatalf("invalid UUIDv4 format: %q", id)
		}
		if seen[id] {
			t.Fatalf("duplicate UUIDv4 generated: %q", id)
		}
		seen[id] = true
	}
}

func TestExtractReferencedEnvVarsAndRedaction(t *testing.T) {
	env := map[string]string{
		"TARGET_IP":    "10.10.10.5",
		"DOMAIN":       "corp.local",
		"PASSWORD":     "SuperSecret123!",
		"ADMIN_PASS":   "AnotherSecret",
		"NT_HASH":      "aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0",
		"API_KEY":      "sk-live-99999",
		"JWT_TOKEN":    "eyJhbGciOiJIUzI1NiJ9",
		"CLIENT_SECRET": "top-secret",
		"PRIVATE_KEY":  "-----BEGIN KEY-----",
	}
	lookup := func(k string) (string, bool) {
		v, ok := env[k]
		return v, ok
	}

	cmd := `nxc smb $TARGET_IP -d ${DOMAIN} -u admin -p "$PASSWORD" --pass ${ADMIN_PASS:-none} -H $NT_HASH --key $API_KEY --tok $JWT_TOKEN --sec $CLIENT_SECRET --pk $PRIVATE_KEY --unset $DOES_NOT_EXIST $? $1`

	got := ExtractReferencedEnvVarsWithLookup(cmd, true, nil, lookup)
	if got["TARGET_IP"] != "10.10.10.5" {
		t.Errorf("TARGET_IP = %q, want 10.10.10.5", got["TARGET_IP"])
	}
	if got["DOMAIN"] != "corp.local" {
		t.Errorf("DOMAIN = %q, want corp.local", got["DOMAIN"])
	}
	for _, secretKey := range []string{"PASSWORD", "ADMIN_PASS", "NT_HASH", "API_KEY", "JWT_TOKEN", "CLIENT_SECRET", "PRIVATE_KEY"} {
		if got[secretKey] != RedactedPlaceholder {
			t.Errorf("%s = %q, want %q", secretKey, got[secretKey], RedactedPlaceholder)
		}
	}
	if _, exists := got["DOES_NOT_EXIST"]; exists {
		t.Errorf("unset env var should not be included")
	}

	// With redaction disabled, raw values are preserved.
	raw := ExtractReferencedEnvVarsWithLookup(`echo $PASSWORD $TARGET_IP`, false, nil, lookup)
	if raw["PASSWORD"] != "SuperSecret123!" {
		t.Errorf("unredacted PASSWORD = %q, want SuperSecret123!", raw["PASSWORD"])
	}

	// Custom redaction pattern adds to (never replaces) default patterns.
	custom := ExtractReferencedEnvVarsWithLookup(`echo $TARGET_IP $DOMAIN $PASSWORD $JWT_TOKEN`, true, []string{"TARGET"}, lookup)
	if custom["TARGET_IP"] != RedactedPlaceholder {
		t.Errorf("custom redacted TARGET_IP = %q, want %q", custom["TARGET_IP"], RedactedPlaceholder)
	}
	if custom["DOMAIN"] != "corp.local" {
		t.Errorf("DOMAIN = %q, want corp.local", custom["DOMAIN"])
	}
	if custom["PASSWORD"] != RedactedPlaceholder {
		t.Errorf("PASSWORD must remain redacted with custom patterns, got %q", custom["PASSWORD"])
	}
	if custom["JWT_TOKEN"] != RedactedPlaceholder {
		t.Errorf("JWT_TOKEN must remain redacted with custom patterns, got %q", custom["JWT_TOKEN"])
	}
	if !ShouldRedact("CORP_ID", []string{"CORP_ID"}) || !ShouldRedact("PASSWORD", []string{"CORP_ID"}) || !ShouldRedact("AUTH_TOKEN", []string{"CORP_ID"}) {
		t.Errorf("ShouldRedact with custom CORP_ID must redact CORP_ID, PASSWORD, and AUTH_TOKEN")
	}
}

func TestNDJSONSchemaAndPermissions(t *testing.T) {
	tmp := t.TempDir()
	sentinelDir := filepath.Join(tmp, "sentinel")
	if err := InitDir(sentinelDir, -1); err != nil {
		t.Fatalf("InitDir failed: %v", err)
	}
	info, err := os.Stat(sentinelDir)
	if err != nil {
		t.Fatalf("stat sentinelDir: %v", err)
	}
	if info.Mode().Perm() != DirPerm {
		t.Errorf("dir perm = %o, want %o", info.Mode().Perm(), DirPerm)
	}

	logPath := filepath.Join(sentinelDir, "logs.json")
	ev := &Event{
		TimestampStart:    FormatTimestamp(1700000000_000000000),
		TimestampEnd:      FormatTimestamp(1700000000_050000000),
		DurationMS:        50,
		ContainerName:     "eng-redteam-01",
		ImageTag:          "aits/workstation:full",
		OperatorHostUser:  "alice",
		ShellType:         "zsh",
		SessionID:         "sess-42",
		PID:               1234,
		CWD:               "/workspace",
		RawCommand:        "whoami",
		ResolvedCommand:   "whoami",
		ReferencedEnvVars: map[string]string{"TARGET": "10.0.0.1"},
		ExitCode:          0,
		ArtifactID:        "art-123",
	}

	if err := Append(logPath, ev, true); err != nil {
		t.Fatalf("Append failed: %v", err)
	}

	fInfo, err := os.Stat(logPath)
	if err != nil {
		t.Fatalf("stat logPath: %v", err)
	}
	if fInfo.Mode().Perm() != FilePerm {
		t.Errorf("log file perm = %o, want %o", fInfo.Mode().Perm(), FilePerm)
	}

	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read logPath: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal NDJSON line: %v", err)
	}
	for _, key := range []string{
		"event_id", "timestamp_start", "timestamp_end", "duration_ms",
		"container_name", "image_tag", "operator_host_user", "shell_type",
		"session_id", "pid", "cwd", "raw_command", "resolved_command",
		"referenced_env_vars", "exit_code", "artifact_id", "event_hash",
	} {
		if _, ok := decoded[key]; !ok {
			t.Errorf("missing expected NDJSON key %q", key)
		}
	}
}

func TestConcurrentFlockAppendsAndVerifyChain(t *testing.T) {
	tmp := t.TempDir()
	logPath := filepath.Join(tmp, "logs.json")

	const workers = 16
	const perWorker = 10
	var wg sync.WaitGroup
	errCh := make(chan error, workers*perWorker)

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				ev := &Event{
					TimestampStart:   FormatTimestamp(1700000000_000000000 + int64(workerID*100+i)),
					TimestampEnd:     FormatTimestamp(1700000000_001000000 + int64(workerID*100+i)),
					DurationMS:       1,
					ContainerName:    "c1",
					OperatorHostUser: "op",
					ShellType:        "zsh",
					RawCommand:       fmt.Sprintf("echo worker-%d-cmd-%d", workerID, i),
					ResolvedCommand:  fmt.Sprintf("echo worker-%d-cmd-%d", workerID, i),
					ExitCode:         0,
				}
				if err := Append(logPath, ev, true); err != nil {
					errCh <- err
				}
			}
		}(w)
	}
	wg.Wait()
	close(errCh)

	for err := range errCh {
		t.Fatalf("concurrent Append error: %v", err)
	}

	res, err := VerifyChain(logPath)
	if err != nil {
		t.Fatalf("VerifyChain failed: %v", err)
	}
	if !res.Valid {
		t.Fatalf("expected valid chain, got errors: %v", res.Errors)
	}
	wantTotal := workers * perWorker
	if res.TotalEvents != wantTotal || res.HashChained != wantTotal {
		t.Fatalf("got total=%d chained=%d, want %d", res.TotalEvents, res.HashChained, wantTotal)
	}
}

func TestVerifyChainTamperDetection(t *testing.T) {
	tmp := t.TempDir()
	logPath := filepath.Join(tmp, "logs.json")

	for i := 0; i < 4; i++ {
		ev := &Event{
			TimestampStart:  FormatTimestamp(1700000000_000000000 + int64(i)*1e9),
			TimestampEnd:    FormatTimestamp(1700000000_100000000 + int64(i)*1e9),
			DurationMS:      100,
			ContainerName:   "c1",
			RawCommand:      fmt.Sprintf("cmd-%d", i),
			ResolvedCommand: fmt.Sprintf("cmd-%d", i),
			ExitCode:        0,
		}
		if err := Append(logPath, ev, true); err != nil {
			t.Fatalf("Append %d: %v", i, err)
		}
	}

	origBytes, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read log: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(origBytes)), "\n")
	if len(lines) != 4 {
		t.Fatalf("expected 4 lines, got %d", len(lines))
	}

	// 1. Tamper with a command in line 2.
	tampered := filepath.Join(tmp, "tampered.json")
	tamperedLines := append([]string(nil), lines...)
	tamperedLines[1] = strings.Replace(tamperedLines[1], "cmd-1", "cmd-EVIL", 1)
	_ = os.WriteFile(tampered, []byte(strings.Join(tamperedLines, "\n")+"\n"), 0o640)
	res, err := VerifyChain(tampered)
	if err != nil {
		t.Fatalf("VerifyChain tampered: %v", err)
	}
	if res.Valid {
		t.Fatalf("expected tampered log to fail verification")
	}

	// 2. Delete a middle line.
	deleted := filepath.Join(tmp, "deleted.json")
	deletedLines := []string{lines[0], lines[2], lines[3]}
	_ = os.WriteFile(deleted, []byte(strings.Join(deletedLines, "\n")+"\n"), 0o640)
	res, err = VerifyChain(deleted)
	if err != nil {
		t.Fatalf("VerifyChain deleted: %v", err)
	}
	if res.Valid {
		t.Fatalf("expected deleted-line log to fail verification")
	}

	// 3. Reorder lines.
	reordered := filepath.Join(tmp, "reordered.json")
	reorderedLines := []string{lines[0], lines[2], lines[1], lines[3]}
	_ = os.WriteFile(reordered, []byte(strings.Join(reorderedLines, "\n")+"\n"), 0o640)
	res, err = VerifyChain(reordered)
	if err != nil {
		t.Fatalf("VerifyChain reordered: %v", err)
	}
	if res.Valid {
		t.Fatalf("expected reordered log to fail verification")
	}

	// 4. Duplicate line (duplicate event_id).
	dup := filepath.Join(tmp, "dup.json")
	dupLines := []string{lines[0], lines[0]}
	_ = os.WriteFile(dup, []byte(strings.Join(dupLines, "\n")+"\n"), 0o640)
	res, err = VerifyChain(dup)
	if err != nil {
		t.Fatalf("VerifyChain dup: %v", err)
	}
	if res.Valid {
		t.Fatalf("expected duplicate event_id log to fail verification")
	}
}

func TestQueryFiltering(t *testing.T) {
	tmp := t.TempDir()
	logPath := filepath.Join(tmp, "logs.json")

	events := []*Event{
		{ContainerName: "box-a", RawCommand: "getTGT.py corp.local/user", ResolvedCommand: "getTGT.py corp.local/user", ExitCode: 0, ArtifactID: "art-1"},
		{ContainerName: "box-a", RawCommand: "ls -la /tmp", ResolvedCommand: "ls -la /tmp", ExitCode: 0},
		{ContainerName: "box-b", RawCommand: "nmap -sV 10.0.0.1", ResolvedCommand: "nmap -sV 10.0.0.1", ExitCode: 1},
		{ContainerName: "box-b", RawCommand: "secretsdump.py dc01", ResolvedCommand: "secretsdump.py dc01", ExitCode: 0, ArtifactID: "art-2"},
	}
	for _, ev := range events {
		if err := Append(logPath, ev, false); err != nil {
			t.Fatalf("Append: %v", err)
		}
	}

	// Artifacts only.
	got, err := Query(logPath, Filter{ArtifactsOnly: true})
	if err != nil {
		t.Fatalf("Query artifacts: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("artifacts_only count = %d, want 2", len(got))
	}

	// Exit code 1.
	ec1 := 1
	got, err = Query(logPath, Filter{ExitCode: &ec1})
	if err != nil {
		t.Fatalf("Query exit_code=1: %v", err)
	}
	if len(got) != 1 || got[0].RawCommand != "nmap -sV 10.0.0.1" {
		t.Fatalf("exit_code=1 got %+v", got)
	}

	// Container + regex filter.
	got, err = Query(logPath, Filter{Container: "box-a", Query: `getTGT\.py`})
	if err != nil {
		t.Fatalf("Query container+regex: %v", err)
	}
	if len(got) != 1 || got[0].ArtifactID != "art-1" {
		t.Fatalf("container+regex got %+v", got)
	}
}

func TestOpsecCorrelationFieldsHashChainAndTamper(t *testing.T) {
	tmp := t.TempDir()
	logPath := filepath.Join(tmp, "logs.json")

	// Event without OPSEC fields must omit them from JSON (backward compatibility).
	plainEv := &Event{
		TimestampStart:  FormatTimestamp(1700000000_000000000),
		TimestampEnd:    FormatTimestamp(1700000000_010000000),
		DurationMS:      10,
		ContainerName:   "c1",
		RawCommand:      "whoami",
		ResolvedCommand: "whoami",
		ExitCode:        0,
	}
	if err := Append(logPath, plainEv, true); err != nil {
		t.Fatalf("Append plainEv: %v", err)
	}

	// Event with OPSEC correlation fields binds them into the SHA-256 hash chain.
	opsecEv := &Event{
		TimestampStart:   FormatTimestamp(1700000001_000000000),
		TimestampEnd:     FormatTimestamp(1700000001_020000000),
		DurationMS:       20,
		ContainerName:    "c1",
		RawCommand:       "nxc smb 10.10.10.5",
		ResolvedCommand:  "nxc smb 10.10.10.5",
		ExitCode:         0,
		OpsecDecisionID:  "dec-9f8e7d",
		OpsecNoiseScore:  75,
		OpsecContextHash: "ctx-abc123",
	}
	if err := Append(logPath, opsecEv, true); err != nil {
		t.Fatalf("Append opsecEv: %v", err)
	}

	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read log: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 lines, got %d", len(lines))
	}
	if strings.Contains(lines[0], "opsec_") {
		t.Errorf("zero OPSEC fields should be omitted from JSON: %s", lines[0])
	}
	for _, key := range []string{`"opsec_decision_id":"dec-9f8e7d"`, `"opsec_noise_score":75`, `"opsec_context_hash":"ctx-abc123"`} {
		if !strings.Contains(lines[1], key) {
			t.Errorf("expected %s in second event JSON: %s", key, lines[1])
		}
	}

	res, err := VerifyChain(logPath)
	if err != nil {
		t.Fatalf("VerifyChain: %v", err)
	}
	if !res.Valid || res.TotalEvents != 2 || res.HashChained != 2 {
		t.Fatalf("expected valid 2-event chain, got %+v", res)
	}

	// Tampering with opsec_decision_id, opsec_noise_score, or opsec_context_hash must fail VerifyChain.
	tamperCases := []struct {
		name string
		old  string
		new  string
	}{
		{"decision_id", "dec-9f8e7d", "dec-tamper"},
		{"noise_score", `"opsec_noise_score":75`, `"opsec_noise_score":10`},
		{"context_hash", "ctx-abc123", "ctx-tamper"},
	}
	for _, tc := range tamperCases {
		t.Run(tc.name, func(t *testing.T) {
			tamperedPath := filepath.Join(tmp, "tamper-"+tc.name+".json")
			tampered := strings.Replace(string(raw), tc.old, tc.new, 1)
			if err := os.WriteFile(tamperedPath, []byte(tampered), 0o640); err != nil {
				t.Fatalf("write tampered log: %v", err)
			}
			vr, err := VerifyChain(tamperedPath)
			if err != nil {
				t.Fatalf("VerifyChain: %v", err)
			}
			if vr.Valid {
				t.Fatalf("expected VerifyChain to fail when tampering with %s", tc.name)
			}
		})
	}
}

func TestVerifyChainAndQueryLargeLineOver4MiB(t *testing.T) {
	tmp := t.TempDir()
	logPath := filepath.Join(tmp, "large.json")

	hugeCmd := "echo " + strings.Repeat("X", 4*1024*1024+1024)
	ev := &Event{
		TimestampStart:  FormatTimestamp(1700000000_000000000),
		TimestampEnd:    FormatTimestamp(1700000000_050000000),
		DurationMS:      50,
		ContainerName:   "big-box",
		RawCommand:      hugeCmd,
		ResolvedCommand: hugeCmd,
		ExitCode:        0,
	}
	if err := Append(logPath, ev, true); err != nil {
		t.Fatalf("Append large event: %v", err)
	}

	vr, err := VerifyChain(logPath)
	if err != nil {
		t.Fatalf("VerifyChain on >4MiB line failed: %v", err)
	}
	if !vr.Valid || vr.TotalEvents != 1 || vr.HashChained != 1 {
		t.Fatalf("unexpected VerifyChain result on >4MiB line: %+v", vr)
	}

	got, err := Query(logPath, Filter{Container: "big-box"})
	if err != nil {
		t.Fatalf("Query on >4MiB line failed: %v", err)
	}
	if len(got) != 1 || len(got[0].RawCommand) != len(hugeCmd) {
		t.Fatalf("unexpected Query result on >4MiB line: len=%d", len(got))
	}
}

func TestAgentIDHashChainOmitEmptyAndQuery(t *testing.T) {
	tmp := t.TempDir()
	logPath := filepath.Join(tmp, "logs.json")

	// Event without AgentID omits agent_id from JSON for backward compatibility.
	plain := &Event{
		TimestampStart:  FormatTimestamp(1700000000_000000000),
		TimestampEnd:    FormatTimestamp(1700000000_010000000),
		DurationMS:      10,
		ContainerName:   "c1",
		RawCommand:      "whoami",
		ResolvedCommand: "whoami",
	}
	if err := Append(logPath, plain, true); err != nil {
		t.Fatalf("Append plain: %v", err)
	}

	// Events with AgentID bind agent_id into SHA-256 hash chain.
	for _, spec := range []struct {
		cmd     string
		agentID string
	}{
		{"nmap -sn 10.0.0.0/24", "agent-recon-1"},
		{"nxc smb 10.0.0.5", "agent-recon-10"},
	} {
		ev := &Event{
			TimestampStart:  FormatTimestamp(1700000001_000000000),
			TimestampEnd:    FormatTimestamp(1700000001_020000000),
			DurationMS:      20,
			ContainerName:   "c1",
			RawCommand:      spec.cmd,
			ResolvedCommand: spec.cmd,
			AgentID:         spec.agentID,
		}
		if err := Append(logPath, ev, true); err != nil {
			t.Fatalf("Append %s: %v", spec.agentID, err)
		}
	}

	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read log: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 lines, got %d", len(lines))
	}
	if strings.Contains(lines[0], "agent_id") {
		t.Errorf("empty agent_id should be omitted from JSON: %s", lines[0])
	}
	if !strings.Contains(lines[1], `"agent_id":"agent-recon-1"`) {
		t.Errorf("expected agent_id in line 2: %s", lines[1])
	}

	vr, err := VerifyChain(logPath)
	if err != nil {
		t.Fatalf("VerifyChain: %v", err)
	}
	if !vr.Valid || vr.TotalEvents != 3 || vr.HashChained != 3 {
		t.Fatalf("expected valid 3-event chain, got %+v", vr)
	}

	// Tampering with agent_id breaks SHA-256 chain.
	tamperPath := filepath.Join(tmp, "tamper-agent.json")
	if err := os.WriteFile(tamperPath, []byte(strings.Replace(string(raw), "agent-recon-1", "agent-evil-99", 1)), 0o640); err != nil {
		t.Fatalf("write tampered log: %v", err)
	}
	tvr, err := VerifyChain(tamperPath)
	if err != nil {
		t.Fatalf("VerifyChain tampered: %v", err)
	}
	if tvr.Valid {
		t.Fatal("expected VerifyChain to fail when tampering with agent_id")
	}

	// Exact case-insensitive AgentID filter must not match agent-recon-10 for agent-recon-1.
	got, err := Query(logPath, Filter{AgentID: "AGENT-RECON-1"})
	if err != nil {
		t.Fatalf("Query AgentID: %v", err)
	}
	if len(got) != 1 || got[0].AgentID != "agent-recon-1" {
		t.Fatalf("expected 1 event for agent-recon-1, got %+v", got)
	}

	// General text Query matches AgentID.
	got, err = Query(logPath, Filter{Query: "recon-10"})
	if err != nil {
		t.Fatalf("Query text AgentID: %v", err)
	}
	if len(got) != 1 || got[0].AgentID != "agent-recon-10" {
		t.Fatalf("expected 1 event matching recon-10, got %+v", got)
	}
}

func TestVerifyChainStrictC10RejectsStrippingPrefixUnknownAndDupKeys(t *testing.T) {
	tmp := t.TempDir()

	// 1. Unchained prefix injection before chained event must fail VerifyChain.
	prefixPath := filepath.Join(tmp, "prefix.json")
	if err := Append(prefixPath, &Event{ContainerName: "c1", RawCommand: "id", ResolvedCommand: "id"}, false); err != nil {
		t.Fatalf("Append unchained: %v", err)
	}
	if err := Append(prefixPath, &Event{ContainerName: "c1", RawCommand: "whoami", ResolvedCommand: "whoami"}, true); err != nil {
		t.Fatalf("Append chained: %v", err)
	}
	vr, err := VerifyChain(prefixPath)
	if err != nil {
		t.Fatalf("VerifyChain prefix: %v", err)
	}
	if vr.Valid {
		t.Fatalf("C10: expected unchained prefix injection to fail VerifyChain, got %+v", vr)
	}

	// 2. Full hash-stripping (all unchained) must fail VerifyChain, while AllowUnchained passes.
	strippedPath := filepath.Join(tmp, "stripped.json")
	if err := Append(strippedPath, &Event{ContainerName: "c1", RawCommand: "id", ResolvedCommand: "id"}, false); err != nil {
		t.Fatalf("Append unchained: %v", err)
	}
	vr, err = VerifyChain(strippedPath)
	if err != nil {
		t.Fatalf("VerifyChain stripped: %v", err)
	}
	if vr.Valid {
		t.Fatalf("C10: expected hash-stripped log to fail VerifyChain, got %+v", vr)
	}
	vrLegacy, err := VerifyChainWithOptions(strippedPath, VerifyChainOptions{AllowUnchained: true})
	if err != nil || !vrLegacy.Valid {
		t.Fatalf("expected AllowUnchained to validate unchained log, got vr=%+v err=%v", vrLegacy, err)
	}

	// Build a valid 1-line chained event to mutate for unknown field & duplicate key tests.
	validPath := filepath.Join(tmp, "valid.json")
	if err := Append(validPath, &Event{ContainerName: "c1", RawCommand: "id", ResolvedCommand: "id"}, true); err != nil {
		t.Fatalf("Append valid: %v", err)
	}
	rawBytes, _ := os.ReadFile(validPath)
	validLine := strings.TrimSpace(string(rawBytes))

	// 3. Unknown JSON field rejected.
	unknownPath := filepath.Join(tmp, "unknown.json")
	unknownLine := strings.TrimSuffix(validLine, "}") + `,"evil_extra":true}` + "\n"
	_ = os.WriteFile(unknownPath, []byte(unknownLine), 0o640)
	vr, err = VerifyChain(unknownPath)
	if err != nil || vr.Valid {
		t.Fatalf("C10: expected unknown JSON field to fail VerifyChain, got vr=%+v err=%v", vr, err)
	}

	// 4. Duplicate JSON key rejected (top-level and nested).
	dupTopPath := filepath.Join(tmp, "dup_top.json")
	dupTopLine := strings.TrimSuffix(validLine, "}") + `,"raw_command":"evil"}` + "\n"
	_ = os.WriteFile(dupTopPath, []byte(dupTopLine), 0o640)
	vr, err = VerifyChain(dupTopPath)
	if err != nil || vr.Valid {
		t.Fatalf("C10: expected duplicate top-level JSON key to fail VerifyChain, got vr=%+v err=%v", vr, err)
	}

	dupNestedPath := filepath.Join(tmp, "dup_nested.json")
	dupNestedLine := strings.TrimSuffix(validLine, "}") + `,"referenced_env_vars":{"A":"1","A":"2"}}` + "\n"
	_ = os.WriteFile(dupNestedPath, []byte(dupNestedLine), 0o640)
	vr, err = VerifyChain(dupNestedPath)
	if err != nil || vr.Valid {
		t.Fatalf("C10: expected duplicate nested JSON key to fail VerifyChain, got vr=%+v err=%v", vr, err)
	}

	// 5. Case-insensitive duplicate JSON key rejected ("raw_command" + "RAW_COMMAND").
	dupCasePath := filepath.Join(tmp, "dup_case.json")
	dupCaseLine := strings.TrimSuffix(validLine, "}") + `,"RAW_COMMAND":"evil"}` + "\n"
	_ = os.WriteFile(dupCasePath, []byte(dupCaseLine), 0o640)
	vr, err = VerifyChain(dupCasePath)
	if err != nil || vr.Valid {
		t.Fatalf("expected case-insensitive duplicate JSON key to fail VerifyChain, got vr=%+v err=%v", vr, err)
	}
}

func TestRedactCommandC11(t *testing.T) {
	cases := []struct {
		name    string
		in      string
		absent  []string
		present []string
	}{
		{
			name:    "inline_flags",
			in:      `nxc smb 10.10.10.5 -u admin -p 'SuperPass!1' --password=SecretTwo --pass ThirdSecret`,
			absent:  []string{"SuperPass!1", "SecretTwo", "ThirdSecret"},
			present: []string{"-p [REDACTED]", "--password=[REDACTED]", "--pass [REDACTED]"},
		},
		{
			name:    "url_and_domain_creds",
			in:      `curl https://alice:MyUrlPass@10.0.0.1 && secretsdump.py corp.local/svc:DomainPass99@dc01 && getTGT.py corp.local\bob:WinPass!`,
			absent:  []string{"MyUrlPass", "DomainPass99", "WinPass!"},
			present: []string{"https://alice:[REDACTED]@10.0.0.1", "corp.local/svc:[REDACTED]@dc01", `corp.local\bob:[REDACTED]`},
		},
		{
			name:    "auth_header_and_ntlm_hashes",
			in:      `curl -H "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload12345.sig12345678" && pth-winexe -U admin%aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0 && evil -H :31d6cfe0d16ae931b73c59d7e0c089c0`,
			absent:  []string{"eyJhbGciOiJIUzI1NiJ9", "31d6cfe0d16ae931b73c59d7e0c089c0", "aad3b435b51404eeaad3b435b51404ee"},
			present: []string{"Authorization: Bearer [REDACTED]", "[REDACTED:NTLM_HASH]", ":[REDACTED]"},
		},
		{
			name:    "exports_and_cloud_tokens",
			in:      `export AWS_SECRET=mysecretval API_TOKEN="tok_123" && echo AKIAIOSFODNN7EXAMPLE ASIA1234567890ABCDEF AIDA1234567890ABCDEF AROA1234567890ABCDEF AIzaSyDummyKey1234567890abcdefghijklmno ghp_1234567890abcdefghijklmnopqrstuvwxyz github_pat_1234567890abcdefghij12345 sk-ant-1234567890abcdef sk-or-1234567890abcdef sk-proj-abcdefghijklmnop123456`,
			absent:  []string{"mysecretval", "tok_123", "AKIAIOSFODNN7EXAMPLE", "ASIA1234567890ABCDEF", "AIDA1234567890ABCDEF", "AROA1234567890ABCDEF", "AIzaSyDummyKey1234567890abcdefghijklmno", "ghp_1234567890abcdefghijklmnopqrstuvwxyz", "github_pat_1234567890abcdefghij12345", "sk-ant-1234567890abcdef", "sk-or-1234567890abcdef", "sk-proj-abcdefghijklmnop123456"},
			present: []string{"export AWS_SECRET=[REDACTED]", "API_TOKEN=[REDACTED]", "[REDACTED:AWS_ACCESS_KEY]", "[REDACTED:GCP_API_KEY]", "[REDACTED:GITHUB_TOKEN]", "[REDACTED:API_KEY]"},
		},
		{
			name:    "curl_basic_auth_user_flags",
			in:      `curl -u alice:BasicSecret99 --user=bob:UserFlagPass --proxy-user 'px:ProxyPass1!' https://target.local && nxc smb 10.10.10.5 -u admin -p $PASS && curl -u carol:$CAROL_PASS https://target.local`,
			absent:  []string{"BasicSecret99", "UserFlagPass", "ProxyPass1!"},
			present: []string{"-u alice:[REDACTED]", "--user=bob:[REDACTED]", "--proxy-user 'px:[REDACTED]'", "-u admin", "-u carol:$CAROL_PASS"},
		},
		{
			name:    "preserves_env_var_refs",
			in:      `nxc smb 10.10.10.5 -u admin -p $PASSWORD --pass ${ADMIN_PASS}`,
			present: []string{"-p $PASSWORD", "--pass ${ADMIN_PASS}"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := RedactCommand(tc.in)
			for _, bad := range tc.absent {
				if strings.Contains(got, bad) {
					t.Errorf("secret %q leaked in %q", bad, got)
				}
			}
			for _, want := range tc.present {
				if !strings.Contains(got, want) {
					t.Errorf("expected %q in %q", want, got)
				}
			}
		})
	}
}

func TestStoreCorruptTailRecoveryAndQuerySkipH42H44(t *testing.T) {
	tmp := t.TempDir()
	logPath := filepath.Join(tmp, "logs.json")

	if err := Append(logPath, &Event{ContainerName: "c1", RawCommand: "first", ResolvedCommand: "first"}, true); err != nil {
		t.Fatalf("Append 1: %v", err)
	}
	// Append trailing blank lines and a truncated/corrupt JSON line.
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	_, _ = f.WriteString("\n   \n{\"event_id\":\"partial-corrupt\n\n  \n")
	_ = f.Close()

	// H4.2: Subsequent Append recovers past blank/corrupt lines instead of wedging.
	if err := Append(logPath, &Event{ContainerName: "c1", RawCommand: "second", ResolvedCommand: "second"}, true); err != nil {
		t.Fatalf("H4.2: expected Append to recover past corrupt trailing line, got: %v", err)
	}

	// H4.4: Query gracefully skips corrupt line and returns both valid events.
	events, err := Query(logPath, Filter{})
	if err != nil {
		t.Fatalf("H4.4: expected Query to skip corrupt line, got: %v", err)
	}
	if len(events) != 2 || events[0].RawCommand != "first" || events[1].RawCommand != "second" {
		t.Fatalf("unexpected Query events after recovery: %+v", events)
	}
	if events[1].PrevEventHash != events[0].EventHash || events[1].PrevEventHash == "" {
		t.Fatalf("H4.2: expected second event to chain from first event hash %q, got %q", events[0].EventHash, events[1].PrevEventHash)
	}
}
