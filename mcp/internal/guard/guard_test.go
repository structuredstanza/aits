package guard

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestContainerValidation(t *testing.T) {
	p, err := NewPolicy(Config{AllowContainers: []string{"aits-acme", "lab1"}})
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}

	// Non-AITS container rejected even if name matches
	if err := p.ValidateContainer("aits-acme", map[string]string{}); err == nil {
		t.Fatal("expected rejection for container missing aits.managed=true")
	}

	// Managed container in allowlist (full name) allowed
	if err := p.ValidateContainer("aits-acme", map[string]string{LabelManaged: "true", LabelName: "acme"}); err != nil {
		t.Fatalf("expected allowed container, got %v", err)
	}

	// Managed container in allowlist (short aits.name match) allowed
	if err := p.ValidateContainer("aits-lab1", map[string]string{LabelManaged: "true", LabelName: "lab1"}); err != nil {
		t.Fatalf("expected allowed container by short name, got %v", err)
	}

	// Managed container NOT in allowlist rejected
	if err := p.ValidateContainer("aits-other", map[string]string{LabelManaged: "true", LabelName: "other"}); err == nil {
		t.Fatal("expected rejection for container not in allowlist")
	}

	// Empty allowlist permits any aits.managed=true container
	pAll, _ := NewPolicy(Config{})
	if err := pAll.ValidateContainer("aits-any", map[string]string{LabelManaged: "true"}); err != nil {
		t.Fatalf("expected any managed container allowed with empty allowlist, got %v", err)
	}
	if err := pAll.ValidateContainer("postgres-prod", map[string]string{"app": "db"}); err == nil {
		t.Fatal("expected rejection for non-AITS container even with empty allowlist")
	}

	// Bad container name rejected
	if err := pAll.ValidateContainer("../evil", map[string]string{LabelManaged: "true"}); err == nil {
		t.Fatal("expected rejection for unsafe container name")
	}
}

func TestCommandSafetyFloorAndDenylist(t *testing.T) {
	p, err := NewPolicy(Config{ExtraDenylist: []string{`(?i)\bshutdown\b`}})
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}

	blocked := []string{
		"rm -rf /",
		"rm -fr /*",
		"rm --no-preserve-root -rf /",
		"docker run --privileged alpine sh",
		"nsenter -t 1 -m -u -n -i sh",
		"curl --unix-socket /var/run/docker.sock http://localhost/containers/json",
		":(){ :|:& };:",
		"echo 1 > /proc/sysrq-trigger",
		"dd if=/dev/zero of=/dev/sda bs=1M",
		"wipefs -a /dev/sda",
		"shred -n 3 -z /workspace/loot.txt",
		"cat zero > /dev/nvme0n1",
		"echo evil >/dev/sda1",
		"ls -la /proc/1/root/etc",
		"cat /proc/1/ns/mnt",
		"shutdown -h now",
	}
	for _, cmd := range blocked {
		if err := p.ValidateCommand(cmd); err == nil {
			t.Errorf("expected command to be blocked: %q", cmd)
		}
	}

	allowed := []string{
		"nmap -sV -oX /workspace/scan.xml 10.10.10.5",
		"ffuf -u http://target/FUZZ -w /usr/share/wordlists/common.txt -of json",
		"rm -rf /workspace/tmp-results",
		"ls -la /workspace",
		"nmap 10.10.10.5 > /dev/null 2>&1",
	}
	for _, cmd := range allowed {
		if err := p.ValidateCommand(cmd); err != nil {
			t.Errorf("expected command to be allowed: %q, got error: %v", cmd, err)
		}
	}
}

func TestValidateWorkspacePath(t *testing.T) {
	validCases := map[string]string{
		"":                        "/workspace",
		".":                       "/workspace",
		"scans/nmap.xml":          "/workspace/scans/nmap.xml",
		"/workspace":              "/workspace",
		"/workspace/notes.md":     "/workspace/notes.md",
		"/workspace/sub/a.txt":    "/workspace/sub/a.txt",
		"mcp-logs/job-123.log":    "/workspace/mcp-logs/job-123.log",
	}
	for in, want := range validCases {
		got, err := ValidateWorkspacePath(in)
		if err != nil {
			t.Errorf("ValidateWorkspacePath(%q) unexpected error: %v", in, err)
		}
		if got != want {
			t.Errorf("ValidateWorkspacePath(%q) = %q, want %q", in, got, want)
		}
	}

	invalidCases := []string{
		"..",
		"../etc/passwd",
		"/workspace/../etc/passwd",
		"/etc/passwd",
		"/root/.ssh/id_rsa",
		"scans/../../etc/shadow",
		"foo\x00bar",
	}
	for _, in := range invalidCases {
		if got, err := ValidateWorkspacePath(in); err == nil {
			t.Errorf("ValidateWorkspacePath(%q) expected error, got %q", in, got)
		}
	}
}

func TestRedactor(t *testing.T) {
	r, err := NewRedactor(true, []string{`INTERNAL-[0-9]{4}`})
	if err != nil {
		t.Fatalf("NewRedactor: %v", err)
	}
	sample := strings.Join([]string{
		"AWS=AKIA1234567890ABCDEF",
		"TEMP=ASIA1234567890ABCDEF",
		"GCP=AIzaSyDummyKey1234567890abcdefghijklmno",
		"ANT=sk-ant-1234567890abcdef",
		"OR=sk-or-1234567890abcdef",
		"PROJ=sk-proj-1234567890abcdef",
		"GHPAT=github_pat_1234567890abcdefghij12345",
		"password=SuperSecret123",
		"hash=aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0",
		"host=INTERNAL-9876",
		"curl -u alice:BasicSecret99 https://target.local",
		"curl --user=bob:UserFlagSecret --proxy-user 'proxyu:ProxySecret1!' https://target.local",
	}, " ")
	redacted := r.Redact(sample)
	for _, leak := range []string{
		"AKIA1234567890ABCDEF",
		"ASIA1234567890ABCDEF",
		"AIzaSyDummyKey1234567890abcdefghijklmno",
		"sk-ant-1234567890abcdef",
		"sk-or-1234567890abcdef",
		"sk-proj-1234567890abcdef",
		"github_pat_1234567890abcdefghij12345",
		"SuperSecret123",
		"31d6cfe0d16ae931b73c59d7e0c089c0",
		"INTERNAL-9876",
		"BasicSecret99",
		"UserFlagSecret",
		"ProxySecret1!",
	} {
		if strings.Contains(redacted, leak) {
			t.Errorf("redaction leaked %q in: %s", leak, redacted)
		}
	}
	for _, keep := range []string{"-u alice:[REDACTED]", "--user=bob:[REDACTED]", "--proxy-user 'proxyu:[REDACTED]'"} {
		if !strings.Contains(redacted, keep) {
			t.Errorf("expected %q in redacted output: %s", keep, redacted)
		}
	}

	rOff, _ := NewRedactor(false, nil)
	if rOff.Redact(sample) != sample {
		t.Error("disabled redactor should not modify text")
	}
}

func TestAuditLogger(t *testing.T) {
	var buf bytes.Buffer
	al := NewAuditLoggerWithWriter(&buf)
	al.Log(AuditEvent{
		Tool:          "exec_command",
		Container:     "aits-acme",
		Command:       "nsenter -t 1 sh",
		Blocked:       true,
		BlockedReason: "command blocked by safety floor (nsenter_escape)",
	})

	var got AuditEvent
	if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &got); err != nil {
		t.Fatalf("invalid audit JSON: %v", err)
	}
	if !got.Blocked || got.Tool != "exec_command" || got.Timestamp == "" {
		t.Fatalf("unexpected audit event: %+v", got)
	}
}

func TestAuditLoggerExpandsTildeHome(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	al, err := NewAuditLogger("~/.aits/mcp-audit.jsonl")
	if err != nil {
		t.Fatalf("NewAuditLogger: %v", err)
	}
	al.Log(AuditEvent{Tool: "ping"})
	if err := al.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	target := filepath.Join(home, ".aits", "mcp-audit.jsonl")
	data, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("expected audit log at %s: %v", target, err)
	}
	if !strings.Contains(string(data), `"tool":"ping"`) {
		t.Fatalf("unexpected audit log contents: %s", string(data))
	}
}
