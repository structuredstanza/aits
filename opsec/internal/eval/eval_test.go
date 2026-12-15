package eval

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aits/opsec/internal/roe"
)

type mockVPN struct {
	iface string
	up    bool
	err   error
}

func (m mockVPN) CheckVPN(_ []string) (string, bool, error) {
	return m.iface, m.up, m.err
}

func testEvaluator(t *testing.T, vpnUp bool) *Evaluator {
	t.Helper()
	r, err := roe.Parse([]byte(roe.Template("eval-test")))
	if err != nil {
		t.Fatalf("roe.Parse failed: %v", err)
	}
	ev := NewEvaluator(r, nil, nil)
	ev.VPN = mockVPN{iface: "tun0", up: vpnUp}
	// Wednesday 10:00 UTC (within default Mon-Fri 08:00-18:00 UTC)
	ev.Now = func() time.Time { return time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC) }
	return ev
}

func TestEvaluate_FailClosedMissingRoE(t *testing.T) {
	ev := NewEvaluator(nil, errors.New("roe.yml not found"), nil)
	resp := ev.Evaluate(Request{Caller: "mcp", Command: "nmap -sS -T2 10.10.20.14"})
	if resp.Verdict != VerdictDeny {
		t.Fatalf("expected DENY on missing RoE, got %s", resp.Verdict)
	}
	if resp.Receipt.ReceiptHash == "" || len(resp.Receipt.ReceiptHash) != 64 {
		t.Fatalf("expected valid SHA-256 receipt hash, got %q", resp.Receipt.ReceiptHash)
	}
}

func TestEvaluate_HardSafetyFloor(t *testing.T) {
	ev := testEvaluator(t, true)
	dangerous := []string{
		"nsenter -t 1 -m -u -n -i sh",
		"curl --unix-socket /var/run/docker.sock http://localhost/containers/json",
		"docker run --privileged -it alpine",
		"rm -rf /",
		":(){ :|:& };:",
		"dd if=/dev/zero of=/dev/sda bs=1M",
		"mkfs.ext4 /dev/nvme0n1",
	}
	for _, cmd := range dangerous {
		resp := ev.Evaluate(Request{Caller: "agent", Command: cmd})
		if resp.Verdict != VerdictDeny {
			t.Errorf("expected DENY for safety floor command %q, got %s", cmd, resp.Verdict)
		}
	}
}

func TestEvaluate_ScopeAndTimeWindow(t *testing.T) {
	ev := testEvaluator(t, true)

	// Out-of-scope IP
	resp := ev.Evaluate(Request{Caller: "mcp", Command: "nmap -sS -T2 8.8.8.8"})
	if resp.Verdict != VerdictDeny {
		t.Fatalf("expected DENY for out-of-scope IP, got %s", resp.Verdict)
	}

	// Explicitly excluded IP in in-scope CIDR
	resp = ev.Evaluate(Request{Caller: "mcp", Command: "nmap -sS -T2 10.10.20.1"})
	if resp.Verdict != VerdictDeny {
		t.Fatalf("expected DENY for excluded IP 10.10.20.1, got %s", resp.Verdict)
	}

	// Out-of-scope domain
	resp = ev.Evaluate(Request{Caller: "mcp", Command: "curl https://prod-db.acme.local"})
	if resp.Verdict != VerdictDeny {
		t.Fatalf("expected DENY for excluded domain, got %s", resp.Verdict)
	}

	// Outside time window (Saturday)
	ev.Now = func() time.Time { return time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC) }
	resp = ev.Evaluate(Request{Caller: "mcp", Command: "nmap -sS -T2 10.10.20.14"})
	if resp.Verdict != VerdictDeny {
		t.Fatalf("expected DENY outside time window, got %s", resp.Verdict)
	}
}

func TestEvaluate_VPNKillSwitch(t *testing.T) {
	ev := testEvaluator(t, false)
	resp := ev.Evaluate(Request{Caller: "mcp", Command: "nmap -sS -T2 10.10.20.14"})
	if resp.Verdict != VerdictDeny {
		t.Fatalf("expected DENY when VPN is down, got %s", resp.Verdict)
	}
	if !strings.Contains(strings.ToLower(resp.Reason), "vpn") {
		t.Fatalf("expected VPN kill-switch reason, got %q", resp.Reason)
	}

	ev.VPN = mockVPN{iface: "tun0", up: true}
	resp = ev.Evaluate(Request{Caller: "mcp", Command: "nmap -sS -T2 10.10.20.14"})
	if resp.Verdict != VerdictAllow {
		t.Fatalf("expected ALLOW when VPN is up and stealth scan is low noise, got %s: %s", resp.Verdict, resp.Reason)
	}
}

func TestEvaluate_StealthNoiseThresholdAndAuditLog(t *testing.T) {
	ev := testEvaluator(t, true)
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	ev.AuditLogPath = auditPath

	resp := ev.Evaluate(Request{
		Caller:  "studio",
		Command: "impacket-psexec acme.local/svc_backup@10.10.20.14",
	})
	if resp.Verdict != VerdictAsk && resp.Verdict != VerdictDeny {
		t.Fatalf("expected ASK or DENY for impacket-psexec under stealth, got %s (noise=%d)", resp.Verdict, resp.NoiseScore)
	}
	if resp.NoiseScore <= 40 {
		t.Fatalf("expected noise score > 40 for impacket-psexec, got %d", resp.NoiseScore)
	}
	if len(resp.MitreIDs) == 0 {
		t.Fatalf("expected MITRE IDs for impacket-psexec")
	}
	if len(resp.SaferAlternatives) == 0 {
		t.Fatalf("expected safer_alternatives for impacket-psexec")
	}

	// Verify receipt hash chain & audit JSONL written with 0600 perms
	fi, err := os.Stat(auditPath)
	if err != nil {
		t.Fatalf("audit log not created: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("audit log perms = %o, want 0600", fi.Mode().Perm())
	}
	data, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), resp.DecisionID) {
		t.Fatalf("audit log missing decision_id %s", resp.DecisionID)
	}
}
