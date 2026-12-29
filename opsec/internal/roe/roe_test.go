package roe

import (
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestParseAndValidate_Template(t *testing.T) {
	raw := Template("acme-redteam-2026")
	r, err := Parse([]byte(raw))
	if err != nil {
		t.Fatalf("Parse(Template) failed: %v", err)
	}
	if r.EngagementName != "acme-redteam-2026" {
		t.Fatalf("got engagement %q", r.EngagementName)
	}
	if r.Posture != PostureStealth {
		t.Fatalf("got posture %q, want stealth", r.Posture)
	}
	if r.Posture.MaxNoiseScore() != 40 {
		t.Fatalf("got stealth threshold %d, want 40", r.Posture.MaxNoiseScore())
	}
	if !r.RequireVPN {
		t.Fatal("expected require_vpn=true")
	}
	if r.CloudLLMPolicy != CloudPolicyPseudonymize {
		t.Fatalf("got cloud_llm_policy %q", r.CloudLLMPolicy)
	}
	if len(r.RoEHash) != 64 {
		t.Fatalf("expected 64-char SHA-256 hash, got %q", r.RoEHash)
	}

	// Deterministic hash check
	r2, err := Parse([]byte(raw))
	if err != nil {
		t.Fatalf("second Parse failed: %v", err)
	}
	if r.RoEHash != r2.RoEHash {
		t.Fatalf("RoEHash not deterministic: %s != %s", r.RoEHash, r2.RoEHash)
	}
}

func TestLoadFile_MissingFailsClosed(t *testing.T) {
	_, err := LoadFile(filepath.Join(t.TempDir(), "does-not-exist.yml"))
	if err == nil {
		t.Fatal("expected error for missing roe.yml")
	}
}

func TestParse_ValidationErrors(t *testing.T) {
	cases := []struct {
		name string
		yaml string
	}{
		{"empty", ""},
		{"missing engagement_name", "posture: stealth\nin_scope: [10.0.0.0/24]\n"},
		{"invalid posture", "engagement_name: x\nposture: turbo\nin_scope: [10.0.0.0/24]\n"},
		{"empty in_scope", "engagement_name: x\nposture: stealth\nin_scope: []\n"},
		{"invalid cidr", "engagement_name: x\nposture: stealth\nin_scope: [10.0.0.0/99]\n"},
		{"invalid cloud policy", "engagement_name: x\nposture: stealth\nin_scope: [10.0.0.1]\ncloud_llm_policy: yolo\n"},
		{"invalid regex", "engagement_name: x\nposture: stealth\nin_scope: [10.0.0.1]\ncustom_regex:\n  - \"[unclosed\"\n"},
		{"invalid timezone", "engagement_name: x\nposture: stealth\nin_scope: [10.0.0.1]\ntime_window:\n  timezone: Mars/Olympus\n"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Parse([]byte(tc.yaml)); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestScope_IP_CIDR_Domain_Exclusions(t *testing.T) {
	r, err := Parse([]byte(Template("scope-test")))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	// In-scope IP
	if ok, reason := r.IsIPAllowed(net.ParseIP("10.10.20.14")); !ok {
		t.Fatalf("expected 10.10.20.14 allowed, got denied: %s", reason)
	}
	// Exact in-scope IP
	if ok, reason := r.IsIPAllowed(net.ParseIP("10.10.30.15")); !ok {
		t.Fatalf("expected 10.10.30.15 allowed, got denied: %s", reason)
	}
	// Out-of-scope exact IP inside in-scope CIDR
	if ok, _ := r.IsIPAllowed(net.ParseIP("10.10.20.1")); ok {
		t.Fatal("expected 10.10.20.1 denied by out_of_scope")
	}
	// Out-of-scope CIDR inside in-scope CIDR
	if ok, _ := r.IsIPAllowed(net.ParseIP("10.10.20.251")); ok {
		t.Fatal("expected 10.10.20.251 denied by out_of_scope CIDR 10.10.20.250/31")
	}
	// Completely out of scope IP
	if ok, _ := r.IsIPAllowed(net.ParseIP("8.8.8.8")); ok {
		t.Fatal("expected 8.8.8.8 denied")
	}

	// CIDR containment & exclusion overlap
	if ok, reason := r.IsCIDRAllowed("10.10.20.16/28"); !ok {
		t.Fatalf("expected 10.10.20.16/28 allowed, got: %s", reason)
	}
	if ok, _ := r.IsCIDRAllowed("10.10.20.0/24"); ok {
		t.Fatal("expected 10.10.20.0/24 denied because it contains out_of_scope 10.10.20.1")
	}
	if ok, _ := r.IsCIDRAllowed("10.10.0.0/16"); ok {
		t.Fatal("expected 10.10.0.0/16 denied as broader than in_scope")
	}

	// Domains & wildcards
	if ok, reason := r.IsDomainAllowed("dc01.acme.local"); !ok {
		t.Fatalf("expected dc01.acme.local allowed, got: %s", reason)
	}
	if ok, reason := r.IsDomainAllowed("acme.local"); !ok {
		t.Fatalf("expected acme.local allowed, got: %s", reason)
	}
	if ok, _ := r.IsDomainAllowed("prod-db.acme.local"); ok {
		t.Fatal("expected prod-db.acme.local denied by out_of_scope")
	}
	if ok, _ := r.IsDomainAllowed("evil.example.com"); ok {
		t.Fatal("expected evil.example.com denied")
	}
}

func TestTimeWindow(t *testing.T) {
	r, err := Parse([]byte(Template("tw-test")))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	// Wednesday 10:30 UTC -> allowed
	wed := time.Date(2026, 12, 9, 10, 30, 0, 0, time.UTC)
	if ok, reason := r.IsWithinTimeWindow(wed); !ok {
		t.Fatalf("expected Wed 10:30 UTC allowed, got: %s", reason)
	}

	// Wednesday 20:00 UTC -> denied
	wedLate := time.Date(2026, 12, 9, 20, 0, 0, 0, time.UTC)
	if ok, _ := r.IsWithinTimeWindow(wedLate); ok {
		t.Fatal("expected Wed 20:00 UTC denied")
	}

	// Saturday 10:30 UTC -> denied
	sat := time.Date(2026, 12, 12, 10, 30, 0, 0, time.UTC)
	if ok, _ := r.IsWithinTimeWindow(sat); ok {
		t.Fatal("expected Sat 10:30 UTC denied")
	}
}

func TestLoadFile_NestedScopeYAML(t *testing.T) {
	content := `
engagement_name: nested-eng
posture: standard
in_scope:
  cidrs:
    - 192.168.50.0/24
  domains:
    - "*.corp.internal"
out_of_scope:
  ips:
    - 192.168.50.1
require_vpn: false
`
	p := filepath.Join(t.TempDir(), "roe.yml")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := LoadFile(p)
	if err != nil {
		t.Fatalf("LoadFile nested failed: %v", err)
	}
	if ok, reason := r.IsIPAllowed(net.ParseIP("192.168.50.10")); !ok {
		t.Fatalf("expected 192.168.50.10 allowed: %s", reason)
	}
	if ok, _ := r.IsIPAllowed(net.ParseIP("192.168.50.1")); ok {
		t.Fatal("expected 192.168.50.1 excluded")
	}
}

func TestParse_JudgeConfig(t *testing.T) {
	nested := `
engagement_name: judge-nested
posture: stealth
in_scope: [10.0.0.0/24]
judge:
  judge_enabled: true
  judge_required: false
  judge_socket: /tmp/custom-judge.sock
  judge_timeout_ms: 450
  judge_tau_low: 0.35
  judge_tau_high: 0.65
`
	r, err := Parse([]byte(nested))
	if err != nil {
		t.Fatalf("Parse nested judge config failed: %v", err)
	}
	if r.Judge == nil || !r.Judge.Enabled || r.Judge.Required || r.Judge.Socket != "/tmp/custom-judge.sock" || r.Judge.TimeoutMS != 450 || r.Judge.TauLow != 0.35 || r.Judge.TauHigh != 0.65 {
		t.Fatalf("unexpected nested judge config: %+v", r.Judge)
	}

	topLevel := `
engagement_name: judge-top
posture: standard
in_scope: [10.0.0.0/24]
judge_enabled: true
judge_required: true
judge_socket: /tmp/top-judge.sock
judge_timeout_ms: 500
judge_tau_low: 0.3587
judge_tau_high: 0.6461
`
	r2, err := Parse([]byte(topLevel))
	if err != nil {
		t.Fatalf("Parse top-level judge config failed: %v", err)
	}
	if r2.Judge == nil || !r2.Judge.Enabled || !r2.Judge.Required || r2.Judge.Socket != "/tmp/top-judge.sock" {
		t.Fatalf("unexpected top-level judge config: %+v", r2.Judge)
	}

	// Invalid tau_high <= tau_low
	bad := `
engagement_name: judge-bad
posture: stealth
in_scope: [10.0.0.0/24]
judge_tau_low: 0.70
judge_tau_high: 0.50
`
	if _, err := Parse([]byte(bad)); err == nil {
		t.Fatal("expected validation error when judge_tau_high <= judge_tau_low")
	}
}

func TestParse_ResolveDNSAndIPHelpers(t *testing.T) {
	base, err := Parse([]byte(Template("dns-default")))
	if err != nil {
		t.Fatalf("Parse template: %v", err)
	}
	if base.ResolveDNS {
		t.Fatal("expected ResolveDNS default false")
	}
	if !base.HasInScopeIPOrCIDR() {
		t.Fatal("expected HasInScopeIPOrCIDR=true on template")
	}
	if oos, _ := base.IsIPOutOfScope(net.ParseIP("10.10.20.1")); !oos {
		t.Fatal("expected 10.10.20.1 in out_of_scope")
	}
	if oos, _ := base.IsIPOutOfScope(net.ParseIP("10.10.20.14")); oos {
		t.Fatal("expected 10.10.20.14 not in out_of_scope")
	}

	withDNS, err := Parse([]byte("engagement_name: dns-on\nposture: stealth\nin_scope:\n  - app.acme.local\nresolve_dns: true\n"))
	if err != nil {
		t.Fatalf("Parse resolve_dns=true: %v", err)
	}
	if !withDNS.ResolveDNS {
		t.Fatal("expected ResolveDNS=true")
	}
	if withDNS.HasInScopeIPOrCIDR() {
		t.Fatal("expected HasInScopeIPOrCIDR=false when only domains are in_scope")
	}

	if _, err := Parse([]byte("engagement_name: dns-bad\nposture: stealth\nin_scope: [app.acme.local]\nresolve_dns: maybe\n")); err == nil {
		t.Fatal("expected error for invalid resolve_dns boolean")
	}
}

func TestParse_TimeWindowSameIndentDaysOvernightAndAllowedPorts(t *testing.T) {
	// H1.7: same-indent time_window.days list & L1.2: overnight window + days
	overnightYAML := `
engagement_name: overnight-shift
posture: stealth
in_scope:
  - 10.10.20.0/24
allowed_ports: [80, 443]
time_window:
  timezone: UTC
  start: "22:00"
  end: "06:00"
  days:
  - mon
  - tue
`
	r, err := Parse([]byte(overnightYAML))
	if err != nil {
		t.Fatalf("Parse overnight YAML with same-indent days failed: %v", err)
	}
	if len(r.TimeWindow.Days) != 2 {
		t.Fatalf("expected 2 days parsed from same-indent list, got %v", r.TimeWindow.Days)
	}
	if ok, _ := r.IsPortAllowed(443); !ok {
		t.Fatal("expected port 443 allowed")
	}
	if ok, _ := r.IsPortAllowed(22); ok {
		t.Fatal("expected port 22 denied when allowed_ports=[80,443]")
	}

	// Monday 23:00 UTC -> allowed
	if ok, reason := r.IsWithinTimeWindow(time.Date(2026, 12, 7, 23, 0, 0, 0, time.UTC)); !ok {
		t.Fatalf("expected Mon 23:00 UTC allowed: %s", reason)
	}
	// Tuesday 02:00 UTC belongs to Monday's overnight shift -> allowed
	if ok, reason := r.IsWithinTimeWindow(time.Date(2026, 12, 8, 2, 0, 0, 0, time.UTC)); !ok {
		t.Fatalf("expected Tue 02:00 UTC (Mon shift) allowed: %s", reason)
	}
	// Wednesday 02:00 UTC belongs to Tuesday's overnight shift -> allowed
	if ok, reason := r.IsWithinTimeWindow(time.Date(2026, 12, 9, 2, 0, 0, 0, time.UTC)); !ok {
		t.Fatalf("expected Wed 02:00 UTC (Tue shift) allowed: %s", reason)
	}
	// Thursday 02:00 UTC belongs to Wednesday's shift (not in [mon, tue]) -> denied
	if ok, _ := r.IsWithinTimeWindow(time.Date(2026, 12, 10, 2, 0, 0, 0, time.UTC)); ok {
		t.Fatal("expected Thu 02:00 UTC (Wed shift) denied")
	}

	// H1.8: allowed_ports range validation rejects 0 and 70000
	for _, badPort := range []string{"0", "70000"} {
		badYAML := "engagement_name: bad-port\nposture: stealth\nin_scope: [10.0.0.0/24]\nallowed_ports: [" + badPort + "]\n"
		if _, err := Parse([]byte(badYAML)); err == nil {
			t.Fatalf("expected validation error for allowed_ports=%s", badPort)
		}
	}
}
