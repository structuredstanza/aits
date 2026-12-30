package telemetry

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aits/opsec/internal/roe"
)

func ipv4ToProcHex(ipStr string) string {
	ip := net.ParseIP(ipStr).To4()
	return fmt.Sprintf("%02X%02X%02X%02X", ip[3], ip[2], ip[1], ip[0])
}

func ipv6ToProcHex(ipStr string) string {
	ip := net.ParseIP(ipStr).To16()
	var b strings.Builder
	for w := 0; w < 4; w++ {
		off := w * 4
		fmt.Fprintf(&b, "%02X%02X%02X%02X", ip[off+3], ip[off+2], ip[off+1], ip[off+0])
	}
	return b.String()
}

func writeProcNetFixture(t *testing.T, procRoot string, pid int, tcpLines, tcp6Lines, udpLines []string, rxBytes, txBytes uint64) {
	t.Helper()
	netDir := filepath.Join(procRoot, fmt.Sprintf("%d", pid), "net")
	if err := os.MkdirAll(netDir, 0o755); err != nil {
		t.Fatal(err)
	}
	header := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
	if err := os.WriteFile(filepath.Join(netDir, "tcp"), []byte(header+strings.Join(tcpLines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(netDir, "tcp6"), []byte(header+strings.Join(tcp6Lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(netDir, "udp"), []byte(header+strings.Join(udpLines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	dev := fmt.Sprintf("Inter-|   Receive | Transmit\n face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n    lo: 999999 100 0 0 0 0 0 0 999999 100 0 0 0 0 0 0\n  eth0: %d 10 0 0 0 0 0 0 %d 10 0 0 0 0 0 0\n", rxBytes, txBytes)
	if err := os.WriteFile(filepath.Join(netDir, "dev"), []byte(dev), 0o644); err != nil {
		t.Fatal(err)
	}
}

func makeProcLine(idx int, remHex string, port uint16, state uint8) string {
	return fmt.Sprintf("%4d: 0100007F:C350 %s:%04X %02X 00000000:00000000 00:00000000 00000000 1000 0 12345", idx, remHex, port, state)
}

func TestReadProcNetSockets_HexDecodingAndFiltering(t *testing.T) {
	procRoot := t.TempDir()
	tcpLines := []string{
		makeProcLine(0, ipv4ToProcHex("127.0.0.1"), 8080, 0x01),   // loopback -> ignored
		makeProcLine(1, ipv4ToProcHex("0.0.0.0"), 0, 0x0A),        // LISTEN -> ignored
		makeProcLine(2, ipv4ToProcHex("10.10.20.14"), 445, 0x01),  // valid ESTABLISHED
		makeProcLine(3, ipv4ToProcHex("10.10.20.15"), 88, 0x02),   // valid SYN_SENT
	}
	tcp6Lines := []string{
		makeProcLine(0, ipv6ToProcHex("::1"), 443, 0x01),                  // loopback -> ignored
		makeProcLine(1, ipv6ToProcHex("::ffff:10.10.20.20"), 389, 0x01),   // IPv4-mapped IPv6 -> 10.10.20.20
		makeProcLine(2, ipv6ToProcHex("2001:db8::42"), 443, 0x02),         // native IPv6 SYN_SENT
	}
	udpLines := []string{
		makeProcLine(0, ipv4ToProcHex("10.10.20.53"), 53, 0x01), // DNS
	}
	writeProcNetFixture(t, procRoot, 4242, tcpLines, tcp6Lines, udpLines, 1000, 2000)

	got, err := ReadProcNetSockets(procRoot, 4242)
	if err != nil {
		t.Fatalf("ReadProcNetSockets: %v", err)
	}
	if len(got) != 5 {
		t.Fatalf("got %d sockets, want 5: %+v", len(got), got)
	}
	wantIPs := []string{"10.10.20.14", "10.10.20.15", "10.10.20.20", "2001:db8::42", "10.10.20.53"}
	for i, w := range wantIPs {
		if got[i].RemoteIP.String() != w {
			t.Errorf("socket[%d].RemoteIP = %s, want %s", i, got[i].RemoteIP, w)
		}
	}
	if got[1].State != tcpStateSYNSent || got[3].State != tcpStateSYNSent {
		t.Errorf("expected SYN_SENT states on indices 1 and 3, got %x and %x", got[1].State, got[3].State)
	}
}

func TestCollector_OutOfScopeAndWindowExpiryAndRates(t *testing.T) {
	procRoot := t.TempDir()
	r, err := roe.Parse([]byte(`
engagement_name: test-eng
posture: stealth
in_scope:
  - 10.10.20.0/24
out_of_scope:
  - 10.10.20.1
`))
	if err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	var alertCalls []ContainerMetrics
	col := NewCollector(Config{
		ProcRoot: procRoot,
		RoE:      r,
		Now:      func() time.Time { return now },
		ListContainers: func(context.Context) ([]ContainerTarget, error) {
			return []ContainerTarget{{Name: "aits-op1", PID: 1001}}, nil
		},
		OnAlert: func(m ContainerMetrics) {
			alertCalls = append(alertCalls, m)
		},
	})

	// Poll 1: out-of-scope IP + in-scope SMB
	writeProcNetFixture(t, procRoot, 1001, []string{
		makeProcLine(0, ipv4ToProcHex("10.10.20.1"), 443, 0x01),  // out_of_scope!
		makeProcLine(1, ipv4ToProcHex("10.10.20.14"), 445, 0x01), // in_scope sensitive
	}, nil, nil, 10_000, 5_000)
	col.PollOnce(context.Background())

	score, alerts, oos := col.ContainerNoise("op1") // matches aits-op1
	if score != 95 {
		t.Fatalf("score = %d, want 95", score)
	}
	if len(oos) != 1 || oos[0] != "10.10.20.1" {
		t.Fatalf("oos = %v, want [10.10.20.1]", oos)
	}
	if len(alerts) == 0 || !strings.Contains(alerts[0], "out-of-scope") {
		t.Fatalf("alerts = %v, want out-of-scope alert", alerts)
	}
	if len(alertCalls) != 1 {
		t.Fatalf("OnAlert called %d times, want 1", len(alertCalls))
	}

	// Poll 2 (+2s): rate-limited OnAlert should not fire again; byte rates computed
	now = now.Add(2 * time.Second)
	writeProcNetFixture(t, procRoot, 1001, []string{
		makeProcLine(0, ipv4ToProcHex("10.10.20.14"), 445, 0x01),
	}, nil, nil, 14_000, 9_000)
	col.PollOnce(context.Background())
	if len(alertCalls) != 1 {
		t.Fatalf("OnAlert should be rate-limited within 30s, got %d calls", len(alertCalls))
	}
	snap := col.Snapshot()
	if len(snap) != 1 || snap[0].RxBytesPerSec != 2000 || snap[0].TxBytesPerSec != 2000 {
		t.Fatalf("unexpected byte rates: %+v", snap)
	}

	// Poll 3 (+65s): old out-of-scope IP expires from rolling 60s window
	now = now.Add(65 * time.Second)
	writeProcNetFixture(t, procRoot, 1001, []string{
		makeProcLine(0, ipv4ToProcHex("10.10.20.14"), 443, 0x01),
	}, nil, nil, 14_000, 9_000)
	col.PollOnce(context.Background())
	score, alerts, oos = col.ContainerNoise("aits-op1")
	if len(oos) != 0 || score > 20 {
		t.Fatalf("after 60s expiry got score=%d oos=%v alerts=%v, want score<=20 oos=[]", score, oos, alerts)
	}
}

func TestCollector_ScanAndADPortBursts(t *testing.T) {
	procRoot := t.TempDir()
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	col := NewCollector(Config{
		ProcRoot: procRoot,
		Now:      func() time.Time { return now },
		ListContainers: func(context.Context) ([]ContainerTarget, error) {
			return []ContainerTarget{{Name: "aits-scan", PID: 2002}}, nil
		},
	})

	// Simulate SYN scan across 12 ports + 8 sensitive AD sockets
	var lines []string
	for i := 0; i < 12; i++ {
		lines = append(lines, makeProcLine(i, ipv4ToProcHex(fmt.Sprintf("10.10.20.%d", 10+i)), uint16(1000+i), tcpStateSYNSent))
	}
	for i := 0; i < 8; i++ {
		lines = append(lines, makeProcLine(20+i, ipv4ToProcHex(fmt.Sprintf("10.10.20.%d", 50+i)), 445, 0x01))
	}
	writeProcNetFixture(t, procRoot, 2002, lines, nil, nil, 0, 0)
	col.PollOnce(context.Background())

	sum := col.Summary()
	if sum.Containers != 1 || sum.MaxNoiseScore < 85 {
		t.Fatalf("summary = %+v, want containers=1 max_noise>=85", sum)
	}
	joined := strings.Join(sum.Alerts, " | ")
	for _, want := range []string{"SYN scan burst", "host fan-out", "AD/lateral port burst"} {
		if !strings.Contains(joined, want) {
			t.Errorf("alerts %q missing %q", joined, want)
		}
	}
}

func makeProcLineDetailed(idx int, localPort uint16, remHex string, remPort uint16, state uint8, inode int) string {
	return fmt.Sprintf("%4d: 0100007F:%04X %s:%04X %02X 00000000:00000000 00:00000000 00000000 1000 0 %d", idx, localPort, remHex, remPort, state, inode)
}

func TestReadProcNetSockets_IMDSNotIgnored(t *testing.T) {
	procRoot := t.TempDir()
	tcpLines := []string{
		makeProcLineDetailed(0, 41000, ipv4ToProcHex("169.254.169.254"), 80, 0x01, 5001), // Cloud IMDS -> MUST be detected
		makeProcLineDetailed(1, 41001, ipv4ToProcHex("169.254.1.2"), 80, 0x01, 5002),     // ordinary link-local -> ignored
	}
	writeProcNetFixture(t, procRoot, 3003, tcpLines, nil, nil, 0, 0)

	got, err := ReadProcNetSockets(procRoot, 3003)
	if err != nil {
		t.Fatalf("ReadProcNetSockets: %v", err)
	}
	if len(got) != 1 || got[0].RemoteIP.String() != "169.254.169.254" || got[0].LocalPort != 41000 || got[0].Inode != "5001" {
		t.Fatalf("expected cloud IMDS socket only, got %+v", got)
	}

	r, err := roe.Parse([]byte("engagement_name: imds-test\nposture: loud\nin_scope: [10.10.20.0/24]\n"))
	if err != nil {
		t.Fatal(err)
	}
	col := NewCollector(Config{
		ProcRoot: procRoot,
		RoE:      r,
		ListContainers: func(context.Context) ([]ContainerTarget, error) {
			return []ContainerTarget{{Name: "aits-imds", PID: 3003}}, nil
		},
	})
	col.PollOnce(context.Background())
	score, _, oos := col.ContainerNoise("aits-imds")
	if score < 95 || len(oos) != 1 || oos[0] != "169.254.169.254" {
		t.Fatalf("expected IMDS out-of-scope alert score>=95, got score=%d oos=%v", score, oos)
	}
}

func TestCollector_RapidSameDCSensitiveBurstNotCollapsed(t *testing.T) {
	procRoot := t.TempDir()
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	col := NewCollector(Config{
		ProcRoot: procRoot,
		Now:      func() time.Time { return now },
		ListContainers: func(context.Context) ([]ContainerTarget, error) {
			return []ContainerTarget{{Name: "aits-dc", PID: 4004}}, nil
		},
	})

	// 8 distinct ephemeral sockets to the SAME DC IP:445 must NOT collapse into 1 hit.
	var lines []string
	for i := 0; i < 8; i++ {
		lines = append(lines, makeProcLineDetailed(i, uint16(45000+i), ipv4ToProcHex("10.10.20.14"), 445, 0x01, 9000+i))
	}
	writeProcNetFixture(t, procRoot, 4004, lines, nil, nil, 0, 0)
	col.PollOnce(context.Background())

	snap := col.Snapshot()
	if len(snap) != 1 || snap[0].SensitivePortHits60s != 8 || snap[0].NewConns60s != 8 {
		t.Fatalf("expected 8 distinct sensitive connections to same DC, got %+v", snap)
	}
	if !strings.Contains(strings.Join(snap[0].Alerts, " "), "AD/lateral port burst") {
		t.Fatalf("expected AD/lateral port burst alert, got %+v", snap[0].Alerts)
	}

	// Re-polling the exact same sockets (same localPort + inode) must NOT double-count.
	now = now.Add(2 * time.Second)
	col.PollOnce(context.Background())
	snap2 := col.Snapshot()
	if snap2[0].SensitivePortHits60s != 8 || snap2[0].NewConns60s != 8 {
		t.Fatalf("re-polling identical sockets should stay at 8, got %+v", snap2)
	}
}

func TestCollector_SpoofedContainerFallsBackToWorstCase(t *testing.T) {
	procRoot := t.TempDir()
	r, err := roe.Parse([]byte("engagement_name: spoof-test\nposture: stealth\nin_scope: [10.10.20.0/24]\n"))
	if err != nil {
		t.Fatal(err)
	}
	col := NewCollector(Config{
		ProcRoot: procRoot,
		RoE:      r,
		ListContainers: func(context.Context) ([]ContainerTarget, error) {
			return []ContainerTarget{
				{Name: "aits-clean", PID: 5001},
				{Name: "aits-noisy", PID: 5002},
			}, nil
		},
	})
	writeProcNetFixture(t, procRoot, 5001, []string{
		makeProcLine(0, ipv4ToProcHex("10.10.20.14"), 443, 0x01),
	}, nil, nil, 0, 0)
	writeProcNetFixture(t, procRoot, 5002, []string{
		makeProcLine(0, ipv4ToProcHex("8.8.8.8"), 443, 0x01),
	}, nil, nil, 0, 0)
	col.PollOnce(context.Background())

	score, alerts, oos := col.ContainerNoise("nonexistent")
	if score != 95 || len(oos) != 1 || oos[0] != "8.8.8.8" || len(alerts) == 0 {
		t.Fatalf("spoofed container 'nonexistent' should fall back to worst-case noise/OOS, got score=%d oos=%v alerts=%v", score, oos, alerts)
	}
}

func writeProcNetSNMPFixture(t *testing.T, procRoot string, pid int, activeOpens, attemptFails, inDatagrams, outDatagrams uint64) {
	t.Helper()
	netDir := filepath.Join(procRoot, fmt.Sprintf("%d", pid), "net")
	if err := os.MkdirAll(netDir, 0o755); err != nil {
		t.Fatal(err)
	}
	snmp := fmt.Sprintf(
		"Ip: Forwarding DefaultTTL InReceives\nIp: 2 64 100\n"+
			"Tcp: RtoAlgorithm RtoMin RtoMax MaxConn ActiveOpens PassiveOpens AttemptFails EstabResets CurrEstab InSegs OutSegs RetransSegs InErrs OutRsts InCsumErrors\n"+
			"Tcp: 1 200 120000 -1 %d 0 %d 0 0 10 10 0 0 0 0\n"+
			"Udp: InDatagrams NoPorts InErrors OutDatagrams RcvbufErrors SndbufErrors InCsumErrors IgnoredMulti MemErrors\n"+
			"Udp: %d 0 0 %d 0 0 0 0 0\n",
		activeOpens, attemptFails, inDatagrams, outDatagrams,
	)
	if err := os.WriteFile(filepath.Join(netDir, "snmp"), []byte(snmp), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestParseProcNetSNMP(t *testing.T) {
	raw := []byte(`Ip: Forwarding DefaultTTL
Ip: 2 64
Tcp: RtoAlgorithm RtoMin RtoMax MaxConn ActiveOpens PassiveOpens AttemptFails EstabResets
Tcp: 1 200 120000 -1 412 5 17 2
Udp: InDatagrams NoPorts InErrors OutDatagrams RcvbufErrors
Udp: 901 3 0 1550 0
`)
	got, ok := ParseProcNetSNMP(raw)
	if !ok {
		t.Fatal("ParseProcNetSNMP returned ok=false")
	}
	if got.TCPActiveOpens != 412 || got.TCPAttemptFails != 17 || got.UDPInDatagrams != 901 || got.UDPOutDatagrams != 1550 {
		t.Fatalf("unexpected SNMPCounters: %+v", got)
	}
	if _, ok := ParseProcNetSNMP([]byte("Ip: Forwarding\nIp: 2\n")); ok {
		t.Fatal("expected ok=false when Tcp/Udp lines are absent")
	}
	if _, ok := ReadProcNetSNMP(t.TempDir(), 99999); ok {
		t.Fatal("expected ok=false for missing snmp file")
	}
}

func TestCollector_SNMPSubSecondBurstsWithEmptySocketTables(t *testing.T) {
	procRoot := t.TempDir()
	now := time.Date(2026, 12, 30, 1, 0, 0, 0, time.UTC)
	col := NewCollector(Config{
		ProcRoot: procRoot,
		Now:      func() time.Time { return now },
		ListContainers: func(context.Context) ([]ContainerTarget, error) {
			return []ContainerTarget{{Name: "aits-burst", PID: 6001}}, nil
		},
	})

	// Baseline poll: completely empty /proc/<pid>/net/{tcp,tcp6,udp} + baseline SNMP counters.
	writeProcNetFixture(t, procRoot, 6001, nil, nil, nil, 0, 0)
	writeProcNetSNMPFixture(t, procRoot, 6001, 10, 0, 20, 100)
	col.PollOnce(context.Background())

	if score, _, _ := col.ContainerNoise("aits-burst"); score != 0 {
		t.Fatalf("baseline score = %d, want 0", score)
	}

	// Sub-second burst finished before poll 2: +500 UDP OutDatagrams and +120 TCP ActiveOpens, sockets still empty.
	now = now.Add(2 * time.Second)
	writeProcNetSNMPFixture(t, procRoot, 6001, 130, 0, 20, 600)
	col.PollOnce(context.Background())

	score, alerts, _ := col.ContainerNoise("aits-burst")
	if score != 65 {
		t.Fatalf("burst score = %d, want 65 (alerts=%v)", score, alerts)
	}
	snap := col.Snapshot()
	if len(snap) != 1 || snap[0].UDPBurstDatagrams60s != 500 || snap[0].TCPActiveOpens60s != 120 {
		t.Fatalf("unexpected SNMP burst metrics: %+v", snap)
	}
	joined := strings.Join(alerts, " | ")
	if !strings.Contains(joined, "kernel_udp_burst:500") || !strings.Contains(joined, "kernel_tcp_open_burst:120") {
		t.Fatalf("expected kernel_udp_burst:500 and kernel_tcp_open_burst:120 in alerts, got %v", alerts)
	}

	// Escalate over 1000 UDP / 300 TCP ActiveOpens within the 60s window -> score 85.
	now = now.Add(2 * time.Second)
	writeProcNetSNMPFixture(t, procRoot, 6001, 320, 0, 20, 1150)
	col.PollOnce(context.Background())
	score, alerts, _ = col.ContainerNoise("aits-burst")
	if score != 85 {
		t.Fatalf("high burst score = %d, want 85 (alerts=%v)", score, alerts)
	}

	// Counter wrap/reset (new < prev) must not underflow to huge uint64; after 65s window expires, score returns to 0.
	now = now.Add(65 * time.Second)
	writeProcNetSNMPFixture(t, procRoot, 6001, 1, 0, 1, 5)
	col.PollOnce(context.Background())
	score, alerts, _ = col.ContainerNoise("aits-burst")
	if score != 0 || len(alerts) != 0 {
		t.Fatalf("after 60s expiry and counter reset, got score=%d alerts=%v, want 0, []", score, alerts)
	}
}

func TestCollector_DomainOnlyRoELiveSocketAndExplicitOOS(t *testing.T) {
	procRoot := t.TempDir()
	r, err := roe.Parse([]byte(`
engagement_name: domain-only
posture: stealth
in_scope:
  - "*.acme.local"
  - acme.local
out_of_scope:
  - 10.10.20.1
  - 10.10.20.250/31
`))
	if err != nil {
		t.Fatal(err)
	}

	col := NewCollector(Config{
		ProcRoot: procRoot,
		RoE:      r,
		ListContainers: func(context.Context) ([]ContainerTarget, error) {
			return []ContainerTarget{{Name: "aits-dom", PID: 7001}}, nil
		},
	})

	// Normal resolved target IP under domain-only RoE must NOT trigger OOS lockout.
	writeProcNetFixture(t, procRoot, 7001, []string{
		makeProcLine(0, ipv4ToProcHex("10.10.20.14"), 443, 0x01),
	}, nil, nil, 0, 0)
	col.PollOnce(context.Background())

	score, alerts, oos := col.ContainerNoise("aits-dom")
	if len(oos) != 0 {
		t.Fatalf("domain-only RoE falsely flagged live socket as OOS: oos=%v alerts=%v score=%d", oos, alerts, score)
	}

	// Explicit out_of_scope IP/CIDR MUST still trigger OOS DENY.
	writeProcNetFixture(t, procRoot, 7001, []string{
		makeProcLine(0, ipv4ToProcHex("10.10.20.14"), 443, 0x01),
		makeProcLine(1, ipv4ToProcHex("10.10.20.1"), 443, 0x01),
		makeProcLine(2, ipv4ToProcHex("10.10.20.250"), 443, 0x01),
	}, nil, nil, 0, 0)
	col.PollOnce(context.Background())

	score, alerts, oos = col.ContainerNoise("aits-dom")
	if score != 95 || len(oos) != 2 || oos[0] != "10.10.20.1" || oos[1] != "10.10.20.250" {
		t.Fatalf("expected explicit out_of_scope IPs to trigger OOS score=95, got score=%d oos=%v alerts=%v", score, oos, alerts)
	}
}
