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
