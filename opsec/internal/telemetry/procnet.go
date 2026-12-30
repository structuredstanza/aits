package telemetry

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	tcpStateSYNSent = 0x02
	tcpStateListen  = 0x0A
)

// SocketEntry is one parsed remote socket from /proc/<pid>/net/{tcp,tcp6,udp,udp6}.
type SocketEntry struct {
	Proto      string
	LocalPort  uint16
	RemoteIP   net.IP
	RemotePort uint16
	State      uint8
	Inode      string
}

// ReadProcNetSockets reads non-loopback, non-listening remote sockets from a container PID's network namespace.
// Rootless Podman containers run under the operator's host UID, so /proc/<pid>/net/* is directly readable
// without elevated privileges or container capability changes.
func ReadProcNetSockets(procRoot string, pid int) ([]SocketEntry, error) {
	if procRoot == "" {
		procRoot = "/proc"
	}
	netDir := filepath.Join(procRoot, strconv.Itoa(pid), "net")
	protos := []struct {
		name string
		ipv6 bool
		tcp  bool
	}{
		{"tcp", false, true},
		{"tcp6", true, true},
		{"udp", false, false},
		{"udp6", true, false},
	}

	var entries []SocketEntry
	var firstErr error
	readAny := false
	for _, p := range protos {
		raw, err := os.ReadFile(filepath.Join(netDir, p.name))
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		readAny = true
		entries = append(entries, parseProcNetTable(string(raw), p.name, p.ipv6, p.tcp)...)
	}
	if !readAny && firstErr != nil {
		return nil, firstErr
	}
	return entries, nil
}

func parseProcNetTable(content, proto string, ipv6, isTCP bool) []SocketEntry {
	var out []SocketEntry
	sc := bufio.NewScanner(strings.NewReader(content))
	firstLine := true
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if firstLine {
			firstLine = false
			continue
		}
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		stateVal, err := strconv.ParseUint(fields[3], 16, 8)
		if err != nil {
			continue
		}
		state := uint8(stateVal)
		if isTCP && state == tcpStateListen {
			continue
		}
		ip, port, ok := parseProcHexAddr(fields[2], ipv6)
		if !ok || port == 0 || isIgnoredIP(ip) {
			continue
		}
		_, localPort, _ := parseProcHexAddr(fields[1], ipv6)
		inode := ""
		if len(fields) >= 10 {
			inode = fields[9]
		}
		out = append(out, SocketEntry{
			Proto:      proto,
			LocalPort:  localPort,
			RemoteIP:   ip,
			RemotePort: port,
			State:      state,
			Inode:      inode,
		})
	}
	return out
}

func parseProcHexAddr(raw string, ipv6 bool) (net.IP, uint16, bool) {
	colon := strings.IndexByte(raw, ':')
	if colon <= 0 || colon >= len(raw)-1 {
		return nil, 0, false
	}
	ipHex := raw[:colon]
	portHex := raw[colon+1:]

	portVal, err := strconv.ParseUint(portHex, 16, 16)
	if err != nil {
		return nil, 0, false
	}

	if !ipv6 {
		if len(ipHex) != 8 {
			return nil, 0, false
		}
		b, err := hex.DecodeString(ipHex)
		if err != nil || len(b) != 4 {
			return nil, 0, false
		}
		// Linux /proc/net/{tcp,udp} prints each 32-bit word in host byte order (little-endian on x86_64/arm64).
		ip := net.IPv4(b[3], b[2], b[1], b[0]).To4()
		return ip, uint16(portVal), true
	}

	if len(ipHex) != 32 {
		return nil, 0, false
	}
	b, err := hex.DecodeString(ipHex)
	if err != nil || len(b) != 16 {
		return nil, 0, false
	}
	ip := make(net.IP, net.IPv6len)
	for word := 0; word < 4; word++ {
		off := word * 4
		ip[off+0] = b[off+3]
		ip[off+1] = b[off+2]
		ip[off+2] = b[off+1]
		ip[off+3] = b[off+0]
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	return ip, uint16(portVal), true
}

var cloudIMDSIP = net.IPv4(169, 254, 169, 254)

func isIgnoredIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.Equal(cloudIMDSIP) {
		return false
	}
	return ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast()
}

// ReadProcNetDev parses /proc/<pid>/net/dev and returns total non-loopback RX and TX bytes.
func ReadProcNetDev(procRoot string, pid int) (rxBytes, txBytes uint64, ok bool) {
	if procRoot == "" {
		procRoot = "/proc"
	}
	raw, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "net", "dev"))
	if err != nil {
		return 0, 0, false
	}
	sc := bufio.NewScanner(strings.NewReader(string(raw)))
	lineNum := 0
	for sc.Scan() {
		lineNum++
		if lineNum <= 2 {
			continue
		}
		line := strings.TrimSpace(sc.Text())
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		iface := strings.TrimSpace(line[:colon])
		if iface == "" || iface == "lo" {
			continue
		}
		cols := strings.Fields(line[colon+1:])
		if len(cols) < 9 {
			continue
		}
		rx, err1 := strconv.ParseUint(cols[0], 10, 64)
		tx, err2 := strconv.ParseUint(cols[8], 10, 64)
		if err1 != nil || err2 != nil {
			continue
		}
		rxBytes += rx
		txBytes += tx
		ok = true
	}
	return rxBytes, txBytes, ok
}

// SNMPCounters holds cumulative per-netns TCP and UDP counters from /proc/<pid>/net/snmp.
type SNMPCounters struct {
	TCPActiveOpens  uint64
	TCPAttemptFails uint64
	UDPOutDatagrams uint64
	UDPInDatagrams  uint64
}

// ReadProcNetSNMP reads /proc/<pid>/net/snmp and parses TCP/UDP kernel counters.
// Missing or unreadable files are ignored gracefully (returns ok=false).
func ReadProcNetSNMP(procRoot string, pid int) (SNMPCounters, bool) {
	if procRoot == "" {
		procRoot = "/proc"
	}
	raw, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "net", "snmp"))
	if err != nil {
		return SNMPCounters{}, false
	}
	return ParseProcNetSNMP(raw)
}

// ParseProcNetSNMP parses Linux's paired header/value Tcp: and Udp: lines from /proc/<pid>/net/snmp.
func ParseProcNetSNMP(data []byte) (SNMPCounters, bool) {
	var out SNMPCounters
	var ok bool
	headers := make(map[string][]string)

	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		proto := line[:colon]
		if proto != "Tcp" && proto != "Udp" {
			continue
		}
		fields := strings.Fields(line[colon+1:])
		if len(fields) == 0 {
			continue
		}
		hdr, haveHdr := headers[proto]
		if !haveHdr {
			headers[proto] = fields
			continue
		}
		delete(headers, proto)
		n := len(hdr)
		if len(fields) < n {
			n = len(fields)
		}
		for i := 0; i < n; i++ {
			v, err := strconv.ParseUint(fields[i], 10, 64)
			if err != nil {
				continue
			}
			switch proto {
			case "Tcp":
				switch hdr[i] {
				case "ActiveOpens":
					out.TCPActiveOpens = v
					ok = true
				case "AttemptFails":
					out.TCPAttemptFails = v
					ok = true
				}
			case "Udp":
				switch hdr[i] {
				case "OutDatagrams":
					out.UDPOutDatagrams = v
					ok = true
				case "InDatagrams":
					out.UDPInDatagrams = v
					ok = true
				}
			}
		}
	}
	return out, ok
}
