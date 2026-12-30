package telemetry

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aits/opsec/internal/roe"
)

const (
	DefaultInterval      = 2 * time.Second
	DefaultWindow        = 60 * time.Second
	DefaultAlertCooldown = 30 * time.Second
	maxTrackedEntries    = 4096
)

// SensitivePorts are high-telemetry AD, lateral movement, and exfil/recon destination ports.
var SensitivePorts = map[uint16]bool{
	53:   true, // DNS
	88:   true, // Kerberos
	135:  true, // MSRPC
	389:  true, // LDAP
	445:  true, // SMB
	636:  true, // LDAPS
	3389: true, // RDP
	5985: true, // WinRM HTTP
	5986: true, // WinRM HTTPS
}

// Config configures the rootless Podman runtime telemetry collector.
type Config struct {
	Interval       time.Duration
	Window         time.Duration
	AlertCooldown  time.Duration
	ProcRoot       string
	RoE            *roe.RoE
	ListContainers func(context.Context) ([]ContainerTarget, error)
	OnAlert        func(ContainerMetrics)
	Now            func() time.Time
}

type snmpSample struct {
	ts           time.Time
	udpOutDelta  uint64
	tcpOpenDelta uint64
}

type containerState struct {
	pid         int
	destIPs     map[string]time.Time
	destPorts   map[uint16]time.Time
	conns       map[string]time.Time
	sensConns   map[string]time.Time
	oosIPs      map[string]time.Time
	hasPrevDev  bool
	prevRx      uint64
	prevTx      uint64
	prevDevTime time.Time
	hasPrevSNMP bool
	prevSNMP    SNMPCounters
	snmpSamples []snmpSample
	lastAlertAt time.Time
	metrics     ContainerMetrics
}

// Collector samples /proc/<pid>/net/{tcp,tcp6,udp,udp6,dev,snmp} with zero-privilege host UID access for running managed AITS containers.
type Collector struct {
	interval       time.Duration
	window         time.Duration
	alertCooldown  time.Duration
	procRoot       string
	roe            *roe.RoE
	listContainers func(context.Context) ([]ContainerTarget, error)
	onAlert        func(ContainerMetrics)
	now            func() time.Time

	mu     sync.RWMutex
	states map[string]*containerState
}

// NewCollector builds a Collector with safe defaults.
func NewCollector(cfg Config) *Collector {
	interval := cfg.Interval
	if interval <= 0 {
		interval = DefaultInterval
	}
	window := cfg.Window
	if window <= 0 {
		window = DefaultWindow
	}
	cooldown := cfg.AlertCooldown
	if cooldown <= 0 {
		cooldown = DefaultAlertCooldown
	}
	procRoot := cfg.ProcRoot
	if procRoot == "" {
		procRoot = "/proc"
	}
	listFn := cfg.ListContainers
	if listFn == nil {
		listFn = podmanListContainers
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &Collector{
		interval:       interval,
		window:         window,
		alertCooldown:  cooldown,
		procRoot:       procRoot,
		roe:            cfg.RoE,
		listContainers: listFn,
		onAlert:        cfg.OnAlert,
		now:            nowFn,
		states:         make(map[string]*containerState),
	}
}

// Run polls managed containers until ctx is cancelled.
func (c *Collector) Run(ctx context.Context) {
	c.PollOnce(ctx)
	ticker := time.NewTicker(c.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.PollOnce(ctx)
		}
	}
}

type pollSample struct {
	name    string
	pid     int
	sockets []SocketEntry
	sockErr error
	rx      uint64
	tx      uint64
	devOK   bool
	snmp    SNMPCounters
	snmpOK  bool
}

func readContainerProcSnapshot(procRoot, name string, pid int) pollSample {
	sockets, sockErr := ReadProcNetSockets(procRoot, pid)
	rx, tx, devOK := ReadProcNetDev(procRoot, pid)
	snmp, snmpOK := ReadProcNetSNMP(procRoot, pid)
	return pollSample{
		name:    name,
		pid:     pid,
		sockets: sockets,
		sockErr: sockErr,
		rx:      rx,
		tx:      tx,
		devOK:   devOK,
		snmp:    snmp,
		snmpOK:  snmpOK,
	}
}

// PollOnce discovers active managed containers and updates rolling 60s metrics.
func (c *Collector) PollOnce(ctx context.Context) {
	now := c.now().UTC()
	cutoff := now.Add(-c.window)

	targets, err := c.listContainers(ctx)
	if err != nil {
		// Still expire stale 60s entries (including OOS IPs) when container listing transiently fails.
		c.mu.Lock()
		for name, st := range c.states {
			pruneStringMap(st.destIPs, cutoff)
			prunePortMap(st.destPorts, cutoff)
			pruneStringMap(st.conns, cutoff)
			pruneStringMap(st.sensConns, cutoff)
			pruneStringMap(st.oosIPs, cutoff)
			udpBurst60s, tcpOpens60s := pruneAndSumSNMP(st, cutoff)
			oos := sortedKeys(st.oosIPs)
			m := st.metrics
			m.Container = name
			m.UniqueDestIPs60s = len(st.destIPs)
			m.UniqueDestPorts60s = len(st.destPorts)
			m.ActiveSYNSent = 0
			m.NewConns60s = len(st.conns)
			m.SensitivePortHits60s = len(st.sensConns)
			m.UDPBurstDatagrams60s = udpBurst60s
			m.TCPActiveOpens60s = tcpOpens60s
			m.OutOfScopeIPs = oos
			scoreMetrics(&m)
			st.metrics = m
		}
		c.mu.Unlock()
		return
	}

	// Read /proc outside c.mu so slow filesystem I/O never stalls readers of ContainerNoise/Snapshot.
	samples := make([]pollSample, 0, len(targets))
	for _, tgt := range targets {
		name := strings.TrimSpace(tgt.Name)
		if name == "" || tgt.PID <= 0 {
			continue
		}
		samples = append(samples, readContainerProcSnapshot(c.procRoot, name, tgt.PID))
	}

	activeNames := make(map[string]bool, len(samples))
	var pendingAlerts []ContainerMetrics

	c.mu.Lock()
	for _, smp := range samples {
		activeNames[smp.name] = true
		st, exists := c.states[smp.name]
		if !exists || st.pid != smp.pid {
			st = &containerState{
				pid:       smp.pid,
				destIPs:   make(map[string]time.Time),
				destPorts: make(map[uint16]time.Time),
				conns:     make(map[string]time.Time),
				sensConns: make(map[string]time.Time),
				oosIPs:    make(map[string]time.Time),
			}
			c.states[smp.name] = st
		}

		activeSYN := 0
		if smp.sockErr == nil {
			for _, s := range smp.sockets {
				ipStr := s.RemoteIP.String()
				st.destIPs[ipStr] = now
				st.destPorts[s.RemotePort] = now
				connKey := fmt.Sprintf("%s:%d->%s:%d#%s", s.Proto, s.LocalPort, ipStr, s.RemotePort, s.Inode)
				st.conns[connKey] = now
				if SensitivePorts[s.RemotePort] {
					st.sensConns[connKey] = now
				}
				if s.State == tcpStateSYNSent && (s.Proto == "tcp" || s.Proto == "tcp6") {
					activeSYN++
				}
				if c.roe != nil {
					if c.roe.HasInScopeIPOrCIDR() {
						if allowed, _ := c.roe.IsIPAllowed(s.RemoteIP); !allowed {
							st.oosIPs[ipStr] = now
						}
					} else if oos, _ := c.roe.IsIPOutOfScope(s.RemoteIP); oos {
						st.oosIPs[ipStr] = now
					}
				}
			}
		}

		pruneStringMap(st.destIPs, cutoff)
		prunePortMap(st.destPorts, cutoff)
		pruneStringMap(st.conns, cutoff)
		pruneStringMap(st.sensConns, cutoff)
		pruneStringMap(st.oosIPs, cutoff)

		capStringMap(st.destIPs, maxTrackedEntries)
		capPortMap(st.destPorts, maxTrackedEntries)
		capStringMap(st.conns, maxTrackedEntries)
		capStringMap(st.sensConns, maxTrackedEntries)
		capStringMap(st.oosIPs, maxTrackedEntries)

		var rxRate, txRate uint64
		if smp.devOK {
			if st.hasPrevDev {
				dt := now.Sub(st.prevDevTime).Seconds()
				if dt > 0.05 {
					if smp.rx >= st.prevRx {
						rxRate = uint64(float64(smp.rx-st.prevRx) / dt)
					}
					if smp.tx >= st.prevTx {
						txRate = uint64(float64(smp.tx-st.prevTx) / dt)
					}
				}
			}
			st.hasPrevDev = true
			st.prevRx = smp.rx
			st.prevTx = smp.tx
			st.prevDevTime = now
		}

		if smp.snmpOK {
			if st.hasPrevSNMP {
				var udpDelta, tcpDelta uint64
				if smp.snmp.UDPOutDatagrams >= st.prevSNMP.UDPOutDatagrams {
					udpDelta = smp.snmp.UDPOutDatagrams - st.prevSNMP.UDPOutDatagrams
				}
				if smp.snmp.TCPActiveOpens >= st.prevSNMP.TCPActiveOpens {
					tcpDelta = smp.snmp.TCPActiveOpens - st.prevSNMP.TCPActiveOpens
				}
				if udpDelta > 0 || tcpDelta > 0 {
					st.snmpSamples = append(st.snmpSamples, snmpSample{
						ts:           now,
						udpOutDelta:  udpDelta,
						tcpOpenDelta: tcpDelta,
					})
				}
			}
			st.hasPrevSNMP = true
			st.prevSNMP = smp.snmp
		}
		udpBurst60s, tcpOpens60s := pruneAndSumSNMP(st, cutoff)

		oos := sortedKeys(st.oosIPs)

		m := ContainerMetrics{
			Container:            smp.name,
			PID:                  smp.pid,
			UpdatedAt:            now.Format(time.RFC3339),
			UniqueDestIPs60s:     len(st.destIPs),
			UniqueDestPorts60s:   len(st.destPorts),
			ActiveSYNSent:        activeSYN,
			NewConns60s:          len(st.conns),
			SensitivePortHits60s: len(st.sensConns),
			TxBytesPerSec:        txRate,
			RxBytesPerSec:        rxRate,
			UDPBurstDatagrams60s: udpBurst60s,
			TCPActiveOpens60s:    tcpOpens60s,
			OutOfScopeIPs:        oos,
		}
		scoreMetrics(&m)
		st.metrics = m

		if c.onAlert != nil && shouldEmitAlert(m, c.roe) {
			if st.lastAlertAt.IsZero() || now.Sub(st.lastAlertAt) >= c.alertCooldown {
				st.lastAlertAt = now
				pendingAlerts = append(pendingAlerts, cloneMetrics(m))
			}
		}
	}

	for name := range c.states {
		if !activeNames[name] {
			delete(c.states, name)
		}
	}
	c.mu.Unlock()

	for _, alert := range pendingAlerts {
		c.onAlert(alert)
	}
}

func shouldEmitAlert(m ContainerMetrics, r *roe.RoE) bool {
	if len(m.OutOfScopeIPs) > 0 {
		return true
	}
	if m.RuntimeNoiseScore >= 75 {
		return true
	}
	if r != nil && m.RuntimeNoiseScore > r.Posture.MaxNoiseScore() {
		return true
	}
	return false
}

func scoreMetrics(m *ContainerMetrics) {
	score := 0
	var alerts []string

	if len(m.OutOfScopeIPs) > 0 {
		score = 95
		shown := m.OutOfScopeIPs
		if len(shown) > 3 {
			shown = shown[:3]
		}
		alerts = append(alerts, fmt.Sprintf("out-of-scope live socket: %s", strings.Join(shown, ", ")))
	}
	if m.ActiveSYNSent >= 10 {
		if score < 85 {
			score = 85
		}
		alerts = append(alerts, fmt.Sprintf("SYN scan burst (%d active SYN_SENT)", m.ActiveSYNSent))
	}
	if m.UniqueDestPorts60s >= 25 {
		if score < 85 {
			score = 85
		}
		alerts = append(alerts, fmt.Sprintf("port sweep (%d unique remote ports/60s)", m.UniqueDestPorts60s))
	}
	if m.UniqueDestIPs60s >= 15 {
		if score < 80 {
			score = 80
		}
		alerts = append(alerts, fmt.Sprintf("host fan-out (%d unique remote IPs/60s)", m.UniqueDestIPs60s))
	}
	if m.SensitivePortHits60s >= 8 {
		if score < 75 {
			score = 75
		}
		alerts = append(alerts, fmt.Sprintf("AD/lateral port burst (%d sensitive sockets/60s)", m.SensitivePortHits60s))
	}
	if m.UDPBurstDatagrams60s >= 1000 {
		if score < 85 {
			score = 85
		}
		alerts = append(alerts, fmt.Sprintf("kernel_udp_burst:%d", m.UDPBurstDatagrams60s))
	} else if m.UDPBurstDatagrams60s >= 200 {
		if score < 65 {
			score = 65
		}
		alerts = append(alerts, fmt.Sprintf("kernel_udp_burst:%d", m.UDPBurstDatagrams60s))
	}
	if m.TCPActiveOpens60s >= 300 {
		if score < 85 {
			score = 85
		}
		alerts = append(alerts, fmt.Sprintf("kernel_tcp_open_burst:%d", m.TCPActiveOpens60s))
	} else if m.TCPActiveOpens60s >= 80 {
		if score < 65 {
			score = 65
		}
		alerts = append(alerts, fmt.Sprintf("kernel_tcp_open_burst:%d", m.TCPActiveOpens60s))
	}
	if len(alerts) == 0 && (m.UniqueDestIPs60s >= 6 || m.UniqueDestPorts60s >= 10 || m.SensitivePortHits60s >= 4 || m.ActiveSYNSent >= 4) {
		score = 50
		alerts = append(alerts, fmt.Sprintf("elevated runtime network activity (%d IPs, %d ports, %d sensitive/60s)",
			m.UniqueDestIPs60s, m.UniqueDestPorts60s, m.SensitivePortHits60s))
	}
	if score == 0 && m.NewConns60s > 0 {
		score = m.NewConns60s * 2
		if score > 20 {
			score = 20
		}
	}

	m.RuntimeNoiseScore = score
	m.Alerts = alerts
}

// Snapshot returns a sorted slice of current metrics across all watched containers.
func (c *Collector) Snapshot() []ContainerMetrics {
	if c == nil {
		return nil
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]ContainerMetrics, 0, len(c.states))
	for _, st := range c.states {
		out = append(out, cloneMetrics(st.metrics))
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Container < out[j].Container
	})
	return out
}

// Summary returns aggregate runtime telemetry state for /v1/status and aits-topbar.
func (c *Collector) Summary() Summary {
	if c == nil {
		return Summary{}
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	sum := Summary{Containers: len(c.states)}
	names := make([]string, 0, len(c.states))
	for name := range c.states {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		m := c.states[name].metrics
		if m.RuntimeNoiseScore > sum.MaxNoiseScore {
			sum.MaxNoiseScore = m.RuntimeNoiseScore
		}
		for _, a := range m.Alerts {
			sum.Alerts = append(sum.Alerts, fmt.Sprintf("%s: %s", m.Container, a))
		}
	}
	return sum
}

// ContainerNoise implements eval.TelemetryProvider.
// When container is specified, it matches exact name or the "aits-<name>" prefix;
// when container is empty or unrecognized (fail-closed against spoofed container names),
// it returns the worst-case runtime noise and OOS IPs across all watched containers.
func (c *Collector) ContainerNoise(container string) (score int, alerts []string, outOfScope []string) {
	if c == nil {
		return 0, nil, nil
	}
	c.mu.RLock()
	defer c.mu.RUnlock()

	target := strings.TrimSpace(container)
	if target != "" {
		if st, ok := c.states[target]; ok {
			return st.metrics.RuntimeNoiseScore, append([]string(nil), st.metrics.Alerts...), append([]string(nil), st.metrics.OutOfScopeIPs...)
		}
		if !strings.HasPrefix(target, "aits-") {
			if st, ok := c.states["aits-"+target]; ok {
				return st.metrics.RuntimeNoiseScore, append([]string(nil), st.metrics.Alerts...), append([]string(nil), st.metrics.OutOfScopeIPs...)
			}
		}
	}

	var best ContainerMetrics
	oosSet := make(map[string]struct{})
	for _, st := range c.states {
		m := st.metrics
		for _, ip := range m.OutOfScopeIPs {
			oosSet[ip] = struct{}{}
		}
		better := false
		if len(m.OutOfScopeIPs) > 0 && len(best.OutOfScopeIPs) == 0 {
			better = true
		} else if (len(m.OutOfScopeIPs) > 0) == (len(best.OutOfScopeIPs) > 0) {
			if m.RuntimeNoiseScore > best.RuntimeNoiseScore ||
				(m.RuntimeNoiseScore == best.RuntimeNoiseScore && (best.Container == "" || m.Container < best.Container)) {
				better = true
			}
		}
		if better {
			best = m
		}
	}
	if len(oosSet) > 0 {
		outOfScope = make([]string, 0, len(oosSet))
		for ip := range oosSet {
			outOfScope = append(outOfScope, ip)
		}
		sort.Strings(outOfScope)
	}
	return best.RuntimeNoiseScore, append([]string(nil), best.Alerts...), outOfScope
}

func cloneMetrics(m ContainerMetrics) ContainerMetrics {
	m.OutOfScopeIPs = append([]string(nil), m.OutOfScopeIPs...)
	m.Alerts = append([]string(nil), m.Alerts...)
	return m
}

func pruneAndSumSNMP(st *containerState, cutoff time.Time) (udpOut, tcpOpens uint64) {
	kept := st.snmpSamples[:0]
	for _, s := range st.snmpSamples {
		if s.ts.Before(cutoff) {
			continue
		}
		kept = append(kept, s)
		udpOut += s.udpOutDelta
		tcpOpens += s.tcpOpenDelta
	}
	if len(kept) > maxTrackedEntries {
		drop := len(kept) - maxTrackedEntries
		kept = kept[drop:]
		udpOut, tcpOpens = 0, 0
		for _, s := range kept {
			udpOut += s.udpOutDelta
			tcpOpens += s.tcpOpenDelta
		}
	}
	st.snmpSamples = kept
	return udpOut, tcpOpens
}

func pruneStringMap(m map[string]time.Time, cutoff time.Time) {
	for k, ts := range m {
		if ts.Before(cutoff) {
			delete(m, k)
		}
	}
}

func prunePortMap(m map[uint16]time.Time, cutoff time.Time) {
	for k, ts := range m {
		if ts.Before(cutoff) {
			delete(m, k)
		}
	}
}

func sortedKeys(m map[string]time.Time) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func capStringMap(m map[string]time.Time, limit int) {
	if len(m) <= limit {
		return
	}
	type kv struct {
		k  string
		ts time.Time
	}
	items := make([]kv, 0, len(m))
	for k, ts := range m {
		items = append(items, kv{k, ts})
	}
	sort.Slice(items, func(i, j int) bool {
		return items[i].ts.Before(items[j].ts)
	})
	for i := 0; i < len(items)-limit; i++ {
		delete(m, items[i].k)
	}
}

func capPortMap(m map[uint16]time.Time, limit int) {
	if len(m) <= limit {
		return
	}
	type kv struct {
		k  uint16
		ts time.Time
	}
	items := make([]kv, 0, len(m))
	for k, ts := range m {
		items = append(items, kv{k, ts})
	}
	sort.Slice(items, func(i, j int) bool {
		return items[i].ts.Before(items[j].ts)
	})
	for i := 0; i < len(items)-limit; i++ {
		delete(m, items[i].k)
	}
}

func podmanListContainers(ctx context.Context) ([]ContainerTarget, error) {
	bin, err := exec.LookPath("podman")
	if err != nil {
		return nil, nil
	}
	runCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(runCtx, bin, "ps", "--filter", "label=aits.managed=true", "--format", "{{.Names}}\t{{.Pid}}")
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return nil, err
	}
	var targets []ContainerTarget
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, "\t", 2)
		if len(parts) != 2 {
			continue
		}
		pid, err := strconv.Atoi(strings.TrimSpace(parts[1]))
		if err != nil || pid <= 0 {
			continue
		}
		targets = append(targets, ContainerTarget{
			Name: strings.TrimSpace(parts[0]),
			PID:  pid,
		})
	}
	return targets, nil
}
