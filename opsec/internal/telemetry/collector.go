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
	lastAlertAt time.Time
	metrics     ContainerMetrics
}

// Collector samples /proc/<pid>/net/{tcp,tcp6,udp,udp6,dev} for running managed AITS containers.
// shortcut: 2s /proc/<pid>/net polling can miss sub-second single-packet UDP bursts; upgrade to optional eBPF socket tracepoints without changing the UDS schema.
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

// PollOnce discovers active managed containers and updates rolling 60s metrics.
func (c *Collector) PollOnce(ctx context.Context) {
	targets, err := c.listContainers(ctx)
	if err != nil {
		return
	}
	now := c.now().UTC()
	cutoff := now.Add(-c.window)

	activeNames := make(map[string]bool, len(targets))
	var pendingAlerts []ContainerMetrics

	c.mu.Lock()
	for _, tgt := range targets {
		name := strings.TrimSpace(tgt.Name)
		if name == "" || tgt.PID <= 0 {
			continue
		}
		activeNames[name] = true
		st, exists := c.states[name]
		if !exists || st.pid != tgt.PID {
			st = &containerState{
				pid:       tgt.PID,
				destIPs:   make(map[string]time.Time),
				destPorts: make(map[uint16]time.Time),
				conns:     make(map[string]time.Time),
				sensConns: make(map[string]time.Time),
				oosIPs:    make(map[string]time.Time),
			}
			c.states[name] = st
		}

		sockets, sockErr := ReadProcNetSockets(c.procRoot, tgt.PID)
		activeSYN := 0
		if sockErr == nil {
			for _, s := range sockets {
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
					if allowed, _ := c.roe.IsIPAllowed(s.RemoteIP); !allowed {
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

		var rxRate, txRate uint64
		if rx, tx, ok := ReadProcNetDev(c.procRoot, tgt.PID); ok {
			if st.hasPrevDev {
				dt := now.Sub(st.prevDevTime).Seconds()
				if dt > 0.05 {
					if rx >= st.prevRx {
						rxRate = uint64(float64(rx-st.prevRx) / dt)
					}
					if tx >= st.prevTx {
						txRate = uint64(float64(tx-st.prevTx) / dt)
					}
				}
			}
			st.hasPrevDev = true
			st.prevRx = rx
			st.prevTx = tx
			st.prevDevTime = now
		}

		oos := make([]string, 0, len(st.oosIPs))
		for ip := range st.oosIPs {
			oos = append(oos, ip)
		}
		sort.Strings(oos)

		m := ContainerMetrics{
			Container:            name,
			PID:                  tgt.PID,
			UpdatedAt:            now.Format(time.RFC3339),
			UniqueDestIPs60s:     len(st.destIPs),
			UniqueDestPorts60s:   len(st.destPorts),
			ActiveSYNSent:        activeSYN,
			NewConns60s:          len(st.conns),
			SensitivePortHits60s: len(st.sensConns),
			TxBytesPerSec:        txRate,
			RxBytesPerSec:        rxRate,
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
// when container is empty, it returns the highest active runtime noise across all watched containers.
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
		return 0, nil, nil
	}

	var best ContainerMetrics
	for _, st := range c.states {
		if st.metrics.RuntimeNoiseScore > best.RuntimeNoiseScore {
			best = st.metrics
		}
	}
	return best.RuntimeNoiseScore, append([]string(nil), best.Alerts...), append([]string(nil), best.OutOfScopeIPs...)
}

func cloneMetrics(m ContainerMetrics) ContainerMetrics {
	m.OutOfScopeIPs = append([]string(nil), m.OutOfScopeIPs...)
	m.Alerts = append([]string(nil), m.Alerts...)
	return m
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
