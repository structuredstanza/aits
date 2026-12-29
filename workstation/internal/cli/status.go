package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/aits/tui"
	"github.com/aits/workstation/internal/config"
	"github.com/aits/workstation/internal/container"
	"github.com/aits/workstation/internal/runtime"
)

// OracleStatus captures live OPSEC Oracle daemon and RoE/noise state for the TUI.
type OracleStatus struct {
	Reachable       bool
	SocketPath      string
	OracleEnabled   bool
	Posture         string
	RoELoaded       bool
	Engagement      string
	JudgeEnabled    bool
	JudgeLatencyMS  int64
	JudgeConfidence float64
	VPNOK           bool
	VPNActiveIface  string
	BurstRate1m       int
	NoiseScore        int
	NoiseThreshold    int
	HasNoiseSample    bool
	RuntimeContainers int
	RuntimeNoiseScore int
	RuntimeAlerts     []string
	PendingApprovals  int
}

// TraceStatus captures live AITS Trace / session recording activity across containers and host logs.
type TraceStatus struct {
	Active              bool
	RecordingContainers int
	TraceLogFiles       int
	SentinelDir         string
}

// UIStatus aggregates live OPSEC Oracle and AITS Trace telemetry for `aits ui`.
type UIStatus struct {
	Oracle OracleStatus
	Trace  TraceStatus
}

// StatusProvider fetches live UIStatus on each refresh cycle (injectable for tests).
type StatusProvider func(ctx context.Context, list []runtime.ContainerInfo) UIStatus

type oracleWireStatus struct {
	Status          string  `json:"status"`
	RoELoaded       bool    `json:"roe_loaded"`
	Engagement      string  `json:"engagement"`
	Posture         string  `json:"posture"`
	VPNActiveIface  string  `json:"vpn_active_iface"`
	VPNOK           bool    `json:"vpn_ok"`
	BurstRate1m     int     `json:"burst_rate_1m"`
	OracleEnabled   bool    `json:"oracle_enabled"`
	JudgeEnabled      bool     `json:"judge_enabled"`
	JudgeLatencyMS    int64    `json:"judge_latency_ms"`
	JudgeConfidence   float64  `json:"judge_confidence"`
	RuntimeContainers int      `json:"runtime_containers"`
	RuntimeNoiseScore int      `json:"runtime_noise_score"`
	RuntimeAlerts     []string `json:"runtime_alerts"`
	PendingApprovals  int      `json:"pending_approvals"`
}

type oracleAuditLine struct {
	NoiseScore int `json:"noise_score"`
	Threshold  int `json:"threshold"`
	Receipt    *struct {
		NoiseScore int `json:"noise_score"`
	} `json:"receipt"`
}

// PostureThreshold returns the OPSEC noise score limit for a posture name.
func PostureThreshold(posture string) int {
	switch strings.ToLower(strings.TrimSpace(posture)) {
	case "stealth":
		return 40
	case "standard":
		return 75
	case "loud":
		return 100
	default:
		return 0
	}
}

func resolveOracleSocket(baseDir string) string {
	if p := strings.TrimSpace(os.Getenv("AITS_OPSEC_SOCKET")); p != "" {
		return p
	}
	if baseDir != "" {
		return filepath.Join(baseDir, "opsec.sock")
	}
	if b, err := config.BaseDir(); err == nil && b != "" {
		return filepath.Join(b, "opsec.sock")
	}
	return filepath.Join(os.TempDir(), "aits-oracle.sock")
}

// FetchUIStatus probes the local aits-oracle UDS socket, RoE/audit fallback files,
// and active container/sentinel trace state without blocking.
func FetchUIStatus(ctx context.Context, cfg *config.Config, list []runtime.ContainerInfo) UIStatus {
	var baseDir, sentinelDir string
	if cfg != nil {
		baseDir = cfg.Paths.BaseDir
		sentinelDir = cfg.Paths.Sentinel
	} else if b, err := config.BaseDir(); err == nil {
		baseDir = b
		sentinelDir = filepath.Join(b, "sentinel")
	}

	return UIStatus{
		Oracle: fetchOracleStatus(ctx, baseDir),
		Trace:  fetchTraceStatus(sentinelDir, list),
	}
}

func fetchOracleStatus(ctx context.Context, baseDir string) OracleStatus {
	sock := resolveOracleSocket(baseDir)
	st := OracleStatus{
		SocketPath: sock,
	}

	if fi, err := os.Stat(sock); err == nil && fi.Mode()&os.ModeSocket != 0 {
		if wire, ok := queryOracleUDS(ctx, sock); ok {
			st.Reachable = true
			st.OracleEnabled = wire.OracleEnabled
			st.Posture = wire.Posture
			st.RoELoaded = wire.RoELoaded
			st.Engagement = wire.Engagement
			st.JudgeEnabled = wire.JudgeEnabled
			st.JudgeLatencyMS = wire.JudgeLatencyMS
			st.JudgeConfidence = wire.JudgeConfidence
			st.VPNOK = wire.VPNOK
			st.VPNActiveIface = wire.VPNActiveIface
			st.BurstRate1m = wire.BurstRate1m
			st.NoiseThreshold = PostureThreshold(wire.Posture)
			st.RuntimeContainers = wire.RuntimeContainers
			st.RuntimeNoiseScore = wire.RuntimeNoiseScore
			st.RuntimeAlerts = wire.RuntimeAlerts
			st.PendingApprovals = wire.PendingApprovals
		}
	}

	// Fallback read-only RoE posture check if daemon is offline or RoE posture missing.
	if st.Posture == "" {
		if posture, eng := readLocalRoEMeta(baseDir); posture != "" || eng != "" {
			if st.Posture == "" {
				st.Posture = posture
			}
			if st.Engagement == "" {
				st.Engagement = eng
			}
			st.RoELoaded = posture != ""
			st.NoiseThreshold = PostureThreshold(st.Posture)
		}
	}

	// Read latest noise score from OPSEC audit log if available.
	if score, thresh, ok := readLatestAuditNoise(baseDir); ok {
		st.NoiseScore = score
		st.HasNoiseSample = true
		if thresh > 0 && st.NoiseThreshold == 0 {
			st.NoiseThreshold = thresh
		}
	}

	return st
}

func queryOracleUDS(ctx context.Context, sockPath string) (oracleWireStatus, bool) {
	var out oracleWireStatus
	callCtx, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
	defer cancel()

	transport := &http.Transport{
		DialContext: func(dctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(dctx, "unix", sockPath)
		},
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		Timeout:   250 * time.Millisecond,
	}
	req, err := http.NewRequestWithContext(callCtx, http.MethodGet, "http://unix/v1/status", nil)
	if err != nil {
		return out, false
	}
	resp, err := client.Do(req)
	if err != nil {
		return out, false
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return out, false
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 256*1024)).Decode(&out); err != nil {
		return out, false
	}
	return out, true
}

func readLocalRoEMeta(baseDir string) (posture, engagement string) {
	candidates := []string{
		strings.TrimSpace(os.Getenv("AITS_ROE_FILE")),
	}
	if baseDir != "" {
		candidates = append(candidates,
			filepath.Join(baseDir, "roe.yml"),
			filepath.Join(baseDir, "opsec", "roe.yml"),
		)
	}
	candidates = append(candidates, "roe.yml")

	for _, p := range candidates {
		if p == "" {
			continue
		}
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(strings.NewReader(string(data)))
		for sc.Scan() {
			line := strings.TrimSpace(config.StripYAMLComment(sc.Text()))
			if strings.HasPrefix(line, "posture:") {
				posture = strings.Trim(strings.TrimSpace(strings.TrimPrefix(line, "posture:")), `"'`)
			} else if strings.HasPrefix(line, "engagement_name:") {
				engagement = strings.Trim(strings.TrimSpace(strings.TrimPrefix(line, "engagement_name:")), `"'`)
			}
		}
		if posture != "" || engagement != "" {
			return posture, engagement
		}
	}
	return "", ""
}

func readLatestAuditNoise(baseDir string) (score, threshold int, ok bool) {
	candidates := []string{
		strings.TrimSpace(os.Getenv("AITS_OPSEC_AUDIT_LOG")),
	}
	if baseDir != "" {
		candidates = append(candidates,
			filepath.Join(baseDir, "opsec-audit.jsonl"),
			filepath.Join(baseDir, "opsec-audit.ndjson"),
			filepath.Join(baseDir, "opsec", "audit.jsonl"),
		)
	}
	candidates = append(candidates, filepath.Join(".aits", "opsec-audit.ndjson"))

	for _, p := range candidates {
		if p == "" {
			continue
		}
		line, err := readLastNonEmptyLine(p)
		if err != nil || line == "" {
			continue
		}
		var rec oracleAuditLine
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			continue
		}
		s := rec.NoiseScore
		if s == 0 && rec.Receipt != nil {
			s = rec.Receipt.NoiseScore
		}
		return s, rec.Threshold, true
	}
	return 0, 0, false
}

func readLastNonEmptyLine(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil || info.Size() == 0 {
		return "", err
	}
	const tailWindow int64 = 16384
	offset := int64(0)
	if info.Size() > tailWindow {
		offset = info.Size() - tailWindow
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return "", err
	}
	data, err := io.ReadAll(io.LimitReader(f, tailWindow))
	if err != nil {
		return "", err
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if t := strings.TrimSpace(lines[i]); t != "" {
			return t, nil
		}
	}
	return "", nil
}

func fetchTraceStatus(sentinelDir string, list []runtime.ContainerInfo) TraceStatus {
	tr := TraceStatus{
		SentinelDir: sentinelDir,
	}
	for _, c := range list {
		if strings.EqualFold(c.State, "running") && c.Labels[container.LabelLog] == "true" {
			tr.RecordingContainers++
			tr.Active = true
		}
	}
	if sentinelDir != "" {
		for _, pat := range []string{"logs.json", "logs.ndjson"} {
			matches, err := filepath.Glob(filepath.Join(sentinelDir, "*", pat))
			if err != nil {
				continue
			}
			for _, m := range matches {
				if fi, err := os.Stat(m); err == nil && fi.Size() > 0 {
					tr.TraceLogFiles++
					if time.Since(fi.ModTime()) < 15*time.Minute {
						tr.Active = true
					}
				}
			}
		}
	}
	return tr
}

// formatOracleLine formats the single-line OPSEC Oracle + Trace status strip for `aits ui`.
func formatStatusStrip(st UIStatus, list []runtime.ContainerInfo, cols int, th tui.Theme) string {
	var parts []string

	// 1. OPSEC Oracle segment
	or := st.Oracle
	if or.Reachable {
		stateBadge := "ORACLE:OFF"
		if or.OracleEnabled {
			stateBadge = "ORACLE:ON"
			if th.Color() {
				stateBadge = th.Ok(stateBadge)
			}
		} else if th.Color() {
			stateBadge = th.Warn(stateBadge)
		}
		seg := stateBadge
		if or.Posture != "" {
			p := "[" + or.Posture + "]"
			if th.Color() {
				p = th.Accent(p)
			}
			seg += " " + p
		}
		if or.NoiseThreshold > 0 {
			score := or.NoiseScore
			if !or.HasNoiseSample && or.BurstRate1m > 0 {
				score = or.BurstRate1m * 5
			}
			if or.RuntimeNoiseScore > score {
				score = or.RuntimeNoiseScore
			}
			seg += " " + tui.NoiseMeter(score, or.NoiseThreshold, 8, th)
		}
		if len(or.RuntimeAlerts) > 0 {
			rt := fmt.Sprintf("RT:%d!", len(or.RuntimeAlerts))
			if th.Color() {
				rt = th.Err(rt)
			}
			seg += " " + rt
		}
		if or.PendingApprovals > 0 {
			ask := fmt.Sprintf("ASK:%d", or.PendingApprovals)
			if th.Color() {
				ask = th.Warn(ask)
			}
			seg += " " + ask
		}
		if or.JudgeEnabled {
			j := "T2:ON"
			if or.JudgeLatencyMS > 0 {
				j = fmt.Sprintf("T2:ON(%dms)", or.JudgeLatencyMS)
			}
			if th.Color() {
				j = th.Accent(j)
			}
			seg += " " + j
		} else {
			j := "T2:OFF"
			if th.Color() {
				j = th.Dim(j)
			}
			seg += " " + j
		}
		if or.VPNOK && or.VPNActiveIface != "" {
			v := "vpn:" + or.VPNActiveIface
			if th.Color() {
				v = th.Ok(v)
			}
			seg += " " + v
		}
		parts = append(parts, seg)
	} else {
		seg := "ORACLE:OFFLINE"
		if th.Color() {
			seg = th.Dim(seg)
		}
		if or.Posture != "" {
			p := "[roe:" + or.Posture + "]"
			if th.Color() {
				p = th.Accent(p)
			}
			seg += " " + p
		}
		if or.NoiseThreshold > 0 && or.HasNoiseSample {
			seg += " " + tui.NoiseMeter(or.NoiseScore, or.NoiseThreshold, 8, th)
		}
		parts = append(parts, seg)
	}

	// 2. AITS Trace / Recording segment
	tr := st.Trace
	var traceSeg string
	if tr.Active {
		traceSeg = "● REC"
		if th.Color() {
			traceSeg = th.Warn(traceSeg)
		}
		if tr.RecordingContainers > 0 {
			traceSeg += fmt.Sprintf(" (%d)", tr.RecordingContainers)
		}
	} else {
		traceSeg = "○ IDLE"
		if th.Color() {
			traceSeg = th.Dim(traceSeg)
		}
	}
	if tr.TraceLogFiles > 0 {
		logsInfo := fmt.Sprintf("trace:%d", tr.TraceLogFiles)
		if th.Color() {
			logsInfo = th.Muted(logsInfo)
		}
		traceSeg += " " + logsInfo
	}
	parts = append(parts, traceSeg)

	// 3. Running containers summary
	running := 0
	for _, c := range list {
		if strings.EqualFold(c.State, "running") {
			running++
		}
	}
	ctrSeg := fmt.Sprintf("ctr:%d/%d", running, len(list))
	if th.Color() {
		if running > 0 {
			ctrSeg = th.Primary(ctrSeg)
		} else {
			ctrSeg = th.Dim(ctrSeg)
		}
	}
	parts = append(parts, ctrSeg)

	sep := " │ "
	if th.Color() {
		sep = th.Hairline(" │ ")
	}
	line := strings.Join(parts, sep)
	if cols > 0 {
		return tui.Truncate(line, cols)
	}
	return line
}
