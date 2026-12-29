package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/aits/opsec/internal/eval"
	"github.com/aits/opsec/internal/kb"
	"github.com/aits/opsec/internal/roe"
	"github.com/aits/opsec/internal/server"
	"github.com/aits/opsec/internal/telemetry"
	"github.com/aits/tui"
)

func termWidth() int {
	cols, _ := tui.Size(os.Stdout.Fd())
	if cols <= 0 {
		return 80
	}
	return cols
}

func termSize() (int, int) {
	cols, rows := tui.Size(os.Stdout.Fd())
	if cols <= 0 {
		cols = 80
	}
	if rows <= 0 {
		rows = 24
	}
	return cols, rows
}

func shortHash(h string) string {
	h = strings.TrimSpace(h)
	if h == "" {
		return "-"
	}
	raw := strings.TrimPrefix(h, "sha256:")
	if len(raw) > 8 {
		raw = raw[:8]
	}
	return raw
}

func clampLine(line string, width int) string {
	if width > 0 && tui.VisibleWidth(line) > width {
		return tui.Truncate(line, width)
	}
	return line
}

var presentationNow = time.Now

func formatByteRate(bps uint64) string {
	switch {
	case bps >= 1024*1024*1024:
		return fmt.Sprintf("%.1fGB/s", float64(bps)/(1024*1024*1024))
	case bps >= 1024*1024:
		return fmt.Sprintf("%.1fMB/s", float64(bps)/(1024*1024))
	case bps >= 1024:
		return fmt.Sprintf("%.1fKB/s", float64(bps)/1024)
	default:
		return fmt.Sprintf("%dB/s", bps)
	}
}

func formatRelativeTTL(expiresAt string, status eval.ApprovalStatus, now time.Time) string {
	if status == eval.ApprovalExpired {
		return "expired"
	}
	ts := strings.TrimSpace(expiresAt)
	if ts == "" {
		return "-"
	}
	var exp time.Time
	var err error
	if exp, err = time.Parse(time.RFC3339Nano, ts); err != nil {
		if exp, err = time.Parse(time.RFC3339, ts); err != nil {
			return shortTimestamp(ts)
		}
	}
	d := exp.Sub(now)
	if d <= 0 {
		return "expired"
	}
	secs := int(d.Round(time.Second).Seconds())
	if secs <= 0 {
		return "expired"
	}
	if secs < 60 {
		return fmt.Sprintf("in %ds", secs)
	}
	if secs < 3600 {
		return fmt.Sprintf("in %dm%02ds", secs/60, secs%60)
	}
	return fmt.Sprintf("in %dh%02dm", secs/3600, (secs%3600)/60)
}

func shortenHomePath(p string) string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" || !strings.HasPrefix(p, home) {
		return p
	}
	rest := strings.TrimPrefix(p, home)
	if rest == "" {
		return "~"
	}
	if strings.HasPrefix(rest, "/") {
		return "~" + rest
	}
	return p
}

func formatEvaluateTTY(resp eval.Response, width int, theme tui.Theme) string {
	if width <= 0 {
		width = 80
	}

	posture := resp.Posture
	if posture == "" {
		posture = "-"
	}
	decID := resp.DecisionID
	if decID == "" {
		decID = "-"
	}

	verdictStr := string(resp.Verdict)
	if verdictStr == "" {
		verdictStr = "DENY"
	}
	badge := theme.Badge(verdictStr, verdictStr)
	var meter string
	if resp.Threshold == 0 && resp.Verdict == eval.VerdictDeny && theme.Color() {
		meter = theme.Err(fmt.Sprintf("[%s] %d/0", strings.Repeat("░", 10), resp.NoiseScore))
	} else {
		meter = tui.NoiseMeter(resp.NoiseScore, resp.Threshold, 10, theme)
	}

	topLine := fmt.Sprintf("%s  %s  posture=%s  noise %s  roe=%s",
		badge,
		theme.Bold("aits-oracle"),
		posture,
		meter,
		shortHash(resp.RoEHash),
	)

	var lines []string
	lines = append(lines, clampLine(topLine, width))
	lines = append(lines, tui.Rule(width, theme))

	const keyW = 10
	lines = append(lines, tui.KVLine("decision", decID, keyW, width, theme))
	reason := strings.TrimSpace(resp.Reason)
	if reason == "" {
		reason = "-"
	}
	lines = append(lines, tui.KVLine("reason", reason, keyW, width, theme))

	if resp.Tainted || len(resp.TaintIDs) > 0 {
		taintVal := "true"
		if len(resp.TaintIDs) > 0 {
			taintVal = strings.Join(resp.TaintIDs, ", ")
		}
		if theme.Color() {
			taintVal = theme.Warn(taintVal)
		}
		lines = append(lines, tui.KVLine("taint", taintVal, keyW, width, theme))
	}
	if resp.ApprovalConsumed != "" {
		lines = append(lines, tui.KVLine("approved", theme.Ok(resp.ApprovalConsumed), keyW, width, theme))
	}
	if resp.JudgeVerdict != "" || resp.JudgeLatencyMS > 0 || resp.JudgeConfidence > 0 {
		var jp []string
		if resp.JudgeVerdict != "" {
			jp = append(jp, resp.JudgeVerdict)
		}
		if resp.JudgeLatencyMS > 0 {
			jp = append(jp, fmt.Sprintf("%dms", resp.JudgeLatencyMS))
		}
		if resp.JudgeConfidence > 0 {
			jp = append(jp, fmt.Sprintf("conf=%.2f", resp.JudgeConfidence))
		}
		lines = append(lines, tui.KVLine("judge", strings.Join(jp, "  "), keyW, width, theme))
	}
	if len(resp.MitreIDs) > 0 {
		lines = append(lines, tui.KVLine("mitre", strings.Join(resp.MitreIDs, ", "), keyW, width, theme))
	}
	if len(resp.Telemetry) > 0 {
		lines = append(lines, tui.KVLine("telemetry", strings.Join(resp.Telemetry, ", "), keyW, width, theme))
	}
	if len(resp.MatchedDetections) > 0 {
		lines = append(lines, tui.KVLine("detections", strings.Join(resp.MatchedDetections, ", "), keyW, width, theme))
	}
	if resp.CoverageStatus != "" {
		covVal := resp.CoverageStatus
		if strings.Contains(strings.ToLower(covVal), "unmatched") {
			if covVal == "unmatched_unknown_risk" {
				covVal = theme.Warn("unmatched_unknown_risk (unknown risk)")
			} else {
				covVal = theme.Warn(covVal)
			}
		}
		lines = append(lines, tui.KVLine("coverage", covVal, keyW, width, theme))
	}
	if resp.BurstRate1m > 0 {
		burstVal := fmt.Sprintf("%d/min", resp.BurstRate1m)
		if theme.Color() && resp.BurstRate1m >= 8 {
			burstVal = theme.Warn(burstVal)
		}
		lines = append(lines, tui.KVLine("burst", burstVal, keyW, width, theme))
	}
	for i, alt := range resp.SaferAlternatives {
		k := "safer"
		if i > 0 {
			k = ""
		}
		lines = append(lines, tui.KVLine(k, alt, keyW, width, theme))
	}
	if resp.Verdict == eval.VerdictAsk && resp.DecisionID != "" {
		hint := fmt.Sprintf("aits-oracle approvals approve %s", resp.DecisionID)
		if theme.Color() {
			hint = theme.Accent(hint)
		}
		lines = append(lines, tui.KVLine("approve", hint, keyW, width, theme))
	}
	if resp.Receipt.ReceiptHash != "" || resp.ContextHash != "" {
		rcpt := shortHash(resp.Receipt.ReceiptHash)
		ctx := shortHash(resp.ContextHash)
		lines = append(lines, tui.KVLine("receipt", fmt.Sprintf("receipt=%s  ctx=%s", rcpt, ctx), keyW, width, theme))
	}

	lines = append(lines, tui.Rule(width, theme))
	return strings.Join(lines, "\n") + "\n"
}

func formatStatusTTY(st server.StatusResponse, width int, theme tui.Theme) string {
	if width <= 0 {
		width = 80
	}

	statusLabel := strings.ToUpper(strings.TrimSpace(st.Status))
	statusKind := statusLabel
	if statusLabel == "" {
		statusLabel = "OK"
		statusKind = "ok"
	}
	switch {
	case st.Halted:
		statusLabel = "HALTED"
		statusKind = "err"
	case !st.OracleEnabled:
		statusLabel = "OFF"
		statusKind = "warn"
	case !st.RoELoaded || strings.TrimSpace(st.RoEError) != "":
		statusLabel = "DEGRADED"
		statusKind = "err"
	}
	header := fmt.Sprintf("%s  %s  v%s",
		theme.Badge(statusLabel, statusKind),
		theme.Bold("aits-oracle"),
		st.Version,
	)

	const keyW = 17
	var lines []string
	lines = append(lines, clampLine(header, width))
	lines = append(lines, tui.Rule(width, theme))

	lines = append(lines, tui.KVLine("status", st.Status, keyW, width, theme))
	if st.Halted {
		hr := strings.TrimSpace(st.HaltReason)
		if hr == "" {
			hr = "operator emergency stop"
		}
		lines = append(lines, tui.KVLine("halt_reason", theme.Err(hr), keyW, width, theme))
	}
	oracleVal := theme.Ok("on")
	if !st.OracleEnabled {
		oracleVal = theme.Err("off (bypassed)")
	}
	lines = append(lines, tui.KVLine("oracle", oracleVal, keyW, width, theme))
	if !st.RoELoaded || strings.TrimSpace(st.RoEError) != "" {
		roeErr := strings.TrimSpace(st.RoEError)
		if roeErr == "" {
			roeErr = "not loaded (fail-closed DENY)"
		}
		lines = append(lines, tui.KVLine("roe_error", theme.Err(roeErr), keyW, width, theme))
	}
	lines = append(lines, tui.KVLine("socket", fmt.Sprintf("%s (0600)", st.Socket), keyW, width, theme))

	eng := st.Engagement
	if eng == "" {
		eng = "-"
	}
	lines = append(lines, tui.KVLine("engagement", eng, keyW, width, theme))

	posture := st.Posture
	if posture == "" {
		posture = "-"
	}
	lines = append(lines, tui.KVLine("posture", posture, keyW, width, theme))

	var vpnVal string
	switch {
	case st.VPNOK:
		iface := st.VPNActiveIface
		if iface == "" {
			iface = "up"
		}
		vpnVal = theme.Ok(fmt.Sprintf("%s (ok)", iface))
	case st.RequireVPN:
		vpnVal = theme.Err("down (fail-closed)")
	default:
		vpnVal = theme.Muted("not required")
	}
	lines = append(lines, tui.KVLine("vpn", vpnVal, keyW, width, theme))
	lines = append(lines, tui.KVLine("kb_rules", fmt.Sprintf("%d", st.KBRuleCount), keyW, width, theme))
	lines = append(lines, tui.KVLine("burst_1m", fmt.Sprintf("%d", st.BurstRate1m), keyW, width, theme))

	pendVal := fmt.Sprintf("%d", st.PendingApprovals)
	if st.PendingApprovals > 0 {
		pendVal = theme.Warn(pendVal)
	}
	lines = append(lines, tui.KVLine("pending_approvals", pendVal, keyW, width, theme))

	judgeVal := "off"
	if st.JudgeEnabled {
		judgeVal = theme.Ok("on")
		var jDetails []string
		if st.JudgeLatencyMS > 0 {
			jDetails = append(jDetails, fmt.Sprintf("%dms", st.JudgeLatencyMS))
		}
		if st.JudgeConfidence > 0 {
			jDetails = append(jDetails, fmt.Sprintf("conf=%.2f", st.JudgeConfidence))
		}
		if len(jDetails) > 0 {
			judgeVal += " (" + strings.Join(jDetails, ", ") + ")"
		}
	}
	lines = append(lines, tui.KVLine("judge", judgeVal, keyW, width, theme))

	if st.RuntimeContainers > 0 || st.RuntimeNoiseScore > 0 || len(st.RuntimeAlerts) > 0 {
		rtVal := fmt.Sprintf("%d ctr  noise=%d", st.RuntimeContainers, st.RuntimeNoiseScore)
		if len(st.RuntimeAlerts) > 0 {
			rtVal += "  " + theme.Err(strings.Join(st.RuntimeAlerts, "; "))
		}
		lines = append(lines, tui.KVLine("runtime", rtVal, keyW, width, theme))
	}

	policy := st.CloudLLMPolicy
	if policy == "" {
		policy = "-"
	}
	lines = append(lines, tui.KVLine("cloud_llm_policy", policy, keyW, width, theme))

	roeHash := st.RoEHash
	if roeHash == "" {
		roeHash = "-"
	}
	lines = append(lines, tui.KVLine("roe_hash", roeHash, keyW, width, theme))
	lines = append(lines, tui.Rule(width, theme))

	return strings.Join(lines, "\n") + "\n"
}

func formatTelemetryTTY(containers []telemetry.ContainerMetrics, width int, theme tui.Theme) string {
	if width <= 0 {
		width = 80
	}
	if len(containers) == 0 {
		msg := "(no active managed containers)"
		if theme.Color() {
			msg = theme.Dim(msg)
		}
		return clampLine(msg, width) + "\n"
	}

	rows := make([][]string, 0, len(containers))
	for _, c := range containers {
		noiseStr := fmt.Sprintf("%d", c.RuntimeNoiseScore)
		if theme.Color() {
			switch {
			case c.RuntimeNoiseScore >= 75 || len(c.OutOfScopeIPs) > 0:
				noiseStr = theme.Err(noiseStr)
			case c.RuntimeNoiseScore >= 40:
				noiseStr = theme.Warn(noiseStr)
			default:
				noiseStr = theme.Ok(noiseStr)
			}
		}
		alerts := "-"
		if len(c.Alerts) > 0 {
			alerts = strings.Join(c.Alerts, "; ")
			if theme.Color() {
				if c.RuntimeNoiseScore >= 75 || len(c.OutOfScopeIPs) > 0 {
					alerts = theme.Err(alerts)
				} else {
					alerts = theme.Warn(alerts)
				}
			}
		}
		rows = append(rows, []string{
			dashIfEmpty(c.Container),
			fmt.Sprintf("%d", c.PID),
			fmt.Sprintf("%d", c.UniqueDestIPs60s),
			fmt.Sprintf("%d", c.UniqueDestPorts60s),
			fmt.Sprintf("%d", c.ActiveSYNSent),
			fmt.Sprintf("%d", c.SensitivePortHits60s),
			formatByteRate(c.TxBytesPerSec),
			formatByteRate(c.RxBytesPerSec),
			noiseStr,
			alerts,
		})
	}

	tbl := tui.Table{
		Columns: []tui.Column{
			{Header: "CONTAINER", Priority: tui.P0, MinWidth: 9, MaxWidth: 20},
			{Header: "PID", Priority: tui.P1, MinWidth: 3, MaxWidth: 7, RightAlign: true},
			{Header: "IPS", Priority: tui.P1, MinWidth: 3, MaxWidth: 5, RightAlign: true},
			{Header: "PORTS", Priority: tui.P1, MinWidth: 5, MaxWidth: 6, RightAlign: true},
			{Header: "SYN", Priority: tui.P1, MinWidth: 3, MaxWidth: 5, RightAlign: true},
			{Header: "SENS", Priority: tui.P2, MinWidth: 4, MaxWidth: 5, RightAlign: true},
			{Header: "TX/S", Priority: tui.P2, MinWidth: 6, MaxWidth: 10, RightAlign: true},
			{Header: "RX/S", Priority: tui.P2, MinWidth: 6, MaxWidth: 10, RightAlign: true},
			{Header: "NOISE", Priority: tui.P0, MinWidth: 5, MaxWidth: 5, RightAlign: true},
			{Header: "ALERTS", Priority: tui.P0, MinWidth: 8, MaxWidth: 48},
		},
		Rows:  rows,
		Theme: theme,
		Plain: !theme.Color(),
	}

	var out strings.Builder
	out.WriteString(tbl.Render(width))
	out.WriteByte('\n')
	for _, c := range containers {
		for _, a := range c.Alerts {
			if tui.VisibleWidth(a) <= 14 {
				continue
			}
			line := fmt.Sprintf("  alert [%s]: %s", dashIfEmpty(c.Container), a)
			if theme.Color() {
				prefix := theme.Dim(fmt.Sprintf("  alert [%s]: ", dashIfEmpty(c.Container)))
				if c.RuntimeNoiseScore >= 75 || len(c.OutOfScopeIPs) > 0 {
					line = prefix + theme.Err(a)
				} else {
					line = prefix + theme.Warn(a)
				}
			}
			out.WriteString(clampLine(line, width))
			out.WriteByte('\n')
		}
	}
	return out.String()
}

func formatApprovalDecisionTTY(rec eval.ApprovalRecord, width int, theme tui.Theme) string {
	if width <= 0 {
		width = 80
	}
	kind := "ok"
	if rec.Status == eval.ApprovalDenied {
		kind = "err"
	}
	banner := fmt.Sprintf("%s  %s",
		theme.Badge(strings.ToUpper(string(rec.Status)), kind),
		dashIfEmpty(rec.DecisionID),
	)
	if strings.TrimSpace(rec.OperatorReason) != "" {
		banner += "  " + rec.OperatorReason
	}
	return clampLine(banner, width) + "\n" + formatApprovalsTTY([]eval.ApprovalRecord{rec}, width, theme)
}

func formatApprovalsTTY(recs []eval.ApprovalRecord, width int, theme tui.Theme) string {
	if width <= 0 {
		width = 80
	}
	if len(recs) == 0 {
		msg := "(no approval requests)"
		if theme.Color() {
			msg = theme.Dim(msg)
		}
		return clampLine(msg, width) + "\n"
	}

	now := presentationNow().UTC()
	rows := make([][]string, 0, len(recs))
	for _, r := range recs {
		statusKind := "muted"
		switch r.Status {
		case eval.ApprovalPending:
			statusKind = "warn"
		case eval.ApprovalApproved:
			statusKind = "ok"
		case eval.ApprovalDenied:
			statusKind = "err"
		case eval.ApprovalConsumed:
			statusKind = "accent"
		case eval.ApprovalExpired:
			statusKind = "dim"
		}
		actor := r.Caller
		if r.AgentID != "" {
			actor = r.AgentID
		}
		ctr := dashIfEmpty(r.Container)
		if len(r.TaintIDs) > 0 {
			tag := fmt.Sprintf("taint:%d", len(r.TaintIDs))
			if theme.Color() {
				tag = theme.Warn(tag)
			}
			if ctr == "-" {
				ctr = tag
			} else {
				ctr = ctr + " " + tag
			}
		}
		cmd := r.Command
		if cmd == "" {
			cmd = r.Tool
		}
		reason := r.OperatorReason
		if reason == "" {
			reason = r.Reason
		}
		ttl := formatRelativeTTL(r.ExpiresAt, r.Status, now)
		if theme.Color() && ttl == "expired" {
			ttl = theme.Dim(ttl)
		}
		rows = append(rows, []string{
			dashIfEmpty(r.DecisionID),
			theme.Badge(strings.ToUpper(string(r.Status)), statusKind),
			dashIfEmpty(actor),
			ctr,
			dashIfEmpty(cmd),
			ttl,
			dashIfEmpty(reason),
		})
	}

	tbl := tui.Table{
		Columns: []tui.Column{
			{Header: "DECISION_ID", Priority: tui.P0, MinWidth: 20, MaxWidth: 20},
			{Header: "STATUS", Priority: tui.P0, MinWidth: 7, MaxWidth: 10},
			{Header: "ACTOR", Priority: tui.P1, MinWidth: 7, MaxWidth: 14},
			{Header: "CONTAINER", Priority: tui.P1, MinWidth: 9, MaxWidth: 18},
			{Header: "COMMAND", Priority: tui.P0, MinWidth: 10, MaxWidth: 36},
			{Header: "TTL", Priority: tui.P1, MinWidth: 8, MaxWidth: 10},
			{Header: "REASON", Priority: tui.P2, MinWidth: 12, MaxWidth: 32},
		},
		Rows:  rows,
		Theme: theme,
		Plain: !theme.Color(),
	}
	return tbl.Render(width) + "\n"
}

func formatValidateRoETTY(filePath string, r *roe.RoE, width int, theme tui.Theme) string {
	if width <= 0 {
		width = 80
	}
	header := fmt.Sprintf("%s  %s  validate-roe  %s",
		theme.Badge("PASS", "pass"),
		theme.Bold("aits-oracle"),
		filePath,
	)

	const keyW = 16
	var lines []string
	lines = append(lines, clampLine(header, width))
	lines = append(lines, tui.Rule(width, theme))
	lines = append(lines, tui.KVLine("engagement", r.EngagementName, keyW, width, theme))
	lines = append(lines, tui.KVLine("posture", string(r.Posture), keyW, width, theme))
	lines = append(lines, tui.KVLine("max_noise_score", fmt.Sprintf("%d", r.Posture.MaxNoiseScore()), keyW, width, theme))
	lines = append(lines, tui.KVLine("scope", fmt.Sprintf("%d in-scope, %d out-of-scope", len(r.InScope), len(r.OutOfScope)), keyW, width, theme))
	lines = append(lines, tui.KVLine("require_vpn", fmt.Sprintf("%t", r.RequireVPN), keyW, width, theme))
	lines = append(lines, tui.KVLine("cloud_llm_policy", string(r.CloudLLMPolicy), keyW, width, theme))
	lines = append(lines, tui.KVLine("roe_hash", r.RoEHash, keyW, width, theme))
	lines = append(lines, tui.Rule(width, theme))

	return strings.Join(lines, "\n") + "\n"
}

func formatValidateRoEFailTTY(filePath string, err error, width int, theme tui.Theme) string {
	if width <= 0 {
		width = 80
	}
	header := fmt.Sprintf("%s  %s  validate-roe  %s",
		theme.Badge("FAIL", "fail"),
		theme.Bold("aits-oracle"),
		filePath,
	)
	const keyW = 16
	lines := []string{
		clampLine(header, width),
		tui.Rule(width, theme),
		tui.KVLine("error", err.Error(), keyW, width, theme),
		tui.Rule(width, theme),
	}
	return strings.Join(lines, "\n") + "\n"
}

func formatKBSearchTTY(matches []kb.Match, width int, theme tui.Theme, plain bool) string {
	if width <= 0 {
		width = 100
	}
	rows := make([][]string, 0, len(matches))
	for _, m := range matches {
		mitre := "-"
		if len(m.MitreIDs) > 0 {
			mitre = strings.Join(m.MitreIDs, ",")
		}
		var telDet []string
		telDet = append(telDet, m.Telemetry...)
		telDet = append(telDet, m.Detections...)
		td := "-"
		if len(telDet) > 0 {
			td = strings.Join(telDet, ",")
		}
		rows = append(rows, []string{
			m.ID,
			m.Name,
			m.Tool,
			m.Severity,
			fmt.Sprintf("%d", m.NoiseScore),
			mitre,
			td,
		})
	}

	tbl := tui.Table{
		Columns: []tui.Column{
			{Header: "ID", Priority: tui.P0, MinWidth: 6, MaxWidth: 24},
			{Header: "NAME", Priority: tui.P0, MinWidth: 10, MaxWidth: 32},
			{Header: "TOOL", Priority: tui.P1, MinWidth: 6, MaxWidth: 16},
			{Header: "SEV", Priority: tui.P1, MinWidth: 4, MaxWidth: 10},
			{Header: "NOISE", Priority: tui.P0, MinWidth: 5, MaxWidth: 6, RightAlign: true},
			{Header: "MITRE", Priority: tui.P1, MinWidth: 5, MaxWidth: 16},
			{Header: "TELEMETRY/DET", Priority: tui.P2, MinWidth: 8, MaxWidth: 32},
		},
		Rows:  rows,
		Theme: theme,
		Plain: plain,
	}

	var out strings.Builder
	out.WriteString(tbl.Render(width))
	out.WriteByte('\n')

	for _, m := range matches {
		for _, alt := range m.SaferAlternatives {
			hint := fmt.Sprintf("  safer [%s]: %s", m.ID, alt)
			if theme.Color() {
				hint = theme.Dim(fmt.Sprintf("  safer [%s]: ", m.ID)) + theme.Primary(alt)
			}
			out.WriteString(clampLine(hint, width))
			out.WriteByte('\n')
		}
	}
	return out.String()
}

func defaultAuditLogPath() string {
	if p := strings.TrimSpace(os.Getenv("AITS_OPSEC_AUDIT_LOG")); p != "" {
		return p
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ".aits/opsec-audit.ndjson"
	}
	return filepath.Join(home, ".aits", "opsec-audit.ndjson")
}

const auditTailBytes int64 = 256 * 1024

type auditEntryMeta struct {
	Container string
	Tool      string
}

type oracleTUIState struct {
	sockPath      string
	auditLog      string
	status        *server.StatusResponse
	statusErr     error
	receipts      []eval.DecisionReceipt
	receiptMeta   map[string]auditEntryMeta
	totalReceipts int
	approvals     []eval.ApprovalRecord
	approvalsByID map[string]eval.ApprovalRecord
	approvalsView bool

	cursor        int
	offset        int
	showDetail    bool
	verdictFilter string
	filtering     bool
	filter        string
	filterBuf     []rune
	statusMsg     string

	hasStat     bool
	lastSize    int64
	lastModTime time.Time

	statusFn         func() (*server.StatusResponse, error)
	approvalsFn      func() ([]eval.ApprovalRecord, error)
	setConfigFn      func(server.ConfigRequest) (*server.StatusResponse, error)
	setHaltFn        func(halted bool, reason string) (*server.StatusResponse, error)
	decideApprovalFn func(decisionID, decision, reason string) (eval.ApprovalRecord, error)
}

func (s *oracleTUIState) readRecentReceiptsTail(maxCount int) bool {
	if strings.TrimSpace(s.auditLog) == "" {
		s.hasStat = false
		s.lastSize = 0
		s.lastModTime = time.Time{}
		s.receipts = nil
		s.receiptMeta = nil
		s.totalReceipts = 0
		return false
	}

	fi, err := os.Stat(s.auditLog)
	if err != nil {
		s.hasStat = false
		s.lastSize = 0
		s.lastModTime = time.Time{}
		s.receipts = nil
		s.receiptMeta = nil
		s.totalReceipts = 0
		return false
	}

	if s.hasStat && fi.Size() == s.lastSize && fi.ModTime().Equal(s.lastModTime) {
		return false
	}

	f, err := os.Open(s.auditLog)
	if err != nil {
		return false
	}
	defer f.Close()

	var startOffset int64
	if fi.Size() > auditTailBytes {
		startOffset = fi.Size() - auditTailBytes
		if _, err := f.Seek(startOffset, io.SeekStart); err != nil {
			return false
		}
	}

	var all []eval.DecisionReceipt
	meta := make(map[string]auditEntryMeta)
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	firstLine := true
	for sc.Scan() {
		if startOffset > 0 && firstLine {
			firstLine = false
			continue
		}
		firstLine = false
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var entry struct {
			eval.DecisionReceipt
			Container string `json:"container,omitempty"`
			Tool      string `json:"tool,omitempty"`
		}
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			continue
		}
		if entry.DecisionID == "" && entry.Verdict == "" {
			continue
		}
		all = append(all, entry.DecisionReceipt)
		if entry.DecisionID != "" && (entry.Container != "" || entry.Tool != "") {
			meta[entry.DecisionID] = auditEntryMeta{
				Container: entry.Container,
				Tool:      entry.Tool,
			}
		}
	}

	total := len(all)
	if maxCount > 0 && len(all) > maxCount {
		all = all[len(all)-maxCount:]
	}

	s.hasStat = true
	s.lastSize = fi.Size()
	s.lastModTime = fi.ModTime()
	s.receipts = all
	s.receiptMeta = meta
	s.totalReceipts = total
	return true
}

func (s *oracleTUIState) setApprovals(recs []eval.ApprovalRecord) {
	s.approvals = recs
	if len(recs) == 0 {
		s.approvalsByID = nil
		return
	}
	byID := make(map[string]eval.ApprovalRecord, len(recs))
	for _, r := range recs {
		if r.DecisionID != "" {
			byID[r.DecisionID] = r
		}
	}
	s.approvalsByID = byID
}

func (s *oracleTUIState) lookupApproval(decisionID string) (eval.ApprovalRecord, bool) {
	if decisionID == "" {
		return eval.ApprovalRecord{}, false
	}
	if s.approvalsByID != nil {
		if rec, ok := s.approvalsByID[decisionID]; ok {
			return rec, true
		}
	}
	for _, r := range s.approvals {
		if r.DecisionID == decisionID {
			return r, true
		}
	}
	return eval.ApprovalRecord{}, false
}

func (s *oracleTUIState) refresh() {
	prevFiltered := len(s.filteredReceipts())
	wasAtBottom := !s.approvalsView && (prevFiltered == 0 || s.cursor >= prevFiltered-1)

	s.readRecentReceiptsTail(0)
	if s.statusFn != nil {
		s.status, s.statusErr = s.statusFn()
	}
	if s.approvalsFn != nil {
		if recs, err := s.approvalsFn(); err == nil {
			s.setApprovals(recs)
		}
	}
	if wasAtBottom {
		if n := len(s.filteredReceipts()); n > 0 {
			s.cursor = n - 1
		}
	}
}

func (s *oracleTUIState) activeTextFilter() string {
	if s.filtering {
		return string(s.filterBuf)
	}
	return s.filter
}

func (s *oracleTUIState) filteredApprovals() []eval.ApprovalRecord {
	q := strings.ToLower(strings.TrimSpace(s.activeTextFilter()))
	out := make([]eval.ApprovalRecord, 0, len(s.approvals))
	for _, r := range s.approvals {
		if r.Status != eval.ApprovalPending {
			continue
		}
		if q != "" {
			hay := strings.ToLower(r.DecisionID + " " + r.Caller + " " + r.AgentID + " " + r.Container + " " + r.Command + " " + r.Tool + " " + r.Reason)
			if !strings.Contains(hay, q) {
				continue
			}
		}
		out = append(out, r)
	}
	return out
}

func (s *oracleTUIState) filteredReceipts() []eval.DecisionReceipt {
	q := strings.ToLower(strings.TrimSpace(s.activeTextFilter()))
	vf := strings.ToUpper(strings.TrimSpace(s.verdictFilter))
	if q == "" && vf == "" {
		return s.receipts
	}
	out := make([]eval.DecisionReceipt, 0, len(s.receipts))
	for _, r := range s.receipts {
		if vf != "" && strings.ToUpper(string(r.Verdict)) != vf {
			continue
		}
		if q != "" {
			hay := strings.ToLower(r.DecisionID + " " + r.Caller + " " + string(r.Verdict) + " " + strings.Join(r.MitreIDs, ","))
			if app, ok := s.lookupApproval(r.DecisionID); ok {
				hay += " " + strings.ToLower(app.Command+" "+app.Container+" "+app.Reason)
			}
			if !strings.Contains(hay, q) {
				continue
			}
		}
		out = append(out, r)
	}
	return out
}

func (s *oracleTUIState) activeListLen() int {
	if s.approvalsView {
		return len(s.filteredApprovals())
	}
	return len(s.filteredReceipts())
}

func (s *oracleTUIState) baseOverhead() int {
	// 2 header lines + 1 header rule + 1 table header + 1 bottom rule + 1 footer = 6
	overhead := 6
	if s.filtering {
		overhead++
	}
	return overhead
}

func (s *oracleTUIState) pageSize(maxRows int) int {
	if maxRows <= 0 {
		maxRows = 12
	}
	overhead := s.baseOverhead()
	avail := maxRows - overhead
	if avail < 1 {
		return 1
	}
	if s.showDetail && s.activeListLen() > 0 {
		detailWant := 10 // 1 rule + 9 KV lines
		if avail >= 3 {
			maxDetail := avail - 1
			if detailWant > maxDetail {
				detailWant = maxDetail
			}
			avail -= detailWant
		}
	}
	if avail < 1 {
		avail = 1
	}
	return avail
}

func (s *oracleTUIState) clampViewport(total, page int) {
	if total <= 0 {
		s.cursor = 0
		s.offset = 0
		return
	}
	if page < 1 {
		page = 1
	}
	if s.cursor < 0 {
		s.cursor = 0
	}
	if s.cursor >= total {
		s.cursor = total - 1
	}
	if s.cursor < s.offset {
		s.offset = s.cursor
	}
	if s.cursor >= s.offset+page {
		s.offset = s.cursor - page + 1
	}
	if s.offset < 0 {
		s.offset = 0
	}
	if maxOff := total - page; maxOff >= 0 && s.offset > maxOff {
		s.offset = maxOff
	}
}

func cycleVerdictFilter(cur string) string {
	switch strings.ToUpper(strings.TrimSpace(cur)) {
	case "":
		return string(eval.VerdictDeny)
	case string(eval.VerdictDeny):
		return string(eval.VerdictAsk)
	case string(eval.VerdictAsk):
		return string(eval.VerdictAllow)
	default:
		return ""
	}
}

func (s *oracleTUIState) toggleConfig(label string, cur bool, req server.ConfigRequest, extract func(*server.StatusResponse) bool) {
	if s.setConfigFn == nil {
		s.statusMsg = "daemon config unavailable"
		return
	}
	next := !cur
	st, err := s.setConfigFn(req)
	if err != nil {
		s.statusMsg = fmt.Sprintf("%s toggle failed: %v", label, err)
		return
	}
	if st != nil {
		s.status = st
		s.statusErr = nil
		next = extract(st)
	}
	if next {
		s.statusMsg = label + ":on"
	} else {
		s.statusMsg = label + ":off"
	}
}

// handleKey applies a key press to state and returns true if the TUI should exit.
func (s *oracleTUIState) handleKey(k tui.Key, maxRows int) bool {
	if k.Kind == tui.KeyCtrlC {
		return true
	}

	if s.filtering {
		switch k.Kind {
		case tui.KeyEnter:
			s.filter = strings.TrimSpace(string(s.filterBuf))
			s.filtering = false
			s.cursor = 0
			s.offset = 0
			return false
		case tui.KeyEsc:
			s.filtering = false
			s.filter = ""
			s.filterBuf = nil
			s.cursor = 0
			s.offset = 0
			return false
		case tui.KeyBackspace:
			if len(s.filterBuf) > 0 {
				s.filterBuf = s.filterBuf[:len(s.filterBuf)-1]
				s.cursor = 0
				s.offset = 0
			}
			return false
		case tui.KeyCtrlU:
			s.filterBuf = nil
			s.cursor = 0
			s.offset = 0
			return false
		case tui.KeyRune:
			s.filterBuf = append(s.filterBuf, k.Rune)
			s.cursor = 0
			s.offset = 0
			return false
		}
	}

	n := s.activeListLen()
	page := s.pageSize(maxRows)

	switch k.Kind {
	case tui.KeyEsc:
		if s.filter != "" {
			s.filter = ""
			s.filterBuf = nil
			s.cursor = 0
			s.offset = 0
			return false
		}
		if s.showDetail {
			s.showDetail = false
			return false
		}
		if s.approvalsView {
			s.approvalsView = false
			s.cursor = 0
			s.offset = 0
			s.statusMsg = "view:receipts"
			return false
		}
		return true
	case tui.KeyUp:
		if s.cursor > 0 {
			s.cursor--
		}
	case tui.KeyDown:
		if s.cursor+1 < n {
			s.cursor++
		}
	case tui.KeyPageUp:
		s.cursor -= page
		if s.cursor < 0 {
			s.cursor = 0
		}
	case tui.KeyPageDown:
		if n > 0 {
			s.cursor += page
			if s.cursor >= n {
				s.cursor = n - 1
			}
		}
	case tui.KeyHome:
		s.cursor = 0
	case tui.KeyEnd:
		if n > 0 {
			s.cursor = n - 1
		}
	case tui.KeyEnter:
		if n > 0 || s.showDetail {
			s.showDetail = !s.showDetail
		}
	case tui.KeyRune:
		switch k.Rune {
		case 'q', 'Q':
			return true
		case 'k':
			if s.cursor > 0 {
				s.cursor--
			}
		case 'j':
			if s.cursor+1 < n {
				s.cursor++
			}
		case 'i', 'I':
			if n > 0 || s.showDetail {
				s.showDetail = !s.showDetail
			}
		case 'p', 'P':
			s.approvalsView = !s.approvalsView
			s.cursor = 0
			s.offset = 0
			if s.approvalsView {
				s.statusMsg = "view:pending"
			} else {
				s.statusMsg = "view:receipts"
			}
		case '/':
			s.filtering = true
			s.filterBuf = []rune(s.filter)
		case 'f', 'F':
			if !s.approvalsView {
				s.verdictFilter = cycleVerdictFilter(s.verdictFilter)
				s.cursor = 0
				s.offset = 0
			}
		case 'o', 'O':
			cur := s.status != nil && s.status.OracleEnabled
			next := !cur
			s.toggleConfig("oracle", cur, server.ConfigRequest{OracleEnabled: &next}, func(st *server.StatusResponse) bool { return st.OracleEnabled })
		case 't', 'T':
			cur := s.status != nil && s.status.JudgeEnabled
			next := !cur
			s.toggleConfig("judge", cur, server.ConfigRequest{JudgeEnabled: &next}, func(st *server.StatusResponse) bool { return st.JudgeEnabled })
		case 'h', 'H':
			if s.setHaltFn == nil {
				s.statusMsg = "daemon halt unavailable"
				break
			}
			curHalted := s.status != nil && s.status.Halted
			nextHalted := !curHalted
			st, err := s.setHaltFn(nextHalted, "tui toggle")
			if err != nil {
				s.statusMsg = fmt.Sprintf("halt toggle failed: %v", err)
				break
			}
			if st != nil {
				s.status = st
				s.statusErr = nil
				nextHalted = st.Halted
			}
			if nextHalted {
				s.statusMsg = "halt:on"
			} else {
				s.statusMsg = "halt:off"
			}
		case 'a', 'A':
			s.decideSelected("approve")
		case 'x', 'X':
			s.decideSelected("deny")
		case 'r', 'R':
			s.hasStat = false
			s.refresh()
			s.statusMsg = "refreshed"
		}
	}

	s.clampViewport(s.activeListLen(), s.pageSize(maxRows))
	return false
}

func (s *oracleTUIState) decideSelected(decision string) {
	var decisionID string
	if s.approvalsView {
		pending := s.filteredApprovals()
		if len(pending) == 0 || s.cursor < 0 || s.cursor >= len(pending) {
			s.statusMsg = "no pending approval selected"
			return
		}
		decisionID = pending[s.cursor].DecisionID
	} else {
		filtered := s.filteredReceipts()
		if len(filtered) == 0 || s.cursor < 0 || s.cursor >= len(filtered) {
			s.statusMsg = "no receipt selected"
			return
		}
		decisionID = filtered[s.cursor].DecisionID
	}
	if s.decideApprovalFn == nil {
		s.statusMsg = "daemon approvals unavailable"
		return
	}
	rec, err := s.decideApprovalFn(decisionID, decision, "tui")
	if err != nil {
		s.statusMsg = fmt.Sprintf("%s failed: %v", decision, err)
		return
	}
	s.statusMsg = fmt.Sprintf("%s:%s", rec.DecisionID, rec.Status)
	if strings.TrimSpace(s.auditLog) != "" {
		s.readRecentReceiptsTail(0)
	}
	if s.statusFn != nil {
		s.status, s.statusErr = s.statusFn()
	}
	if s.approvalsFn != nil {
		if recs, err := s.approvalsFn(); err == nil {
			s.setApprovals(recs)
		}
	}
}

func shortTimestamp(ts string) string {
	ts = strings.TrimSpace(ts)
	if ts == "" {
		return "-"
	}
	if t, err := time.Parse(time.RFC3339Nano, ts); err == nil {
		return t.UTC().Format("15:04:05Z")
	}
	if t, err := time.Parse(time.RFC3339, ts); err == nil {
		return t.UTC().Format("15:04:05Z")
	}
	if len(ts) > 12 {
		return ts[:12]
	}
	return ts
}

func dashIfEmpty(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

func (s *oracleTUIState) render(width, maxRows int, theme tui.Theme) []string {
	if width <= 0 {
		width = 80
	}
	if maxRows <= 0 {
		maxRows = 12
	}

	posture := "offline"
	oracle := "off"
	vpn := "-"
	kbCount := "0"
	judge := "off"
	burst := "0/m"
	thresh := 0
	if s.statusErr == nil && s.status != nil {
		if s.status.Posture != "" {
			posture = s.status.Posture
			thresh = roe.Posture(s.status.Posture).MaxNoiseScore()
		} else {
			posture = "none"
		}
		if s.status.OracleEnabled {
			oracle = "on"
		}
		if s.status.VPNOK {
			vpn = s.status.VPNActiveIface
			if vpn == "" {
				vpn = "up"
			}
		} else if s.status.RequireVPN {
			vpn = "down"
		} else {
			vpn = "none"
		}
		kbCount = fmt.Sprintf("%d", s.status.KBRuleCount)
		if s.status.JudgeEnabled {
			judge = "on"
		}
		burst = fmt.Sprintf("%d/m", s.status.BurstRate1m)
	}

	lastNoise := 0
	if len(s.receipts) > 0 {
		lastNoise = s.receipts[len(s.receipts)-1].NoiseScore
	}
	rtStrip := ""
	if s.statusErr == nil && s.status != nil {
		if s.status.RuntimeNoiseScore > lastNoise {
			lastNoise = s.status.RuntimeNoiseScore
		}
		if s.status.RuntimeContainers > 0 || s.status.RuntimeNoiseScore > 0 || len(s.status.RuntimeAlerts) > 0 {
			rtStrip = fmt.Sprintf("  rt:%dctr/%d", s.status.RuntimeContainers, s.status.RuntimeNoiseScore)
			if len(s.status.RuntimeAlerts) > 0 {
				alertTag := fmt.Sprintf(" !%d", len(s.status.RuntimeAlerts))
				if theme.Color() {
					alertTag = " " + theme.Err(fmt.Sprintf("!%d", len(s.status.RuntimeAlerts)))
				}
				rtStrip += alertTag
			}
		}
	}
	meter := tui.NoiseMeter(lastNoise, thresh, 10, theme)

	var badges []string
	if s.statusErr == nil && s.status != nil && s.status.Halted {
		badges = append(badges, theme.Badge("HALTED", "err"))
	}
	if s.approvalsView {
		badges = append(badges, theme.Badge("[PENDING]", "warn"))
	} else if s.verdictFilter != "" {
		badges = append(badges, theme.Badge("["+s.verdictFilter+"]", s.verdictFilter))
	}
	pendingCount := 0
	if s.statusErr == nil && s.status != nil {
		pendingCount = s.status.PendingApprovals
	}
	if pendingCount == 0 {
		for _, a := range s.approvals {
			if a.Status == eval.ApprovalPending {
				pendingCount++
			}
		}
	}
	if pendingCount > 0 {
		pendTag := fmt.Sprintf("pending:%d", pendingCount)
		if theme.Color() {
			pendTag = theme.Warn(pendTag)
		}
		badges = append(badges, pendTag)
	}
	if activeF := strings.TrimSpace(s.activeTextFilter()); activeF != "" {
		badge := fmt.Sprintf("filter:%q", activeF)
		if theme.Color() {
			badge = theme.Accent(badge)
		}
		badges = append(badges, badge)
	}

	topHeader := fmt.Sprintf("%s  noise %s", theme.Accent("aits-oracle tui"), meter)
	if len(badges) > 0 {
		topHeader += "  " + strings.Join(badges, " ")
	}
	statusLine := fmt.Sprintf("oracle:%s  roe:%s  vpn:%s  kb:%s  judge:%s  burst:%s%s  uds:%s (0600)",
		oracle,
		posture,
		vpn,
		kbCount,
		judge,
		burst,
		rtStrip,
		shortenHomePath(s.sockPath),
	)

	lines := []string{
		clampLine(topHeader, width),
		clampLine(statusLine, width),
		tui.Rule(width, theme),
	}

	if s.filtering {
		fLine := fmt.Sprintf("filter> %s_", string(s.filterBuf))
		if theme.Color() {
			fLine = theme.Accent("filter> ") + theme.Primary(string(s.filterBuf)+"_")
		}
		lines = append(lines, clampLine(fLine, width))
	}

	now := presentationNow().UTC()
	avail := maxRows - s.baseOverhead()
	if avail < 1 {
		avail = 1
	}

	var detailLines []string
	var startIdx, endIdx, listTotal int
	if s.approvalsView {
		pending := s.filteredApprovals()
		listTotal = len(pending)
		if s.showDetail && listTotal > 0 {
			s.clampViewport(listTotal, 1)
			sel := pending[s.cursor]
			detailLines = buildApprovalDetailLines(sel, width, now, theme)
		}
	} else {
		filtered := s.filteredReceipts()
		listTotal = len(filtered)
		if s.showDetail && listTotal > 0 {
			s.clampViewport(listTotal, 1)
			sel := filtered[s.cursor]
			app, hasApp := s.lookupApproval(sel.DecisionID)
			meta := s.receiptMeta[sel.DecisionID]
			detailLines = buildReceiptDetailLines(sel, meta, app, hasApp, width, now, theme)
		}
	}

	// Clamp detail height to available rows so InlineRegion never overflows maxRows.
	if len(detailLines) > 0 {
		maxDetail := avail - 1
		if maxDetail < 2 {
			detailLines = nil
		} else if len(detailLines) > maxDetail {
			detailLines = detailLines[:maxDetail]
		}
	}
	page := avail - len(detailLines)
	if page < 1 {
		page = 1
	}
	s.clampViewport(listTotal, page)

	tblWidth := width - 2
	if tblWidth < 1 {
		tblWidth = 1
	}

	if s.approvalsView {
		pending := s.filteredApprovals()
		if len(pending) == 0 {
			msg := "  (no pending approvals)"
			if theme.Color() {
				msg = theme.Dim(msg)
			}
			lines = append(lines, clampLine(msg, width))
		} else {
			end := s.offset + page
			if end > len(pending) {
				end = len(pending)
			}
			display := pending[s.offset:end]
			startIdx = s.offset + 1
			endIdx = end

			rows := make([][]string, 0, len(display))
			for _, r := range display {
				actor := r.Caller
				if r.AgentID != "" {
					actor = r.AgentID
				}
				cmd := r.Command
				if cmd == "" {
					cmd = r.Tool
				}
				if len(r.TaintIDs) > 0 {
					cmd = fmt.Sprintf("[taint:%d] %s", len(r.TaintIDs), cmd)
				}
				rows = append(rows, []string{
					dashIfEmpty(r.DecisionID),
					dashIfEmpty(actor),
					dashIfEmpty(r.Container),
					dashIfEmpty(cmd),
					formatRelativeTTL(r.ExpiresAt, r.Status, now),
					dashIfEmpty(r.Reason),
				})
			}
			tbl := tui.Table{
				Columns: []tui.Column{
					{Header: "DECISION_ID", Priority: tui.P0, MinWidth: 16, MaxWidth: 20},
					{Header: "ACTOR", Priority: tui.P1, MinWidth: 5, MaxWidth: 12},
					{Header: "CONTAINER", Priority: tui.P1, MinWidth: 6, MaxWidth: 14},
					{Header: "COMMAND", Priority: tui.P0, MinWidth: 12, MaxWidth: 56},
					{Header: "TTL", Priority: tui.P0, MinWidth: 6, MaxWidth: 10},
					{Header: "REASON", Priority: tui.P2, MinWidth: 8, MaxWidth: 28},
				},
				Rows:  rows,
				Theme: theme,
				Plain: true,
			}
			tblLines := tbl.RenderLines(tblWidth)
			for i, tl := range tblLines {
				selected := i > 0 && s.offset+(i-1) == s.cursor
				lines = append(lines, formatSelectableRow(tl, selected, width, theme))
			}
		}
	} else {
		filtered := s.filteredReceipts()
		var display []eval.DecisionReceipt
		if len(filtered) > 0 {
			end := s.offset + page
			if end > len(filtered) {
				end = len(filtered)
			}
			display = filtered[s.offset:end]
			startIdx = s.offset + 1
			endIdx = end
		}

		if len(display) == 0 {
			msg := "  (no decision receipts in audit log)"
			if len(s.receipts) > 0 {
				msg = "  (no receipts match current filter)"
			}
			if theme.Color() {
				msg = theme.Dim(msg)
			}
			lines = append(lines, clampLine(msg, width))
		} else {
			rows := make([][]string, 0, len(display))
			for _, r := range display {
				verdict := theme.Badge(string(r.Verdict), string(r.Verdict))
				info := "-"
				if app, ok := s.lookupApproval(r.DecisionID); ok {
					cmd := app.Command
					if cmd == "" {
						cmd = app.Tool
					}
					info = fmt.Sprintf("[%s %s] %s", app.Status, formatRelativeTTL(app.ExpiresAt, app.Status, now), cmd)
				} else if len(r.MitreIDs) > 0 {
					info = strings.Join(r.MitreIDs, ",")
				}
				rows = append(rows, []string{
					shortTimestamp(r.Timestamp),
					verdict,
					fmt.Sprintf("%d", r.NoiseScore),
					r.Caller,
					r.DecisionID,
					info,
				})
			}
			tbl := tui.Table{
				Columns: []tui.Column{
					{Header: "TIME", Priority: tui.P0, MinWidth: 8, MaxWidth: 10},
					{Header: "VERDICT", Priority: tui.P0, MinWidth: 5, MaxWidth: 7},
					{Header: "NOISE", Priority: tui.P0, MinWidth: 3, MaxWidth: 5, RightAlign: true},
					{Header: "CALLER", Priority: tui.P1, MinWidth: 4, MaxWidth: 12},
					{Header: "DECISION_ID", Priority: tui.P0, MinWidth: 8, MaxWidth: 20},
					{Header: "MITRE/DETAIL", Priority: tui.P2, MinWidth: 5, MaxWidth: 32},
				},
				Rows:  rows,
				Theme: theme,
				Plain: true,
			}
			tblLines := tbl.RenderLines(tblWidth)
			for i, tl := range tblLines {
				selected := i > 0 && s.offset+(i-1) == s.cursor
				lines = append(lines, formatSelectableRow(tl, selected, width, theme))
			}
		}
	}

	if len(detailLines) > 0 {
		lines = append(lines, detailLines...)
	}

	lines = append(lines, tui.Rule(width, theme))
	countStr := fmt.Sprintf("[%d-%d/%d]  receipts:%d", startIdx, endIdx, listTotal, s.totalReceipts)
	if s.approvalsView {
		countStr = fmt.Sprintf("[%d-%d/%d]  pending:%d", startIdx, endIdx, listTotal, pendingCount)
	}
	hints := "[↑/↓ Enter:info p:pending /:filter f:verdict a/x:approve/deny o:oracle t:judge h:halt/resume r q]"
	if width < 95 {
		hints = "[↑/↓ Enter p:pend / f a/x o t h r q]"
	}
	if s.filtering {
		hints = "[type:filter Enter:apply Esc:clear]"
	}
	footer := countStr
	if s.statusMsg != "" {
		footer += "  " + s.statusMsg
	}
	if theme.Color() {
		footer += "  " + theme.Dim(hints)
	} else {
		footer += "  " + hints
	}
	lines = append(lines, clampLine(footer, width))
	return lines
}

func formatSelectableRow(tl string, selected bool, width int, theme tui.Theme) string {
	prefix := "  "
	if selected {
		prefix = "› "
		if theme.Color() {
			row := clampLine(prefix+tl, width)
			if pad := width - tui.VisibleWidth(row); pad > 0 {
				row += strings.Repeat(" ", pad)
			}
			return theme.Surface(row)
		}
	}
	return clampLine(prefix+tl, width)
}

func buildReceiptDetailLines(sel eval.DecisionReceipt, meta auditEntryMeta, app eval.ApprovalRecord, hasApp bool, width int, now time.Time, theme tui.Theme) []string {
	const keyW = 13
	mitre := "-"
	if len(sel.MitreIDs) > 0 {
		mitre = strings.Join(sel.MitreIDs, ", ")
	}
	lines := []string{
		tui.Rule(width, theme),
		tui.KVLine("decision_id", dashIfEmpty(sel.DecisionID), keyW, width, theme),
		tui.KVLine("verdict", dashIfEmpty(string(sel.Verdict)), keyW, width, theme),
	}
	if hasApp {
		cmd := app.Command
		if cmd == "" {
			cmd = app.Tool
		}
		lines = append(lines,
			tui.KVLine("command", dashIfEmpty(cmd), keyW, width, theme),
			tui.KVLine("approval", fmt.Sprintf("%s (%s)", app.Status, formatRelativeTTL(app.ExpiresAt, app.Status, now)), keyW, width, theme),
			tui.KVLine("reason", dashIfEmpty(app.Reason), keyW, width, theme),
		)
		if len(app.TaintIDs) > 0 {
			lines = append(lines, tui.KVLine("taint_ids", strings.Join(app.TaintIDs, ", "), keyW, width, theme))
		}
	}
	ctr := meta.Container
	if ctr == "" && hasApp {
		ctr = app.Container
	}
	if ctr != "" {
		lines = append(lines, tui.KVLine("container", ctr, keyW, width, theme))
	}
	tool := meta.Tool
	if tool == "" && hasApp {
		tool = app.Tool
	}
	if tool != "" {
		lines = append(lines, tui.KVLine("tool", tool, keyW, width, theme))
	}
	lines = append(lines,
		tui.KVLine("noise_score", fmt.Sprintf("%d", sel.NoiseScore), keyW, width, theme),
		tui.KVLine("caller", dashIfEmpty(sel.Caller), keyW, width, theme),
		tui.KVLine("timestamp", dashIfEmpty(sel.Timestamp), keyW, width, theme),
		tui.KVLine("mitre_ids", mitre, keyW, width, theme),
		tui.KVLine("roe_hash", dashIfEmpty(sel.RoEHash), keyW, width, theme),
		tui.KVLine("context_hash", dashIfEmpty(sel.ContextHash), keyW, width, theme),
		tui.KVLine("receipt_hash", dashIfEmpty(sel.ReceiptHash), keyW, width, theme),
	)
	return lines
}

func buildApprovalDetailLines(sel eval.ApprovalRecord, width int, now time.Time, theme tui.Theme) []string {
	const keyW = 13
	cmd := sel.Command
	if cmd == "" {
		cmd = sel.Tool
	}
	actor := sel.Caller
	if sel.AgentID != "" {
		actor = sel.AgentID
	}
	taint := "-"
	if len(sel.TaintIDs) > 0 {
		taint = strings.Join(sel.TaintIDs, ", ")
	}
	return []string{
		tui.Rule(width, theme),
		tui.KVLine("decision_id", dashIfEmpty(sel.DecisionID), keyW, width, theme),
		tui.KVLine("status", fmt.Sprintf("%s (%s)", sel.Status, formatRelativeTTL(sel.ExpiresAt, sel.Status, now)), keyW, width, theme),
		tui.KVLine("command", dashIfEmpty(cmd), keyW, width, theme),
		tui.KVLine("reason", dashIfEmpty(sel.Reason), keyW, width, theme),
		tui.KVLine("actor", dashIfEmpty(actor), keyW, width, theme),
		tui.KVLine("container", dashIfEmpty(sel.Container), keyW, width, theme),
		tui.KVLine("taint_ids", taint, keyW, width, theme),
	}
}

func renderOracleTUILines(st *server.StatusResponse, stErr error, receipts []eval.DecisionReceipt, sockPath string, totalReceipts int, width, maxRows int, theme tui.Theme) []string {
	s := oracleTUIState{
		sockPath:      sockPath,
		status:        st,
		statusErr:     stErr,
		receipts:      receipts,
		totalReceipts: totalReceipts,
	}
	return s.render(width, maxRows, theme)
}

func cmdTUI(args []string) int {
	fs := flag.NewFlagSet("tui", flag.ContinueOnError)
	sock := fs.String("socket", server.DefaultSocketPath(), "Unix domain socket path")
	auditLog := fs.String("audit-log", defaultAuditLogPath(), "Audit log NDJSON path")
	if err := fs.Parse(args); err != nil {
		return 1
	}

	client := server.NewClient(*sock, 2*time.Second)

	// Non-TTY degrades cleanly to status snapshot (or offline Concept A snapshot if daemon is stopped).
	if !tui.IsTTY(os.Stdout) {
		st, err := client.Status(context.Background())
		if err != nil {
			cols, _ := termSize()
			s := oracleTUIState{sockPath: *sock, auditLog: *auditLog}
			s.readRecentReceiptsTail(8)
			lines := renderOracleTUILines(nil, err, s.receipts, *sock, s.totalReceipts, cols, 12, tui.PlainTheme())
			for _, line := range lines {
				fmt.Fprintln(os.Stdout, line)
			}
			return 0
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(st)
		return 0
	}

	theme := tui.DetectTheme(os.Stdout)
	reg := tui.NewInlineRegion(os.Stdout, theme, true)
	defer reg.Clear()

	if tui.IsTTY(os.Stdin) {
		restore, err := tui.MakeRaw(os.Stdin.Fd())
		if err == nil {
			defer restore()
		}
	}

	resizeCh, stopResize := tui.WatchResize()
	defer stopResize()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	keyCh := make(chan tui.Key, 8)
	go func() {
		for {
			k, err := tui.ReadKey(os.Stdin)
			if err != nil {
				close(keyCh)
				return
			}
			keyCh <- k
		}
	}()

	state := oracleTUIState{
		sockPath: *sock,
		auditLog: *auditLog,
		statusFn: func() (*server.StatusResponse, error) {
			return client.Status(context.Background())
		},
		approvalsFn: func() ([]eval.ApprovalRecord, error) {
			return client.ListApprovals(context.Background(), "all")
		},
		setConfigFn: func(req server.ConfigRequest) (*server.StatusResponse, error) {
			return client.SetConfig(context.Background(), req)
		},
		setHaltFn: func(halted bool, reason string) (*server.StatusResponse, error) {
			return client.SetHalt(context.Background(), halted, reason)
		},
		decideApprovalFn: func(decisionID, decision, reason string) (eval.ApprovalRecord, error) {
			return client.DecideApproval(context.Background(), decisionID, decision, reason)
		},
	}

	redraw := func() {
		cols, rows := termSize()
		lines := state.render(cols, rows, theme)
		reg.Render(lines, cols)
	}
	refreshAndDraw := func() {
		state.refresh()
		redraw()
	}

	state.refresh()
	if len(state.receipts) > 0 {
		state.cursor = len(state.receipts) - 1
	}
	redraw()

	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-sigCh:
			return 0
		case <-resizeCh:
			redraw()
		case <-ticker.C:
			refreshAndDraw()
		case k, ok := <-keyCh:
			if !ok {
				return 0
			}
			_, rows := termSize()
			if state.handleKey(k, rows) {
				return 0
			}
			redraw()
		}
	}
}
