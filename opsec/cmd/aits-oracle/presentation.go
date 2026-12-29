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
	meter := tui.NoiseMeter(resp.NoiseScore, resp.Threshold, 10, theme)

	topLine := fmt.Sprintf("%s  %s  posture=%s  noise %s  roe=%s  id=%s",
		badge,
		theme.Bold("aits-oracle"),
		posture,
		meter,
		shortHash(resp.RoEHash),
		decID,
	)

	var lines []string
	lines = append(lines, clampLine(topLine, width))
	lines = append(lines, tui.Rule(width, theme))

	const keyW = 10
	reason := strings.TrimSpace(resp.Reason)
	if reason == "" {
		reason = "-"
	}
	lines = append(lines, tui.KVLine("reason", reason, keyW, width, theme))

	if len(resp.MitreIDs) > 0 {
		lines = append(lines, tui.KVLine("mitre", strings.Join(resp.MitreIDs, ", "), keyW, width, theme))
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
		if theme.Color() {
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
	if statusLabel == "" {
		statusLabel = "OK"
	}
	header := fmt.Sprintf("%s  %s  v%s",
		theme.Badge(statusLabel, statusLabel),
		theme.Bold("aits-oracle"),
		st.Version,
	)

	const keyW = 16
	var lines []string
	lines = append(lines, clampLine(header, width))
	lines = append(lines, tui.Rule(width, theme))

	lines = append(lines, tui.KVLine("status", st.Status, keyW, width, theme))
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

	judgeVal := "off"
	if st.JudgeEnabled {
		judgeVal = theme.Ok("on")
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
		alerts := "-"
		if len(c.Alerts) > 0 {
			alerts = strings.Join(c.Alerts, "; ")
		}
		rows = append(rows, []string{
			dashIfEmpty(c.Container),
			fmt.Sprintf("%d", c.PID),
			fmt.Sprintf("%d", c.UniqueDestIPs60s),
			fmt.Sprintf("%d", c.UniqueDestPorts60s),
			fmt.Sprintf("%d", c.ActiveSYNSent),
			fmt.Sprintf("%d", c.SensitivePortHits60s),
			fmt.Sprintf("%d", c.TxBytesPerSec),
			fmt.Sprintf("%d", c.RxBytesPerSec),
			fmt.Sprintf("%d", c.RuntimeNoiseScore),
			alerts,
		})
	}

	tbl := tui.Table{
		Columns: []tui.Column{
			{Header: "CONTAINER", Priority: tui.P0, MinWidth: 9, MaxWidth: 20},
			{Header: "PID", Priority: tui.P1, MinWidth: 3, MaxWidth: 7, RightAlign: true},
			{Header: "IPS", Priority: tui.P1, MinWidth: 3, MaxWidth: 6, RightAlign: true},
			{Header: "PORTS", Priority: tui.P1, MinWidth: 5, MaxWidth: 6, RightAlign: true},
			{Header: "SYN", Priority: tui.P1, MinWidth: 3, MaxWidth: 6, RightAlign: true},
			{Header: "SENS", Priority: tui.P2, MinWidth: 4, MaxWidth: 6, RightAlign: true},
			{Header: "TX/S", Priority: tui.P2, MinWidth: 4, MaxWidth: 10, RightAlign: true},
			{Header: "RX/S", Priority: tui.P2, MinWidth: 4, MaxWidth: 10, RightAlign: true},
			{Header: "NOISE", Priority: tui.P0, MinWidth: 5, MaxWidth: 5, RightAlign: true},
			{Header: "ALERTS", Priority: tui.P0, MinWidth: 6, MaxWidth: 40},
		},
		Rows:  rows,
		Theme: theme,
		Plain: !theme.Color(),
	}

	return tbl.Render(width) + "\n"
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
		cmd := r.Command
		if cmd == "" {
			cmd = r.Tool
		}
		reason := r.OperatorReason
		if reason == "" {
			reason = r.Reason
		}
		rows = append(rows, []string{
			dashIfEmpty(r.DecisionID),
			theme.Badge(strings.ToUpper(string(r.Status)), statusKind),
			dashIfEmpty(actor),
			dashIfEmpty(cmd),
			shortTimestamp(r.ExpiresAt),
			dashIfEmpty(reason),
		})
	}

	tbl := tui.Table{
		Columns: []tui.Column{
			{Header: "DECISION_ID", Priority: tui.P0, MinWidth: 10, MaxWidth: 20},
			{Header: "STATUS", Priority: tui.P0, MinWidth: 6, MaxWidth: 10},
			{Header: "ACTOR", Priority: tui.P1, MinWidth: 5, MaxWidth: 14},
			{Header: "COMMAND", Priority: tui.P0, MinWidth: 10, MaxWidth: 36},
			{Header: "EXPIRES", Priority: tui.P1, MinWidth: 8, MaxWidth: 10},
			{Header: "REASON", Priority: tui.P2, MinWidth: 8, MaxWidth: 32},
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

type oracleTUIState struct {
	sockPath      string
	auditLog      string
	status        *server.StatusResponse
	statusErr     error
	receipts      []eval.DecisionReceipt
	totalReceipts int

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
	setConfigFn      func(server.ConfigRequest) (*server.StatusResponse, error)
	decideApprovalFn func(decisionID, decision, reason string) (eval.ApprovalRecord, error)
}

func (s *oracleTUIState) readRecentReceiptsTail(maxCount int) bool {
	if strings.TrimSpace(s.auditLog) == "" {
		s.hasStat = false
		s.lastSize = 0
		s.lastModTime = time.Time{}
		s.receipts = nil
		s.totalReceipts = 0
		return false
	}

	fi, err := os.Stat(s.auditLog)
	if err != nil {
		s.hasStat = false
		s.lastSize = 0
		s.lastModTime = time.Time{}
		s.receipts = nil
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
		var r eval.DecisionReceipt
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			continue
		}
		if r.DecisionID == "" && r.Verdict == "" {
			continue
		}
		all = append(all, r)
	}

	total := len(all)
	if maxCount > 0 && len(all) > maxCount {
		all = all[len(all)-maxCount:]
	}

	s.hasStat = true
	s.lastSize = fi.Size()
	s.lastModTime = fi.ModTime()
	s.receipts = all
	s.totalReceipts = total
	return true
}

func (s *oracleTUIState) refresh() {
	s.readRecentReceiptsTail(0)
	if s.statusFn != nil {
		s.status, s.statusErr = s.statusFn()
	}
}

func (s *oracleTUIState) activeTextFilter() string {
	if s.filtering {
		return string(s.filterBuf)
	}
	return s.filter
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
			if !strings.Contains(hay, q) {
				continue
			}
		}
		out = append(out, r)
	}
	return out
}

func (s *oracleTUIState) pageSize(maxRows int) int {
	if maxRows <= 0 {
		maxRows = 12
	}
	// 2 header lines + 1 header rule + 1 table header + 1 bottom rule + 1 footer = 6
	overhead := 6
	if s.filtering {
		overhead++
	}
	if s.showDetail && len(s.filteredReceipts()) > 0 {
		overhead += 10 // 1 rule + 9 KV lines
	}
	rows := maxRows - overhead
	if rows < 1 {
		rows = 1
	}
	return rows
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

	filtered := s.filteredReceipts()
	n := len(filtered)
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
		case '/':
			s.filtering = true
			s.filterBuf = []rune(s.filter)
		case 'f', 'F':
			s.verdictFilter = cycleVerdictFilter(s.verdictFilter)
			s.cursor = 0
			s.offset = 0
		case 'o', 'O':
			cur := s.status != nil && s.status.OracleEnabled
			next := !cur
			s.toggleConfig("oracle", cur, server.ConfigRequest{OracleEnabled: &next}, func(st *server.StatusResponse) bool { return st.OracleEnabled })
		case 't', 'T':
			cur := s.status != nil && s.status.JudgeEnabled
			next := !cur
			s.toggleConfig("judge", cur, server.ConfigRequest{JudgeEnabled: &next}, func(st *server.StatusResponse) bool { return st.JudgeEnabled })
		case 'a', 'A':
			s.decideSelected(filtered, "approve")
		case 'x', 'X':
			s.decideSelected(filtered, "deny")
		case 'r', 'R':
			s.hasStat = false
			s.refresh()
			s.statusMsg = "refreshed"
		}
	}

	s.clampViewport(len(s.filteredReceipts()), s.pageSize(maxRows))
	return false
}

func (s *oracleTUIState) decideSelected(filtered []eval.DecisionReceipt, decision string) {
	if len(filtered) == 0 || s.cursor < 0 || s.cursor >= len(filtered) {
		s.statusMsg = "no receipt selected"
		return
	}
	if s.decideApprovalFn == nil {
		s.statusMsg = "daemon approvals unavailable"
		return
	}
	rec, err := s.decideApprovalFn(filtered[s.cursor].DecisionID, decision, "tui")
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
	if s.verdictFilter != "" {
		badges = append(badges, theme.Badge("["+s.verdictFilter+"]", s.verdictFilter))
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
		s.sockPath,
	)
	if s.statusErr == nil && s.status != nil && s.status.PendingApprovals > 0 {
		pendTag := fmt.Sprintf("pending:%d", s.status.PendingApprovals)
		if theme.Color() {
			pendTag = theme.Warn(pendTag)
		}
		statusLine = fmt.Sprintf("oracle:%s  roe:%s  vpn:%s  kb:%s  judge:%s  burst:%s%s  %s  uds:%s (0600)",
			oracle,
			posture,
			vpn,
			kbCount,
			judge,
			burst,
			rtStrip,
			pendTag,
			s.sockPath,
		)
	}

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

	filtered := s.filteredReceipts()
	page := s.pageSize(maxRows)
	s.clampViewport(len(filtered), page)

	startIdx, endIdx := 0, 0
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
			mitre := "-"
			if len(r.MitreIDs) > 0 {
				mitre = strings.Join(r.MitreIDs, ",")
			}
			rows = append(rows, []string{
				shortTimestamp(r.Timestamp),
				verdict,
				fmt.Sprintf("%d", r.NoiseScore),
				r.Caller,
				r.DecisionID,
				mitre,
			})
		}
		tblWidth := width - 2
		if tblWidth < 1 {
			tblWidth = 1
		}
		tbl := tui.Table{
			Columns: []tui.Column{
				{Header: "TIME", Priority: tui.P0, MinWidth: 8, MaxWidth: 10},
				{Header: "VERDICT", Priority: tui.P0, MinWidth: 5, MaxWidth: 7},
				{Header: "NOISE", Priority: tui.P0, MinWidth: 3, MaxWidth: 5, RightAlign: true},
				{Header: "CALLER", Priority: tui.P1, MinWidth: 4, MaxWidth: 12},
				{Header: "DECISION_ID", Priority: tui.P0, MinWidth: 8, MaxWidth: 20},
				{Header: "MITRE", Priority: tui.P2, MinWidth: 5, MaxWidth: 16},
			},
			Rows:  rows,
			Theme: theme,
			Plain: true,
		}
		tblLines := tbl.RenderLines(tblWidth)
		for i, tl := range tblLines {
			prefix := "  "
			if i > 0 && s.offset+(i-1) == s.cursor {
				prefix = "› "
				if theme.Color() {
					prefix = theme.Accent("› ")
				}
			}
			lines = append(lines, clampLine(prefix+tl, width))
		}
	}

	if s.showDetail && len(filtered) > 0 {
		sel := filtered[s.cursor]
		mitre := "-"
		if len(sel.MitreIDs) > 0 {
			mitre = strings.Join(sel.MitreIDs, ", ")
		}
		const keyW = 13
		lines = append(lines, tui.Rule(width, theme))
		lines = append(lines, tui.KVLine("decision_id", dashIfEmpty(sel.DecisionID), keyW, width, theme))
		lines = append(lines, tui.KVLine("verdict", dashIfEmpty(string(sel.Verdict)), keyW, width, theme))
		lines = append(lines, tui.KVLine("noise_score", fmt.Sprintf("%d", sel.NoiseScore), keyW, width, theme))
		lines = append(lines, tui.KVLine("caller", dashIfEmpty(sel.Caller), keyW, width, theme))
		lines = append(lines, tui.KVLine("timestamp", dashIfEmpty(sel.Timestamp), keyW, width, theme))
		lines = append(lines, tui.KVLine("mitre_ids", mitre, keyW, width, theme))
		lines = append(lines, tui.KVLine("roe_hash", dashIfEmpty(sel.RoEHash), keyW, width, theme))
		lines = append(lines, tui.KVLine("context_hash", dashIfEmpty(sel.ContextHash), keyW, width, theme))
		lines = append(lines, tui.KVLine("receipt_hash", dashIfEmpty(sel.ReceiptHash), keyW, width, theme))
	}

	lines = append(lines, tui.Rule(width, theme))
	countStr := fmt.Sprintf("[%d-%d/%d]  receipts:%d", startIdx, endIdx, len(filtered), s.totalReceipts)
	hints := "[↑/↓ Enter:info /:filter f:verdict a/x:approve/deny o:oracle t:judge r q]"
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
	fmt.Fprint(os.Stdout, "\x1b[?25l")
	defer fmt.Fprint(os.Stdout, "\x1b[?25h")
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
		setConfigFn: func(req server.ConfigRequest) (*server.StatusResponse, error) {
			return client.SetConfig(context.Background(), req)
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
