package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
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

func readRecentReceipts(path string, maxCount int) ([]eval.DecisionReceipt, int) {
	f, err := os.Open(path)
	if err != nil {
		return nil, 0
	}
	defer f.Close()

	var all []eval.DecisionReceipt
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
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
	return all, total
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

func renderOracleTUILines(st *server.StatusResponse, stErr error, receipts []eval.DecisionReceipt, sockPath string, totalReceipts int, width, maxRows int, theme tui.Theme) []string {
	if width <= 0 {
		width = 80
	}
	if maxRows <= 0 {
		maxRows = 12
	}

	posture := "offline"
	vpn := "-"
	kbCount := "0"
	judge := "off"
	if stErr == nil && st != nil {
		if st.Posture != "" {
			posture = st.Posture
		} else {
			posture = "none"
		}
		if st.VPNOK {
			vpn = st.VPNActiveIface
			if vpn == "" {
				vpn = "up"
			}
		} else if st.RequireVPN {
			vpn = "down"
		} else {
			vpn = "none"
		}
		kbCount = fmt.Sprintf("%d", st.KBRuleCount)
		if st.JudgeEnabled {
			judge = "on"
		}
	}

	header := fmt.Sprintf("%s  uds:%s (0600)  roe:%s  vpn:%s  kb:%s  judge:%s",
		theme.Accent("aits-oracle tui"),
		sockPath,
		posture,
		vpn,
		kbCount,
		judge,
	)

	lines := []string{
		clampLine(header, width),
		tui.Rule(width, theme),
	}

	tailRows := maxRows - 4 // header + 2 rules + footer
	if tailRows < 1 {
		tailRows = 1
	}
	display := receipts
	if len(display) > tailRows {
		display = display[len(display)-tailRows:]
	}

	if len(display) == 0 {
		msg := "  (no decision receipts in audit log)"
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
		lines = append(lines, tbl.RenderLines(width)...)
	}

	lines = append(lines, tui.Rule(width, theme))
	footer := fmt.Sprintf("[r:refresh  q:quit]  receipts:%d", totalReceipts)
	if theme.Color() {
		footer = theme.Dim("[r:refresh  q:quit]") + fmt.Sprintf("  receipts:%d", totalReceipts)
	}
	lines = append(lines, clampLine(footer, width))
	return lines
}

func cmdTUI(args []string) int {
	fs := flag.NewFlagSet("tui", flag.ContinueOnError)
	sock := fs.String("socket", server.DefaultSocketPath(), "Unix domain socket path")
	auditLog := fs.String("audit-log", defaultAuditLogPath(), "Audit log NDJSON path")
	if err := fs.Parse(args); err != nil {
		return 1
	}

	// Non-TTY degrades cleanly to status snapshot (or offline Concept A snapshot if daemon is stopped).
	if !tui.IsTTY(os.Stdout) {
		client := server.NewClient(*sock, 3*time.Second)
		st, err := client.Status(context.Background())
		if err != nil {
			cols, _ := termSize()
			receipts, total := readRecentReceipts(*auditLog, 8)
			lines := renderOracleTUILines(nil, err, receipts, *sock, total, cols, 12, tui.PlainTheme())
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

	client := server.NewClient(*sock, 2*time.Second)
	draw := func() {
		cols, rows := termSize()
		st, stErr := client.Status(context.Background())
		maxTail := rows - 4
		if maxTail < 4 {
			maxTail = 4
		}
		if maxTail > 16 {
			maxTail = 16
		}
		receipts, total := readRecentReceipts(*auditLog, maxTail)
		lines := renderOracleTUILines(st, stErr, receipts, *sock, total, cols, rows, theme)
		reg.Render(lines, cols)
	}

	draw()

	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-sigCh:
			return 0
		case <-resizeCh:
			draw()
		case <-ticker.C:
			draw()
		case k, ok := <-keyCh:
			if !ok {
				return 0
			}
			switch k.Kind {
			case tui.KeyCtrlC, tui.KeyEsc:
				return 0
			case tui.KeyRune:
				switch k.Rune {
				case 'q', 'Q':
					return 0
				case 'r', 'R':
					draw()
				}
			}
		}
	}
}
