package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/aits/sentinel/internal/event"
	"github.com/aits/tui"
)

func themeForWriter(w io.Writer) tui.Theme {
	if f, ok := w.(*os.File); ok {
		return tui.DetectTheme(f)
	}
	return tui.PlainTheme()
}

func terminalSize(w io.Writer) (cols, rows int) {
	if f, ok := w.(*os.File); ok {
		return tui.Size(f.Fd())
	}
	cols, rows = 80, 24
	if v, err := strconv.Atoi(os.Getenv("COLUMNS")); err == nil && v > 0 {
		cols = v
	}
	if v, err := strconv.Atoi(os.Getenv("LINES")); err == nil && v > 0 {
		rows = v
	}
	return cols, rows
}

func formatEventTime(ts string, compact bool) string {
	t, err := time.Parse(time.RFC3339Nano, ts)
	if err != nil {
		t, err = time.Parse(time.RFC3339, ts)
		if err != nil {
			return ts
		}
	}
	if compact {
		return t.UTC().Format("15:04:05Z")
	}
	return t.UTC().Format("2006-01-02T15:04:05Z")
}

func formatDuration(ms int64) string {
	if ms < 0 {
		ms = 0
	}
	if ms < 1000 {
		return fmt.Sprintf("%dms", ms)
	}
	if ms < 60000 {
		return fmt.Sprintf("%.1fs", float64(ms)/1000.0)
	}
	d := (time.Duration(ms) * time.Millisecond).Round(time.Second)
	return d.String()
}

var singleLineReplacer = strings.NewReplacer("\r\n", " ", "\n", " ", "\r", " ", "\t", " ")

func sanitizeSingleLine(s string) string {
	s = tui.StripANSI(s)
	if strings.ContainsAny(s, "\r\n\t") {
		s = singleLineReplacer.Replace(s)
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] < 0x20 || s[i] == 0x7f || s[i] == 0x9b {
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == 0x9b || (r >= 0x80 && r <= 0x9f) {
			i += size
			continue
		}
		b.WriteString(s[i : i+size])
		i += size
	}
	return b.String()
}

func renderQueryTable(events []event.Event, width int, theme tui.Theme) string {
	if width <= 0 {
		width = 80
	}
	compact := width < 100
	timeMin := 20
	if compact {
		timeMin = 9
	}

	cols := []tui.Column{
		{Header: "TIME", Priority: tui.P0, MinWidth: timeMin},
		{Header: "EXIT", Priority: tui.P0, MinWidth: 4, RightAlign: true},
		{Header: "NOISE", Priority: tui.P1, MinWidth: 5, MaxWidth: 5},
		{Header: "CONTAINER", Priority: tui.P1, MinWidth: 9, MaxWidth: 16},
		{Header: "AGENT", Priority: tui.P2, MinWidth: 5, MaxWidth: 14},
		{Header: "DUR", Priority: tui.P2, MinWidth: 5, MaxWidth: 10, RightAlign: true},
		{Header: "COMMAND", Priority: tui.P0, MinWidth: 24},
		{Header: "ARTIFACT", Priority: tui.P1, MinWidth: 8, MaxWidth: 16},
	}

	rows := make([][]string, 0, len(events))
	for _, ev := range events {
		exitStr := strconv.Itoa(ev.ExitCode)
		if ev.ExitCode == 0 {
			exitStr = theme.Ok(exitStr)
		} else {
			exitStr = theme.Err(exitStr)
		}

		_, noiseStr := formatNoiseBadge(ev.OpsecNoiseScore, theme)

		cont := sanitizeSingleLine(ev.ContainerName)
		if cont == "" {
			cont = "-"
		}

		agent := sanitizeSingleLine(ev.AgentID)
		if agent == "" {
			agent = "-"
		}

		cmd := ev.RawCommand
		if cmd == "" {
			cmd = ev.ResolvedCommand
		}
		cmd = sanitizeSingleLine(cmd)

		art := sanitizeSingleLine(ev.ArtifactID)
		if art == "" {
			art = "-"
		}

		rows = append(rows, []string{
			formatEventTime(ev.TimestampStart, compact),
			exitStr,
			noiseStr,
			cont,
			agent,
			formatDuration(ev.DurationMS),
			cmd,
			art,
		})
	}

	tbl := tui.Table{
		Columns: cols,
		Rows:    rows,
		Theme:   theme,
		Gap:     2,
		Plain:   !theme.Color(),
	}
	return tbl.Render(width)
}

type tuiState struct {
	logFile       string
	filter        string
	container     string
	agentID       string
	exitCode      *int
	nonZeroOnly   bool
	artifactsOnly bool
	cursor        int
	offset        int
	followTail    bool
	showDetail    bool

	filtering bool
	filterBuf []rune

	events    []event.Event
	allEvents []event.Event
	loadErr   error
	verifyRes *event.VerifyResult
	verifyErr error

	hasStat      bool
	lastFileInfo os.FileInfo
	lastOffset   int64
	lastSize     int64
	lastModTime  time.Time

	chainValid       bool
	chainTotal       int
	chainHashed      int
	chainPrevHash    string
	chainSeenChained bool
	chainSeenIDs     map[string]int
	chainErrors      []string
	chainLineNum     int
}

func (s *tuiState) syncViewport(maxRows int) {
	if maxRows < 1 {
		maxRows = 1
	}
	total := len(s.events)
	if total == 0 {
		s.cursor = 0
		s.offset = 0
		return
	}
	if s.followTail {
		s.cursor = total - 1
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
	if s.cursor >= s.offset+maxRows {
		s.offset = s.cursor - maxRows + 1
	}
	maxOffset := total - maxRows
	if maxOffset < 0 {
		maxOffset = 0
	}
	if s.offset > maxOffset {
		s.offset = maxOffset
	}
	if s.offset < 0 {
		s.offset = 0
	}
}

func (s *tuiState) resetChainState() {
	s.chainValid = true
	s.chainTotal = 0
	s.chainHashed = 0
	s.chainPrevHash = ""
	s.chainSeenChained = false
	s.chainSeenIDs = make(map[string]int)
	s.chainErrors = nil
	s.chainLineNum = 0
}

func (s *tuiState) chainStateSnapshot() *event.ChainState {
	if s.chainSeenIDs == nil {
		s.resetChainState()
	}
	return &event.ChainState{
		Valid:       s.chainValid,
		TotalEvents: s.chainTotal,
		HashChained: s.chainHashed,
		PrevHash:    s.chainPrevHash,
		SeenChained: s.chainSeenChained,
		SeenIDs:     s.chainSeenIDs,
		Errors:      s.chainErrors,
		LineNum:     s.chainLineNum,
	}
}

func (s *tuiState) storeChainState(cs *event.ChainState) {
	s.chainValid = cs.Valid
	s.chainTotal = cs.TotalEvents
	s.chainHashed = cs.HashChained
	s.chainPrevHash = cs.PrevHash
	s.chainSeenChained = cs.SeenChained
	s.chainSeenIDs = cs.SeenIDs
	s.chainErrors = cs.Errors
	s.chainLineNum = cs.LineNum
	s.verifyRes = cs.Result(event.VerifyChainOptions{})
	s.verifyErr = nil
}

func (s *tuiState) applyFilters() {
	f := event.Filter{
		Query:         s.filter,
		Container:     s.container,
		AgentID:       s.agentID,
		ArtifactsOnly: s.artifactsOnly,
	}
	if !s.nonZeroOnly && s.exitCode != nil {
		v := *s.exitCode
		f.ExitCode = &v
	}
	matcher := event.NewFilterMatcher(f)
	filtered := make([]event.Event, 0, len(s.allEvents))
	for i := range s.allEvents {
		ev := &s.allEvents[i]
		if (!s.nonZeroOnly || ev.ExitCode != 0) && matcher.Match(ev) {
			filtered = append(filtered, *ev)
		}
	}
	s.events = filtered
	if len(s.events) == 0 {
		s.cursor = 0
		s.offset = 0
	} else if s.followTail {
		s.cursor = len(s.events) - 1
	} else if s.cursor >= len(s.events) {
		s.cursor = len(s.events) - 1
	}
}

func (s *tuiState) readLinesFrom(f *os.File, startOffset int64, verify bool) (int64, error) {
	if _, err := f.Seek(startOffset, io.SeekStart); err != nil {
		return startOffset, fmt.Errorf("seek log file: %w", err)
	}
	var cs *event.ChainState
	if verify {
		cs = s.chainStateSnapshot()
	}
	reader := bufio.NewReaderSize(f, 64*1024)
	offset := startOffset
	lineNum := s.chainLineNum
	if startOffset == 0 {
		lineNum = 0
	}
	for {
		rawLine, readErr := reader.ReadBytes('\n')
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return offset, fmt.Errorf("read log file: %w", readErr)
		}
		if len(rawLine) == 0 && errors.Is(readErr, io.EOF) {
			break
		}
		offset += int64(len(rawLine))
		lineNum++
		line := bytes.TrimSpace(rawLine)
		if len(line) > 0 {
			var ev event.Event
			if err := json.Unmarshal(line, &ev); err != nil {
				fmt.Fprintf(os.Stderr, "aits-trace: warning: skipping corrupt log line %d: %v\n", lineNum, err)
			} else {
				s.allEvents = append(s.allEvents, ev)
			}
		}
		if verify {
			cs.FeedLine(rawLine)
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
	}
	if verify {
		s.storeChainState(cs)
	}
	return offset, nil
}

func (s *tuiState) reload(reverify bool) {
	f, err := os.Open(s.logFile)
	if err != nil {
		s.loadErr = err
		if reverify {
			s.verifyRes = nil
			s.verifyErr = err
		}
		return
	}
	defer f.Close()

	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_SH); err != nil {
		s.loadErr = fmt.Errorf("flock log file: %w", err)
		if reverify {
			s.verifyRes = nil
			s.verifyErr = s.loadErr
		}
		return
	}
	defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)

	info, err := f.Stat()
	if err != nil {
		s.loadErr = err
		if reverify {
			s.verifyRes = nil
			s.verifyErr = err
		}
		return
	}

	s.allEvents = nil
	s.lastOffset = 0
	if reverify {
		s.resetChainState()
	}

	nextOffset, err := s.readLinesFrom(f, 0, reverify)
	s.loadErr = err
	if err != nil {
		if reverify {
			s.verifyRes = nil
			s.verifyErr = err
		}
		return
	}

	s.hasStat = true
	s.lastFileInfo = info
	s.lastOffset = nextOffset
	s.lastSize = info.Size()
	s.lastModTime = info.ModTime()
	s.applyFilters()
}

func (s *tuiState) reloadIfChanged() bool {
	info, err := os.Stat(s.logFile)
	if err != nil {
		if s.loadErr == nil || s.loadErr.Error() != err.Error() {
			s.loadErr = err
			return true
		}
		return false
	}

	sameFile := s.hasStat && s.lastFileInfo != nil && os.SameFile(s.lastFileInfo, info)
	if sameFile && info.Size() == s.lastSize && info.ModTime().Equal(s.lastModTime) {
		return false
	}

	// Incremental tail-read when the same underlying file grew past lastOffset.
	if sameFile && info.Size() > s.lastOffset {
		f, err := os.Open(s.logFile)
		if err != nil {
			s.loadErr = err
			return true
		}
		defer f.Close()

		if err := syscall.Flock(int(f.Fd()), syscall.LOCK_SH); err != nil {
			s.loadErr = fmt.Errorf("flock log file: %w", err)
			return true
		}
		defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)

		fInfo, err := f.Stat()
		if err != nil {
			s.loadErr = err
			return true
		}
		if os.SameFile(s.lastFileInfo, fInfo) && fInfo.Size() >= s.lastOffset {
			if fInfo.Size() == s.lastOffset {
				s.lastFileInfo = fInfo
				s.lastSize = fInfo.Size()
				s.lastModTime = fInfo.ModTime()
				return false
			}
			verify := s.verifyRes != nil || s.chainSeenIDs != nil
			nextOffset, err := s.readLinesFrom(f, s.lastOffset, verify)
			s.loadErr = err
			if err != nil {
				return true
			}
			s.hasStat = true
			s.lastFileInfo = fInfo
			s.lastOffset = nextOffset
			s.lastSize = fInfo.Size()
			s.lastModTime = fInfo.ModTime()
			s.applyFilters()
			return true
		}
	}

	s.reload(true)
	return true
}

func (s *tuiState) maxVisibleRows(termRows int) int {
	overhead := 5 // title + top rule + column header + bottom rule + footer
	if s.showDetail {
		overhead += 7
	}
	if s.filtering {
		overhead++
	}
	if s.loadErr != nil {
		overhead++
	}
	n := termRows - overhead
	if n < 4 {
		n = 4
	}
	return n
}

func (s *tuiState) hasActiveFilters() bool {
	return s.filter != "" || s.nonZeroOnly || s.artifactsOnly || s.container != "" || s.agentID != "" || s.exitCode != nil
}

func (s *tuiState) clearFilters(maxRows int) {
	s.filter = ""
	s.nonZeroOnly = false
	s.artifactsOnly = false
	s.container = ""
	s.agentID = ""
	s.exitCode = nil
	s.applyFilters()
	s.syncViewport(maxRows)
}

func (s *tuiState) moveCursor(delta int, maxRows int) {
	if delta < 0 {
		s.followTail = false
		s.cursor += delta
		if s.cursor < 0 {
			s.cursor = 0
		}
	} else if delta > 0 {
		s.cursor += delta
		if len(s.events) == 0 || s.cursor >= len(s.events)-1 {
			if len(s.events) > 0 {
				s.cursor = len(s.events) - 1
			} else {
				s.cursor = 0
			}
			s.followTail = true
		}
	}
	s.syncViewport(maxRows)
}

func (s *tuiState) handleKey(k tui.Key, maxRows int) (quit bool) {
	if maxRows < 1 {
		maxRows = 1
	}
	if s.filtering {
		switch k.Kind {
		case tui.KeyCtrlC:
			return true
		case tui.KeyEsc:
			s.filtering = false
			s.filterBuf = nil
		case tui.KeyEnter:
			s.filter = string(s.filterBuf)
			s.filtering = false
			s.filterBuf = nil
			s.applyFilters()
			s.syncViewport(maxRows)
		case tui.KeyBackspace:
			if len(s.filterBuf) > 0 {
				s.filterBuf = s.filterBuf[:len(s.filterBuf)-1]
			}
		case tui.KeyCtrlU:
			s.filterBuf = nil
		case tui.KeyRune:
			s.filterBuf = append(s.filterBuf, k.Rune)
		}
		return false
	}

	switch k.Kind {
	case tui.KeyCtrlC:
		return true
	case tui.KeyEsc:
		if s.showDetail {
			s.showDetail = false
			return false
		}
		if s.hasActiveFilters() {
			s.clearFilters(maxRows)
			return false
		}
		return true
	case tui.KeyEnter:
		s.showDetail = !s.showDetail
	case tui.KeyUp, tui.KeyCtrlP:
		s.moveCursor(-1, maxRows)
	case tui.KeyDown, tui.KeyCtrlN:
		s.moveCursor(1, maxRows)
	case tui.KeyPageUp:
		s.moveCursor(-maxRows, maxRows)
	case tui.KeyPageDown:
		s.moveCursor(maxRows, maxRows)
	case tui.KeyHome:
		s.followTail = false
		s.cursor = 0
		s.syncViewport(maxRows)
	case tui.KeyEnd:
		s.followTail = true
		if len(s.events) > 0 {
			s.cursor = len(s.events) - 1
		}
		s.syncViewport(maxRows)
	case tui.KeyRune:
		switch k.Rune {
		case 'q', 'Q':
			return true
		case 'k':
			s.moveCursor(-1, maxRows)
		case 'j':
			s.moveCursor(1, maxRows)
		case 'g':
			s.followTail = false
			s.cursor = 0
			s.syncViewport(maxRows)
		case 'G':
			s.followTail = true
			if len(s.events) > 0 {
				s.cursor = len(s.events) - 1
			}
			s.syncViewport(maxRows)
		case 'c':
			if s.hasActiveFilters() {
				s.clearFilters(maxRows)
			}
		case 'i':
			s.showDetail = !s.showDetail
		case '/':
			s.filtering = true
			s.filterBuf = []rune(s.filter)
		case 'e':
			s.nonZeroOnly = !s.nonZeroOnly
			s.applyFilters()
			s.syncViewport(maxRows)
		case 'a':
			s.artifactsOnly = !s.artifactsOnly
			s.applyFilters()
			s.syncViewport(maxRows)
		case 'r':
			s.reload(false)
			s.syncViewport(maxRows)
		case 'v':
			s.reload(true)
			s.syncViewport(maxRows)
		}
	}
	return false
}

func formatNoiseBadge(score int, theme tui.Theme) (raw string, styled string) {
	if score <= 0 {
		raw = "N:--"
		return raw, theme.Dim(raw)
	}
	raw = tui.PadRight(fmt.Sprintf("N:%d", score), 4)
	switch {
	case score >= 70:
		return raw, theme.Err(raw)
	case score >= 40:
		return raw, theme.Warn(raw)
	default:
		return raw, theme.Ok(raw)
	}
}

func shortHash(h string) string {
	if h == "" {
		return "-"
	}
	if len(h) > 12 {
		return h[:12] + "…"
	}
	return h
}

func (s *tuiState) renderLines(cols, rows int, theme tui.Theme) []string {
	if cols <= 0 {
		cols = 80
	}
	if rows <= 0 {
		rows = 24
	}
	compact := cols < 100

	var chainStr string
	if s.verifyErr != nil || s.verifyRes == nil {
		chainStr = "chain:" + theme.Err("ERR")
	} else if s.verifyRes.Valid {
		if compact {
			chainStr = fmt.Sprintf("chain:%s(%d)", theme.Ok("PASS"), s.verifyRes.TotalEvents)
		} else {
			chainStr = fmt.Sprintf("chain:%s (%d/%d)", theme.Ok("PASS"), s.verifyRes.HashChained, s.verifyRes.TotalEvents)
		}
	} else {
		chainStr = fmt.Sprintf("chain:%s(%d)", theme.Err("FAIL"), len(s.verifyRes.Errors))
	}

	var parts []string
	parts = append(parts, theme.Bold("aits-trace tui"), chainStr)
	if !compact || s.filter != "" {
		parts = append(parts, fmt.Sprintf("filter:%q", sanitizeSingleLine(s.filter)))
	}
	if s.container != "" {
		parts = append(parts, theme.Accent("container:"+sanitizeSingleLine(s.container)))
	}
	if s.agentID != "" {
		parts = append(parts, theme.Accent("agent:"+sanitizeSingleLine(s.agentID)))
	}
	if s.nonZeroOnly {
		parts = append(parts, theme.Warn("[exit!=0]"))
	} else if s.exitCode != nil {
		parts = append(parts, theme.Warn(fmt.Sprintf("[exit=%d]", *s.exitCode)))
	}
	if s.artifactsOnly {
		parts = append(parts, theme.Accent("[artifacts]"))
	}

	artColWidth := 14
	if compact {
		artColWidth = 10
	}
	fixedCols := 2 + 9 + 2 + 4 + 2 + 5 + 2 + 12 + 2 + 2 + artColWidth
	cmdWidth := cols - fixedCols
	if cmdWidth < 10 {
		cmdWidth = 10
	}

	colHeader := fmt.Sprintf("  %s  %s  %s  %s  %s  %s",
		tui.PadRight("TIME", 9),
		tui.PadLeft("EXIT", 4),
		tui.PadRight("NOISE", 5),
		tui.PadRight("CONTAINER", 12),
		tui.PadRight("COMMAND", cmdWidth),
		"ARTIFACT",
	)

	lines := []string{
		tui.Truncate(strings.Join(parts, "  "), cols),
		tui.Rule(cols, theme),
		tui.Truncate(theme.Dim(colHeader), cols),
	}

	maxRows := s.maxVisibleRows(rows)
	s.syncViewport(maxRows)

	total := len(s.events)
	start := s.offset
	end := start + maxRows
	if end > total {
		end = total
	}

	if total == 0 {
		lines = append(lines, theme.Dim("(no matching events)"))
	} else {
		for idx := start; idx < end; idx++ {
			ev := s.events[idx]
			selected := idx == s.cursor
			prefix := "  "
			if selected {
				prefix = theme.Accent("› ")
			}

			timeStr := tui.PadRight(formatEventTime(ev.TimestampStart, true), 9)
			exitRaw := strconv.Itoa(ev.ExitCode)
			exitPadded := tui.PadLeft(exitRaw, 4)
			exitStr := exitPadded
			if ev.ExitCode == 0 {
				exitStr = theme.Ok(exitPadded)
			} else {
				exitStr = theme.Err(exitPadded)
			}

			noiseRaw, noiseStr := formatNoiseBadge(ev.OpsecNoiseScore, theme)
			if pad := 5 - tui.VisibleWidth(noiseRaw); pad > 0 {
				noiseStr += strings.Repeat(" ", pad)
			}

			cont := sanitizeSingleLine(ev.ContainerName)
			if cont == "" {
				cont = "-"
			}
			contStr := tui.PadRight(tui.Truncate(cont, 12), 12)

			artRaw := "-"
			if ev.ArtifactID != "" {
				artRaw = "[" + tui.Truncate(sanitizeSingleLine(ev.ArtifactID), artColWidth-2) + "]"
			}
			artStr := theme.Dim(artRaw)
			if ev.ArtifactID != "" {
				artStr = theme.Accent(artRaw)
			}

			cmd := ev.RawCommand
			if cmd == "" {
				cmd = ev.ResolvedCommand
			}
			cmd = sanitizeSingleLine(cmd)
			cmdStr := tui.PadRight(tui.Truncate(cmd, cmdWidth), cmdWidth)
			if selected {
				cmdStr = theme.Primary(cmdStr)
			}

			row := fmt.Sprintf("%s%s  %s  %s  %s  %s  %s",
				prefix, theme.Muted(timeStr), exitStr, noiseStr, theme.Muted(contStr), cmdStr, artStr)
			lines = append(lines, tui.Truncate(row, cols))
		}
	}

	lines = append(lines, tui.Rule(cols, theme))

	if s.showDetail && total > 0 {
		ev := s.events[s.cursor]
		cmd := ev.RawCommand
		if cmd == "" {
			cmd = ev.ResolvedCommand
		}
		if cmd == "" {
			cmd = "-"
		}
		lines = append(lines, tui.KVLine("Command", sanitizeSingleLine(cmd), 8, cols, theme))
		if ev.ResolvedCommand != "" && ev.ResolvedCommand != ev.RawCommand {
			lines = append(lines, tui.KVLine("Resolved", sanitizeSingleLine(ev.ResolvedCommand), 8, cols, theme))
		}

		cont := sanitizeSingleLine(ev.ContainerName)
		if cont == "" {
			cont = "-"
		}
		shell := sanitizeSingleLine(ev.ShellType)
		if shell == "" {
			shell = "-"
		}
		cwd := sanitizeSingleLine(ev.CWD)
		if cwd == "" {
			cwd = "-"
		}
		ctx := fmt.Sprintf("container=%s  shell=%s  cwd=%s  dur=%s  exit=%d",
			cont, shell, cwd, formatDuration(ev.DurationMS), ev.ExitCode)
		lines = append(lines, tui.KVLine("Context", ctx, 8, cols, theme))

		if ev.OpsecDecisionID != "" || ev.OpsecNoiseScore > 0 {
			var op []string
			if ev.OpsecDecisionID != "" {
				op = append(op, "decision="+sanitizeSingleLine(ev.OpsecDecisionID))
			}
			if ev.OpsecNoiseScore > 0 || ev.OpsecDecisionID != "" {
				op = append(op, fmt.Sprintf("noise=%d", ev.OpsecNoiseScore))
			}
			lines = append(lines, tui.KVLine("Oracle", strings.Join(op, "  "), 8, cols, theme))
		}

		if ev.ArtifactID != "" {
			lines = append(lines, tui.KVLine("Artifact", sanitizeSingleLine(ev.ArtifactID), 8, cols, theme))
		}
		if ev.AgentID != "" {
			lines = append(lines, tui.KVLine("Agent", sanitizeSingleLine(ev.AgentID), 8, cols, theme))
		}

		hashStr := fmt.Sprintf("event=%s  prev=%s", shortHash(ev.EventHash), shortHash(ev.PrevEventHash))
		lines = append(lines, tui.KVLine("Hash", hashStr, 8, cols, theme))
	}

	if s.filtering {
		prompt := fmt.Sprintf("Filter> %s_  %s", sanitizeSingleLine(string(s.filterBuf)), theme.Dim("[Enter:apply  Esc:cancel]"))
		lines = append(lines, tui.Truncate(prompt, cols))
	}

	if s.loadErr != nil {
		errLine := theme.Err("ERR: " + sanitizeSingleLine(s.loadErr.Error()))
		lines = append(lines, tui.Truncate(errLine, cols))
	}

	rangeLabel := "[0-0/0]"
	if total > 0 {
		rangeLabel = fmt.Sprintf("[%d-%d/%d]", start+1, end, total)
	}
	followBadge := theme.Warn("[PAUSED]")
	if s.followTail {
		followBadge = theme.Ok("[FOLLOW]")
	}
	hints := "[Enter/i:detail  /:filter  c:clear  e:err  a:art  v:verify  g/G:top/tail  r:refresh  q:quit]"
	if compact {
		hints = "[i:det /:filt c:clr e:err a:art v:ver g/G q:quit]"
	}
	footer := fmt.Sprintf("%s  %s  %s", theme.Dim(rangeLabel), followBadge, theme.Dim(hints))
	lines = append(lines, tui.Truncate(footer, cols))

	return lines
}

func runTUI(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("tui", flag.ContinueOnError)
	fs.SetOutput(stderr)

	logFile := fs.String("log-file", envOrDefault("AITS_SENTINEL_LOG", defaultLogFile), "path to NDJSON log file")
	filterStr := fs.String("filter", "", "substring or regex filter")
	container := fs.String("container", "", "filter by container name")
	agentID := fs.String("agent-id", "", "filter by agent ID")
	var exitCodeFlag optionalInt
	fs.Var(&exitCodeFlag, "exit-code", "filter by exact exit code")
	artifactsOnly := fs.Bool("artifacts-only", false, "only show events with an artifact_id")

	if err := fs.Parse(args); err != nil {
		return 1
	}

	state := &tuiState{
		logFile:       *logFile,
		filter:        *filterStr,
		container:     *container,
		agentID:       *agentID,
		artifactsOnly: *artifactsOnly,
		followTail:    true,
	}
	if exitCodeFlag.set {
		v := exitCodeFlag.val
		state.exitCode = &v
	}

	outFile, isFile := stdout.(*os.File)
	if !isFile || !tui.IsTTY(outFile) {
		f := event.Filter{
			Query:         state.filter,
			Container:     state.container,
			AgentID:       state.agentID,
			ArtifactsOnly: state.artifactsOnly,
			ExitCode:      state.exitCode,
		}
		events, err := event.Query(state.logFile, f)
		if err != nil {
			fmt.Fprintf(stderr, "tui error: %v\n", err)
			return 1
		}
		if len(events) == 0 {
			return 0
		}
		cols, _ := terminalSize(stdout)
		fmt.Fprintln(stdout, renderQueryTable(events, cols, themeForWriter(stdout)))
		return 0
	}

	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		fmt.Fprintf(stderr, "tui error: open /dev/tty: %v\n", err)
		return 1
	}
	defer tty.Close()

	restore, err := tui.MakeRaw(tty.Fd())
	if err != nil {
		fmt.Fprintf(stderr, "tui error: raw mode: %v\n", err)
		return 1
	}
	defer restore()

	resizeCh, stopResize := tui.WatchResize()
	defer stopResize()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	theme := tui.DetectTheme(outFile)
	cols, rows := tui.Size(outFile.Fd())
	region := tui.NewInlineRegion(stdout, theme, true)
	defer region.Clear()

	state.reload(true)
	region.Render(state.renderLines(cols, rows, theme), cols)

	keyCh := make(chan tui.Key, 8)
	done := make(chan struct{})
	defer close(done)
	go func() {
		for {
			k, err := tui.ReadKey(tty)
			if err != nil {
				close(keyCh)
				return
			}
			select {
			case keyCh <- k:
			case <-done:
				return
			}
		}
	}()

	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-sigCh:
			return 0
		case <-resizeCh:
			cols, rows = tui.Size(outFile.Fd())
			region.Render(state.renderLines(cols, rows, theme), cols)
		case <-ticker.C:
			if state.reloadIfChanged() {
				region.Render(state.renderLines(cols, rows, theme), cols)
			}
		case k, ok := <-keyCh:
			if !ok {
				return 0
			}
			if state.handleKey(k, state.maxVisibleRows(rows)) {
				return 0
			}
			region.Render(state.renderLines(cols, rows, theme), cols)
		}
	}
}
