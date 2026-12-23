package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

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
		{Header: "CONTAINER", Priority: tui.P1, MinWidth: 9, MaxWidth: 18},
		{Header: "DUR", Priority: tui.P2, MinWidth: 5, MaxWidth: 10, RightAlign: true},
		{Header: "COMMAND", Priority: tui.P0, MinWidth: 36},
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

		cont := ev.ContainerName
		if cont == "" {
			cont = "-"
		}

		cmd := ev.RawCommand
		if cmd == "" {
			cmd = ev.ResolvedCommand
		}

		art := ev.ArtifactID
		if art == "" {
			art = "-"
		}

		rows = append(rows, []string{
			formatEventTime(ev.TimestampStart, compact),
			exitStr,
			cont,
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
	exitCode      *int
	nonZeroOnly   bool
	artifactsOnly bool
	scrollOffset  int

	filtering bool
	filterBuf []rune

	events    []event.Event
	verifyRes *event.VerifyResult
	verifyErr error

	hasStat     bool
	lastSize    int64
	lastModTime time.Time
}

func (s *tuiState) reload(reverify bool) {
	if info, err := os.Stat(s.logFile); err == nil {
		s.hasStat = true
		s.lastSize = info.Size()
		s.lastModTime = info.ModTime()
	}

	f := event.Filter{
		Query:         s.filter,
		Container:     s.container,
		ArtifactsOnly: s.artifactsOnly,
	}
	if !s.nonZeroOnly && s.exitCode != nil {
		v := *s.exitCode
		f.ExitCode = &v
	}

	events, err := event.Query(s.logFile, f)
	if err == nil {
		if s.nonZeroOnly {
			filtered := make([]event.Event, 0, len(events))
			for _, ev := range events {
				if ev.ExitCode != 0 {
					filtered = append(filtered, ev)
				}
			}
			events = filtered
		}
		s.events = events
	}

	if reverify {
		s.verifyRes, s.verifyErr = event.VerifyChain(s.logFile)
	}
}

func (s *tuiState) reloadIfChanged() bool {
	info, err := os.Stat(s.logFile)
	if err != nil {
		return false
	}
	if s.hasStat && info.Size() == s.lastSize && info.ModTime().Equal(s.lastModTime) {
		return false
	}
	s.reload(false)
	return true
}

func (s *tuiState) maxVisibleRows(termRows int) int {
	n := termRows - 4
	if n > 12 {
		n = 12
	}
	if n < 4 {
		n = 4
	}
	return n
}

func (s *tuiState) handleKey(k tui.Key, maxRows int) (quit bool) {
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
			s.scrollOffset = 0
			s.reload(false)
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
	case tui.KeyCtrlC, tui.KeyEsc:
		return true
	case tui.KeyUp, tui.KeyCtrlP:
		maxScroll := len(s.events) - maxRows
		if maxScroll < 0 {
			maxScroll = 0
		}
		if s.scrollOffset < maxScroll {
			s.scrollOffset++
		}
	case tui.KeyDown, tui.KeyCtrlN:
		if s.scrollOffset > 0 {
			s.scrollOffset--
		}
	case tui.KeyRune:
		switch k.Rune {
		case 'q', 'Q':
			return true
		case 'k':
			maxScroll := len(s.events) - maxRows
			if maxScroll < 0 {
				maxScroll = 0
			}
			if s.scrollOffset < maxScroll {
				s.scrollOffset++
			}
		case 'j':
			if s.scrollOffset > 0 {
				s.scrollOffset--
			}
		case '/':
			s.filtering = true
			s.filterBuf = []rune(s.filter)
		case 'e':
			s.nonZeroOnly = !s.nonZeroOnly
			s.scrollOffset = 0
			s.reload(false)
		case 'a':
			s.artifactsOnly = !s.artifactsOnly
			s.scrollOffset = 0
			s.reload(false)
		case 'v':
			s.reload(true)
		}
	}
	return false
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
		parts = append(parts, fmt.Sprintf("filter:%q", s.filter))
	}
	if s.nonZeroOnly {
		parts = append(parts, theme.Warn("[exit!=0]"))
	}
	if s.artifactsOnly {
		parts = append(parts, theme.Accent("[artifacts]"))
	}
	if compact {
		parts = append(parts, theme.Dim("[/:filter  e:err  a:art  v:verify  q:quit]"))
	} else {
		parts = append(parts, theme.Dim("[/:filter  e:exit!=0  a:artifacts  v:verify  q:quit]"))
	}

	lines := []string{
		tui.Truncate(strings.Join(parts, "  "), cols),
		tui.Rule(cols, theme),
	}

	maxRows := s.maxVisibleRows(rows)
	total := len(s.events)
	end := total - s.scrollOffset
	if end < 0 {
		end = 0
	}
	start := end - maxRows
	if start < 0 {
		start = 0
	}

	if end == 0 {
		lines = append(lines, theme.Dim("(no matching events)"))
	} else {
		for _, ev := range s.events[start:end] {
			timeStr := formatEventTime(ev.TimestampStart, true)
			exitRaw := strconv.Itoa(ev.ExitCode)
			exitStr := tui.PadLeft(exitRaw, 3)
			if ev.ExitCode == 0 {
				exitStr = theme.Ok(exitStr)
			} else {
				exitStr = theme.Err(exitStr)
			}

			cont := ev.ContainerName
			if cont == "" {
				cont = "-"
			}
			contStr := tui.PadRight(tui.Truncate(cont, 12), 12)

			artStr := "-"
			if ev.ArtifactID != "" {
				artStr = "[" + tui.Truncate(ev.ArtifactID, 12) + "]"
			}

			fixed := 9 + 2 + 3 + 2 + 12 + 2 + 2 + tui.VisibleWidth(artStr)
			cmdWidth := cols - fixed
			if cmdWidth < 10 {
				cmdWidth = 10
			}
			cmd := ev.RawCommand
			if cmd == "" {
				cmd = ev.ResolvedCommand
			}
			cmdStr := tui.PadRight(tui.Truncate(cmd, cmdWidth), cmdWidth)

			if ev.ArtifactID != "" {
				artStr = theme.Accent(artStr)
			} else {
				artStr = theme.Dim(artStr)
			}

			row := fmt.Sprintf("%s  %s  %s  %s  %s",
				theme.Muted(timeStr), exitStr, theme.Muted(contStr), cmdStr, artStr)
			lines = append(lines, tui.Truncate(row, cols))
		}
	}

	if s.filtering {
		prompt := fmt.Sprintf("Filter> %s_  %s", string(s.filterBuf), theme.Dim("[Enter:apply  Esc:cancel]"))
		lines = append(lines, tui.Truncate(prompt, cols))
	}

	return lines
}

func runTUI(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("tui", flag.ContinueOnError)
	fs.SetOutput(stderr)

	logFile := fs.String("log-file", envOrDefault("AITS_SENTINEL_LOG", defaultLogFile), "path to NDJSON log file")
	filterStr := fs.String("filter", "", "substring or regex filter")
	container := fs.String("container", "", "filter by container name")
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
		artifactsOnly: *artifactsOnly,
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
