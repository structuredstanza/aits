package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/aits/tui"
	"github.com/aits/workstation/internal/container"
	"github.com/aits/workstation/internal/runtime"
)

func (a *App) cmdUI(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("ui", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	if err := fs.Parse(args); err != nil {
		return err
	}

	outFile, isFile := a.Stdout.(*os.File)
	if !isFile || !tui.IsTTY(outFile) {
		return a.cmdList(ctx, NewStyler(a.Stdout), nil)
	}

	mgr, _, err := a.newManager()
	if err != nil {
		return err
	}

	inFile, inIsFile := a.Stdin.(*os.File)
	var restore func()
	if inIsFile && tui.IsTTY(inFile) {
		r, err := tui.MakeRaw(inFile.Fd())
		if err != nil {
			return err
		}
		restore = r
		defer restore()
	}

	resizeCh, stopResize := tui.WatchResize()
	defer stopResize()

	cols, rows := tui.Size(outFile.Fd())
	th := tui.DetectTheme(outFile)

	makeRaw := func() (func(), error) {
		if inIsFile && tui.IsTTY(inFile) {
			return tui.MakeRaw(inFile.Fd())
		}
		return func() {}, nil
	}

	return runUIWithDeps(ctx, mgr, a.Stdin, a.Stdout, th, true, cols, rows, time.Second, outFile, resizeCh, restore, makeRaw, func(c context.Context, list []runtime.ContainerInfo) UIStatus {
		return FetchUIStatus(c, mgr.Config, list)
	})
}

type uiKeyEvent struct {
	key tui.Key
	err error
}

func runUIWithIO(
	ctx context.Context,
	mgr *container.Manager,
	in io.Reader,
	out io.Writer,
	th tui.Theme,
	isTTY bool,
	cols, rows int,
	refreshInterval time.Duration,
	sizeFile *os.File,
	resizeCh <-chan struct{},
	restore func(),
	makeRaw func() (func(), error),
) error {
	return runUIWithDeps(ctx, mgr, in, out, th, isTTY, cols, rows, refreshInterval, sizeFile, resizeCh, restore, makeRaw, func(c context.Context, list []runtime.ContainerInfo) UIStatus {
		return FetchUIStatus(c, mgr.Config, list)
	})
}

func runUIWithDeps(
	ctx context.Context,
	mgr *container.Manager,
	in io.Reader,
	out io.Writer,
	th tui.Theme,
	isTTY bool,
	cols, rows int,
	refreshInterval time.Duration,
	sizeFile *os.File,
	resizeCh <-chan struct{},
	restore func(),
	makeRaw func() (func(), error),
	statusFn StatusProvider,
) error {
	if cols <= 0 {
		cols = 80
	}
	if rows <= 0 {
		rows = 24
	}
	if refreshInterval <= 0 {
		refreshInterval = time.Second
	}

	region := tui.NewInlineRegion(out, th, isTTY)
	defer region.Clear()

	list, err := mgr.List(ctx, true)
	if err != nil {
		return err
	}
	var uiStatus UIStatus
	if statusFn != nil {
		uiStatus = statusFn(ctx, list)
	}

	cursor := 0
	offset := 0
	showInfo := false
	statusMsg := ""

	render := func() {
		if sizeFile != nil {
			c, r := tui.Size(sizeFile.Fd())
			if c > 0 {
				cols = c
			}
			if r > 0 {
				rows = r
			}
		}
		lines := buildUILinesWithStatus(list, uiStatus, cursor, &offset, showInfo, statusMsg, cols, rows, th)
		region.Render(lines, cols)
	}

	render()

	// Handshake-driven key reader so Exec() never races with ReadKey() on stdin.
	nextKeyCh := make(chan struct{})
	keyCh := make(chan uiKeyEvent, 1)
	go func() {
		for range nextKeyCh {
			k, err := tui.ReadKey(in)
			keyCh <- uiKeyEvent{key: k, err: err}
		}
	}()
	defer close(nextKeyCh)

	requestKey := func() {
		select {
		case nextKeyCh <- struct{}{}:
		case <-ctx.Done():
		}
	}
	requestKey()

	ticker := time.NewTicker(refreshInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil

		case <-resizeCh:
			render()

		case <-ticker.C:
			if updated, err := mgr.List(ctx, true); err == nil {
				list = updated
				if cursor >= len(list) {
					cursor = len(list) - 1
				}
				if cursor < 0 {
					cursor = 0
				}
			}
			if statusFn != nil {
				uiStatus = statusFn(ctx, list)
			}
			render()

		case ev := <-keyCh:
			if ev.err != nil {
				if ev.err == io.EOF {
					return nil
				}
				return ev.err
			}

			k := ev.key
			switch {
			case k.Kind == tui.KeyEsc || k.Kind == tui.KeyCtrlC || (k.Kind == tui.KeyRune && k.Rune == 'q'):
				return nil

			case k.Kind == tui.KeyUp || k.Kind == tui.KeyCtrlP || (k.Kind == tui.KeyRune && k.Rune == 'k'):
				if cursor > 0 {
					cursor--
				}
				statusMsg = ""
				render()

			case k.Kind == tui.KeyDown || k.Kind == tui.KeyCtrlN || (k.Kind == tui.KeyRune && k.Rune == 'j'):
				if cursor+1 < len(list) {
					cursor++
				}
				statusMsg = ""
				render()

			case k.Kind == tui.KeyRune && k.Rune == 'i':
				showInfo = !showInfo
				render()

			case k.Kind == tui.KeyRune && k.Rune == 'r':
				if updated, err := mgr.List(ctx, true); err != nil {
					statusMsg = fmt.Sprintf("refresh error: %v", err)
				} else {
					list = updated
					if statusFn != nil {
						uiStatus = statusFn(ctx, list)
					}
					statusMsg = "refreshed"
				}
				render()

			case k.Kind == tui.KeyRune && k.Rune == 's':
				if len(list) > 0 && cursor < len(list) {
					sel := list[cursor]
					engName := engagementName(sel)
					if strings.EqualFold(sel.State, "running") {
						if err := mgr.Stop(ctx, sel.Name); err != nil {
							statusMsg = fmt.Sprintf("stop %s: %v", engName, err)
						} else {
							statusMsg = fmt.Sprintf("stopped %s", engName)
						}
					} else {
						if err := mgr.Runtime.Start(ctx, sel.Name); err != nil {
							statusMsg = fmt.Sprintf("start %s: %v", engName, err)
						} else {
							statusMsg = fmt.Sprintf("started %s", engName)
						}
					}
					if updated, err := mgr.List(ctx, true); err == nil {
						list = updated
					}
				}
				render()

			case k.Kind == tui.KeyRune && (k.Rune == 'x' || k.Rune == 'e'):
				if len(list) > 0 && cursor < len(list) {
					sel := list[cursor]
					engName := engagementName(sel)
					region.Clear()
					if restore != nil {
						restore()
					}
					execErr := mgr.Exec(ctx, engName, nil)
					if makeRaw != nil {
						if newRestore, err := makeRaw(); err == nil {
							restore = newRestore
						}
					}
					if execErr != nil {
						statusMsg = fmt.Sprintf("exec %s: %v", engName, execErr)
					} else {
						statusMsg = ""
					}
					if updated, err := mgr.List(ctx, true); err == nil {
						list = updated
					}
					render()
				}
			}

			requestKey()
		}
	}
}

func engagementName(c runtime.ContainerInfo) string {
	if eng := c.Labels[container.LabelName]; eng != "" {
		return eng
	}
	return container.EngagementName(c.Name)
}

func buildUILines(
	list []runtime.ContainerInfo,
	cursor int,
	offset *int,
	showInfo bool,
	statusMsg string,
	cols, rows int,
	th tui.Theme,
) []string {
	return buildUILinesWithStatus(list, UIStatus{}, cursor, offset, showInfo, statusMsg, cols, rows, th)
}

func buildUILinesWithStatus(
	list []runtime.ContainerInfo,
	uiStatus UIStatus,
	cursor int,
	offset *int,
	showInfo bool,
	statusMsg string,
	cols, rows int,
	th tui.Theme,
) []string {
	maxRows := rows - 7
	if showInfo {
		maxRows -= 6
	}
	if maxRows > 12 {
		maxRows = 12
	}
	if maxRows < 1 {
		maxRows = 1
	}

	if cursor >= len(list) {
		cursor = len(list) - 1
	}
	if cursor < 0 {
		cursor = 0
	}
	if cursor < *offset {
		*offset = cursor
	}
	if cursor >= *offset+maxRows {
		*offset = cursor - maxRows + 1
	}
	if *offset < 0 {
		*offset = 0
	}

	lines := make([]string, 0, maxRows+10)

	// 1. Header line + OPSEC/Trace status strip.
	title := "aits ui"
	meta := "[1s]"
	hints := "[s:start/stop  x:exec  i:info  r:refresh  q:quit]"
	header := title + "  " + meta + "  " + hints
	if th.Color() {
		header = th.Primary(title) + "  " + th.Accent(meta) + "  " + th.Dim(hints)
	}
	lines = append(lines, tui.Truncate(header, cols))
	lines = append(lines, formatStatusStrip(uiStatus, list, cols, th))

	// 2. Top hairline rule.
	lines = append(lines, tui.Rule(cols, th))

	// 3. Container rows.
	if len(list) == 0 {
		msg := "  (no AITS containers found)"
		if th.Color() {
			msg = th.Dim(msg)
		}
		lines = append(lines, tui.Truncate(msg, cols))
	} else {
		end := *offset + maxRows
		if end > len(list) {
			end = len(list)
		}
		vis := list[*offset:end]
		tableRows := make([][]string, len(vis))
		for i, c := range vis {
			engName := engagementName(c)
			featStr := containerFeatures(c)
			profStr := c.Labels[container.LabelProfile]
			if profStr == "" {
				profStr = "-"
			}
			ipStr := c.IPAddress
			if ipStr == "" {
				ipStr = "-"
			}
			tableRows[i] = []string{
				th.Primary(engName),
				styleState(th, c.State),
				th.Muted(c.Image),
				th.Muted(profStr),
				th.Muted(featStr),
				th.Muted(ipStr),
				th.Muted(c.Status),
			}
		}

		tblCols := []tui.Column{
			{Header: "NAME", Priority: tui.P0, MinWidth: 8},
			{Header: "STATE", Priority: tui.P0, MinWidth: 7},
			{Header: "IMAGE", Priority: tui.P1, MinWidth: 12},
			{Header: "PROFILE", Priority: tui.P2, MinWidth: 8},
			{Header: "FEATURES", Priority: tui.P1, MinWidth: 8},
			{Header: "IP", Priority: tui.P2, MinWidth: 7},
			{Header: "STATUS", Priority: tui.P1, MinWidth: 8},
		}

		innerW := cols - 2
		if innerW < 10 {
			innerW = 10
		}
		rendered := (tui.Table{
			Columns: tblCols,
			Rows:    tableRows,
			Theme:   th,
			Plain:   true,
		}).RenderLines(innerW)

		// rendered[0] is the column header; data rows start at rendered[1].
		for i := 1; i < len(rendered); i++ {
			idx := *offset + (i - 1)
			rowLine := rendered[i]
			prefix := "  "
			if idx == cursor {
				prefix = "› "
				if th.Color() {
					prefix = th.Accent("› ")
				}
			}
			lines = append(lines, tui.Truncate(prefix+rowLine, cols))
		}
	}

	// 4. Bottom hairline rule.
	lines = append(lines, tui.Rule(cols, th))

	// 5. 1-line selected container detail.
	detail := "selected: -"
	if len(list) > 0 && cursor < len(list) {
		sel := list[cursor]
		ws := sel.Labels[container.LabelWorkspace]
		if ws == "" {
			ws = "-"
		} else {
			ws += " -> /workspace"
		}
		shell := sel.Labels["aits.shell"]
		if shell == "" {
			shell = "/usr/bin/fish"
		}
		logMethod := "-"
		if sel.Labels[container.LabelLog] == "true" {
			logMethod = sel.Labels[container.LabelLogMethod]
			if logMethod == "" {
				logMethod = "asciinema"
			}
		}
		detail = fmt.Sprintf("ws:%s  shell:%s  log:%s", ws, shell, logMethod)
		if statusMsg != "" {
			detail += "  [" + statusMsg + "]"
		}
	}
	if th.Color() {
		detail = th.Dim(detail)
	}
	lines = append(lines, tui.Truncate(detail, cols))

	// 6. Optional inline info details toggled by 'i'.
	if showInfo && len(list) > 0 && cursor < len(list) {
		sel := list[cursor]
		const keyW = 10
		lines = append(lines, tui.KVLine("Container", engagementName(sel)+" ("+sel.Name+")", keyW, cols, th))
		lines = append(lines, tui.KVLine("ID", sel.ID, keyW, cols, th))
		if sel.Network != "" {
			lines = append(lines, tui.KVLine("Network", sel.Network, keyW, cols, th))
		}
		if sel.IPAddress != "" {
			lines = append(lines, tui.KVLine("IP", sel.IPAddress, keyW, cols, th))
		}
		if feat := containerFeatures(sel); feat != "-" {
			lines = append(lines, tui.KVLine("Features", feat, keyW, cols, th))
		}
		if uiStatus.Oracle.SocketPath != "" {
			oracleDesc := "offline"
			if uiStatus.Oracle.Reachable {
				state := "off"
				if uiStatus.Oracle.OracleEnabled {
					state = "on"
				}
				eng := uiStatus.Oracle.Engagement
				if eng == "" {
					eng = "-"
				}
				oracleDesc = fmt.Sprintf("%s (eng:%s, posture:%s, burst:%d/m)", state, eng, uiStatus.Oracle.Posture, uiStatus.Oracle.BurstRate1m)
			}
			lines = append(lines, tui.KVLine("Oracle", oracleDesc, keyW, cols, th))
		}
	}

	return lines
}

func containerFeatures(c runtime.ContainerInfo) string {
	var flags []string
	if c.Labels[container.LabelVPN] != "" {
		flags = append(flags, "vpn:"+c.Labels[container.LabelVPN])
	}
	if c.Labels[container.LabelGUI] != "" {
		flags = append(flags, "gui:"+c.Labels[container.LabelGUI])
	}
	if c.Labels[container.LabelDesktop] == "true" {
		flags = append(flags, "desktop:"+c.Labels[container.LabelDesktopPort])
	}
	if c.Labels[container.LabelLog] == "true" {
		flags = append(flags, "log")
	}
	if len(flags) == 0 {
		return "-"
	}
	return strings.Join(flags, ",")
}
