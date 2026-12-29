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
		defer func() {
			if restore != nil {
				restore()
			}
		}()
	}

	resizeCh, stopResize := tui.WatchResize()
	defer stopResize()

	cols, rows := tui.Size(outFile.Fd())
	th := tui.DetectTheme(outFile)

	makeRaw := func() (func(), error) {
		if inIsFile && tui.IsTTY(inFile) {
			r, err := tui.MakeRaw(inFile.Fd())
			if err == nil {
				restore = r
			}
			return r, err
		}
		return func() {}, nil
	}

	return runUIWithDeps(ctx, mgr, a.Stdin, a.Stdout, th, true, cols, rows, 2*time.Second, outFile, resizeCh, restore, makeRaw, func(c context.Context, list []runtime.ContainerInfo) UIStatus {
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

type uiMode int

const (
	uiModeNormal uiMode = iota
	uiModeFilter
	uiModeConfirmDelete
	uiModeNewImage
	uiModeNewName
)

type uiState struct {
	cursor        int
	offset        int
	showInfo      bool
	statusMsg     string
	mode          uiMode
	filterQuery   string
	confirmTarget runtime.ContainerInfo
	newAlias      string
	newName       string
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
		refreshInterval = 2 * time.Second
	}

	activeRestore := restore
	defer func() {
		if activeRestore != nil {
			activeRestore()
		}
	}()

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

	st := uiState{}

	visibleList := func() []runtime.ContainerInfo {
		return filterContainers(list, st.filterQuery)
	}

	clampCursor := func(vis []runtime.ContainerInfo) {
		if st.cursor >= len(vis) {
			st.cursor = len(vis) - 1
		}
		if st.cursor < 0 {
			st.cursor = 0
		}
	}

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
		lines := buildUILinesWithState(list, uiStatus, &st, cols, rows, th)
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

	inspected := make(map[string]bool)
	populateInspect := func() {
		if !st.showInfo {
			return
		}
		vis := visibleList()
		if len(vis) == 0 || st.cursor >= len(vis) {
			return
		}
		sel := vis[st.cursor]
		if sel.Name == "" || (sel.IPAddress != "" && sel.Network != "") || inspected[sel.Name] {
			return
		}
		inspected[sel.Name] = true
		if info, iErr := mgr.Runtime.Inspect(ctx, sel.Name); iErr == nil && info != nil {
			for idx := range list {
				if list[idx].Name == sel.Name {
					if list[idx].IPAddress == "" {
						list[idx].IPAddress = info.IPAddress
					}
					if list[idx].Network == "" {
						list[idx].Network = info.Network
					}
					break
				}
			}
		}
	}

	refresh := func() {
		if updated, err := mgr.List(ctx, true); err == nil {
			list = updated
			inspected = make(map[string]bool)
			clampCursor(visibleList())
			populateInspect()
		}
		if statusFn != nil {
			uiStatus = statusFn(ctx, list)
		}
	}

	for {
		select {
		case <-ctx.Done():
			return nil

		case <-resizeCh:
			render()

		case <-ticker.C:
			refresh()
			render()

		case ev := <-keyCh:
			if ev.err != nil {
				if ev.err == io.EOF {
					return nil
				}
				return ev.err
			}

			k := ev.key
			if k.Kind == tui.KeyCtrlC {
				return nil
			}

			vis := visibleList()
			maxRows := uiMaxRows(rows, st.showInfo, st.mode == uiModeFilter || st.filterQuery != "")

			switch st.mode {
			case uiModeFilter:
				switch k.Kind {
				case tui.KeyEsc:
					st.mode = uiModeNormal
					st.filterQuery = ""
					st.cursor = 0
					st.offset = 0
				case tui.KeyEnter:
					st.mode = uiModeNormal
				case tui.KeyBackspace:
					if len(st.filterQuery) > 0 {
						rn := []rune(st.filterQuery)
						st.filterQuery = string(rn[:len(rn)-1])
						st.cursor = 0
						st.offset = 0
					}
				case tui.KeyCtrlU:
					st.filterQuery = ""
					st.cursor = 0
					st.offset = 0
				case tui.KeyUp, tui.KeyCtrlP:
					if st.cursor > 0 {
						st.cursor--
					}
				case tui.KeyDown, tui.KeyCtrlN:
					if st.cursor+1 < len(vis) {
						st.cursor++
					}
				case tui.KeyPageUp:
					st.cursor -= maxRows
					if st.cursor < 0 {
						st.cursor = 0
					}
				case tui.KeyPageDown:
					if len(vis) > 0 {
						st.cursor += maxRows
						if st.cursor >= len(vis) {
							st.cursor = len(vis) - 1
						}
					}
				case tui.KeyHome:
					st.cursor = 0
				case tui.KeyEnd:
					if len(vis) > 0 {
						st.cursor = len(vis) - 1
					}
				case tui.KeyRune:
					st.filterQuery += string(k.Rune)
					st.cursor = 0
					st.offset = 0
				}
				render()

			case uiModeConfirmDelete:
				eng := engagementName(st.confirmTarget)
				switch {
				case k.Kind == tui.KeyEsc || (k.Kind == tui.KeyRune && (k.Rune == 'n' || k.Rune == 'N')):
					st.mode = uiModeNormal
					st.statusMsg = "canceled"
				case k.Kind == tui.KeyRune && (k.Rune == 'y' || k.Rune == 'Y' || k.Rune == 'w' || k.Rune == 'W'):
					wipe := k.Rune == 'w' || k.Rune == 'W'
					if err := mgr.Remove(ctx, st.confirmTarget.Name, true, wipe); err != nil {
						st.statusMsg = fmt.Sprintf("rm %s: %v", eng, err)
					} else if wipe {
						st.statusMsg = fmt.Sprintf("removed %s (wiped)", eng)
					} else {
						st.statusMsg = fmt.Sprintf("removed %s", eng)
					}
					st.mode = uiModeNormal
					refresh()
				}
				render()

			case uiModeNewImage:
				aliasMap := map[rune]string{
					'1': "base",
					'2': "web",
					'3': "ad",
					'4': "osint",
					'5': "full",
				}
				switch {
				case k.Kind == tui.KeyEsc:
					st.mode = uiModeNormal
					st.statusMsg = "canceled"
				case k.Kind == tui.KeyEnter:
					st.newAlias = container.ImageBaseName(mgr.Config.DefaultImage)
					st.newName = ""
					st.mode = uiModeNewName
				case k.Kind == tui.KeyRune:
					if alias, ok := aliasMap[k.Rune]; ok {
						st.newAlias = alias
						st.newName = ""
						st.mode = uiModeNewName
					}
				}
				render()

			case uiModeNewName:
				switch k.Kind {
				case tui.KeyEsc:
					st.mode = uiModeNormal
					st.newName = ""
					st.statusMsg = "canceled"
				case tui.KeyBackspace:
					if len(st.newName) > 0 {
						rn := []rune(st.newName)
						st.newName = string(rn[:len(rn)-1])
					}
				case tui.KeyCtrlU:
					st.newName = ""
				case tui.KeyRune:
					st.newName += string(k.Rune)
				case tui.KeyEnter:
					name := strings.TrimSpace(st.newName)
					if name == "" {
						name = persistentBoxName(st.newAlias, func(cand string) bool {
							info, iErr := mgr.Runtime.Inspect(ctx, container.ContainerName(cand))
							return iErr == nil && info != nil
						})
					}
					region.Clear()
					if activeRestore != nil {
						activeRestore()
						activeRestore = nil
					}
					meta, err := mgr.Start(ctx, container.StartOptions{
						Name:   name,
						Image:  st.newAlias,
						Detach: true,
					})
					if makeRaw != nil {
						newRestore, rawErr := makeRaw()
						if rawErr != nil {
							return rawErr
						}
						activeRestore = newRestore
					}
					if err != nil {
						st.statusMsg = fmt.Sprintf("new %s: %v", name, err)
					} else {
						st.statusMsg = fmt.Sprintf("started %s (%s)", meta.EngagementName, meta.Image)
					}
					st.mode = uiModeNormal
					st.newName = ""
					refresh()
					if meta != nil {
						for idx, c := range visibleList() {
							if engagementName(c) == meta.EngagementName {
								st.cursor = idx
								break
							}
						}
					}
				}
				render()

			default: // uiModeNormal
				switch {
				case k.Kind == tui.KeyRune && (k.Rune == 'q' || k.Rune == 'Q'):
					return nil

				case k.Kind == tui.KeyEsc:
					if st.filterQuery != "" {
						st.filterQuery = ""
						st.cursor = 0
						st.offset = 0
						render()
					} else if st.showInfo {
						st.showInfo = false
						render()
					} else {
						return nil
					}

				case k.Kind == tui.KeyUp || k.Kind == tui.KeyCtrlP || (k.Kind == tui.KeyRune && k.Rune == 'k'):
					if st.cursor > 0 {
						st.cursor--
					}
					st.statusMsg = ""
					populateInspect()
					render()

				case k.Kind == tui.KeyDown || k.Kind == tui.KeyCtrlN || (k.Kind == tui.KeyRune && k.Rune == 'j'):
					if st.cursor+1 < len(vis) {
						st.cursor++
					}
					st.statusMsg = ""
					populateInspect()
					render()

				case k.Kind == tui.KeyPageUp:
					st.cursor -= maxRows
					if st.cursor < 0 {
						st.cursor = 0
					}
					st.statusMsg = ""
					populateInspect()
					render()

				case k.Kind == tui.KeyPageDown:
					if len(vis) > 0 {
						st.cursor += maxRows
						if st.cursor >= len(vis) {
							st.cursor = len(vis) - 1
						}
					}
					st.statusMsg = ""
					populateInspect()
					render()

				case k.Kind == tui.KeyHome:
					st.cursor = 0
					st.statusMsg = ""
					populateInspect()
					render()

				case k.Kind == tui.KeyEnd:
					if len(vis) > 0 {
						st.cursor = len(vis) - 1
					}
					st.statusMsg = ""
					populateInspect()
					render()

				case k.Kind == tui.KeyRune && k.Rune == '/':
					st.mode = uiModeFilter
					st.statusMsg = ""
					render()

				case k.Kind == tui.KeyRune && k.Rune == 'i':
					st.showInfo = !st.showInfo
					populateInspect()
					render()

				case k.Kind == tui.KeyRune && k.Rune == 'r':
					if updated, err := mgr.List(ctx, true); err != nil {
						st.statusMsg = fmt.Sprintf("refresh error: %v", err)
					} else {
						list = updated
						clampCursor(visibleList())
						if statusFn != nil {
							uiStatus = statusFn(ctx, list)
						}
						st.statusMsg = "refreshed"
					}
					render()

				case k.Kind == tui.KeyRune && k.Rune == 'n':
					st.mode = uiModeNewImage
					st.statusMsg = ""
					render()

				case k.Kind == tui.KeyRune && k.Rune == 'd':
					if len(vis) > 0 && st.cursor < len(vis) {
						st.confirmTarget = vis[st.cursor]
						st.mode = uiModeConfirmDelete
						st.statusMsg = ""
						render()
					}

				case k.Kind == tui.KeyRune && k.Rune == 's':
					if len(vis) > 0 && st.cursor < len(vis) {
						sel := vis[st.cursor]
						engName := engagementName(sel)
						if strings.EqualFold(sel.State, "running") {
							if err := mgr.Stop(ctx, sel.Name); err != nil {
								st.statusMsg = fmt.Sprintf("stop %s: %v", engName, err)
							} else {
								st.statusMsg = fmt.Sprintf("stopped %s", engName)
							}
						} else if strings.EqualFold(sel.State, "paused") {
							if err := mgr.Runtime.Unpause(ctx, sel.Name); err != nil {
								st.statusMsg = fmt.Sprintf("unpause %s: %v", engName, err)
							} else {
								st.statusMsg = fmt.Sprintf("unpaused %s", engName)
							}
						} else {
							if err := mgr.Runtime.Start(ctx, sel.Name); err != nil {
								st.statusMsg = fmt.Sprintf("start %s: %v", engName, err)
							} else {
								st.statusMsg = fmt.Sprintf("started %s", engName)
							}
						}
						refresh()
					}
					render()

				case k.Kind == tui.KeyEnter || (k.Kind == tui.KeyRune && (k.Rune == 'x' || k.Rune == 'e')):
					if len(vis) > 0 && st.cursor < len(vis) {
						sel := vis[st.cursor]
						engName := engagementName(sel)
						ctrName := sel.Name
						if ctrName == "" {
							ctrName = container.ContainerName(engName)
						}
						if strings.EqualFold(sel.State, "paused") {
							if unpauseErr := mgr.Runtime.Unpause(ctx, ctrName); unpauseErr != nil {
								st.statusMsg = fmt.Sprintf("unpause %s: %v", engName, unpauseErr)
								refresh()
								render()
								break
							}
						} else if !strings.EqualFold(sel.State, "running") {
							if startErr := mgr.Runtime.Start(ctx, ctrName); startErr != nil {
								st.statusMsg = fmt.Sprintf("start %s: %v", engName, startErr)
								refresh()
								render()
								break
							}
						}
						shell := sel.Labels[container.LabelShell]
						if shell == "" {
							shell = mgr.Config.Shell
						}
						region.Clear()
						if activeRestore != nil {
							activeRestore()
							activeRestore = nil
						}
						execErr := mgr.Exec(ctx, engName, container.InteractiveShellCommand(shell, true))
						if makeRaw != nil {
							newRestore, rawErr := makeRaw()
							if rawErr != nil {
								return rawErr
							}
							activeRestore = newRestore
						}
						if execErr != nil {
							st.statusMsg = fmt.Sprintf("exec %s: %v", engName, execErr)
						} else {
							st.statusMsg = ""
						}
						refresh()
						render()
					}
				}
			}

			requestKey()
		}
	}
}

func uiMaxRows(rows int, showInfo, hasFilterBar bool) int {
	reserved := 8
	if hasFilterBar {
		reserved++
	}
	if showInfo {
		reserved += 6
	}
	maxRows := rows - reserved
	if maxRows < 1 {
		maxRows = 1
	}
	return maxRows
}

func filterContainers(list []runtime.ContainerInfo, query string) []runtime.ContainerInfo {
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" {
		return list
	}
	out := make([]runtime.ContainerInfo, 0, len(list))
	for _, c := range list {
		if strings.Contains(strings.ToLower(engagementName(c)), q) ||
			strings.Contains(strings.ToLower(c.Name), q) ||
			strings.Contains(strings.ToLower(c.Image), q) ||
			strings.Contains(strings.ToLower(c.State), q) ||
			strings.Contains(strings.ToLower(c.Labels[container.LabelProfile]), q) {
			out = append(out, c)
		}
	}
	return out
}

func persistentBoxName(alias string, exists func(string) bool) string {
	base := container.ImageBaseName(alias)
	for i := 1; i <= 99; i++ {
		cand := fmt.Sprintf("%s-%d", base, i)
		if exists == nil || !exists(cand) {
			return cand
		}
	}
	return fmt.Sprintf("%s-%d", base, time.Now().Unix()%10000)
}

func engagementName(c runtime.ContainerInfo) string {
	if eng := c.Labels[container.LabelName]; eng != "" {
		return eng
	}
	return container.EngagementName(c.Name)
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
	st := uiState{
		cursor:    cursor,
		offset:    *offset,
		showInfo:  showInfo,
		statusMsg: statusMsg,
	}
	lines := buildUILinesWithState(list, uiStatus, &st, cols, rows, th)
	*offset = st.offset
	return lines
}

func buildUILinesWithState(
	all []runtime.ContainerInfo,
	uiStatus UIStatus,
	st *uiState,
	cols, rows int,
	th tui.Theme,
) []string {
	hasFilterBar := st.mode == uiModeFilter || st.filterQuery != ""
	maxRows := uiMaxRows(rows, st.showInfo, hasFilterBar)
	list := filterContainers(all, st.filterQuery)

	if st.cursor >= len(list) {
		st.cursor = len(list) - 1
	}
	if st.cursor < 0 {
		st.cursor = 0
	}
	if st.cursor < st.offset {
		st.offset = st.cursor
	}
	if st.cursor >= st.offset+maxRows {
		st.offset = st.cursor - maxRows + 1
	}
	if st.offset < 0 {
		st.offset = 0
	}

	lines := make([]string, 0, maxRows+12)

	// 1. Header line + OPSEC/Trace status strip.
	title := "aits ui"
	meta := "[2s]"
	hints := "[Enter:exec  s:start/stop  n:new  d:rm  /:filter  i:info  r:refresh  q:quit]"
	header := title + "  " + meta + "  " + hints
	if th.Color() {
		header = th.Primary(title) + "  " + th.Accent(meta) + "  " + th.Dim(hints)
	}
	lines = append(lines, tui.Truncate(header, cols))
	lines = append(lines, formatStatusStrip(uiStatus, all, cols, th))

	// 2. Top hairline rule.
	lines = append(lines, tui.Rule(cols, th))

	// 2b. Optional filter bar.
	if hasFilterBar {
		var fLine string
		if st.mode == uiModeFilter {
			fLine = fmt.Sprintf("Filter> %s_  [Enter:apply  Esc:clear]", st.filterQuery)
		} else {
			fLine = fmt.Sprintf("Filter: %s  [Esc:clear]", st.filterQuery)
		}
		if th.Color() {
			if st.mode == uiModeFilter {
				fLine = th.Accent("Filter> ") + th.Primary(st.filterQuery+"_") + "  " + th.Dim("[Enter:apply  Esc:clear]")
			} else {
				fLine = th.Accent("Filter: ") + th.Primary(st.filterQuery) + "  " + th.Dim("[Esc:clear]")
			}
		}
		lines = append(lines, tui.Truncate(fLine, cols))
	}

	// 3. Container rows.
	end := 0
	if len(list) == 0 {
		msg := "  (no AITS containers found)"
		if st.filterQuery != "" && len(all) > 0 {
			msg = "  (no matching containers)"
		}
		if th.Color() {
			msg = th.Dim(msg)
		}
		lines = append(lines, tui.Truncate(msg, cols))
	} else {
		end = st.offset + maxRows
		if end > len(list) {
			end = len(list)
		}
		vis := list[st.offset:end]
		hasIP := false
		for _, c := range vis {
			if c.IPAddress != "" {
				hasIP = true
				break
			}
		}
		tableRows := make([][]string, len(vis))
		for i, c := range vis {
			engName := engagementName(c)
			featStr := containerFeatures(c)
			profStr := c.Labels[container.LabelProfile]
			if profStr == "" {
				profStr = "-"
			}
			row := []string{
				th.Primary(engName),
				styleState(th, c.State),
				th.Muted(shortImageName(c.Image)),
				th.Muted(profStr),
				th.Muted(featStr),
			}
			if hasIP {
				ipStr := c.IPAddress
				if ipStr == "" {
					ipStr = "-"
				}
				row = append(row, th.Muted(ipStr))
			}
			row = append(row, th.Muted(c.Status))
			tableRows[i] = row
		}

		tblCols := []tui.Column{
			{Header: "NAME", Priority: tui.P0, MinWidth: 8},
			{Header: "STATE", Priority: tui.P0, MinWidth: 7},
			{Header: "IMAGE", Priority: tui.P1, MinWidth: 12},
			{Header: "PROFILE", Priority: tui.P2, MinWidth: 8},
			{Header: "FEATURES", Priority: tui.P1, MinWidth: 8},
		}
		if hasIP {
			tblCols = append(tblCols, tui.Column{Header: "IP", Priority: tui.P2, MinWidth: 7})
		}
		tblCols = append(tblCols, tui.Column{Header: "STATUS", Priority: tui.P1, MinWidth: 8})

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
		if len(rendered) > 0 {
			lines = append(lines, tui.Truncate("  "+rendered[0], cols))
		}
		for i := 1; i < len(rendered); i++ {
			idx := st.offset + (i - 1)
			rowLine := rendered[i]
			prefix := "  "
			if idx == st.cursor {
				prefix = "› "
				if th.Color() {
					prefix = th.Accent("› ")
					rowLine = th.Surface(tui.StripANSI(rowLine))
				}
			}
			lines = append(lines, tui.Truncate(prefix+rowLine, cols))
		}
	}

	// 4. Bottom hairline rule.
	lines = append(lines, tui.Rule(cols, th))

	// 5. 1-line selected container detail or inline action prompt.
	var detail string
	switch st.mode {
	case uiModeConfirmDelete:
		detail = fmt.Sprintf("remove %s? [y:rm  w:rm+wipe  n/Esc:cancel]", engagementName(st.confirmTarget))
		if th.Color() {
			detail = th.Warn(detail)
		}
	case uiModeNewImage:
		detail = "new box image [1:base  2:web  3:ad  4:osint  5:full  Esc:cancel]:"
		if th.Color() {
			detail = th.Accent(detail)
		}
	case uiModeNewName:
		detail = fmt.Sprintf("new %s name (empty = %s-1): %s_  [Enter:create  Esc:cancel]", st.newAlias, st.newAlias, st.newName)
		if th.Color() {
			detail = th.Accent(detail)
		}
	default:
		detail = "selected: -"
		if len(list) > 0 && st.cursor < len(list) {
			sel := list[st.cursor]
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
		}
		if len(list) > maxRows {
			detail = fmt.Sprintf("[%d-%d/%d]  %s", st.offset+1, end, len(list), detail)
		}
		if st.statusMsg != "" {
			if th.Color() {
				detail = th.Accent("["+st.statusMsg+"]") + "  " + th.Dim(detail)
			} else {
				detail = "[" + st.statusMsg + "]  " + detail
			}
		} else if th.Color() {
			detail = th.Dim(detail)
		}
	}
	lines = append(lines, tui.Truncate(detail, cols))

	// 6. Optional inline info details toggled by 'i'.
	if st.showInfo && len(list) > 0 && st.cursor < len(list) {
		sel := list[st.cursor]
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

func shortImageName(img string) string {
	for _, prefix := range []string{"ghcr.io/structuredstanza/aits-", "localhost/aits/"} {
		if strings.HasPrefix(img, prefix) {
			return strings.TrimPrefix(img, prefix)
		}
	}
	return img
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
