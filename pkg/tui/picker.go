package tui

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// ErrCanceled is returned when the user cancels the picker with Esc or Ctrl-C.
var ErrCanceled = errors.New("picker canceled")

// PickerItem represents a selectable entry in an inline Picker.
type PickerItem struct {
	ID            string
	Columns       []string
	Preview       string
	MaskedPreview string
	SearchText    string
}

// PickerConfig configures an inline /dev/tty Picker.
type PickerConfig struct {
	Title       string
	Items       []PickerItem
	AllowReveal bool
	Theme       Theme
}

// Picker renders a compact inline selector without entering the alternate screen.
type Picker struct {
	cfg PickerConfig
}

// NewPicker creates a Picker with the given configuration.
func NewPicker(cfg PickerConfig) *Picker {
	return &Picker{cfg: cfg}
}

// RunTTY opens /dev/tty, enables raw mode, watches for SIGWINCH, and runs the picker.
func (p *Picker) RunTTY() (PickerItem, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return PickerItem{}, err
	}
	defer tty.Close()

	restore, err := MakeRaw(tty.Fd())
	if err != nil {
		return PickerItem{}, err
	}
	defer restore()

	resizeCh, stopResize := WatchResize()
	defer stopResize()

	cols, rows := Size(tty.Fd())
	if p.cfg.Theme.Mode == ColorNone && ColorEnabled(tty) {
		p.cfg.Theme = DetectTheme(tty)
	}
	return p.runWithIO(tty, tty, cols, rows, func() (int, int) {
		return Size(tty.Fd())
	}, resizeCh)
}

// RunWithIO runs the picker deterministically against the provided reader, writer,
// and terminal dimensions.
func (p *Picker) RunWithIO(in io.Reader, out io.Writer, width, height int) (PickerItem, error) {
	return p.runWithIO(in, out, width, height, nil, nil)
}

func (p *Picker) runWithIO(in io.Reader, out io.Writer, width, height int, sizeFn func() (int, int), resizeCh <-chan struct{}) (PickerItem, error) {
	if width <= 0 {
		width = 80
	}
	if height <= 0 {
		height = 24
	}

	calcMaxRows := func(h int) int {
		m := h - 6
		if m > 10 {
			m = 10
		}
		if m < 1 {
			m = 1
		}
		return m
	}

	var query []rune
	cursor := 0
	offset := 0
	revealed := false
	prevLines := 0

	clearRegion := func() {
		if prevLines > 0 {
			_, _ = fmt.Fprintf(out, "\r\x1b[%dA\x1b[J", prevLines)
			prevLines = 0
		}
	}

	renderFrame := func() {
		if sizeFn != nil {
			if w, h := sizeFn(); w > 0 && h > 0 {
				width, height = w, h
			}
		}
		maxRows := calcMaxRows(height)
		filtered := p.filter(string(query))
		if cursor >= len(filtered) {
			cursor = len(filtered) - 1
		}
		if cursor < 0 {
			cursor = 0
		}
		if cursor < offset {
			offset = cursor
		}
		if cursor >= offset+maxRows {
			offset = cursor - maxRows + 1
		}
		if offset < 0 {
			offset = 0
		}

		lines := p.renderLines(filtered, query, cursor, offset, maxRows, revealed, width)
		var buf strings.Builder
		if prevLines > 0 {
			fmt.Fprintf(&buf, "\r\x1b[%dA\x1b[J", prevLines)
		}
		for _, line := range lines {
			buf.WriteString(line)
			buf.WriteString("\r\n")
		}
		_, _ = io.WriteString(out, buf.String())
		prevLines = len(lines)
	}

	type keyEv struct {
		key Key
		err error
	}
	var nextKeyCh chan struct{}
	var keyCh chan keyEv
	if resizeCh != nil {
		nextKeyCh = make(chan struct{})
		keyCh = make(chan keyEv, 1)
		go func() {
			for range nextKeyCh {
				k, err := ReadKey(in)
				keyCh <- keyEv{key: k, err: err}
			}
		}()
		defer close(nextKeyCh)
	}

	readNextKey := func() (Key, error) {
		if resizeCh == nil {
			return ReadKey(in)
		}
		nextKeyCh <- struct{}{}
		for {
			select {
			case <-resizeCh:
				renderFrame()
			case ev := <-keyCh:
				return ev.key, ev.err
			}
		}
	}

	for {
		renderFrame()

		k, err := readNextKey()
		if err != nil {
			clearRegion()
			if err == io.EOF {
				return PickerItem{}, ErrCanceled
			}
			return PickerItem{}, err
		}

		filtered := p.filter(string(query))
		maxRows := calcMaxRows(height)

		switch k.Kind {
		case KeyEsc, KeyCtrlC:
			clearRegion()
			return PickerItem{}, ErrCanceled
		case KeyEnter:
			if len(filtered) > 0 {
				if cursor >= len(filtered) {
					cursor = len(filtered) - 1
				}
				chosen := filtered[cursor]
				clearRegion()
				return chosen, nil
			}
		case KeyUp, KeyCtrlP:
			if cursor > 0 {
				cursor--
			}
		case KeyDown, KeyCtrlN:
			if cursor+1 < len(filtered) {
				cursor++
			}
		case KeyPageUp:
			cursor -= maxRows
			if cursor < 0 {
				cursor = 0
			}
		case KeyPageDown:
			if len(filtered) > 0 {
				cursor += maxRows
				if cursor >= len(filtered) {
					cursor = len(filtered) - 1
				}
			}
		case KeyHome:
			cursor = 0
		case KeyEnd:
			if len(filtered) > 0 {
				cursor = len(filtered) - 1
			}
		case KeyTab, KeyCtrlR:
			if p.cfg.AllowReveal {
				revealed = !revealed
			}
		case KeyBackspace:
			if len(query) > 0 {
				query = query[:len(query)-1]
				cursor = 0
				offset = 0
			}
		case KeyCtrlU:
			if len(query) > 0 {
				query = nil
				cursor = 0
				offset = 0
			}
		case KeyRune:
			query = append(query, k.Rune)
			cursor = 0
			offset = 0
		}
	}
}

func (p *Picker) filter(q string) []PickerItem {
	if q == "" {
		return p.cfg.Items
	}
	lq := strings.ToLower(q)
	out := make([]PickerItem, 0, len(p.cfg.Items))
	for _, it := range p.cfg.Items {
		hay := it.SearchText
		if hay == "" {
			hay = it.ID + " " + strings.Join(it.Columns, " ")
		}
		if strings.Contains(strings.ToLower(hay), lq) {
			out = append(out, it)
		}
	}
	return out
}

func (p *Picker) renderLines(filtered []PickerItem, query []rune, cursor, offset, maxRows int, revealed bool, width int) []string {
	th := p.cfg.Theme
	lines := make([]string, 0, maxRows+5)

	// 1. Header line.
	title := p.cfg.Title
	if title == "" {
		title = "select"
	}
	hints := "[↑/↓ · type · Enter · Esc]"
	if p.cfg.AllowReveal {
		hints = "[↑/↓ · type · Tab/Ctrl+R reveal · Enter · Esc]"
	}
	header := title + "  " + hints
	if th.Color() {
		header = th.Primary(title) + "  " + th.Dim(hints)
	}
	lines = append(lines, Truncate(header, width))

	// 2. Filter line.
	filterLine := "Filter> " + string(query)
	if th.Color() {
		filterLine = th.Accent("Filter> ") + th.Primary(string(query))
	}
	lines = append(lines, Truncate(filterLine, width))

	// 3. Top hairline rule.
	lines = append(lines, Rule(width, th))

	// 4. Visible rows.
	if len(filtered) == 0 {
		msg := "  (no matches)"
		if th.Color() {
			msg = th.Dim(msg)
		}
		lines = append(lines, Truncate(msg, width))
	} else {
		end := offset + maxRows
		if end > len(filtered) {
			end = len(filtered)
		}
		for idx := offset; idx < end; idx++ {
			it := filtered[idx]
			rowText := strings.Join(it.Columns, "  ")
			if rowText == "" {
				rowText = it.ID
			}
			prefix := "  "
			if idx == cursor {
				prefix = "› "
				if th.Color() {
					prefix = th.Accent("› ")
					rowText = th.Surface(rowText)
				}
			} else if th.Color() {
				rowText = th.Muted(rowText)
			}
			lines = append(lines, Truncate(prefix+rowText, width))
		}
	}

	// 5. Bottom hairline rule.
	lines = append(lines, Rule(width, th))

	// 6. Preview + count footer.
	counter := fmt.Sprintf("[%d/%d]", len(filtered), len(p.cfg.Items))
	preview := ""
	if len(filtered) > 0 {
		sel := filtered[cursor]
		preview = sel.MaskedPreview
		if revealed || preview == "" {
			preview = sel.Preview
		}
	}
	revealTag := ""
	if p.cfg.AllowReveal {
		if revealed {
			revealTag = "[Tab:mask] "
		} else {
			revealTag = "[Tab:reveal] "
		}
	}
	rightMeta := revealTag + counter
	rightW := VisibleWidth(rightMeta)
	var footer string
	switch {
	case width <= rightW:
		footer = Truncate(rightMeta, width)
	case preview == "":
		footer = PadLeft(rightMeta, width)
	default:
		availPreview := width - rightW - 2
		if availPreview <= 0 {
			footer = PadLeft(rightMeta, width)
		} else {
			truncPreview := Truncate(preview, availPreview)
			gap := width - VisibleWidth(truncPreview) - rightW
			if gap < 2 {
				gap = 2
			}
			footer = truncPreview + strings.Repeat(" ", gap) + rightMeta
		}
	}
	if th.Color() {
		footer = th.Dim(footer)
	}
	lines = append(lines, Truncate(footer, width))

	return lines
}
