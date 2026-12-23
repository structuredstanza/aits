package tui

import (
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
)

// Priority controls responsive column dropping when terminal width is constrained.
type Priority int

const (
	// P0 columns are never dropped (only shrunk if absolutely required).
	P0 Priority = iota
	// P1 columns are dropped after P2 columns when width is tight.
	P1
	// P2 columns are dropped first when width is tight.
	P2
)

// Column describes a single table column.
type Column struct {
	Header     string
	Priority   Priority
	MinWidth   int
	MaxWidth   int
	RightAlign bool
}

// Table renders responsive, non-wrapping inline tables.
type Table struct {
	Columns []Column
	Rows    [][]string
	Theme   Theme
	Gap     int  // spaces between columns; defaults to 2
	Plain   bool // omits decorative hairline rule for pipeable output
}

// Render formats the table to fit within width columns without line wrapping.
func (t Table) Render(width int) string {
	lines := t.RenderLines(width)
	if len(lines) == 0 {
		return ""
	}
	return strings.Join(lines, "\n")
}

// RenderLines formats the table as individual lines, each guaranteed to have
// VisibleWidth <= width (when width > 0).
func (t Table) RenderLines(width int) []string {
	if len(t.Columns) == 0 || width <= 0 {
		return nil
	}

	gap := t.Gap
	if gap <= 0 {
		gap = 2
	}

	active, widths, usedGap := t.budget(width, gap)
	if len(active) == 0 {
		return nil
	}

	lines := make([]string, 0, len(t.Rows)+2)

	// Header line.
	headerCells := make([]string, len(active))
	for i, colIdx := range active {
		col := t.Columns[colIdx]
		cell := Truncate(col.Header, widths[i])
		if col.RightAlign {
			cell = PadLeft(cell, widths[i])
		} else if i < len(active)-1 {
			cell = PadRight(cell, widths[i])
		}
		if t.Theme.Color() {
			cell = t.Theme.Dim(cell)
		}
		headerCells[i] = cell
	}
	headerLine := strings.Join(headerCells, strings.Repeat(" ", usedGap))
	headerLine = Truncate(headerLine, width)
	lines = append(lines, headerLine)

	// 1px hairline rule (omitted in plain / non-TTY mode).
	if !t.Plain && t.Theme.Color() {
		lines = append(lines, Rule(width, t.Theme))
	}

	// Data rows.
	sep := strings.Repeat(" ", usedGap)
	for _, row := range t.Rows {
		cells := make([]string, len(active))
		for i, colIdx := range active {
			col := t.Columns[colIdx]
			raw := ""
			if colIdx < len(row) {
				raw = row[colIdx]
			}
			cell := Truncate(raw, widths[i])
			if col.RightAlign {
				cell = PadLeft(cell, widths[i])
			} else if i < len(active)-1 {
				cell = PadRight(cell, widths[i])
			}
			cells[i] = cell
		}
		line := strings.Join(cells, sep)
		if VisibleWidth(line) > width {
			line = Truncate(line, width)
		}
		lines = append(lines, line)
	}

	return lines
}

func (t Table) budget(width, gap int) (active []int, widths []int, usedGap int) {
	n := len(t.Columns)
	nat := make([]int, n)
	minW := make([]int, n)

	for j, col := range t.Columns {
		w := VisibleWidth(col.Header)
		for _, row := range t.Rows {
			if j < len(row) {
				if cw := VisibleWidth(row[j]); cw > w {
					w = cw
				}
			}
		}
		if col.MinWidth > w {
			w = col.MinWidth
		}
		if col.MaxWidth > 0 && w > col.MaxWidth {
			w = col.MaxWidth
		}
		if w < 1 {
			w = 1
		}
		nat[j] = w

		mw := col.MinWidth
		if mw <= 0 {
			hw := VisibleWidth(col.Header)
			if hw < 1 {
				hw = 1
			}
			mw = hw
			if mw > nat[j] {
				mw = nat[j]
			}
		}
		if col.MaxWidth > 0 && mw > col.MaxWidth {
			mw = col.MaxWidth
		}
		if mw < 1 {
			mw = 1
		}
		minW[j] = mw
	}

	active = make([]int, n)
	for i := 0; i < n; i++ {
		active[i] = i
	}

	totalMin := func(cols []int, g int) int {
		if len(cols) == 0 {
			return 0
		}
		sum := g * (len(cols) - 1)
		for _, idx := range cols {
			sum += minW[idx]
		}
		return sum
	}

	// Drop P2 then P1 columns from right to left until min widths fit.
	for _, prio := range []Priority{P2, P1} {
		for totalMin(active, gap) > width {
			dropPos := -1
			for i := len(active) - 1; i >= 0; i-- {
				if t.Columns[active[i]].Priority == prio {
					dropPos = i
					break
				}
			}
			if dropPos < 0 {
				break
			}
			active = append(active[:dropPos], active[dropPos+1:]...)
		}
	}

	usedGap = gap
	if len(active) > 1 && totalMin(active, usedGap) > width && usedGap > 1 {
		usedGap = 1
	}

	widths = make([]int, len(active))
	totalGap := 0
	if len(active) > 1 {
		totalGap = usedGap * (len(active) - 1)
	}
	avail := width - totalGap
	if avail < len(active) {
		avail = len(active)
	}

	// Start with minW (or shrink proportionally if even P0 minW exceeds avail).
	sumMin := 0
	for _, idx := range active {
		sumMin += minW[idx]
	}

	if sumMin <= avail {
		for i, idx := range active {
			widths[i] = minW[idx]
		}
		slack := avail - sumMin
		// Distribute slack toward natural widths.
		for slack > 0 {
			grew := false
			for i, idx := range active {
				if slack == 0 {
					break
				}
				if widths[i] < nat[idx] {
					widths[i]++
					slack--
					grew = true
				}
			}
			if !grew {
				break
			}
		}
	} else {
		// Tight fallback: allocate at least 1 col per P0 column within avail.
		for i := range active {
			widths[i] = 1
		}
		rem := avail - len(active)
		for rem > 0 {
			grew := false
			for i, idx := range active {
				if rem == 0 {
					break
				}
				if widths[i] < minW[idx] {
					widths[i]++
					rem--
					grew = true
				}
			}
			if !grew {
				break
			}
		}
	}

	return active, widths, usedGap
}

// DetectRenderContext returns the Theme, terminal width, and whether w is a TTY.
// For non-TTY writers it defaults to 120 columns (or $COLUMNS if positive).
func DetectRenderContext(w io.Writer) (Theme, int, bool) {
	if f, ok := w.(*os.File); ok {
		th := DetectTheme(f)
		isTTY := IsTTY(f)
		cols, _ := Size(f.Fd())
		if cols <= 0 {
			cols = 80
		}
		return th, cols, isTTY
	}
	cols := 120
	if v, err := strconv.Atoi(os.Getenv("COLUMNS")); err == nil && v > 0 {
		cols = v
	}
	return PlainTheme(), cols, false
}

// RenderTable renders a responsive Table to w using DetectRenderContext.
func RenderTable(w io.Writer, cols []Column, rows [][]string) {
	th, width, isTTY := DetectRenderContext(w)
	tbl := Table{
		Columns: cols,
		Rows:    rows,
		Theme:   th,
		Plain:   !isTTY,
	}
	if out := tbl.Render(width); out != "" {
		fmt.Fprintln(w, out)
	}
}
