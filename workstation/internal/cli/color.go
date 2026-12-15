package cli

import (
	"fmt"
	"io"
	"os"
	"strings"
)

// Styler provides optional ANSI styling, disabled automatically when NO_COLOR
// is set or output is not an interactive terminal.
type Styler struct {
	Enabled bool
}

// NewStyler detects whether ANSI color should be enabled for w.
func NewStyler(w io.Writer) Styler {
	if os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return Styler{Enabled: false}
	}
	f, ok := w.(*os.File)
	if !ok {
		return Styler{Enabled: false}
	}
	info, err := f.Stat()
	if err != nil {
		return Styler{Enabled: false}
	}
	return Styler{Enabled: (info.Mode() & os.ModeCharDevice) != 0}
}

func (s Styler) wrap(code, text string) string {
	if !s.Enabled || text == "" {
		return text
	}
	return "\x1b[" + code + "m" + text + "\x1b[0m"
}

func (s Styler) Bold(text string) string   { return s.wrap("1", text) }
func (s Styler) Dim(text string) string    { return s.wrap("2", text) }
func (s Styler) Cyan(text string) string   { return s.wrap("36", text) }
func (s Styler) Green(text string) string  { return s.wrap("32", text) }
func (s Styler) Yellow(text string) string { return s.wrap("33", text) }
func (s Styler) Red(text string) string    { return s.wrap("31", text) }
func (s Styler) BoldCyan(text string) string {
	return s.wrap("1;36", text)
}

// printTable renders a cleanly aligned table with bold headers.
func printTable(w io.Writer, st Styler, headers []string, rows [][]string) {
	widths := make([]int, len(headers))
	for i, h := range headers {
		widths[i] = len(h)
	}
	for _, r := range rows {
		for i := 0; i < len(r) && i < len(widths); i++ {
			if len(r[i]) > widths[i] {
				widths[i] = len(r[i])
			}
		}
	}

	// Header row.
	var hdr strings.Builder
	for i, h := range headers {
		cell := h
		if i < len(headers)-1 {
			cell = padRight(h, widths[i]) + "  "
		}
		hdr.WriteString(st.Bold(cell))
	}
	fmt.Fprintln(w, hdr.String())

	// Data rows.
	for _, r := range rows {
		var line strings.Builder
		for i := 0; i < len(headers); i++ {
			val := ""
			if i < len(r) {
				val = r[i]
			}
			if i < len(headers)-1 {
				line.WriteString(padRight(val, widths[i]))
				line.WriteString("  ")
			} else {
				line.WriteString(val)
			}
		}
		fmt.Fprintln(w, line.String())
	}
}

func padRight(s string, width int) string {
	if len(s) >= width {
		return s
	}
	return s + strings.Repeat(" ", width-len(s))
}
