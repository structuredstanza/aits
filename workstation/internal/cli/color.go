package cli

import (
	"io"
	"os"
	"strings"

	"github.com/aits/tui"
)

// Styler provides optional ANSI styling, disabled automatically when NO_COLOR
// is set or output is not an interactive terminal.
type Styler struct {
	Enabled bool
}

// NewStyler detects whether ANSI color should be enabled for w.
func NewStyler(w io.Writer) Styler {
	if f, ok := w.(*os.File); ok {
		return Styler{Enabled: tui.ColorEnabled(f)}
	}
	return Styler{Enabled: false}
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

// styleState applies exploit.computer semantic status styling to a container state.
func styleState(th tui.Theme, state string) string {
	switch strings.ToLower(strings.TrimSpace(state)) {
	case "running", "up":
		return th.Ok(state)
	case "paused":
		return th.Warn(state)
	case "stopped", "exited", "dead":
		return th.Dim(state)
	default:
		return th.Muted(state)
	}
}
