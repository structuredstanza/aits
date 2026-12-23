package tui

import (
	"fmt"
	"io"
)

// InlineRegion renders and updates a multi-line region in-place without using
// the terminal alternate-screen buffer. On non-TTY outputs it degrades cleanly
// to plain line writes without cursor-movement escapes.
type InlineRegion struct {
	Out       io.Writer
	Theme     Theme
	IsTTY     bool
	prevLines int
}

// NewInlineRegion constructs an InlineRegion targeting out.
func NewInlineRegion(out io.Writer, theme Theme, isTTY bool) *InlineRegion {
	return &InlineRegion{
		Out:   out,
		Theme: theme,
		IsTTY: isTTY,
	}
}

// Render draws lines in-place, clamping every line to cols visible columns.
func (r *InlineRegion) Render(lines []string, cols int) {
	if r.Out == nil {
		return
	}
	if r.IsTTY && r.prevLines > 0 {
		_, _ = fmt.Fprintf(r.Out, "\r\x1b[%dA\x1b[J", r.prevLines)
	}

	eol := "\n"
	if r.IsTTY {
		eol = "\r\n"
	}

	for _, line := range lines {
		if cols > 0 {
			line = Truncate(line, cols)
		}
		_, _ = fmt.Fprint(r.Out, line, eol)
	}

	if r.IsTTY {
		r.prevLines = len(lines)
	}
}

// Clear erases the previously rendered inline region on TTY outputs.
func (r *InlineRegion) Clear() {
	if r.Out == nil || !r.IsTTY || r.prevLines == 0 {
		return
	}
	_, _ = fmt.Fprintf(r.Out, "\r\x1b[%dA\x1b[J", r.prevLines)
	r.prevLines = 0
}
