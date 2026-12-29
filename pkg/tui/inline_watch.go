package tui

import (
	"fmt"
	"io"
	"strings"
)

// InlineRegion renders and updates a multi-line region in-place without using
// the terminal alternate-screen buffer. On non-TTY outputs it degrades cleanly
// to plain line writes without cursor-movement escapes.
type InlineRegion struct {
	Out          io.Writer
	Theme        Theme
	IsTTY        bool
	prevLines    int
	cursorHidden bool
	lastFrame    string
	lastCols     int
}

// NewInlineRegion constructs an InlineRegion targeting out.
func NewInlineRegion(out io.Writer, theme Theme, isTTY bool) *InlineRegion {
	return &InlineRegion{
		Out:   out,
		Theme: theme,
		IsTTY: isTTY,
	}
}

var inlineLineSanitizer = strings.NewReplacer("\r\n", " ", "\n", " ", "\r", " ")

// Render draws lines in-place, clamping every line to cols visible columns.
func (r *InlineRegion) Render(lines []string, cols int) {
	if r.Out == nil {
		return
	}

	eol := "\n"
	if r.IsTTY {
		eol = "\r\n"
	}

	var frameBuf strings.Builder
	for _, line := range lines {
		if strings.ContainsAny(line, "\r\n") {
			line = inlineLineSanitizer.Replace(line)
		}
		if cols > 0 {
			line = Truncate(line, cols)
		}
		frameBuf.WriteString(line)
		frameBuf.WriteString(eol)
	}
	frame := frameBuf.String()
	if r.lastFrame != "" && frame == r.lastFrame && cols == r.lastCols {
		return
	}

	var outBuf strings.Builder
	if r.IsTTY && !r.cursorHidden {
		outBuf.WriteString("\x1b[?25l")
		r.cursorHidden = true
	}
	if r.IsTTY && r.prevLines > 0 {
		fmt.Fprintf(&outBuf, "\r\x1b[%dA\x1b[J", r.prevLines)
	}
	outBuf.WriteString(frame)

	_, _ = io.WriteString(r.Out, outBuf.String())
	r.lastFrame = frame
	r.lastCols = cols
	if r.IsTTY {
		r.prevLines = len(lines)
	}
}

// Clear erases the previously rendered inline region on TTY outputs.
func (r *InlineRegion) Clear() {
	if r.Out == nil || !r.IsTTY {
		return
	}
	if r.prevLines == 0 && !r.cursorHidden {
		return
	}
	var b strings.Builder
	if r.prevLines > 0 {
		fmt.Fprintf(&b, "\r\x1b[%dA\x1b[J", r.prevLines)
	}
	if r.cursorHidden {
		b.WriteString("\x1b[?25h")
		r.cursorHidden = false
	}
	_, _ = io.WriteString(r.Out, b.String())
	r.prevLines = 0
	r.lastFrame = ""
	r.lastCols = 0
}
