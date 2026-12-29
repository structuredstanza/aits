package tui

import (
	"strings"
	"unicode/utf8"
)

// StripANSI removes ANSI CSI and simple escape sequences from s.
func StripANSI(s string) string {
	if !strings.ContainsRune(s, '\x1b') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	i := 0
	for i < len(s) {
		if s[i] == '\x1b' {
			i = skipEscape(s, i)
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

func skipEscape(s string, i int) int {
	n := len(s)
	if i+1 >= n {
		return n
	}
	switch s[i+1] {
	case '[': // CSI: ESC [ ... final(0x40..0x7e)
		j := i + 2
		for j < n {
			if s[j] >= 0x40 && s[j] <= 0x7e {
				return j + 1
			}
			j++
		}
		return n
	case ']': // OSC: ESC ] ... (BEL or ST)
		j := i + 2
		for j < n {
			if s[j] == '\x07' {
				return j + 1
			}
			if s[j] == '\x1b' && j+1 < n && s[j+1] == '\\' {
				return j + 2
			}
			j++
		}
		return n
	default:
		return i + 2
	}
}

const tabExpansion = "    "

func normalizeTabs(s string) string {
	if !strings.ContainsRune(s, '\t') {
		return s
	}
	return strings.ReplaceAll(s, "\t", tabExpansion)
}

// VisibleWidth returns the number of visible columns in s after stripping ANSI
// escapes and expanding tabs to spaces so inline region line math stays accurate.
func VisibleWidth(s string) int {
	return utf8.RuneCountInString(normalizeTabs(StripANSI(s)))
}

// Truncate clamps s to at most maxCols visible columns (expanding tabs to spaces),
// appending "…" if truncated, while preserving ANSI sequences before the cutoff
// and emitting "\x1b[0m" if any ANSI sequence was present so terminal styling never leaks.
func Truncate(s string, maxCols int) string {
	if maxCols <= 0 {
		return ""
	}
	s = normalizeTabs(s)
	if VisibleWidth(s) <= maxCols {
		return s
	}
	if maxCols == 1 {
		if strings.ContainsRune(s, '\x1b') {
			return "…\x1b[0m"
		}
		return "…"
	}

	limit := maxCols - 1
	var b strings.Builder
	b.Grow(len(s))

	vis := 0
	hasANSI := false
	i := 0
	for i < len(s) {
		if s[i] == '\x1b' {
			hasANSI = true
			next := skipEscape(s, i)
			b.WriteString(s[i:next])
			i = next
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if vis >= limit {
			break
		}
		b.WriteRune(r)
		vis++
		i += size
	}

	b.WriteRune('…')
	if hasANSI {
		b.WriteString("\x1b[0m")
	}
	return b.String()
}

// PadRight pads s on the right with ASCII spaces to reach width visible columns.
func PadRight(s string, width int) string {
	w := VisibleWidth(s)
	if w >= width {
		return s
	}
	return s + strings.Repeat(" ", width-w)
}

// PadLeft pads s on the left with ASCII spaces to reach width visible columns.
func PadLeft(s string, width int) string {
	w := VisibleWidth(s)
	if w >= width {
		return s
	}
	return strings.Repeat(" ", width-w) + s
}

// Rule renders a 1px horizontal hairline rule of width columns.
// Uses Unicode '─' in #303030 when color is enabled, or ASCII '-' in plain mode.
func Rule(width int, theme Theme) string {
	if width <= 0 {
		return ""
	}
	if theme.Color() {
		return theme.Hairline(strings.Repeat("─", width))
	}
	return strings.Repeat("-", width)
}
