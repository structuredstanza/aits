package tui

import (
	"fmt"
	"strings"
)

// NoiseMeter renders an inline OPSEC noise bar such as "[████████░░] 82/75"
// (or "[########--] 82/75" when color is disabled).
func NoiseMeter(score, threshold, barWidth int, theme Theme) string {
	if barWidth <= 0 {
		barWidth = 10
	}
	clamped := score
	if clamped < 0 {
		clamped = 0
	}
	if clamped > 100 {
		clamped = 100
	}
	filled := (clamped*barWidth + 50) / 100
	if filled > barWidth {
		filled = barWidth
	}
	empty := barWidth - filled

	fillCh, emptyCh := "#", "-"
	if theme.Color() {
		fillCh, emptyCh = "█", "░"
	}

	bar := strings.Repeat(fillCh, filled) + strings.Repeat(emptyCh, empty)
	raw := fmt.Sprintf("[%s] %d/%d", bar, score, threshold)
	if !theme.Color() {
		return raw
	}

	switch {
	case threshold > 0 && score >= threshold:
		return theme.Err(raw)
	case threshold > 0 && score >= (threshold*60)/100:
		return theme.Warn(raw)
	default:
		return theme.Ok(raw)
	}
}

// KVLine formats an indented key-value strip line clamped to maxWidth columns.
func KVLine(key, val string, keyWidth, maxWidth int, theme Theme) string {
	if keyWidth < VisibleWidth(key) {
		keyWidth = VisibleWidth(key)
	}
	k := PadRight(key, keyWidth)
	if theme.Color() {
		k = theme.Dim(k)
	}
	v := val
	if theme.Color() {
		v = theme.Primary(v)
	}
	line := "  " + k + "  " + v
	if maxWidth > 0 && VisibleWidth(line) > maxWidth {
		return Truncate(line, maxWidth)
	}
	return line
}
