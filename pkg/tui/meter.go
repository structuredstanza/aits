package tui

import (
	"fmt"
	"strings"
)

// NoiseMeter renders an inline OPSEC noise bar such as "[██████████] 82/75"
// (or "[##########] 82/75" when color is disabled), scaling fill against threshold.
func NoiseMeter(score, threshold, barWidth int, theme Theme) string {
	if barWidth <= 0 {
		barWidth = 10
	}
	filled := 0
	if threshold > 0 && score > 0 {
		clamped := score
		if clamped > threshold {
			clamped = threshold
		}
		filled = (clamped*barWidth + threshold/2) / threshold
		if filled == 0 {
			filled = 1
		}
		if filled > barWidth {
			filled = barWidth
		}
	} else if threshold <= 0 && score > 0 {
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
	case threshold <= 0 && score <= 0:
		return theme.Muted(raw)
	case score >= threshold:
		return theme.Err(raw)
	case score >= (threshold*60)/100:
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
