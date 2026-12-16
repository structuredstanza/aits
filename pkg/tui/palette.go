package tui

import (
	"fmt"
	"os"
	"strings"
)

// ColorMode controls ANSI color emission.
type ColorMode int

const (
	ColorNone ColorMode = iota
	Color256
	ColorTrue
)

// Token defines a single exploit.computer palette color.
type Token struct {
	Hex   string
	R     uint8
	G     uint8
	B     uint8
	C256  uint8
}

// ExploitComputer palette tokens.
var (
	TokenBg      = Token{Hex: "#000000", R: 0, G: 0, B: 0, C256: 232}
	TokenSurface = Token{Hex: "#101010", R: 16, G: 16, B: 16, C256: 233}
	TokenBorder  = Token{Hex: "#303030", R: 48, G: 48, B: 48, C256: 236}
	TokenText    = Token{Hex: "#f2f2f2", R: 242, G: 242, B: 242, C256: 255}
	TokenMuted   = Token{Hex: "#a8a8a8", R: 168, G: 168, B: 168, C256: 248}
	TokenDim     = Token{Hex: "#787878", R: 120, G: 120, B: 120, C256: 243}
	TokenAccent  = Token{Hex: "#a9b8c6", R: 169, G: 184, B: 198, C256: 146}
	TokenOk      = Token{Hex: "#9ec5a8", R: 158, G: 197, B: 168, C256: 151}
	TokenWarn    = Token{Hex: "#d4b982", R: 212, G: 185, B: 130, C256: 180}
	TokenErr     = Token{Hex: "#d48a8a", R: 212, G: 138, B: 138, C256: 174}
)

// Theme formats text using the exploit.computer monochrome + steel-blue palette.
type Theme struct {
	Mode ColorMode
}

// NewTheme returns a Theme configured for the given color and truecolor flags.
func NewTheme(colorEnabled, trueColor bool) Theme {
	if !colorEnabled {
		return Theme{Mode: ColorNone}
	}
	if trueColor {
		return Theme{Mode: ColorTrue}
	}
	return Theme{Mode: Color256}
}

// DetectTheme detects the appropriate Theme for stream f.
func DetectTheme(f *os.File) Theme {
	return NewTheme(ColorEnabled(f), TrueColorEnabled())
}

// PlainTheme returns a Theme with all ANSI styling disabled.
func PlainTheme() Theme {
	return Theme{Mode: ColorNone}
}

// Color reports whether ANSI color/styling is enabled.
func (t Theme) Color() bool {
	return t.Mode != ColorNone
}

func (t Theme) fg(tok Token, s string) string {
	if s == "" || t.Mode == ColorNone {
		return s
	}
	if t.Mode == ColorTrue {
		return fmt.Sprintf("\x1b[38;2;%d;%d;%dm%s\x1b[0m", tok.R, tok.G, tok.B, s)
	}
	return fmt.Sprintf("\x1b[38;5;%dm%s\x1b[0m", tok.C256, s)
}

// Primary styles s with the primary foreground token (#f2f2f2).
func (t Theme) Primary(s string) string { return t.fg(TokenText, s) }

// Muted styles s with the muted foreground token (#a8a8a8).
func (t Theme) Muted(s string) string { return t.fg(TokenMuted, s) }

// Dim styles s with the dim foreground token (#787878).
func (t Theme) Dim(s string) string { return t.fg(TokenDim, s) }

// Accent styles s with the steel-blue accent token (#a9b8c6).
func (t Theme) Accent(s string) string { return t.fg(TokenAccent, s) }

// Ok styles s with the ok semantic token (#9ec5a8).
func (t Theme) Ok(s string) string { return t.fg(TokenOk, s) }

// Warn styles s with the warn semantic token (#d4b982).
func (t Theme) Warn(s string) string { return t.fg(TokenWarn, s) }

// Err styles s with the error semantic token (#d48a8a).
func (t Theme) Err(s string) string { return t.fg(TokenErr, s) }

// Hairline styles s with the 1px hairline border token (#303030).
func (t Theme) Hairline(s string) string { return t.fg(TokenBorder, s) }

// Surface styles s on the #101010 surface background with #f2f2f2 text.
func (t Theme) Surface(s string) string {
	if s == "" || t.Mode == ColorNone {
		return s
	}
	if t.Mode == ColorTrue {
		return fmt.Sprintf("\x1b[48;2;%d;%d;%d;38;2;%d;%d;%dm%s\x1b[0m",
			TokenSurface.R, TokenSurface.G, TokenSurface.B,
			TokenText.R, TokenText.G, TokenText.B, s)
	}
	return fmt.Sprintf("\x1b[48;5;%d;38;5;%dm%s\x1b[0m", TokenSurface.C256, TokenText.C256, s)
}

// Bold wraps s in ANSI bold when color is enabled.
func (t Theme) Bold(s string) string {
	if s == "" || t.Mode == ColorNone {
		return s
	}
	return "\x1b[1m" + s + "\x1b[0m"
}

// Badge renders a semantic status label (e.g. ALLOW, ASK, DENY, PASS, FAIL).
func (t Theme) Badge(label, kind string) string {
	if label == "" || t.Mode == ColorNone {
		return label
	}
	var tok Token
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "ok", "allow", "pass", "running", "up":
		tok = TokenOk
	case "warn", "ask", "paused", "rec":
		tok = TokenWarn
	case "err", "error", "deny", "fail", "stopped", "exited":
		tok = TokenErr
	case "accent", "info":
		tok = TokenAccent
	case "dim":
		tok = TokenDim
	default:
		tok = TokenMuted
	}
	if t.Mode == ColorTrue {
		return fmt.Sprintf("\x1b[1;38;2;%d;%d;%dm%s\x1b[0m", tok.R, tok.G, tok.B, label)
	}
	return fmt.Sprintf("\x1b[1;38;5;%dm%s\x1b[0m", tok.C256, label)
}
