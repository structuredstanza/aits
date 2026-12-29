package tui

import (
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"unicode/utf8"
)

// IsTTY reports whether f refers to a terminal character device.
func IsTTY(f *os.File) bool {
	if f == nil {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

// ColorEnabled reports whether ANSI color output should be used for f.
// It respects NO_COLOR, TERM=dumb, and non-TTY streams.
func ColorEnabled(f *os.File) bool {
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	if strings.EqualFold(os.Getenv("TERM"), "dumb") {
		return false
	}
	return IsTTY(f)
}

// TrueColorEnabled reports whether 24-bit TrueColor ANSI sequences are supported.
func TrueColorEnabled() bool {
	ct := strings.ToLower(os.Getenv("COLORTERM"))
	return ct == "truecolor" || ct == "24bit"
}

func sizeFallback() (cols, rows int) {
	cols, rows = 80, 24
	if v, err := strconv.Atoi(os.Getenv("COLUMNS")); err == nil && v > 0 {
		cols = v
	}
	if v, err := strconv.Atoi(os.Getenv("LINES")); err == nil && v > 0 {
		rows = v
	}
	return cols, rows
}

// KeyKind identifies a parsed terminal input key.
type KeyKind int

const (
	KeyNone KeyKind = iota
	KeyRune
	KeyEnter
	KeyEsc
	KeyBackspace
	KeyDelete
	KeyTab
	KeyUp
	KeyDown
	KeyLeft
	KeyRight
	KeyHome
	KeyEnd
	KeyPageUp
	KeyPageDown
	KeyCtrlC
	KeyCtrlN
	KeyCtrlP
	KeyCtrlR
	KeyCtrlU
	KeyUnknown
)

// Key represents a single decoded key press from terminal input.
type Key struct {
	Kind KeyKind
	Rune rune
}

// String returns a human-readable representation of k.
func (k Key) String() string {
	switch k.Kind {
	case KeyNone:
		return "None"
	case KeyRune:
		return fmt.Sprintf("Rune(%q)", k.Rune)
	case KeyEnter:
		return "Enter"
	case KeyEsc:
		return "Esc"
	case KeyBackspace:
		return "Backspace"
	case KeyDelete:
		return "Delete"
	case KeyTab:
		return "Tab"
	case KeyUp:
		return "Up"
	case KeyDown:
		return "Down"
	case KeyLeft:
		return "Left"
	case KeyRight:
		return "Right"
	case KeyHome:
		return "Home"
	case KeyEnd:
		return "End"
	case KeyPageUp:
		return "PageUp"
	case KeyPageDown:
		return "PageDown"
	case KeyCtrlC:
		return "CtrlC"
	case KeyCtrlN:
		return "CtrlN"
	case KeyCtrlP:
		return "CtrlP"
	case KeyCtrlR:
		return "CtrlR"
	case KeyCtrlU:
		return "CtrlU"
	case KeyUnknown:
		return "Unknown"
	default:
		return "Unknown"
	}
}

// ReadKey reads a single UTF-8 rune or terminal escape sequence from r.
// Unknown CSI/SS3 sequences are consumed cleanly without leaking bytes.
func ReadKey(r io.Reader) (Key, error) {
	var b [1]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return Key{}, err
	}

	switch b[0] {
	case 0x03:
		return Key{Kind: KeyCtrlC}, nil
	case 0x09:
		return Key{Kind: KeyTab}, nil
	case 0x0a, 0x0d:
		return Key{Kind: KeyEnter}, nil
	case 0x0e:
		return Key{Kind: KeyCtrlN}, nil
	case 0x10:
		return Key{Kind: KeyCtrlP}, nil
	case 0x12:
		return Key{Kind: KeyCtrlR}, nil
	case 0x15:
		return Key{Kind: KeyCtrlU}, nil
	case 0x7f, 0x08:
		return Key{Kind: KeyBackspace}, nil
	case 0x1b:
		return readEscapeKey(r)
	}

	if b[0] < 0x20 || b[0] == 0x7f {
		return Key{Kind: KeyUnknown}, nil
	}
	if b[0] < 0x80 {
		return Key{Kind: KeyRune, Rune: rune(b[0])}, nil
	}

	// Decode multi-byte UTF-8 rune.
	var utfBuf [utf8.UTFMax]byte
	utfBuf[0] = b[0]
	n := 1
	need := utf8SeqLen(b[0])
	for n < need {
		if _, err := io.ReadFull(r, utfBuf[n:n+1]); err != nil {
			return Key{}, err
		}
		n++
	}
	rn, _ := utf8.DecodeRune(utfBuf[:n])
	if rn == utf8.RuneError {
		return Key{Kind: KeyNone}, nil
	}
	return Key{Kind: KeyRune, Rune: rn}, nil
}

func utf8SeqLen(lead byte) int {
	switch {
	case lead&0xE0 == 0xC0:
		return 2
	case lead&0xF0 == 0xE0:
		return 3
	case lead&0xF8 == 0xF0:
		return 4
	default:
		return 1
	}
}

func readEscapeKey(r io.Reader) (Key, error) {
	// If r is an *os.File (e.g. /dev/tty), wait briefly so bare Esc doesn't block.
	if f, ok := r.(*os.File); ok && IsTTY(f) {
		if !waitReadable(f.Fd(), 25) {
			return Key{Kind: KeyEsc}, nil
		}
	}

	var next [1]byte
	if _, err := io.ReadFull(r, next[:]); err != nil {
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			return Key{Kind: KeyEsc}, nil
		}
		return Key{}, err
	}

	switch next[0] {
	case '[':
		return readCSI(r)
	case 'O':
		return readSS3(r)
	default:
		return Key{Kind: KeyEsc}, nil
	}
}

func readCSI(r io.Reader) (Key, error) {
	var params []byte
	var b [1]byte
	for len(params) < 32 {
		if _, err := io.ReadFull(r, b[:]); err != nil {
			if err == io.EOF || err == io.ErrUnexpectedEOF {
				return Key{Kind: KeyNone}, nil
			}
			return Key{}, err
		}
		ch := b[0]
		if ch >= 0x40 && ch <= 0x7e {
			return mapCSI(params, ch), nil
		}
		params = append(params, ch)
	}
	return Key{Kind: KeyNone}, nil
}

func mapCSI(params []byte, final byte) Key {
	switch final {
	case 'A':
		return Key{Kind: KeyUp}
	case 'B':
		return Key{Kind: KeyDown}
	case 'C':
		return Key{Kind: KeyRight}
	case 'D':
		return Key{Kind: KeyLeft}
	case 'H':
		return Key{Kind: KeyHome}
	case 'F':
		return Key{Kind: KeyEnd}
	case '~':
		p := string(params)
		if idx := strings.IndexByte(p, ';'); idx >= 0 {
			p = p[:idx]
		}
		switch p {
		case "1", "7":
			return Key{Kind: KeyHome}
		case "3":
			return Key{Kind: KeyDelete}
		case "4", "8":
			return Key{Kind: KeyEnd}
		case "5":
			return Key{Kind: KeyPageUp}
		case "6":
			return Key{Kind: KeyPageDown}
		}
	}
	return Key{Kind: KeyNone}
}

func readSS3(r io.Reader) (Key, error) {
	var b [1]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			return Key{Kind: KeyNone}, nil
		}
		return Key{}, err
	}
	switch b[0] {
	case 'A':
		return Key{Kind: KeyUp}, nil
	case 'B':
		return Key{Kind: KeyDown}, nil
	case 'C':
		return Key{Kind: KeyRight}, nil
	case 'D':
		return Key{Kind: KeyLeft}, nil
	case 'H':
		return Key{Kind: KeyHome}, nil
	case 'F':
		return Key{Kind: KeyEnd}, nil
	default:
		return Key{Kind: KeyNone}, nil
	}
}
