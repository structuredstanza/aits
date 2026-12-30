package yamlutil

import (
	"fmt"
	"strconv"
	"strings"
)

// CountLeadingSpaces counts indentation width, treating each tab as two spaces.
func CountLeadingSpaces(s string) int {
	n := 0
	for _, r := range s {
		if r == ' ' {
			n++
		} else if r == '\t' {
			n += 2
		} else {
			break
		}
	}
	return n
}

// StripYAMLComment removes trailing # comments outside single/double quotes.
func StripYAMLComment(s string) string {
	inSingle := false
	inDouble := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\'' && !inDouble {
			inSingle = !inSingle
		} else if c == '"' && !inSingle && (i == 0 || s[i-1] != '\\') {
			inDouble = !inDouble
		} else if c == '#' && !inSingle && !inDouble {
			if i == 0 || s[i-1] == ' ' || s[i-1] == '\t' {
				return s[:i]
			}
		}
	}
	return s
}

// SplitYAMLKV splits a `key: value` line outside quotes.
func SplitYAMLKV(s string) (string, string, bool) {
	inSingle := false
	inDouble := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\'' && !inDouble {
			inSingle = !inSingle
		} else if c == '"' && !inSingle && (i == 0 || s[i-1] != '\\') {
			inDouble = !inDouble
		} else if c == ':' && !inSingle && !inDouble {
			if i+1 == len(s) || s[i+1] == ' ' || s[i+1] == '\t' {
				return strings.TrimSpace(s[:i]), strings.TrimSpace(s[i+1:]), true
			}
		}
	}
	return "", "", false
}

// UnquoteYAML trims whitespace and unquotes single- or double-quoted YAML scalars.
func UnquoteYAML(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 {
		if s[0] == '"' && s[len(s)-1] == '"' {
			if unq, err := strconv.Unquote(s); err == nil {
				return unq
			}
			return s[1 : len(s)-1]
		}
		if s[0] == '\'' && s[len(s)-1] == '\'' {
			return strings.ReplaceAll(s[1:len(s)-1], "''", "'")
		}
	}
	return s
}

// ParseInlineList parses a YAML flow sequence (`[a, b, "c"]`) into unquoted items.
func ParseInlineList(s string) ([]string, error) {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, "[") || !strings.HasSuffix(s, "]") {
		return nil, fmt.Errorf("expected inline list [...], got %q", s)
	}
	inner := strings.TrimSpace(s[1 : len(s)-1])
	if inner == "" {
		return nil, nil
	}
	var out []string
	var cur strings.Builder
	inSingle, inDouble := false, false
	for i := 0; i < len(inner); i++ {
		c := inner[i]
		if c == '\'' && !inDouble {
			inSingle = !inSingle
			cur.WriteByte(c)
		} else if c == '"' && !inSingle && (i == 0 || inner[i-1] != '\\') {
			inDouble = !inDouble
			cur.WriteByte(c)
		} else if c == ',' && !inSingle && !inDouble {
			if item := UnquoteYAML(cur.String()); item != "" {
				out = append(out, item)
			}
			cur.Reset()
		} else {
			cur.WriteByte(c)
		}
	}
	if item := UnquoteYAML(cur.String()); item != "" {
		out = append(out, item)
	}
	return out, nil
}

// ParseBool parses YAML boolean literals (true/yes/on, false/no/off).
func ParseBool(s string) (bool, error) {
	switch strings.ToLower(UnquoteYAML(s)) {
	case "true", "yes", "on":
		return true, nil
	case "false", "no", "off":
		return false, nil
	default:
		return false, fmt.Errorf("invalid boolean %q", s)
	}
}
