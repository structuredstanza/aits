package config

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

type yamlLine struct {
	num     int
	indent  int
	content string
}

// ParseYAML parses a practical YAML subset (nested maps, lists, scalars,
// quoted strings, and comments) into a map[string]any using only the Go stdlib.
func ParseYAML(data []byte) (map[string]any, error) {
	lines, err := tokenizeYAML(string(data))
	if err != nil {
		return nil, err
	}
	if len(lines) == 0 {
		return map[string]any{}, nil
	}
	root, next, err := parseYAMLMap(lines, 0, lines[0].indent)
	if err != nil {
		return nil, err
	}
	if next < len(lines) {
		return nil, fmt.Errorf("yaml line %d: unexpected trailing content %q", lines[next].num, lines[next].content)
	}
	return root, nil
}

func tokenizeYAML(input string) ([]yamlLine, error) {
	rawLines := strings.Split(strings.ReplaceAll(input, "\r\n", "\n"), "\n")
	var out []yamlLine
	for i, raw := range rawLines {
		lineNum := i + 1
		// Skip document markers.
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || trimmed == "---" || trimmed == "..." {
			continue
		}
		// Count leading spaces; reject leading tabs.
		indent := 0
		for indent < len(raw) {
			if raw[indent] == ' ' {
				indent++
			} else if raw[indent] == '\t' {
				return nil, fmt.Errorf("yaml line %d: tabs are not allowed for indentation", lineNum)
			} else {
				break
			}
		}
		cleaned := stripYAMLComment(raw[indent:])
		cleaned = strings.TrimRight(cleaned, " \t")
		if cleaned == "" {
			continue
		}
		out = append(out, yamlLine{
			num:     lineNum,
			indent:  indent,
			content: cleaned,
		})
	}
	return out, nil
}

// stripYAMLComment removes trailing # comments outside single/double quotes.
func stripYAMLComment(s string) string {
	inSingle := false
	inDouble := false
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if inDouble {
			if c == '\\' {
				escaped = true
			} else if c == '"' {
				inDouble = false
			}
			continue
		}
		if inSingle {
			if c == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					i++
					continue
				}
				inSingle = false
			}
			continue
		}
		switch c {
		case '"':
			inDouble = true
		case '\'':
			inSingle = true
		case '#':
			// Comment starts at beginning of line or after whitespace.
			if i == 0 || s[i-1] == ' ' || s[i-1] == '\t' {
				return s[:i]
			}
		}
	}
	return s
}

func parseYAMLMap(lines []yamlLine, idx int, baseIndent int) (map[string]any, int, error) {
	result := make(map[string]any)
	for idx < len(lines) {
		ln := lines[idx]
		if ln.indent < baseIndent {
			break
		}
		if ln.indent > baseIndent {
			return nil, idx, fmt.Errorf("yaml line %d: unexpected indentation (%d > %d)", ln.num, ln.indent, baseIndent)
		}
		if strings.HasPrefix(ln.content, "- ") || ln.content == "-" {
			return nil, idx, fmt.Errorf("yaml line %d: unexpected list item in map context", ln.num)
		}
		key, valPart, ok := splitKeyValue(ln.content)
		if !ok {
			return nil, idx, fmt.Errorf("yaml line %d: expected key: value, got %q", ln.num, ln.content)
		}
		key, err := unquoteKey(key)
		if err != nil {
			return nil, idx, fmt.Errorf("yaml line %d: %w", ln.num, err)
		}
		idx++

		if valPart != "" {
			val, err := parseInlineValue(valPart)
			if err != nil {
				return nil, idx, fmt.Errorf("yaml line %d: %w", ln.num, err)
			}
			result[key] = val
			continue
		}

		// No inline value: check nested block (map or list).
		if idx >= len(lines) {
			result[key] = nil
			continue
		}
		next := lines[idx]
		if next.indent < baseIndent {
			result[key] = nil
			continue
		}
		if next.indent == baseIndent {
			// YAML allows list items at the same indent as the parent key:
			// items:
			// - one
			// - two
			if strings.HasPrefix(next.content, "- ") || next.content == "-" {
				listVal, newIdx, err := parseYAMLList(lines, idx, next.indent)
				if err != nil {
					return nil, newIdx, err
				}
				result[key] = listVal
				idx = newIdx
				continue
			}
			result[key] = nil
			continue
		}

		// next.indent > baseIndent
		if strings.HasPrefix(next.content, "- ") || next.content == "-" {
			listVal, newIdx, err := parseYAMLList(lines, idx, next.indent)
			if err != nil {
				return nil, newIdx, err
			}
			result[key] = listVal
			idx = newIdx
		} else {
			subMap, newIdx, err := parseYAMLMap(lines, idx, next.indent)
			if err != nil {
				return nil, newIdx, err
			}
			result[key] = subMap
			idx = newIdx
		}
	}
	return result, idx, nil
}

func parseYAMLList(lines []yamlLine, idx int, baseIndent int) ([]any, int, error) {
	var items []any
	for idx < len(lines) {
		ln := lines[idx]
		if ln.indent < baseIndent {
			break
		}
		if ln.indent > baseIndent {
			return nil, idx, fmt.Errorf("yaml line %d: unexpected indentation in list", ln.num)
		}
		if ln.content != "-" && !strings.HasPrefix(ln.content, "- ") {
			break
		}
		rest := strings.TrimSpace(strings.TrimPrefix(ln.content, "-"))
		idx++

		if rest == "" {
			if idx < len(lines) && lines[idx].indent > baseIndent {
				next := lines[idx]
				if strings.HasPrefix(next.content, "- ") || next.content == "-" {
					sub, newIdx, err := parseYAMLList(lines, idx, next.indent)
					if err != nil {
						return nil, newIdx, err
					}
					items = append(items, sub)
					idx = newIdx
				} else {
					sub, newIdx, err := parseYAMLMap(lines, idx, next.indent)
					if err != nil {
						return nil, newIdx, err
					}
					items = append(items, sub)
					idx = newIdx
				}
			} else {
				items = append(items, nil)
			}
			continue
		}

		val, err := parseInlineValue(rest)
		if err != nil {
			return nil, idx, fmt.Errorf("yaml line %d: %w", ln.num, err)
		}
		items = append(items, val)
	}
	return items, idx, nil
}

func splitKeyValue(s string) (string, string, bool) {
	inSingle := false
	inDouble := false
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if inDouble {
			if c == '\\' {
				escaped = true
			} else if c == '"' {
				inDouble = false
			}
			continue
		}
		if inSingle {
			if c == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					i++
					continue
				}
				inSingle = false
			}
			continue
		}
		switch c {
		case '"':
			inDouble = true
		case '\'':
			inSingle = true
		case ':':
			// Colon must be followed by end-of-line or space/tab.
			if i+1 == len(s) || s[i+1] == ' ' || s[i+1] == '\t' {
				key := strings.TrimSpace(s[:i])
				val := strings.TrimSpace(s[i+1:])
				return key, val, key != ""
			}
		}
	}
	return "", "", false
}

func unquoteKey(k string) (string, error) {
	if len(k) >= 2 && ((k[0] == '"' && k[len(k)-1] == '"') || (k[0] == '\'' && k[len(k)-1] == '\'')) {
		v, err := parseInlineValue(k)
		if err != nil {
			return "", err
		}
		return fmt.Sprint(v), nil
	}
	return k, nil
}

func parseInlineValue(s string) (any, error) {
	s = strings.TrimSpace(s)
	if s == "" || s == "null" || s == "~" {
		return nil, nil
	}
	if s == "{}" {
		return map[string]any{}, nil
	}
	if s == "[]" {
		return []any{}, nil
	}
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		return parseInlineList(s[1 : len(s)-1])
	}
	if strings.HasPrefix(s, "\"") {
		if len(s) < 2 || !strings.HasSuffix(s, "\"") {
			return nil, fmt.Errorf("unterminated double-quoted string: %s", s)
		}
		unq, err := strconv.Unquote(s)
		if err != nil {
			return nil, fmt.Errorf("invalid double-quoted string %s: %w", s, err)
		}
		return unq, nil
	}
	if strings.HasPrefix(s, "'") {
		if len(s) < 2 || !strings.HasSuffix(s, "'") {
			return nil, fmt.Errorf("unterminated single-quoted string: %s", s)
		}
		inner := s[1 : len(s)-1]
		return strings.ReplaceAll(inner, "''", "'"), nil
	}
	lower := strings.ToLower(s)
	if lower == "true" {
		return true, nil
	}
	if lower == "false" {
		return false, nil
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		return int(n), nil
	}
	return s, nil
}

func parseInlineList(inner string) ([]any, error) {
	inner = strings.TrimSpace(inner)
	if inner == "" {
		return []any{}, nil
	}
	var parts []string
	var cur strings.Builder
	inSingle := false
	inDouble := false
	escaped := false
	for i := 0; i < len(inner); i++ {
		c := inner[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			continue
		}
		if inDouble {
			cur.WriteByte(c)
			if c == '\\' {
				escaped = true
			} else if c == '"' {
				inDouble = false
			}
			continue
		}
		if inSingle {
			cur.WriteByte(c)
			if c == '\'' {
				if i+1 < len(inner) && inner[i+1] == '\'' {
					cur.WriteByte(inner[i+1])
					i++
					continue
				}
				inSingle = false
			}
			continue
		}
		switch c {
		case '"':
			inDouble = true
			cur.WriteByte(c)
		case '\'':
			inSingle = true
			cur.WriteByte(c)
		case ',':
			parts = append(parts, strings.TrimSpace(cur.String()))
			cur.Reset()
		default:
			cur.WriteByte(c)
		}
	}
	parts = append(parts, strings.TrimSpace(cur.String()))

	out := make([]any, 0, len(parts))
	for _, p := range parts {
		if p == "" {
			continue
		}
		v, err := parseInlineValue(p)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

// QuoteYAMLString formats a scalar string safely for YAML output.
func QuoteYAMLString(s string) string {
	if s == "" {
		return `""`
	}
	lower := strings.ToLower(s)
	needsQuote := lower == "true" || lower == "false" || lower == "null" || lower == "~" ||
		strings.HasPrefix(s, " ") || strings.HasSuffix(s, " ") ||
		strings.ContainsAny(s, ":#{}[]&*!|>'\"%@`\n\r\t")
	if !needsQuote {
		if _, err := strconv.ParseInt(s, 10, 64); err == nil {
			needsQuote = true
		}
	}
	if needsQuote {
		return strconv.Quote(s)
	}
	return s
}

// FormatYAML serializes a map[string]any into deterministic indented YAML.
func FormatYAML(m map[string]any) string {
	var b strings.Builder
	writeYAMLMap(&b, m, 0)
	return b.String()
}

func writeYAMLMap(b *strings.Builder, m map[string]any, indent int) {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	prefix := strings.Repeat(" ", indent)
	for _, k := range keys {
		v := m[k]
		switch val := v.(type) {
		case nil:
			fmt.Fprintf(b, "%s%s: null\n", prefix, QuoteYAMLString(k))
		case map[string]any:
			if len(val) == 0 {
				fmt.Fprintf(b, "%s%s: {}\n", prefix, QuoteYAMLString(k))
			} else {
				fmt.Fprintf(b, "%s%s:\n", prefix, QuoteYAMLString(k))
				writeYAMLMap(b, val, indent+2)
			}
		case map[string]string:
			if len(val) == 0 {
				fmt.Fprintf(b, "%s%s: {}\n", prefix, QuoteYAMLString(k))
			} else {
				fmt.Fprintf(b, "%s%s:\n", prefix, QuoteYAMLString(k))
				sub := make(map[string]any, len(val))
				for sk, sv := range val {
					sub[sk] = sv
				}
				writeYAMLMap(b, sub, indent+2)
			}
		case []any:
			if len(val) == 0 {
				fmt.Fprintf(b, "%s%s: []\n", prefix, QuoteYAMLString(k))
			} else {
				fmt.Fprintf(b, "%s%s:\n", prefix, QuoteYAMLString(k))
				for _, item := range val {
					fmt.Fprintf(b, "%s  - %s\n", prefix, formatYAMLScalar(item))
				}
			}
		case []string:
			if len(val) == 0 {
				fmt.Fprintf(b, "%s%s: []\n", prefix, QuoteYAMLString(k))
			} else {
				fmt.Fprintf(b, "%s%s:\n", prefix, QuoteYAMLString(k))
				for _, item := range val {
					fmt.Fprintf(b, "%s  - %s\n", prefix, QuoteYAMLString(item))
				}
			}
		default:
			fmt.Fprintf(b, "%s%s: %s\n", prefix, QuoteYAMLString(k), formatYAMLScalar(val))
		}
	}
}

func formatYAMLScalar(v any) string {
	switch t := v.(type) {
	case string:
		return QuoteYAMLString(t)
	case bool:
		if t {
			return "true"
		}
		return "false"
	case int:
		return strconv.Itoa(t)
	case int64:
		return strconv.FormatInt(t, 10)
	default:
		return QuoteYAMLString(fmt.Sprint(t))
	}
}

// Helper extractors for typed access to parsed YAML maps.

func GetString(m map[string]any, key string) (string, bool, error) {
	raw, ok := m[key]
	if !ok || raw == nil {
		return "", false, nil
	}
	switch v := raw.(type) {
	case string:
		return v, true, nil
	case int, int64, bool:
		return fmt.Sprint(v), true, nil
	default:
		return "", false, fmt.Errorf("field %q must be a string", key)
	}
}

func GetBool(m map[string]any, key string) (bool, bool, error) {
	raw, ok := m[key]
	if !ok || raw == nil {
		return false, false, nil
	}
	switch v := raw.(type) {
	case bool:
		return v, true, nil
	case string:
		b, err := strconv.ParseBool(v)
		if err != nil {
			return false, false, fmt.Errorf("field %q must be a boolean", key)
		}
		return b, true, nil
	default:
		return false, false, fmt.Errorf("field %q must be a boolean", key)
	}
}

func GetStringSlice(m map[string]any, key string) ([]string, bool, error) {
	raw, ok := m[key]
	if !ok || raw == nil {
		return nil, false, nil
	}
	list, ok := raw.([]any)
	if !ok {
		return nil, false, fmt.Errorf("field %q must be a list", key)
	}
	out := make([]string, 0, len(list))
	for _, item := range list {
		if item == nil {
			continue
		}
		out = append(out, fmt.Sprint(item))
	}
	return out, true, nil
}

func GetStringMap(m map[string]any, key string) (map[string]string, bool, error) {
	raw, ok := m[key]
	if !ok || raw == nil {
		return nil, false, nil
	}
	sub, ok := raw.(map[string]any)
	if !ok {
		return nil, false, fmt.Errorf("field %q must be a map", key)
	}
	out := make(map[string]string, len(sub))
	for k, v := range sub {
		if v == nil {
			out[k] = ""
		} else {
			out[k] = fmt.Sprint(v)
		}
	}
	return out, true, nil
}
