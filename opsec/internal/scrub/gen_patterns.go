//go:build ignore

// gen_patterns.go parses Gitleaks TOML rules and Presidio Python predefined
// recognizers using only the Go standard library, verifies RE2 compilation via
// regexp.Compile, and generates patterns_generated.go.
//
// Usage:
//
//	go run gen_patterns.go
package main

import (
	"bytes"
	"fmt"
	"go/format"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

const (
	gitleaksPath = "/home/obscurity/Projects/aits-research/tradecraft-dlp/gitleaks/config/gitleaks.toml"
	presidioDir  = "/home/obscurity/Projects/aits-research/tradecraft-dlp/presidio/presidio-analyzer/presidio_analyzer/predefined_recognizers"
	outputPath   = "patterns_generated.go"
)

type gitleaksRule struct {
	ID          string
	Description string
	Regex       string
	Path        string
	Entropy     float64
	SecretGroup int
	Keywords    []string
}

type presidioPattern struct {
	Entity   string
	Name     string
	Regex    string
	Score    float64
	Context  []string
	File     string
}

func main() {
	glRules, err := parseGitleaksTOML(gitleaksPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "parse gitleaks: %v\n", err)
		os.Exit(1)
	}

	var glCompiled []gitleaksRule
	var glFailed []string
	for _, r := range glRules {
		pat := r.Regex
		if pat == "" {
			pat = r.Path
		}
		if pat == "" {
			glFailed = append(glFailed, r.ID+" (empty regex and path)")
			continue
		}
		re, err := regexp.Compile(pat)
		if err != nil {
			glFailed = append(glFailed, fmt.Sprintf("%s: %v", r.ID, err))
			continue
		}
		// Gitleaks defaults secretGroup to 1 when the regex has capture groups
		// and secretGroup is not explicitly set.
		if r.Regex != "" && r.SecretGroup == 0 && re.NumSubexp() > 0 {
			r.SecretGroup = 1
		}
		for i, kw := range r.Keywords {
			r.Keywords[i] = strings.ToLower(kw)
		}
		glCompiled = append(glCompiled, r)
	}

	if len(glFailed) > 0 {
		fmt.Fprintf(os.Stderr, "gitleaks compile failures (%d):\n%s\n", len(glFailed), strings.Join(glFailed, "\n"))
		os.Exit(1)
	}

	prCompiled, prSkipped, err := parsePresidioDir(presidioDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "parse presidio: %v\n", err)
		os.Exit(1)
	}

	if err := writeGenerated(outputPath, glCompiled, len(glFailed), prCompiled, prSkipped); err != nil {
		fmt.Fprintf(os.Stderr, "write generated: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("Generated %s:\n", outputPath)
	fmt.Printf("  Gitleaks: %d compiled, %d failed\n", len(glCompiled), len(glFailed))
	fmt.Printf("  Presidio: %d compiled, %d skipped (PCRE/non-RE2)\n", len(prCompiled), prSkipped)
}

// --- Gitleaks TOML parser (pure stdlib) ---

func parseGitleaksTOML(path string) ([]gitleaksRule, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	src := string(raw)
	pos := 0
	n := len(src)

	var rules []gitleaksRule
	var cur *gitleaksRule
	inRuleTop := false

	skipWSAndComments := func() {
		for pos < n {
			c := src[pos]
			if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
				pos++
				continue
			}
			if c == '#' {
				for pos < n && src[pos] != '\n' {
					pos++
				}
				continue
			}
			break
		}
	}

	readIdent := func() string {
		start := pos
		for pos < n && (unicode.IsLetter(rune(src[pos])) || unicode.IsDigit(rune(src[pos])) || src[pos] == '_' || src[pos] == '-') {
			pos++
		}
		return src[start:pos]
	}

	readTOMLString := func() (string, error) {
		if pos >= n {
			return "", fmt.Errorf("unexpected EOF reading string")
		}
		// Triple-quoted literal '''...'''
		if strings.HasPrefix(src[pos:], "'''") {
			pos += 3
			if pos < n && src[pos] == '\n' {
				pos++
			} else if strings.HasPrefix(src[pos:], "\r\n") {
				pos += 2
			}
			end := strings.Index(src[pos:], "'''")
			if end < 0 {
				return "", fmt.Errorf("unterminated ''' string")
			}
			val := src[pos : pos+end]
			pos += end + 3
			return val, nil
		}
		// Triple-quoted basic """..."""
		if strings.HasPrefix(src[pos:], `"""`) {
			pos += 3
			if pos < n && src[pos] == '\n' {
				pos++
			} else if strings.HasPrefix(src[pos:], "\r\n") {
				pos += 2
			}
			var b strings.Builder
			for pos < n {
				if strings.HasPrefix(src[pos:], `"""`) {
					pos += 3
					return b.String(), nil
				}
				if src[pos] == '\\' && pos+1 < n {
					ch, adv := unescapeTOMLBasic(src, pos)
					b.WriteString(ch)
					pos += adv
					continue
				}
				b.WriteByte(src[pos])
				pos++
			}
			return "", fmt.Errorf("unterminated \"\"\" string")
		}
		// Single-quoted literal '...'
		if src[pos] == '\'' {
			pos++
			start := pos
			for pos < n && src[pos] != '\'' && src[pos] != '\n' {
				pos++
			}
			if pos >= n || src[pos] != '\'' {
				return "", fmt.Errorf("unterminated ' string")
			}
			val := src[start:pos]
			pos++
			return val, nil
		}
		// Double-quoted basic "..."
		if src[pos] == '"' {
			pos++
			var b strings.Builder
			for pos < n {
				if src[pos] == '"' {
					pos++
					return b.String(), nil
				}
				if src[pos] == '\\' && pos+1 < n {
					ch, adv := unescapeTOMLBasic(src, pos)
					b.WriteString(ch)
					pos += adv
					continue
				}
				b.WriteByte(src[pos])
				pos++
			}
			return "", fmt.Errorf("unterminated \" string")
		}
		return "", fmt.Errorf("expected string at pos %d (%q)", pos, src[pos:min(n, pos+16)])
	}

	readTOMLValue := func() (any, error) {
		skipWSAndComments()
		if pos >= n {
			return nil, fmt.Errorf("unexpected EOF")
		}
		c := src[pos]
		if c == '\'' || c == '"' {
			return readTOMLString()
		}
		if c == '[' {
			pos++
			var items []string
			for {
				skipWSAndComments()
				if pos >= n {
					return nil, fmt.Errorf("unterminated array")
				}
				if src[pos] == ']' {
					pos++
					return items, nil
				}
				if src[pos] == ',' {
					pos++
					continue
				}
				s, err := readTOMLString()
				if err != nil {
					return nil, err
				}
				items = append(items, s)
			}
		}
		// Number or bool or bare token
		start := pos
		for pos < n && src[pos] != '\n' && src[pos] != '\r' && src[pos] != '#' {
			pos++
		}
		tok := strings.TrimSpace(src[start:pos])
		if f, err := strconv.ParseFloat(tok, 64); err == nil {
			return f, nil
		}
		return tok, nil
	}

	for {
		skipWSAndComments()
		if pos >= n {
			break
		}
		if src[pos] == '[' {
			// Table header
			lineEnd := strings.IndexByte(src[pos:], '\n')
			var header string
			if lineEnd < 0 {
				header = strings.TrimSpace(src[pos:])
				pos = n
			} else {
				header = strings.TrimSpace(src[pos : pos+lineEnd])
				pos += lineEnd + 1
			}
			// Strip trailing comment if any
			if idx := strings.IndexByte(header, '#'); idx >= 0 {
				header = strings.TrimSpace(header[:idx])
			}
			if header == "[[rules]]" {
				if cur != nil {
					rules = append(rules, *cur)
				}
				cur = &gitleaksRule{}
				inRuleTop = true
			} else {
				// Any other table header like [allowlist], [[rules.allowlists]], [rules.allowlist]
				inRuleTop = false
			}
			continue
		}

		key := readIdent()
		if key == "" {
			// Skip unknown line
			if idx := strings.IndexByte(src[pos:], '\n'); idx >= 0 {
				pos += idx + 1
			} else {
				pos = n
			}
			continue
		}
		skipWSAndComments()
		if pos < n && src[pos] == '=' {
			pos++
		}
		val, err := readTOMLValue()
		if err != nil {
			return nil, fmt.Errorf("key %q: %w", key, err)
		}
		if cur != nil && inRuleTop {
			switch key {
			case "id":
				if s, ok := val.(string); ok {
					cur.ID = s
				}
			case "description":
				if s, ok := val.(string); ok {
					cur.Description = s
				}
			case "regex":
				if s, ok := val.(string); ok {
					cur.Regex = s
				}
			case "path":
				if s, ok := val.(string); ok {
					cur.Path = s
				}
			case "entropy":
				if f, ok := val.(float64); ok {
					cur.Entropy = f
				}
			case "secretGroup":
				if f, ok := val.(float64); ok {
					cur.SecretGroup = int(f)
				}
			case "keywords":
				if arr, ok := val.([]string); ok {
					cur.Keywords = arr
				}
			}
		}
	}
	if cur != nil {
		rules = append(rules, *cur)
	}
	return rules, nil
}

func unescapeTOMLBasic(src string, pos int) (string, int) {
	if pos+1 >= len(src) {
		return "\\", 1
	}
	switch src[pos+1] {
	case 'n':
		return "\n", 2
	case 'r':
		return "\r", 2
	case 't':
		return "\t", 2
	case '\\':
		return "\\", 2
	case '"':
		return "\"", 2
	case 'b':
		return "\b", 2
	case 'f':
		return "\f", 2
	default:
		return string(src[pos+1]), 2
	}
}

// --- Presidio Python recognizer parser (pure stdlib) ---

var (
	reSupportedEntity = regexp.MustCompile(`supported_entity(?:\s*:\s*str)?\s*=\s*["']([A-Z0-9_]+)["']`)
	reContextBlock    = regexp.MustCompile(`(?s)CONTEXT\s*(?::[^=]+)?=\s*\[(.*?)\]`)
	rePyStringSimple  = regexp.MustCompile(`["']([^"'\n]+)["']`)
)

var genericPresidioContextStopwords = map[string]bool{
	"id":             true,
	"no":             true,
	"code":           true,
	"us":             true,
	"pi":             true,
	"cf":             true,
	"lic":            true,
	"lic#":           true,
	"reg":            true,
	"car":            true,
	"pass":           true,
	"check":          true,
	"save":           true,
	"sec":            true,
	"sin":            true,
	"pan":            true,
	"tin":            true,
	"fin":            true,
	"permit":         true,
	"identification": true,
	"dls":            true,
	"cdls":           true,
}

var presidioContextOverrides = map[string][]string{
	"US_DRIVER_LICENSE": {"driver", "driver's license", "drivers license", "driver license", "license", "licence", "dln", "dl#", "dmv", "motor vehicle", "driving"},
}

func sanitizePresidioContext(entity string, raw []string) []string {
	if override, ok := presidioContextOverrides[entity]; ok {
		return append([]string(nil), override...)
	}
	seen := make(map[string]bool, len(raw))
	out := make([]string, 0, len(raw))
	for _, kw := range raw {
		kw = strings.ToLower(strings.TrimSpace(kw))
		if len(kw) < 2 || genericPresidioContextStopwords[kw] || seen[kw] {
			continue
		}
		seen[kw] = true
		out = append(out, kw)
	}
	if len(out) == 0 {
		// Fall back to raw if filtering removed everything so we never disable context gating.
		return raw
	}
	return out
}

func parsePresidioDir(root string) ([]presidioPattern, int, error) {
	var files []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && strings.HasSuffix(d.Name(), ".py") && d.Name() != "__init__.py" {
			files = append(files, p)
		}
		return nil
	})
	if err != nil {
		return nil, 0, err
	}
	sort.Strings(files)

	var compiled []presidioPattern
	skipped := 0

	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			return nil, 0, err
		}
		src := string(raw)
		rel, _ := filepath.Rel(root, f)

		entity := ""
		if m := reSupportedEntity.FindStringSubmatch(src); len(m) > 1 {
			entity = m[1]
		}
		if entity == "" {
			// Fallback to filename
			base := strings.TrimSuffix(filepath.Base(f), "_recognizer.py")
			entity = strings.ToUpper(base)
		}

		var ctx []string
		if m := reContextBlock.FindStringSubmatch(src); len(m) > 1 {
			for _, sm := range rePyStringSimple.FindAllStringSubmatch(m[1], -1) {
				kw := strings.ToLower(strings.TrimSpace(sm[1]))
				if len(kw) >= 2 {
					ctx = append(ctx, kw)
				}
			}
		}
		if len(ctx) > 0 || presidioContextOverrides[entity] != nil {
			ctx = sanitizePresidioContext(entity, ctx)
		}

		patterns := extractPyPatterns(src)
		for _, p := range patterns {
			if p.regex == "" {
				skipped++
				continue
			}
			if _, err := regexp.Compile(p.regex); err != nil {
				skipped++
				continue
			}
			compiled = append(compiled, presidioPattern{
				Entity:  entity,
				Name:    p.name,
				Regex:   p.regex,
				Score:   p.score,
				Context: ctx,
				File:    rel,
			})
		}
	}
	return compiled, skipped, nil
}

type rawPyPattern struct {
	name  string
	regex string
	score float64
}

func extractPyPatterns(src string) []rawPyPattern {
	var out []rawPyPattern
	n := len(src)
	idx := 0
	for {
		loc := strings.Index(src[idx:], "Pattern(")
		if loc < 0 {
			break
		}
		// Ensure it's not PatternRecognizer( or something ending in Pattern(
		abs := idx + loc
		if abs > 0 {
			prev := src[abs-1]
			if unicode.IsLetter(rune(prev)) || unicode.IsDigit(rune(prev)) || prev == '_' {
				idx = abs + len("Pattern(")
				continue
			}
		}
		// Skip class/def/import lines or comments
		lineStart := strings.LastIndexByte(src[:abs], '\n') + 1
		linePrefix := strings.TrimSpace(src[lineStart:abs])
		if strings.HasPrefix(linePrefix, "#") || strings.HasPrefix(linePrefix, "from ") || strings.HasPrefix(linePrefix, "import ") || strings.HasPrefix(linePrefix, "class ") || strings.HasPrefix(linePrefix, "def ") {
			idx = abs + len("Pattern(")
			continue
		}

		argsStart := abs + len("Pattern(")
		argsStr, endPos, ok := extractBalancedParens(src, argsStart)
		if !ok {
			idx = argsStart
			continue
		}
		idx = endPos

		if p, ok := parsePatternArgs(argsStr); ok {
			out = append(out, p)
		}
	}
	_ = n
	return out
}

func extractBalancedParens(src string, start int) (string, int, bool) {
	depth := 1
	i := start
	n := len(src)
	for i < n && depth > 0 {
		c := src[i]
		if c == '#' {
			for i < n && src[i] != '\n' {
				i++
			}
			continue
		}
		if c == '"' || c == '\'' {
			_, next, ok := readPyStringToken(src, i)
			if !ok {
				return "", i, false
			}
			i = next
			continue
		}
		if c == '(' {
			depth++
		} else if c == ')' {
			depth--
			if depth == 0 {
				return src[start:i], i + 1, true
			}
		}
		i++
	}
	return "", i, false
}

func parsePatternArgs(args string) (rawPyPattern, bool) {
	// Split top-level comma-separated arguments
	var parts []string
	i := 0
	n := len(args)
	partStart := 0
	depth := 0
	for i < n {
		c := args[i]
		if c == '#' {
			for i < n && args[i] != '\n' {
				i++
			}
			continue
		}
		if c == '"' || c == '\'' {
			_, next, ok := readPyStringToken(args, i)
			if !ok {
				return rawPyPattern{}, false
			}
			i = next
			continue
		}
		if c == '(' || c == '[' || c == '{' {
			depth++
		} else if c == ')' || c == ']' || c == '}' {
			depth--
		} else if c == ',' && depth == 0 {
			parts = append(parts, strings.TrimSpace(args[partStart:i]))
			partStart = i + 1
		}
		i++
	}
	if tail := strings.TrimSpace(args[partStart:]); tail != "" {
		parts = append(parts, tail)
	}

	if len(parts) < 2 {
		return rawPyPattern{}, false
	}

	var p rawPyPattern
	posIdx := 0
	for _, part := range parts {
		// Check for keyword arg: name=..., regex=..., score=...
		if eq := findTopLevelEq(part); eq > 0 {
			k := strings.TrimSpace(part[:eq])
			v := strings.TrimSpace(part[eq+1:])
			switch k {
			case "name":
				if s, ok := evalPyStringExpr(v); ok {
					p.name = s
				}
			case "regex":
				if s, ok := evalPyStringExpr(v); ok {
					p.regex = s
				} else {
					return rawPyPattern{}, false
				}
			case "score":
				if f, err := strconv.ParseFloat(v, 64); err == nil {
					p.score = f
				}
			}
			continue
		}
		switch posIdx {
		case 0:
			if s, ok := evalPyStringExpr(part); ok {
				p.name = s
			}
		case 1:
			if s, ok := evalPyStringExpr(part); ok {
				p.regex = s
			} else {
				return rawPyPattern{}, false
			}
		case 2:
			if f, err := strconv.ParseFloat(part, 64); err == nil {
				p.score = f
			}
		}
		posIdx++
	}
	if p.name == "" || p.regex == "" {
		return rawPyPattern{}, false
	}
	return p, true
}

func findTopLevelEq(s string) int {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '"' || c == '\'' || c == '(' || c == '[' {
			return -1
		}
		if c == '=' {
			return i
		}
	}
	return -1
}

// evalPyStringExpr evaluates one or more adjacent Python string literals
// (e.g. r"foo" \n r"bar"). Returns false if dynamic (f-string, variable, etc.).
func evalPyStringExpr(expr string) (string, bool) {
	var b strings.Builder
	i := 0
	n := len(expr)
	count := 0
	for i < n {
		// Skip whitespace, comments, parens, or '+' between concatenated strings
		for i < n && (expr[i] == ' ' || expr[i] == '\t' || expr[i] == '\r' || expr[i] == '\n' || expr[i] == '+' || expr[i] == '(' || expr[i] == ')') {
			i++
		}
		if i < n && expr[i] == '#' {
			for i < n && expr[i] != '\n' {
				i++
			}
			continue
		}
		if i >= n {
			break
		}
		// Check optional string prefix (r, R, u, U)
		isRaw := false
		if (expr[i] == 'r' || expr[i] == 'R') && i+1 < n && (expr[i+1] == '"' || expr[i+1] == '\'') {
			isRaw = true
			i++
		} else if (expr[i] == 'u' || expr[i] == 'U') && i+1 < n && (expr[i+1] == '"' || expr[i+1] == '\'') {
			i++
		}
		if i >= n || (expr[i] != '"' && expr[i] != '\'') {
			return "", false
		}
		rawLit, next, ok := readPyStringToken(expr, i)
		if !ok {
			return "", false
		}
		if isRaw {
			b.WriteString(rawLit)
		} else {
			b.WriteString(unescapePyString(rawLit))
		}
		i = next
		count++
	}
	return b.String(), count > 0
}

func readPyStringToken(src string, start int) (string, int, bool) {
	if start >= len(src) {
		return "", start, false
	}
	q := src[start]
	if strings.HasPrefix(src[start:], `"""`) || strings.HasPrefix(src[start:], `'''`) {
		delim := src[start : start+3]
		i := start + 3
		for i < len(src) {
			if strings.HasPrefix(src[i:], delim) {
				return src[start+3 : i], i + 3, true
			}
			if src[i] == '\\' && i+1 < len(src) {
				i += 2
				continue
			}
			i++
		}
		return "", i, false
	}
	i := start + 1
	for i < len(src) {
		if src[i] == q {
			return src[start+1 : i], i + 1, true
		}
		if src[i] == '\\' && i+1 < len(src) {
			i += 2
			continue
		}
		if src[i] == '\n' {
			return "", i, false
		}
		i++
	}
	return "", i, false
}

func unescapePyString(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			switch s[i+1] {
			case 'n':
				b.WriteByte('\n')
				i++
			case 'r':
				b.WriteByte('\r')
				i++
			case 't':
				b.WriteByte('\t')
				i++
			case '\\':
				b.WriteByte('\\')
				i++
			case '\'':
				b.WriteByte('\'')
				i++
			case '"':
				b.WriteByte('"')
				i++
			default:
				// Keep backslash for regex escapes like \b, \d, \s, \w
				b.WriteByte('\\')
				b.WriteByte(s[i+1])
				i++
			}
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// --- Code generation ---

func writeGenerated(path string, gl []gitleaksRule, glFailed int, pr []presidioPattern, prSkipped int) error {
	var buf bytes.Buffer
	buf.WriteString("// Code generated by gen_patterns.go; DO NOT EDIT.\n\n")
	buf.WriteString("package scrub\n\n")
	buf.WriteString("import \"regexp\"\n\n")

	fmt.Fprintf(&buf, "const (\n")
	fmt.Fprintf(&buf, "\tGitleaksRulesCompiled = %d\n", len(gl))
	fmt.Fprintf(&buf, "\tGitleaksRulesFailed   = %d\n", glFailed)
	fmt.Fprintf(&buf, "\tPresidioPatternsCompiled = %d\n", len(pr))
	fmt.Fprintf(&buf, "\tPresidioPatternsSkipped  = %d\n", prSkipped)
	fmt.Fprintf(&buf, ")\n\n")

	buf.WriteString(`// gitleaksRuleDef defines a compiled Gitleaks detection rule.
type gitleaksRuleDef struct {
	ID          string
	Description string
	Regex       *regexp.Regexp
	PathRegex   *regexp.Regexp
	Entropy     float64
	SecretGroup int
	Keywords    []string
}

// presidioPatternDef defines a compiled RE2-compatible Presidio PII pattern.
type presidioPatternDef struct {
	Entity  string
	Name    string
	Regex   *regexp.Regexp
	Score   float64
	Context []string
}

`)

	buf.WriteString("var gitleaksRules = []gitleaksRuleDef{\n")
	for _, r := range gl {
		fmt.Fprintf(&buf, "\t{\n")
		fmt.Fprintf(&buf, "\t\tID:          %q,\n", r.ID)
		fmt.Fprintf(&buf, "\t\tDescription: %q,\n", r.Description)
		if r.Regex != "" {
			fmt.Fprintf(&buf, "\t\tRegex:       regexp.MustCompile(%q),\n", r.Regex)
		}
		if r.Path != "" {
			fmt.Fprintf(&buf, "\t\tPathRegex:   regexp.MustCompile(%q),\n", r.Path)
		}
		if r.Entropy > 0 {
			fmt.Fprintf(&buf, "\t\tEntropy:     %v,\n", r.Entropy)
		}
		if r.SecretGroup > 0 {
			fmt.Fprintf(&buf, "\t\tSecretGroup: %d,\n", r.SecretGroup)
		}
		if len(r.Keywords) > 0 {
			buf.WriteString("\t\tKeywords:    []string{")
			for i, kw := range r.Keywords {
				if i > 0 {
					buf.WriteString(", ")
				}
				fmt.Fprintf(&buf, "%q", kw)
			}
			buf.WriteString("},\n")
		}
		fmt.Fprintf(&buf, "\t},\n")
	}
	buf.WriteString("}\n\n")

	buf.WriteString("var presidioPatterns = []presidioPatternDef{\n")
	for _, p := range pr {
		fmt.Fprintf(&buf, "\t{\n")
		fmt.Fprintf(&buf, "\t\tEntity: %q,\n", p.Entity)
		fmt.Fprintf(&buf, "\t\tName:   %q,\n", p.Name)
		fmt.Fprintf(&buf, "\t\tRegex:  regexp.MustCompile(%q),\n", p.Regex)
		fmt.Fprintf(&buf, "\t\tScore:  %v,\n", p.Score)
		if len(p.Context) > 0 {
			buf.WriteString("\t\tContext: []string{")
			for i, kw := range p.Context {
				if i > 0 {
					buf.WriteString(", ")
				}
				fmt.Fprintf(&buf, "%q", kw)
			}
			buf.WriteString("},\n")
		}
		fmt.Fprintf(&buf, "\t},\n")
	}
	buf.WriteString("}\n")

	formatted, err := format.Source(buf.Bytes())
	if err != nil {
		// Write unformatted for debugging if gofmt fails
		_ = os.WriteFile(path, buf.Bytes(), 0o644)
		return fmt.Errorf("gofmt: %w", err)
	}
	return os.WriteFile(path, formatted, 0o644)
}
