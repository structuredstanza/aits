package kb

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

type tomlDoc struct {
	rule       map[string]any
	techniques []string
}

// parseElasticTOML parses an Elastic Detection Rule (.toml) into an OPSEC Rule.
func parseElasticTOML(data []byte, source string) ([]Rule, error) {
	doc, err := parseTOMLDoc(string(data))
	if err != nil {
		return nil, err
	}
	if len(doc.rule) == 0 {
		return nil, nil
	}

	name, _ := doc.rule["name"].(string)
	query, _ := doc.rule["query"].(string)
	if strings.TrimSpace(name) == "" || strings.TrimSpace(query) == "" {
		return nil, nil
	}

	ruleID, _ := doc.rule["rule_id"].(string)
	if ruleID == "" {
		ruleID, _ = doc.rule["id"].(string)
	}
	if ruleID == "" {
		ruleID = slugify(name)
	} else {
		ruleID = strings.ToLower(strings.TrimSpace(ruleID))
	}
	id := "elastic-" + ruleID

	severity, _ := doc.rule["severity"].(string)
	severity = strings.ToLower(strings.TrimSpace(severity))

	riskScore := 0
	if rs, ok := doc.rule["risk_score"].(int); ok {
		riskScore = rs
	}
	if severity == "" {
		severity = noiseScoreToSeverity(riskScore)
	}
	if riskScore == 0 {
		riskScore = severityToNoiseScore(severity)
	}

	tags := toStringSlice(doc.rule["tags"])
	indices := toStringSlice(doc.rule["index"])
	telemetry := mapElasticTelemetry(tags, indices, query)
	tools, patterns, matchAll, ok := extractElasticIndicators(query)
	if !ok {
		return nil, nil
	}

	primaryTool := ""
	var aliases []string
	if len(tools) > 0 {
		primaryTool = tools[0]
		if len(tools) > 1 {
			aliases = tools[1:]
		}
	}

	detLabel := fmt.Sprintf("Elastic [%s]: %s", strings.ToUpper(severity), name)
	detections := []string{detLabel}
	if desc, ok := doc.rule["description"].(string); ok {
		desc = strings.TrimSpace(desc)
		if desc != "" {
			if len(desc) > 200 {
				desc = desc[:197] + "..."
			}
			detections = append(detections, desc)
		}
	}

	if source == "" {
		source = "elastic:" + filepath.Base(ruleID)
	}

	rule := Rule{
		ID:         id,
		Name:       name,
		Tool:       primaryTool,
		Aliases:    dedupeStrings(aliases),
		Severity:   severity,
		NoiseScore: riskScore,
		Patterns:   dedupeStrings(patterns),
		MatchAll:   dedupeStrings(matchAll),
		MitreIDs:   dedupeStrings(doc.techniques),
		Detections: detections,
		Tags:       dedupeStrings(tags),
		Telemetry:  telemetry,
		Source:     source,
	}
	sanitized, keep := sanitizeExternalRule(rule)
	if !keep {
		return nil, nil
	}
	return []Rule{sanitized}, nil
}

func mapElasticTelemetry(tags, indices []string, query string) []string {
	var tel []string
	for _, t := range tags {
		tl := strings.ToLower(t)
		switch {
		case strings.Contains(tl, "os: windows") || strings.Contains(tl, "platform: windows"):
			tel = append(tel, TelemetryWindowsSysmon)
		case strings.Contains(tl, "os: linux") || strings.Contains(tl, "platform: linux"):
			tel = append(tel, TelemetryLinuxAuditd)
		case strings.Contains(tl, "os: macos") || strings.Contains(tl, "platform: macos"):
			tel = append(tel, TelemetryMacOSES)
		case strings.Contains(tl, "domain: network") || strings.Contains(tl, "zeek") || strings.Contains(tl, "suricata"):
			tel = append(tel, TelemetryNetwork)
		}
	}
	for _, idx := range indices {
		il := strings.ToLower(idx)
		switch {
		case strings.Contains(il, "winlogbeat") || strings.Contains(il, "windows"):
			tel = append(tel, TelemetryWindowsSysmon)
		case strings.Contains(il, "auditbeat") || strings.Contains(il, "auditd"):
			tel = append(tel, TelemetryLinuxAuditd)
		case strings.Contains(il, "packetbeat") || strings.Contains(il, "network") || strings.Contains(il, "zeek") || strings.Contains(il, "suricata") || strings.Contains(il, "dns"):
			tel = append(tel, TelemetryNetwork)
		}
	}
	ql := strings.ToLower(query)
	if strings.Contains(ql, `host.os.type:"windows"`) || strings.Contains(ql, `host.os.type: "windows"`) || strings.Contains(ql, `host.os.type == "windows"`) {
		tel = append(tel, TelemetryWindowsSysmon)
	}
	if strings.Contains(ql, `host.os.type:"linux"`) || strings.Contains(ql, `host.os.type: "linux"`) || strings.Contains(ql, `host.os.type == "linux"`) {
		tel = append(tel, TelemetryLinuxAuditd)
	}
	if strings.Contains(ql, `host.os.type:"macos"`) || strings.Contains(ql, `host.os.type: "macos"`) || strings.Contains(ql, `host.os.type == "macos"`) {
		tel = append(tel, TelemetryMacOSES)
	}
	return dedupeStrings(tel)
}

var (
	elasticProcFieldRe = regexp.MustCompile(`(?i)(?:^|[^a-z0-9_.])(?:process\.name|process\.pe\.original_file_name|winlog\.event_data\.OriginalFileName)\s*(?::|==|in)\s*(?:\(([^)]+)\)|"([^"]+)"|'([^']+)')`)
	elasticCmdFieldRe  = regexp.MustCompile(`(?i)(?:^|[^a-z0-9_.])(?:process\.command_line|process\.args)\s*(?::|==|in|like~?)\s*(?:\(([^)]+)\)|"([^"]+)"|'([^']+)')`)
	elasticQuotedRe    = regexp.MustCompile(`"([^"]{2,120})"|'([^']{2,120})'`)
	elasticNonProcRe   = regexp.MustCompile(`(?i)^\s*(?:file|registry|network|dns|library|authentication|api)\s+where\b`)
	elasticNegProcRe   = regexp.MustCompile(`(?i)\bnot\s+(?:\(\s*)?process\.(?:name|executable|pe\.original_file_name)\b`)
)

// stripElasticNotClauses removes `not (...)` and `not <field> <op> <val>` exclusion
// blocks so excluded benign binaries (e.g., `and not (process.name in ("ls", "find"))`)
// are never extracted as positive detection indicators.
func stripElasticNotClauses(q string) string {
	lower := strings.ToLower(q)
	var b strings.Builder
	b.Grow(len(q))
	n := len(q)
	i := 0
	inSingle := false
	inDouble := false

	for i < n {
		c := q[i]
		if c == '\'' && !inDouble {
			inSingle = !inSingle
			b.WriteByte(c)
			i++
			continue
		}
		if c == '"' && !inSingle && (i == 0 || q[i-1] != '\\') {
			inDouble = !inDouble
			b.WriteByte(c)
			i++
			continue
		}
		if !inSingle && !inDouble {
			// Check word boundary before "not"
			prevOK := i == 0 || !(isIdentChar(lower[i-1]))
			if prevOK && strings.HasPrefix(lower[i:], "not") && (i+3 == n || !isIdentChar(lower[i+3])) {
				j := i + 3
				for j < n && (q[j] == ' ' || q[j] == '\t' || q[j] == '\n' || q[j] == '\r') {
					j++
				}
				if j < n && q[j] == '(' {
					// Skip balanced parenthesized exclusion block.
					depth := 1
					j++
					sIn, dIn := false, false
					for j < n && depth > 0 {
						ch := q[j]
						if ch == '\'' && !dIn {
							sIn = !sIn
						} else if ch == '"' && !sIn && (j == 0 || q[j-1] != '\\') {
							dIn = !dIn
						} else if !sIn && !dIn {
							if ch == '(' {
								depth++
							} else if ch == ')' {
								depth--
							}
						}
						j++
					}
					b.WriteByte(' ')
					i = j
					continue
				}
				// Skip single negated predicate up to next top-level `and`/`or`/`)`/`]`/newline.
				sIn, dIn := false, false
				depth := 0
				for j < n {
					ch := q[j]
					if ch == '\'' && !dIn {
						sIn = !sIn
					} else if ch == '"' && !sIn && (j == 0 || q[j-1] != '\\') {
						dIn = !dIn
					} else if !sIn && !dIn {
						if ch == '(' {
							depth++
						} else if ch == ')' {
							if depth == 0 {
								break
							}
							depth--
						} else if ch == ']' && depth == 0 {
							break
						} else if depth == 0 && (strings.HasPrefix(lower[j:], " and ") || strings.HasPrefix(lower[j:], " or ")) {
							break
						}
					}
					j++
				}
				b.WriteByte(' ')
				i = j
				continue
			}
		}
		b.WriteByte(c)
		i++
	}
	return b.String()
}

func isIdentChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '.'
}

func extractElasticIndicators(query string) (tools, patterns, matchAll []string, ok bool) {
	lowerOrig := strings.ToLower(query)
	// Skip runtime-only Elastic rules whose core condition requires container context
	// (`container.id`) or negated process masquerading (`not process.name`), which a static
	// CLI pre-flight engine cannot evaluate without false-positiving on legitimate binaries.
	if strings.Contains(lowerOrig, "container.id") || elasticNegProcRe.MatchString(lowerOrig) {
		return nil, nil, nil, false
	}

	cleaned := stripElasticNotClauses(query)
	lowerClean := strings.ToLower(cleaned)

	// Extract explicit process names (ONLY into tools, NEVER into patterns).
	for _, m := range elasticProcFieldRe.FindAllStringSubmatch(cleaned, -1) {
		group := m[1]
		if group == "" {
			group = m[2]
		}
		if group == "" {
			group = m[3]
		}
		for _, tok := range extractQuotedOrBareTokens(group) {
			tok = strings.Trim(tok, "*?")
			if tok == "" || len(tok) < 2 || strings.ContainsAny(tok, "*?") {
				continue
			}
			base := tok
			if idx := strings.LastIndexAny(base, `/\`); idx >= 0 {
				base = base[idx+1:]
			}
			base = strings.ToLower(strings.TrimSpace(base))
			if base != "" && !strings.HasSuffix(base, ".") {
				tools = append(tools, base)
			}
		}
	}

	// Extract concrete process.command_line / process.args patterns while preserving AND/OR groups.
	var orGroups [][]string
	for _, m := range elasticCmdFieldRe.FindAllStringSubmatch(cleaned, -1) {
		isGroup := m[1] != ""
		raw := m[1]
		if raw == "" {
			raw = m[2]
		}
		if raw == "" {
			raw = m[3]
		}
		var vals []string
		for _, tok := range extractQuotedOrBareTokens(raw) {
			tok = strings.TrimSpace(strings.Trim(tok, "*?"))
			// Skip patterns containing internal wildcards like "*-*d*" or "/proc/*/maps"
			if tok == "" || len(tok) < 3 || strings.ContainsAny(tok, "*?") {
				continue
			}
			vals = append(vals, tok)
		}
		vals = dedupeStrings(vals)
		if len(vals) == 0 {
			continue
		}
		if !isGroup && len(vals) == 1 {
			matchAll = append(matchAll, vals[0])
		} else {
			orGroups = append(orGroups, vals)
		}
	}

	tools = dedupeStrings(tools)
	matchAll = dedupeStrings(matchAll)

	// Skip non-process event queries (file/registry/network/dns) unless concrete CLI args exist.
	if elasticNonProcRe.MatchString(cleaned) && len(matchAll) == 0 && len(orGroups) == 0 {
		return nil, nil, nil, false
	}

	// Skip Elastic rules that depend on runtime process.parent / process.user.id / file.path
	// without concrete CLI command_line/args patterns (unless all tools are unmistakably offensive).
	hasRuntimeOnlyContext := strings.Contains(lowerClean, "process.parent.") ||
		strings.Contains(lowerClean, "process.user.id") ||
		strings.Contains(lowerClean, "process.real_user.id") ||
		strings.Contains(lowerClean, "file.path") ||
		strings.Contains(lowerClean, "event.category:file") ||
		strings.Contains(lowerClean, `event.category == "file"`)
	if hasRuntimeOnlyContext && len(matchAll) == 0 && len(orGroups) == 0 {
		var offensiveOnly []string
		for _, t := range tools {
			if !isUbiquitousBenignTool(t) {
				offensiveOnly = append(offensiveOnly, t)
			}
		}
		if len(offensiveOnly) == 0 {
			return nil, nil, nil, false
		}
		tools = offensiveOnly
	}

	// Multi-step EQL `sequence` rules often combine multiple processes (e.g., `base64` OR `openssl` OR `python`).
	// If the query has multiple OR-branches with `sequence` and benign tools, require strong CLI args.
	if strings.Contains(lowerClean, "sequence ") && len(orGroups) > 0 {
		// Keep patterns only if there are discriminating patterns; put first group in patterns and rest in matchAll
		// ONLY when the query isn't a top-level OR of unrelated tool branches.
		if len(matchAll) == 0 && len(orGroups) == 1 {
			patterns = orGroups[0]
		} else if len(matchAll) > 0 {
			patterns = orGroups[0]
		} else {
			// Multiple OR branches across different tools in a sequence: drop if any tool is benign
			// because flattening cross-branch args loses per-tool binding.
			hasBenign := false
			for _, t := range tools {
				if isUbiquitousBenignTool(t) {
					hasBenign = true
					break
				}
			}
			if hasBenign {
				return nil, nil, nil, false
			}
			patterns = orGroups[0]
		}
	} else if len(orGroups) > 0 {
		patterns = dedupeStrings(orGroups[0])
		for _, g := range orGroups[1:] {
			if expr, valid := buildOrGroupRegex(g); valid {
				matchAll = append(matchAll, expr)
			}
		}
	}

	if len(tools) == 0 && len(patterns) == 0 && len(matchAll) == 0 {
		return nil, nil, nil, false
	}

	return tools, dedupeStrings(patterns), dedupeStrings(matchAll), true
}

func extractQuotedOrBareTokens(s string) []string {
	var out []string
	matches := elasticQuotedRe.FindAllStringSubmatch(s, -1)
	if len(matches) > 0 {
		for _, m := range matches {
			val := m[1]
			if val == "" {
				val = m[2]
			}
			if val != "" {
				out = append(out, val)
			}
		}
		return out
	}
	s = strings.TrimSpace(s)
	if s != "" && !strings.Contains(s, " ") {
		out = append(out, s)
	}
	return out
}

func toStringSlice(v any) []string {
	switch x := v.(type) {
	case []string:
		return x
	case string:
		if x != "" {
			return []string{x}
		}
	}
	return nil
}

// parseTOMLDoc is a lightweight stdlib TOML parser for Elastic Detection Rules.
func parseTOMLDoc(src string) (*tomlDoc, error) {
	doc := &tomlDoc{
		rule: make(map[string]any),
	}

	src = strings.ReplaceAll(src, "\r\n", "\n")
	n := len(src)
	i := 0
	section := ""

	skipWSAndComments := func(skipNewlines bool) {
		for i < n {
			c := src[i]
			if c == ' ' || c == '\t' || (skipNewlines && c == '\n') {
				i++
				continue
			}
			if c == '#' {
				for i < n && src[i] != '\n' {
					i++
				}
				continue
			}
			break
		}
	}

	parseString := func() (string, error) {
		if i >= n {
			return "", fmt.Errorf("unexpected EOF in string")
		}
		quote := src[i]
		// Check multiline """ or '''
		if i+2 < n && src[i+1] == quote && src[i+2] == quote {
			delim := src[i : i+3]
			i += 3
			if i < n && src[i] == '\n' {
				i++
			}
			end := strings.Index(src[i:], delim)
			if end < 0 {
				val := src[i:]
				i = n
				return val, nil
			}
			val := src[i : i+end]
			i += end + 3
			return val, nil
		}

		// Single-line string
		i++
		var b strings.Builder
		for i < n {
			c := src[i]
			if c == '\n' {
				i++
				break
			}
			if quote == '"' && c == '\\' && i+1 < n {
				i++
				esc := src[i]
				switch esc {
				case 'n':
					b.WriteByte('\n')
				case 't':
					b.WriteByte('\t')
				case 'r':
					b.WriteByte('\r')
				case '\\':
					b.WriteByte('\\')
				case '"':
					b.WriteByte('"')
				default:
					b.WriteByte(esc)
				}
				i++
				continue
			}
			if c == quote {
				i++
				return b.String(), nil
			}
			b.WriteByte(c)
			i++
		}
		return b.String(), nil
	}

	var parseValue func() (any, error)
	parseValue = func() (any, error) {
		skipWSAndComments(false)
		if i >= n {
			return nil, nil
		}
		c := src[i]
		if c == '"' || c == '\'' {
			return parseString()
		}
		if c == '[' {
			i++ // consume '['
			var items []string
			for i < n {
				skipWSAndComments(true)
				if i >= n {
					break
				}
				if src[i] == ']' {
					i++
					return items, nil
				}
				if src[i] == ',' {
					i++
					continue
				}
				val, err := parseValue()
				if err != nil {
					return items, err
				}
				if s, ok := val.(string); ok && s != "" {
					items = append(items, s)
				}
				skipWSAndComments(true)
				if i < n && src[i] == ',' {
					i++
				}
			}
			return items, nil
		}
		// Bare token (integer, bool, etc.)
		start := i
		for i < n && src[i] != '\n' && src[i] != '#' && src[i] != ',' && src[i] != ']' {
			i++
		}
		raw := strings.TrimSpace(src[start:i])
		if iv, err := strconv.Atoi(raw); err == nil {
			return iv, nil
		}
		return raw, nil
	}

	for i < n {
		skipWSAndComments(true)
		if i >= n {
			break
		}
		if src[i] == '[' {
			// Table header
			isArray := i+1 < n && src[i+1] == '['
			if isArray {
				i += 2
			} else {
				i++
			}
			start := i
			for i < n && src[i] != ']' && src[i] != '\n' {
				i++
			}
			section = strings.TrimSpace(src[start:i])
			if isArray && i+1 < n && src[i] == ']' && src[i+1] == ']' {
				i += 2
			} else if i < n && src[i] == ']' {
				i++
			}
			continue
		}

		// Key = Value
		keyStart := i
		for i < n && src[i] != '=' && src[i] != '\n' {
			i++
		}
		if i >= n || src[i] != '=' {
			if i < n && src[i] == '\n' {
				i++
			}
			continue
		}
		key := strings.TrimSpace(src[keyStart:i])
		key = strings.Trim(key, `"'`)
		i++ // consume '='

		val, err := parseValue()
		if err != nil {
			return doc, err
		}

		switch section {
		case "rule":
			doc.rule[key] = val
		case "rule.threat.technique", "rule.threat.subtechnique":
			if key == "id" {
				if idStr, ok := val.(string); ok && idStr != "" {
					doc.techniques = append(doc.techniques, strings.ToUpper(strings.TrimSpace(idStr)))
				}
			}
		}
	}

	return doc, nil
}
