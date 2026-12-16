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
	tools, patterns := extractElasticIndicators(query)

	if len(tools) == 0 && len(patterns) == 0 {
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

	return []Rule{{
		ID:         id,
		Name:       name,
		Tool:       primaryTool,
		Aliases:    dedupeStrings(aliases),
		Severity:   severity,
		NoiseScore: riskScore,
		Patterns:   dedupeStrings(patterns),
		MitreIDs:   dedupeStrings(doc.techniques),
		Detections: detections,
		Tags:       dedupeStrings(tags),
		Telemetry:  telemetry,
		Source:     source,
	}}, nil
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
	elasticProcFieldRe = regexp.MustCompile(`(?i)\b(?:process\.name|process\.pe\.original_file_name|winlog\.event_data\.OriginalFileName)\s*(?::|==|in)\s*(?:\(([^)]+)\)|"([^"]+)"|'([^']+)')`)
	elasticCmdFieldRe  = regexp.MustCompile(`(?i)\b(?:process\.command_line|process\.args|process\.executable)\s*(?::|==|in)\s*(?:\(([^)]+)\)|"([^"]+)"|'([^']+)')`)
	elasticQuotedRe    = regexp.MustCompile(`"([^"]{2,120})"|'([^']{2,120})'`)
)

func extractElasticIndicators(query string) (tools, patterns []string) {
	// Extract explicit process names.
	for _, m := range elasticProcFieldRe.FindAllStringSubmatch(query, -1) {
		group := m[1]
		if group == "" {
			group = m[2]
		}
		if group == "" {
			group = m[3]
		}
		for _, tok := range extractQuotedOrBareTokens(group) {
			tok = strings.Trim(tok, "*?")
			if tok == "" || len(tok) < 2 {
				continue
			}
			base := tok
			if idx := strings.LastIndexAny(base, `/\`); idx >= 0 {
				base = base[idx+1:]
			}
			if base != "" {
				tools = append(tools, strings.ToLower(base))
				patterns = append(patterns, base)
			}
		}
	}

	// Extract command line / args / executable patterns.
	for _, m := range elasticCmdFieldRe.FindAllStringSubmatch(query, -1) {
		group := m[1]
		if group == "" {
			group = m[2]
		}
		if group == "" {
			group = m[3]
		}
		for _, tok := range extractQuotedOrBareTokens(group) {
			tok = strings.Trim(tok, "*?")
			if tok == "" || len(tok) < 3 {
				continue
			}
			patterns = append(patterns, tok)
		}
	}

	return dedupeStrings(tools), dedupeStrings(patterns)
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
