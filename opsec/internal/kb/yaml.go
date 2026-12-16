package kb

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// parseToolProfileYAML parses AITS Tool OPSEC YAML profiles:
//
//	rules:
//	  - id: ...
//	    name: ...
//	    ...
func parseToolProfileYAML(data []byte, source string) ([]Rule, error) {
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	var rules []Rule
	var cur *Rule
	inRules := false
	curListField := ""
	itemIndent := -1

	flush := func() {
		if cur != nil && (cur.ID != "" || cur.Name != "") {
			if cur.Source == "" {
				cur.Source = source
			}
			if cur.Severity == "" && cur.NoiseScore > 0 {
				cur.Severity = noiseScoreToSeverity(cur.NoiseScore)
			} else if cur.NoiseScore == 0 && cur.Severity != "" {
				cur.NoiseScore = severityToNoiseScore(strings.ToLower(cur.Severity))
			}
			rules = append(rules, *cur)
		}
		cur = nil
		curListField = ""
	}

	for lineNum, raw := range lines {
		cleaned := stripYAMLComment(raw)
		trimmed := strings.TrimSpace(cleaned)
		if trimmed == "" || trimmed == "---" || trimmed == "..." {
			continue
		}
		indent := countLeadingSpaces(cleaned)

		if !inRules {
			if trimmed == "rules:" {
				inRules = true
			}
			continue
		}

		// Top-level key ends rules block.
		if indent == 0 && !strings.HasPrefix(trimmed, "-") {
			flush()
			if trimmed == "rules:" {
				inRules = true
				continue
			}
			inRules = false
			continue
		}

		// Start of a new rule item (`- id: ...` or `- name: ...`).
		if strings.HasPrefix(trimmed, "- ") && (itemIndent == -1 || indent <= itemIndent) {
			flush()
			itemIndent = indent
			cur = &Rule{}
			rest := strings.TrimSpace(strings.TrimPrefix(trimmed, "- "))
			if k, v, ok := splitYAMLKV(rest); ok {
				if err := assignRuleField(cur, k, v, &curListField); err != nil {
					return nil, fmt.Errorf("line %d: %w", lineNum+1, err)
				}
			}
			continue
		}

		if cur == nil {
			continue
		}

		// List element belonging to curListField.
		if strings.HasPrefix(trimmed, "- ") && curListField != "" {
			val := unquoteYAML(strings.TrimSpace(strings.TrimPrefix(trimmed, "- ")))
			appendRuleListField(cur, curListField, val)
			continue
		}

		// Regular key: value inside a rule item.
		if k, v, ok := splitYAMLKV(trimmed); ok {
			curListField = ""
			if err := assignRuleField(cur, k, v, &curListField); err != nil {
				return nil, fmt.Errorf("line %d: %w", lineNum+1, err)
			}
		}
	}
	flush()
	return rules, nil
}

func assignRuleField(r *Rule, key, val string, curListField *string) error {
	key = strings.ToLower(strings.TrimSpace(key))
	val = strings.TrimSpace(val)

	switch key {
	case "id":
		r.ID = unquoteYAML(val)
	case "name", "title":
		r.Name = unquoteYAML(val)
	case "tool":
		r.Tool = unquoteYAML(val)
	case "severity", "level":
		r.Severity = strings.ToLower(unquoteYAML(val))
	case "noise_score":
		if val != "" {
			n, err := strconv.Atoi(unquoteYAML(val))
			if err != nil {
				return fmt.Errorf("invalid noise_score %q: %w", val, err)
			}
			r.NoiseScore = n
		}
	case "source":
		r.Source = unquoteYAML(val)
	case "aliases", "patterns", "match_all", "exclude_patterns", "mitre_ids", "detections", "safer_alternatives", "tags", "telemetry":
		if val == "" {
			*curListField = key
		} else if strings.HasPrefix(val, "[") && strings.HasSuffix(val, "]") {
			items := parseInlineYAMLList(val)
			for _, it := range items {
				appendRuleListField(r, key, it)
			}
		} else {
			appendRuleListField(r, key, unquoteYAML(val))
		}
	}
	return nil
}

func appendRuleListField(r *Rule, field, val string) {
	if val == "" {
		return
	}
	switch field {
	case "aliases":
		r.Aliases = append(r.Aliases, val)
	case "patterns":
		r.Patterns = append(r.Patterns, val)
	case "match_all":
		r.MatchAll = append(r.MatchAll, val)
	case "exclude_patterns":
		r.ExcludePatterns = append(r.ExcludePatterns, val)
	case "mitre_ids":
		r.MitreIDs = append(r.MitreIDs, strings.ToUpper(val))
	case "detections":
		r.Detections = append(r.Detections, val)
	case "safer_alternatives":
		r.SaferAlternatives = append(r.SaferAlternatives, val)
	case "tags":
		r.Tags = append(r.Tags, val)
	case "telemetry":
		r.Telemetry = append(r.Telemetry, val)
	}
}

// parseSigmaYAML parses a SigmaHQ-format YAML rule (or multi-document YAML separated by `---`)
// into one or more OPSEC Rules.
func parseSigmaYAML(data []byte, source string) ([]Rule, error) {
	docs := splitYAMLDocuments(string(data))
	var out []Rule
	for _, doc := range docs {
		rule, ok := parseSingleSigmaDoc(doc, source)
		if ok {
			out = append(out, rule)
		}
	}
	return out, nil
}

func splitYAMLDocuments(text string) []string {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	lines := strings.Split(text, "\n")
	var docs []string
	var cur []string
	for _, l := range lines {
		if strings.TrimSpace(l) == "---" {
			if len(cur) > 0 {
				docs = append(docs, strings.Join(cur, "\n"))
				cur = nil
			}
			continue
		}
		cur = append(cur, l)
	}
	if len(cur) > 0 {
		docs = append(docs, strings.Join(cur, "\n"))
	}
	return docs
}

func isYAMLBlockScalar(val string) (string, bool) {
	v := strings.TrimSpace(val)
	switch v {
	case "|", "|-", "|+", ">", ">-", ">+":
		return v, true
	}
	return "", false
}

func readYAMLBlockScalar(lines []string, startIdx, parentIndent int, indicator string) (string, int) {
	folded := strings.HasPrefix(indicator, ">")
	var blockLines []string
	blockIndent := -1
	i := startIdx
	for i < len(lines) {
		raw := lines[i]
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			if blockIndent >= 0 {
				blockLines = append(blockLines, "")
			}
			i++
			continue
		}
		indent := countLeadingSpaces(raw)
		if indent <= parentIndent {
			break
		}
		if blockIndent == -1 {
			blockIndent = indent
		}
		if len(raw) >= blockIndent {
			blockLines = append(blockLines, raw[blockIndent:])
		} else {
			blockLines = append(blockLines, trimmed)
		}
		i++
	}
	// Trim trailing empty lines for |- / >- or default.
	for len(blockLines) > 0 && blockLines[len(blockLines)-1] == "" {
		blockLines = blockLines[:len(blockLines)-1]
	}
	if folded {
		return strings.Join(blockLines, " "), i - 1
	}
	return strings.Join(blockLines, "\n"), i - 1
}

func mapSigmaTelemetry(product, category, service string) []string {
	var tel []string
	p := strings.ToLower(strings.TrimSpace(product))
	c := strings.ToLower(strings.TrimSpace(category))
	s := strings.ToLower(strings.TrimSpace(service))

	switch p {
	case "windows":
		tel = append(tel, TelemetryWindowsSysmon)
	case "linux":
		tel = append(tel, TelemetryLinuxAuditd)
	case "macos":
		tel = append(tel, TelemetryMacOSES)
	}

	switch c {
	case "proxy", "firewall", "dns", "webserver", "network_connection":
		tel = append(tel, TelemetryNetwork)
	}
	switch s {
	case "proxy", "firewall", "dns", "zeek", "netflow", "suricata", "squid", "apache", "nginx", "iis":
		tel = append(tel, TelemetryNetwork)
	}
	return dedupeStrings(tel)
}

func parseSingleSigmaDoc(doc, source string) (Rule, bool) {
	lines := strings.Split(doc, "\n")
	var (
		id          string
		title       string
		level       string
		description string
		logProduct  string
		logCategory string
		logService  string
		tags        []string
		mitreIDs    []string
		patterns    []string
		tools       []string
		saferAlts   []string
	)

	section := ""
	detSubKey := ""
	detFieldKey := ""
	inCondition := false
	inFilter := false

	for i := 0; i < len(lines); i++ {
		raw := lines[i]
		cleaned := stripYAMLComment(raw)
		trimmed := strings.TrimSpace(cleaned)
		if trimmed == "" || trimmed == "..." {
			continue
		}
		indent := countLeadingSpaces(cleaned)

		if indent == 0 {
			inCondition = false
			inFilter = false
			detSubKey = ""
			detFieldKey = ""
			k, v, ok := splitYAMLKV(trimmed)
			if !ok {
				continue
			}
			kLower := strings.ToLower(k)
			section = kLower
			if ind, isBlock := isYAMLBlockScalar(v); isBlock {
				blockVal, nextIdx := readYAMLBlockScalar(lines, i+1, indent, ind)
				i = nextIdx
				v = blockVal
			}
			switch kLower {
			case "id":
				id = unquoteYAML(v)
			case "title":
				title = unquoteYAML(v)
			case "level":
				level = strings.ToLower(unquoteYAML(v))
			case "description":
				description = unquoteYAML(v)
			case "tags":
				if strings.HasPrefix(v, "[") && strings.HasSuffix(v, "]") {
					for _, t := range parseInlineYAMLList(v) {
						tags = append(tags, t)
						if m := extractMitreFromTag(t); m != "" {
							mitreIDs = append(mitreIDs, m)
						}
					}
				}
			}
			continue
		}

		switch section {
		case "tags":
			if strings.HasPrefix(trimmed, "- ") {
				t := unquoteYAML(strings.TrimSpace(strings.TrimPrefix(trimmed, "- ")))
				if t != "" {
					tags = append(tags, t)
					if m := extractMitreFromTag(t); m != "" {
						mitreIDs = append(mitreIDs, m)
					}
				}
			}
		case "logsource":
			if k, v, ok := splitYAMLKV(trimmed); ok {
				switch strings.ToLower(k) {
				case "product":
					logProduct = unquoteYAML(v)
				case "category":
					logCategory = unquoteYAML(v)
				case "service":
					logService = unquoteYAML(v)
				}
			}
		case "safer_alternatives":
			if strings.HasPrefix(trimmed, "- ") {
				alt := unquoteYAML(strings.TrimSpace(strings.TrimPrefix(trimmed, "- ")))
				if alt != "" {
					saferAlts = append(saferAlts, alt)
				}
			}
		case "detection":
			if strings.HasPrefix(trimmed, "- ") {
				if inCondition || inFilter {
					continue
				}
				rest := strings.TrimSpace(strings.TrimPrefix(trimmed, "- "))
				if fk, fv, ok := splitYAMLKV(rest); ok {
					detFieldKey = strings.ToLower(fk)
					if ind, isBlock := isYAMLBlockScalar(fv); isBlock {
						blockVal, nextIdx := readYAMLBlockScalar(lines, i+1, indent, ind)
						i = nextIdx
						fv = blockVal
					}
					if fv != "" {
						if strings.HasPrefix(fv, "[") && strings.HasSuffix(fv, "]") {
							for _, item := range parseInlineYAMLList(fv) {
								addSigmaPattern(detFieldKey, item, &patterns, &tools)
							}
						} else {
							addSigmaPattern(detFieldKey, unquoteYAML(fv), &patterns, &tools)
						}
					}
					continue
				}
				val := unquoteYAML(rest)
				if val != "" {
					fk := detFieldKey
					if fk == "" {
						fk = detSubKey
					}
					addSigmaPattern(fk, val, &patterns, &tools)
				}
				continue
			}
			if k, v, ok := splitYAMLKV(trimmed); ok {
				kLower := strings.ToLower(k)
				if kLower == "condition" {
					inCondition = true
					inFilter = false
					detSubKey = ""
					detFieldKey = ""
					if ind, isBlock := isYAMLBlockScalar(v); isBlock {
						_, nextIdx := readYAMLBlockScalar(lines, i+1, indent, ind)
						i = nextIdx
					}
					continue
				}
				if indent <= 4 && (strings.HasPrefix(kLower, "filter") || strings.HasPrefix(kLower, "falsepositive")) {
					inFilter = true
					inCondition = false
					detSubKey = kLower
					detFieldKey = ""
					continue
				}
				if indent <= 4 && v == "" {
					inFilter = false
					inCondition = false
					detSubKey = kLower
					detFieldKey = ""
					continue
				}
				if inCondition || inFilter {
					continue
				}
				detFieldKey = kLower
				if ind, isBlock := isYAMLBlockScalar(v); isBlock {
					blockVal, nextIdx := readYAMLBlockScalar(lines, i+1, indent, ind)
					i = nextIdx
					v = blockVal
				}
				if v != "" {
					if strings.HasPrefix(v, "[") && strings.HasSuffix(v, "]") {
						for _, item := range parseInlineYAMLList(v) {
							addSigmaPattern(detFieldKey, item, &patterns, &tools)
						}
					} else {
						addSigmaPattern(detFieldKey, unquoteYAML(v), &patterns, &tools)
					}
				}
			}
		}
	}

	if title == "" || (len(patterns) == 0 && len(tools) == 0) {
		return Rule{}, false
	}

	if id == "" {
		id = "sigma-" + slugify(title)
	}
	if level == "" {
		level = "medium"
	}
	score := severityToNoiseScore(level)

	var detections []string
	detLabel := fmt.Sprintf("Sigma [%s]: %s", strings.ToUpper(level), title)
	if logProduct != "" || logCategory != "" || logService != "" {
		parts := []string{}
		if logProduct != "" {
			parts = append(parts, logProduct)
		}
		if logService != "" {
			parts = append(parts, logService)
		}
		if logCategory != "" {
			parts = append(parts, logCategory)
		}
		detLabel = fmt.Sprintf("%s (%s)", detLabel, strings.Join(parts, "/"))
	}
	detections = append(detections, detLabel)
	if description != "" {
		desc := strings.TrimSpace(description)
		if len(desc) > 200 {
			desc = desc[:197] + "..."
		}
		detections = append(detections, desc)
	}

	primaryTool := ""
	var aliases []string
	if len(tools) > 0 {
		primaryTool = tools[0]
		if len(tools) > 1 {
			aliases = tools[1:]
		}
	}

	return Rule{
		ID:                id,
		Name:              title,
		Tool:              primaryTool,
		Aliases:           dedupeStrings(aliases),
		Severity:          level,
		NoiseScore:        score,
		Patterns:          dedupeStrings(patterns),
		MitreIDs:          dedupeStrings(mitreIDs),
		Detections:        detections,
		SaferAlternatives: saferAlts,
		Tags:              dedupeStrings(tags),
		Telemetry:         mapSigmaTelemetry(logProduct, logCategory, logService),
		Source:            source,
	}, true
}

func addSigmaPattern(fieldKey, val string, patterns, tools *[]string) {
	val = strings.TrimSpace(val)
	if val == "" || val == "*" {
		return
	}
	// Handle |re modifier with RE2 validation.
	if strings.Contains(fieldKey, "|re") {
		if _, err := regexp.Compile(val); err == nil {
			*patterns = append(*patterns, "re:"+val)
		}
		return
	}
	// Strip leading/trailing wildcards common in Sigma values.
	cleanVal := strings.Trim(val, "*")
	if cleanVal == "" {
		return
	}
	baseField := fieldKey
	if idx := strings.IndexByte(baseField, '|'); idx >= 0 {
		baseField = baseField[:idx]
	}
	if baseField == "image" || baseField == "originalfilename" || strings.HasSuffix(baseField, ".image") {
		// Normalize Windows/Linux path suffixes like `\psexec.exe` -> `psexec.exe`
		base := cleanVal
		if idx := strings.LastIndexAny(base, `/\`); idx >= 0 {
			base = base[idx+1:]
		}
		if base != "" {
			*tools = append(*tools, strings.ToLower(base))
			*patterns = append(*patterns, base)
		}
		return
	}
	*patterns = append(*patterns, cleanVal)
}

func extractMitreFromTag(tag string) string {
	t := strings.ToLower(strings.TrimSpace(tag))
	t = strings.TrimPrefix(t, "attack.")
	if len(t) >= 5 && t[0] == 't' && t[1] >= '0' && t[1] <= '9' {
		return strings.ToUpper(t)
	}
	return ""
}

func slugify(s string) string {
	var b strings.Builder
	lastDash := false
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			lastDash = false
		} else if !lastDash && b.Len() > 0 {
			b.WriteByte('-')
			lastDash = true
		}
	}
	return strings.Trim(b.String(), "-")
}

func dedupeStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" {
			continue
		}
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	return out
}

func countLeadingSpaces(s string) int {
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

func stripYAMLComment(s string) string {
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

func splitYAMLKV(s string) (string, string, bool) {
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

func unquoteYAML(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 {
		if s[0] == '"' && s[len(s)-1] == '"' {
			if u, err := strconv.Unquote(s); err == nil {
				return u
			}
			return s[1 : len(s)-1]
		}
		if s[0] == '\'' && s[len(s)-1] == '\'' {
			return strings.ReplaceAll(s[1:len(s)-1], "''", "'")
		}
	}
	return s
}

func parseInlineYAMLList(s string) []string {
	inner := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(s), "["), "]"))
	if inner == "" {
		return nil
	}
	var items []string
	var cur strings.Builder
	inSingle := false
	inDouble := false
	for i := 0; i < len(inner); i++ {
		c := inner[i]
		if c == '\'' && !inDouble {
			inSingle = !inSingle
			cur.WriteByte(c)
		} else if c == '"' && !inSingle && (i == 0 || inner[i-1] != '\\') {
			inDouble = !inDouble
			cur.WriteByte(c)
		} else if c == ',' && !inSingle && !inDouble {
			if item := unquoteYAML(cur.String()); item != "" {
				items = append(items, item)
			}
			cur.Reset()
		} else {
			cur.WriteByte(c)
		}
	}
	if item := unquoteYAML(cur.String()); item != "" {
		items = append(items, item)
	}
	return items
}
