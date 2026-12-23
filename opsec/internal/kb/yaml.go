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
		rules := parseSingleSigmaDoc(doc, source)
		out = append(out, rules...)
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

// isCLISigmaCategory returns true only for Sigma logsources applicable to CLI command evaluation.
func isCLISigmaCategory(category string) bool {
	switch strings.ToLower(strings.TrimSpace(category)) {
	case "process_creation", "ps_script", "shell", "command":
		return true
	default:
		return false
	}
}

type sigmaField struct {
	baseField string
	allMod    bool
	reMod     bool
	windash   bool
	values    []string
}

type sigmaSelection struct {
	name                string
	isFilter            bool
	isListOfMaps        bool
	hasParentConstraint bool
	hasNonCLIConstraint bool
	fields              []*sigmaField
}

func (s *sigmaSelection) addValue(fieldKey, val string) {
	val = strings.TrimSpace(val)
	if val == "" || val == "*" {
		return
	}
	fkLower := strings.ToLower(strings.TrimSpace(fieldKey))
	baseField := fkLower
	if idx := strings.IndexByte(baseField, '|'); idx >= 0 {
		baseField = baseField[:idx]
	}

	// Track non-CLI constraints without extracting patterns from them.
	switch {
	case baseField == "parentimage" || baseField == "parentcommandline" || strings.HasPrefix(baseField, "parent"):
		s.hasParentConstraint = true
		return
	case baseField == "image" || baseField == "originalfilename" || strings.HasSuffix(baseField, ".image"):
		// CLI executable field.
	case baseField == "commandline" || baseField == "scriptblocktext" || baseField == "command" || baseField == "":
		// CLI command-line / script-block field (or bare keyword list).
		if baseField == "" {
			baseField = "commandline"
		}
	default:
		// Non-CLI fields (EventID, Provider_Name, c-useragent, Details, AccessMask,
		// TargetObject, Channel, User, CurrentDirectory, IntegrityLevel, Hashes, etc.)
		s.hasNonCLIConstraint = true
		return
	}

	allMod := strings.Contains(fkLower, "|all")
	reMod := strings.Contains(fkLower, "|re")
	windash := strings.Contains(fkLower, "|windash")

	// Append to existing matching field entry if not a list-of-maps new branch, or create one.
	var target *sigmaField
	if len(s.fields) > 0 {
		last := s.fields[len(s.fields)-1]
		if last.baseField == baseField && last.allMod == allMod && last.reMod == reMod && last.windash == windash {
			target = last
		}
	}
	if target == nil {
		target = &sigmaField{
			baseField: baseField,
			allMod:    allMod,
			reMod:     reMod,
			windash:   windash,
		}
		s.fields = append(s.fields, target)
	}

	if reMod {
		if _, err := regexp.Compile(val); err == nil {
			target.values = append(target.values, "re:"+val)
		}
		return
	}

	cleanVal := strings.Trim(val, "*")
	cleanVal = strings.TrimSpace(cleanVal)
	if cleanVal == "" {
		return
	}
	if baseField == "image" || baseField == "originalfilename" || strings.HasSuffix(baseField, ".image") {
		base := cleanVal
		if idx := strings.LastIndexAny(base, `/\`); idx >= 0 {
			base = base[idx+1:]
		}
		base = strings.ToLower(strings.TrimSpace(base))
		// Skip wildcard prefix fragments like "python3." from Image|contains: '/python3.'
		if base == "" || strings.HasSuffix(base, ".") || strings.ContainsAny(base, "*?") {
			return
		}
		target.values = append(target.values, base)
		return
	}

	target.values = append(target.values, cleanVal)
}

func (s *sigmaSelection) extractCLI() (tools, matchAll []string, orGroups [][]string) {
	var listMapCmdVals []string
	for _, f := range s.fields {
		vals := dedupeStrings(f.values)
		if len(vals) == 0 {
			continue
		}
		if f.baseField == "image" || f.baseField == "originalfilename" || strings.HasSuffix(f.baseField, ".image") {
			tools = append(tools, vals...)
			continue
		}
		// CommandLine / ScriptBlockText / Command
		if s.isListOfMaps && !f.allMod {
			listMapCmdVals = append(listMapCmdVals, vals...)
			continue
		}
		if f.allMod {
			for _, v := range vals {
				// Skip 1-char punctuation like "." inside |all lists (e.g. find ' . ' '-exec').
				if len(strings.TrimSpace(v)) < 2 {
					continue
				}
				matchAll = append(matchAll, v)
			}
			continue
		}
		if len(vals) == 1 {
			if len(strings.TrimSpace(vals[0])) >= 2 {
				matchAll = append(matchAll, vals[0])
			}
			continue
		}
		orGroups = append(orGroups, vals)
	}
	if len(listMapCmdVals) > 0 {
		listMapCmdVals = dedupeStrings(listMapCmdVals)
		if len(listMapCmdVals) == 1 {
			if len(strings.TrimSpace(listMapCmdVals[0])) >= 2 {
				matchAll = append(matchAll, listMapCmdVals[0])
			}
		} else {
			orGroups = append(orGroups, listMapCmdVals)
		}
	}
	return dedupeStrings(tools), dedupeStrings(matchAll), orGroups
}

func (s *sigmaSelection) hasAnyCLICmdPatterns() bool {
	_, all, groups := s.extractCLI()
	return len(all) > 0 || len(groups) > 0
}

func (s *sigmaSelection) hasAnyCLITools() bool {
	tools, _, _ := s.extractCLI()
	return len(tools) > 0
}

func parseSingleSigmaDoc(doc, source string) []Rule {
	lines := strings.Split(doc, "\n")
	var (
		id          string
		title       string
		level       string
		description string
		logProduct  string
		logCategory string
		logService  string
		condition   string
		tags        []string
		mitreIDs    []string
		saferAlts   []string
	)

	selections := make(map[string]*sigmaSelection)
	var selOrder []string
	getSel := func(name string, isFilter bool) *sigmaSelection {
		if existing, ok := selections[name]; ok {
			return existing
		}
		sel := &sigmaSelection{name: name, isFilter: isFilter}
		selections[name] = sel
		selOrder = append(selOrder, name)
		return sel
	}

	section := ""
	detSubKey := ""
	detFieldKey := ""
	var curSel *sigmaSelection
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
			curSel = nil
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
				if inCondition || inFilter || curSel == nil {
					continue
				}
				rest := strings.TrimSpace(strings.TrimPrefix(trimmed, "- "))
				if fk, fv, ok := splitYAMLKV(rest); ok {
					curSel.isListOfMaps = true
					detFieldKey = strings.ToLower(fk)
					if ind, isBlock := isYAMLBlockScalar(fv); isBlock {
						blockVal, nextIdx := readYAMLBlockScalar(lines, i+1, indent, ind)
						i = nextIdx
						fv = blockVal
					}
					if fv != "" {
						if strings.HasPrefix(fv, "[") && strings.HasSuffix(fv, "]") {
							for _, item := range parseInlineYAMLList(fv) {
								curSel.addValue(detFieldKey, item)
							}
						} else {
							curSel.addValue(detFieldKey, unquoteYAML(fv))
						}
					}
					continue
				}
				val := unquoteYAML(rest)
				if val != "" {
					fk := detFieldKey
					if fk == "" {
						// Bare list under a selection (e.g., keywords:) -> command-line keywords.
						if strings.HasPrefix(detSubKey, "keyword") || strings.HasPrefix(detSubKey, "selection") {
							fk = "commandline"
						} else {
							fk = detSubKey
						}
					}
					curSel.addValue(fk, val)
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
					curSel = nil
					if ind, isBlock := isYAMLBlockScalar(v); isBlock {
						blockVal, nextIdx := readYAMLBlockScalar(lines, i+1, indent, ind)
						i = nextIdx
						v = blockVal
					}
					condition = strings.TrimSpace(unquoteYAML(v))
					continue
				}
				if indent <= 4 && (strings.HasPrefix(kLower, "filter") || strings.HasPrefix(kLower, "falsepositive")) {
					inFilter = true
					inCondition = false
					detSubKey = kLower
					detFieldKey = ""
					curSel = getSel(kLower, true)
					continue
				}
				if indent <= 4 && v == "" {
					inFilter = false
					inCondition = false
					detSubKey = kLower
					detFieldKey = ""
					curSel = getSel(kLower, false)
					continue
				}
				if inCondition || inFilter {
					continue
				}
				if curSel == nil {
					curSel = getSel("selection", false)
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
							curSel.addValue(detFieldKey, item)
						}
					} else {
						curSel.addValue(detFieldKey, unquoteYAML(v))
					}
				}
			}
		}
	}

	if title == "" {
		return nil
	}
	// Fix 1: Only compile Sigma rules with CLI-applicable logsource.category.
	if !isCLISigmaCategory(logCategory) {
		return nil
	}

	// Collect positive (non-filter) selections.
	negated := extractNegatedSigmaSelections(condition)
	var posSels []*sigmaSelection
	posByName := make(map[string]*sigmaSelection)
	for _, name := range selOrder {
		sel := selections[name]
		if sel.isFilter || negated[name] {
			continue
		}
		posSels = append(posSels, sel)
		posByName[name] = sel
	}
	if len(posSels) == 0 {
		return nil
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

	baseMeta := Rule{
		ID:                id,
		Name:              title,
		Severity:          level,
		NoiseScore:        score,
		MitreIDs:          dedupeStrings(mitreIDs),
		Detections:        detections,
		SaferAlternatives: saferAlts,
		Tags:              dedupeStrings(tags),
		Telemetry:         mapSigmaTelemetry(logProduct, logCategory, logService),
		Source:            source,
	}

	// Analyze Sigma condition to preserve AND/OR conjunction semantics.
	reqSels, orSels, isPureDisjunction := classifySigmaCondition(condition, posSels, posByName)

	// Pure disjunction (e.g., `1 of selection*` or `selection1 or selection2`):
	// emit each distinct valid branch so tool+arg bindings never cross-pollute.
	if isPureDisjunction && len(orSels) > 1 {
		var out []Rule
		for idx, sel := range orSels {
			r, ok := buildSigmaRuleFromSelections(baseMeta, []*sigmaSelection{sel}, nil)
			if !ok {
				continue
			}
			if idx > 0 && len(out) > 0 {
				r.ID = fmt.Sprintf("%s-%d", baseMeta.ID, len(out)+1)
			}
			out = append(out, r)
		}
		return out
	}

	if r, ok := buildSigmaRuleFromSelections(baseMeta, reqSels, orSels); ok {
		return []Rule{r}
	}
	return nil
}

var sigmaNotClauseRe = regexp.MustCompile(`(?i)\bnot\s+(?:1\s+of\s+|all\s+of\s+)?([a-z0-9_*]+)`)

func extractNegatedSigmaSelections(cond string) map[string]bool {
	neg := make(map[string]bool)
	if strings.TrimSpace(cond) == "" {
		return neg
	}
	// Collect identifiers appearing directly after `not`.
	for _, m := range sigmaNotClauseRe.FindAllStringSubmatch(cond, -1) {
		tok := strings.ToLower(strings.TrimSpace(m[1]))
		if tok != "" && !strings.Contains(tok, "*") {
			neg[tok] = true
		}
	}
	return neg
}

func classifySigmaCondition(cond string, posSels []*sigmaSelection, posByName map[string]*sigmaSelection) (reqSels, orSels []*sigmaSelection, isPureDisjunction bool) {
	if len(posSels) == 1 {
		return posSels, nil, false
	}
	cl := strings.ToLower(strings.TrimSpace(cond))
	if cl == "" {
		return posSels, nil, false
	}
	// Strip trailing `and not ...` / `not ...` clauses to inspect positive logic.
	if idx := strings.Index(cl, " and not "); idx >= 0 {
		cl = strings.TrimSpace(cl[:idx])
	}
	cl = strings.TrimSpace(strings.TrimSuffix(cl, ")"))
	if strings.HasPrefix(cl, "(") && !strings.Contains(cl[1:], ")") {
		cl = strings.TrimSpace(strings.TrimPrefix(cl, "("))
	}

	// Check if condition has top-level ` and ` outside parentheses.
	andParts := splitTopLevelKeyword(cl, " and ")
	if len(andParts) == 1 {
		// No top-level AND. Check if it is `all of ...` vs `1 of ...` / `or`.
		if strings.Contains(cl, "all of ") && !strings.Contains(cl, " or ") {
			return posSels, nil, false
		}
		if strings.Contains(cl, " or ") || strings.Contains(cl, "1 of ") {
			return nil, posSels, true
		}
		return posSels, nil, false
	}

	// Multiple top-level AND clauses: classify each clause as required vs OR-group.
	seenReq := make(map[string]bool)
	for _, part := range andParts {
		p := strings.TrimSpace(strings.Trim(part, "() "))
		if p == "" || strings.HasPrefix(p, "not ") {
			continue
		}
		if sel, ok := posByName[p]; ok {
			if !seenReq[sel.name] {
				seenReq[sel.name] = true
				reqSels = append(reqSels, sel)
			}
			continue
		}
		if strings.HasPrefix(p, "all of ") {
			pat := strings.TrimSpace(strings.TrimPrefix(p, "all of "))
			for _, sel := range posSels {
				if matchSigmaSelectionPattern(sel.name, pat) && !seenReq[sel.name] {
					seenReq[sel.name] = true
					reqSels = append(reqSels, sel)
				}
			}
			continue
		}
		if strings.HasPrefix(p, "1 of ") {
			pat := strings.TrimSpace(strings.TrimPrefix(p, "1 of "))
			for _, sel := range posSels {
				if matchSigmaSelectionPattern(sel.name, pat) && !seenReq[sel.name] {
					orSels = append(orSels, sel)
				}
			}
			continue
		}
		// Parenthesized OR clause like `(selection_a or selection_b)`
		if strings.Contains(p, " or ") {
			for _, sub := range strings.Split(p, " or ") {
				sub = strings.TrimSpace(strings.Trim(sub, "() "))
				if sel, ok := posByName[sub]; ok && !seenReq[sel.name] {
					orSels = append(orSels, sel)
				}
			}
		}
	}

	if len(reqSels) == 0 && len(orSels) == 0 {
		return posSels, nil, false
	}
	return reqSels, orSels, false
}

func matchSigmaSelectionPattern(name, pat string) bool {
	if pat == "them" || pat == "*" {
		return true
	}
	if strings.HasSuffix(pat, "*") {
		return strings.HasPrefix(name, strings.TrimSuffix(pat, "*"))
	}
	return name == pat
}

func splitTopLevelKeyword(s, kw string) []string {
	var parts []string
	depth := 0
	last := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		default:
			if depth == 0 && strings.HasPrefix(s[i:], kw) {
				parts = append(parts, s[last:i])
				i += len(kw) - 1
				last = i + 1
			}
		}
	}
	parts = append(parts, s[last:])
	return parts
}

func buildSigmaRuleFromSelections(base Rule, reqSels, orSels []*sigmaSelection) (Rule, bool) {
	var (
		tools     []string
		matchAll  []string
		orGroups  [][]string
		hasParent bool
		hasNonCLI bool
	)

	// Extract from required (AND'd) selections.
	for _, sel := range reqSels {
		if sel.hasParentConstraint {
			hasParent = true
		}
		if sel.hasNonCLIConstraint {
			hasNonCLI = true
		}
		t, all, groups := sel.extractCLI()
		tools = append(tools, t...)
		matchAll = append(matchAll, all...)
		orGroups = append(orGroups, groups...)
	}

	// Extract from optional (OR'd) selections that are AND'd as a group with reqSels.
	if len(orSels) > 0 {
		var optTools []string
		var optCmdVals []string
		allOptHaveCmd := true
		for _, sel := range orSels {
			if sel.hasParentConstraint && !sel.hasAnyCLICmdPatterns() && !sel.hasAnyCLITools() {
				hasParent = true
				continue
			}
			t, all, groups := sel.extractCLI()
			optTools = append(optTools, t...)
			selCmdCount := 0
			for _, v := range all {
				optCmdVals = append(optCmdVals, v)
				selCmdCount++
			}
			for _, g := range groups {
				optCmdVals = append(optCmdVals, g...)
				selCmdCount += len(g)
			}
			if selCmdCount == 0 {
				allOptHaveCmd = false
			}
		}
		if len(tools) == 0 && len(optTools) > 0 {
			tools = append(tools, optTools...)
		}
		if len(optCmdVals) > 0 && allOptHaveCmd {
			orGroups = append(orGroups, dedupeStrings(optCmdVals))
		}
	}

	tools = dedupeStrings(tools)
	matchAll = dedupeStrings(matchAll)

	// If the rule depends on ParentImage/ParentCommandLine or non-CLI fields AND has NO
	// CommandLine/ScriptBlockText/Command patterns, drop it unless every tool is unmistakably offensive.
	if (hasParent || hasNonCLI) && len(matchAll) == 0 && len(orGroups) == 0 {
		var offensiveOnly []string
		for _, t := range tools {
			if !isUbiquitousBenignTool(t) {
				offensiveOnly = append(offensiveOnly, t)
			}
		}
		if len(offensiveOnly) == 0 || hasParent {
			return Rule{}, false
		}
		tools = offensiveOnly
	}

	// Encode OR-groups while preserving AND across multiple OR-groups:
	// First OR-group goes into Rule.Patterns; any additional required OR-groups become
	// compiled RE2 alternations in Rule.MatchAll so ALL groups must match.
	var patterns []string
	if len(orGroups) > 0 {
		patterns = dedupeStrings(orGroups[0])
		for _, g := range orGroups[1:] {
			if expr, ok := buildOrGroupRegex(g); ok {
				matchAll = append(matchAll, expr)
			}
		}
	}

	if len(tools) == 0 && len(patterns) == 0 && len(matchAll) == 0 {
		return Rule{}, false
	}

	rule := base
	if len(tools) > 0 {
		rule.Tool = tools[0]
		if len(tools) > 1 {
			rule.Aliases = tools[1:]
		}
	}
	rule.Patterns = dedupeStrings(patterns)
	rule.MatchAll = dedupeStrings(matchAll)

	return sanitizeExternalRule(rule)
}

func buildOrGroupRegex(vals []string) (string, bool) {
	vals = dedupeStrings(vals)
	var alts []string
	for _, v := range vals {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		if strings.HasPrefix(v, "re:") {
			expr := strings.TrimPrefix(v, "re:")
			if _, err := regexp.Compile(expr); err == nil {
				alts = append(alts, "(?:"+expr+")")
			}
			continue
		}
		if len(v) < 2 {
			continue
		}
		alts = append(alts, regexp.QuoteMeta(v))
	}
	if len(alts) == 0 {
		return "", false
	}
	expr := "(?i)(?:" + strings.Join(alts, "|") + ")"
	if _, err := regexp.Compile(expr); err != nil {
		return "", false
	}
	return "re:" + expr, true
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
