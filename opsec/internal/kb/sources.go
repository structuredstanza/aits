package kb

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
)

var atomicArgRe = regexp.MustCompile(`#\{([a-zA-Z0-9_.-]+)\}`)

func mapPlatformTelemetry(platforms []string) []string {
	var tel []string
	for _, p := range platforms {
		pl := strings.ToLower(strings.TrimSpace(p))
		switch {
		case strings.Contains(pl, "windows"):
			tel = append(tel, TelemetryWindowsSysmon)
		case strings.Contains(pl, "linux"):
			tel = append(tel, TelemetryLinuxAuditd)
		case strings.Contains(pl, "macos"):
			tel = append(tel, TelemetryMacOSES)
		}
	}
	return dedupeStrings(tel)
}

func extractFirstCommandToken(cmd string) string {
	for _, line := range strings.Split(strings.ReplaceAll(cmd, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "REM ") {
			continue
		}
		_, lowerTokens, basenames := tokenizeCommand(line)
		for i, b := range basenames {
			if b == "" || strings.HasPrefix(b, "-") || strings.HasPrefix(b, "$") || strings.ContainsAny(b, "=<>|;") {
				continue
			}
			// Skip common shell wrappers to get the actual binary if possible.
			if (b == "sudo" || b == "env" || b == "cmd.exe" || b == "cmd") && i+1 < len(basenames) {
				continue
			}
			if len(b) >= 2 && len(b) <= 64 {
				return b
			}
		}
		for _, tok := range lowerTokens {
			if tok != "" && !strings.HasPrefix(tok, "-") && len(tok) <= 64 {
				return tok
			}
		}
		break
	}
	return ""
}

// parseAtomicRedTeamYAML parses Atomic Red Team atomics/T*/T*.yaml files.
func parseAtomicRedTeamYAML(data []byte, source string) ([]Rule, error) {
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")

	var techniqueID, displayName string
	type atomicTest struct {
		name      string
		guid      string
		platforms []string
		defaults  map[string]string
		command   string
	}
	var tests []atomicTest
	var cur *atomicTest

	inTests := false
	subSection := "" // "supported_platforms", "input_arguments", "executor"
	curArgName := ""

	flush := func() {
		if cur != nil && cur.name != "" && strings.TrimSpace(cur.command) != "" {
			tests = append(tests, *cur)
		}
		cur = nil
		subSection = ""
		curArgName = ""
	}

	for i := 0; i < len(lines); i++ {
		raw := lines[i]
		cleaned := stripYAMLComment(raw)
		trimmed := strings.TrimSpace(cleaned)
		if trimmed == "" || trimmed == "---" || trimmed == "..." {
			continue
		}
		indent := countLeadingSpaces(cleaned)

		if indent == 0 && !strings.HasPrefix(trimmed, "- ") {
			if k, v, ok := splitYAMLKV(trimmed); ok {
				kLower := strings.ToLower(k)
				if ind, isBlock := isYAMLBlockScalar(v); isBlock {
					blockVal, nextIdx := readYAMLBlockScalar(lines, i+1, indent, ind)
					i = nextIdx
					v = blockVal
				}
				switch kLower {
				case "attack_technique":
					techniqueID = strings.ToUpper(unquoteYAML(v))
				case "display_name":
					displayName = unquoteYAML(v)
				case "atomic_tests":
					inTests = true
				default:
					if inTests {
						flush()
						inTests = false
					}
				}
			}
			continue
		}

		if !inTests {
			continue
		}

		if subSection == "supported_platforms" && strings.HasPrefix(trimmed, "- ") && !strings.Contains(trimmed, ":") {
			p := unquoteYAML(strings.TrimSpace(strings.TrimPrefix(trimmed, "- ")))
			if p != "" {
				cur.platforms = append(cur.platforms, p)
			}
			continue
		}

		if indent <= 2 && strings.HasPrefix(trimmed, "- ") {
			flush()
			cur = &atomicTest{defaults: make(map[string]string)}
			rest := strings.TrimSpace(strings.TrimPrefix(trimmed, "- "))
			if k, v, ok := splitYAMLKV(rest); ok && strings.EqualFold(k, "name") {
				cur.name = unquoteYAML(v)
			}
			continue
		}
		if cur == nil {
			continue
		}

		if k, v, ok := splitYAMLKV(trimmed); ok {
			kLower := strings.ToLower(k)
			if ind, isBlock := isYAMLBlockScalar(v); isBlock {
				blockVal, nextIdx := readYAMLBlockScalar(lines, i+1, indent, ind)
				i = nextIdx
				v = blockVal
			}
			if indent <= 2 {
				subSection = ""
				curArgName = ""
				switch kLower {
				case "name":
					cur.name = unquoteYAML(v)
				case "auto_generated_guid":
					cur.guid = strings.ToLower(unquoteYAML(v))
				case "supported_platforms":
					subSection = "supported_platforms"
					if strings.HasPrefix(v, "[") && strings.HasSuffix(v, "]") {
						cur.platforms = append(cur.platforms, parseInlineYAMLList(v)...)
					}
				case "input_arguments":
					subSection = "input_arguments"
				case "executor":
					subSection = "executor"
				}
				continue
			}

			switch subSection {
			case "input_arguments":
				if indent == 4 && v == "" {
					curArgName = k
				} else if kLower == "default" && curArgName != "" {
					cur.defaults[curArgName] = unquoteYAML(v)
				}
			case "executor":
				if kLower == "command" {
					cur.command = unquoteYAML(v)
				}
			}
		}
	}
	flush()

	if techniqueID == "" || len(tests) == 0 {
		return nil, nil
	}

	var rules []Rule
	for idx, t := range tests {
		cmd := atomicArgRe.ReplaceAllStringFunc(t.command, func(match string) string {
			sub := atomicArgRe.FindStringSubmatch(match)
			if len(sub) == 2 {
				if def, ok := t.defaults[sub[1]]; ok && def != "" {
					return def
				}
			}
			return ""
		})
		cmd = strings.TrimSpace(cmd)
		if cmd == "" {
			continue
		}

		tool := extractFirstCommandToken(cmd)
		var patterns []string
		for _, line := range strings.Split(cmd, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if len(line) > 120 {
				line = line[:120]
			}
			patterns = append(patterns, line)
			break
		}
		if tool == "" && len(patterns) == 0 {
			continue
		}

		id := t.guid
		if id == "" {
			id = fmt.Sprintf("%s-%d", strings.ToLower(techniqueID), idx+1)
		}
		id = "atomic-" + id

		name := t.name
		if displayName != "" {
			name = fmt.Sprintf("%s (%s)", t.name, displayName)
		}

		rules = append(rules, Rule{
			ID:         id,
			Name:       name,
			Tool:       tool,
			Severity:   "high",
			NoiseScore: 75,
			Patterns:   dedupeStrings(patterns),
			MitreIDs:   []string{techniqueID},
			Detections: []string{fmt.Sprintf("Atomic Red Team %s: %s", techniqueID, t.name)},
			Tags:       []string{"atomic-red-team", strings.ToLower(techniqueID)},
			Telemetry:  mapPlatformTelemetry(t.platforms),
			Source:     source,
		})
	}
	return rules, nil
}

// parseLOLBASYAML parses LOLBAS yml/**/*.yml files.
func parseLOLBASYAML(data []byte, source string) ([]Rule, error) {
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")

	var (
		name        string
		description string
		commands    []string
		mitreIDs    []string
		categories  []string
	)
	section := ""
	inCommands := false

	for i := 0; i < len(lines); i++ {
		raw := lines[i]
		cleaned := stripYAMLComment(raw)
		trimmed := strings.TrimSpace(cleaned)
		if trimmed == "" || trimmed == "---" || trimmed == "..." {
			continue
		}
		indent := countLeadingSpaces(cleaned)

		if indent == 0 && !strings.HasPrefix(trimmed, "- ") {
			inCommands = false
			if k, v, ok := splitYAMLKV(trimmed); ok {
				kLower := strings.ToLower(k)
				section = kLower
				if ind, isBlock := isYAMLBlockScalar(v); isBlock {
					blockVal, nextIdx := readYAMLBlockScalar(lines, i+1, indent, ind)
					i = nextIdx
					v = blockVal
				}
				switch kLower {
				case "name":
					name = unquoteYAML(v)
				case "description":
					description = unquoteYAML(v)
				case "commands":
					inCommands = true
				}
			}
			continue
		}

		if inCommands || section == "commands" {
			rest := trimmed
			if strings.HasPrefix(rest, "- ") {
				rest = strings.TrimSpace(strings.TrimPrefix(rest, "- "))
			}
			if k, v, ok := splitYAMLKV(rest); ok {
				if ind, isBlock := isYAMLBlockScalar(v); isBlock {
					blockVal, nextIdx := readYAMLBlockScalar(lines, i+1, indent, ind)
					i = nextIdx
					v = blockVal
				}
				switch strings.ToLower(k) {
				case "command":
					if c := unquoteYAML(v); c != "" {
						commands = append(commands, c)
					}
				case "mitreid":
					if m := strings.ToUpper(unquoteYAML(v)); m != "" {
						mitreIDs = append(mitreIDs, m)
					}
				case "category":
					if cat := strings.ToLower(unquoteYAML(v)); cat != "" {
						categories = append(categories, cat)
					}
				}
			}
		}
	}

	if name == "" {
		return nil, nil
	}
	tool := strings.ToLower(strings.TrimSpace(name))
	patterns := []string{tool}
	for _, c := range commands {
		for _, tok := range strings.Fields(c) {
			if strings.HasPrefix(tok, "-") || strings.HasPrefix(tok, "/") {
				if len(tok) >= 2 && len(tok) <= 32 {
					patterns = append(patterns, tok)
				}
			}
		}
	}

	det := fmt.Sprintf("LOLBAS Living-Off-the-Land Binary: %s", name)
	if description != "" {
		desc := strings.TrimSpace(description)
		if len(desc) > 200 {
			desc = desc[:197] + "..."
		}
		det = fmt.Sprintf("%s — %s", det, desc)
	}

	tags := []string{"lolbas"}
	tags = append(tags, dedupeStrings(categories)...)

	return []Rule{{
		ID:         "lolbas-" + slugify(name),
		Name:       "LOLBAS: " + name,
		Tool:       tool,
		Severity:   "medium",
		NoiseScore: 60,
		Patterns:   dedupeStrings(patterns),
		MitreIDs:   dedupeStrings(mitreIDs),
		Detections: []string{det},
		Tags:       tags,
		Telemetry:  []string{TelemetryWindowsSysmon},
		Source:     source,
	}}, nil
}

// parseGTFOBinsYAML parses GTFOBins _gtfobins/* extensionless files.
func parseGTFOBinsYAML(data []byte, binName, source string) ([]Rule, error) {
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	var functions []string
	inFunctions := false

	for i := 0; i < len(lines); i++ {
		raw := lines[i]
		cleaned := stripYAMLComment(raw)
		trimmed := strings.TrimSpace(cleaned)
		if trimmed == "" || trimmed == "---" || trimmed == "..." {
			continue
		}
		indent := countLeadingSpaces(cleaned)
		if indent == 0 && !strings.HasPrefix(trimmed, "- ") {
			if k, _, ok := splitYAMLKV(trimmed); ok {
				inFunctions = strings.ToLower(k) == "functions"
			}
			continue
		}
		if inFunctions && indent == 2 && !strings.HasPrefix(trimmed, "-") {
			if k, _, ok := splitYAMLKV(trimmed); ok {
				functions = append(functions, strings.ToLower(k))
			}
		}
	}

	if binName == "" || len(functions) == 0 {
		return nil, nil
	}

	tool := strings.ToLower(strings.TrimSpace(binName))
	tags := append([]string{"gtfobins"}, dedupeStrings(functions)...)

	return []Rule{{
		ID:         "gtfobins-" + slugify(tool),
		Name:       "GTFOBins: " + binName,
		Tool:       tool,
		Severity:   "medium",
		NoiseScore: 50,
		Patterns:   []string{tool},
		Detections: []string{fmt.Sprintf("GTFOBins Unix binary (%s): functions [%s]", binName, strings.Join(dedupeStrings(functions), ", "))},
		Tags:       tags,
		Telemetry:  []string{TelemetryLinuxAuditd},
		Source:     source,
	}}, nil
}

// parseWADComsMarkdown parses WADComs _wadcoms/*.md YAML frontmatter.
func parseWADComsMarkdown(data []byte, baseName, source string) ([]Rule, error) {
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	if !strings.HasPrefix(strings.TrimSpace(text), "---") {
		return nil, nil
	}
	parts := strings.SplitN(text, "---", 3)
	if len(parts) < 3 {
		return nil, nil
	}
	lines := strings.Split(parts[1], "\n")

	var (
		command     string
		description string
		oses        []string
		attackTypes []string
		services    []string
	)
	section := ""

	for i := 0; i < len(lines); i++ {
		raw := lines[i]
		cleaned := stripYAMLComment(raw)
		trimmed := strings.TrimSpace(cleaned)
		if trimmed == "" {
			continue
		}
		indent := countLeadingSpaces(cleaned)

		if indent == 0 && !strings.HasPrefix(trimmed, "- ") {
			if k, v, ok := splitYAMLKV(trimmed); ok {
				kLower := strings.ToLower(k)
				section = kLower
				if ind, isBlock := isYAMLBlockScalar(v); isBlock {
					blockVal, nextIdx := readYAMLBlockScalar(lines, i+1, indent, ind)
					i = nextIdx
					v = blockVal
				}
				switch kLower {
				case "command":
					command = unquoteYAML(v)
				case "description":
					description = unquoteYAML(v)
				}
			}
			continue
		}

		if strings.HasPrefix(trimmed, "- ") {
			val := unquoteYAML(strings.TrimSpace(strings.TrimPrefix(trimmed, "- ")))
			if val == "" {
				continue
			}
			switch section {
			case "os":
				oses = append(oses, val)
			case "attack_types":
				attackTypes = append(attackTypes, strings.ToLower(val))
			case "services":
				services = append(services, strings.ToLower(val))
			}
		}
	}

	if strings.TrimSpace(command) == "" {
		return nil, nil
	}

	tool := extractFirstCommandToken(command)
	var patterns []string
	if tool != "" {
		patterns = append(patterns, tool)
	}
	for _, tok := range strings.Fields(command) {
		if strings.HasPrefix(tok, "-") && len(tok) >= 2 && len(tok) <= 32 {
			patterns = append(patterns, tok)
		}
	}
	if len(patterns) == 0 {
		return nil, nil
	}

	title := strings.TrimSuffix(baseName, filepath.Ext(baseName))
	det := fmt.Sprintf("WADComs: %s", title)
	if description != "" {
		desc := strings.TrimSpace(description)
		if len(desc) > 200 {
			desc = desc[:197] + "..."
		}
		det = fmt.Sprintf("%s — %s", det, desc)
	}

	tags := []string{"wadcoms"}
	tags = append(tags, dedupeStrings(attackTypes)...)
	tags = append(tags, dedupeStrings(services)...)

	return []Rule{{
		ID:         "wadcoms-" + slugify(title),
		Name:       "WADComs: " + title,
		Tool:       tool,
		Severity:   "high",
		NoiseScore: 70,
		Patterns:   dedupeStrings(patterns),
		Detections: []string{det},
		Tags:       tags,
		Telemetry:  mapPlatformTelemetry(oses),
		Source:     source,
	}}, nil
}

// parseHijackLibsYAML parses HijackLibs yml/**/*.yml files.
func parseHijackLibsYAML(data []byte, source string) ([]Rule, error) {
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")

	var (
		name       string
		vendor     string
		vulnExes   []string
	)
	section := ""

	for _, raw := range lines {
		cleaned := stripYAMLComment(raw)
		trimmed := strings.TrimSpace(cleaned)
		if trimmed == "" || trimmed == "---" || trimmed == "..." {
			continue
		}
		indent := countLeadingSpaces(cleaned)

		if indent == 0 && !strings.HasPrefix(trimmed, "- ") {
			if k, v, ok := splitYAMLKV(trimmed); ok {
				kLower := strings.ToLower(k)
				section = kLower
				switch kLower {
				case "name":
					name = unquoteYAML(v)
				case "vendor":
					vendor = unquoteYAML(v)
				}
			}
			continue
		}

		if section == "vulnerableexecutables" {
			rest := trimmed
			if strings.HasPrefix(rest, "- ") {
				rest = strings.TrimSpace(strings.TrimPrefix(rest, "- "))
			}
			if k, v, ok := splitYAMLKV(rest); ok && strings.EqualFold(k, "path") {
				p := unquoteYAML(v)
				if idx := strings.LastIndexAny(p, `/\`); idx >= 0 {
					p = p[idx+1:]
				}
				if p != "" {
					vulnExes = append(vulnExes, p)
				}
			}
		}
	}

	if name == "" {
		return nil, nil
	}

	dll := strings.ToLower(strings.TrimSpace(name))
	det := fmt.Sprintf("HijackLibs DLL Hijacking: %s", name)
	if vendor != "" {
		det = fmt.Sprintf("%s (Vendor: %s)", det, vendor)
	}
	if len(vulnExes) > 0 {
		exes := dedupeStrings(vulnExes)
		if len(exes) > 3 {
			exes = exes[:3]
		}
		det = fmt.Sprintf("%s [Vulnerable: %s]", det, strings.Join(exes, ", "))
	}

	return []Rule{{
		ID:         "hijacklibs-" + slugify(dll),
		Name:       "HijackLibs: " + name,
		Tool:       dll,
		Severity:   "medium",
		NoiseScore: 60,
		Patterns:   []string{dll},
		MitreIDs:   []string{"T1574.001"},
		Detections: []string{det},
		Tags:       []string{"hijacklibs", "dll-sideloading"},
		Telemetry:  []string{TelemetryWindowsSysmon},
		Source:     source,
	}}, nil
}
