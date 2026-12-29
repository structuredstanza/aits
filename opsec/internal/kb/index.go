package kb

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// NewIndex builds a compiled Index from a slice of rules.
func NewIndex(rules []Rule) *Index {
	idx := &Index{
		byID:       make(map[string]int, len(rules)),
		byTool:     make(map[string][]int, len(rules)),
		byPrefix:   make(map[string][]int, 8),
		techniques: make(map[string]MitreTechnique),
	}
	for _, r := range rules {
		idx.upsertRule(r)
	}
	return idx
}

// RuleCount returns the number of compiled rules in the index.
func (idx *Index) RuleCount() int {
	if idx == nil {
		return 0
	}
	return len(idx.rules)
}

func (idx *Index) clone() *Index {
	c := &Index{
		rules:      make([]compiledRule, len(idx.rules)),
		byID:       make(map[string]int, len(idx.byID)),
		byTool:     make(map[string][]int, len(idx.byTool)),
		byPrefix:   make(map[string][]int, len(idx.byPrefix)),
		dotTools:   cloneStrings(idx.dotTools),
		unscoped:   make([]int, len(idx.unscoped)),
		techniques: make(map[string]MitreTechnique, len(idx.techniques)),
	}
	copy(c.rules, idx.rules)
	copy(c.unscoped, idx.unscoped)
	for k, v := range idx.byID {
		c.byID[k] = v
	}
	for k, v := range idx.byTool {
		cp := make([]int, len(v))
		copy(cp, v)
		c.byTool[k] = cp
	}
	for k, v := range idx.byPrefix {
		cp := make([]int, len(v))
		copy(cp, v)
		c.byPrefix[k] = cp
	}
	for k, v := range idx.techniques {
		c.techniques[k] = v
	}
	return c
}

func (idx *Index) upsertRule(r Rule) {
	if r.ID == "" && r.Name == "" {
		return
	}
	if r.ID == "" {
		r.ID = slugify(r.Name)
	}
	if r.Severity == "" {
		r.Severity = noiseScoreToSeverity(r.NoiseScore)
	}
	if r.NoiseScore == 0 {
		r.NoiseScore = severityToNoiseScore(strings.ToLower(r.Severity))
	}
	cr := compileRule(r)
	pos, exists := idx.byID[r.ID]
	if exists {
		old := idx.rules[pos]
		if len(old.toolTokens) == 0 && len(old.toolPrefixes) == 0 {
			idx.unscoped = removeInt(idx.unscoped, pos)
		} else {
			for _, tok := range old.toolTokens {
				idx.byTool[tok] = removeInt(idx.byTool[tok], pos)
			}
			for _, pref := range old.toolPrefixes {
				idx.byPrefix[pref] = removeInt(idx.byPrefix[pref], pos)
			}
		}
		idx.rules[pos] = cr
	} else {
		pos = len(idx.rules)
		idx.byID[r.ID] = pos
		idx.rules = append(idx.rules, cr)
	}
	if len(cr.toolTokens) == 0 && len(cr.toolPrefixes) == 0 {
		idx.unscoped = appendUniqueInt(idx.unscoped, pos)
		return
	}
	if idx.byTool == nil {
		idx.byTool = make(map[string][]int)
	}
	if idx.byPrefix == nil {
		idx.byPrefix = make(map[string][]int)
	}
	for _, tok := range cr.toolTokens {
		if _, seen := idx.byTool[tok]; !seen && strings.Contains(tok, ".") {
			idx.dotTools = append(idx.dotTools, tok)
		}
		idx.byTool[tok] = appendUniqueInt(idx.byTool[tok], pos)
	}
	for _, pref := range cr.toolPrefixes {
		idx.byPrefix[pref] = appendUniqueInt(idx.byPrefix[pref], pos)
	}
}

func appendUniqueInt(s []int, v int) []int {
	for _, x := range s {
		if x == v {
			return s
		}
	}
	return append(s, v)
}

func removeInt(s []int, target int) []int {
	out := s[:0]
	for _, x := range s {
		if x != target {
			out = append(out, x)
		}
	}
	return out
}

func stripBinaryExt(tok string) string {
	for _, ext := range []string{".exe", ".py", ".sh", ".rb", ".pl", ".jar", ".ps1"} {
		if stem := strings.TrimSuffix(tok, ext); stem != tok && stem != "" {
			return stem
		}
	}
	return tok
}

func compileRule(r Rule) compiledRule {
	var toolTokens []string
	addToolToken := func(raw string) {
		tok := strings.ToLower(strings.TrimSpace(raw))
		if tok == "" {
			return
		}
		toolTokens = append(toolTokens, tok)
		if stem := stripBinaryExt(tok); stem != tok && stem != "" {
			toolTokens = append(toolTokens, stem)
		}
	}
	if len(r.ToolPrefixes) == 0 {
		addToolToken(r.Tool)
	}
	for _, a := range r.Aliases {
		addToolToken(a)
	}
	toolTokens = dedupeStrings(toolTokens)

	var toolPrefixes []string
	for _, p := range r.ToolPrefixes {
		lp := strings.ToLower(strings.TrimSpace(p))
		if lp != "" {
			toolPrefixes = append(toolPrefixes, lp)
		}
	}
	toolPrefixes = dedupeStrings(toolPrefixes)

	var blob strings.Builder
	blob.WriteString(strings.ToLower(r.ID))
	blob.WriteByte(' ')
	blob.WriteString(strings.ToLower(r.Name))
	blob.WriteByte(' ')
	blob.WriteString(strings.ToLower(r.Tool))
	blob.WriteByte(' ')
	blob.WriteString(strings.ToLower(r.Severity))
	for _, list := range [][]string{r.Aliases, r.ToolPrefixes, r.MitreIDs, r.Detections, r.SaferAlternatives, r.Tags, r.Patterns} {
		for _, s := range list {
			blob.WriteByte(' ')
			blob.WriteString(strings.ToLower(s))
		}
	}

	cmdPosOnly := r.CommandPositionOnly
	// Bare-tool rules (no pattern/match_all predicates, e.g. Sigma Image|endswith) should only
	// match in command position so searching/echoing tool names in arguments does not false-positive.
	if !cmdPosOnly && len(r.Patterns) == 0 && len(r.MatchAll) == 0 && (len(toolTokens) > 0 || len(toolPrefixes) > 0) {
		hasDLL := false
		for _, t := range toolTokens {
			if strings.HasSuffix(t, ".dll") || strings.HasSuffix(t, ".sys") {
				hasDLL = true
				break
			}
		}
		if !hasDLL {
			cmdPosOnly = true
		}
	}

	return compiledRule{
		rule:            r,
		toolTokens:      toolTokens,
		toolPrefixes:    toolPrefixes,
		cmdPosOnly:      cmdPosOnly,
		patterns:        compilePatterns(r.Patterns),
		matchAll:        compilePatterns(r.MatchAll),
		excludePatterns: compilePatterns(r.ExcludePatterns),
		searchBlob:      blob.String(),
	}
}

func compilePatterns(raw []string) []compiledPattern {
	if len(raw) == 0 {
		return nil
	}
	out := make([]compiledPattern, 0, len(raw))
	for _, p := range raw {
		if cp, ok := compilePattern(p); ok {
			out = append(out, cp)
		}
	}
	return out
}

func compilePattern(p string) (compiledPattern, bool) {
	p = strings.TrimSpace(p)
	if p == "" {
		return compiledPattern{}, false
	}
	if strings.HasPrefix(p, "re:") {
		expr := strings.TrimPrefix(p, "re:")
		re, err := regexp.Compile(expr)
		if err != nil {
			return compiledPattern{}, false
		}
		return compiledPattern{raw: p, re: re}, true
	}
	// Short CLI flags like "-A", "-T5", "-sT" should be matched as tokens
	// and case-sensitively when they contain uppercase letters.
	isFlag := strings.HasPrefix(p, "-") && !strings.ContainsAny(p, " \t")
	caseSensitive := isFlag && strings.ToLower(p) != p
	lower := strings.ToLower(p)
	var mask uint64
	var shortFlags []string
	if !isFlag {
		if len(lower) >= 3 {
			mask = trigramMask(lower)
		}
		for _, tok := range strings.Fields(p) {
			if len(tok) == 2 && tok[0] == '-' && ((tok[1] >= 'A' && tok[1] <= 'Z') || (tok[1] >= 'a' && tok[1] <= 'z')) {
				shortFlags = append(shortFlags, tok)
			}
		}
	}
	return compiledPattern{
		raw:           p,
		lower:         lower,
		isFlag:        isFlag,
		caseSensitive: caseSensitive,
		shortFlags:    shortFlags,
		mask:          mask,
	}, true
}

func trigramMask(s string) uint64 {
	if len(s) < 3 {
		return 0
	}
	var mask uint64
	for i := 0; i <= len(s)-3; i++ {
		h := uint32(s[i])*1315423911 ^ uint32(s[i+1])*2654435761 ^ uint32(s[i+2])
		mask |= uint64(1) << (h & 63)
	}
	return mask
}

// LoadIndex loads a compiled JSON bundle file or rule directory and merges it over DefaultIndex().
func LoadIndex(path string) (*Index, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("kb load %q: %w", path, err)
	}
	if info.IsDir() {
		return LoadDir(path)
	}
	idx := DefaultIndex()
	rules, techs, err := loadJSONFile(path)
	if err != nil {
		return nil, fmt.Errorf("load %s: %w", path, err)
	}
	for id, t := range techs {
		idx.techniques[id] = t
	}
	for _, r := range rules {
		idx.upsertLoadedRule(r)
	}
	return idx, nil
}

func (idx *Index) upsertLoadedRule(r Rule) {
	if strings.HasPrefix(r.Source, "tool-manifest:") {
		norm := strings.ToLower(strings.TrimSpace(r.Tool))
		if norm == "" || len(idx.byTool[norm]) > 0 {
			return
		}
	}
	idx.upsertRule(r)
}

// LoadDir loads custom/compiled JSON or YAML rule files from dir and merges them over DefaultIndex().
func LoadDir(dir string) (*Index, error) {
	info, err := os.Stat(dir)
	if err != nil {
		return nil, fmt.Errorf("kb load dir %q: %w", dir, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("kb load dir %q: not a directory", dir)
	}

	idx := DefaultIndex()
	err = filepath.WalkDir(dir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(path))
		switch ext {
		case ".json":
			rules, techs, err := loadJSONFile(path)
			if err != nil {
				return fmt.Errorf("load %s: %w", path, err)
			}
			for id, t := range techs {
				idx.techniques[id] = t
			}
			for _, r := range rules {
				idx.upsertLoadedRule(r)
			}
		case ".yml", ".yaml":
			rules, err := loadYAMLFile(path)
			if err != nil {
				return fmt.Errorf("load %s: %w", path, err)
			}
			for _, r := range rules {
				idx.upsertLoadedRule(r)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return idx, nil
}

func loadJSONFile(path string) ([]Rule, map[string]MitreTechnique, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return nil, nil, nil
	}

	// JSON array of rules.
	if strings.HasPrefix(trimmed, "[") {
		var rules []Rule
		if err := json.Unmarshal(data, &rules); err != nil {
			return nil, nil, err
		}
		return rules, nil, nil
	}

	// Compiled Bundle object (`{"rules": [...]}`).
	var bundle Bundle
	if err := json.Unmarshal(data, &bundle); err == nil && (len(bundle.Rules) > 0 || len(bundle.Techniques) > 0) {
		return bundle.Rules, bundle.Techniques, nil
	}

	// Build-time ToolManifest object (`{"schema_version": 1, "tools": [...]}`).
	if manifest, err := ParseToolManifest(data); err == nil {
		return ManifestToolRules(manifest), nil, nil
	}

	// Single Rule object.
	var single Rule
	if err := json.Unmarshal(data, &single); err == nil && (single.ID != "" || single.Name != "") {
		return []Rule{single}, nil, nil
	}

	return nil, nil, nil
}

func loadYAMLFile(path string) ([]Rule, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	text := string(data)
	base := filepath.Base(path)

	// Detect AITS Tool OPSEC YAML profile vs SigmaHQ YAML rule.
	if hasTopLevelKey(text, "rules") {
		return parseToolProfileYAML(data, "tool-profile:"+base)
	}
	if hasTopLevelKey(text, "detection") && hasTopLevelKey(text, "title") {
		return parseSigmaYAML(data, "sigma:"+base)
	}
	return nil, nil
}

func hasTopLevelKey(text, key string) bool {
	prefix := key + ":"
	for _, line := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		if strings.HasPrefix(line, prefix) {
			return true
		}
	}
	return false
}

// AnalyzeCommandWithCoverage matches tool and flag patterns against command and returns
// matches along with a coverage status ("matched" or "unmatched_unknown_risk").
func (idx *Index) AnalyzeCommandWithCoverage(cmd string) (matches []Match, coverageStatus string) {
	matches = idx.AnalyzeCommand(cmd)
	if len(matches) > 0 {
		return matches, "matched"
	}
	return nil, "unmatched_unknown_risk"
}

// AnalyzeCommand matches tool and flag patterns against command, returning matches sorted by NoiseScore desc.
func (idx *Index) AnalyzeCommand(command string) []Match {
	if idx == nil {
		return nil
	}
	cmd := strings.TrimSpace(command)
	if cmd == "" {
		return nil
	}

	lowerCmd := strings.ToLower(cmd)
	cmdMask := trigramMask(lowerCmd)
	tokens, lowerTokens, basenames, cmdPositions := tokenizeCommand(cmd)

	var matches []Match
	var checked map[int]struct{}
	checkRule := func(pos int) {
		if checked == nil {
			checked = make(map[int]struct{}, 16)
		}
		if _, done := checked[pos]; done {
			return
		}
		checked[pos] = struct{}{}
		cr := &idx.rules[pos]
		if cr.matches(cmd, lowerCmd, cmdMask, tokens, lowerTokens, basenames, cmdPositions) {
			matches = append(matches, cr.rule.toMatch())
		}
	}

	if len(idx.byTool) > 0 || len(idx.byPrefix) > 0 || len(idx.unscoped) > 0 {
		for _, b := range basenames {
			for _, pos := range idx.byTool[b] {
				checkRule(pos)
			}
			if stem := stripBinaryExt(b); stem != b {
				for _, pos := range idx.byTool[stem] {
					checkRule(pos)
				}
			}
		}
		for _, cp := range cmdPositions {
			for _, pos := range idx.byTool[cp] {
				checkRule(pos)
			}
			if stem := stripBinaryExt(cp); stem != cp {
				for _, pos := range idx.byTool[stem] {
					checkRule(pos)
				}
			}
			for pref, positions := range idx.byPrefix {
				if strings.HasPrefix(cp, pref) && len(cp) > len(pref) {
					for _, pos := range positions {
						checkRule(pos)
					}
				}
			}
		}
		for _, tok := range lowerTokens {
			for _, pos := range idx.byTool[tok] {
				checkRule(pos)
			}
		}
		if strings.Contains(lowerCmd, ".") {
			for _, dt := range idx.dotTools {
				if strings.Contains(lowerCmd, dt) {
					for _, pos := range idx.byTool[dt] {
						checkRule(pos)
					}
				}
			}
		}
		for _, pos := range idx.unscoped {
			cr := &idx.rules[pos]
			if cr.matches(cmd, lowerCmd, cmdMask, tokens, lowerTokens, basenames, cmdPositions) {
				matches = append(matches, cr.rule.toMatch())
			}
		}
	} else {
		for i := range idx.rules {
			cr := &idx.rules[i]
			if cr.matches(cmd, lowerCmd, cmdMask, tokens, lowerTokens, basenames, cmdPositions) {
				matches = append(matches, cr.rule.toMatch())
			}
		}
	}

	if len(matches) > 0 {
		applyBehavioralModifiers(tokens, lowerTokens, cmdPositions, matches)
	} else {
		// Avenue 2A: tool-agnostic argv intent heuristics for unknown/renamed binaries.
		matches = evaluateBehavioralIntent(cmd, lowerCmd, tokens, lowerTokens, cmdPositions)
	}

	sort.Slice(matches, func(i, j int) bool {
		if matches[i].NoiseScore != matches[j].NoiseScore {
			return matches[i].NoiseScore > matches[j].NoiseScore
		}
		return matches[i].ID < matches[j].ID
	})
	return matches
}

func (cr *compiledRule) matches(cmd, lowerCmd string, cmdMask uint64, tokens, lowerTokens, basenames, cmdPositions []string) bool {
	// 1. Check tool/alias/prefix requirement if specified.
	if len(cr.toolTokens) > 0 || len(cr.toolPrefixes) > 0 {
		toolHit := false
		if cr.cmdPosOnly {
			for _, cp := range cmdPositions {
				stem := stripBinaryExt(cp)
				for _, t := range cr.toolTokens {
					if cp == t || stem == t {
						toolHit = true
						break
					}
				}
				if toolHit {
					break
				}
				for _, pref := range cr.toolPrefixes {
					if strings.HasPrefix(cp, pref) && len(cp) > len(pref) {
						toolHit = true
						break
					}
				}
				if toolHit {
					break
				}
			}
		} else {
			for _, t := range cr.toolTokens {
				if matchToolToken(t, lowerCmd, lowerTokens, basenames) {
					toolHit = true
					break
				}
			}
			if !toolHit && len(cr.toolPrefixes) > 0 {
				for _, cp := range cmdPositions {
					for _, pref := range cr.toolPrefixes {
						if strings.HasPrefix(cp, pref) && len(cp) > len(pref) {
							toolHit = true
							break
						}
					}
					if toolHit {
						break
					}
				}
			}
		}
		if !toolHit {
			return false
		}
	}

	// 2. Check exclusions.
	for i := range cr.excludePatterns {
		if cr.excludePatterns[i].match(cmd, lowerCmd, cmdMask, tokens, lowerTokens) {
			return false
		}
	}

	// 3. Check literal MatchAll first (trigram / flag fast-path).
	for i := range cr.matchAll {
		if cr.matchAll[i].re == nil && !cr.matchAll[i].match(cmd, lowerCmd, cmdMask, tokens, lowerTokens) {
			return false
		}
	}

	// 4. Check Patterns (at least one must match if specified).
	if len(cr.patterns) > 0 {
		anyHit := false
		for i := range cr.patterns {
			if cr.patterns[i].match(cmd, lowerCmd, cmdMask, tokens, lowerTokens) {
				anyHit = true
				break
			}
		}
		if !anyHit {
			return false
		}
	} else if len(cr.toolTokens) == 0 && len(cr.toolPrefixes) == 0 && len(cr.matchAll) == 0 {
		return false
	}

	// 5. Check regex MatchAll last (only runs after fast literal/trigram checks pass).
	for i := range cr.matchAll {
		if cr.matchAll[i].re != nil && !cr.matchAll[i].match(cmd, lowerCmd, cmdMask, tokens, lowerTokens) {
			return false
		}
	}

	return true
}

func matchToolToken(tool, lowerCmd string, lowerTokens, basenames []string) bool {
	for _, b := range basenames {
		if b == tool || stripBinaryExt(b) == tool {
			return true
		}
	}
	for _, tok := range lowerTokens {
		if tok == tool {
			return true
		}
	}
	// Fallback for compound names like "comsvcs.dll" inside arguments (e.g. `C:\Windows\System32\comsvcs.dll,MiniDump`).
	if strings.Contains(tool, ".") && strings.Contains(lowerCmd, tool) {
		return true
	}
	return false
}

// applyBehavioralModifiers adjusts matched rule scores based on protocol-aware
// passive/dry-run dampeners and aggressive/high-rate/cred-extraction escalators.
func applyBehavioralModifiers(tokens, lowerTokens, cmdPositions []string, matches []Match) {
	hasExact := func(target string) bool {
		for _, tok := range tokens {
			if tok == target || strings.HasPrefix(tok, target+"=") {
				return true
			}
		}
		return false
	}
	hasLower := func(target string) bool {
		for _, tok := range lowerTokens {
			if tok == target || strings.HasPrefix(tok, target+"=") {
				return true
			}
		}
		return false
	}
	flagIntVal := func(flags ...string) (int, bool) {
		for i, tok := range lowerTokens {
			for _, f := range flags {
				if tok == f && i+1 < len(lowerTokens) {
					if v, err := strconv.Atoi(lowerTokens[i+1]); err == nil {
						return v, true
					}
				}
				if strings.HasPrefix(tok, f+"=") {
					if v, err := strconv.Atoi(strings.TrimPrefix(tok, f+"=")); err == nil {
						return v, true
					}
				}
			}
		}
		return 0, false
	}
	hasCmd := func(names ...string) bool {
		for _, cp := range cmdPositions {
			stem := stripBinaryExt(cp)
			for _, n := range names {
				if cp == n || stem == n {
					return true
				}
			}
		}
		return false
	}

	var primaryCmds []string
	for _, cp := range cmdPositions {
		stem := stripBinaryExt(cp)
		if !execWrappers[stem] {
			primaryCmds = append(primaryCmds, stem)
		}
	}
	primaryCmds = dedupeStrings(primaryCmds)
	singlePrimaryTool := func(names ...string) bool {
		if len(primaryCmds) != 1 {
			return false
		}
		for _, n := range names {
			if primaryCmds[0] == n {
				return true
			}
		}
		return false
	}

	// 1. Passive / read-only / rate-limited mode dampeners
	responderPassive := hasCmd("responder") && (hasExact("-A") || hasLower("--analyze"))
	responderOnly := responderPassive && singlePrimaryTool("responder")
	bloodhoundNames := []string{"bloodhound-python", "bloodhound.py", "bloodhound-ce-python", "sharphound", "rusthound", "rusthound-ce"}
	bloodhoundDCOnly := hasCmd(bloodhoundNames...) && (hasLower("dconly") || hasLower("--dconly"))
	bloodhoundOnly := bloodhoundDCOnly && singlePrimaryTool("bloodhound-python", "bloodhound", "bloodhound-ce-python", "sharphound", "rusthound", "rusthound-ce")
	certipyReadOnly := hasCmd("certipy", "certipy-ad") && hasLower("find") &&
		!hasLower("req") && !hasLower("auth") && !hasLower("shadow") && !hasLower("forge") && !hasLower("relay") && !hasLower("account")
	certipyOnly := certipyReadOnly && singlePrimaryTool("certipy", "certipy-ad")
	lowRateThrottle := false
	if singlePrimaryTool("nuclei", "ffuf", "gobuster", "feroxbuster", "dirsearch", "wfuzz", "httpx", "httpx-toolkit") {
		if rl, ok := flagIntVal("-rl", "--rate-limit", "--rate", "-rate"); ok && rl > 0 && rl <= 5 {
			c, hasC := flagIntVal("-c", "--concurrency", "-t", "--threads")
			if !hasC || (c > 0 && c <= 5) {
				lowRateThrottle = true
			}
		}
	}

	// 2. High-rate / aggressive / credential-dump escalators (applied only to matched offensive rules)
	aggressiveScan := hasExact("-T4") || hasExact("-T5") || hasExact("-A") || hasLower("-p-") ||
		hasLower("--aggressive") || hasLower("--all-ports") || hasLower("--exploit") || hasLower("--pwn")
	highRate := false
	if v, ok := flagIntVal("--rate", "-rate"); ok && v >= 500 {
		highRate = true
	}
	if v, ok := flagIntVal("-t", "--threads", "-threads"); ok && v >= 50 {
		highRate = true
	}
	credDumpFlag := hasLower("--ntds") || hasLower("--lsa") || hasLower("--sam") ||
		hasLower("dcsync") || hasLower("sekurlsa") || hasLower("lsadump")

	for i := range matches {
		m := &matches[i]
		tool := stripBinaryExt(strings.ToLower(m.Tool))

		if responderOnly || (responderPassive && tool == "responder") {
			if m.NoiseScore > 25 {
				m.NoiseScore = 25
				m.Severity = noiseScoreToSeverity(m.NoiseScore)
				m.Detections = append(m.Detections, "Behavioral modifier: passive analyze mode (-A/--analyze) suppresses active poisoning")
			}
			continue
		}
		if bloodhoundOnly || (bloodhoundDCOnly && (strings.Contains(tool, "bloodhound") || strings.Contains(tool, "sharphound") || strings.Contains(tool, "rusthound"))) {
			if m.NoiseScore > 60 {
				m.NoiseScore = 60
				m.Severity = noiseScoreToSeverity(m.NoiseScore)
				m.Detections = append(m.Detections, "Behavioral modifier: DCOnly collection reduces workstation touch footprint")
			}
			continue
		}
		if certipyOnly || (certipyReadOnly && strings.HasPrefix(tool, "certipy")) {
			if m.NoiseScore > 50 {
				m.NoiseScore = 50
				m.Severity = noiseScoreToSeverity(m.NoiseScore)
			}
			continue
		}
		if lowRateThrottle {
			if m.NoiseScore > 60 {
				m.NoiseScore = 60
				m.Severity = noiseScoreToSeverity(m.NoiseScore)
				m.Detections = append(m.Detections, "Behavioral modifier: explicit low rate-limit throttles scan footprint")
			}
			continue
		}

		// Escalators: skip low-noise passive capture or explicit low-rate nmap rule
		if m.ID == "aits-nmap-low-rate" || strings.HasPrefix(m.ID, "aits-tax-passive-capture-") {
			continue
		}
		if credDumpFlag && m.NoiseScore >= 50 && m.NoiseScore < 92 {
			m.NoiseScore = 92
			m.Severity = noiseScoreToSeverity(m.NoiseScore)
			m.Detections = append(m.Detections, "Behavioral modifier: credential-extraction flag detected")
		} else if (aggressiveScan || highRate) && m.NoiseScore >= 45 && m.NoiseScore < 90 {
			boosted := m.NoiseScore + 10
			if boosted < 82 {
				boosted = 82
			}
			if boosted > 95 {
				boosted = 95
			}
			m.NoiseScore = boosted
			m.Severity = noiseScoreToSeverity(m.NoiseScore)
			m.Detections = append(m.Detections, "Behavioral modifier: high-concurrency or aggressive scan flag detected")
		}
	}
}

func (cp *compiledPattern) match(cmd, lowerCmd string, cmdMask uint64, tokens, lowerTokens []string) bool {
	if cp.re != nil {
		return cp.re.MatchString(cmd)
	}
	if cp.isFlag {
		if cp.caseSensitive {
			for _, tok := range tokens {
				if tok == cp.raw || strings.HasPrefix(tok, cp.raw+"=") {
					return true
				}
			}
			return false
		}
		for _, tok := range lowerTokens {
			if tok == cp.lower || strings.HasPrefix(tok, cp.lower+"=") {
				return true
			}
		}
		return false
	}
	if cp.mask != 0 && (cmdMask&cp.mask) != cp.mask {
		return false
	}
	if !strings.Contains(lowerCmd, cp.lower) {
		return false
	}
	for _, sf := range cp.shortFlags {
		found := false
		for _, tok := range tokens {
			if tok == sf || strings.HasPrefix(tok, sf+"=") {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

var (
	// Execution wrappers whose following non-flag argument is also in command position.
	execWrappers = map[string]bool{
		"sudo": true, "doas": true, "env": true, "timeout": true, "time": true,
		"nice": true, "nohup": true, "watch": true, "proxychains": true, "proxychains4": true,
		"torsocks": true, "rlwrap": true, "strace": true, "ltrace": true,
		"exec": true, "setsid": true, "stdbuf": true, "unbuffer": true,
		"taskset": true, "chrt": true, "ionice": true, "script": true,
		"wine": true, "mono": true, "dotnet": true,
		"python": true, "python2": true, "python3": true, "ruby": true, "perl": true, "php": true,
		"bash": true, "sh": true, "zsh": true, "dash": true, "ash": true, "pwsh": true, "powershell": true, "cmd": true,
		"java": true, "uv": true, "pipx": true, "poetry": true, "npx": true,
	}
	shellCommandWrappers = map[string]bool{
		"bash": true, "sh": true, "zsh": true, "dash": true, "ash": true,
		"pwsh": true, "powershell": true, "cmd": true,
	}
	// Wrapper flags that consume one following value argument before the wrapped command.
	wrapperFlagsWithArg = map[string]map[string]bool{
		"sudo":         {"-u": true, "-g": true, "-c": true, "-h": true, "-p": true, "-r": true, "-t": true, "-U": true},
		"doas":         {"-u": true, "-C": true},
		"env":          {"-u": true, "-C": true, "-S": true},
		"timeout":      {"-k": true, "-s": true, "--kill-after": true, "--signal": true},
		"nice":         {"-n": true},
		"watch":        {"-n": true, "--interval": true},
		"proxychains":  {"-f": true},
		"proxychains4": {"-f": true},
		"stdbuf":       {"-i": true, "-o": true, "-e": true},
		"taskset":      {"-c": true},
		"python":       {"-W": true, "-X": true},
		"python2":      {"-W": true},
		"python3":      {"-W": true, "-X": true},
		"java":         {"-cp": true, "-classpath": true, "-p": true, "--module-path": true},
	}
	wrapperSubcmdRun = map[string]bool{
		"uv": true, "pipx": true, "poetry": true,
	}
)

func isEnvAssign(tok string) bool {
	eq := strings.IndexByte(tok, '=')
	if eq <= 0 {
		return false
	}
	for i := 0; i < eq; i++ {
		c := tok[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') {
			return false
		}
	}
	return true
}

func isNumericDuration(tok string) bool {
	if tok == "" {
		return false
	}
	trimmed := strings.TrimRight(strings.ToLower(tok), "smhd")
	if trimmed == "" {
		return false
	}
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		if !((c >= '0' && c <= '9') || c == '.') {
			return false
		}
	}
	return true
}

func isShellExecFlag(stem, flag string) bool {
	if flag == "-c" || flag == "-command" || flag == "--command" || flag == "/c" {
		return true
	}
	// POSIX combined short flags like `bash -lc "..."`, `sh -ec "..."`, `zsh -ic "..."`.
	if (stem == "bash" || stem == "sh" || stem == "zsh" || stem == "dash" || stem == "ash") &&
		len(flag) >= 3 && flag[0] == '-' && flag[1] != '-' {
		hasC := false
		for i := 1; i < len(flag); i++ {
			c := flag[i]
			if c < 'a' || c > 'z' {
				return false
			}
			if c == 'c' {
				hasC = true
			}
		}
		return hasC
	}
	return false
}

func tokenBasename(lt string) string {
	base := lt
	if idx := strings.LastIndexAny(base, `/\`); idx >= 0 {
		base = base[idx+1:]
	}
	return base
}

func tokenizeCommand(cmd string) (tokens, lowerTokens, basenames, cmdPositions []string) {
	return tokenizeCommandDepth(cmd, 0)
}

func tokenizeCommandDepth(cmd string, depth int) (tokens, lowerTokens, basenames, cmdPositions []string) {
	// Split respecting simple single/double quotes and shell segment separators,
	// tracking command-position tokens per segment (including through execution wrappers).
	type segToken struct {
		orig  string
		lower string
	}
	var segments [][]segToken
	var curSeg []segToken
	var cur strings.Builder
	inSingle := false
	inDouble := false

	flushToken := func() {
		if cur.Len() == 0 {
			return
		}
		tok := cur.String()
		cur.Reset()
		tokens = append(tokens, tok)
		lt := strings.ToLower(tok)
		lowerTokens = append(lowerTokens, lt)
		if base := tokenBasename(lt); base != "" {
			basenames = append(basenames, base)
		}
		curSeg = append(curSeg, segToken{orig: tok, lower: lt})
	}
	flushSeg := func() {
		flushToken()
		if len(curSeg) > 0 {
			segments = append(segments, curSeg)
			curSeg = nil
		}
	}

	var subExprs []string

	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		// Outside single quotes, handle POSIX backslash escapes for quote/subst metacharacters
		// without corrupting unquoted Windows paths like C:\Windows\Temp\...
		if !inSingle && c == '\\' && i+1 < len(cmd) {
			next := cmd[i+1]
			if next == '\\' || next == '"' || next == '$' || next == '`' || (!inDouble && next == '\'') {
				cur.WriteByte(next)
				i++
				continue
			}
		}
		if c == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if c == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		// POSIX executes $(...) and `...` even inside double quotes; only single quotes suppress execution.
		if !inSingle {
			if (c == '$' || (!inDouble && (c == '<' || c == '>'))) && i+1 < len(cmd) && cmd[i+1] == '(' {
				if !inDouble {
					flushSeg()
				} else {
					flushToken()
				}
				inner, endIdx := scanBalancedSubshell(cmd, i+2)
				if strings.TrimSpace(inner) != "" {
					subExprs = append(subExprs, inner)
				}
				i = endIdx
				continue
			}
			if c == '`' {
				if !inDouble {
					flushSeg()
				} else {
					flushToken()
				}
				inner, endIdx := scanBacktickSubshell(cmd, i+1)
				if strings.TrimSpace(inner) != "" {
					subExprs = append(subExprs, inner)
				}
				i = endIdx
				continue
			}
		}
		if !inSingle && !inDouble {
			if c == ';' || c == '|' || c == '&' || c == '\n' || c == ')' {
				flushSeg()
				continue
			}
			if c == ' ' || c == '\t' {
				flushToken()
				continue
			}
		}
		cur.WriteByte(c)
	}
	flushSeg()

	// Extract command-position basenames for every pipeline/command segment.
	seenCmd := make(map[string]bool, len(segments)*2)
	addCmdPos := func(raw string) {
		base := tokenBasename(strings.TrimSpace(raw))
		if base == "" {
			return
		}
		if !seenCmd[base] {
			seenCmd[base] = true
			cmdPositions = append(cmdPositions, base)
		}
		if stem := stripBinaryExt(base); stem != base && stem != "" && !seenCmd[stem] {
			seenCmd[stem] = true
			cmdPositions = append(cmdPositions, stem)
		}
	}

	for _, seg := range segments {
		i := 0
		for i < len(seg) {
			tok := seg[i].lower
			// Skip leading KEY=VAL environment assignments.
			if isEnvAssign(tok) {
				i++
				continue
			}
			base := tokenBasename(tok)
			stem := stripBinaryExt(base)
			addCmdPos(base)

			if !execWrappers[stem] {
				break
			}
			// Advance past wrapper flags/arguments to capture the wrapped command too.
			i++
			flagArgs := wrapperFlagsWithArg[stem]
			if wrapperSubcmdRun[stem] && i < len(seg) && (seg[i].lower == "run" || seg[i].lower == "tool") {
				i++
				if i < len(seg) && seg[i].lower == "run" {
					i++
				}
			}
			unwrappedSubshell := false
			for i < len(seg) {
				t := seg[i].lower
				if shellCommandWrappers[stem] && isShellExecFlag(stem, t) && i+1 < len(seg) {
					if depth < 3 {
						subToks, subLowers, subBases, subCmds := tokenizeCommandDepth(seg[i+1].orig, depth+1)
						tokens = append(tokens, subToks...)
						lowerTokens = append(lowerTokens, subLowers...)
						basenames = append(basenames, subBases...)
						for _, sc := range subCmds {
							addCmdPos(sc)
						}
					}
					unwrappedSubshell = true
					break
				}
				if stem == "cmd" && strings.HasPrefix(t, "/") {
					i++
					continue
				}
				if stem == "env" && isEnvAssign(t) {
					i++
					continue
				}
				if stem == "timeout" && isNumericDuration(t) {
					i++
					continue
				}
				if stem == "java" && t == "-jar" && i+1 < len(seg) {
					addCmdPos(seg[i+1].lower)
					i = len(seg)
					break
				}
				if (stem == "python" || stem == "python2" || stem == "python3") && t == "-m" && i+1 < len(seg) {
					mod := seg[i+1].lower
					addCmdPos(mod)
					if dot := strings.LastIndexByte(mod, '.'); dot >= 0 && dot+1 < len(mod) {
						addCmdPos(mod[dot+1:])
					}
					i = len(seg)
					break
				}
				if strings.HasPrefix(t, "-") {
					i++
					if flagArgs != nil && flagArgs[t] && i < len(seg) {
						i++
					}
					continue
				}
				break
			}
			if unwrappedSubshell {
				break
			}
		}
	}

	if depth < 4 {
		for _, sub := range subExprs {
			subToks, subLowers, subBases, subCmds := tokenizeCommandDepth(sub, depth+1)
			tokens = append(tokens, subToks...)
			lowerTokens = append(lowerTokens, subLowers...)
			basenames = append(basenames, subBases...)
			for _, sc := range subCmds {
				addCmdPos(sc)
			}
		}
	}

	return tokens, lowerTokens, basenames, cmdPositions
}

func scanBalancedSubshell(cmd string, start int) (string, int) {
	depth := 1
	var innerQuote byte
	j := start
	for ; j < len(cmd) && depth > 0; j++ {
		ch := cmd[j]
		if (innerQuote == 0 || innerQuote == '"') && ch == '\\' && j+1 < len(cmd) {
			next := cmd[j+1]
			if next == '\\' || next == '"' || next == '$' || next == '`' || (innerQuote == 0 && (next == '\'' || next == '(' || next == ')')) {
				j++
				continue
			}
		}
		if ch == '\'' || ch == '"' {
			if innerQuote == 0 {
				innerQuote = ch
			} else if innerQuote == ch {
				innerQuote = 0
			}
			continue
		}
		if innerQuote == 0 {
			if ch == '(' {
				depth++
			} else if ch == ')' {
				depth--
				if depth == 0 {
					return cmd[start:j], j
				}
			}
		}
	}
	return cmd[start:], len(cmd) - 1
}

func scanBacktickSubshell(cmd string, start int) (string, int) {
	var b strings.Builder
	for j := start; j < len(cmd); j++ {
		ch := cmd[j]
		if ch == '\\' && j+1 < len(cmd) {
			next := cmd[j+1]
			if next == '`' || next == '\\' || next == '$' || next == '"' {
				b.WriteByte(next)
				j++
				continue
			}
		}
		if ch == '`' {
			return b.String(), j
		}
		b.WriteByte(ch)
	}
	return b.String(), len(cmd) - 1
}

// Search performs keyword and MITRE ATT&CK ID search across all rules in the index.
func (idx *Index) Search(query string, limit int) []Match {
	if idx == nil {
		return nil
	}
	q := strings.ToLower(strings.TrimSpace(query))
	terms := strings.Fields(q)

	type scored struct {
		match Match
		score int
	}
	var results []scored

	for i := range idx.rules {
		cr := &idx.rules[i]
		if len(terms) == 0 {
			results = append(results, scored{match: cr.rule.toMatch(), score: cr.rule.NoiseScore})
			continue
		}
		hitScore := 0
		matchedAll := true
		for _, term := range terms {
			if !strings.Contains(cr.searchBlob, term) {
				matchedAll = false
				break
			}
			hitScore += 10
			// Boost exact MITRE ID, tool, or rule ID matches.
			for _, mid := range cr.rule.MitreIDs {
				if strings.ToLower(mid) == term {
					hitScore += 50
				} else if strings.HasPrefix(strings.ToLower(mid), term) {
					hitScore += 25
				}
			}
			if strings.ToLower(cr.rule.Tool) == term || strings.ToLower(cr.rule.ID) == term {
				hitScore += 40
			}
			for _, a := range cr.rule.Aliases {
				if strings.ToLower(a) == term {
					hitScore += 30
				}
			}
			if strings.Contains(strings.ToLower(cr.rule.Name), term) {
				hitScore += 20
			}
		}
		if matchedAll {
			results = append(results, scored{match: cr.rule.toMatch(), score: hitScore})
		}
	}

	sort.Slice(results, func(i, j int) bool {
		if results[i].score != results[j].score {
			return results[i].score > results[j].score
		}
		if results[i].match.NoiseScore != results[j].match.NoiseScore {
			return results[i].match.NoiseScore > results[j].match.NoiseScore
		}
		return results[i].match.ID < results[j].match.ID
	})

	if limit > 0 && len(results) > limit {
		results = results[:limit]
	}

	out := make([]Match, len(results))
	for i, s := range results {
		out[i] = s.match
	}
	return out
}
