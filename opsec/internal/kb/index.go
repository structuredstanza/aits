package kb

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// NewIndex builds a compiled Index from a slice of rules.
func NewIndex(rules []Rule) *Index {
	idx := &Index{
		byID:       make(map[string]int, len(rules)),
		byTool:     make(map[string][]int, len(rules)),
		techniques: make(map[string]MitreTechnique),
	}
	for _, r := range rules {
		idx.upsertRule(r)
	}
	return idx
}

func (idx *Index) clone() *Index {
	c := &Index{
		rules:      make([]compiledRule, len(idx.rules)),
		byID:       make(map[string]int, len(idx.byID)),
		byTool:     make(map[string][]int, len(idx.byTool)),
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
		idx.rules[pos] = cr
	} else {
		pos = len(idx.rules)
		idx.byID[r.ID] = pos
		idx.rules = append(idx.rules, cr)
	}
	if len(cr.toolTokens) == 0 {
		idx.unscoped = append(idx.unscoped, pos)
		return
	}
	if idx.byTool == nil {
		idx.byTool = make(map[string][]int)
	}
	for _, tok := range cr.toolTokens {
		if _, seen := idx.byTool[tok]; !seen && strings.Contains(tok, ".") {
			idx.dotTools = append(idx.dotTools, tok)
		}
		idx.byTool[tok] = append(idx.byTool[tok], pos)
	}
}

func compileRule(r Rule) compiledRule {
	var toolTokens []string
	addToolToken := func(raw string) {
		tok := strings.ToLower(strings.TrimSpace(raw))
		if tok == "" {
			return
		}
		toolTokens = append(toolTokens, tok)
		if stem := strings.TrimSuffix(tok, ".exe"); stem != tok && stem != "" {
			toolTokens = append(toolTokens, stem)
		}
		if stem := strings.TrimSuffix(tok, ".py"); stem != tok && stem != "" {
			toolTokens = append(toolTokens, stem)
		}
	}
	addToolToken(r.Tool)
	for _, a := range r.Aliases {
		addToolToken(a)
	}
	toolTokens = dedupeStrings(toolTokens)

	var blob strings.Builder
	blob.WriteString(strings.ToLower(r.ID))
	blob.WriteByte(' ')
	blob.WriteString(strings.ToLower(r.Name))
	blob.WriteByte(' ')
	blob.WriteString(strings.ToLower(r.Tool))
	blob.WriteByte(' ')
	blob.WriteString(strings.ToLower(r.Severity))
	for _, list := range [][]string{r.Aliases, r.MitreIDs, r.Detections, r.SaferAlternatives, r.Tags, r.Patterns} {
		for _, s := range list {
			blob.WriteByte(' ')
			blob.WriteString(strings.ToLower(s))
		}
	}

	return compiledRule{
		rule:            r,
		toolTokens:      toolTokens,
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
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if strings.HasPrefix(p, "re:") {
			expr := strings.TrimPrefix(p, "re:")
			if re, err := regexp.Compile(expr); err == nil {
				out = append(out, compiledPattern{raw: p, re: re})
			}
			continue
		}
		// Short CLI flags like "-A", "-T5", "-sT" should be matched as tokens
		// and case-sensitively when they contain uppercase letters.
		isFlag := strings.HasPrefix(p, "-") && !strings.ContainsAny(p, " \t")
		caseSensitive := isFlag && strings.ToLower(p) != p
		lower := strings.ToLower(p)
		var mask uint64
		if !isFlag && len(lower) >= 3 {
			mask = trigramMask(lower)
		}
		out = append(out, compiledPattern{
			raw:           p,
			lower:         lower,
			isFlag:        isFlag,
			caseSensitive: caseSensitive,
			mask:          mask,
		})
	}
	return out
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
		idx.upsertRule(r)
	}
	return idx, nil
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
				idx.upsertRule(r)
			}
		case ".yml", ".yaml":
			rules, err := loadYAMLFile(path)
			if err != nil {
				return fmt.Errorf("load %s: %w", path, err)
			}
			for _, r := range rules {
				idx.upsertRule(r)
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
	tokens, lowerTokens, basenames := tokenizeCommand(cmd)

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
		if cr.matches(cmd, lowerCmd, cmdMask, tokens, lowerTokens, basenames) {
			matches = append(matches, cr.rule.toMatch())
		}
	}

	if len(idx.byTool) > 0 || len(idx.unscoped) > 0 {
		for _, b := range basenames {
			for _, pos := range idx.byTool[b] {
				checkRule(pos)
			}
			if trimmed := strings.TrimSuffix(b, ".exe"); trimmed != b {
				for _, pos := range idx.byTool[trimmed] {
					checkRule(pos)
				}
			}
			if trimmed := strings.TrimSuffix(b, ".py"); trimmed != b {
				for _, pos := range idx.byTool[trimmed] {
					checkRule(pos)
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
			if cr.matches(cmd, lowerCmd, cmdMask, tokens, lowerTokens, basenames) {
				matches = append(matches, cr.rule.toMatch())
			}
		}
	} else {
		for i := range idx.rules {
			cr := &idx.rules[i]
			if cr.matches(cmd, lowerCmd, cmdMask, tokens, lowerTokens, basenames) {
				matches = append(matches, cr.rule.toMatch())
			}
		}
	}

	sort.Slice(matches, func(i, j int) bool {
		if matches[i].NoiseScore != matches[j].NoiseScore {
			return matches[i].NoiseScore > matches[j].NoiseScore
		}
		return matches[i].ID < matches[j].ID
	})
	return matches
}

func (cr *compiledRule) matches(cmd, lowerCmd string, cmdMask uint64, tokens, lowerTokens, basenames []string) bool {
	// 1. Check tool/alias requirement if specified.
	if len(cr.toolTokens) > 0 {
		toolHit := false
		for _, t := range cr.toolTokens {
			if matchToolToken(t, lowerCmd, lowerTokens, basenames) {
				toolHit = true
				break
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
	} else if len(cr.toolTokens) == 0 && len(cr.matchAll) == 0 {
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
		if b == tool {
			return true
		}
		// Handle `.exe` or `.py` suffix variants cleanly.
		if strings.TrimSuffix(b, ".exe") == tool || strings.TrimSuffix(b, ".py") == tool {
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
	return strings.Contains(lowerCmd, cp.lower)
}

func tokenizeCommand(cmd string) (tokens, lowerTokens, basenames []string) {
	// Split respecting simple single/double quotes and shell separators.
	var cur strings.Builder
	inSingle := false
	inDouble := false
	flush := func() {
		if cur.Len() == 0 {
			return
		}
		tok := cur.String()
		cur.Reset()
		tokens = append(tokens, tok)
		lt := strings.ToLower(tok)
		lowerTokens = append(lowerTokens, lt)
		base := lt
		if idx := strings.LastIndexAny(base, `/\`); idx >= 0 {
			base = base[idx+1:]
		}
		if base != "" {
			basenames = append(basenames, base)
		}
	}

	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		if c == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if c == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if !inSingle && !inDouble {
			if c == ' ' || c == '\t' || c == '\n' || c == ';' || c == '|' || c == '&' {
				flush()
				continue
			}
		}
		cur.WriteByte(c)
	}
	flush()
	return tokens, lowerTokens, basenames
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
