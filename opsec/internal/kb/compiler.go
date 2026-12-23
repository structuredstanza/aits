package kb

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type stixObject struct {
	Type               string              `json:"type"`
	Name               string              `json:"name"`
	Revoked            bool                `json:"revoked"`
	Deprecated         bool                `json:"x_mitre_deprecated"`
	DataSources        []string            `json:"x_mitre_data_sources"`
	ExternalReferences []stixExternalRef   `json:"external_references"`
	KillChainPhases    []stixKillChainItem `json:"kill_chain_phases"`
}

type stixExternalRef struct {
	SourceName string `json:"source_name"`
	ExternalID string `json:"external_id"`
}

type stixKillChainItem struct {
	KillChainName string `json:"kill_chain_name"`
	PhaseName     string `json:"phase_name"`
}

var skipDirs = map[string]bool{
	".git":              true,
	".github":           true,
	"bench":             true,
	"models":            true,
	"datasets":          true,
	"papers":            true,
	"node_modules":      true,
	"tests":             true,
	"regression_data":   true,
	"deprecated":        true,
	"unsupported":       true,
	"rules-placeholder": true,
	"other":             true,
	"_deprecated":       true,
	"opseclint":         true,
	"gitleaks":          true,
	"presidio":          true,
	"trufflehog":        true,
	"docs":              true,
	"docs-dev":          true,
	"documentation":     true,
	"images":            true,
	"scripts":           true,
	"packaging":         true,
	"crates":            true,
	"examples":          true,
	"lib":               true,
}

// CompileBundle compiles offline OPSEC knowledge sources in sourcesDir (MITRE ATT&CK STIX JSON,
// SigmaHQ YAML rules, Elastic TOML rules, Atomic Red Team, LOLBAS, GTFOBins, WADComs, HijackLibs,
// and AITS Tool OPSEC YAML profiles) into a single compact offline JSON bundle at outPath.
// Returns the number of compiled rules.
func CompileBundle(sourcesDir, outPath string) (int, error) {
	info, err := os.Stat(sourcesDir)
	if err != nil {
		return 0, fmt.Errorf("sources dir %q: %w", sourcesDir, err)
	}
	if !info.IsDir() {
		return 0, fmt.Errorf("sources dir %q is not a directory", sourcesDir)
	}
	if strings.TrimSpace(outPath) == "" {
		return 0, fmt.Errorf("output path must not be empty")
	}

	techniques := make(map[string]MitreTechnique)
	rulesByID := make(map[string]Rule)

	err = filepath.WalkDir(sourcesDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		name := d.Name()
		if d.IsDir() {
			if path != sourcesDir && skipDirs[name] {
				return filepath.SkipDir
			}
			return nil
		}

		slashed := filepath.ToSlash(path)
		parentDir := filepath.Base(filepath.Dir(path))
		ext := strings.ToLower(filepath.Ext(name))

		switch ext {
		case ".json":
			// In attack-stix-data, only parse canonical enterprise-attack.json (skip historical versions & other matrices).
			if strings.Contains(slashed, "/attack-stix-data/") && name != "enterprise-attack.json" {
				return nil
			}
			if stixTechs, ok := parseMITRESTIXFile(path); ok {
				for id, t := range stixTechs {
					techniques[id] = t
				}
				return nil
			}
			// Skip non-KB JSON files in large research trees.
			if strings.Contains(slashed, "/attack-stix-data/") || strings.Contains(slashed, "/detection-rules/") || strings.Contains(slashed, "/sigma/") {
				return nil
			}
			rules, techs, err := loadJSONFile(path)
			if err != nil {
				return fmt.Errorf("parse json %s: %w", path, err)
			}
			for id, t := range techs {
				techniques[id] = t
			}
			for _, r := range rules {
				addCompiledRule(rulesByID, r)
			}

		case ".toml":
			if name == "pyproject.toml" || name == "Cargo.toml" {
				return nil
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return fmt.Errorf("read %s: %w", path, err)
			}
			rules, err := parseElasticTOML(data, "elastic:"+name)
			if err != nil {
				return fmt.Errorf("parse toml %s: %w", path, err)
			}
			for _, r := range rules {
				addCompiledRule(rulesByID, r)
			}

		case ".md":
			if parentDir != "_wadcoms" {
				return nil
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return fmt.Errorf("read %s: %w", path, err)
			}
			rules, err := parseWADComsMarkdown(data, name, "wadcoms:"+name)
			if err != nil {
				return fmt.Errorf("parse wadcoms %s: %w", path, err)
			}
			for _, r := range rules {
				addCompiledRule(rulesByID, r)
			}

		case "":
			if parentDir != "_gtfobins" {
				return nil
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return fmt.Errorf("read %s: %w", path, err)
			}
			rules, err := parseGTFOBinsYAML(data, name, "gtfobins:"+name)
			if err != nil {
				return fmt.Errorf("parse gtfobins %s: %w", path, err)
			}
			for _, r := range rules {
				addCompiledRule(rulesByID, r)
			}

		case ".yml", ".yaml":
			data, err := os.ReadFile(path)
			if err != nil {
				return fmt.Errorf("read %s: %w", path, err)
			}
			rules, err := routeAndParseYAML(slashed, name, data)
			if err != nil {
				return fmt.Errorf("parse yaml %s: %w", path, err)
			}
			for _, r := range rules {
				addCompiledRule(rulesByID, r)
			}
		}
		return nil
	})
	if err != nil {
		return 0, err
	}

	// Sort rules deterministically, enrich with MITRE STIX metadata, and compute source counts.
	ids := make([]string, 0, len(rulesByID))
	for id := range rulesByID {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	sourceCounts := make(map[string]int)
	rules := make([]Rule, 0, len(ids))
	for _, id := range ids {
		r := rulesByID[id]
		for _, mid := range r.MitreIDs {
			if tech, ok := techniques[strings.ToUpper(mid)]; ok {
				note := fmt.Sprintf("MITRE ATT&CK %s: %s", tech.ID, tech.Name)
				if len(tech.DataSources) > 0 {
					maxDS := len(tech.DataSources)
					if maxDS > 3 {
						maxDS = 3
					}
					note = fmt.Sprintf("%s (Data Sources: %s)", note, strings.Join(tech.DataSources[:maxDS], ", "))
				}
				if !containsString(r.Detections, note) {
					r.Detections = append(r.Detections, note)
				}
			}
		}
		srcKey := normalizeSourceCategory(r.Source)
		sourceCounts[srcKey]++
		rules = append(rules, r)
	}

	bundle := Bundle{
		Version:      "2.0",
		CompiledAt:   time.Now().UTC().Format(time.RFC3339),
		RuleCount:    len(rules),
		SourceCounts: sourceCounts,
		Techniques:   techniques,
		Rules:        rules,
	}

	if err := os.MkdirAll(filepath.Dir(outPath), 0o750); err != nil {
		return 0, fmt.Errorf("create output dir: %w", err)
	}

	encoded, err := json.Marshal(bundle)
	if err != nil {
		return 0, fmt.Errorf("marshal bundle: %w", err)
	}
	encoded = append(encoded, '\n')

	tmpPath := outPath + ".tmp"
	if err := os.WriteFile(tmpPath, encoded, 0o600); err != nil {
		return 0, fmt.Errorf("write temp bundle: %w", err)
	}
	if err := os.Rename(tmpPath, outPath); err != nil {
		_ = os.Remove(tmpPath)
		return 0, fmt.Errorf("commit bundle: %w", err)
	}

	return len(rules), nil
}

func routeAndParseYAML(slashedPath, baseName string, data []byte) ([]Rule, error) {
	text := string(data)
	lowerPath := strings.ToLower(slashedPath)

	switch {
	case strings.Contains(lowerPath, "/lolbas/") || (hasTopLevelKey(text, "Commands") && hasTopLevelKey(text, "Name")):
		return parseLOLBASYAML(data, "lolbas:"+baseName)
	case strings.Contains(lowerPath, "/hijacklibs/") || (hasTopLevelKey(text, "VulnerableExecutables") && hasTopLevelKey(text, "Name")):
		return parseHijackLibsYAML(data, "hijacklibs:"+baseName)
	case hasTopLevelKey(text, "attack_technique") && hasTopLevelKey(text, "atomic_tests"):
		return parseAtomicRedTeamYAML(data, "atomic-red-team:"+baseName)
	case hasTopLevelKey(text, "rules"):
		return parseToolProfileYAML(data, "tool-profile:"+baseName)
	case hasTopLevelKey(text, "detection") && hasTopLevelKey(text, "title"):
		return parseSigmaYAML(data, "sigma:"+baseName)
	default:
		return nil, nil
	}
}

func normalizeSourceCategory(src string) string {
	if idx := strings.IndexByte(src, ':'); idx > 0 {
		return src[:idx]
	}
	if src == "" {
		return "unknown"
	}
	return src
}

func addCompiledRule(dst map[string]Rule, r Rule) {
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
	r.Patterns = dedupeStrings(r.Patterns)
	r.MatchAll = dedupeStrings(r.MatchAll)
	r.Aliases = dedupeStrings(r.Aliases)
	r.MitreIDs = dedupeStrings(r.MitreIDs)
	r.Tags = dedupeStrings(r.Tags)
	r.Telemetry = dedupeStrings(r.Telemetry)
	srcCat := normalizeSourceCategory(r.Source)
	if srcCat != "builtin" && srcCat != "tool-profile" {
		sanitized, ok := sanitizeExternalRule(r)
		if !ok {
			return
		}
		r = sanitized
	}
	dst[r.ID] = r
}

func parseMITRESTIXFile(path string) (map[string]MitreTechnique, bool) {
	f, err := os.Open(path)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	return parseMITRESTIXStream(bufio.NewReaderSize(f, 64*1024))
}

// parseMITRESTIXStream streams a MITRE ATT&CK STIX JSON bundle using json.Decoder
// so large files (55MB+) are parsed with minimal memory overhead.
func parseMITRESTIXStream(r io.Reader) (map[string]MitreTechnique, bool) {
	dec := json.NewDecoder(r)

	tok, err := dec.Token()
	if err != nil {
		return nil, false
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return nil, false
	}

	isBundle := false
	out := make(map[string]MitreTechnique)

	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, false
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, false
		}

		switch key {
		case "type":
			var typ string
			if err := dec.Decode(&typ); err != nil {
				return nil, false
			}
			if typ == "bundle" {
				isBundle = true
			}
		case "objects":
			arrTok, err := dec.Token()
			if err != nil {
				return nil, false
			}
			if arrDelim, ok := arrTok.(json.Delim); !ok || arrDelim != '[' {
				return nil, false
			}
			for dec.More() {
				var obj stixObject
				if err := dec.Decode(&obj); err != nil {
					return nil, false
				}
				if obj.Type != "attack-pattern" || obj.Revoked || obj.Deprecated {
					continue
				}
				var extID string
				for _, ref := range obj.ExternalReferences {
					if ref.SourceName == "mitre-attack" && ref.ExternalID != "" {
						extID = strings.ToUpper(ref.ExternalID)
						break
					}
				}
				if extID == "" {
					continue
				}
				var tactics []string
				for _, kc := range obj.KillChainPhases {
					if kc.PhaseName != "" {
						tactics = append(tactics, kc.PhaseName)
					}
				}
				out[extID] = MitreTechnique{
					ID:          extID,
					Name:        obj.Name,
					Tactics:     dedupeStrings(tactics),
					DataSources: dedupeStrings(obj.DataSources),
				}
			}
			// Consume closing ']'
			if _, err := dec.Token(); err != nil {
				return nil, false
			}
		default:
			var discard json.RawMessage
			if err := dec.Decode(&discard); err != nil {
				return nil, false
			}
		}
	}

	if !isBundle || len(out) == 0 {
		return nil, false
	}
	return out, true
}

func containsString(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}
