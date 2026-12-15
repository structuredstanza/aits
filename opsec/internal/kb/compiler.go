package kb

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type stixBundle struct {
	Type    string       `json:"type"`
	Objects []stixObject `json:"objects"`
}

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

// CompileBundle compiles offline OPSEC knowledge sources in sourcesDir (MITRE ATT&CK STIX JSON,
// SigmaHQ-format YAML rules, and AITS Tool OPSEC YAML profiles) into a single compact offline
// JSON bundle at outPath. Returns the number of compiled rules.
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
		if d.IsDir() {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(path))
		switch ext {
		case ".json":
			data, err := os.ReadFile(path)
			if err != nil {
				return fmt.Errorf("read %s: %w", path, err)
			}
			// First try MITRE ATT&CK STIX bundle.
			if stixTechs, ok := parseMITRESTIX(data); ok {
				for id, t := range stixTechs {
					techniques[id] = t
				}
				return nil
			}
			// Otherwise try standard JSON rules/bundle.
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
		case ".yml", ".yaml":
			rules, err := loadYAMLFile(path)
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

	// Sort rules deterministically and enrich with MITRE STIX metadata.
	ids := make([]string, 0, len(rulesByID))
	for id := range rulesByID {
		ids = append(ids, id)
	}
	sort.Strings(ids)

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
		rules = append(rules, r)
	}

	bundle := Bundle{
		Version:    "1.0",
		CompiledAt: time.Now().UTC().Format(time.RFC3339),
		RuleCount:  len(rules),
		Techniques: techniques,
		Rules:      rules,
	}

	if err := os.MkdirAll(filepath.Dir(outPath), 0o750); err != nil {
		return 0, fmt.Errorf("create output dir: %w", err)
	}

	encoded, err := json.MarshalIndent(bundle, "", "  ")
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
	dst[r.ID] = r
}

func parseMITRESTIX(data []byte) (map[string]MitreTechnique, bool) {
	var b stixBundle
	if err := json.Unmarshal(data, &b); err != nil {
		return nil, false
	}
	if b.Type != "bundle" || len(b.Objects) == 0 {
		return nil, false
	}

	out := make(map[string]MitreTechnique)
	for _, obj := range b.Objects {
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
	if len(out) == 0 {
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
