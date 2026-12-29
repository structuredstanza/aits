package kb

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// DefaultContainerToolManifestPath is the build-time container tool manifest location.
const DefaultContainerToolManifestPath = "/etc/aits/tool-manifest.json"

// ToolManifest describes the locked Haul 4 build-time container tool manifest schema.
type ToolManifest struct {
	SchemaVersion int            `json:"schema_version"`
	Image         string         `json:"image"`
	Base          string         `json:"base,omitempty"`
	GeneratedAt   string         `json:"generated_at,omitempty"`
	Tools         []ManifestTool `json:"tools"`
}

// ManifestTool describes a single binary/package installed during container build.
type ManifestTool struct {
	Name       string `json:"name"`
	Source     string `json:"source,omitempty"`
	Package    string `json:"package,omitempty"`
	BinaryPath string `json:"binary_path,omitempty"`
	Category   string `json:"category,omitempty"`
	NoiseScore int    `json:"noise_score,omitempty"`
}

// ParseToolManifest parses and validates a Haul 4 tool manifest JSON document.
func ParseToolManifest(data []byte) (*ToolManifest, error) {
	if len(strings.TrimSpace(string(data))) == 0 {
		return nil, errors.New("empty tool manifest")
	}
	var m ToolManifest
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("parse tool manifest: %w", err)
	}
	if m.SchemaVersion < 1 {
		return nil, fmt.Errorf("invalid tool manifest: schema_version %d must be >= 1", m.SchemaVersion)
	}
	if m.Tools == nil || (len(m.Tools) == 0 && m.SchemaVersion != 1) {
		return nil, errors.New("invalid tool manifest: tools array is required")
	}
	return &m, nil
}

// LoadToolManifestFile reads and parses a Haul 4 tool manifest JSON file.
func LoadToolManifestFile(path string) (*ToolManifest, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseToolManifest(data)
}

func normalizeManifestTool(t ManifestTool) string {
	raw := strings.TrimSpace(t.Name)
	if raw == "" {
		raw = strings.TrimSpace(t.BinaryPath)
	}
	if raw == "" || strings.ContainsAny(raw, " \t\r\n") {
		return ""
	}
	base := tokenBasename(strings.ToLower(raw))
	norm := stripBinaryExt(base)
	if len(norm) < 2 || strings.ContainsAny(norm, " \t\r\n") {
		return ""
	}
	return norm
}

func manifestToolToRule(m *ToolManifest, t ManifestTool, normName string) Rule {
	image := strings.TrimSpace(m.Image)
	if image == "" {
		image = "unknown"
	}
	imageSlug := slugify(image)
	if imageSlug == "" {
		imageSlug = "unknown"
	}

	score := t.NoiseScore
	if score <= 0 {
		score = 55
	} else if score < 10 {
		score = 10
	} else if score > 95 {
		score = 95
	}

	src := strings.TrimSpace(t.Source)
	if src == "" {
		src = "custom"
	}

	return Rule{
		ID:                  "manifest:" + imageSlug + ":" + normName,
		Name:                "Custom Image Tool: " + normName,
		Tool:                normName,
		CommandPositionOnly: true,
		Severity:            noiseScoreToSeverity(score),
		NoiseScore:          score,
		Detections:          []string{fmt.Sprintf("Custom image tool (%s) from %s: %s", src, image, normName)},
		SaferAlternatives:   []string{"Verify scope and authorization before invoking custom container tooling"},
		Tags: dedupeStrings([]string{
			"manifest",
			strings.ToLower(strings.TrimSpace(t.Source)),
			strings.ToLower(strings.TrimSpace(t.Category)),
		}),
		Source: "tool-manifest:" + image,
	}
}

// ManifestToolRules converts valid, non-benign manifest entries into command-position-scoped KB Rules.
func ManifestToolRules(m *ToolManifest) []Rule {
	if m == nil || len(m.Tools) == 0 {
		return nil
	}
	rules := make([]Rule, 0, len(m.Tools))
	seen := make(map[string]bool, len(m.Tools))
	for _, t := range m.Tools {
		normName := normalizeManifestTool(t)
		if normName == "" || seen[normName] || IsUbiquitousBenignCommand(normName) {
			continue
		}
		seen[normName] = true
		rules = append(rules, manifestToolToRule(m, t, normName))
	}
	return rules
}

// MergeToolManifest synthesizes rules for novel custom container tools in m without
// overwriting existing curated/Sigma/taxonomy rules or polluting ubiquitous benign commands.
func (idx *Index) MergeToolManifest(m *ToolManifest) int {
	if idx == nil || m == nil {
		return 0
	}
	added := 0
	for _, t := range m.Tools {
		normName := normalizeManifestTool(t)
		if normName == "" || IsUbiquitousBenignCommand(normName) {
			continue
		}
		if len(idx.byTool[normName]) > 0 {
			continue
		}
		idx.upsertRule(manifestToolToRule(m, t, normName))
		added++
	}
	return added
}

// MergeToolManifestFile loads a tool manifest file and merges novel tools into idx.
func (idx *Index) MergeToolManifestFile(path string) (int, error) {
	m, err := LoadToolManifestFile(path)
	if err != nil {
		return 0, err
	}
	return idx.MergeToolManifest(m), nil
}

// MergeToolManifestDir merges every *.json tool manifest in dir in sorted order.
// Returns (0, nil) if dir does not exist.
func (idx *Index) MergeToolManifestDir(dir string) (int, error) {
	if idx == nil || strings.TrimSpace(dir) == "" {
		return 0, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, err
	}
	var files []string
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		if strings.EqualFold(filepath.Ext(entry.Name()), ".json") {
			files = append(files, filepath.Join(dir, entry.Name()))
		}
	}
	sort.Strings(files)

	total := 0
	for _, f := range files {
		n, err := idx.MergeToolManifestFile(f)
		if err != nil {
			return total, fmt.Errorf("merge tool manifest %s: %w", f, err)
		}
		total += n
	}
	return total, nil
}
