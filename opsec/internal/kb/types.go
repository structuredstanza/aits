package kb

import "regexp"

// Canonical telemetry source identifiers.
const (
	TelemetryWindowsSysmon = "windows_sysmon"
	TelemetryLinuxAuditd   = "linux_auditd"
	TelemetryMacOSES       = "macos_es"
	TelemetryNetwork       = "network"
)

// Match represents a single OPSEC knowledge base match against a command or search query.
type Match struct {
	ID                string   `json:"id"`
	Name              string   `json:"name"`
	Tool              string   `json:"tool"`
	Severity          string   `json:"severity"`
	NoiseScore        int      `json:"noise_score"`
	MitreIDs          []string `json:"mitre_ids,omitempty"`
	Detections        []string `json:"detections,omitempty"`
	SaferAlternatives []string `json:"safer_alternatives,omitempty"`
	Telemetry         []string `json:"telemetry,omitempty"`
	CoverageStatus    string   `json:"coverage_status,omitempty"`
}

// Rule is the internal representation of an OPSEC detection/noise profile.
type Rule struct {
	ID                  string   `json:"id" yaml:"id"`
	Name                string   `json:"name" yaml:"name"`
	Tool                string   `json:"tool" yaml:"tool"`
	Aliases             []string `json:"aliases,omitempty" yaml:"aliases"`
	ToolPrefixes        []string `json:"tool_prefixes,omitempty" yaml:"tool_prefixes"`
	CommandPositionOnly bool     `json:"command_position_only,omitempty" yaml:"command_position_only"`
	Severity            string   `json:"severity" yaml:"severity"`
	NoiseScore          int      `json:"noise_score" yaml:"noise_score"`
	Patterns            []string `json:"patterns,omitempty" yaml:"patterns"`
	MatchAll            []string `json:"match_all,omitempty" yaml:"match_all"`
	ExcludePatterns     []string `json:"exclude_patterns,omitempty" yaml:"exclude_patterns"`
	MitreIDs            []string `json:"mitre_ids,omitempty" yaml:"mitre_ids"`
	Detections          []string `json:"detections,omitempty" yaml:"detections"`
	SaferAlternatives   []string `json:"safer_alternatives,omitempty" yaml:"safer_alternatives"`
	Tags                []string `json:"tags,omitempty" yaml:"tags"`
	Telemetry           []string `json:"telemetry,omitempty" yaml:"telemetry"`
	Source              string   `json:"source,omitempty" yaml:"source"`
}

// MitreTechnique holds compact metadata extracted from MITRE ATT&CK STIX JSON.
type MitreTechnique struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Tactics     []string `json:"tactics,omitempty"`
	DataSources []string `json:"data_sources,omitempty"`
}

// Bundle is the compiled offline OPSEC knowledge base JSON format.
type Bundle struct {
	Version      string                    `json:"version"`
	CompiledAt   string                    `json:"compiled_at"`
	RuleCount    int                       `json:"rule_count"`
	SourceCounts map[string]int            `json:"source_counts,omitempty"`
	Techniques   map[string]MitreTechnique `json:"techniques,omitempty"`
	Rules        []Rule                    `json:"rules"`
}

type compiledPattern struct {
	raw           string
	lower         string
	isFlag        bool
	caseSensitive bool
	shortFlags    []string
	mask          uint64
	re            *regexp.Regexp
}

type compiledRule struct {
	rule            Rule
	toolTokens      []string
	toolPrefixes    []string
	cmdPosOnly      bool
	patterns        []compiledPattern
	matchAll        []compiledPattern
	excludePatterns []compiledPattern
	searchBlob      string
}

// Index holds compiled OPSEC rules for sub-millisecond command analysis and search.
type Index struct {
	rules      []compiledRule
	byID       map[string]int
	byTool     map[string][]int
	byPrefix   map[string][]int
	dotTools   []string
	unscoped   []int
	techniques map[string]MitreTechnique
}

func severityToNoiseScore(sev string) int {
	switch sev {
	case "critical":
		return 95
	case "high":
		return 80
	case "medium":
		return 55
	case "low":
		return 30
	case "informational", "info":
		return 15
	default:
		return 50
	}
}

func noiseScoreToSeverity(score int) string {
	switch {
	case score >= 85:
		return "critical"
	case score >= 65:
		return "high"
	case score >= 40:
		return "medium"
	default:
		return "low"
	}
}

func cloneStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

func (r Rule) toMatch() Match {
	return Match{
		ID:                r.ID,
		Name:              r.Name,
		Tool:              r.Tool,
		Severity:          r.Severity,
		NoiseScore:        r.NoiseScore,
		MitreIDs:          cloneStrings(r.MitreIDs),
		Detections:        cloneStrings(r.Detections),
		SaferAlternatives: cloneStrings(r.SaferAlternatives),
		Telemetry:         cloneStrings(r.Telemetry),
		CoverageStatus:    "matched",
	}
}
