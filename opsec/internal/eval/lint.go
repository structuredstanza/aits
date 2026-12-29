package eval

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/aits/opsec/internal/kb"
	"github.com/aits/opsec/internal/roe"
)

// LintFinding represents a single static OPSEC/safety finding in a script or workflow.
type LintFinding struct {
	File              string   `json:"file"`
	Line              int      `json:"line"`
	Command           string   `json:"command"`
	RuleID            string   `json:"rule_id"`
	RuleName          string   `json:"rule_name"`
	Level             string   `json:"level"` // error, warning, note
	NoiseScore        int      `json:"noise_score"`
	MitreIDs          []string `json:"mitre_ids,omitempty"`
	Message           string   `json:"message"`
	SaferAlternatives []string `json:"safer_alternatives,omitempty"`
}

// LintReport aggregates findings across one or more linted files.
type LintReport struct {
	Files    []string      `json:"files"`
	Findings []LintFinding `json:"findings"`
}

// SARIF v2.1.0 types (zero external dependencies).
const sarifSchema210 = "https://json.schemastore.org/sarif-2.1.0.json"

type SARIFLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []SARIFRun `json:"runs"`
}

type SARIFRun struct {
	Tool    SARIFTool     `json:"tool"`
	Results []SARIFResult `json:"results"`
}

type SARIFTool struct {
	Driver SARIFDriver `json:"driver"`
}

type SARIFDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri,omitempty"`
	Rules          []SARIFRule `json:"rules"`
}

type SARIFRule struct {
	ID                   string            `json:"id"`
	Name                 string            `json:"name,omitempty"`
	ShortDescription     SARIFMessage      `json:"shortDescription"`
	DefaultConfiguration *SARIFRuleConfig  `json:"defaultConfiguration,omitempty"`
	Properties           map[string]any    `json:"properties,omitempty"`
}

type SARIFRuleConfig struct {
	Level string `json:"level"`
}

type SARIFResult struct {
	RuleID    string          `json:"ruleId"`
	Level     string          `json:"level"`
	Message   SARIFMessage    `json:"message"`
	Locations []SARIFLocation `json:"locations"`
}

type SARIFMessage struct {
	Text string `json:"text"`
}

type SARIFLocation struct {
	PhysicalLocation SARIFPhysicalLocation `json:"physicalLocation"`
}

type SARIFPhysicalLocation struct {
	ArtifactLocation SARIFArtifactLocation `json:"artifactLocation"`
	Region           SARIFRegion           `json:"region"`
}

type SARIFArtifactLocation struct {
	URI string `json:"uri"`
}

type SARIFRegion struct {
	StartLine int           `json:"startLine"`
	Snippet   *SARIFSnippet `json:"snippet,omitempty"`
}

type SARIFSnippet struct {
	Text string `json:"text"`
}

type extractedCommand struct {
	line int
	cmd  string
}

// LintFiles statically analyzes shell scripts (.sh, .bash, .zsh) and aits-mcp YAML
// workflows (.yml, .yaml) against hard safety floor, optional RoE scope, and OPSEC KB rules.
func LintFiles(paths []string, r *roe.RoE, idx *kb.Index) (LintReport, error) {
	if idx == nil {
		idx = kb.DefaultIndex()
	}
	report := LintReport{
		Files:    append([]string(nil), paths...),
		Findings: []LintFinding{},
	}

	for _, p := range paths {
		data, err := os.ReadFile(p)
		if err != nil {
			return report, fmt.Errorf("read %s: %w", p, err)
		}
		cmds, err := extractCommandsForLint(p, string(data))
		if err != nil {
			return report, fmt.Errorf("parse %s: %w", p, err)
		}
		for _, c := range cmds {
			// 1. Hard safety floor check
			if ruleName, blocked := checkHardSafetyFloor(c.cmd); blocked {
				report.Findings = append(report.Findings, LintFinding{
					File:       p,
					Line:       c.line,
					Command:    c.cmd,
					RuleID:     "AITS-SAFETY-" + strings.ToUpper(ruleName),
					RuleName:   "Hard Safety Floor: " + ruleName,
					Level:      "error",
					NoiseScore: 100,
					Message:    fmt.Sprintf("hard safety floor violation (%s): command is permanently prohibited", ruleName),
				})
			}

			// 2. Optional RoE scope check
			if r != nil {
				if ok, reason := checkScope(r, c.cmd, nil); !ok {
					report.Findings = append(report.Findings, LintFinding{
						File:       p,
						Line:       c.line,
						Command:    c.cmd,
						RuleID:     "AITS-ROE-SCOPE",
						RuleName:   "RoE Scope Violation",
						Level:      "error",
						NoiseScore: 100,
						Message:    fmt.Sprintf("scope violation: %s", reason),
					})
				}
			}

			// 3. OPSEC KB matches
			matches := idx.AnalyzeCommand(c.cmd)
			for _, m := range matches {
				lvl := noiseToSARIFLevel(m.NoiseScore, r)
				msg := fmt.Sprintf("[%s] %s (noise=%d)", m.ID, m.Name, m.NoiseScore)
				if len(m.Detections) > 0 {
					msg += "; detections: " + strings.Join(m.Detections, ", ")
				}
				if len(m.SaferAlternatives) > 0 {
					msg += "; safer: " + strings.Join(m.SaferAlternatives, "; ")
				}
				report.Findings = append(report.Findings, LintFinding{
					File:              p,
					Line:              c.line,
					Command:           c.cmd,
					RuleID:            m.ID,
					RuleName:          m.Name,
					Level:             lvl,
					NoiseScore:        m.NoiseScore,
					MitreIDs:          append([]string(nil), m.MitreIDs...),
					Message:           msg,
					SaferAlternatives: append([]string(nil), m.SaferAlternatives...),
				})
			}
		}
	}
	return report, nil
}

func noiseToSARIFLevel(noise int, r *roe.RoE) string {
	threshold := roe.PostureStealth.MaxNoiseScore()
	if r != nil {
		threshold = r.Posture.MaxNoiseScore()
	}
	switch {
	case noise >= 80:
		return "error"
	case noise > threshold:
		return "warning"
	default:
		return "note"
	}
}

func extractCommandsForLint(path, content string) ([]extractedCommand, error) {
	ext := strings.ToLower(filepath.Ext(path))
	switch ext {
	case ".yml", ".yaml":
		return extractYAMLCommands(content), nil
	default:
		return extractShellCommands(content)
	}
}

type lineContinuation struct {
	buf   strings.Builder
	start int
}

func (lc *lineContinuation) feed(lineNum int, trimmed string) (extractedCommand, bool) {
	if lc.buf.Len() == 0 {
		lc.start = lineNum
	}
	if strings.HasSuffix(trimmed, `\`) {
		part := strings.TrimSpace(strings.TrimSuffix(trimmed, `\`))
		if lc.buf.Len() > 0 && part != "" {
			lc.buf.WriteByte(' ')
		}
		lc.buf.WriteString(part)
		return extractedCommand{}, false
	}
	if lc.buf.Len() > 0 {
		if trimmed != "" {
			lc.buf.WriteByte(' ')
			lc.buf.WriteString(trimmed)
		}
		cmd := extractedCommand{line: lc.start, cmd: lc.buf.String()}
		lc.buf.Reset()
		lc.start = 0
		return cmd, true
	}
	return extractedCommand{line: lineNum, cmd: trimmed}, true
}

func (lc *lineContinuation) flush() (extractedCommand, bool) {
	if lc.buf.Len() == 0 {
		return extractedCommand{}, false
	}
	cmd := extractedCommand{line: lc.start, cmd: lc.buf.String()}
	lc.buf.Reset()
	lc.start = 0
	return cmd, true
}

func extractShellCommands(content string) ([]extractedCommand, error) {
	var out []extractedCommand
	scanner := bufio.NewScanner(strings.NewReader(content))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	lineNum := 0
	var lc lineContinuation

	for scanner.Scan() {
		lineNum++
		trimmed := strings.TrimSpace(scanner.Text())
		if lc.buf.Len() == 0 && (trimmed == "" || strings.HasPrefix(trimmed, "#")) {
			continue
		}
		if cmd, ok := lc.feed(lineNum, trimmed); ok {
			out = append(out, cmd)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if cmd, ok := lc.flush(); ok {
		out = append(out, cmd)
	}
	return out, nil
}

func extractYAMLCommands(content string) []extractedCommand {
	var out []extractedCommand
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")

	inBlock := false
	blockIndent := -1
	var lc lineContinuation

	for i, raw := range lines {
		lineNum := i + 1
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}

		indent := countLeadingSpaces(raw)
		if inBlock {
			if indent > blockIndent {
				if cmd, ok := lc.feed(lineNum, trimmed); ok {
					out = append(out, cmd)
				}
				continue
			}
			if cmd, ok := lc.flush(); ok {
				out = append(out, cmd)
			}
			inBlock = false
			blockIndent = -1
		}

		work := trimmed
		if strings.HasPrefix(work, "- ") {
			work = strings.TrimSpace(strings.TrimPrefix(work, "- "))
		}

		var rest string
		switch {
		case strings.HasPrefix(work, "command:"):
			rest = strings.TrimSpace(strings.TrimPrefix(work, "command:"))
		case strings.HasPrefix(work, "run:"):
			rest = strings.TrimSpace(strings.TrimPrefix(work, "run:"))
		default:
			continue
		}

		if isYAMLBlockScalarHeader(rest) {
			inBlock = true
			blockIndent = indent
			continue
		}

		cmd := unquoteYAMLLine(rest)
		if cmd != "" {
			out = append(out, extractedCommand{line: lineNum, cmd: cmd})
		}
	}
	if cmd, ok := lc.flush(); ok {
		out = append(out, cmd)
	}
	return out
}

func isYAMLBlockScalarHeader(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" || (s[0] != '|' && s[0] != '>') {
		return false
	}
	rest := s[1:]
	sawChomp := false
	sawIndent := false
	for i := 0; i < len(rest); i++ {
		ch := rest[i]
		switch {
		case (ch == '+' || ch == '-') && !sawChomp:
			sawChomp = true
		case ch >= '1' && ch <= '9' && !sawIndent:
			sawIndent = true
		default:
			return false
		}
	}
	return true
}

func countLeadingSpaces(s string) int {
	n := 0
	for _, ch := range s {
		if ch == ' ' {
			n++
		} else if ch == '\t' {
			n += 2
		} else {
			break
		}
	}
	return n
}

func unquoteYAMLLine(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 {
		if (s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'') {
			return s[1 : len(s)-1]
		}
	}
	return s
}

// ToSARIF converts a LintReport into a valid SARIF v2.1.0 document.
func (r LintReport) ToSARIF(toolVersion string) SARIFLog {
	if strings.TrimSpace(toolVersion) == "" {
		toolVersion = "0.1.0"
	}
	ruleIndex := make(map[string]int)
	rules := []SARIFRule{}
	results := make([]SARIFResult, 0, len(r.Findings))

	for _, f := range r.Findings {
		if _, exists := ruleIndex[f.RuleID]; !exists {
			ruleIndex[f.RuleID] = len(rules)
			props := map[string]any{
				"noise_score": f.NoiseScore,
			}
			if len(f.MitreIDs) > 0 {
				props["mitre_ids"] = f.MitreIDs
			}
			rules = append(rules, SARIFRule{
				ID:               f.RuleID,
				Name:             f.RuleName,
				ShortDescription: SARIFMessage{Text: f.RuleName},
				DefaultConfiguration: &SARIFRuleConfig{
					Level: f.Level,
				},
				Properties: props,
			})
		}

		results = append(results, SARIFResult{
			RuleID:  f.RuleID,
			Level:   f.Level,
			Message: SARIFMessage{Text: f.Message},
			Locations: []SARIFLocation{
				{
					PhysicalLocation: SARIFPhysicalLocation{
						ArtifactLocation: SARIFArtifactLocation{URI: f.File},
						Region: SARIFRegion{
							StartLine: f.Line,
							Snippet:   &SARIFSnippet{Text: f.Command},
						},
					},
				},
			},
		})
	}

	return SARIFLog{
		Schema:  sarifSchema210,
		Version: "2.1.0",
		Runs: []SARIFRun{
			{
				Tool: SARIFTool{
					Driver: SARIFDriver{
						Name:           "aits-oracle",
						Version:        toolVersion,
						InformationURI: "https://github.com/aits/opsec",
						Rules:          rules,
					},
				},
				Results: results,
			},
		},
	}
}

// WriteLintReport formats and writes a LintReport as sarif, json, or text.
func WriteLintReport(w io.Writer, report LintReport, format, toolVersion string) error {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "", "sarif":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(report.ToSARIF(toolVersion))
	case "json":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(report)
	case "text":
		if len(report.Findings) == 0 {
			_, err := fmt.Fprintln(w, "no OPSEC or safety findings")
			return err
		}
		for _, f := range report.Findings {
			if _, err := fmt.Fprintf(w, "%s:%d: [%s] (%s) %s\n", f.File, f.Line, strings.ToUpper(f.Level), f.RuleID, f.Message); err != nil {
				return err
			}
		}
		return nil
	default:
		return fmt.Errorf("unsupported lint format %q (expected sarif, json, or text)", format)
	}
}
