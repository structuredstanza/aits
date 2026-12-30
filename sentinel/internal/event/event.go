package event

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"
)

// RedactedPlaceholder is the replacement string for redacted secret values.
const RedactedPlaceholder = "[REDACTED]"

// DefaultRedactPatterns are the default case-insensitive substrings matched against
// environment variable names when redaction is enabled.
var DefaultRedactPatterns = []string{
	"PASSWORD",
	"PASS",
	"NT_HASH",
	"HASH",
	"TOKEN",
	"SECRET",
	"API_KEY",
	"PRIVATE_KEY",
}

// Event represents a single structured NDJSON audit record emitted by aits-trace.
type Event struct {
	EventID           string            `json:"event_id"`
	TimestampStart    string            `json:"timestamp_start"`
	TimestampEnd      string            `json:"timestamp_end"`
	DurationMS        int64             `json:"duration_ms"`
	ContainerName     string            `json:"container_name"`
	ImageTag          string            `json:"image_tag"`
	OperatorHostUser  string            `json:"operator_host_user"`
	ShellType         string            `json:"shell_type"`
	SessionID         string            `json:"session_id"`
	PID               int               `json:"pid"`
	CWD               string            `json:"cwd"`
	RawCommand        string            `json:"raw_command"`
	ResolvedCommand   string            `json:"resolved_command"`
	ReferencedEnvVars map[string]string `json:"referenced_env_vars,omitempty"`
	ExitCode          int               `json:"exit_code"`
	ArtifactID        string            `json:"artifact_id,omitempty"`
	OpsecDecisionID   string            `json:"opsec_decision_id,omitempty"`
	OpsecNoiseScore   int               `json:"opsec_noise_score,omitempty"`
	OpsecContextHash  string            `json:"opsec_context_hash,omitempty"`
	AgentID           string            `json:"agent_id,omitempty"`
	PrevEventHash     string            `json:"prev_event_hash,omitempty"`
	EventHash         string            `json:"event_hash,omitempty"`
}

// NewUUID generates a RFC 4122 version 4 UUID using crypto/rand.
func NewUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate uuid: %w", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // variant 10
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

// FormatTimestamp formats a Unix nanosecond timestamp as ISO-8601 UTC (RFC3339Nano).
func FormatTimestamp(ns int64) string {
	return time.Unix(0, ns).UTC().Format(time.RFC3339Nano)
}

// ComputeHash returns the hex-encoded SHA-256 hash of an Event with EventHash cleared.
// Go's encoding/json marshals map keys in sorted order, making this deterministic.
func ComputeHash(ev *Event) (string, error) {
	cp := *ev
	cp.EventHash = ""
	raw, err := json.Marshal(&cp)
	if err != nil {
		return "", fmt.Errorf("marshal event for hash: %w", err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// envRefPattern matches $VAR and ${VAR...} references in shell commands.
var envRefPattern = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)(?:[^}]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)`)

// ShouldRedact reports whether an environment variable name matches any default or custom redaction pattern.
func ShouldRedact(name string, patterns []string) bool {
	upper := strings.ToUpper(name)
	for _, list := range [][]string{DefaultRedactPatterns, patterns} {
		for _, p := range list {
			if p != "" && strings.Contains(upper, strings.ToUpper(p)) {
				return true
			}
		}
	}
	return false
}

// ExtractReferencedEnvVars parses $VAR and ${VAR} references in rawCommand,
// resolves their values from the current process environment, and applies
// redaction when redact is true.
func ExtractReferencedEnvVars(rawCommand string, redact bool, patterns []string) map[string]string {
	return ExtractReferencedEnvVarsWithLookup(rawCommand, redact, patterns, os.LookupEnv)
}

// ExtractReferencedEnvVarsWithLookup is like ExtractReferencedEnvVars but uses
// the provided lookup function for deterministic testing.
func ExtractReferencedEnvVarsWithLookup(rawCommand string, redact bool, patterns []string, lookup func(string) (string, bool)) map[string]string {
	matches := envRefPattern.FindAllStringSubmatch(rawCommand, -1)
	if len(matches) == 0 {
		return nil
	}
	result := make(map[string]string)
	for _, m := range matches {
		name := m[1]
		if name == "" {
			name = m[2]
		}
		if name == "" {
			continue
		}
		if _, seen := result[name]; seen {
			continue
		}
		val, ok := lookup(name)
		if !ok {
			continue
		}
		if redact && ShouldRedact(name, patterns) {
			result[name] = RedactedPlaceholder
		} else {
			result[name] = val
		}
	}
	if len(result) == 0 {
		return nil
	}
	return result
}

// RedactEnvMap returns a copy of env with sensitive keys replaced by RedactedPlaceholder
// when redact is true.
func RedactEnvMap(env map[string]string, redact bool, patterns []string) map[string]string {
	out := make(map[string]string, len(env))
	for k, v := range env {
		if redact && ShouldRedact(k, patterns) {
			out[k] = RedactedPlaceholder
		} else {
			out[k] = v
		}
	}
	return out
}

type cmdRedactRule struct {
	re          *regexp.Regexp
	replacement string
}

var commandRedactRules = func() []cmdRedactRule {
	specs := []struct {
		pattern     string
		replacement string
	}{
		{`-----BEGIN [A-Z0-9 ]+ PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]+ PRIVATE KEY-----`, "[REDACTED:PRIVATE_KEY]"},
		{`\bA(?:KIA|SIA|IDA|ROA)[0-9A-Z]{16}\b`, "[REDACTED:AWS_ACCESS_KEY]"},
		{`\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{20,})\b`, "[REDACTED:GITHUB_TOKEN]"},
		{`\bAIza[0-9A-Za-z_-]{35}\b`, "[REDACTED:GCP_API_KEY]"},
		{`\bsk-(?:ant|or|proj)-[A-Za-z0-9_-]{16,}\b`, "[REDACTED:API_KEY]"},
		{`\bsk-[A-Za-z0-9_-]{20,}\b`, "[REDACTED:API_KEY]"},
		{`\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`, "[REDACTED:JWT]"},
		{`\b[a-fA-F0-9]{32}:[a-fA-F0-9]{32}\b`, "[REDACTED:NTLM_HASH]"},
		{`(:)[a-fA-F0-9]{32}\b`, "${1}" + RedactedPlaceholder},
		{`(?i)((?:^|\s)(?:export\s+)?[A-Za-z0-9_]*(?:PASS(?:WORD|WD)?|TOKEN|SECRET|KEY|HASH)[A-Za-z0-9_]*=)(?:'[^']*'|"[^"]*"|[^$\s'"][^\s'"]*)`, "${1}" + RedactedPlaceholder},
		{`(?i)((?:^|\s)--(?:password|passwd|pass)(?:=|\s+))(?:'[^']*'|"[^"]*"|[^$\s'"-][^\s'"]*)`, "${1}" + RedactedPlaceholder},
		{`((?:^|\s)-p(?:=|\s+))(?:'[^']*'|"[^"]*"|[^$\s'"-][^\s'"]*)`, "${1}" + RedactedPlaceholder},
		{`((?:^|\s)(?:--(?:proxy-)?user(?:=|\s+)|-u(?:=|\s+))'[^:\s']*:)(?:[^$'][^']*)'`, "${1}" + RedactedPlaceholder + "'"},
		{`((?:^|\s)(?:--(?:proxy-)?user(?:=|\s+)|-u(?:=|\s+))"[^:\s"]*:)(?:[^$"][^"]*)"`, "${1}" + RedactedPlaceholder + `"`},
		{`((?:^|\s)(?:--(?:proxy-)?user(?:=|\s+)|-u(?:=|\s+))[^:\s'"]*:)(?:'[^']*'|"[^"]*"|[^$\s'"]+)`, "${1}" + RedactedPlaceholder},
		{`(?i)(authorization\s*:\s*(?:bearer|basic|token)\s+)[^\s'"]+`, "${1}" + RedactedPlaceholder},
		{`((?:^|[\s'"/]|://)[^:\s/@'"]+:)(?:[^$\s/@'"][^\s/@'"]*)@`, "${1}" + RedactedPlaceholder + "@"},
		{`((?:^|\s|['"])[A-Za-z0-9._-]+[/\\][A-Za-z0-9._-]+:)(?:'[^']*'|"[^"]*"|[^$\s'"@][^\s'"@]*)`, "${1}" + RedactedPlaceholder},
	}
	rules := make([]cmdRedactRule, 0, len(specs))
	for _, s := range specs {
		rules = append(rules, cmdRedactRule{
			re:          regexp.MustCompile(s.pattern),
			replacement: s.replacement,
		})
	}
	return rules
}()

// RedactCommand scrubs inline credentials, tokens, hashes, and secret exports from a command string.
func RedactCommand(cmd string) string {
	if cmd == "" {
		return cmd
	}
	out := cmd
	for _, rule := range commandRedactRules {
		out = rule.re.ReplaceAllString(out, rule.replacement)
	}
	return out
}
