package guard

import (
	"fmt"
	"regexp"
)

// Redactor scrubs common secrets, credentials, and PII from tool output before returning to LLMs.
type Redactor struct {
	enabled bool
	rules   []redactRule
}

type redactRule struct {
	re          *regexp.Regexp
	replacement string
}

var defaultRedactRules = []struct {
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
	{`(?i)\b(password|passwd|secret|api_key|apikey|access_token|auth_token)\s*([:=])\s*['"]?([^\s'"` + "`" + `]{6,})['"]?`, "$1$2[REDACTED]"},
	{`(?i)((?:^|\s)--(?:password|passwd|pass)(?:=|\s+))(?:'[^']*'|"[^"]*"|[^\s'"]+)`, "${1}[REDACTED]"},
	{`((?:^|\s)-p(?:=|\s+))(?:'[^']*'|"[^"]*"|[^$\s'"-][^\s'"]*)`, "${1}[REDACTED]"},
	{`((?:^|\s)(?:--(?:proxy-)?user(?:=|\s+)|-u(?:=|\s+))'[^:\s']*:)(?:[^$'][^']*)'`, "${1}[REDACTED]'"},
	{`((?:^|\s)(?:--(?:proxy-)?user(?:=|\s+)|-u(?:=|\s+))"[^:\s"]*:)(?:[^$"][^"]*)"`, "${1}[REDACTED]\""},
	{`((?:^|\s)(?:--(?:proxy-)?user(?:=|\s+)|-u(?:=|\s+))[^:\s'"]*:)(?:'[^']*'|"[^"]*"|[^$\s'"]+)`, "${1}[REDACTED]"},
	{`(?i)(authorization\s*:\s*(?:bearer|basic|token)\s+)[^\s'"]+`, "${1}[REDACTED]"},
	{`((?:^|[\s'"/]|://)[^:\s/@'"]+:)(?:[^$\s/@'"][^\s/@'"]*)@`, "${1}[REDACTED]@"},
}

var compiledDefaultRedactor *Redactor

func init() {
	compiledDefaultRedactor, _ = NewRedactor(true, nil)
}

// RedactDefault always applies the built-in credential redaction rules (e.g. for audit logs).
func RedactDefault(s string) string {
	return compiledDefaultRedactor.Redact(s)
}

// NewRedactor creates a Redactor. When enabled is false, Redact is a no-op.
func NewRedactor(enabled bool, extraPatterns []string) (*Redactor, error) {
	r := &Redactor{enabled: enabled}
	if !enabled {
		return r, nil
	}
	for _, dr := range defaultRedactRules {
		re, err := regexp.Compile(dr.pattern)
		if err != nil {
			return nil, fmt.Errorf("compile default redaction rule: %w", err)
		}
		r.rules = append(r.rules, redactRule{re: re, replacement: dr.replacement})
	}
	for _, pat := range extraPatterns {
		if pat == "" {
			continue
		}
		re, err := regexp.Compile(pat)
		if err != nil {
			return nil, fmt.Errorf("invalid redaction regex %q: %w", pat, err)
		}
		r.rules = append(r.rules, redactRule{re: re, replacement: "[REDACTED]"})
	}
	return r, nil
}

// Enabled reports whether redaction is active.
func (r *Redactor) Enabled() bool {
	return r != nil && r.enabled
}

// Redact replaces sensitive patterns in s if redaction is enabled.
func (r *Redactor) Redact(s string) string {
	if !r.Enabled() || s == "" {
		return s
	}
	out := s
	for _, rule := range r.rules {
		out = rule.re.ReplaceAllString(out, rule.replacement)
	}
	return out
}
