package trigger

import (
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
)

// DefaultTimeoutMS is the default and maximum allowed trigger timeout (1500ms)
// so triggers never hang an interactive operator shell.
const DefaultTimeoutMS = 1500

// CommandAction represents a bounded read-only diagnostic command to execute on match.
type CommandAction struct {
	Name    string `json:"name"`
	Command string `json:"command"`
}

// Rule defines a declarative Trigger-Action rule loaded from a YAML profile.
type Rule struct {
	Name          string          `json:"name"`
	Description   string          `json:"description,omitempty"`
	CommandRegex  string          `json:"command_regex,omitempty"`
	Binaries      []string        `json:"binaries,omitempty"`
	ExitCodes     []int           `json:"exit_codes,omitempty"`
	TimeoutMS     int             `json:"timeout_ms,omitempty"`
	SnapshotFiles []string        `json:"snapshot_files,omitempty"`
	EnvDump       bool            `json:"env_dump,omitempty"`
	RunCommands   []CommandAction `json:"run_command,omitempty"`

	compiledRegex *regexp.Regexp
}

// EffectiveTimeoutMS returns the clamped timeout in milliseconds (1..DefaultTimeoutMS).
func (r *Rule) EffectiveTimeoutMS() int {
	if r.TimeoutMS <= 0 || r.TimeoutMS > DefaultTimeoutMS {
		return DefaultTimeoutMS
	}
	return r.TimeoutMS
}

// LoadRules reads and parses a Trigger-Action YAML profile from disk.
func LoadRules(path string) ([]Rule, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read trigger profile %s: %w", path, err)
	}
	return ParseYAML(data)
}

// ParseYAML parses a stdlib-only subset of YAML describing Trigger-Action rules.
func ParseYAML(data []byte) ([]Rule, error) {
	rawLines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")

	type yamlLine struct {
		num    int
		indent int
		text   string
	}

	var lines []yamlLine
	for i, raw := range rawLines {
		cleaned := stripComment(raw)
		trimmed := strings.TrimSpace(cleaned)
		if trimmed == "" || trimmed == "---" || trimmed == "..." {
			continue
		}
		indent := countIndent(raw)
		lines = append(lines, yamlLine{
			num:    i + 1,
			indent: indent,
			text:   trimmed,
		})
	}

	var rules []Rule
	inRules := false
	rulesIndent := -1
	ruleItemIndent := -1
	var cur *Rule

	// Track active list context inside a rule.
	listField := ""
	listIndent := -1
	var curCmd *CommandAction

	flushCmd := func() {
		if cur != nil && curCmd != nil {
			if curCmd.Name == "" {
				curCmd.Name = sanitizeCommandName(curCmd.Command)
			}
			cur.RunCommands = append(cur.RunCommands, *curCmd)
			curCmd = nil
		}
	}

	flushRule := func() {
		flushCmd()
		if cur != nil {
			rules = append(rules, *cur)
			cur = nil
		}
	}

	applyField := func(lineNum int, key, val string) error {
		switch key {
		case "name":
			cur.Name = unquoteYAML(val)
		case "description":
			cur.Description = unquoteYAML(val)
		case "command_regex":
			cur.CommandRegex = unquoteYAML(val)
		case "binaries":
			if val == "" {
				listField = "binaries"
			} else {
				items, err := parseInlineList(val)
				if err != nil {
					return fmt.Errorf("line %d: invalid binaries list: %w", lineNum, err)
				}
				cur.Binaries = append(cur.Binaries, items...)
			}
		case "exit_codes":
			if val == "" {
				listField = "exit_codes"
			} else {
				items, err := parseInlineList(val)
				if err != nil {
					return fmt.Errorf("line %d: invalid exit_codes list: %w", lineNum, err)
				}
				for _, item := range items {
					n, err := strconv.Atoi(item)
					if err != nil {
						return fmt.Errorf("line %d: invalid exit code %q: %w", lineNum, item, err)
					}
					cur.ExitCodes = append(cur.ExitCodes, n)
				}
			}
		case "timeout_ms":
			n, err := strconv.Atoi(unquoteYAML(val))
			if err != nil {
				return fmt.Errorf("line %d: invalid timeout_ms %q: %w", lineNum, val, err)
			}
			cur.TimeoutMS = n
		case "snapshot_files":
			if val == "" {
				listField = "snapshot_files"
			} else {
				items, err := parseInlineList(val)
				if err != nil {
					return fmt.Errorf("line %d: invalid snapshot_files list: %w", lineNum, err)
				}
				cur.SnapshotFiles = append(cur.SnapshotFiles, items...)
			}
		case "env_dump":
			b, err := strconv.ParseBool(strings.ToLower(unquoteYAML(val)))
			if err != nil {
				return fmt.Errorf("line %d: invalid env_dump %q: %w", lineNum, val, err)
			}
			cur.EnvDump = b
		case "run_command", "run_commands":
			if val == "" {
				listField = "run_command"
			} else if strings.HasPrefix(val, "[") {
				items, err := parseInlineList(val)
				if err != nil {
					return fmt.Errorf("line %d: invalid run_command list: %w", lineNum, err)
				}
				for _, cmd := range items {
					cur.RunCommands = append(cur.RunCommands, CommandAction{
						Name:    sanitizeCommandName(cmd),
						Command: cmd,
					})
				}
			} else {
				cmd := unquoteYAML(val)
				cur.RunCommands = append(cur.RunCommands, CommandAction{
					Name:    sanitizeCommandName(cmd),
					Command: cmd,
				})
			}
		case "actions":
			// Nested actions: block is accepted transparently; child keys are handled at deeper indent.
		default:
			return fmt.Errorf("line %d: unknown rule key %q", lineNum, key)
		}
		return nil
	}

	for _, ln := range lines {
		// Check top-level keys when not yet in rules or when indent returns to top-level.
		if !inRules || ln.indent < rulesIndent || (ln.indent == rulesIndent && !strings.HasPrefix(ln.text, "-")) {
			if inRules {
				flushRule()
				inRules = false
				listField = ""
				listIndent = -1
			}
			key, val, ok := splitKeyVal(ln.text)
			if !ok {
				return nil, fmt.Errorf("line %d: expected key: value, got %q", ln.num, ln.text)
			}
			if key == "rules" {
				inRules = true
				rulesIndent = ln.indent
				ruleItemIndent = -1
				if val == "[]" {
					inRules = false
				}
			}
			// Ignore other top-level metadata keys (e.g., version, description).
			continue
		}

		// Inside rules:
		if strings.HasPrefix(ln.text, "- ") || ln.text == "-" {
			if ruleItemIndent == -1 {
				ruleItemIndent = ln.indent
			}
			if ln.indent == ruleItemIndent {
				// Start of a new rule.
				flushRule()
				listField = ""
				listIndent = -1
				cur = &Rule{}
				rest := strings.TrimSpace(strings.TrimPrefix(ln.text, "-"))
				if rest != "" {
					k, v, ok := splitKeyVal(rest)
					if !ok {
						return nil, fmt.Errorf("line %d: expected key: value in rule item, got %q", ln.num, rest)
					}
					if err := applyField(ln.num, k, v); err != nil {
						return nil, err
					}
					if listField != "" {
						listIndent = ln.indent
					}
				}
				continue
			}

			// Nested list item inside current rule.
			if cur == nil || listField == "" {
				return nil, fmt.Errorf("line %d: unexpected list item %q", ln.num, ln.text)
			}
			itemText := strings.TrimSpace(strings.TrimPrefix(ln.text, "-"))
			switch listField {
			case "binaries":
				cur.Binaries = append(cur.Binaries, unquoteYAML(itemText))
			case "exit_codes":
				n, err := strconv.Atoi(unquoteYAML(itemText))
				if err != nil {
					return nil, fmt.Errorf("line %d: invalid exit code %q: %w", ln.num, itemText, err)
				}
				cur.ExitCodes = append(cur.ExitCodes, n)
			case "snapshot_files":
				cur.SnapshotFiles = append(cur.SnapshotFiles, unquoteYAML(itemText))
			case "run_command":
				flushCmd()
				if k, v, ok := splitKeyVal(itemText); ok && (k == "name" || k == "command") {
					curCmd = &CommandAction{}
					if k == "name" {
						curCmd.Name = unquoteYAML(v)
					} else {
						curCmd.Command = unquoteYAML(v)
					}
				} else {
					cmd := unquoteYAML(itemText)
					cur.RunCommands = append(cur.RunCommands, CommandAction{
						Name:    sanitizeCommandName(cmd),
						Command: cmd,
					})
				}
			}
			continue
		}

		// Non-list line inside a rule.
		if cur == nil {
			return nil, fmt.Errorf("line %d: unexpected content outside rule item: %q", ln.num, ln.text)
		}

		// Check if this is a continuation property of a CommandAction map item (e.g., command: ... after - name: ...).
		if listField == "run_command" && curCmd != nil && ln.indent > listIndent {
			k, v, ok := splitKeyVal(ln.text)
			if ok && (k == "name" || k == "command") {
				if k == "name" {
					curCmd.Name = unquoteYAML(v)
				} else {
					curCmd.Command = unquoteYAML(v)
				}
				continue
			}
		}

		// Otherwise, close any active list and parse a rule field.
		flushCmd()
		listField = ""
		listIndent = -1

		k, v, ok := splitKeyVal(ln.text)
		if !ok {
			return nil, fmt.Errorf("line %d: expected key: value, got %q", ln.num, ln.text)
		}
		if err := applyField(ln.num, k, v); err != nil {
			return nil, err
		}
		if listField != "" {
			listIndent = ln.indent
		}
	}

	flushRule()

	if err := ValidateRules(rules); err != nil {
		return nil, err
	}
	return rules, nil
}

// ValidateRules validates parsed rules and compiles their regular expressions.
func ValidateRules(rules []Rule) error {
	if len(rules) == 0 {
		return fmt.Errorf("trigger profile contains no rules")
	}
	seen := make(map[string]bool, len(rules))
	for i := range rules {
		r := &rules[i]
		if strings.TrimSpace(r.Name) == "" {
			return fmt.Errorf("rule #%d: missing required field 'name'", i+1)
		}
		if seen[r.Name] {
			return fmt.Errorf("duplicate rule name %q", r.Name)
		}
		seen[r.Name] = true

		if r.CommandRegex == "" && len(r.Binaries) == 0 {
			return fmt.Errorf("rule %q: must define at least one of 'command_regex' or 'binaries'", r.Name)
		}
		if r.CommandRegex != "" {
			re, err := regexp.Compile(r.CommandRegex)
			if err != nil {
				return fmt.Errorf("rule %q: invalid command_regex %q: %w", r.Name, r.CommandRegex, err)
			}
			r.compiledRegex = re
		}
		if r.TimeoutMS < 0 {
			return fmt.Errorf("rule %q: timeout_ms must be non-negative", r.Name)
		}
		if len(r.SnapshotFiles) == 0 && !r.EnvDump && len(r.RunCommands) == 0 {
			return fmt.Errorf("rule %q: must define at least one action (snapshot_files, env_dump, or run_command)", r.Name)
		}
		for j, cmd := range r.RunCommands {
			if strings.TrimSpace(cmd.Command) == "" {
				return fmt.Errorf("rule %q: run_command[%d] has empty command", r.Name, j)
			}
		}
	}
	return nil
}

func countIndent(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] == ' ' {
			n++
		} else if s[i] == '\t' {
			n += 2
		} else {
			break
		}
	}
	return n
}

func stripComment(s string) string {
	inSingle := false
	inDouble := false
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if inDouble && c == '\\' {
			escaped = true
			continue
		}
		if c == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if c == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if c == '#' && !inSingle && !inDouble {
			if i == 0 || s[i-1] == ' ' || s[i-1] == '\t' {
				return s[:i]
			}
		}
	}
	return s
}

func splitKeyVal(s string) (string, string, bool) {
	inSingle := false
	inDouble := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\'' && !inDouble {
			inSingle = !inSingle
		} else if c == '"' && !inSingle {
			inDouble = !inDouble
		} else if c == ':' && !inSingle && !inDouble {
			if i+1 == len(s) || s[i+1] == ' ' || s[i+1] == '\t' {
				key := strings.TrimSpace(s[:i])
				val := strings.TrimSpace(s[i+1:])
				return key, val, key != ""
			}
		}
	}
	return "", "", false
}

func unquoteYAML(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 {
		if s[0] == '"' && s[len(s)-1] == '"' {
			if u, err := strconv.Unquote(s); err == nil {
				return u
			}
			return s[1 : len(s)-1]
		}
		if s[0] == '\'' && s[len(s)-1] == '\'' {
			return strings.ReplaceAll(s[1:len(s)-1], "''", "'")
		}
	}
	return s
}

func parseInlineList(s string) ([]string, error) {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, "[") || !strings.HasSuffix(s, "]") {
		return []string{unquoteYAML(s)}, nil
	}
	inner := strings.TrimSpace(s[1 : len(s)-1])
	if inner == "" {
		return nil, nil
	}
	var items []string
	var cur strings.Builder
	inSingle := false
	inDouble := false
	escaped := false
	for i := 0; i < len(inner); i++ {
		c := inner[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			continue
		}
		if inDouble && c == '\\' {
			cur.WriteByte(c)
			escaped = true
			continue
		}
		if c == '\'' && !inDouble {
			inSingle = !inSingle
			cur.WriteByte(c)
			continue
		}
		if c == '"' && !inSingle {
			inDouble = !inDouble
			cur.WriteByte(c)
			continue
		}
		if c == ',' && !inSingle && !inDouble {
			items = append(items, unquoteYAML(cur.String()))
			cur.Reset()
			continue
		}
		cur.WriteByte(c)
	}
	if cur.Len() > 0 {
		items = append(items, unquoteYAML(cur.String()))
	}
	return items, nil
}

func sanitizeCommandName(cmd string) string {
	var b strings.Builder
	lastUnderscore := false
	for _, r := range strings.ToLower(strings.TrimSpace(cmd)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			lastUnderscore = false
		} else if !lastUnderscore && b.Len() > 0 {
			b.WriteByte('_')
			lastUnderscore = true
		}
		if b.Len() >= 32 {
			break
		}
	}
	out := strings.TrimRight(b.String(), "_")
	if out == "" {
		return "cmd"
	}
	return out
}
