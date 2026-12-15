package workflow

import (
	"fmt"
	"strconv"
	"strings"
)

// ParseYAML parses a declarative AITS workflow definition using only the Go standard library.
func ParseYAML(data []byte) (Workflow, error) {
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")

	var wf Workflow
	var section string // "", "variables", "steps"
	var curVar *VarSpec
	var curStep *Step

	flushVar := func() {
		if curVar != nil {
			wf.Variables = append(wf.Variables, *curVar)
			curVar = nil
		}
	}
	flushStep := func() {
		if curStep != nil {
			wf.Steps = append(wf.Steps, *curStep)
			curStep = nil
		}
	}

	for i := 0; i < len(lines); i++ {
		raw := lines[i]
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || trimmed == "---" || trimmed == "..." {
			continue
		}

		indent := countIndent(raw)

		if indent == 0 {
			flushVar()
			flushStep()

			key, val, ok := splitKeyVal(trimmed)
			if !ok {
				return Workflow{}, fmt.Errorf("workflow yaml line %d: expected key: value, got %q", i+1, trimmed)
			}

			switch key {
			case "name":
				s, nextIdx, err := parseScalarValue(val, indent, lines, i)
				if err != nil {
					return Workflow{}, fmt.Errorf("workflow yaml line %d: %w", i+1, err)
				}
				wf.Name = s
				i = nextIdx
				section = ""
			case "description":
				s, nextIdx, err := parseScalarValue(val, indent, lines, i)
				if err != nil {
					return Workflow{}, fmt.Errorf("workflow yaml line %d: %w", i+1, err)
				}
				wf.Description = s
				i = nextIdx
				section = ""
			case "variables":
				if val != "" && val != "[]" {
					return Workflow{}, fmt.Errorf("workflow yaml line %d: variables must be a sequence", i+1)
				}
				section = "variables"
			case "steps":
				if val != "" && val != "[]" {
					return Workflow{}, fmt.Errorf("workflow yaml line %d: steps must be a sequence", i+1)
				}
				section = "steps"
			default:
				return Workflow{}, fmt.Errorf("workflow yaml line %d: unknown top-level key %q", i+1, key)
			}
			continue
		}

		if section == "" {
			return Workflow{}, fmt.Errorf("workflow yaml line %d: unexpected indentation outside variables/steps", i+1)
		}

		isItemStart := strings.HasPrefix(trimmed, "- ") || trimmed == "-"
		entryLine := trimmed
		if isItemStart {
			if section == "variables" {
				flushVar()
				curVar = &VarSpec{}
			} else {
				flushStep()
				curStep = &Step{}
			}
			entryLine = strings.TrimSpace(strings.TrimPrefix(trimmed, "-"))
			if entryLine == "" {
				continue
			}
		}

		key, val, ok := splitKeyVal(entryLine)
		if !ok {
			return Workflow{}, fmt.Errorf("workflow yaml line %d: expected key: value, got %q", i+1, entryLine)
		}

		s, nextIdx, err := parseScalarValue(val, indent, lines, i)
		if err != nil {
			return Workflow{}, fmt.Errorf("workflow yaml line %d: %w", i+1, err)
		}
		i = nextIdx

		switch section {
		case "variables":
			if curVar == nil {
				return Workflow{}, fmt.Errorf("workflow yaml line %d: variable field %q before list item '-'", i+1, key)
			}
			if err := setVarField(curVar, key, s); err != nil {
				return Workflow{}, fmt.Errorf("workflow yaml line %d: %w", i+1, err)
			}
		case "steps":
			if curStep == nil {
				return Workflow{}, fmt.Errorf("workflow yaml line %d: step field %q before list item '-'", i+1, key)
			}
			if err := setStepField(curStep, key, s); err != nil {
				return Workflow{}, fmt.Errorf("workflow yaml line %d: %w", i+1, err)
			}
		}
	}

	flushVar()
	flushStep()

	if err := validateWorkflow(wf); err != nil {
		return Workflow{}, err
	}
	return wf, nil
}

func setVarField(v *VarSpec, key, val string) error {
	switch key {
	case "name":
		v.Name = val
	case "description":
		v.Description = val
	case "default":
		v.Default = val
	case "required":
		b, err := strconv.ParseBool(strings.ToLower(val))
		if err != nil {
			return fmt.Errorf("invalid boolean for required: %q", val)
		}
		v.Required = b
	case "allow_shell_meta":
		b, err := strconv.ParseBool(strings.ToLower(val))
		if err != nil {
			return fmt.Errorf("invalid boolean for allow_shell_meta: %q", val)
		}
		v.AllowShellMeta = b
	default:
		return fmt.Errorf("unknown variable field %q", key)
	}
	return nil
}

func setStepField(s *Step, key, val string) error {
	switch key {
	case "name":
		s.Name = val
	case "command":
		s.Command = val
	case "parser":
		s.Parser = val
	case "save_artifact":
		s.SaveArtifact = val
	case "parallel":
		b, err := strconv.ParseBool(strings.ToLower(val))
		if err != nil {
			return fmt.Errorf("invalid boolean for parallel: %q", val)
		}
		s.Parallel = b
	case "continue_on_error":
		b, err := strconv.ParseBool(strings.ToLower(val))
		if err != nil {
			return fmt.Errorf("invalid boolean for continue_on_error: %q", val)
		}
		s.ContinueOnError = b
	case "timeout_sec":
		n, err := strconv.Atoi(val)
		if err != nil || n < 0 {
			return fmt.Errorf("invalid timeout_sec: %q", val)
		}
		s.TimeoutSec = n
	default:
		return fmt.Errorf("unknown step field %q", key)
	}
	return nil
}

func validateWorkflow(wf Workflow) error {
	if strings.TrimSpace(wf.Name) == "" {
		return fmt.Errorf("workflow missing required field 'name'")
	}
	if len(wf.Steps) == 0 {
		return fmt.Errorf("workflow %q must define at least one step", wf.Name)
	}
	seenVars := make(map[string]bool)
	for idx, v := range wf.Variables {
		if strings.TrimSpace(v.Name) == "" {
			return fmt.Errorf("workflow %q variable[%d] missing 'name'", wf.Name, idx)
		}
		if seenVars[v.Name] {
			return fmt.Errorf("workflow %q has duplicate variable %q", wf.Name, v.Name)
		}
		seenVars[v.Name] = true
	}
	for idx, st := range wf.Steps {
		if strings.TrimSpace(st.Name) == "" {
			return fmt.Errorf("workflow %q step[%d] missing 'name'", wf.Name, idx)
		}
		if strings.TrimSpace(st.Command) == "" {
			return fmt.Errorf("workflow %q step %q missing 'command'", wf.Name, st.Name)
		}
	}
	return nil
}

func countIndent(line string) int {
	n := 0
	for i := 0; i < len(line); i++ {
		if line[i] == ' ' {
			n++
		} else if line[i] == '\t' {
			n += 2
		} else {
			break
		}
	}
	return n
}

func splitKeyVal(line string) (string, string, bool) {
	idx := strings.IndexByte(line, ':')
	if idx <= 0 {
		return "", "", false
	}
	key := strings.TrimSpace(line[:idx])
	val := strings.TrimSpace(line[idx+1:])
	return key, val, true
}

func parseScalarValue(val string, parentIndent int, lines []string, curIdx int) (string, int, error) {
	if val == "|" || val == "|-" || val == ">" || val == ">-" {
		folded := strings.HasPrefix(val, ">")
		stripTrailing := strings.HasSuffix(val, "-")
		var block []string
		blockIndent := -1
		j := curIdx + 1
		for ; j < len(lines); j++ {
			l := lines[j]
			if strings.TrimSpace(l) == "" {
				block = append(block, "")
				continue
			}
			ind := countIndent(l)
			if ind <= parentIndent {
				break
			}
			if blockIndent == -1 {
				blockIndent = ind
			}
			if len(l) >= blockIndent {
				block = append(block, l[blockIndent:])
			} else {
				block = append(block, strings.TrimSpace(l))
			}
		}
		// Trim trailing empty lines.
		for len(block) > 0 && block[len(block)-1] == "" {
			block = block[:len(block)-1]
		}
		var out string
		if folded {
			out = strings.Join(block, " ")
		} else {
			out = strings.Join(block, "\n")
		}
		if !stripTrailing && len(block) > 0 {
			// Keep clean without extra trailing newline for commands.
		}
		return out, j - 1, nil
	}

	s, err := unquoteYAML(val)
	return s, curIdx, err
}

func unquoteYAML(val string) (string, error) {
	if val == "" {
		return "", nil
	}
	if val[0] == '"' {
		// Double-quoted string: parse up to matching unescaped quote.
		var b strings.Builder
		escaped := false
		for i := 1; i < len(val); i++ {
			ch := val[i]
			if escaped {
				switch ch {
				case 'n':
					b.WriteByte('\n')
				case 't':
					b.WriteByte('\t')
				case 'r':
					b.WriteByte('\r')
				case '"':
					b.WriteByte('"')
				case '\\':
					b.WriteByte('\\')
				default:
					b.WriteByte('\\')
					b.WriteByte(ch)
				}
				escaped = false
				continue
			}
			if ch == '\\' {
				escaped = true
				continue
			}
			if ch == '"' {
				return b.String(), nil
			}
			b.WriteByte(ch)
		}
		return "", fmt.Errorf("unterminated double-quoted string: %q", val)
	}
	if val[0] == '\'' {
		// Single-quoted string: '' represents literal '.
		var b strings.Builder
		for i := 1; i < len(val); i++ {
			if val[i] == '\'' {
				if i+1 < len(val) && val[i+1] == '\'' {
					b.WriteByte('\'')
					i++
					continue
				}
				return b.String(), nil
			}
			b.WriteByte(val[i])
		}
		return "", fmt.Errorf("unterminated single-quoted string: %q", val)
	}

	// Unquoted scalar: strip inline comments starting with " #".
	if idx := strings.Index(val, " #"); idx >= 0 {
		val = strings.TrimSpace(val[:idx])
	}
	return val, nil
}
