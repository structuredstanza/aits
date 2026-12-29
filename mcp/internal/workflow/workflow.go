package workflow

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/aits/mcp/internal/guard"
	"github.com/aits/mcp/internal/parser"
)

const (
	defaultStepTimeout    = 300 * time.Second
	defaultSummaryMaxSize = 16384
)

// StepExecutor runs a single rendered command inside the target sandboxed container.
type StepExecutor func(ctx context.Context, command string, timeout time.Duration) (stdout, stderr string, exitCode int, err error)

// VarSpec declares an input variable accepted by a workflow.
type VarSpec struct {
	Name           string `json:"name"`
	Description    string `json:"description,omitempty"`
	Required       bool   `json:"required,omitempty"`
	Default        string `json:"default,omitempty"`
	AllowShellMeta bool   `json:"allow_shell_meta,omitempty"`
}

// Step defines a single command execution unit in a workflow.
type Step struct {
	Name            string `json:"name"`
	Command         string `json:"command"`
	Parallel        bool   `json:"parallel,omitempty"`
	ContinueOnError bool   `json:"continue_on_error,omitempty"`
	TimeoutSec      int    `json:"timeout_sec,omitempty"`
	Parser          string `json:"parser,omitempty"`
	SaveArtifact    string `json:"save_artifact,omitempty"`
}

// Workflow represents a declarative multi-step pentesting playbook.
type Workflow struct {
	Name        string    `json:"name"`
	Description string    `json:"description,omitempty"`
	Variables   []VarSpec `json:"variables,omitempty"`
	Steps       []Step    `json:"steps"`
}

// StepResult captures the outcome of a single executed workflow step.
type StepResult struct {
	Name       string          `json:"name"`
	Command    string          `json:"command"`
	ExitCode   int             `json:"exit_code"`
	DurationMs int64           `json:"duration_ms"`
	Stdout     string          `json:"stdout,omitempty"`
	Stderr     string          `json:"stderr,omitempty"`
	Summary    *parser.Summary `json:"summary,omitempty"`
	Artifact   string          `json:"artifact,omitempty"`
	Error      string          `json:"error,omitempty"`
	Skipped    bool            `json:"skipped,omitempty"`
}

// RunResult captures the full outcome of executing a workflow.
type RunResult struct {
	Workflow   string       `json:"workflow"`
	Success    bool         `json:"success"`
	DurationMs int64        `json:"duration_ms"`
	Steps      []StepResult `json:"steps"`
	Error      string       `json:"error,omitempty"`
}

// LoadDir loads and parses all .yml and .yaml workflow files in dir, sorted by filename.
func LoadDir(dir string) ([]Workflow, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read workflow directory %q: %w", dir, err)
	}

	var files []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		ext := strings.ToLower(filepath.Ext(e.Name()))
		if ext == ".yml" || ext == ".yaml" {
			files = append(files, e.Name())
		}
	}
	sort.Strings(files)

	workflows := make([]Workflow, 0, len(files))
	for _, name := range files {
		full := filepath.Join(dir, name)
		data, err := os.ReadFile(full)
		if err != nil {
			return nil, fmt.Errorf("read workflow %q: %w", full, err)
		}
		wf, err := ParseYAML(data)
		if err != nil {
			return nil, fmt.Errorf("parse workflow %q: %w", full, err)
		}
		workflows = append(workflows, wf)
	}
	return workflows, nil
}

var (
	placeholderRegex = regexp.MustCompile(`\{\{\s*([a-zA-Z0-9_]+)\s*\}\}`)
	shellMetaChars   = ";|&$`(){}<>\n\r\\'\"*?[#~\x00"
)

func resolveVariables(wf Workflow, provided map[string]string) (map[string]string, map[string]bool, error) {
	resolved := make(map[string]string, len(wf.Variables)+len(provided))
	allowMeta := make(map[string]bool, len(wf.Variables))

	for _, spec := range wf.Variables {
		allowMeta[spec.Name] = spec.AllowShellMeta
		val, ok := provided[spec.Name]
		if !ok || val == "" {
			val = spec.Default
		}
		if spec.Required && strings.TrimSpace(val) == "" {
			return nil, nil, fmt.Errorf("missing required variable %q for workflow %q", spec.Name, wf.Name)
		}
		if val != "" {
			if err := validateVarValue(spec.Name, val, spec.AllowShellMeta); err != nil {
				return nil, nil, err
			}
			if spec.Name == "out_dir" {
				cleanDir, err := guard.ValidateWorkspacePath(val)
				if err != nil {
					return nil, nil, fmt.Errorf("variable %q must stay under %s: %w", spec.Name, guard.WorkspaceRoot, err)
				}
				val = cleanDir
			}
			resolved[spec.Name] = val
		} else {
			resolved[spec.Name] = ""
		}
	}

	// Include any extra caller-provided vars (strictly validated).
	for k, v := range provided {
		if _, exists := resolved[k]; exists {
			continue
		}
		if err := validateVarValue(k, v, allowMeta[k]); err != nil {
			return nil, nil, err
		}
		if k == "out_dir" && v != "" {
			cleanDir, err := guard.ValidateWorkspacePath(v)
			if err != nil {
				return nil, nil, fmt.Errorf("variable %q must stay under %s: %w", k, guard.WorkspaceRoot, err)
			}
			v = cleanDir
		}
		resolved[k] = v
	}

	return resolved, allowMeta, nil
}

func validateVarValue(name, val string, allowShellMeta bool) error {
	if strings.ContainsRune(val, '\x00') {
		return fmt.Errorf("variable %q contains NUL byte", name)
	}
	if allowShellMeta {
		return nil
	}
	if strings.HasPrefix(val, "-") {
		return fmt.Errorf("variable %q must not start with '-' (CLI flag injection)", name)
	}
	for _, r := range val {
		if unicode.IsSpace(r) {
			return fmt.Errorf("variable %q contains disallowed whitespace %q", name, r)
		}
	}
	if idx := strings.IndexAny(val, shellMetaChars); idx >= 0 {
		return fmt.Errorf("variable %q contains disallowed shell metacharacter %q", name, val[idx])
	}
	return nil
}

func isInsideSingleQuotes(tmpl string, pos int) bool {
	inSingle := false
	inDouble := false
	escaped := false
	for i := 0; i < pos && i < len(tmpl); i++ {
		ch := tmpl[i]
		if inSingle {
			if ch == '\'' {
				inSingle = false
			}
			continue
		}
		if escaped {
			escaped = false
			continue
		}
		if ch == '\\' {
			escaped = true
			continue
		}
		if inDouble {
			if ch == '"' {
				inDouble = false
			}
			continue
		}
		if ch == '\'' {
			inSingle = true
		} else if ch == '"' {
			inDouble = true
		}
	}
	return inSingle
}

func renderTemplate(tmpl string, vars map[string]string, allowMeta map[string]bool) (string, error) {
	matches := placeholderRegex.FindAllStringSubmatchIndex(tmpl, -1)
	if len(matches) == 0 {
		return tmpl, nil
	}
	var (
		b       strings.Builder
		missing []string
		last    int
	)
	for _, m := range matches {
		b.WriteString(tmpl[last:m[0]])
		key := tmpl[m[2]:m[3]]
		val, ok := vars[key]
		if !ok {
			missing = append(missing, key)
			b.WriteString(tmpl[m[0]:m[1]])
		} else {
			if allowMeta[key] && isInsideSingleQuotes(tmpl, m[0]) {
				val = strings.ReplaceAll(val, "'", `'\''`)
			}
			b.WriteString(val)
		}
		last = m[1]
	}
	b.WriteString(tmpl[last:])
	if len(missing) > 0 {
		return "", fmt.Errorf("unresolved template variable(s): %s", strings.Join(missing, ", "))
	}
	return b.String(), nil
}

// Run executes wf using execFn, handling variable substitution, sequential/parallel step blocks,
// continue_on_error semantics, per-step timing, and token-aware output summarization.
func Run(ctx context.Context, wf Workflow, vars map[string]string, execFn StepExecutor) (*RunResult, error) {
	if execFn == nil {
		return nil, fmt.Errorf("step executor is nil")
	}
	if err := validateWorkflow(wf); err != nil {
		return nil, err
	}

	resolvedVars, allowMeta, err := resolveVariables(wf, vars)
	if err != nil {
		return nil, err
	}

	// Pre-render all commands and artifact paths so template errors fail fast before executing anything.
	renderedCmds := make([]string, len(wf.Steps))
	renderedArtifacts := make([]string, len(wf.Steps))
	for i, st := range wf.Steps {
		cmd, err := renderTemplate(st.Command, resolvedVars, allowMeta)
		if err != nil {
			return nil, fmt.Errorf("step %q command: %w", st.Name, err)
		}
		renderedCmds[i] = cmd
		if st.SaveArtifact != "" {
			art, err := renderTemplate(st.SaveArtifact, resolvedVars, allowMeta)
			if err != nil {
				return nil, fmt.Errorf("step %q save_artifact: %w", st.Name, err)
			}
			cleanArt, err := guard.ValidateWorkspacePath(art)
			if err != nil {
				return nil, fmt.Errorf("step %q save_artifact must stay under %s: %w", st.Name, guard.WorkspaceRoot, err)
			}
			renderedArtifacts[i] = cleanArt
		}
	}

	startAll := time.Now()
	result := &RunResult{
		Workflow: wf.Name,
		Success:  true,
		Steps:    make([]StepResult, 0, len(wf.Steps)),
	}

	i := 0
	for i < len(wf.Steps) {
		if err := ctx.Err(); err != nil {
			result.Success = false
			result.Error = err.Error()
			result.DurationMs = time.Since(startAll).Milliseconds()
			return result, err
		}

		// Group consecutive parallel steps into a concurrent batch.
		if wf.Steps[i].Parallel {
			batchEnd := i
			for batchEnd < len(wf.Steps) && wf.Steps[batchEnd].Parallel {
				batchEnd++
			}

			batchSize := batchEnd - i
			batchResults := make([]StepResult, batchSize)
			batchErrs := make([]error, batchSize)

			var wg sync.WaitGroup
			for offset := 0; offset < batchSize; offset++ {
				idx := i + offset
				wg.Add(1)
				go func(pos, stepIdx int) {
					defer wg.Done()
					sr, stepErr := executeStep(ctx, wf.Steps[stepIdx], renderedCmds[stepIdx], renderedArtifacts[stepIdx], execFn)
					batchResults[pos] = sr
					batchErrs[pos] = stepErr
				}(offset, idx)
			}
			wg.Wait()

			var fatalErr error
			for offset := 0; offset < batchSize; offset++ {
				result.Steps = append(result.Steps, batchResults[offset])
				if batchErrs[offset] != nil && !wf.Steps[i+offset].ContinueOnError && fatalErr == nil {
					fatalErr = batchErrs[offset]
				}
			}

			if fatalErr != nil {
				result.Success = false
				result.Error = fatalErr.Error()
				result.DurationMs = time.Since(startAll).Milliseconds()
				return result, fatalErr
			}

			i = batchEnd
			continue
		}

		// Sequential step.
		sr, stepErr := executeStep(ctx, wf.Steps[i], renderedCmds[i], renderedArtifacts[i], execFn)
		result.Steps = append(result.Steps, sr)
		if stepErr != nil && !wf.Steps[i].ContinueOnError {
			result.Success = false
			result.Error = stepErr.Error()
			result.DurationMs = time.Since(startAll).Milliseconds()
			return result, stepErr
		}
		i++
	}

	result.DurationMs = time.Since(startAll).Milliseconds()
	return result, nil
}

func executeStep(ctx context.Context, st Step, command string, artifact string, execFn StepExecutor) (StepResult, error) {
	timeout := defaultStepTimeout
	if st.TimeoutSec > 0 {
		timeout = time.Duration(st.TimeoutSec) * time.Second
	}

	start := time.Now()
	stdout, stderr, exitCode, err := execFn(ctx, command, timeout)
	durMs := time.Since(start).Milliseconds()

	sr := StepResult{
		Name:       st.Name,
		Command:    command,
		ExitCode:   exitCode,
		DurationMs: durMs,
		Stdout:     stdout,
		Stderr:     stderr,
		Artifact:   artifact,
	}

	if st.Parser != "" && stdout != "" {
		sum := parser.Summarize(st.Parser, stdout, defaultSummaryMaxSize)
		sr.Summary = &sum
	}

	if err != nil {
		sr.Error = err.Error()
		return sr, fmt.Errorf("step %q failed: %w", st.Name, err)
	}
	if exitCode != 0 {
		stepErr := fmt.Errorf("step %q exited with code %d", st.Name, exitCode)
		sr.Error = stepErr.Error()
		return sr, stepErr
	}
	return sr, nil
}
