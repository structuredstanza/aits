package trigger

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/aits/sentinel/internal/event"
)

const (
	// maxSnapshotBytes caps individual snapshotted file copies at 10 MiB.
	maxSnapshotBytes int64 = 10 * 1024 * 1024
	// maxCmdOutputBytes caps captured stdout+stderr per diagnostic command at 1 MiB.
	maxCmdOutputBytes = 1024 * 1024
)

// Manifest is written to artifacts/{artifact_id}/manifest.json and summarizes
// every rule that fired and every disk-backed artifact collected.
type Manifest struct {
	ArtifactID     string   `json:"artifact_id"`
	Timestamp      string   `json:"timestamp"`
	MatchedRules   []string `json:"matched_rules"`
	CollectedFiles []string `json:"collected_files"`
	Errors         []string `json:"errors,omitempty"`
}

// Match evaluates all rules against rawCmd, resolvedCmd, and exitCode,
// returning the subset of rules that matched.
func Match(rules []Rule, rawCmd, resolvedCmd string, exitCode int) []Rule {
	var matched []Rule
	rawBins := extractCommandBinaries(rawCmd)
	resolvedBins := extractCommandBinaries(resolvedCmd)
	allBins := make(map[string]bool, len(rawBins)+len(resolvedBins))
	for _, b := range rawBins {
		allBins[strings.ToLower(b)] = true
	}
	for _, b := range resolvedBins {
		allBins[strings.ToLower(b)] = true
	}

	for _, r := range rules {
		if len(r.ExitCodes) > 0 && !containsInt(r.ExitCodes, exitCode) {
			continue
		}

		binMatched := false
		if len(r.Binaries) > 0 {
			for _, target := range r.Binaries {
				t := strings.ToLower(filepath.Base(strings.TrimSpace(target)))
				if t != "" && allBins[t] {
					binMatched = true
					break
				}
			}
		}

		regexMatched := false
		if r.compiledRegex != nil {
			if r.compiledRegex.MatchString(rawCmd) || (resolvedCmd != "" && r.compiledRegex.MatchString(resolvedCmd)) {
				regexMatched = true
			}
		}

		if binMatched || regexMatched {
			matched = append(matched, r)
		}
	}
	return matched
}

// Execute runs all actions for the matched rules under a bounded timeout,
// writing disk-backed artifacts into artifactsDir/{artifact_id}/ and returning
// the resulting Manifest.
func Execute(ctx context.Context, matched []Rule, artifactsDir string, redact bool, redactPatterns []string) (*Manifest, error) {
	if len(matched) == 0 {
		return nil, nil
	}
	if artifactsDir == "" {
		return nil, fmt.Errorf("artifacts directory is required")
	}

	artifactID, err := event.NewUUID()
	if err != nil {
		return nil, err
	}

	// Determine bounded overall timeout (hard-capped at DefaultTimeoutMS).
	maxTimeout := 0
	for i := range matched {
		t := matched[i].EffectiveTimeoutMS()
		if t > maxTimeout {
			maxTimeout = t
		}
	}
	if maxTimeout <= 0 || maxTimeout > DefaultTimeoutMS {
		maxTimeout = DefaultTimeoutMS
	}

	runCtx, cancel := context.WithTimeout(ctx, time.Duration(maxTimeout)*time.Millisecond)
	defer cancel()

	artRoot := filepath.Join(artifactsDir, artifactID)
	if err := os.MkdirAll(artRoot, event.DirPerm); err != nil {
		return nil, fmt.Errorf("create artifact dir: %w", err)
	}

	manifest := &Manifest{
		ArtifactID:     artifactID,
		Timestamp:      time.Now().UTC().Format(time.RFC3339Nano),
		MatchedRules:   make([]string, 0, len(matched)),
		CollectedFiles: []string{},
	}

	seenSnapshots := make(map[string]bool)
	seenCommands := make(map[string]bool)
	wantEnvDump := false
	var snapshotPaths []string
	var commands []CommandAction

	for _, r := range matched {
		manifest.MatchedRules = append(manifest.MatchedRules, r.Name)
		for _, p := range r.SnapshotFiles {
			if !seenSnapshots[p] {
				seenSnapshots[p] = true
				snapshotPaths = append(snapshotPaths, p)
			}
		}
		if r.EnvDump {
			wantEnvDump = true
		}
		for _, c := range r.RunCommands {
			if !seenCommands[c.Command] {
				seenCommands[c.Command] = true
				commands = append(commands, c)
			}
		}
	}

	// 1. snapshot_files
	if len(snapshotPaths) > 0 {
		filesDir := filepath.Join(artRoot, "files")
		usedNames := make(map[string]bool)
		createdFilesDir := false

		for _, rawPath := range snapshotPaths {
			if runCtx.Err() != nil {
				manifest.Errors = append(manifest.Errors, "snapshot_files timed out")
				break
			}
			expanded := expandSnapshotPath(rawPath)
			if expanded == "" {
				continue
			}
			info, err := os.Stat(expanded)
			if err != nil || !info.Mode().IsRegular() {
				continue
			}
			if !createdFilesDir {
				if err := os.MkdirAll(filesDir, event.DirPerm); err != nil {
					manifest.Errors = append(manifest.Errors, fmt.Sprintf("mkdir files: %v", err))
					break
				}
				createdFilesDir = true
			}
			origBase := filepath.Base(expanded)
			base := origBase
			for i := 1; usedNames[base]; i++ {
				base = fmt.Sprintf("%d_%s", i, origBase)
			}
			usedNames[base] = true

			dst := filepath.Join(filesDir, base)
			if err := copyBoundedFile(runCtx, expanded, dst, maxSnapshotBytes); err != nil {
				manifest.Errors = append(manifest.Errors, fmt.Sprintf("snapshot %s: %v", expanded, err))
				continue
			}
			manifest.CollectedFiles = append(manifest.CollectedFiles, filepath.ToSlash(filepath.Join("files", base)))
		}
	}

	// 2. env_dump
	if wantEnvDump && runCtx.Err() == nil {
		envMap := make(map[string]string)
		for _, kv := range os.Environ() {
			k, v, ok := strings.Cut(kv, "=")
			if ok {
				envMap[k] = v
			}
		}
		redactedEnv := event.RedactEnvMap(envMap, redact, redactPatterns)
		data, err := json.MarshalIndent(redactedEnv, "", "  ")
		if err != nil {
			manifest.Errors = append(manifest.Errors, fmt.Sprintf("marshal env_dump: %v", err))
		} else {
			envPath := filepath.Join(artRoot, "env.json")
			if err := os.WriteFile(envPath, append(data, '\n'), event.FilePerm); err != nil {
				manifest.Errors = append(manifest.Errors, fmt.Sprintf("write env.json: %v", err))
			} else {
				manifest.CollectedFiles = append(manifest.CollectedFiles, "env.json")
			}
		}
	}

	// 3. run_command
	usedCmdNames := make(map[string]bool)
	for _, cmdSpec := range commands {
		if runCtx.Err() != nil {
			manifest.Errors = append(manifest.Errors, fmt.Sprintf("command %q skipped: context timed out", cmdSpec.Name))
			break
		}
		origSlug := sanitizeCommandName(cmdSpec.Name)
		slug := origSlug
		for i := 1; usedCmdNames[slug]; i++ {
			slug = fmt.Sprintf("%s_%d", origSlug, i)
		}
		usedCmdNames[slug] = true

		outBytes, cmdErr := runBoundedCommand(runCtx, cmdSpec.Command)
		if cmdErr != nil {
			manifest.Errors = append(manifest.Errors, fmt.Sprintf("command %q: %v", cmdSpec.Name, cmdErr))
		}
		fileName := fmt.Sprintf("cmd_%s.txt", slug)
		cmdPath := filepath.Join(artRoot, fileName)
		if err := os.WriteFile(cmdPath, outBytes, event.FilePerm); err != nil {
			manifest.Errors = append(manifest.Errors, fmt.Sprintf("write %s: %v", fileName, err))
			continue
		}
		manifest.CollectedFiles = append(manifest.CollectedFiles, fileName)
	}

	// 4. Write manifest.json
	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal manifest: %w", err)
	}
	manifestPath := filepath.Join(artRoot, "manifest.json")
	if err := os.WriteFile(manifestPath, append(manifestBytes, '\n'), event.FilePerm); err != nil {
		return nil, fmt.Errorf("write manifest.json: %w", err)
	}

	return manifest, nil
}

// expandSnapshotPath expands environment variables and strips Kerberos FILE: prefixes.
func expandSnapshotPath(raw string) string {
	expanded := strings.TrimSpace(os.ExpandEnv(raw))
	if expanded == "" {
		return ""
	}
	if strings.HasPrefix(expanded, "FILE:") {
		expanded = strings.TrimPrefix(expanded, "FILE:")
	}
	return expanded
}

func copyBoundedFile(ctx context.Context, src, dst string, maxBytes int64) error {
	// O_NONBLOCK prevents hanging if src races into a FIFO before Stat.
	in, err := os.OpenFile(src, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer in.Close()

	info, err := in.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("refusing to snapshot non-regular file %s", src)
	}

	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, event.FilePerm)
	if err != nil {
		return err
	}
	defer out.Close()

	buf := make([]byte, 32*1024)
	var remaining = maxBytes
	for remaining > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		toRead := len(buf)
		if int64(toRead) > remaining {
			toRead = int(remaining)
		}
		n, readErr := in.Read(buf[:toRead])
		if n > 0 {
			if _, writeErr := out.Write(buf[:n]); writeErr != nil {
				return writeErr
			}
			remaining -= int64(n)
		}
		if readErr == io.EOF {
			return nil
		}
		if readErr != nil {
			return readErr
		}
	}
	return nil
}

func runBoundedCommand(ctx context.Context, command string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "sh", "-c", command)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process != nil && cmd.Process.Pid > 0 {
			return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		return nil
	}
	cmd.WaitDelay = 200 * time.Millisecond
	var buf limitedBuffer
	buf.limit = maxCmdOutputBytes
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Run()
	return buf.Bytes(), err
}

type limitedBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	remaining := l.limit - l.buf.Len()
	if remaining <= 0 {
		return len(p), nil
	}
	if len(p) > remaining {
		l.buf.Write(p[:remaining])
		return len(p), nil
	}
	return l.buf.Write(p)
}

func (l *limitedBuffer) Bytes() []byte {
	return l.buf.Bytes()
}

// extractCommandBinaries extracts command binary basenames from a shell command line,
// handling pipelines, command separators, leading env assignments, and sudo/env/timeout wrappers.
func extractCommandBinaries(cmdLine string) []string {
	var bins []string
	segments := splitShellSegments(cmdLine)
	for _, seg := range segments {
		fields := strings.Fields(seg)
		activeWrapper := ""
		expectArg := false
		needTimeoutDur := false
		for i := 0; i < len(fields); i++ {
			tok := strings.Trim(fields[i], `"'()`)
			if tok == "" {
				continue
			}
			if expectArg {
				expectArg = false
				continue
			}
			if activeWrapper != "" {
				if tok == "--" {
					activeWrapper = ""
					needTimeoutDur = false
					continue
				}
				if strings.HasPrefix(tok, "-") && tok != "-" {
					expectArg = wrapperFlagTakesArg(activeWrapper, tok)
					continue
				}
				if needTimeoutDur {
					needTimeoutDur = false
					continue
				}
			}
			// Skip leading KEY=VALUE env assignments.
			if strings.Contains(tok, "=") && !strings.HasPrefix(tok, "-") && !strings.HasPrefix(tok, "/") {
				continue
			}
			base := filepath.Base(tok)
			bins = append(bins, base)
			lower := strings.ToLower(base)
			switch lower {
			case "sudo", "proxychains", "proxychains4", "env", "time", "nohup", "timeout":
				activeWrapper = lower
				needTimeoutDur = lower == "timeout"
				continue
			}
			break
		}
	}
	return bins
}

func wrapperFlagTakesArg(wrapper, flagTok string) bool {
	if strings.Contains(flagTok, "=") {
		return false
	}
	switch wrapper {
	case "sudo":
		switch flagTok {
		case "-u", "-g", "-C", "-h", "-p", "-r", "-t", "-U":
			return true
		}
	case "env":
		switch flagTok {
		case "-u", "--unset", "-C", "--chdir", "-S", "--split-string":
			return true
		}
	case "timeout":
		switch flagTok {
		case "-k", "--kill-after", "-s", "--signal":
			return true
		}
	case "proxychains", "proxychains4":
		return flagTok == "-f"
	case "time":
		switch flagTok {
		case "-o", "--output", "-f", "--format":
			return true
		}
	}
	return false
}

func splitShellSegments(s string) []string {
	var parts []string
	var cur strings.Builder
	inSingle := false
	inDouble := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !inSingle && c == '\\' && i+1 < len(s) {
			cur.WriteByte(c)
			cur.WriteByte(s[i+1])
			i++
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
		if !inSingle && !inDouble && (c == '|' || c == ';' || c == '&' || c == '\n') {
			if cur.Len() > 0 {
				parts = append(parts, cur.String())
				cur.Reset()
			}
			continue
		}
		cur.WriteByte(c)
	}
	if cur.Len() > 0 {
		parts = append(parts, cur.String())
	}
	return parts
}

func containsInt(list []int, target int) bool {
	for _, v := range list {
		if v == target {
			return true
		}
	}
	return false
}
