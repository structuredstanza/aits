package exec

import (
	"context"
	"fmt"
	"path"
	"strconv"
	"strings"

	"github.com/aits/mcp/internal/guard"
)

// resolveWorkspacePath resolves symlinks inside the container and refuses any path outside /workspace.
func (r *Runtime) resolveWorkspacePath(ctx context.Context, container, cleanPath string, mustExist bool) (string, error) {
	flag := "-m"
	if mustExist {
		flag = "-e"
	}
	stdout, stderr, _, err := r.Runner.Run(ctx, r.Binary, "exec", container, "realpath", flag, "--", cleanPath)
	if err != nil {
		return "", fmt.Errorf("workspace realpath %s: %w: %s", cleanPath, err, strings.TrimSpace(string(stderr)))
	}
	resolved := strings.TrimSpace(string(stdout))
	if resolved != guard.WorkspaceRoot && !strings.HasPrefix(resolved, guard.WorkspaceRoot+"/") {
		return "", fmt.Errorf("workspace path %q resolves outside %s (%q)", cleanPath, guard.WorkspaceRoot, resolved)
	}
	return resolved, nil
}

// WorkspaceRead reads a file strictly inside /workspace of the target container without shell interpolation.
func (r *Runtime) WorkspaceRead(ctx context.Context, container, rawPath string, maxBytes int) (content string, truncated bool, err error) {
	cleanPath, err := guard.ValidateWorkspacePath(rawPath)
	if err != nil {
		return "", false, err
	}
	resolved, err := r.resolveWorkspacePath(ctx, container, cleanPath, true)
	if err != nil {
		return "", false, err
	}
	if maxBytes <= 0 {
		maxBytes = 64 * 1024
	}
	// Read maxBytes+1 to detect truncation without using a shell.
	stdout, stderr, _, err := r.Runner.Run(ctx, r.Binary, "exec", container, "head", "-c", strconv.Itoa(maxBytes+1), "--", resolved)
	if err != nil {
		return "", false, fmt.Errorf("workspace_read %s: %w: %s", resolved, err, strings.TrimSpace(string(stderr)))
	}
	if len(stdout) > maxBytes {
		return string(stdout[:maxBytes]), true, nil
	}
	return string(stdout), false, nil
}

// WorkspaceWrite writes content to a file strictly inside /workspace of the target container via stdin (no shell interpolation).
func (r *Runtime) WorkspaceWrite(ctx context.Context, container, rawPath, content string) (string, error) {
	cleanPath, err := guard.ValidateWorkspacePath(rawPath)
	if err != nil {
		return "", err
	}
	if cleanPath == guard.WorkspaceRoot {
		return "", fmt.Errorf("cannot overwrite workspace root %s", guard.WorkspaceRoot)
	}
	resolved, err := r.resolveWorkspacePath(ctx, container, cleanPath, false)
	if err != nil {
		return "", err
	}
	if resolved == guard.WorkspaceRoot {
		return "", fmt.Errorf("cannot overwrite workspace root %s", guard.WorkspaceRoot)
	}
	dir := path.Dir(resolved)
	if _, stderr, _, err := r.Runner.Run(ctx, r.Binary, "exec", container, "mkdir", "-p", "--", dir); err != nil {
		return "", fmt.Errorf("workspace_write mkdir %s: %w: %s", dir, err, strings.TrimSpace(string(stderr)))
	}
	_, stderr, _, err := r.Runner.RunWithStdin(ctx, strings.NewReader(content), r.Binary, "exec", "-i", container, "tee", "--", resolved)
	if err != nil {
		return "", fmt.Errorf("workspace_write %s: %w: %s", resolved, err, strings.TrimSpace(string(stderr)))
	}
	return resolved, nil
}

// WorkspaceList lists files in a directory strictly inside /workspace of the target container.
func (r *Runtime) WorkspaceList(ctx context.Context, container, rawPath string) (string, error) {
	cleanPath, err := guard.ValidateWorkspacePath(rawPath)
	if err != nil {
		return "", err
	}
	resolved, err := r.resolveWorkspacePath(ctx, container, cleanPath, true)
	if err != nil {
		return "", err
	}
	stdout, stderr, _, err := r.Runner.Run(ctx, r.Binary, "exec", container, "ls", "-la", "--", resolved)
	if err != nil {
		return "", fmt.Errorf("workspace_list %s: %w: %s", resolved, err, strings.TrimSpace(string(stderr)))
	}
	return string(stdout), nil
}

// SaveLog persists full raw output to /workspace/mcp-logs/<jobID>.log inside the container.
func (r *Runtime) SaveLog(ctx context.Context, container, jobID, rawOutput string) (string, error) {
	safeID := strings.Map(func(ch rune) rune {
		if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' {
			return ch
		}
		return '_'
	}, jobID)
	if safeID == "" {
		safeID = newJobID()
	}
	logPath := "/workspace/mcp-logs/" + safeID + ".log"
	return r.WorkspaceWrite(ctx, container, logPath, rawOutput)
}
