package exec

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/aits/mcp/internal/guard"
)

// MaxWorkspaceWriteBytes caps workspace_write payloads at 4 MiB.
const MaxWorkspaceWriteBytes = 4 * 1024 * 1024

// workspaceReadScript atomically resolves symlinks, verifies /workspace confinement and
// regular-file type (rejecting FIFOs/devices/symlinks), and reads at most limit bytes.
const workspaceReadScript = `set -e
target=$1
limit=$2
real=$(realpath -e -- "$target")
case "$real" in
  /workspace/*) ;;
  *) echo "workspace path resolves outside /workspace ($real)" >&2; exit 1 ;;
esac
if [ ! -f "$real" ] || [ -L "$real" ]; then
  echo "refusing to read non-regular file ($real)" >&2
  exit 1
fi
exec head -c "$limit" -- "$real"`

// workspaceListScript atomically resolves symlinks, verifies /workspace confinement, and lists the path.
const workspaceListScript = `set -e
target=$1
real=$(realpath -e -- "$target")
case "$real" in
  /workspace|/workspace/*) ;;
  *) echo "workspace path resolves outside /workspace ($real)" >&2; exit 1 ;;
esac
if [ -L "$real" ]; then
  echo "refusing to list symlink ($real)" >&2
  exit 1
fi
exec ls -la -- "$real"`

// workspaceWriteScript atomically validates, creates parent dirs, verifies no symlink
// escape or non-regular target, writes stdin, and prints the canonical destination path inside a single exec.
const workspaceWriteScript = `set -e
target=$1
if resolved=$(realpath -m -- "$target" 2>/dev/null); then
  :
else
  cur=$target
  tail=""
  while [ ! -e "$cur" ] && [ "$cur" != "/" ]; do
    base=${cur##*/}
    cur=${cur%/*}
    [ -n "$cur" ] || cur="/"
    tail="/$base$tail"
  done
  base_real=$(cd -P -- "$cur" 2>/dev/null && pwd -P) || { echo "cannot resolve parent" >&2; exit 1; }
  resolved="${base_real%/}${tail}"
fi
case "$resolved" in
  /workspace/*) ;;
  *) echo "workspace path resolves outside /workspace ($resolved)" >&2; exit 1 ;;
esac
dir=${resolved%/*}
mkdir -p -- "$dir"
real_dir=$(cd -P -- "$dir" && pwd -P)
case "$real_dir" in
  /workspace|/workspace/*) ;;
  *) echo "workspace parent resolves outside /workspace ($real_dir)" >&2; exit 1 ;;
esac
final="${real_dir%/}/${resolved##*/}"
if [ -L "$final" ]; then
  echo "refusing to write through symlink ($final)" >&2
  exit 1
fi
if [ -e "$final" ] && [ ! -f "$final" ]; then
  echo "refusing to write non-regular file ($final)" >&2
  exit 1
fi
cat > "$final"
printf '%s\n' "$final"`

// WorkspaceRead atomically resolves, validates regular-file confinement, and reads a file
// strictly inside /workspace of the target container in a single exec invocation.
func (r *Runtime) WorkspaceRead(ctx context.Context, container, rawPath string, maxBytes int) (content string, truncated bool, err error) {
	cleanPath, err := guard.ValidateWorkspacePath(rawPath)
	if err != nil {
		return "", false, err
	}
	if maxBytes <= 0 {
		maxBytes = 64 * 1024
	}
	// Read maxBytes+1 to detect truncation inside a single atomic container exec.
	stdout, stderr, _, err := r.Runner.Run(
		ctx,
		r.Binary,
		"exec", container, "sh", "-c", workspaceReadScript, "_", cleanPath, strconv.Itoa(maxBytes+1),
	)
	if err != nil {
		return "", false, fmt.Errorf("workspace_read %s: %w: %s", cleanPath, err, strings.TrimSpace(string(stderr)))
	}
	if len(stdout) > maxBytes {
		return string(stdout[:maxBytes]), true, nil
	}
	return string(stdout), false, nil
}

// WorkspaceWrite atomically resolves, validates, creates parent dirs, and writes content
// strictly inside /workspace of the target container in a single exec invocation (no shell interpolation).
func (r *Runtime) WorkspaceWrite(ctx context.Context, container, rawPath, content string) (string, error) {
	cleanPath, err := guard.ValidateWorkspacePath(rawPath)
	if err != nil {
		return "", err
	}
	if cleanPath == guard.WorkspaceRoot {
		return "", fmt.Errorf("cannot overwrite workspace root %s", guard.WorkspaceRoot)
	}
	if len(content) > MaxWorkspaceWriteBytes {
		return "", fmt.Errorf("workspace_write content exceeds max size of %d bytes", MaxWorkspaceWriteBytes)
	}
	stdout, stderr, _, err := r.Runner.RunWithStdin(
		ctx,
		strings.NewReader(content),
		r.Binary,
		"exec", "-i", container, "sh", "-c", workspaceWriteScript, "_", cleanPath,
	)
	if err != nil {
		return "", fmt.Errorf("workspace_write %s: %w: %s", cleanPath, err, strings.TrimSpace(string(stderr)))
	}
	resolved := strings.TrimRight(string(stdout), "\r\n")
	if resolved == "" {
		resolved = cleanPath
	}
	if resolved == guard.WorkspaceRoot || !strings.HasPrefix(resolved, guard.WorkspaceRoot+"/") {
		return "", fmt.Errorf("workspace path %q resolves outside %s (%q)", cleanPath, guard.WorkspaceRoot, resolved)
	}
	return resolved, nil
}

// WorkspaceList atomically resolves, validates confinement, and lists files strictly inside /workspace.
func (r *Runtime) WorkspaceList(ctx context.Context, container, rawPath string) (string, error) {
	cleanPath, err := guard.ValidateWorkspacePath(rawPath)
	if err != nil {
		return "", err
	}
	stdout, stderr, _, err := r.Runner.Run(
		ctx,
		r.Binary,
		"exec", container, "sh", "-c", workspaceListScript, "_", cleanPath,
	)
	if err != nil {
		return "", fmt.Errorf("workspace_list %s: %w: %s", cleanPath, err, strings.TrimSpace(string(stderr)))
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
