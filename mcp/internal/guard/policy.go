package guard

import (
	"errors"
	"fmt"
	"path"
	"regexp"
	"strings"
)

// LabelManaged is the mandatory container label proving AITS ownership.
const LabelManaged = "aits.managed"

// LabelName is the optional short AITS container name label.
const LabelName = "aits.name"

// WorkspaceRoot is the strict root directory for workspace file operations.
const WorkspaceRoot = "/workspace"

// Config configures the MCP security policy.
type Config struct {
	AllowContainers []string
	ExtraDenylist   []string
}

// Policy enforces container isolation, command safety floors, and path scoping.
type Policy struct {
	allowSet     map[string]struct{}
	hardRules    []namedPattern
	extraRules   []namedPattern
	validNameRe  *regexp.Regexp
}

type namedPattern struct {
	name string
	re   *regexp.Regexp
}

// hardSafetyPatterns cannot be disabled; they block container-escape and host/root-destructive patterns.
var hardSafetyPatterns = []struct {
	name    string
	pattern string
}{
	{"rm_root", `(?i)\brm\s+[^\n]*(-[a-z]*r[a-z]*f|-[a-z]*f[a-z]*r|(-[a-z]*r[a-z]*|--recursive)\s+[^\n]*(-[a-z]*f[a-z]*|--force)|(-[a-z]*f[a-z]*|--force)\s+[^\n]*(-[a-z]*r[a-z]*|--recursive)|--no-preserve-root)[^\n]*(\s+/(\s|$|\*|;|\||&)|--no-preserve-root)`},
	{"rm_root_flag_order", `(?i)\brm\s+[^\n]*--no-preserve-root`},
	{"privileged_flag", `(?i)--privileged\b`},
	{"nsenter_escape", `(?i)\bnsenter\b`},
	{"docker_socket", `(?i)(/var/run/docker\.sock|\bdocker\.sock\b|\bpodman\.sock\b)`},
	{"fork_bomb", `:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:`},
	{"cgroup_escape", `(?i)(release_agent|notify_on_release)`},
	{"host_chroot", `(?i)\bchroot\s+/host\b`},
	{"sysrq_trigger", `(?i)/proc/sysrq-trigger`},
	{"raw_disk_dd", `(?i)\bdd\b[^\n]*\bof=/dev/(sd[a-z]|nvme[0-9]|vd[a-z]|hd[a-z]|xvd[a-z])`},
	{"mkfs_disk", `(?i)\bmkfs(\.[a-z0-9]+)?\s+[^\n]*/dev/`},
	{"wipe_disk", `(?i)\b(wipefs|shred)\b`},
	{"dev_redirect", `(?i)>\s*/dev/(sd|nvme|vd|hd|xvd|mmcblk|disk)`},
	{"proc_pid1_escape", `(?i)/proc/1/(ns|root)`},
	{"unshare_escape", `(?i)\bunshare\s+[^\n]*(-r|--map-root-user|--mount|--pid)`},
}

// NewPolicy constructs a Policy from Config.
func NewPolicy(cfg Config) (*Policy, error) {
	p := &Policy{
		allowSet:    make(map[string]struct{}),
		hardRules:   make([]namedPattern, 0, len(hardSafetyPatterns)),
		validNameRe: regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`),
	}
	for _, c := range cfg.AllowContainers {
		c = strings.TrimSpace(c)
		if c != "" {
			p.allowSet[c] = struct{}{}
		}
	}
	for _, hp := range hardSafetyPatterns {
		re, err := regexp.Compile(hp.pattern)
		if err != nil {
			return nil, fmt.Errorf("compile hard rule %s: %w", hp.name, err)
		}
		p.hardRules = append(p.hardRules, namedPattern{name: hp.name, re: re})
	}
	for i, raw := range cfg.ExtraDenylist {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		re, err := regexp.Compile(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid denylist regex %q: %w", raw, err)
		}
		p.extraRules = append(p.extraRules, namedPattern{name: fmt.Sprintf("custom_%d", i+1), re: re})
	}
	return p, nil
}

// ValidateContainerName checks that a container identifier is syntactically safe.
func (p *Policy) ValidateContainerName(name string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return errors.New("container_name is required")
	}
	if !p.validNameRe.MatchString(name) {
		return fmt.Errorf("invalid container name %q", name)
	}
	return nil
}

// ValidateContainer enforces mandatory aits.managed=true ownership and optional allowlist membership.
func (p *Policy) ValidateContainer(name string, labels map[string]string) error {
	if err := p.ValidateContainerName(name); err != nil {
		return err
	}
	if labels == nil || labels[LabelManaged] != "true" {
		return fmt.Errorf("container %q is not managed by AITS (missing label %s=true)", name, LabelManaged)
	}
	if len(p.allowSet) > 0 {
		shortName := labels[LabelName]
		_, matchFull := p.allowSet[name]
		_, matchShort := p.allowSet[shortName]
		if !matchFull && !(shortName != "" && matchShort) {
			return fmt.Errorf("container %q is not in --allow-containers allowlist", name)
		}
	}
	return nil
}

// IsContainerAllowed checks whether a listed container passes managed+allowlist checks.
func (p *Policy) IsContainerAllowed(name string, labels map[string]string) bool {
	return p.ValidateContainer(name, labels) == nil
}

// ValidateCommand checks a shell command against the hard safety floor and configured denylist.
func (p *Policy) ValidateCommand(cmd string) error {
	if strings.TrimSpace(cmd) == "" {
		return errors.New("command must not be empty")
	}
	if strings.ContainsRune(cmd, '\x00') {
		return errors.New("command contains NUL byte")
	}
	normalized := strings.ReplaceAll(cmd, "\\\r\n", "")
	normalized = strings.ReplaceAll(normalized, "\\\n", "")
	for _, r := range p.hardRules {
		if r.re.MatchString(cmd) || (normalized != cmd && r.re.MatchString(normalized)) {
			return fmt.Errorf("command blocked by safety floor (%s)", r.name)
		}
	}
	for _, r := range p.extraRules {
		if r.re.MatchString(cmd) || (normalized != cmd && r.re.MatchString(normalized)) {
			return fmt.Errorf("command blocked by denylist (%s)", r.name)
		}
	}
	return nil
}

// ValidateWorkspacePath normalizes and strictly confines a path inside /workspace.
// Relative paths are resolved relative to /workspace; any traversal outside /workspace is rejected.
func ValidateWorkspacePath(raw string) (string, error) {
	if strings.ContainsRune(raw, '\x00') {
		return "", errors.New("path contains NUL byte")
	}
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "." {
		return WorkspaceRoot, nil
	}

	// Reject explicit traversal segments before cleaning so sneaky "/workspace/../etc/passwd" or "../../etc"
	// is always rejected clearly.
	for _, seg := range strings.Split(raw, "/") {
		if seg == ".." {
			return "", fmt.Errorf("path traversal rejected: %q", raw)
		}
	}

	var target string
	if strings.HasPrefix(raw, "/") {
		target = path.Clean(raw)
	} else {
		target = path.Clean(WorkspaceRoot + "/" + raw)
	}

	if target != WorkspaceRoot && !strings.HasPrefix(target, WorkspaceRoot+"/") {
		return "", fmt.Errorf("path %q escapes %s", raw, WorkspaceRoot)
	}
	return target, nil
}
