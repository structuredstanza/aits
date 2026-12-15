package profile

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/aits/workstation/internal/config"
)

// Profile defines a declarative, secret-free container configuration stored
// under ~/.aits/profiles/<source>/<name>.yml. Every field is optional.
type Profile struct {
	Name        string
	Source      string
	FilePath    string
	Description string
	Image       string
	Network     string
	VPNPath     string
	GUI         *bool
	Desktop     *bool
	Shell       string
	Log         *bool
	LogMethod   string
	LogCompress *bool
	Env         map[string]string
	Mounts      []string
	Devices     []string
	Caps        []string
	Timezone    string
}

// ValidationError describes a single schema or secret-hygiene violation.
type ValidationError struct {
	Field   string
	Message string
}

func (e ValidationError) Error() string {
	if e.Field == "" {
		return e.Message
	}
	return fmt.Sprintf("%s: %s", e.Field, e.Message)
}

var (
	// Inline PEM / OVPN / WireGuard secret block markers.
	inlineSecretMarkers = []struct {
		pattern *regexp.Regexp
		reason  string
	}{
		{regexp.MustCompile(`(?i)-----\s*BEGIN [A-Z0-9 ]*(PRIVATE KEY|CERTIFICATE|RSA|EC|OPENSSH|PGP)`), "inline PEM key or certificate detected; use a file path reference instead"},
		{regexp.MustCompile(`(?i)<\s*(ca|cert|key|tls-auth|tls-crypt|tls-crypt-v2)\s*>`), "inline OpenVPN certificate/key block detected; reference an .ovpn file via vpn_path"},
		{regexp.MustCompile(`(?i)\bPrivateKey\s*=\s*\S+`), "inline WireGuard PrivateKey detected; reference a .conf file via vpn_path"},
		{regexp.MustCompile(`(?i)\bPresharedKey\s*=\s*\S+`), "inline WireGuard PresharedKey detected; reference a .conf file via vpn_path"},
	}

	// Well-known secret token value patterns.
	secretValuePatterns = []struct {
		pattern *regexp.Regexp
		reason  string
	}{
		{regexp.MustCompile(`gh[pousr]_[A-Za-z0-9_]{20,}`), "GitHub token detected"},
		{regexp.MustCompile(`github_pat_[A-Za-z0-9_]{20,}`), "GitHub PAT detected"},
		{regexp.MustCompile(`AKIA[0-9A-Z]{16}`), "AWS access key ID detected"},
		{regexp.MustCompile(`sk-[A-Za-z0-9]{20,}`), "API secret key (sk-...) detected"},
		{regexp.MustCompile(`xox[baprs]-[A-Za-z0-9-]{10,}`), "Slack token detected"},
		{regexp.MustCompile(`eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`), "JWT token detected"},
		{regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{16,}`), "Bearer token detected"},
		{regexp.MustCompile(`(?i)\bBasic\s+[A-Za-z0-9+/=]{16,}`), "HTTP Basic credential detected"},
	}

	// Env var key substrings that indicate a secret/credential.
	sensitiveEnvSubstrings = []string{
		"PASSWORD",
		"PASSWD",
		"SECRET",
		"TOKEN",
		"API_KEY",
		"APIKEY",
		"PRIVATE_KEY",
		"PRIVKEY",
		"ACCESS_KEY",
		"AUTH_KEY",
		"CREDENTIAL",
		"NT_HASH",
		"NTHASH",
		"BEARER",
	}

	allowedKeys = map[string]bool{
		"description":  true,
		"image":        true,
		"network":      true,
		"vpn_path":     true,
		"gui":          true,
		"desktop":      true,
		"shell":        true,
		"log":          true,
		"log_method":   true,
		"log_compress": true,
		"env":          true,
		"mounts":       true,
		"devices":      true,
		"caps":         true,
		"timezone":     true,
	}
)

// Parse parses raw YAML bytes into a Profile and validates it strictly.
func Parse(data []byte, source, name, filePath string) (*Profile, error) {
	raw := string(data)
	m, err := config.ParseYAML(data)
	if err != nil {
		return nil, fmt.Errorf("parse profile YAML: %w", err)
	}

	p := &Profile{
		Name:     name,
		Source:   source,
		FilePath: filePath,
	}

	// Check for unknown top-level keys.
	var unknownKeys []string
	for k := range m {
		if !allowedKeys[k] {
			unknownKeys = append(unknownKeys, k)
		}
	}
	if len(unknownKeys) > 0 {
		sort.Strings(unknownKeys)
		return nil, fmt.Errorf("unknown profile key(s): %s", strings.Join(unknownKeys, ", "))
	}

	if v, ok, err := config.GetString(m, "description"); err != nil {
		return nil, err
	} else if ok {
		p.Description = v
	}
	if v, ok, err := config.GetString(m, "image"); err != nil {
		return nil, err
	} else if ok {
		p.Image = v
	}
	if v, ok, err := config.GetString(m, "network"); err != nil {
		return nil, err
	} else if ok {
		p.Network = v
	}
	if v, ok, err := config.GetString(m, "vpn_path"); err != nil {
		return nil, err
	} else if ok {
		p.VPNPath = v
	}
	if v, ok, err := config.GetBool(m, "gui"); err != nil {
		return nil, err
	} else if ok {
		val := v
		p.GUI = &val
	}
	if v, ok, err := config.GetBool(m, "desktop"); err != nil {
		return nil, err
	} else if ok {
		val := v
		p.Desktop = &val
	}
	if v, ok, err := config.GetString(m, "shell"); err != nil {
		return nil, err
	} else if ok {
		p.Shell = v
	}
	if v, ok, err := config.GetBool(m, "log"); err != nil {
		return nil, err
	} else if ok {
		val := v
		p.Log = &val
	}
	if v, ok, err := config.GetString(m, "log_method"); err != nil {
		return nil, err
	} else if ok {
		p.LogMethod = v
	}
	if v, ok, err := config.GetBool(m, "log_compress"); err != nil {
		return nil, err
	} else if ok {
		val := v
		p.LogCompress = &val
	}
	if v, ok, err := config.GetStringMap(m, "env"); err != nil {
		return nil, err
	} else if ok {
		p.Env = v
	}
	if v, ok, err := config.GetStringSlice(m, "mounts"); err != nil {
		return nil, err
	} else if ok {
		p.Mounts = v
	}
	if v, ok, err := config.GetStringSlice(m, "devices"); err != nil {
		return nil, err
	} else if ok {
		p.Devices = v
	}
	if v, ok, err := config.GetStringSlice(m, "caps"); err != nil {
		return nil, err
	} else if ok {
		p.Caps = v
	}
	if v, ok, err := config.GetString(m, "timezone"); err != nil {
		return nil, err
	} else if ok {
		p.Timezone = v
	}

	if errs := Validate(p, raw); len(errs) > 0 {
		msgs := make([]string, len(errs))
		for i, e := range errs {
			msgs[i] = e.Error()
		}
		return nil, fmt.Errorf("profile validation failed:\n  - %s", strings.Join(msgs, "\n  - "))
	}
	return p, nil
}

// Validate checks schema constraints and enforces the strict secret-free rule:
// profiles must never embed inline secrets, passwords, tokens, private keys, or
// inline VPN certs—only local file path references are permitted.
func Validate(p *Profile, rawContent string) []ValidationError {
	var errs []ValidationError

	// 1. Scan raw content for PEM blocks, inline OVPN certs, or WireGuard keys.
	for _, rule := range inlineSecretMarkers {
		if rule.pattern.MatchString(rawContent) {
			errs = append(errs, ValidationError{
				Field:   "content",
				Message: rule.reason,
			})
		}
	}

	// 2. Validate vpn_path is a file path reference, not inline config content.
	if p.VPNPath != "" {
		if strings.ContainsAny(p.VPNPath, "\n\r") ||
			strings.Contains(p.VPNPath, "[Interface]") ||
			strings.Contains(strings.ToLower(p.VPNPath), "<ca>") ||
			strings.HasPrefix(strings.TrimSpace(p.VPNPath), "remote ") {
			errs = append(errs, ValidationError{
				Field:   "vpn_path",
				Message: "must be a local file path to an .ovpn or WireGuard .conf file, not inline config",
			})
		}
	}

	// 3. Validate log_method.
	if p.LogMethod != "" && p.LogMethod != "script" && p.LogMethod != "asciinema" {
		errs = append(errs, ValidationError{
			Field:   "log_method",
			Message: fmt.Sprintf("must be \"script\" or \"asciinema\" (got %q)", p.LogMethod),
		})
	}

	// 4. Inspect env vars for inline secrets.
	envKeys := make([]string, 0, len(p.Env))
	for k := range p.Env {
		envKeys = append(envKeys, k)
	}
	sort.Strings(envKeys)

	for _, k := range envKeys {
		v := strings.TrimSpace(p.Env[k])
		upper := strings.ToUpper(k)

		// Check if value matches a known token signature regardless of key name.
		if reason := matchSecretValue(v); reason != "" {
			errs = append(errs, ValidationError{
				Field:   "env." + k,
				Message: reason + "; profiles must be secret-free (use a file path reference instead)",
			})
			continue
		}

		// Keys explicitly referencing a file path (e.g. *_FILE or *_PATH) are
		// allowed provided their value actually looks like a path.
		if strings.HasSuffix(upper, "_FILE") || strings.HasSuffix(upper, "_PATH") {
			if v != "" && !looksLikeFilePath(v) {
				errs = append(errs, ValidationError{
					Field:   "env." + k,
					Message: "key indicates a file reference but value does not look like a file path",
				})
			}
			continue
		}

		if isSensitiveEnvKey(upper) && v != "" && !looksLikeFilePath(v) {
			errs = append(errs, ValidationError{
				Field:   "env." + k,
				Message: "inline secret/credential values are forbidden in profiles; pass a file path reference (e.g. *_FILE) or set at runtime",
			})
		}
	}

	// 5. Scan other string fields for embedded token patterns.
	for field, val := range map[string]string{
		"description": p.Description,
		"image":       p.Image,
		"network":     p.Network,
		"shell":       p.Shell,
	} {
		if reason := matchSecretValue(val); reason != "" {
			errs = append(errs, ValidationError{
				Field:   field,
				Message: reason + "; profiles must be secret-free",
			})
		}
	}

	return errs
}

func isSensitiveEnvKey(upperKey string) bool {
	for _, sub := range sensitiveEnvSubstrings {
		if strings.Contains(upperKey, sub) {
			return true
		}
	}
	return false
}

func matchSecretValue(v string) string {
	if v == "" {
		return ""
	}
	for _, rule := range secretValuePatterns {
		if rule.pattern.MatchString(v) {
			return rule.reason
		}
	}
	return ""
}

func looksLikeFilePath(v string) bool {
	return strings.HasPrefix(v, "/") ||
		strings.HasPrefix(v, "~/") ||
		strings.HasPrefix(v, "./") ||
		strings.HasPrefix(v, "../")
}

// LoadFile reads, parses, and validates a profile YAML file.
func LoadFile(path string) (*Profile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read profile %s: %w", path, err)
	}
	base := filepath.Base(path)
	name := strings.TrimSuffix(strings.TrimSuffix(base, ".yml"), ".yaml")
	source := filepath.Base(filepath.Dir(path))
	return Parse(data, source, name, path)
}

// ValidateFile validates a profile file without returning the full struct.
func ValidateFile(path string) error {
	_, err := LoadFile(path)
	return err
}

// List discovers all profiles stored under <profilesDir>/<source>/<name>.yml.
func List(profilesDir string) ([]*Profile, error) {
	entries, err := os.ReadDir(profilesDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read profiles dir %s: %w", profilesDir, err)
	}

	var profiles []*Profile
	for _, srcEntry := range entries {
		if !srcEntry.IsDir() {
			continue
		}
		source := srcEntry.Name()
		srcPath := filepath.Join(profilesDir, source)
		files, err := os.ReadDir(srcPath)
		if err != nil {
			continue
		}
		for _, f := range files {
			if f.IsDir() {
				continue
			}
			ext := strings.ToLower(filepath.Ext(f.Name()))
			if ext != ".yml" && ext != ".yaml" {
				continue
			}
			fullPath := filepath.Join(srcPath, f.Name())
			p, err := LoadFile(fullPath)
			if err != nil {
				return nil, fmt.Errorf("invalid profile %s/%s: %w", source, f.Name(), err)
			}
			profiles = append(profiles, p)
		}
	}
	sort.Slice(profiles, func(i, j int) bool {
		if profiles[i].Source != profiles[j].Source {
			return profiles[i].Source < profiles[j].Source
		}
		return profiles[i].Name < profiles[j].Name
	})
	return profiles, nil
}

// Find resolves a profile by:
//  1. Direct file path (if ref exists on disk)
//  2. "<source>/<name>" under profilesDir
//  3. "<name>" searched across all sources under profilesDir (errors if ambiguous)
func Find(profilesDir, ref string) (*Profile, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return nil, errors.New("profile name cannot be empty")
	}

	// Direct file path.
	if info, err := os.Stat(ref); err == nil && !info.IsDir() {
		return LoadFile(ref)
	}

	// "<source>/<name>" form.
	if strings.Contains(ref, "/") {
		parts := strings.SplitN(ref, "/", 2)
		source, name := parts[0], parts[1]
		for _, ext := range []string{".yml", ".yaml", ""} {
			candidate := filepath.Join(profilesDir, source, name+ext)
			if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
				return LoadFile(candidate)
			}
		}
		return nil, fmt.Errorf("profile %q not found in %s", ref, profilesDir)
	}

	// Bare "<name>" across all sources.
	entries, err := os.ReadDir(profilesDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("profile %q not found (profiles directory %s does not exist)", ref, profilesDir)
		}
		return nil, err
	}
	var matches []string
	for _, srcEntry := range entries {
		if !srcEntry.IsDir() {
			continue
		}
		for _, ext := range []string{".yml", ".yaml"} {
			candidate := filepath.Join(profilesDir, srcEntry.Name(), ref+ext)
			if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
				matches = append(matches, candidate)
			}
		}
	}
	if len(matches) == 0 {
		return nil, fmt.Errorf("profile %q not found in %s", ref, profilesDir)
	}
	if len(matches) > 1 {
		return nil, fmt.Errorf("profile %q is ambiguous (%d matches); specify <source>/<name>", ref, len(matches))
	}
	return LoadFile(matches[0])
}

// Init creates a clean, documented starter profile at <profilesDir>/<source>/<name>.yml.
func Init(profilesDir, source, name string, force bool) (string, error) {
	source = strings.TrimSpace(source)
	name = strings.TrimSpace(name)
	if source == "" {
		source = "local"
	}
	if name == "" {
		return "", errors.New("profile name is required")
	}
	if strings.ContainsAny(source, "/\\") || strings.ContainsAny(name, "/\\") || source == ".." || name == ".." {
		return "", errors.New("profile source and name must not contain path separators")
	}
	targetDir := filepath.Join(profilesDir, source)
	if err := os.MkdirAll(targetDir, 0o750); err != nil {
		return "", fmt.Errorf("create profile directory: %w", err)
	}
	targetPath := filepath.Join(targetDir, name+".yml")
	if !force {
		if _, err := os.Stat(targetPath); err == nil {
			return "", fmt.Errorf("profile already exists at %s (use --force to overwrite)", targetPath)
		}
	}

	content := fmt.Sprintf(`# AITS Workstation Container Profile: %s/%s
# All keys are optional. Never embed inline secrets, passwords, tokens, or
# private keys—use local file path references so profiles can be safely shared.

description: "Custom engagement profile (%s)"
image: aits/base:latest
network: bridge
# vpn_path: ~/.aits/vpns/client.ovpn
gui: false
desktop: false
shell: /bin/zsh
log: true
log_method: asciinema
log_compress: false
timezone: UTC
env:
  EDITOR: nvim
mounts: []
devices: []
caps: []
`, source, name, name)

	if err := os.WriteFile(targetPath, []byte(content), 0o644); err != nil {
		return "", fmt.Errorf("write profile: %w", err)
	}
	return targetPath, nil
}
