package recipe

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/aits/workstation/internal/config"
	"github.com/aits/workstation/internal/profile"
)

const defaultNoiseScore = 55

// Recipe defines a declarative custom container image build specification.
type Recipe struct {
	Name              string
	From              string // alias (base|web|ad|osint|full) or full image ref
	Description       string
	Apt               []string
	Go                []string
	UV                []string
	Env               map[string]string
	Labels            map[string]string
	DefaultNoiseScore int // optional, default 55 if <= 0
}

// ToolManifest matches the locked Haul 4 tool manifest JSON schema.
type ToolManifest struct {
	SchemaVersion int             `json:"schema_version"`
	Image         string          `json:"image"`
	Base          string          `json:"base"`
	GeneratedAt   string          `json:"generated_at"`
	Tools         []ManifestEntry `json:"tools"`
}

// ManifestEntry describes one tool entry inside ToolManifest.
type ManifestEntry struct {
	Name       string `json:"name"`
	Source     string `json:"source"`
	Package    string `json:"package"`
	BinaryPath string `json:"binary_path"`
	Category   string `json:"category"`
	NoiseScore int    `json:"noise_score"`
}

var (
	validNameRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,48}$`)
	validEnvKeyRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

	allowedKeys = map[string]bool{
		"name":                true,
		"from":                true,
		"description":         true,
		"apt":                 true,
		"go":                  true,
		"uv":                  true,
		"env":                 true,
		"labels":              true,
		"default_noise_score": true,
	}
)

// RecipesDir returns the host directory storing image recipe YAML files.
func RecipesDir(baseDir string) string {
	return filepath.Join(baseDir, "images")
}

// ToolManifestsDir returns the host directory storing exported custom image tool manifests.
func ToolManifestsDir(baseDir string) string {
	return filepath.Join(baseDir, "tool-manifests")
}

// EffectiveNoiseScore returns DefaultNoiseScore or 55 if unset (<= 0).
func (r *Recipe) EffectiveNoiseScore() int {
	if r != nil && r.DefaultNoiseScore > 0 {
		return r.DefaultNoiseScore
	}
	return defaultNoiseScore
}

// Validate checks schema, shell-safety, and secret-hygiene rules for a Recipe.
func (r *Recipe) Validate() error {
	if r == nil {
		return errors.New("recipe cannot be nil")
	}
	if !validNameRe.MatchString(r.Name) {
		return fmt.Errorf("invalid recipe name %q: must match ^[a-z0-9][a-z0-9._-]{0,48}$", r.Name)
	}
	if strings.TrimSpace(r.From) == "" || hasShellMetaOrSpace(r.From) {
		return fmt.Errorf("invalid from image %q: must be non-empty without whitespace or shell metacharacters", r.From)
	}
	if strings.ContainsAny(r.Description, "\n\r") {
		return errors.New("description must not contain newlines")
	}
	if reason := profile.CheckInlineSecrets(r.Description); reason != "" {
		return fmt.Errorf("description: %s", reason)
	}

	for field, list := range map[string][]string{"apt": r.Apt, "go": r.Go, "uv": r.UV} {
		for _, entry := range list {
			if entry == "" || hasShellMetaOrSpace(entry) || strings.HasPrefix(entry, "-") || strings.Contains(entry, "#") {
				return fmt.Errorf("invalid %s entry %q: must be non-empty, not start with '-', and contain no '#', whitespace, or shell metacharacters", field, entry)
			}
			if (field == "apt" || field == "go") && strings.ContainsAny(entry, "*?[]") {
				return fmt.Errorf("invalid %s entry %q: glob characters (*, ?, [, ]) are not allowed", field, entry)
			}
		}
	}

	for _, k := range sortedMapKeys(r.Env) {
		if !validEnvKeyRe.MatchString(k) {
			return fmt.Errorf("invalid env key %q: must match ^[A-Za-z_][A-Za-z0-9_]*$", k)
		}
		v := r.Env[k]
		if strings.ContainsAny(v, "\n\r") {
			return fmt.Errorf("env.%s must not contain newlines", k)
		}
		if reason := profile.CheckInlineSecrets(v); reason != "" {
			return fmt.Errorf("env.%s: %s", k, reason)
		}
		if msg := profile.CheckEnvSecret(k, v); msg != "" {
			return fmt.Errorf("env.%s: %s", k, msg)
		}
	}

	for _, k := range sortedMapKeys(r.Labels) {
		if strings.TrimSpace(k) == "" || hasShellMetaOrSpace(k) || strings.Contains(k, "=") {
			return fmt.Errorf("invalid label key %q", k)
		}
		v := r.Labels[k]
		if strings.ContainsAny(v, "\n\r") {
			return fmt.Errorf("labels.%s must not contain newlines", k)
		}
		if reason := profile.CheckInlineSecrets(v); reason != "" {
			return fmt.Errorf("labels.%s: %s", k, reason)
		}
	}

	if r.DefaultNoiseScore != 0 && (r.DefaultNoiseScore < 10 || r.DefaultNoiseScore > 95) {
		return fmt.Errorf("default_noise_score must be between 10 and 95 (got %d)", r.DefaultNoiseScore)
	}
	return nil
}

func hasShellMetaOrSpace(s string) bool {
	if strings.ContainsAny(s, ";|&$`()<>'\"\\\n\r") {
		return true
	}
	for _, r := range s {
		if unicode.IsSpace(r) {
			return true
		}
	}
	return false
}

// MarshalYAML serializes the Recipe into deterministic, human-readable YAML.
func (r *Recipe) MarshalYAML() string {
	var b strings.Builder
	fmt.Fprintf(&b, "name: %s\n", config.QuoteYAMLString(r.Name))
	fmt.Fprintf(&b, "from: %s\n", config.QuoteYAMLString(r.From))
	if r.Description != "" {
		fmt.Fprintf(&b, "description: %s\n", config.QuoteYAMLString(r.Description))
	}
	writeYAMLStringSlice(&b, "apt", r.Apt)
	writeYAMLStringSlice(&b, "go", r.Go)
	writeYAMLStringSlice(&b, "uv", r.UV)
	writeYAMLStringMap(&b, "env", r.Env)
	writeYAMLStringMap(&b, "labels", r.Labels)
	if r.DefaultNoiseScore > 0 {
		fmt.Fprintf(&b, "default_noise_score: %d\n", r.DefaultNoiseScore)
	}
	return b.String()
}

func writeYAMLStringSlice(b *strings.Builder, key string, items []string) {
	if len(items) == 0 {
		fmt.Fprintf(b, "%s: []\n", key)
		return
	}
	fmt.Fprintf(b, "%s:\n", key)
	for _, item := range items {
		fmt.Fprintf(b, "  - %s\n", config.QuoteYAMLString(item))
	}
}

func writeYAMLStringMap(b *strings.Builder, key string, m map[string]string) {
	if len(m) == 0 {
		fmt.Fprintf(b, "%s: {}\n", key)
		return
	}
	fmt.Fprintf(b, "%s:\n", key)
	for _, k := range sortedMapKeys(m) {
		fmt.Fprintf(b, "  %s: %s\n", config.QuoteYAMLString(k), config.QuoteYAMLString(m[k]))
	}
}

// Parse parses YAML bytes into a validated Recipe.
func Parse(data []byte) (*Recipe, error) {
	if reason := profile.CheckInlineSecrets(string(data)); reason != "" {
		return nil, fmt.Errorf("recipe validation failed: %s", reason)
	}
	m, err := config.ParseYAML(data)
	if err != nil {
		return nil, fmt.Errorf("parse recipe YAML: %w", err)
	}

	var unknown []string
	for k := range m {
		if !allowedKeys[k] {
			unknown = append(unknown, k)
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		return nil, fmt.Errorf("unknown recipe key(s): %s", strings.Join(unknown, ", "))
	}

	r := &Recipe{}
	if v, ok, err := config.GetString(m, "name"); err != nil {
		return nil, err
	} else if ok {
		r.Name = v
	}
	if v, ok, err := config.GetString(m, "from"); err != nil {
		return nil, err
	} else if ok {
		r.From = v
	}
	if v, ok, err := config.GetString(m, "description"); err != nil {
		return nil, err
	} else if ok {
		r.Description = v
	}
	if v, ok, err := config.GetStringSlice(m, "apt"); err != nil {
		return nil, err
	} else if ok {
		r.Apt = v
	}
	if v, ok, err := config.GetStringSlice(m, "go"); err != nil {
		return nil, err
	} else if ok {
		r.Go = v
	}
	if v, ok, err := config.GetStringSlice(m, "uv"); err != nil {
		return nil, err
	} else if ok {
		r.UV = v
	}
	if v, ok, err := config.GetStringMap(m, "env"); err != nil {
		return nil, err
	} else if ok {
		r.Env = v
	}
	if v, ok, err := config.GetStringMap(m, "labels"); err != nil {
		return nil, err
	} else if ok {
		r.Labels = v
	}
	if raw, ok := m["default_noise_score"]; ok && raw != nil {
		switch v := raw.(type) {
		case int:
			r.DefaultNoiseScore = v
		case int64:
			r.DefaultNoiseScore = int(v)
		case string:
			n, err := strconv.Atoi(strings.TrimSpace(v))
			if err != nil {
				return nil, fmt.Errorf("field %q must be an integer", "default_noise_score")
			}
			r.DefaultNoiseScore = n
		default:
			return nil, fmt.Errorf("field %q must be an integer", "default_noise_score")
		}
	}

	if err := r.Validate(); err != nil {
		return nil, err
	}
	return r, nil
}

// Save validates and writes r as <dir>/<r.Name>.yml with 0600 permissions.
func Save(dir string, r *Recipe, force bool) (string, error) {
	if err := r.Validate(); err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return "", fmt.Errorf("create recipes directory %s: %w", dir, err)
	}
	target := filepath.Join(dir, r.Name+".yml")
	if !force {
		if _, err := os.Stat(target); err == nil {
			return "", fmt.Errorf("recipe already exists at %s (use --force to overwrite)", target)
		}
	}
	if err := os.WriteFile(target, []byte(r.MarshalYAML()), 0o600); err != nil {
		return "", fmt.Errorf("write recipe %s: %w", target, err)
	}
	return target, nil
}

// Load reads, parses, and validates a recipe YAML file.
func Load(path string) (*Recipe, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read recipe %s: %w", path, err)
	}
	return Parse(data)
}

// Resolve resolves a recipe by direct file path or by name under dir (<name>.yml / <name>.yaml).
func Resolve(dir, nameOrPath string) (string, error) {
	ref := strings.TrimSpace(nameOrPath)
	if ref == "" {
		return "", errors.New("recipe name or path is required")
	}
	if info, err := os.Stat(ref); err == nil && !info.IsDir() {
		return ref, nil
	}
	if !strings.ContainsAny(ref, `/\`) {
		for _, cand := range []string{
			filepath.Join(dir, ref+".yml"),
			filepath.Join(dir, ref+".yaml"),
			filepath.Join(dir, ref),
		} {
			if info, err := os.Stat(cand); err == nil && !info.IsDir() {
				return cand, nil
			}
		}
	}
	return "", fmt.Errorf("recipe %q not found in %s", ref, dir)
}

// List loads all valid recipes from dir sorted by Name.
func List(dir string) ([]*Recipe, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read recipes dir %s: %w", dir, err)
	}
	var out []*Recipe
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		ext := strings.ToLower(filepath.Ext(entry.Name()))
		if ext != ".yml" && ext != ".yaml" {
			continue
		}
		fullPath := filepath.Join(dir, entry.Name())
		r, err := Load(fullPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "warning: skipping invalid recipe %s: %v\n", entry.Name(), err)
			continue
		}
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Name < out[j].Name
	})
	return out, nil
}

// RenderContainerfile produces a deterministic Containerfile/Dockerfile for r.
func RenderContainerfile(r *Recipe, baseImageRef, targetTag string) string {
	if baseImageRef == "" {
		baseImageRef = r.From
	}
	if targetTag == "" {
		targetTag = fmt.Sprintf("aits/%s:latest", r.Name)
	}

	var b strings.Builder
	fmt.Fprintf(&b, "FROM %s\n\n", baseImageRef)
	fmt.Fprintf(&b, "LABEL aits.image.recipe=%s\n", strconv.Quote(r.Name))
	for _, k := range sortedMapKeys(r.Labels) {
		if k == "aits.image.recipe" {
			continue
		}
		fmt.Fprintf(&b, "LABEL %s=%s\n", k, strconv.Quote(r.Labels[k]))
	}
	if len(r.Env) > 0 {
		b.WriteByte('\n')
		for _, k := range sortedMapKeys(r.Env) {
			fmt.Fprintf(&b, "ENV %s=%s\n", k, strconv.Quote(r.Env[k]))
		}
	}

	if len(r.Apt) > 0 {
		fmt.Fprintf(&b, "\nRUN apt-get update && apt-get install -y --no-install-recommends -- %s && rm -rf /var/lib/apt/lists/*\n", strings.Join(r.Apt, " "))
	}
	if len(r.UV) > 0 {
		steps := make([]string, 0, len(r.UV)+1)
		for _, pkg := range r.UV {
			steps = append(steps, "uv tool install --python 3.12 -- "+posixSingleQuote(pkg))
		}
		steps = append(steps, "uv cache clean")
		fmt.Fprintf(&b, "\nRUN %s\n", strings.Join(steps, " && "))
	}
	if len(r.Go) > 0 {
		steps := make([]string, 0, len(r.Go)+1)
		for _, pkg := range r.Go {
			steps = append(steps, "go install "+pkg)
		}
		steps = append(steps, "go clean -cache -modcache")
		fmt.Fprintf(&b, "\nRUN %s\n", strings.Join(steps, " && "))
	}

	seedB64 := base64.StdEncoding.EncodeToString([]byte(manifestSeedJSON(r, baseImageRef, targetTag)))
	pyCmd := `import base64,datetime,json,os,shutil;` +
		`seed=json.loads(base64.b64decode("` + seedB64 + `"));` +
		`noise=seed["noise_score"];` +
		`tools={};` +
		`[tools.setdefault(t["name"],{"name":t["name"],"source":t["source"],"package":t["package"],"binary_path":shutil.which(t["name"]) or t["binary_path"],"category":"custom","noise_score":noise}) for t in seed["declared"]];` +
		`bd="/opt/tools/bin";` +
		`[(tools[fn].__setitem__("binary_path",os.path.join(bd,fn)) if fn in tools and not tools[fn]["binary_path"] else tools.setdefault(fn,{"name":fn,"source":"bin","package":fn,"binary_path":os.path.join(bd,fn),"category":"custom","noise_score":noise})) for fn in (sorted(os.listdir(bd)) if os.path.isdir(bd) else []) if os.path.isfile(os.path.join(bd,fn)) and os.access(os.path.join(bd,fn),os.X_OK)];` +
		`os.makedirs("/etc/aits",exist_ok=True);` +
		`p="/etc/aits/tool-manifest.json";` +
		`open(p,"w").write(json.dumps({"schema_version":1,"image":seed["image"],"base":seed["base"],"generated_at":datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),"tools":list(tools.values())},indent=2)+"\n");` +
		`os.chmod(p,0o644)`

	fmt.Fprintf(&b, "\nRUN python3 -c '%s'\n", pyCmd)
	return b.String()
}

// ExportHostManifest writes the host-side tool manifest JSON under
// <baseDir>/tool-manifests/<r.Name>.json with 0600 permissions.
func ExportHostManifest(r *Recipe, baseImageRef, targetTag, baseDir string) (string, error) {
	if err := r.Validate(); err != nil {
		return "", err
	}
	if baseImageRef == "" {
		baseImageRef = r.From
	}
	if targetTag == "" {
		targetTag = fmt.Sprintf("aits/%s:latest", r.Name)
	}
	manifest := ToolManifest{
		SchemaVersion: 1,
		Image:         targetTag,
		Base:          baseImageRef,
		GeneratedAt:   time.Now().UTC().Format(time.RFC3339),
		Tools:         declaredManifestEntries(r),
	}
	dir := ToolManifestsDir(baseDir)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return "", fmt.Errorf("create tool-manifests directory %s: %w", dir, err)
	}
	outPath := filepath.Join(dir, r.Name+".json")
	data, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return "", fmt.Errorf("marshal tool manifest: %w", err)
	}
	data = append(data, '\n')
	if err := os.WriteFile(outPath, data, 0o600); err != nil {
		return "", fmt.Errorf("write tool manifest %s: %w", outPath, err)
	}
	return outPath, nil
}

func declaredManifestEntries(r *Recipe) []ManifestEntry {
	noise := r.EffectiveNoiseScore()
	seen := make(map[string]bool)
	out := make([]ManifestEntry, 0, len(r.Apt)+len(r.Go)+len(r.UV))
	add := func(source, pkg, binDir string) {
		name := toolStem(source, pkg)
		if name == "" || seen[name] {
			return
		}
		seen[name] = true
		binPath := ""
		if binDir != "" {
			binPath = binDir + "/" + name
		}
		out = append(out, ManifestEntry{
			Name:       name,
			Source:     source,
			Package:    pkg,
			BinaryPath: binPath,
			Category:   "custom",
			NoiseScore: noise,
		})
	}
	for _, pkg := range r.Apt {
		add("apt", pkg, "/usr/bin")
	}
	for _, pkg := range r.Go {
		add("go", pkg, "/opt/tools/bin")
	}
	for _, pkg := range r.UV {
		add("uv", pkg, "/opt/tools/bin")
	}
	return out
}

func manifestSeedJSON(r *Recipe, baseImageRef, targetTag string) string {
	type seed struct {
		Image      string          `json:"image"`
		Base       string          `json:"base"`
		NoiseScore int             `json:"noise_score"`
		Declared   []ManifestEntry `json:"declared"`
	}
	raw, _ := json.Marshal(seed{
		Image:      targetTag,
		Base:       baseImageRef,
		NoiseScore: r.EffectiveNoiseScore(),
		Declared:   declaredManifestEntries(r),
	})
	// Escape single quotes so payload embeds safely inside python3 -c '...'.
	return strings.ReplaceAll(string(raw), "'", `\u0027`)
}

var goMajorVersionSegRe = regexp.MustCompile(`^v[0-9]+$`)

func toolStem(source, pkg string) string {
	s := strings.TrimSpace(pkg)
	if s == "" {
		return ""
	}
	switch source {
	case "go":
		if idx := strings.IndexByte(s, '@'); idx >= 0 {
			s = s[:idx]
		}
		s = strings.TrimSuffix(s, "/")
		parts := strings.Split(s, "/")
		last := parts[len(parts)-1]
		if len(parts) >= 2 && goMajorVersionSegRe.MatchString(last) {
			return parts[len(parts)-2]
		}
		return last
	case "uv":
		// Handle "name @ git+https://..." or "name[extra]==1.2.3".
		if idx := strings.IndexAny(s, "=<>!~[;@"); idx >= 0 {
			prefix := strings.TrimSpace(s[:idx])
			if prefix != "" && !strings.Contains(prefix, "://") && !strings.HasPrefix(prefix, "git+") {
				return prefix
			}
		}
		// Fallback for bare VCS URLs like git+https://github.com/org/repo.git@main
		if idx := strings.IndexAny(s, "@#"); idx >= 0 {
			s = s[:idx]
		}
		s = strings.TrimSuffix(strings.TrimSuffix(s, "/"), ".git")
		if slash := strings.LastIndexByte(s, '/'); slash >= 0 {
			s = s[slash+1:]
		}
		return s
	case "apt":
		if idx := strings.IndexAny(s, "=/:"); idx >= 0 {
			s = s[:idx]
		}
		return strings.TrimSpace(s)
	default:
		return s
	}
}

func posixSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func sortedMapKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
