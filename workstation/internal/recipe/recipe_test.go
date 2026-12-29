package recipe

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestRecipeDirs(t *testing.T) {
	if got := RecipesDir("/tmp/aits"); got != filepath.Join("/tmp/aits", "images") {
		t.Errorf("RecipesDir = %q", got)
	}
	if got := ToolManifestsDir("/tmp/aits"); got != filepath.Join("/tmp/aits", "tool-manifests") {
		t.Errorf("ToolManifestsDir = %q", got)
	}
}

func TestRecipeYAMLRoundTripSaveLoadResolveList(t *testing.T) {
	tmp := t.TempDir()
	dir := RecipesDir(tmp)

	orig := &Recipe{
		Name:        "redteam-web",
		From:        "web",
		Description: "Custom web recon stack",
		Apt:         []string{"sqlmap", "nikto"},
		Go:          []string{"github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"},
		UV:          []string{"impacket==0.12.0", "mitmproxy"},
		Env: map[string]string{
			"HTTP_PROXY_PORT": "8080",
			"TOOL_HOME":       "/opt/tools",
		},
		Labels: map[string]string{
			"org.aits.team": "alpha",
		},
		DefaultNoiseScore: 65,
	}

	path, err := Save(dir, orig, false)
	if err != nil {
		t.Fatalf("Save: %v", err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat saved recipe: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("recipe perms = %o, want 0600", fi.Mode().Perm())
	}

	// Refuses overwrite without force.
	if _, err := Save(dir, orig, false); err == nil {
		t.Fatalf("expected overwrite error when force=false")
	}
	if _, err := Save(dir, orig, true); err != nil {
		t.Fatalf("expected overwrite to succeed when force=true: %v", err)
	}

	resolvedByName, err := Resolve(dir, "redteam-web")
	if err != nil || resolvedByName != path {
		t.Fatalf("Resolve by name = (%q, %v), want %q", resolvedByName, err, path)
	}
	resolvedByPath, err := Resolve(dir, path)
	if err != nil || resolvedByPath != path {
		t.Fatalf("Resolve by path = (%q, %v), want %q", resolvedByPath, err, path)
	}

	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !reflect.DeepEqual(loaded, orig) {
		t.Errorf("round-trip mismatch:\ngot:  %+v\nwant: %+v", loaded, orig)
	}

	second := &Recipe{Name: "ad-custom", From: "ad", Apt: []string{"bloodhound"}}
	if _, err := Save(dir, second, false); err != nil {
		t.Fatalf("Save second: %v", err)
	}
	list, err := List(dir)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(list) != 2 || list[0].Name != "ad-custom" || list[1].Name != "redteam-web" {
		t.Errorf("unexpected List output: %+v", list)
	}
}

func TestRecipeValidationRejectsBadInputsAndSecrets(t *testing.T) {
	cases := []struct {
		name   string
		recipe Recipe
		want   string
	}{
		{
			name:   "bad name uppercase",
			recipe: Recipe{Name: "BadName", From: "base"},
			want:   "invalid recipe name",
		},
		{
			name:   "bad name leading dash",
			recipe: Recipe{Name: "-bad", From: "base"},
			want:   "invalid recipe name",
		},
		{
			name:   "empty from",
			recipe: Recipe{Name: "ok-1", From: ""},
			want:   "invalid from image",
		},
		{
			name:   "from with shell meta",
			recipe: Recipe{Name: "ok-1", From: "base;rm -rf /"},
			want:   "invalid from image",
		},
		{
			name:   "apt shell injection",
			recipe: Recipe{Name: "ok-1", From: "base", Apt: []string{"nmap;curl evil.com"}},
			want:   "invalid apt entry",
		},
		{
			name:   "go pipe injection",
			recipe: Recipe{Name: "ok-1", From: "base", Go: []string{"example.com/cmd|sh"}},
			want:   "invalid go entry",
		},
		{
			name:   "uv subshell injection",
			recipe: Recipe{Name: "ok-1", From: "base", UV: []string{"$(id)"}},
			want:   "invalid uv entry",
		},
		{
			name:   "uv redirect injection",
			recipe: Recipe{Name: "ok-1", From: "base", UV: []string{"certipy-ad>4.8"}},
			want:   "invalid uv entry",
		},
		{
			name:   "apt leading dash option injection",
			recipe: Recipe{Name: "ok-1", From: "base", Apt: []string{"-o=APT::Update::Pre-Invoke::=id"}},
			want:   "invalid apt entry",
		},
		{
			name:   "go hash comment injection",
			recipe: Recipe{Name: "ok-1", From: "base", Go: []string{"example.com/tool#comment"}},
			want:   "invalid go entry",
		},
		{
			name:   "uv leading dash",
			recipe: Recipe{Name: "ok-1", From: "base", UV: []string{"--index-url=http://evil"}},
			want:   "invalid uv entry",
		},
		{
			name:   "apt glob char",
			recipe: Recipe{Name: "ok-1", From: "base", Apt: []string{"nmap*"}},
			want:   "glob characters",
		},
		{
			name:   "go glob char",
			recipe: Recipe{Name: "ok-1", From: "base", Go: []string{"example.com/cmd/[a]"}},
			want:   "glob characters",
		},
		{
			name:   "label key with equals",
			recipe: Recipe{Name: "ok-1", From: "base", Labels: map[string]string{"a=b": "c"}},
			want:   "invalid label key",
		},
		{
			name:   "bad env key",
			recipe: Recipe{Name: "ok-1", From: "base", Env: map[string]string{"1BAD": "x"}},
			want:   "invalid env key",
		},
		{
			name:   "env newline",
			recipe: Recipe{Name: "ok-1", From: "base", Env: map[string]string{"FOO": "bar\nRUN evil"}},
			want:   "must not contain newlines",
		},
		{
			name:   "env inline password",
			recipe: Recipe{Name: "ok-1", From: "base", Env: map[string]string{"DB_PASSWORD": "supersecretpassword"}},
			want:   "inline secret",
		},
		{
			name:   "env api key token",
			recipe: Recipe{Name: "ok-1", From: "base", Env: map[string]string{"MY_VAR": "ghp_1234567890abcdefghij1234567890"}},
			want:   "GitHub token",
		},
		{
			name:   "env pem header",
			recipe: Recipe{Name: "ok-1", From: "base", Env: map[string]string{"KEY_DATA": "-----BEGIN RSA PRIVATE KEY-----"}},
			want:   "PEM",
		},
		{
			name:   "noise too low",
			recipe: Recipe{Name: "ok-1", From: "base", DefaultNoiseScore: 5},
			want:   "between 10 and 95",
		},
		{
			name:   "noise too high",
			recipe: Recipe{Name: "ok-1", From: "base", DefaultNoiseScore: 99},
			want:   "between 10 and 95",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.recipe.Validate()
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %q, want substring %q", err.Error(), tc.want)
			}
		})
	}
}

func TestRenderContainerfileAndExportHostManifest(t *testing.T) {
	r := &Recipe{
		Name: "web-custom",
		From: "web",
		Apt:  []string{"gobuster", "nikto"},
		Go:   []string{"github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest", "github.com/ffuf/ffuf/v2@latest"},
		UV:   []string{"impacket[extras]==0.12.0", "certipy-ad==4.8.2"},
		Env:  map[string]string{"AITS_CUSTOM": "1"},
		Labels: map[string]string{
			"org.aits.purpose": "web",
		},
	}
	if err := r.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}

	cf := RenderContainerfile(r, "localhost/aits/web:latest", "aits/web-custom:latest")
	for _, want := range []string{
		"FROM localhost/aits/web:latest",
		`LABEL aits.image.recipe="web-custom"`,
		`LABEL org.aits.purpose="web"`,
		`ENV AITS_CUSTOM="1"`,
		"RUN apt-get update && apt-get install -y --no-install-recommends -- gobuster nikto && rm -rf /var/lib/apt/lists/*",
		"RUN uv tool install --python 3.12 -- 'impacket[extras]==0.12.0' && uv tool install --python 3.12 -- 'certipy-ad==4.8.2' && uv cache clean",
		"RUN go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest && go install github.com/ffuf/ffuf/v2@latest && go clean -cache -modcache",
		"/etc/aits/tool-manifest.json",
		"python3 -c",
	} {
		if !strings.Contains(cf, want) {
			t.Errorf("Containerfile missing %q:\n%s", want, cf)
		}
	}

	baseDir := t.TempDir()
	outPath, err := ExportHostManifest(r, "localhost/aits/web:latest", "aits/web-custom:latest", baseDir)
	if err != nil {
		t.Fatalf("ExportHostManifest: %v", err)
	}
	wantPath := filepath.Join(baseDir, "tool-manifests", "web-custom.json")
	if outPath != wantPath {
		t.Errorf("manifest path = %q, want %q", outPath, wantPath)
	}
	fi, err := os.Stat(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("manifest perms = %o, want 0600", fi.Mode().Perm())
	}

	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	var m ToolManifest
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatalf("unmarshal manifest: %v", err)
	}
	if m.SchemaVersion != 1 || m.Image != "aits/web-custom:latest" || m.Base != "localhost/aits/web:latest" {
		t.Errorf("unexpected manifest header: %+v", m)
	}
	if _, err := time.Parse(time.RFC3339, m.GeneratedAt); err != nil {
		t.Errorf("invalid generated_at %q: %v", m.GeneratedAt, err)
	}
	if len(m.Tools) != 6 {
		t.Fatalf("expected 6 tools, got %d: %+v", len(m.Tools), m.Tools)
	}
	byName := map[string]ManifestEntry{}
	for _, tool := range m.Tools {
		byName[tool.Name] = tool
		if tool.Category != "custom" || tool.NoiseScore != 55 {
			t.Errorf("unexpected category/noise on %+v", tool)
		}
	}
	if byName["nuclei"].Source != "go" || byName["nuclei"].BinaryPath != "/opt/tools/bin/nuclei" {
		t.Errorf("unexpected nuclei entry: %+v", byName["nuclei"])
	}
	if byName["ffuf"].Source != "go" {
		t.Errorf("expected ffuf stem from v2 module path, got %+v", byName)
	}
	if byName["impacket"].Source != "uv" || byName["impacket"].Package != "impacket[extras]==0.12.0" {
		t.Errorf("unexpected impacket entry: %+v", byName["impacket"])
	}
	if byName["certipy-ad"].Source != "uv" {
		t.Errorf("unexpected certipy-ad entry: %+v", byName["certipy-ad"])
	}
	if byName["gobuster"].Source != "apt" || byName["gobuster"].BinaryPath != "/usr/bin/gobuster" {
		t.Errorf("unexpected gobuster entry: %+v", byName["gobuster"])
	}
}

func TestList_SkipsInvalidRecipes(t *testing.T) {
	dir := RecipesDir(t.TempDir())
	if _, err := Save(dir, &Recipe{Name: "valid-web", From: "web"}, false); err != nil {
		t.Fatalf("Save valid: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "bad.yml"), []byte("unknown_key: 1\n"), 0o600); err != nil {
		t.Fatalf("write bad recipe: %v", err)
	}
	list, err := List(dir)
	if err != nil {
		t.Fatalf("List should skip invalid recipe instead of failing, got: %v", err)
	}
	if len(list) != 1 || list[0].Name != "valid-web" {
		t.Fatalf("expected only valid-web, got %+v", list)
	}
}
