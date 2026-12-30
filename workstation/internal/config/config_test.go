package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseYAML_ScalarsListsNestedMapsComments(t *testing.T) {
	input := `
# Top-level comment
runtime: podman # inline comment
default_image: "aits/ad:latest"
shell: '/bin/zsh'
log: true
port: 6080
empty_list: []
empty_map: {}
inline_list: [NET_ADMIN, "NET_RAW", 'SYS_PTRACE']
paths:
  workspaces: /tmp/ws
  resources: "/opt/res#1" # hash inside quotes preserved
mounts:
  - /host/a:/ctr/a:ro
  - /host/b:/ctr/b
env:
  EDITOR: nvim
  TERM: "xterm-256color"
`
	m, err := ParseYAML([]byte(input))
	if err != nil {
		t.Fatalf("ParseYAML failed: %v", err)
	}

	if got, _, _ := GetString(m, "runtime"); got != "podman" {
		t.Errorf("runtime = %q, want podman", got)
	}
	if got, _, _ := GetString(m, "default_image"); got != "aits/ad:latest" {
		t.Errorf("default_image = %q, want aits/ad:latest", got)
	}
	if got, _, _ := GetString(m, "shell"); got != "/bin/zsh" {
		t.Errorf("shell = %q, want /bin/zsh", got)
	}
	if got, ok, err := GetBool(m, "log"); err != nil || !ok || !got {
		t.Errorf("log = %v, %v, %v; want true", got, ok, err)
	}
	if m["port"] != 6080 {
		t.Errorf("port = %#v, want 6080", m["port"])
	}

	inlineList, ok, err := GetStringSlice(m, "inline_list")
	if err != nil || !ok || len(inlineList) != 3 || inlineList[0] != "NET_ADMIN" || inlineList[2] != "SYS_PTRACE" {
		t.Errorf("inline_list = %#v, ok=%v, err=%v", inlineList, ok, err)
	}

	paths := m["paths"].(map[string]any)
	if paths["resources"] != "/opt/res#1" {
		t.Errorf("paths.resources = %q, want /opt/res#1", paths["resources"])
	}

	mounts, ok, err := GetStringSlice(m, "mounts")
	if err != nil || !ok || len(mounts) != 2 || mounts[0] != "/host/a:/ctr/a:ro" {
		t.Errorf("mounts = %#v, ok=%v, err=%v", mounts, ok, err)
	}

	env, ok, err := GetStringMap(m, "env")
	if err != nil || !ok || env["EDITOR"] != "nvim" || env["TERM"] != "xterm-256color" {
		t.Errorf("env = %#v, ok=%v, err=%v", env, ok, err)
	}
}

func TestParseYAML_RejectsTabs(t *testing.T) {
	_, err := ParseYAML([]byte("paths:\n\tworkspaces: /tmp\n"))
	if err == nil || !strings.Contains(err.Error(), "tabs") {
		t.Fatalf("expected tab error, got %v", err)
	}
}

func TestConfig_InitSaveLoadRoundTrip(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("AITS_HOME", tmp)

	cfgPath := filepath.Join(tmp, "config.yml")
	cfg, created, err := Init(cfgPath, false)
	if err != nil {
		t.Fatalf("Init failed: %v", err)
	}
	if !created {
		t.Fatalf("expected created=true on first Init")
	}

	// Verify all standard dirs were created.
	for _, dir := range []string{
		cfg.Paths.Workspaces,
		cfg.Paths.MyResources,
		cfg.Paths.Resources,
		cfg.Paths.Profiles,
		cfg.Paths.Sentinel,
	} {
		if info, err := os.Stat(dir); err != nil || !info.IsDir() {
			t.Errorf("expected directory %s to exist: %v", dir, err)
		}
	}

	// Second Init without force should not overwrite.
	cfg.Runtime = "docker"
	cfg.Log = true
	cfg.LogMethod = "script"
	cfg.DefaultMounts = []string{"/tmp/x:/mnt/x:ro"}
	cfg.DefaultEnv = map[string]string{"FOO": "bar"}
	if err := Save(cfgPath, cfg); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	loaded, created2, err := Init(cfgPath, false)
	if err != nil {
		t.Fatalf("second Init failed: %v", err)
	}
	if created2 {
		t.Errorf("expected created=false on second Init")
	}
	if loaded.Runtime != "docker" || !loaded.Log || loaded.LogMethod != "script" {
		t.Errorf("loaded config mismatch: %+v", loaded)
	}
	if len(loaded.DefaultMounts) != 1 || loaded.DefaultMounts[0] != "/tmp/x:/mnt/x:ro" {
		t.Errorf("DefaultMounts mismatch: %#v", loaded.DefaultMounts)
	}
	if loaded.DefaultEnv["FOO"] != "bar" {
		t.Errorf("DefaultEnv mismatch: %#v", loaded.DefaultEnv)
	}
}

func TestDetectRuntime(t *testing.T) {
	both := func(bin string) (string, error) { return "/usr/bin/" + bin, nil }
	onlyDocker := func(bin string) (string, error) {
		if bin == "docker" {
			return "/usr/bin/docker", nil
		}
		return "", errors.New("not found")
	}
	none := func(string) (string, error) { return "", errors.New("not found") }

	if rt, err := DetectRuntime("auto", both); err != nil || rt != "podman" {
		t.Errorf("auto with both = %q, %v; want podman", rt, err)
	}
	if rt, err := DetectRuntime("auto", onlyDocker); err != nil || rt != "docker" {
		t.Errorf("auto with docker only = %q, %v; want docker", rt, err)
	}
	if rt, err := DetectRuntime("docker", both); err != nil || rt != "docker" {
		t.Errorf("explicit docker = %q, %v; want docker", rt, err)
	}
	if _, err := DetectRuntime("podman", onlyDocker); err == nil {
		t.Errorf("expected error when configured podman is missing")
	}
	if _, err := DetectRuntime("auto", none); err == nil {
		t.Errorf("expected error when no runtime is found")
	}
	if _, err := DetectRuntime("containerd", both); err == nil {
		t.Errorf("expected error for unsupported runtime")
	}
}

func TestQuoteYAMLString_LeadingDash(t *testing.T) {
	for _, in := range []string{"- item", "-"} {
		q := QuoteYAMLString(in)
		if !strings.HasPrefix(q, `"`) {
			t.Fatalf("QuoteYAMLString(%q) = %q, want quoted", in, q)
		}
		m, err := ParseYAML([]byte("val: " + q + "\n"))
		if err != nil {
			t.Fatalf("ParseYAML(%q): %v", q, err)
		}
		got, ok, err := GetString(m, "val")
		if err != nil || !ok || got != in {
			t.Fatalf("round-trip failed: got=(%q,%v,%v) want=%q", got, ok, err, in)
		}
	}
}

func TestConfig_LoadIgnoresLegacyAutoUpdate(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("AITS_HOME", tmp)
	cfgPath := filepath.Join(tmp, "config.yml")
	if err := os.WriteFile(cfgPath, []byte("runtime: docker\nauto_update: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load with legacy auto_update failed: %v", err)
	}
	if cfg.Runtime != "docker" {
		t.Errorf("runtime = %q, want docker", cfg.Runtime)
	}
	if strings.Contains(cfg.MarshalYAML(), "auto_update") {
		t.Errorf("MarshalYAML unexpectedly emitted removed auto_update key")
	}
}
