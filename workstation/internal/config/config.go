package config

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

// PathsConfig holds the standard AITS Workstation host directories.
type PathsConfig struct {
	BaseDir     string
	Workspaces  string
	MyResources string
	Resources   string
	Profiles    string
	Sentinel    string
}

// Config represents the global AITS Workstation configuration (~/.aits/config.yml).
type Config struct {
	Runtime       string
	DefaultImage  string
	Shell         string
	Network       string
	Timezone      string
	Log           bool
	LogMethod     string
	LogCompress   bool
	AutoUpdate    bool
	Paths         PathsConfig
	DefaultMounts []string
	DefaultEnv    map[string]string
}

// BaseDir returns ~/.aits (or $AITS_HOME if set).
func BaseDir() (string, error) {
	if override := strings.TrimSpace(os.Getenv("AITS_HOME")); override != "" {
		return filepath.Clean(override), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	return filepath.Join(home, ".aits"), nil
}

// ConfigPath returns the default global config path (~/.aits/config.yml).
func ConfigPath() (string, error) {
	base, err := BaseDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "config.yml"), nil
}

// DefaultConfig builds a Config populated with safe, ergonomic defaults.
func DefaultConfig() (*Config, error) {
	base, err := BaseDir()
	if err != nil {
		return nil, err
	}
	tz := strings.TrimSpace(os.Getenv("TZ"))
	if tz == "" {
		tz = "UTC"
	}
	return &Config{
		Runtime:      "auto",
		DefaultImage: "aits/base:latest",
		Shell:        "/usr/bin/fish",
		Network:      "bridge",
		Timezone:     tz,
		Log:          false,
		LogMethod:    "asciinema",
		LogCompress:  false,
		AutoUpdate:   false,
		Paths: PathsConfig{
			BaseDir:     base,
			Workspaces:  filepath.Join(base, "workspaces"),
			MyResources: filepath.Join(base, "my-resources"),
			Resources:   filepath.Join(base, "resources"),
			Profiles:    filepath.Join(base, "profiles"),
			Sentinel:    filepath.Join(base, "sentinel"),
		},
		DefaultMounts: []string{},
		DefaultEnv:    map[string]string{},
	}, nil
}

// ExpandPath expands a leading ~/ to the user's home directory.
func ExpandPath(p string) string {
	if p == "" {
		return ""
	}
	if p == "~" || strings.HasPrefix(p, "~/") {
		home, err := os.UserHomeDir()
		if err == nil {
			if p == "~" {
				return home
			}
			return filepath.Join(home, p[2:])
		}
	}
	return filepath.Clean(p)
}

// Load reads config from path, merging values over DefaultConfig.
// If the file does not exist, DefaultConfig is returned without error.
func Load(path string) (*Config, error) {
	cfg, err := DefaultConfig()
	if err != nil {
		return nil, err
	}
	if path == "" {
		path, err = ConfigPath()
		if err != nil {
			return nil, err
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return cfg, nil
		}
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	parsed, err := ParseYAML(data)
	if err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	if err := applyConfigMap(cfg, parsed); err != nil {
		return nil, fmt.Errorf("invalid config %s: %w", path, err)
	}
	return cfg, nil
}

func applyConfigMap(cfg *Config, m map[string]any) error {
	if v, ok, err := GetString(m, "runtime"); err != nil {
		return err
	} else if ok {
		v = strings.ToLower(strings.TrimSpace(v))
		if v != "" && v != "auto" && v != "docker" && v != "podman" {
			return fmt.Errorf("runtime must be one of auto, docker, podman (got %q)", v)
		}
		cfg.Runtime = v
	}
	if v, ok, err := GetString(m, "default_image"); err != nil {
		return err
	} else if ok && v != "" {
		cfg.DefaultImage = v
	}
	if v, ok, err := GetString(m, "shell"); err != nil {
		return err
	} else if ok && v != "" {
		cfg.Shell = v
	}
	if v, ok, err := GetString(m, "network"); err != nil {
		return err
	} else if ok && v != "" {
		cfg.Network = v
	}
	if v, ok, err := GetString(m, "timezone"); err != nil {
		return err
	} else if ok && v != "" {
		cfg.Timezone = v
	}
	if v, ok, err := GetBool(m, "log"); err != nil {
		return err
	} else if ok {
		cfg.Log = v
	}
	if v, ok, err := GetString(m, "log_method"); err != nil {
		return err
	} else if ok && v != "" {
		if v != "script" && v != "asciinema" {
			return fmt.Errorf("log_method must be script or asciinema (got %q)", v)
		}
		cfg.LogMethod = v
	}
	if v, ok, err := GetBool(m, "log_compress"); err != nil {
		return err
	} else if ok {
		cfg.LogCompress = v
	}
	if v, ok, err := GetBool(m, "auto_update"); err != nil {
		return err
	} else if ok {
		cfg.AutoUpdate = v
	}
	if v, ok, err := GetStringSlice(m, "default_mounts"); err != nil {
		return err
	} else if ok {
		cfg.DefaultMounts = v
	}
	if v, ok, err := GetStringMap(m, "default_env"); err != nil {
		return err
	} else if ok {
		cfg.DefaultEnv = v
	}

	if rawPaths, exists := m["paths"]; exists && rawPaths != nil {
		pm, ok := rawPaths.(map[string]any)
		if !ok {
			return fmt.Errorf("field \"paths\" must be a map")
		}
		if v, ok, err := GetString(pm, "workspaces"); err != nil {
			return err
		} else if ok && v != "" {
			cfg.Paths.Workspaces = ExpandPath(v)
		}
		if v, ok, err := GetString(pm, "my_resources"); err != nil {
			return err
		} else if ok && v != "" {
			cfg.Paths.MyResources = ExpandPath(v)
		}
		if v, ok, err := GetString(pm, "resources"); err != nil {
			return err
		} else if ok && v != "" {
			cfg.Paths.Resources = ExpandPath(v)
		}
		if v, ok, err := GetString(pm, "profiles"); err != nil {
			return err
		} else if ok && v != "" {
			cfg.Paths.Profiles = ExpandPath(v)
		}
		if v, ok, err := GetString(pm, "sentinel"); err != nil {
			return err
		} else if ok && v != "" {
			cfg.Paths.Sentinel = ExpandPath(v)
		}
	}
	return nil
}

// MarshalYAML renders a human-friendly, commented YAML representation of Config.
func (c *Config) MarshalYAML() string {
	var b strings.Builder
	b.WriteString("# AITS Workstation global configuration\n")
	b.WriteString("# Managed by `aits config`\n\n")
	fmt.Fprintf(&b, "runtime: %s\n", QuoteYAMLString(c.Runtime))
	fmt.Fprintf(&b, "default_image: %s\n", QuoteYAMLString(c.DefaultImage))
	fmt.Fprintf(&b, "shell: %s\n", QuoteYAMLString(c.Shell))
	fmt.Fprintf(&b, "network: %s\n", QuoteYAMLString(c.Network))
	fmt.Fprintf(&b, "timezone: %s\n", QuoteYAMLString(c.Timezone))
	fmt.Fprintf(&b, "log: %t\n", c.Log)
	fmt.Fprintf(&b, "log_method: %s\n", QuoteYAMLString(c.LogMethod))
	fmt.Fprintf(&b, "log_compress: %t\n", c.LogCompress)
	fmt.Fprintf(&b, "auto_update: %t\n\n", c.AutoUpdate)

	b.WriteString("paths:\n")
	fmt.Fprintf(&b, "  workspaces: %s\n", QuoteYAMLString(c.Paths.Workspaces))
	fmt.Fprintf(&b, "  my_resources: %s\n", QuoteYAMLString(c.Paths.MyResources))
	fmt.Fprintf(&b, "  resources: %s\n", QuoteYAMLString(c.Paths.Resources))
	fmt.Fprintf(&b, "  profiles: %s\n", QuoteYAMLString(c.Paths.Profiles))
	fmt.Fprintf(&b, "  sentinel: %s\n\n", QuoteYAMLString(c.Paths.Sentinel))

	if len(c.DefaultMounts) == 0 {
		b.WriteString("default_mounts: []\n")
	} else {
		b.WriteString("default_mounts:\n")
		for _, m := range c.DefaultMounts {
			fmt.Fprintf(&b, "  - %s\n", QuoteYAMLString(m))
		}
	}

	if len(c.DefaultEnv) == 0 {
		b.WriteString("default_env: {}\n")
	} else {
		b.WriteString("default_env:\n")
		keys := make([]string, 0, len(c.DefaultEnv))
		for k := range c.DefaultEnv {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(&b, "  %s: %s\n", QuoteYAMLString(k), QuoteYAMLString(c.DefaultEnv[k]))
		}
	}
	return b.String()
}

// Save writes cfg to path with 0600 permissions, creating parent directories.
func Save(path string, cfg *Config) error {
	if path == "" {
		var err error
		path, err = ConfigPath()
		if err != nil {
			return err
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return fmt.Errorf("create config directory: %w", err)
	}
	return os.WriteFile(path, []byte(cfg.MarshalYAML()), 0o600)
}

// EnsureDirs creates all standard AITS host directories.
func EnsureDirs(cfg *Config) error {
	dirs := []string{
		cfg.Paths.BaseDir,
		cfg.Paths.Workspaces,
		cfg.Paths.MyResources,
		cfg.Paths.Resources,
		cfg.Paths.Profiles,
		cfg.Paths.Sentinel,
	}
	for _, d := range dirs {
		if d == "" {
			continue
		}
		if err := os.MkdirAll(d, 0o750); err != nil {
			return fmt.Errorf("create directory %s: %w", d, err)
		}
	}
	return nil
}

// Init initializes the config file and standard directories.
// Returns (cfg, created, err). If the file already exists and force is false,
// it loads and returns the existing config with created=false.
func Init(path string, force bool) (*Config, bool, error) {
	if path == "" {
		var err error
		path, err = ConfigPath()
		if err != nil {
			return nil, false, err
		}
	}
	if !force {
		if _, err := os.Stat(path); err == nil {
			cfg, err := Load(path)
			if err != nil {
				return nil, false, err
			}
			if err := EnsureDirs(cfg); err != nil {
				return nil, false, err
			}
			return cfg, false, nil
		}
	}
	cfg, err := DefaultConfig()
	if err != nil {
		return nil, false, err
	}
	if err := EnsureDirs(cfg); err != nil {
		return nil, false, err
	}
	if err := Save(path, cfg); err != nil {
		return nil, false, err
	}
	return cfg, true, nil
}

// DetectRuntime selects the container runtime ("podman" or "docker").
// If preferred is "auto" or empty, it checks podman first, then docker.
func DetectRuntime(preferred string, lookPath func(string) (string, error)) (string, error) {
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	pref := strings.ToLower(strings.TrimSpace(preferred))
	switch pref {
	case "", "auto":
		if _, err := lookPath("podman"); err == nil {
			return "podman", nil
		}
		if _, err := lookPath("docker"); err == nil {
			return "docker", nil
		}
		return "", errors.New("no container runtime found in PATH (install podman or docker)")
	case "podman", "docker":
		if _, err := lookPath(pref); err != nil {
			return "", fmt.Errorf("configured runtime %q not found in PATH: %w", pref, err)
		}
		return pref, nil
	default:
		return "", fmt.Errorf("unsupported container runtime %q (expected auto, podman, or docker)", preferred)
	}
}
