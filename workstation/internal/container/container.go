package container

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/aits/workstation/internal/config"
	"github.com/aits/workstation/internal/profile"
	"github.com/aits/workstation/internal/runtime"
)

const (
	ContainerPrefix  = "aits-"
	LabelManaged     = "aits.managed"
	LabelName        = "aits.name"
	LabelWorkspace   = "aits.workspace"
	LabelProfile     = "aits.profile"
	LabelVPN         = "aits.vpn"
	LabelGUI         = "aits.gui"
	LabelDesktop     = "aits.desktop"
	LabelDesktopPort = "aits.desktop_port"
	LabelDesktopPass = "aits.desktop_password"
	LabelLog         = "aits.log"
	LabelLogMethod   = "aits.log_method"
	LabelShell       = "aits.shell"

	DefaultDesktopPort = 6080
)

var validNameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$`)

// StartOptions specifies how to create or start an engagement container.
type StartOptions struct {
	Name        string
	Image       string
	ProfileRef  string
	VPNPath     string
	GUI         *bool
	Desktop     *bool
	DesktopPort int
	Shell       string
	Log         *bool
	LogMethod   string
	LogCompress *bool
	Network     string
	CWD         bool
	Mounts      []string
	Devices     []string
	Caps        []string
	Env         []string // KEY=VAL pairs from CLI
	Timezone    string
	Detach      bool
}

// EngagementMeta summarizes resolved settings for a container launch.
type EngagementMeta struct {
	EngagementName  string
	ContainerName   string
	Image           string
	WorkspaceHost   string
	ProfileName     string
	VPNHostPath     string
	GUIMode         string // "", "wayland", "x11"
	DesktopEnabled  bool
	DesktopPort     int
	DesktopPassword string
	Shell           string
}

// Manager orchestrates AITS engagement containers.
type Manager struct {
	Config     *config.Config
	Runtime    runtime.Runtime
	EnvLookup  func(string) string
	Stat       func(string) (os.FileInfo, error)
	Getwd      func() (string, error)
	MkdirAll   func(string, os.FileMode) error
	RandReader io.Reader
}

// NewManager creates a Manager with standard OS helpers.
func NewManager(cfg *config.Config, rt runtime.Runtime) *Manager {
	return &Manager{
		Config:     cfg,
		Runtime:    rt,
		EnvLookup:  os.Getenv,
		Stat:       os.Stat,
		Getwd:      os.Getwd,
		MkdirAll:   os.MkdirAll,
		RandReader: rand.Reader,
	}
}

// ValidateName ensures container/engagement names are safe for container engines
// and filesystem workspace paths (prevents path traversal).
func ValidateName(name string) error {
	if name == "" {
		return errors.New("container name is required")
	}
	if !validNameRe.MatchString(name) || strings.Contains(name, "..") {
		return fmt.Errorf("invalid container name %q: must start with alphanumeric and contain only [a-zA-Z0-9_.-]", name)
	}
	return nil
}

// ContainerName normalizes an engagement name to its runtime container name (aits-<name>).
func ContainerName(name string) string {
	if strings.HasPrefix(name, ContainerPrefix) {
		return name
	}
	return ContainerPrefix + name
}

// EngagementName strips the aits- prefix from a runtime container name.
func EngagementName(containerName string) string {
	return strings.TrimPrefix(strings.TrimPrefix(containerName, "/"), ContainerPrefix)
}

// BuildRunSpec merges Global Config < Profile < CLI Flags and assembles the
// complete runtime.RunSpec with workspace, resources, VPN, GUI, desktop, and logging.
func (m *Manager) BuildRunSpec(opts StartOptions) (*runtime.RunSpec, *EngagementMeta, error) {
	engName := EngagementName(opts.Name)
	if err := ValidateName(engName); err != nil {
		return nil, nil, err
	}

	var prof *profile.Profile
	if opts.ProfileRef != "" {
		var err error
		prof, err = profile.Find(m.Config.Paths.Profiles, opts.ProfileRef)
		if err != nil {
			return nil, nil, fmt.Errorf("load profile %q: %w", opts.ProfileRef, err)
		}
	}

	// Merge precedence: CLI > Profile > Config > Defaults.
	image := m.Config.DefaultImage
	network := m.Config.Network
	shell := m.Config.Shell
	timezone := m.Config.Timezone
	logEnabled := m.Config.Log
	logMethod := m.Config.LogMethod
	logCompress := m.Config.LogCompress
	vpnPath := ""
	guiEnabled := false
	desktopEnabled := false

	env := make(map[string]string)
	for k, v := range m.Config.DefaultEnv {
		env[k] = v
	}
	var rawMounts []string
	rawMounts = append(rawMounts, m.Config.DefaultMounts...)
	var devices []string
	var caps []string

	if prof != nil {
		if prof.Image != "" {
			image = prof.Image
		}
		if prof.Network != "" {
			network = prof.Network
		}
		if prof.Shell != "" {
			shell = prof.Shell
		}
		if prof.Timezone != "" {
			timezone = prof.Timezone
		}
		if prof.VPNPath != "" {
			vpnPath = prof.VPNPath
		}
		if prof.GUI != nil {
			guiEnabled = *prof.GUI
		}
		if prof.Desktop != nil {
			desktopEnabled = *prof.Desktop
		}
		if prof.Log != nil {
			logEnabled = *prof.Log
		}
		if prof.LogMethod != "" {
			logMethod = prof.LogMethod
		}
		if prof.LogCompress != nil {
			logCompress = *prof.LogCompress
		}
		for k, v := range prof.Env {
			env[k] = v
		}
		rawMounts = append(rawMounts, prof.Mounts...)
		devices = append(devices, prof.Devices...)
		caps = append(caps, prof.Caps...)
	}

	// CLI overrides.
	if opts.Image != "" {
		image = opts.Image
	}
	if opts.Network != "" {
		network = opts.Network
	}
	if opts.Shell != "" {
		shell = opts.Shell
	}
	if opts.Timezone != "" {
		timezone = opts.Timezone
	}
	if opts.VPNPath != "" {
		vpnPath = opts.VPNPath
	}
	if opts.GUI != nil {
		guiEnabled = *opts.GUI
	}
	if opts.Desktop != nil {
		desktopEnabled = *opts.Desktop
	}
	if opts.Log != nil {
		logEnabled = *opts.Log
	}
	if opts.LogMethod != "" {
		logMethod = opts.LogMethod
	}
	if opts.LogCompress != nil {
		logCompress = *opts.LogCompress
	}
	for _, kv := range opts.Env {
		parts := strings.SplitN(kv, "=", 2)
		if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" {
			return nil, nil, fmt.Errorf("invalid --env %q: expected KEY=VALUE", kv)
		}
		env[parts[0]] = parts[1]
	}
	rawMounts = append(rawMounts, opts.Mounts...)
	devices = append(devices, opts.Devices...)
	caps = append(caps, opts.Caps...)

	if image == "" {
		image = "aits/base:latest"
	}
	if shell == "" {
		shell = "/usr/bin/fish"
	}
	if logMethod == "" {
		logMethod = "asciinema"
	}
	if logMethod != "script" && logMethod != "asciinema" {
		return nil, nil, fmt.Errorf("invalid log method %q: must be script or asciinema", logMethod)
	}

	// Isolation guard: VPN inside a container must NEVER run with --network host
	// because that would mutate the host routing table.
	if vpnPath != "" && strings.EqualFold(network, "host") {
		return nil, nil, errors.New("isolation error: --vpn cannot be combined with --network host (VPN must run in an isolated network namespace)")
	}

	// Workspace path resolution.
	var workspaceHost string
	if opts.CWD {
		wd, err := m.Getwd()
		if err != nil {
			return nil, nil, fmt.Errorf("resolve working directory: %w", err)
		}
		workspaceHost = wd
	} else {
		workspaceHost = filepath.Join(m.Config.Paths.Workspaces, engName)
		if err := m.MkdirAll(workspaceHost, 0o750); err != nil {
			return nil, nil, fmt.Errorf("create workspace directory %s: %w", workspaceHost, err)
		}
	}

	// Ensure shared host directories exist.
	if err := m.MkdirAll(m.Config.Paths.MyResources, 0o750); err != nil {
		return nil, nil, fmt.Errorf("create my-resources directory: %w", err)
	}
	if err := m.MkdirAll(m.Config.Paths.Resources, 0o750); err != nil {
		return nil, nil, fmt.Errorf("create resources directory: %w", err)
	}

	mounts := []runtime.MountSpec{
		{Source: workspaceHost, Target: "/workspace", ReadOnly: false},
		{Source: m.Config.Paths.MyResources, Target: "/opt/my-resources", ReadOnly: false},
		{Source: m.Config.Paths.Resources, Target: "/opt/resources", ReadOnly: true},
	}

	for _, rm := range rawMounts {
		ms, err := parseMountString(rm)
		if err != nil {
			return nil, nil, err
		}
		mounts = append(mounts, ms)
	}

	ctrName := ContainerName(engName)
	labels := map[string]string{
		LabelManaged:   "true",
		LabelName:      engName,
		LabelWorkspace: workspaceHost,
		LabelShell:     shell,
	}
	if prof != nil {
		labels[LabelProfile] = prof.Source + "/" + prof.Name
	}

	env["AITS_CONTAINER"] = engName
	env["AITS_CONTAINER_NAME"] = engName
	env["SHELL"] = shell
	if timezone != "" {
		env["TZ"] = timezone
	}

	// Isolated VPN configuration.
	var vpnHost string
	if vpnPath != "" {
		vpnHost = config.ExpandPath(vpnPath)
		info, err := m.Stat(vpnHost)
		if err != nil {
			return nil, nil, fmt.Errorf("vpn config %s: %w", vpnHost, err)
		}
		if info.IsDir() {
			return nil, nil, fmt.Errorf("vpn config %s is a directory, expected .ovpn or .conf file", vpnHost)
		}
		containerVPNPath := "/etc/aits/vpn/" + filepath.Base(vpnHost)
		mounts = append(mounts, runtime.MountSpec{
			Source:   vpnHost,
			Target:   containerVPNPath,
			ReadOnly: true,
		})
		caps = appendUnique(caps, "NET_ADMIN")
		devices = appendUnique(devices, "/dev/net/tun")
		env["AITS_VPN_CONFIG"] = containerVPNPath
		labels[LabelVPN] = filepath.Base(vpnHost)
	}

	// Native GUI forwarding (Wayland preferred when active, X11 fallback).
	var guiMode string
	if guiEnabled {
		mode, guiMounts, guiEnv, err := m.detectGUI()
		if err != nil {
			return nil, nil, err
		}
		guiMode = mode
		mounts = append(mounts, guiMounts...)
		for k, v := range guiEnv {
			env[k] = v
		}
		labels[LabelGUI] = guiMode
	}

	// Desktop mode (XFCE + noVNC/VNC, bound strictly to 127.0.0.1).
	var ports []runtime.PortSpec
	var desktopPass string
	desktopPort := opts.DesktopPort
	if desktopEnabled {
		if desktopPort <= 0 {
			desktopPort = DefaultDesktopPort
		}
		var err error
		desktopPass, err = generatePassword(m.RandReader, 16)
		if err != nil {
			return nil, nil, fmt.Errorf("generate desktop password: %w", err)
		}
		ports = append(ports, runtime.PortSpec{
			HostIP:        "127.0.0.1",
			HostPort:      desktopPort,
			ContainerPort: DefaultDesktopPort,
			Protocol:      "tcp",
		})
		env["AITS_DESKTOP"] = "1"
		env["AITS_DESKTOP_PORT"] = strconv.Itoa(DefaultDesktopPort)
		env["AITS_NOVNC_PORT"] = strconv.Itoa(DefaultDesktopPort)
		env["AITS_DESKTOP_PASSWORD"] = desktopPass
		labels[LabelDesktop] = "true"
		labels[LabelDesktopPort] = strconv.Itoa(desktopPort)
		labels[LabelDesktopPass] = desktopPass
	}

	// Shell session logging.
	if logEnabled {
		env["AITS_LOG"] = "1"
		env["AITS_LOG_METHOD"] = logMethod
		if logCompress {
			env["AITS_LOG_COMPRESS"] = "1"
		}
		labels[LabelLog] = "true"
		labels[LabelLogMethod] = logMethod
	}

	hostname := engName
	if strings.EqualFold(network, "host") {
		hostname = ""
	}

	spec := &runtime.RunSpec{
		Name:     ctrName,
		Image:    image,
		Hostname: hostname,
		Workdir:  "/workspace",
		Network:  network,
		Env:      env,
		Mounts:   mounts,
		Devices:  devices,
		Caps:     caps,
		Ports:    ports,
		Labels:   labels,
		Detached: true,
	}

	meta := &EngagementMeta{
		EngagementName:  engName,
		ContainerName:   ctrName,
		Image:           image,
		WorkspaceHost:   workspaceHost,
		ProfileName:     labels[LabelProfile],
		VPNHostPath:     vpnHost,
		GUIMode:         guiMode,
		DesktopEnabled:  desktopEnabled,
		DesktopPort:     desktopPort,
		DesktopPassword: desktopPass,
		Shell:           shell,
	}

	return spec, meta, nil
}

func (m *Manager) detectGUI() (string, []runtime.MountSpec, map[string]string, error) {
	// 1. Check Wayland.
	waylandDisplay := strings.TrimSpace(m.EnvLookup("WAYLAND_DISPLAY"))
	xdgRuntime := strings.TrimSpace(m.EnvLookup("XDG_RUNTIME_DIR"))
	if waylandDisplay != "" && xdgRuntime != "" {
		sockPath := filepath.Join(xdgRuntime, waylandDisplay)
		if _, err := m.Stat(sockPath); err == nil {
			ctrRuntimeDir := "/tmp/runtime-aits"
			ctrSock := filepath.Join(ctrRuntimeDir, waylandDisplay)
			return "wayland",
				[]runtime.MountSpec{{Source: sockPath, Target: ctrSock, ReadOnly: false}},
				map[string]string{
					"WAYLAND_DISPLAY": waylandDisplay,
					"XDG_RUNTIME_DIR": ctrRuntimeDir,
					"GDK_BACKEND":     "wayland",
					"QT_QPA_PLATFORM": "wayland",
				},
				nil
		}
	}

	// 2. Fall back to X11.
	display := strings.TrimSpace(m.EnvLookup("DISPLAY"))
	if display != "" {
		mounts := []runtime.MountSpec{
			{Source: "/tmp/.X11-unix", Target: "/tmp/.X11-unix", ReadOnly: false},
		}
		env := map[string]string{
			"DISPLAY":         display,
			"QT_X11_NO_MITSHM": "1",
		}
		xauth := strings.TrimSpace(m.EnvLookup("XAUTHORITY"))
		if xauth == "" {
			if home := m.EnvLookup("HOME"); home != "" {
				candidate := filepath.Join(home, ".Xauthority")
				if _, err := m.Stat(candidate); err == nil {
					xauth = candidate
				}
			}
		}
		if xauth != "" {
			if _, err := m.Stat(xauth); err == nil {
				mounts = append(mounts, runtime.MountSpec{
					Source:   xauth,
					Target:   "/tmp/.aits.Xauthority",
					ReadOnly: true,
				})
				env["XAUTHORITY"] = "/tmp/.aits.Xauthority"
			}
		}
		return "x11", mounts, env, nil
	}

	return "", nil, nil, errors.New("--gui requested but neither Wayland (WAYLAND_DISPLAY+XDG_RUNTIME_DIR) nor X11 (DISPLAY) session was detected")
}

// Start creates and/or starts an engagement container, and attaches an interactive
// shell unless opts.Detach is true.
func (m *Manager) Start(ctx context.Context, opts StartOptions) (*EngagementMeta, error) {
	engName := EngagementName(opts.Name)
	if err := ValidateName(engName); err != nil {
		return nil, err
	}
	ctrName := ContainerName(engName)

	// Check if container already exists.
	existing, err := m.Runtime.Inspect(ctx, ctrName)
	if err == nil && existing != nil {
		if !strings.EqualFold(existing.State, "running") {
			if err := m.Runtime.Start(ctx, ctrName); err != nil {
				return nil, fmt.Errorf("start existing container %s: %w", ctrName, err)
			}
		}
		shell := opts.Shell
		if shell == "" {
			shell = existing.Labels[LabelShell]
		}
		if shell == "" {
			shell = m.Config.Shell
		}
		meta := metaFromContainerInfo(existing)
		if !opts.Detach {
			if err := m.Exec(ctx, engName, []string{shell}); err != nil {
				return meta, err
			}
		}
		return meta, nil
	}

	// Container does not exist yet: build spec and launch detached.
	spec, meta, err := m.BuildRunSpec(opts)
	if err != nil {
		return nil, err
	}
	if _, err := m.Runtime.Run(ctx, *spec); err != nil {
		return nil, fmt.Errorf("create container %s: %w", ctrName, err)
	}
	if !opts.Detach {
		if err := m.Exec(ctx, engName, []string{meta.Shell}); err != nil {
			return meta, err
		}
	}
	return meta, nil
}

func (m *Manager) Stop(ctx context.Context, name string) error {
	engName := EngagementName(name)
	if err := ValidateName(engName); err != nil {
		return err
	}
	return m.Runtime.Stop(ctx, ContainerName(engName), 10)
}

func (m *Manager) Restart(ctx context.Context, name string) error {
	engName := EngagementName(name)
	if err := ValidateName(engName); err != nil {
		return err
	}
	ctrName := ContainerName(engName)
	if err := m.Runtime.Stop(ctx, ctrName, 10); err != nil {
		return err
	}
	return m.Runtime.Start(ctx, ctrName)
}

func (m *Manager) Exec(ctx context.Context, name string, cmd []string) error {
	engName := EngagementName(name)
	if err := ValidateName(engName); err != nil {
		return err
	}
	if len(cmd) == 0 {
		cmd = []string{m.Config.Shell}
	}
	return m.Runtime.Exec(ctx, runtime.ExecSpec{
		Container:   ContainerName(engName),
		Workdir:     "/workspace",
		Command:     cmd,
		Interactive: true,
		TTY:         true,
	})
}

// Remove deletes the container and, if wipeWorkspace is true, removes its managed
// workspace directory under ~/.aits/workspaces/<name> (never arbitrary --cwd paths).
func (m *Manager) Remove(ctx context.Context, name string, force bool, wipeWorkspace bool) error {
	engName := EngagementName(name)
	if err := ValidateName(engName); err != nil {
		return err
	}
	ctrName := ContainerName(engName)
	if err := m.Runtime.Remove(ctx, ctrName, force); err != nil {
		return err
	}
	if wipeWorkspace {
		wsPath := filepath.Clean(filepath.Join(m.Config.Paths.Workspaces, engName))
		baseWS := filepath.Clean(m.Config.Paths.Workspaces)
		// Safety guard: ensure wsPath is strictly a child of baseWS.
		rel, err := filepath.Rel(baseWS, wsPath)
		if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
			return fmt.Errorf("refusing to wipe unsafe workspace path %s", wsPath)
		}
		if err := os.RemoveAll(wsPath); err != nil {
			return fmt.Errorf("wipe workspace %s: %w", wsPath, err)
		}
	}
	return nil
}

func (m *Manager) List(ctx context.Context, all bool) ([]runtime.ContainerInfo, error) {
	return m.Runtime.List(ctx, all, LabelManaged+"=true")
}

func (m *Manager) Info(ctx context.Context, name string) (*runtime.ContainerInfo, error) {
	engName := EngagementName(name)
	if err := ValidateName(engName); err != nil {
		return nil, err
	}
	return m.Runtime.Inspect(ctx, ContainerName(engName))
}

func metaFromContainerInfo(ci *runtime.ContainerInfo) *EngagementMeta {
	port, _ := strconv.Atoi(ci.Labels[LabelDesktopPort])
	return &EngagementMeta{
		EngagementName:  EngagementName(ci.Name),
		ContainerName:   ci.Name,
		Image:           ci.Image,
		WorkspaceHost:   ci.Labels[LabelWorkspace],
		ProfileName:     ci.Labels[LabelProfile],
		GUIMode:         ci.Labels[LabelGUI],
		DesktopEnabled:  ci.Labels[LabelDesktop] == "true",
		DesktopPort:     port,
		DesktopPassword: ci.Labels[LabelDesktopPass],
		Shell:           ci.Labels[LabelShell],
	}
}

func parseMountString(s string) (runtime.MountSpec, error) {
	parts := strings.Split(s, ":")
	if len(parts) < 2 || len(parts) > 3 {
		return runtime.MountSpec{}, fmt.Errorf("invalid mount %q: expected host:container[:ro|rw]", s)
	}
	src := config.ExpandPath(strings.TrimSpace(parts[0]))
	dst := strings.TrimSpace(parts[1])
	if src == "" || dst == "" {
		return runtime.MountSpec{}, fmt.Errorf("invalid mount %q: source and target are required", s)
	}
	ro := false
	if len(parts) == 3 {
		switch strings.ToLower(strings.TrimSpace(parts[2])) {
		case "ro":
			ro = true
		case "rw", "":
			ro = false
		default:
			return runtime.MountSpec{}, fmt.Errorf("invalid mount mode %q in %q (expected ro or rw)", parts[2], s)
		}
	}
	return runtime.MountSpec{Source: src, Target: dst, ReadOnly: ro}, nil
}

func appendUnique(slice []string, val string) []string {
	for _, s := range slice {
		if s == val {
			return slice
		}
	}
	return append(slice, val)
}

func generatePassword(r io.Reader, length int) (string, error) {
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
	if r == nil {
		r = rand.Reader
	}
	out := make([]byte, length)
	max := big.NewInt(int64(len(alphabet)))
	for i := 0; i < length; i++ {
		n, err := rand.Int(r, max)
		if err != nil {
			return "", err
		}
		out[i] = alphabet[n.Int64()]
	}
	return string(out), nil
}
