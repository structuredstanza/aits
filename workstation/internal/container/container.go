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
	"time"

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
	LabelEphemeral   = "aits.ephemeral"

	DefaultDesktopPort   = 6080
	DefaultGHCRPrefix    = "ghcr.io/structuredstanza/aits-"
)

var knownImageAliases = map[string]bool{
	"base":  true,
	"web":   true,
	"ad":    true,
	"osint": true,
	"full":  true,
}

// IsImageAlias reports whether raw is a short built-in AITS image alias
// such as "ad", "web", "full", "osint", "base" (optionally with ":tag").
func IsImageAlias(raw string) bool {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" || strings.Contains(s, "/") {
		return false
	}
	base := s
	if idx := strings.IndexByte(s, ':'); idx > 0 {
		base = s[:idx]
	}
	return knownImageAliases[base]
}

// ImageBaseName extracts the short base name from an image reference or alias
// (e.g. "aits/ad:latest" -> "ad", "ghcr.io/org/aits/web:v1" -> "web", "full" -> "full").
func ImageBaseName(image string) string {
	s := strings.TrimSpace(image)
	if s == "" {
		return "base"
	}
	if slash := strings.LastIndexByte(s, '/'); slash >= 0 {
		s = s[slash+1:]
	}
	if at := strings.IndexByte(s, '@'); at > 0 {
		s = s[:at]
	}
	if colon := strings.IndexByte(s, ':'); colon > 0 {
		s = s[:colon]
	}
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return "base"
	}
	return s
}

// ResolveImageAlias expands short AITS aliases ("ad" -> "aits/ad:latest",
// "ad:v1" -> "aits/ad:v1") using the repository prefix from defaultImage.
func ResolveImageAlias(raw, defaultImage string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if IsImageAlias(s) {
		prefix := "aits/"
		if slash := strings.LastIndexByte(strings.TrimSpace(defaultImage), '/'); slash >= 0 {
			prefix = strings.TrimSpace(defaultImage)[:slash+1]
		}
		if strings.Contains(s, ":") {
			return prefix + strings.ToLower(s)
		}
		return prefix + strings.ToLower(s) + ":latest"
	}
	return s
}

// EphemeralName returns "<base>-temp" (or "<base>-temp-2", etc. if exists reports a collision).
func EphemeralName(image string, exists func(string) bool) string {
	base := ImageBaseName(image) + "-temp"
	if exists == nil || !exists(base) {
		return base
	}
	for i := 2; i <= 99; i++ {
		cand := fmt.Sprintf("%s-%d", base, i)
		if !exists(cand) {
			return cand
		}
	}
	return fmt.Sprintf("%s-%d", base, time.Now().Unix()%10000)
}

// RandomEphemeralName returns "<base>-temp-<6hex>" to break create-time races.
func RandomEphemeralName(image string) string {
	var b [3]byte
	if _, err := rand.Read(b[:]); err == nil {
		return fmt.Sprintf("%s-temp-%02x%02x%02x", ImageBaseName(image), b[0], b[1], b[2])
	}
	return fmt.Sprintf("%s-temp-%d", ImageBaseName(image), time.Now().UnixNano()%1000000)
}

// DefaultEngagementName returns a compact default name like "ad-1506" for unnamed persistent launches.
func DefaultEngagementName(image string, now time.Time) string {
	return fmt.Sprintf("%s-%s", ImageBaseName(image), now.Format("1504"))
}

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
	Ephemeral   bool
	NoTmux         bool
	AutoPull       *bool
	OnPull         func(image string)
	OnBeforeAttach func(meta *EngagementMeta)
}

// EngagementMeta summarizes resolved settings for a container launch.
type EngagementMeta struct {
	EngagementName   string
	ContainerName    string
	Image            string
	WorkspaceHost    string
	ProfileName      string
	VPNHostPath      string
	GUIMode          string // "", "wayland", "x11"
	DesktopEnabled   bool
	DesktopPort      int
	DesktopPassword  string
	Shell            string
	Ephemeral        bool
	EphemeralRemoved bool
}

// Manager orchestrates AITS engagement containers.
type Manager struct {
	Config     *config.Config
	Runtime    runtime.Runtime
	Stdin      io.Reader
	Stdout     io.Writer
	Stderr     io.Writer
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
		Stdin:      os.Stdin,
		Stdout:     os.Stdout,
		Stderr:     os.Stderr,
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
	// System-wide container network & inspection capabilities inside the isolated namespace
	// so Kali binaries (nmap, masscan, tcpdump, arp-scan, responder, ligolo-ng, bettercap,
	// strace/gdb) work out of the box in rootless Podman without needing --privileged.
	caps = appendUniqueCaps(caps, "NET_RAW", "NET_ADMIN", "NET_BIND_SERVICE", "SYS_PTRACE")

	if image == "" {
		image = "aits/base:latest"
	} else {
		image = ResolveImageAlias(image, m.Config.DefaultImage)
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
	// Isolation guard: Desktop noVNC/websockify binds 0.0.0.0 inside the container,
	// so combining --desktop with --network host would expose it on all host interfaces.
	if desktopEnabled && strings.EqualFold(network, "host") {
		return nil, nil, errors.New("isolation error: --desktop cannot be combined with --network host (desktop VNC/noVNC must run in an isolated network namespace)")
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

	// Mount host per-engagement sentinel log directory so container traces persist on the host.
	if sentinelBase := strings.TrimSpace(m.Config.Paths.Sentinel); sentinelBase != "" {
		sentinelEngDir := filepath.Join(sentinelBase, engName)
		if err := m.MkdirAll(sentinelEngDir, 0o750); err != nil {
			return nil, nil, fmt.Errorf("create sentinel directory %s: %w", sentinelEngDir, err)
		}
		mounts = append(mounts, runtime.MountSpec{
			Source:   sentinelEngDir,
			Target:   "/var/log/aits/sentinel",
			ReadOnly: false,
		})
		if _, exists := env["AITS_SENTINEL_LOG"]; !exists {
			env["AITS_SENTINEL_LOG"] = "/var/log/aits/sentinel/logs.json"
		}
	}

	// Auto-wire host AITS Oracle UDS socket, audit log, and RoE when present under ~/.aits
	// so in-container /oracle and aits-topbar render live Oracle telemetry out of the box.
	aitsHomeDir := strings.TrimSpace(m.Config.Paths.BaseDir)
	if aitsHomeDir == "" && m.Config.Paths.Workspaces != "" {
		aitsHomeDir = filepath.Dir(m.Config.Paths.Workspaces)
	}
	if aitsHomeDir != "" {
		// Prefer the restricted container socket when present; fall back to opsec.sock.
		for _, cand := range []string{
			filepath.Join(aitsHomeDir, "opsec-container.sock"),
			filepath.Join(aitsHomeDir, "opsec.sock"),
		} {
			if fi, err := m.Stat(cand); err == nil && (fi.Mode()&os.ModeSocket != 0 || !fi.IsDir()) {
				mounts = append(mounts, runtime.MountSpec{Source: cand, Target: "/run/aits/opsec.sock", ReadOnly: false})
				if _, exists := env["AITS_OPSEC_SOCKET"]; !exists {
					env["AITS_OPSEC_SOCKET"] = "/run/aits/opsec.sock"
				}
				break
			}
		}
		opsecAudit := filepath.Join(aitsHomeDir, "opsec-audit.ndjson")
		if fi, err := m.Stat(opsecAudit); err == nil && !fi.IsDir() {
			mounts = append(mounts, runtime.MountSpec{Source: opsecAudit, Target: "/var/log/aits/opsec-audit.ndjson", ReadOnly: true})
			if _, exists := env["AITS_OPSEC_AUDIT_LOG"]; !exists {
				env["AITS_OPSEC_AUDIT_LOG"] = "/var/log/aits/opsec-audit.ndjson"
			}
		}
		hostRoE := filepath.Join(aitsHomeDir, "roe.yml")
		if fi, err := m.Stat(hostRoE); err == nil && !fi.IsDir() {
			mounts = append(mounts, runtime.MountSpec{Source: hostRoE, Target: "/etc/aits/roe.yml", ReadOnly: true})
		}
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
	if opts.Ephemeral {
		labels[LabelEphemeral] = "true"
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
		Ephemeral:       opts.Ephemeral,
	}

	return spec, meta, nil
}

func (m *Manager) detectGUI() (string, []runtime.MountSpec, map[string]string, error) {
	// 1. Check Wayland.
	waylandDisplay := strings.TrimSpace(m.EnvLookup("WAYLAND_DISPLAY"))
	xdgRuntime := strings.TrimSpace(m.EnvLookup("XDG_RUNTIME_DIR"))
	if waylandDisplay != "" && (filepath.IsAbs(waylandDisplay) || xdgRuntime != "") {
		sockPath := waylandDisplay
		sockName := filepath.Base(waylandDisplay)
		if !filepath.IsAbs(waylandDisplay) {
			sockPath = filepath.Join(xdgRuntime, waylandDisplay)
			sockName = waylandDisplay
		}
		if _, err := m.Stat(sockPath); err == nil {
			ctrRuntimeDir := "/tmp/runtime-aits"
			ctrSock := filepath.Join(ctrRuntimeDir, sockName)
			return "wayland",
				[]runtime.MountSpec{{Source: sockPath, Target: ctrSock, ReadOnly: false}},
				map[string]string{
					"WAYLAND_DISPLAY": sockName,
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

// RemoteImageRef maps unqualified local AITS short names ("aits/full:latest")
// to their fully-qualified GHCR image reference ("ghcr.io/structuredstanza/aits-full:latest")
// so Podman can pull without requiring /etc/containers/registries.conf short-name aliases.
func RemoteImageRef(image string) string {
	s := strings.TrimSpace(image)
	if s == "" {
		return ""
	}
	// Already has an explicit registry host (e.g. ghcr.io/..., docker.io/..., localhost/...)
	if firstSlash := strings.IndexByte(s, '/'); firstSlash > 0 {
		host := s[:firstSlash]
		if strings.Contains(host, ".") || strings.Contains(host, ":") || host == "localhost" {
			return s
		}
	}
	repo, tag := splitImageRef(s)
	if strings.HasPrefix(repo, "aits/") {
		prof := strings.TrimPrefix(repo, "aits/")
		if prof != "" && !strings.Contains(prof, "/") {
			if strings.HasPrefix(tag, "@") {
				return DefaultGHCRPrefix + prof + tag
			}
			return DefaultGHCRPrefix + prof + ":" + tag
		}
	}
	return s
}

// EnsureImage checks whether image (or its local localhost/ / GHCR equivalent) exists
// locally and automatically pulls the fully-qualified GHCR reference if missing.
// Returns the concrete image reference to pass to Runtime.Run.
func (m *Manager) EnsureImage(ctx context.Context, image string, onPull func(string)) (string, error) {
	target := strings.TrimSpace(image)
	if target == "" {
		return "", nil
	}
	remote := RemoteImageRef(target)
	imgs, err := m.Runtime.Images(ctx, "")
	if err != nil {
		// If listing images fails on a constrained runtime, fall through and let Run decide.
		return target, nil
	}
	// 1. Prefer freshly built localhost/aits/<profile> if present locally.
	for _, img := range imgs {
		if strings.HasPrefix(strings.ToLower(img.Repository), "localhost/") && imageMatches(img, target) {
			return img.Repository + ":" + effectiveTag(img.Tag), nil
		}
	}
	// 2. Next accept any local match for target or its GHCR equivalent.
	for _, img := range imgs {
		if imageMatches(img, target) || (remote != target && imageMatches(img, remote)) {
			return img.Repository + ":" + effectiveTag(img.Tag), nil
		}
	}
	// 3. Not found locally: pull the fully-qualified remote ref so Podman resolves cleanly.
	if onPull != nil {
		onPull(remote)
	}
	if err := m.Runtime.Pull(ctx, remote); err != nil {
		return "", fmt.Errorf("auto-pull image %s: %w", remote, err)
	}
	return remote, nil
}

func effectiveTag(tag string) string {
	if tag == "" || tag == "<none>" {
		return "latest"
	}
	return tag
}

func imageMatches(img runtime.ImageInfo, target string) bool {
	wantRepo, wantTag := splitImageRef(target)
	haveRepo := normalizeImageRepo(img.Repository)
	haveTag := img.Tag
	if haveTag == "" || haveTag == "<none>" {
		haveTag = "latest"
	}
	return haveRepo == wantRepo && haveTag == wantTag
}

func splitImageRef(ref string) (repo, tag string) {
	s := strings.TrimSpace(ref)
	digest := ""
	if at := strings.IndexByte(s, '@'); at >= 0 {
		digest = s[at:]
		s = s[:at]
	}
	lastSlash := strings.LastIndexByte(s, '/')
	lastColon := strings.LastIndexByte(s, ':')
	if lastColon > lastSlash {
		repo = s[:lastColon]
		tag = s[lastColon+1:]
	} else {
		repo = s
		if digest != "" {
			tag = digest
		} else {
			tag = "latest"
		}
	}
	if digest != "" && !strings.HasPrefix(tag, "@") {
		tag += digest
	}
	return normalizeImageRepo(repo), tag
}

func normalizeImageRepo(repo string) string {
	r := strings.ToLower(strings.TrimSpace(repo))
	for _, pref := range []string{"localhost/", "docker.io/library/", "docker.io/"} {
		if strings.HasPrefix(r, pref) {
			r = strings.TrimPrefix(r, pref)
			break
		}
	}
	return r
}

// Start creates and/or starts an engagement container, and attaches an interactive
// shell unless opts.Detach is true. When opts.Ephemeral is true, the container (and
// its managed workspace unless opts.CWD is set) is automatically removed on shell exit.
func (m *Manager) Start(ctx context.Context, opts StartOptions) (meta *EngagementMeta, err error) {
	if opts.Ephemeral && opts.Detach {
		return nil, errors.New("--rm cannot be combined with --detach (ephemeral containers clean up on shell exit)")
	}
	engName := EngagementName(opts.Name)
	if err := ValidateName(engName); err != nil {
		return nil, err
	}
	ctrName := ContainerName(engName)

	// Check if container already exists.
	existing, inspectErr := m.Runtime.Inspect(ctx, ctrName)
	if inspectErr == nil && existing != nil {
		if opts.Ephemeral {
			return nil, fmt.Errorf("cannot use --rm on existing container %s", engName)
		}
		if ignored := ignoredCreationFlags(opts); len(ignored) > 0 {
			errOut := m.Stderr
			if errOut == nil {
				errOut = os.Stderr
			}
			vpnNote := ""
			if opts.VPNPath != "" {
				vpnNote = " (--vpn is NOT applied to existing containers)"
			}
			fmt.Fprintf(errOut, "warning: container %s already exists; ignoring creation-only flag(s): %s%s. Use `aits rm %s` or choose a new name to apply them.\n",
				engName, strings.Join(ignored, ", "), vpnNote, engName)
		}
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
		meta = metaFromContainerInfo(existing)
		if !opts.Detach {
			if opts.OnBeforeAttach != nil {
				opts.OnBeforeAttach(meta)
			}
			if err := m.Exec(ctx, engName, InteractiveShellCommand(shell, !opts.NoTmux)); err != nil {
				return meta, err
			}
		}
		return meta, nil
	}

	// Container does not exist yet: build spec, ensure image locally, and launch detached.
	var spec *runtime.RunSpec
	spec, meta, err = m.BuildRunSpec(opts)
	if err != nil {
		return nil, err
	}
	autoPull := opts.AutoPull == nil || *opts.AutoPull
	if autoPull {
		resolvedImg, pullErr := m.EnsureImage(ctx, spec.Image, opts.OnPull)
		if pullErr != nil {
			return nil, pullErr
		}
		if resolvedImg != "" {
			spec.Image = resolvedImg
			meta.Image = resolvedImg
		}
	}
	if _, err := m.Runtime.Run(ctx, *spec); err != nil {
		return nil, fmt.Errorf("create container %s: %w", ctrName, err)
	}
	if !opts.Detach {
		if opts.OnBeforeAttach != nil {
			opts.OnBeforeAttach(meta)
		}
		if opts.Ephemeral {
			defer func() {
				// Use a fresh uncancelled context so Ctrl-C / SIGINT during the session
				// never aborts ephemeral container removal.
				cleanupCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()
				wipeWorkspace := !opts.CWD
				if rmErr := m.Remove(cleanupCtx, engName, true, wipeWorkspace); rmErr != nil {
					if err == nil {
						err = fmt.Errorf("remove ephemeral container %s: %w", engName, rmErr)
					}
					return
				}
				meta.EphemeralRemoved = true
			}()
		}
		if execErr := m.Exec(ctx, engName, InteractiveShellCommand(meta.Shell, !opts.NoTmux)); execErr != nil {
			return meta, execErr
		}
	}
	return meta, nil
}

func appendUniqueCaps(dst []string, add ...string) []string {
	seen := make(map[string]bool, len(dst)+len(add))
	for _, c := range dst {
		seen[strings.ToUpper(strings.TrimSpace(c))] = true
	}
	for _, c := range add {
		u := strings.ToUpper(strings.TrimSpace(c))
		if u != "" && !seen[u] {
			seen[u] = true
			dst = append(dst, u)
		}
	}
	return dst
}

// InteractiveShellCommand launches an interactive tmux session with the persistent
// AITS graphical topbar (aits-topbar + Fish) when tmux is available and useTmux is true,
// falling back cleanly (fish -> zsh -> bash -> sh) on minimal/older images.
func InteractiveShellCommand(preferred string, useTmux bool) []string {
	pref := strings.TrimSpace(preferred)
	if pref == "" {
		pref = "/usr/bin/fish"
	}
	const fallback = `for s in "$1" /usr/bin/fish /bin/fish /usr/bin/zsh /bin/zsh /bin/bash /bin/sh; do [ -n "$s" ] && [ -x "$s" ] && exec "$s"; done; exec /bin/sh`
	if !useTmux {
		return []string{"/bin/sh", "-c", fallback, "_", pref}
	}
	const script = `if command -v tmux >/dev/null 2>&1 && [ -z "$TMUX" ]; then if [ -n "$1" ] && [ -x "$1" ]; then SHELL="$1"; export SHELL; fi; exec tmux new-session -A -s aits; fi; ` + fallback
	return []string{"/bin/sh", "-c", script, "_", pref}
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
	stdin := m.Stdin
	if stdin == nil {
		stdin = os.Stdin
	}
	stdout := m.Stdout
	if stdout == nil {
		stdout = os.Stdout
	}
	tty := isTTYStream(stdin) && isTTYStream(stdout)
	return m.Runtime.Exec(ctx, runtime.ExecSpec{
		Container:   ContainerName(engName),
		Workdir:     "/workspace",
		Command:     cmd,
		Interactive: true,
		TTY:         tty,
	})
}

func isTTYStream(v any) bool {
	f, ok := v.(*os.File)
	if !ok || f == nil {
		return false
	}
	fi, err := f.Stat()
	return err == nil && (fi.Mode()&os.ModeCharDevice) != 0
}

func ignoredCreationFlags(opts StartOptions) []string {
	var flags []string
	if opts.VPNPath != "" {
		flags = append(flags, "--vpn")
	}
	if opts.Image != "" {
		flags = append(flags, "--image")
	}
	if opts.ProfileRef != "" {
		flags = append(flags, "--profile")
	}
	if opts.GUI != nil {
		flags = append(flags, "--gui")
	}
	if opts.Desktop != nil {
		flags = append(flags, "--desktop")
	}
	if len(opts.Env) > 0 {
		flags = append(flags, "--env")
	}
	if len(opts.Mounts) > 0 {
		flags = append(flags, "--mount")
	}
	if opts.Network != "" {
		flags = append(flags, "--network")
	}
	if opts.CWD {
		flags = append(flags, "--cwd")
	}
	return flags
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
		DesktopEnabled: ci.Labels[LabelDesktop] == "true",
		DesktopPort:    port,
		Shell:          ci.Labels[LabelShell],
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
