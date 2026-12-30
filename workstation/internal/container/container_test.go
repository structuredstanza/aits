package container

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aits/workstation/internal/config"
	"github.com/aits/workstation/internal/runtime"
)

type fakeRuntime struct {
	runCalls     []runtime.RunSpec
	execCalls    []runtime.ExecSpec
	startCalls   []string
	stopCalls    []string
	pauseCalls   []string
	unpauseCalls []string
	removeCalls  []string
	pullCalls    []string
	imagesReply  []runtime.ImageInfo
	inspectReply *runtime.ContainerInfo
	inspectErr   error
}

func (f *fakeRuntime) Kind() runtime.Kind { return runtime.KindPodman }
func (f *fakeRuntime) Binary() string     { return "podman" }
func (f *fakeRuntime) Run(_ context.Context, spec runtime.RunSpec) (string, error) {
	f.runCalls = append(f.runCalls, spec)
	return "cid123456", nil
}
func (f *fakeRuntime) Exec(_ context.Context, spec runtime.ExecSpec) error {
	f.execCalls = append(f.execCalls, spec)
	return nil
}
func (f *fakeRuntime) Start(_ context.Context, name string) error {
	f.startCalls = append(f.startCalls, name)
	return nil
}
func (f *fakeRuntime) Stop(_ context.Context, name string, _ int) error {
	f.stopCalls = append(f.stopCalls, name)
	return nil
}
func (f *fakeRuntime) Pause(_ context.Context, name string) error {
	f.pauseCalls = append(f.pauseCalls, name)
	return nil
}
func (f *fakeRuntime) Unpause(_ context.Context, name string) error {
	f.unpauseCalls = append(f.unpauseCalls, name)
	return nil
}
func (f *fakeRuntime) Remove(_ context.Context, name string, _ bool) error {
	f.removeCalls = append(f.removeCalls, name)
	return nil
}
func (f *fakeRuntime) List(_ context.Context, _ bool, _ string) ([]runtime.ContainerInfo, error) {
	return nil, nil
}
func (f *fakeRuntime) Inspect(_ context.Context, _ string) (*runtime.ContainerInfo, error) {
	return f.inspectReply, f.inspectErr
}
func (f *fakeRuntime) Images(_ context.Context, _ string) ([]runtime.ImageInfo, error) {
	return f.imagesReply, nil
}
func (f *fakeRuntime) Pull(_ context.Context, image string) error {
	f.pullCalls = append(f.pullCalls, image)
	return nil
}
func (f *fakeRuntime) Build(_ context.Context, _ runtime.BuildSpec) error       { return nil }
func (f *fakeRuntime) Commit(_ context.Context, _ runtime.CommitSpec) (string, error) {
	return "sha256:fakecommit1234", nil
}
func (f *fakeRuntime) RemoveImage(_ context.Context, _ string, _ bool) error    { return nil }

func newTestManager(t *testing.T, env map[string]string) (*Manager, *fakeRuntime, string) {
	t.Helper()
	tmp := t.TempDir()
	t.Setenv("AITS_HOME", tmp)
	cfg, err := config.DefaultConfig()
	if err != nil {
		t.Fatalf("DefaultConfig: %v", err)
	}
	fr := &fakeRuntime{}
	mgr := NewManager(cfg, fr)
	mgr.EnvLookup = func(k string) string { return env[k] }
	mgr.Getwd = func() (string, error) { return filepath.Join(tmp, "cwd-project"), nil }
	return mgr, fr, tmp
}

func TestBuildRunSpec_MountsVPNDesktopLogging(t *testing.T) {
	mgr, _, tmp := newTestManager(t, nil)

	vpnFile := filepath.Join(tmp, "client.ovpn")
	if err := os.WriteFile(vpnFile, []byte("client\nremote 10.0.0.1 1194\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	bTrue := true
	spec, meta, err := mgr.BuildRunSpec(StartOptions{
		Name:        "acme-corp",
		Image:       "aits/ad:latest",
		VPNPath:     vpnFile,
		Desktop:     &bTrue,
		DesktopPort: 6085,
		Log:         &bTrue,
		LogMethod:   "asciinema",
		LogCompress: &bTrue,
		Env:         []string{"TARGET_DOMAIN=acme.local"},
	})
	if err != nil {
		t.Fatalf("BuildRunSpec failed: %v", err)
	}

	if spec.Name != "aits-acme-corp" || spec.Hostname != "acme-corp" || spec.Workdir != "/workspace" {
		t.Errorf("unexpected container naming/workdir: %+v", spec)
	}

	// Verify workspace, my-resources, resources (ro), sentinel (rw), and vpn (ro) mounts.
	foundWS, foundMyRes, foundResRO, foundSentinelRW, foundVPNRO := false, false, false, false, false
	for _, m := range spec.Mounts {
		switch m.Target {
		case "/workspace":
			foundWS = !m.ReadOnly && strings.HasSuffix(m.Source, filepath.Join("workspaces", "acme-corp"))
		case "/opt/my-resources":
			foundMyRes = !m.ReadOnly
		case "/opt/resources":
			foundResRO = m.ReadOnly
		case "/var/log/aits/sentinel":
			foundSentinelRW = !m.ReadOnly && strings.HasSuffix(m.Source, filepath.Join("sentinel", "acme-corp"))
		case "/etc/aits/vpn/client.ovpn":
			foundVPNRO = m.ReadOnly && m.Source == vpnFile
		}
	}
	if !foundWS || !foundMyRes || !foundResRO || !foundSentinelRW || !foundVPNRO {
		t.Errorf("mounts missing expected entries: ws=%v myRes=%v resRO=%v sentinelRW=%v vpnRO=%v (%+v)",
			foundWS, foundMyRes, foundResRO, foundSentinelRW, foundVPNRO, spec.Mounts)
	}
	if spec.Env["AITS_SENTINEL_LOG"] != "/var/log/aits/sentinel/logs.json" {
		t.Errorf("AITS_SENTINEL_LOG = %q, want /var/log/aits/sentinel/logs.json", spec.Env["AITS_SENTINEL_LOG"])
	}
	if fi, err := os.Stat(filepath.Join(mgr.Config.Paths.Sentinel, "acme-corp")); err != nil || !fi.IsDir() {
		t.Errorf("expected host sentinel engagement dir created: err=%v", err)
	}

	// Verify baseline + VPN network capabilities & device & env.
	capSet := make(map[string]bool, len(spec.Caps))
	for _, c := range spec.Caps {
		capSet[c] = true
	}
	for _, wantCap := range []string{"NET_RAW", "NET_ADMIN", "NET_BIND_SERVICE", "SYS_PTRACE"} {
		if !capSet[wantCap] {
			t.Errorf("expected %s cap, got %v", wantCap, spec.Caps)
		}
	}
	if len(spec.Devices) != 1 || spec.Devices[0] != "/dev/net/tun" {
		t.Errorf("expected /dev/net/tun device, got %v", spec.Devices)
	}
	if spec.Env["AITS_VPN_CONFIG"] != "/etc/aits/vpn/client.ovpn" {
		t.Errorf("AITS_VPN_CONFIG = %q", spec.Env["AITS_VPN_CONFIG"])
	}

	// Verify desktop localhost binding & password (in env + meta only, NEVER in container labels).
	if len(spec.Ports) != 1 || spec.Ports[0].HostIP != "127.0.0.1" || spec.Ports[0].HostPort != 6085 {
		t.Errorf("unexpected desktop port spec: %+v", spec.Ports)
	}
	if len(meta.DesktopPassword) != 16 || spec.Env["AITS_DESKTOP_PASSWORD"] != meta.DesktopPassword {
		t.Errorf("expected 16-char desktop password in env & meta")
	}
	if _, hasPassLabel := spec.Labels["aits.desktop_password"]; hasPassLabel {
		t.Errorf("desktop password must never be stored in container labels: %+v", spec.Labels)
	}
	if spec.Env["AITS_NOVNC_PORT"] != "6080" || spec.Env["AITS_CONTAINER_NAME"] != "acme-corp" {
		t.Errorf("expected AITS_NOVNC_PORT=6080 and AITS_CONTAINER_NAME=acme-corp, got %+v", spec.Env)
	}

	// Verify logging env vars.
	if spec.Env["AITS_LOG"] != "1" || spec.Env["AITS_LOG_METHOD"] != "asciinema" || spec.Env["AITS_LOG_COMPRESS"] != "1" {
		t.Errorf("unexpected logging env: %+v", spec.Env)
	}

	// Verify managed labels.
	if spec.Labels[LabelManaged] != "true" || spec.Labels[LabelName] != "acme-corp" {
		t.Errorf("missing managed labels: %+v", spec.Labels)
	}
}

func TestBuildRunSpec_RejectsVPNWithHostNetwork(t *testing.T) {
	mgr, _, tmp := newTestManager(t, nil)
	vpnFile := filepath.Join(tmp, "wg0.conf")
	_ = os.WriteFile(vpnFile, []byte("[Interface]\n"), 0o600)

	_, _, err := mgr.BuildRunSpec(StartOptions{
		Name:    "bad-vpn",
		VPNPath: vpnFile,
		Network: "host",
	})
	if err == nil || !strings.Contains(err.Error(), "isolation error") {
		t.Fatalf("expected isolation error for --vpn + --network host, got %v", err)
	}
}

func TestBuildRunSpec_RejectsDesktopWithHostNetwork(t *testing.T) {
	mgr, _, _ := newTestManager(t, nil)
	bTrue := true
	_, _, err := mgr.BuildRunSpec(StartOptions{
		Name:    "bad-desktop",
		Desktop: &bTrue,
		Network: "host",
	})
	if err == nil || !strings.Contains(err.Error(), "isolation error") {
		t.Fatalf("expected isolation error for --desktop + --network host, got %v", err)
	}
}

func TestBuildRunSpec_SentinelCustomLogEnvPreserved(t *testing.T) {
	mgr, _, _ := newTestManager(t, nil)
	spec, _, err := mgr.BuildRunSpec(StartOptions{
		Name: "custom-sent",
		Env:  []string{"AITS_SENTINEL_LOG=/var/log/aits/sentinel/custom.ndjson"},
	})
	if err != nil {
		t.Fatalf("BuildRunSpec: %v", err)
	}
	if spec.Env["AITS_SENTINEL_LOG"] != "/var/log/aits/sentinel/custom.ndjson" {
		t.Errorf("AITS_SENTINEL_LOG = %q, want custom override preserved", spec.Env["AITS_SENTINEL_LOG"])
	}
}

func TestBuildRunSpec_GUIWaylandAndX11(t *testing.T) {
	bTrue := true

	// Wayland case.
	tmp := t.TempDir()
	waylandSock := filepath.Join(tmp, "wayland-0")
	_ = os.WriteFile(waylandSock, []byte{}, 0o600)

	mgrW, _, _ := newTestManager(t, map[string]string{
		"WAYLAND_DISPLAY": "wayland-0",
		"XDG_RUNTIME_DIR": tmp,
	})
	specW, metaW, err := mgrW.BuildRunSpec(StartOptions{Name: "gui-w", GUI: &bTrue})
	if err != nil {
		t.Fatalf("Wayland BuildRunSpec failed: %v", err)
	}
	if metaW.GUIMode != "wayland" || specW.Env["WAYLAND_DISPLAY"] != "wayland-0" {
		t.Errorf("expected wayland GUI mode, got mode=%q env=%+v", metaW.GUIMode, specW.Env)
	}

	// X11 case.
	xauth := filepath.Join(tmp, ".Xauthority")
	_ = os.WriteFile(xauth, []byte("cookie"), 0o600)
	mgrX, _, _ := newTestManager(t, map[string]string{
		"DISPLAY":    ":0",
		"XAUTHORITY": xauth,
	})
	specX, metaX, err := mgrX.BuildRunSpec(StartOptions{Name: "gui-x", GUI: &bTrue})
	if err != nil {
		t.Fatalf("X11 BuildRunSpec failed: %v", err)
	}
	if metaX.GUIMode != "x11" || specX.Env["DISPLAY"] != ":0" || specX.Env["XAUTHORITY"] != "/tmp/.aits.Xauthority" {
		t.Errorf("expected x11 GUI mode, got mode=%q env=%+v", metaX.GUIMode, specX.Env)
	}
}

func TestBuildRunSpec_CWDAndProfilePrecedence(t *testing.T) {
	mgr, _, tmp := newTestManager(t, nil)
	profPath := filepath.Join(mgr.Config.Paths.Profiles, "local", "web.yml")
	_ = os.MkdirAll(filepath.Dir(profPath), 0o750)
	_ = os.WriteFile(profPath, []byte("image: aits/web:latest\nshell: /bin/bash\nenv:\n  FOO: from-profile\n"), 0o644)

	spec, _, err := mgr.BuildRunSpec(StartOptions{
		Name:       "bounty",
		ProfileRef: "web",
		CWD:        true,
		Shell:      "/bin/zsh", // CLI overrides profile
		Env:        []string{"FOO=from-cli"},
	})
	if err != nil {
		t.Fatalf("BuildRunSpec failed: %v", err)
	}
	if spec.Image != "aits/web:latest" {
		t.Errorf("expected image from profile, got %q", spec.Image)
	}
	if spec.Env["SHELL"] != "/bin/zsh" || spec.Env["FOO"] != "from-cli" {
		t.Errorf("expected CLI to override profile, got env=%+v", spec.Env)
	}
	if spec.Mounts[0].Source != filepath.Join(tmp, "cwd-project") {
		t.Errorf("expected --cwd workspace mount, got %q", spec.Mounts[0].Source)
	}
}

func TestBuildRunSpec_HostNetworkOmitsHostname(t *testing.T) {
	mgr, _, _ := newTestManager(t, nil)
	spec, _, err := mgr.BuildRunSpec(StartOptions{
		Name:    "host-eng",
		Network: "host",
	})
	if err != nil {
		t.Fatalf("BuildRunSpec failed: %v", err)
	}
	if spec.Hostname != "" {
		t.Errorf("expected empty Hostname with --network host, got %q", spec.Hostname)
	}
	if spec.Env["AITS_CONTAINER_NAME"] != "host-eng" {
		t.Errorf("expected AITS_CONTAINER_NAME=host-eng, got %q", spec.Env["AITS_CONTAINER_NAME"])
	}
}

func TestValidateName_RejectsTraversal(t *testing.T) {
	for _, bad := range []string{"", "../evil", "a/b", "-leading-dash"} {
		if err := ValidateName(bad); err == nil {
			t.Errorf("expected ValidateName(%q) to fail", bad)
		}
	}
}

func TestRemove_WipeWorkspace(t *testing.T) {
	mgr, fr, _ := newTestManager(t, nil)
	ws := filepath.Join(mgr.Config.Paths.Workspaces, "temp-eng")
	_ = os.MkdirAll(ws, 0o750)
	_ = os.WriteFile(filepath.Join(ws, "notes.txt"), []byte("hi"), 0o600)

	if err := mgr.Remove(context.Background(), "temp-eng", true, true); err != nil {
		t.Fatalf("Remove failed: %v", err)
	}
	if len(fr.removeCalls) != 1 || fr.removeCalls[0] != "aits-temp-eng" {
		t.Errorf("unexpected remove calls: %v", fr.removeCalls)
	}
	if _, err := os.Stat(ws); !os.IsNotExist(err) {
		t.Errorf("expected workspace %s to be wiped", ws)
	}
}

func TestImageAliasResolutionAndEphemeralNaming(t *testing.T) {
	if got := ResolveImageAlias("ad", "aits/base:latest"); got != "aits/ad:latest" {
		t.Errorf("ResolveImageAlias(ad) = %q, want aits/ad:latest", got)
	}
	if got := ResolveImageAlias("web:v2", "ghcr.io/org/aits/base:latest"); got != "ghcr.io/org/aits/web:v2" {
		t.Errorf("ResolveImageAlias(web:v2) = %q, want ghcr.io/org/aits/web:v2", got)
	}
	if got := EphemeralName("aits/ad:latest", nil); got != "ad-temp" {
		t.Errorf("EphemeralName = %q, want ad-temp", got)
	}
	if got := EphemeralName("aits/ad:latest", func(n string) bool { return n == "ad-temp" }); got != "ad-temp-2" {
		t.Errorf("EphemeralName collision = %q, want ad-temp-2", got)
	}
}

func TestStart_EphemeralAutoPullAndCleanup(t *testing.T) {
	mgr, fr, _ := newTestManager(t, nil)

	meta, err := mgr.Start(context.Background(), StartOptions{
		Name:      "ad-temp",
		Image:     "ad",
		Ephemeral: true,
	})
	if err != nil {
		t.Fatalf("ephemeral Start failed: %v", err)
	}
	if len(fr.pullCalls) != 1 || fr.pullCalls[0] != "ghcr.io/structuredstanza/aits-ad:latest" {
		t.Errorf("expected auto-pull of ghcr.io/structuredstanza/aits-ad:latest, got %v", fr.pullCalls)
	}
	if !meta.EphemeralRemoved || len(fr.removeCalls) != 1 || fr.removeCalls[0] != "aits-ad-temp" {
		t.Errorf("expected ephemeral container to be auto-removed on exit, meta=%+v removeCalls=%v", meta, fr.removeCalls)
	}
	ws := filepath.Join(mgr.Config.Paths.Workspaces, "ad-temp")
	if _, err := os.Stat(ws); !os.IsNotExist(err) {
		t.Errorf("expected ephemeral workspace %s to be wiped on exit", ws)
	}

	// Present locally (with localhost/ Podman prefix): must skip Pull and prefer localhost/.
	fr.pullCalls = nil
	fr.imagesReply = []runtime.ImageInfo{
		{Repository: "docker.io/aits/web", Tag: "latest"},
		{Repository: "localhost/aits/web", Tag: "latest"},
	}
	gotRef, err := mgr.EnsureImage(context.Background(), "aits/web:latest", nil)
	if err != nil {
		t.Fatalf("EnsureImage failed: %v", err)
	}
	if gotRef != "localhost/aits/web:latest" {
		t.Errorf("expected localhost/aits/web:latest, got %q", gotRef)
	}
	if len(fr.pullCalls) != 0 {
		t.Errorf("expected no pull when image already present locally, got %v", fr.pullCalls)
	}
}

func TestInteractiveShellCommand_SafeQuotingAndTmuxShell(t *testing.T) {
	payload := "$(touch /tmp/pwn)"
	for _, useTmux := range []bool{false, true} {
		cmd := InteractiveShellCommand(payload, useTmux)
		if len(cmd) != 5 || cmd[0] != "/bin/sh" || cmd[1] != "-c" || cmd[3] != "_" || cmd[4] != payload {
			t.Fatalf("useTmux=%v unexpected argv: %#v", useTmux, cmd)
		}
		if strings.Contains(cmd[2], payload) {
			t.Fatalf("useTmux=%v shell payload interpolated into script: %q", useTmux, cmd[2])
		}
	}

	zshCmd := InteractiveShellCommand("/bin/zsh", true)
	if len(zshCmd) != 5 || zshCmd[4] != "/bin/zsh" {
		t.Fatalf("unexpected zsh tmux argv: %#v", zshCmd)
	}
	if !strings.Contains(zshCmd[2], `SHELL="$1"`) || !strings.Contains(zshCmd[2], "tmux new-session -A -s aits") {
		t.Fatalf("expected tmux launch to propagate SHELL=\"$1\": %q", zshCmd[2])
	}
}

func TestBuildRunSpec_AitsHomeUsesBaseDir(t *testing.T) {
	mgr, _, tmp := newTestManager(t, nil)
	customBase := filepath.Join(tmp, "custom-home")
	_ = os.MkdirAll(customBase, 0o750)
	roePath := filepath.Join(customBase, "roe.yml")
	_ = os.WriteFile(roePath, []byte("engagement_name: test\n"), 0o600)
	mgr.Config.Paths.BaseDir = customBase
	mgr.Config.Paths.Workspaces = filepath.Join(tmp, "elsewhere", "workspaces")

	spec, _, err := mgr.BuildRunSpec(StartOptions{Name: "basedir-test"})
	if err != nil {
		t.Fatalf("BuildRunSpec failed: %v", err)
	}
	foundRoE := false
	for _, m := range spec.Mounts {
		if m.Target == "/etc/aits/roe.yml" && m.Source == roePath {
			foundRoE = true
		}
	}
	if !foundRoE {
		t.Errorf("expected roe.yml mount from Config.Paths.BaseDir (%s), got mounts: %+v", roePath, spec.Mounts)
	}
}

func TestBuildRunSpec_OpsecSocketPreference(t *testing.T) {
	mgr, _, tmp := newTestManager(t, nil)
	mgr.Config.Paths.BaseDir = tmp

	hostSock := filepath.Join(tmp, "opsec.sock")
	if err := os.WriteFile(hostSock, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	// Fallback to opsec.sock when opsec-container.sock does not exist.
	spec, _, err := mgr.BuildRunSpec(StartOptions{Name: "sock-fallback"})
	if err != nil {
		t.Fatalf("BuildRunSpec fallback failed: %v", err)
	}
	var gotSource string
	for _, m := range spec.Mounts {
		if m.Target == "/run/aits/opsec.sock" {
			gotSource = m.Source
		}
	}
	if gotSource != hostSock {
		t.Fatalf("expected fallback opsec.sock source %q, got %q", hostSock, gotSource)
	}
	if spec.Env["AITS_OPSEC_SOCKET"] != "/run/aits/opsec.sock" {
		t.Errorf("AITS_OPSEC_SOCKET = %q", spec.Env["AITS_OPSEC_SOCKET"])
	}

	// Prefer opsec-container.sock when present alongside opsec.sock.
	restrictedSock := filepath.Join(tmp, "opsec-container.sock")
	if err := os.WriteFile(restrictedSock, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	spec2, _, err := mgr.BuildRunSpec(StartOptions{Name: "sock-restricted"})
	if err != nil {
		t.Fatalf("BuildRunSpec restricted failed: %v", err)
	}
	var gotSource2 string
	count := 0
	for _, m := range spec2.Mounts {
		if m.Target == "/run/aits/opsec.sock" {
			gotSource2 = m.Source
			count++
		}
	}
	if count != 1 || gotSource2 != restrictedSock {
		t.Fatalf("expected single mount from %q, got count=%d source=%q", restrictedSock, count, gotSource2)
	}
}

func TestStart_ExistingContainerWarnsAndOnBeforeAttach(t *testing.T) {
	mgr, fr, tmp := newTestManager(t, nil)
	var errBuf bytes.Buffer
	mgr.Stderr = &errBuf
	fr.inspectReply = &runtime.ContainerInfo{
		Name:  "aits-acme",
		State: "exited",
		Image: "aits/base:latest",
		Labels: map[string]string{
			LabelDesktop:     "true",
			LabelDesktopPort: "6080",
		},
	}

	var events []string
	bTrue := true
	_, err := mgr.Start(context.Background(), StartOptions{
		Name:    "acme",
		Image:   "ad",
		VPNPath: filepath.Join(tmp, "client.ovpn"),
		GUI:     &bTrue,
		CWD:     true,
		OnBeforeAttach: func(meta *EngagementMeta) {
			events = append(events, "before_attach:"+meta.EngagementName)
		},
	})
	if err != nil {
		t.Fatalf("Start existing failed: %v", err)
	}
	if len(fr.runCalls) != 0 {
		t.Fatalf("expected no Run call for existing container, got %d", len(fr.runCalls))
	}
	warn := errBuf.String()
	for _, want := range []string{"already exists", "--vpn", "--image", "--gui", "--cwd", "aits rm acme"} {
		if !strings.Contains(warn, want) {
			t.Errorf("expected warning to contain %q, got %q", want, warn)
		}
	}
	if len(events) != 1 || events[0] != "before_attach:acme" || len(fr.execCalls) != 1 {
		t.Errorf("expected OnBeforeAttach before Exec, got events=%v execCalls=%d", events, len(fr.execCalls))
	}
}

func TestExec_NonTTYAndDetectGUIAbsoluteWaylandAndDigestRefs(t *testing.T) {
	mgr, fr, tmp := newTestManager(t, nil)
	mgr.Stdin = strings.NewReader("id\n")
	var outBuf bytes.Buffer
	mgr.Stdout = &outBuf
	if err := mgr.Exec(context.Background(), "box", []string{"id"}); err != nil {
		t.Fatalf("Exec failed: %v", err)
	}
	if len(fr.execCalls) != 1 || !fr.execCalls[0].Interactive || fr.execCalls[0].TTY {
		t.Fatalf("expected Interactive=true and TTY=false for non-TTY streams, got %+v", fr.execCalls)
	}

	// Regular file *os.File is also not a char device TTY.
	regFile, err := os.CreateTemp(tmp, "pipe-*")
	if err != nil {
		t.Fatal(err)
	}
	defer regFile.Close()
	mgr.Stdin = regFile
	mgr.Stdout = regFile
	if err := mgr.Exec(context.Background(), "box", []string{"id"}); err != nil {
		t.Fatalf("Exec regular file failed: %v", err)
	}
	if fr.execCalls[1].TTY {
		t.Fatalf("expected TTY=false for regular file, got %+v", fr.execCalls[1])
	}

	// Absolute WAYLAND_DISPLAY without XDG_RUNTIME_DIR.
	absSock := filepath.Join(tmp, "wayland-9")
	if err := os.WriteFile(absSock, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	mgr.EnvLookup = func(k string) string {
		if k == "WAYLAND_DISPLAY" {
			return absSock
		}
		return ""
	}
	mode, mounts, envMap, err := mgr.detectGUI()
	if err != nil {
		t.Fatalf("detectGUI abs wayland failed: %v", err)
	}
	if mode != "wayland" || len(mounts) != 1 || mounts[0].Source != absSock || mounts[0].Target != "/tmp/runtime-aits/wayland-9" || envMap["WAYLAND_DISPLAY"] != "wayland-9" {
		t.Fatalf("unexpected abs wayland GUI config: mode=%s mounts=%+v env=%+v", mode, mounts, envMap)
	}

	// @sha256: digests in splitImageRef, ImageBaseName, and RemoteImageRef.
	repo, tag := splitImageRef("ghcr.io/structuredstanza/aits-web@sha256:deadbeef")
	if repo != "ghcr.io/structuredstanza/aits-web" || tag != "@sha256:deadbeef" {
		t.Errorf("splitImageRef digest = (%q, %q)", repo, tag)
	}
	repo2, tag2 := splitImageRef("ghcr.io/structuredstanza/aits-web:v1@sha256:deadbeef")
	if repo2 != "ghcr.io/structuredstanza/aits-web" || tag2 != "v1@sha256:deadbeef" {
		t.Errorf("splitImageRef tag+digest = (%q, %q)", repo2, tag2)
	}
	if got := ImageBaseName("ghcr.io/structuredstanza/aits-web@sha256:deadbeef"); got != "aits-web" {
		t.Errorf("ImageBaseName digest = %q", got)
	}
	if got := RemoteImageRef("aits/web@sha256:deadbeef"); got != "ghcr.io/structuredstanza/aits-web@sha256:deadbeef" {
		t.Errorf("RemoteImageRef digest = %q", got)
	}
	_ = errors.New
}
