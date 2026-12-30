package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aits/tui"
	"github.com/aits/workstation/internal/config"
	"github.com/aits/workstation/internal/container"
	"github.com/aits/workstation/internal/runtime"
)

type stubRuntime struct {
	runSpecs    []runtime.RunSpec
	execSpecs   []runtime.ExecSpec
	stopped     []string
	started     []string
	paused      []string
	unpaused    []string
	removed     []string
	pulled      []string
	built       []runtime.BuildSpec
	commits     []runtime.CommitSpec
	commitID    string
	removedImgs []string
	listResult  []runtime.ContainerInfo
	inspectInfo *runtime.ContainerInfo
	inspectErr  error
	images      []runtime.ImageInfo
	runFn       func(spec runtime.RunSpec) error
	stopErr     error
	removeErr   error
}

func (s *stubRuntime) Kind() runtime.Kind { return runtime.KindPodman }
func (s *stubRuntime) Binary() string     { return "podman" }
func (s *stubRuntime) Run(_ context.Context, spec runtime.RunSpec) (string, error) {
	s.runSpecs = append(s.runSpecs, spec)
	if s.runFn != nil {
		if err := s.runFn(spec); err != nil {
			return "", err
		}
	}
	return "cid001", nil
}
func (s *stubRuntime) Exec(_ context.Context, spec runtime.ExecSpec) error {
	s.execSpecs = append(s.execSpecs, spec)
	return nil
}
func (s *stubRuntime) Start(_ context.Context, name string) error {
	s.started = append(s.started, name)
	return nil
}
func (s *stubRuntime) Stop(_ context.Context, name string, _ int) error {
	s.stopped = append(s.stopped, name)
	return s.stopErr
}
func (s *stubRuntime) Pause(_ context.Context, name string) error {
	s.paused = append(s.paused, name)
	return nil
}
func (s *stubRuntime) Unpause(_ context.Context, name string) error {
	s.unpaused = append(s.unpaused, name)
	return nil
}
func (s *stubRuntime) Remove(_ context.Context, name string, _ bool) error {
	s.removed = append(s.removed, name)
	return s.removeErr
}
func (s *stubRuntime) List(_ context.Context, _ bool, _ string) ([]runtime.ContainerInfo, error) {
	return s.listResult, nil
}
func (s *stubRuntime) Inspect(_ context.Context, _ string) (*runtime.ContainerInfo, error) {
	return s.inspectInfo, s.inspectErr
}
func (s *stubRuntime) Images(_ context.Context, _ string) ([]runtime.ImageInfo, error) {
	return s.images, nil
}
func (s *stubRuntime) Pull(_ context.Context, image string) error {
	s.pulled = append(s.pulled, image)
	return nil
}
func (s *stubRuntime) Build(_ context.Context, spec runtime.BuildSpec) error {
	s.built = append(s.built, spec)
	return nil
}
func (s *stubRuntime) Commit(_ context.Context, spec runtime.CommitSpec) (string, error) {
	s.commits = append(s.commits, spec)
	if s.commitID != "" {
		return s.commitID, nil
	}
	return "sha256:abcdef1234567890", nil
}
func (s *stubRuntime) RemoveImage(_ context.Context, image string, _ bool) error {
	s.removedImgs = append(s.removedImgs, image)
	return nil
}

func newTestApp(t *testing.T, rt runtime.Runtime) (*App, *bytes.Buffer, *bytes.Buffer, string) {
	t.Helper()
	tmp := t.TempDir()
	t.Setenv("AITS_HOME", tmp)
	var out, errBuf bytes.Buffer
	app := &App{
		Stdout:     &out,
		Stderr:     &errBuf,
		Stdin:      strings.NewReader(""),
		Version:    "1.2.3-test",
		ConfigPath: filepath.Join(tmp, "config.yml"),
		RuntimeFactory: func(_ *config.Config) (runtime.Runtime, error) {
			return rt, nil
		},
	}
	return app, &out, &errBuf, tmp
}

func TestCLI_HelpAndVersion(t *testing.T) {
	app, out, errBuf, _ := newTestApp(t, &stubRuntime{})

	if code := app.Run(context.Background(), []string{"version"}); code != 0 {
		t.Fatalf("version exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "1.2.3-test") {
		t.Errorf("version output = %q", out.String())
	}

	out.Reset()
	if code := app.Run(context.Background(), []string{"--help"}); code != 0 {
		t.Fatalf("--help exit=%d", code)
	}
	if !strings.Contains(out.String(), "AITS Core") || !strings.Contains(out.String(), "profile") {
		t.Errorf("unexpected help output: %s", out.String())
	}
}

func TestCLI_ConfigCommands(t *testing.T) {
	app, out, errBuf, tmp := newTestApp(t, &stubRuntime{})

	if code := app.Run(context.Background(), []string{"config", "path"}); code != 0 {
		t.Fatalf("config path exit=%d stderr=%s", code, errBuf.String())
	}
	if strings.TrimSpace(out.String()) != filepath.Join(tmp, "config.yml") {
		t.Errorf("config path = %q", out.String())
	}

	out.Reset()
	if code := app.Run(context.Background(), []string{"config", "init"}); code != 0 {
		t.Fatalf("config init exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "Initialized AITS config") {
		t.Errorf("unexpected config init output: %q", out.String())
	}

	out.Reset()
	if code := app.Run(context.Background(), []string{"config", "show"}); code != 0 {
		t.Fatalf("config show exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "runtime: auto") || !strings.Contains(out.String(), `default_image: "aits/base:latest"`) {
		t.Errorf("unexpected config show output:\n%s", out.String())
	}
}

func TestCLI_ProfileCommandsAndSecretValidation(t *testing.T) {
	app, out, errBuf, tmp := newTestApp(t, &stubRuntime{})

	if code := app.Run(context.Background(), []string{"profile", "init", "ad-lab", "--source", "team"}); code != 0 {
		t.Fatalf("profile init exit=%d stderr=%s", code, errBuf.String())
	}

	out.Reset()
	if code := app.Run(context.Background(), []string{"profile", "ls"}); code != 0 {
		t.Fatalf("profile ls exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "team/ad-lab") {
		t.Errorf("profile ls missing team/ad-lab:\n%s", out.String())
	}

	out.Reset()
	if code := app.Run(context.Background(), []string{"info", "--profile", "team/ad-lab"}); code != 0 {
		t.Fatalf("info --profile exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "Profile: team/ad-lab") {
		t.Errorf("info --profile output:\n%s", out.String())
	}

	out.Reset()
	if code := app.Run(context.Background(), []string{"profile", "validate", "team/ad-lab"}); code != 0 {
		t.Fatalf("profile validate exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "secret-free") {
		t.Errorf("profile validate output: %q", out.String())
	}

	// Secret-containing profile must be rejected.
	badProf := filepath.Join(tmp, "bad.yml")
	_ = os.WriteFile(badProf, []byte("env:\n  ADMIN_PASSWORD: hunter2\n"), 0o600)
	errBuf.Reset()
	if code := app.Run(context.Background(), []string{"profile", "validate", badProf}); code == 0 {
		t.Fatalf("expected non-zero exit for secret-containing profile")
	}
	if !strings.Contains(errBuf.String(), "inline secret") {
		t.Errorf("expected secret error message, got: %s", errBuf.String())
	}
}

func TestCLI_ContainerLifecycleAndFlagsAfterName(t *testing.T) {
	rt := &stubRuntime{
		inspectErr: errors.New("not found"),
		listResult: []runtime.ContainerInfo{
			{
				ID:     "abc123",
				Name:   "aits-client1",
				Image:  "aits/ad:latest",
				State:  "running",
				Status: "Up 10m",
				Labels: map[string]string{
					container.LabelName:        "client1",
					container.LabelDesktop:     "true",
					container.LabelDesktopPort: "6080",
				},
			},
		},
		images: []runtime.ImageInfo{
			{ID: "img123", Repository: "aits/ad", Tag: "latest", Size: "1.2GB", Created: "1d ago"},
		},
	}
	app, out, errBuf, _ := newTestApp(t, rt)

	// Flags AFTER positional <name> must parse properly.
	code := app.Run(context.Background(), []string{
		"start", "client1",
		"--image", "aits/ad:latest",
		"--desktop",
		"--log",
		"--log-method", "script",
		"--env", "TARGET=10.10.10.10",
		"--detach",
	})
	if code != 0 {
		t.Fatalf("start exit=%d stderr=%s", code, errBuf.String())
	}
	if len(rt.runSpecs) != 1 || rt.runSpecs[0].Name != "aits-client1" || rt.runSpecs[0].Image != "aits/ad:latest" {
		t.Fatalf("unexpected runSpecs: %+v", rt.runSpecs)
	}
	if rt.runSpecs[0].Env["AITS_LOG_METHOD"] != "script" || rt.runSpecs[0].Env["TARGET"] != "10.10.10.10" {
		t.Errorf("unexpected env: %+v", rt.runSpecs[0].Env)
	}
	if !strings.Contains(out.String(), "http://127.0.0.1:6080/vnc.html") {
		t.Errorf("expected desktop URL in start output:\n%s", out.String())
	}
	if _, hasPassLabel := rt.runSpecs[0].Labels["aits.desktop_password"]; hasPassLabel {
		t.Errorf("start must not write plaintext desktop password into container labels")
	}

	// exec with --
	if code := app.Run(context.Background(), []string{"exec", "client1", "--", "id", "-u"}); code != 0 {
		t.Fatalf("exec exit=%d stderr=%s", code, errBuf.String())
	}
	if len(rt.execSpecs) != 1 || strings.Join(rt.execSpecs[0].Command, " ") != "id -u" {
		t.Errorf("unexpected exec spec: %+v", rt.execSpecs)
	}

	// ls
	out.Reset()
	if code := app.Run(context.Background(), []string{"ls"}); code != 0 {
		t.Fatalf("ls exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "client1") || !strings.Contains(out.String(), "desktop:6080") {
		t.Errorf("ls output:\n%s", out.String())
	}

	// info <name>
	rt.inspectErr = nil
	rt.inspectInfo = &rt.listResult[0]
	out.Reset()
	if code := app.Run(context.Background(), []string{"info", "client1"}); code != 0 {
		t.Fatalf("info exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "http://127.0.0.1:6080/vnc.html") || strings.Contains(out.String(), "Desktop Pass:") {
		t.Errorf("info output unexpected for desktop:\n%s", out.String())
	}

	// stop, restart, rm
	if code := app.Run(context.Background(), []string{"stop", "client1"}); code != 0 {
		t.Fatalf("stop exit=%d", code)
	}
	if code := app.Run(context.Background(), []string{"restart", "client1"}); code != 0 {
		t.Fatalf("restart exit=%d", code)
	}
	if code := app.Run(context.Background(), []string{"rm", "client1", "--force", "--wipe-workspace"}); code != 0 {
		t.Fatalf("rm exit=%d stderr=%s", code, errBuf.String())
	}

	// image ls / pull / build / rm
	out.Reset()
	if code := app.Run(context.Background(), []string{"image", "ls"}); code != 0 {
		t.Fatalf("image ls exit=%d", code)
	}
	if !strings.Contains(out.String(), "aits/ad") {
		t.Errorf("image ls output:\n%s", out.String())
	}
	if code := app.Run(context.Background(), []string{"image", "pull", "aits/web:latest"}); code != 0 {
		t.Fatalf("image pull exit=%d", code)
	}
	if code := app.Run(context.Background(), []string{"image", "build", "-f", "Dockerfile", "-t", "aits/custom:latest", "."}); code != 0 {
		t.Fatalf("image build exit=%d stderr=%s", code, errBuf.String())
	}
	if code := app.Run(context.Background(), []string{"image", "rm", "aits/custom:latest", "--force"}); code != 0 {
		t.Fatalf("image rm exit=%d", code)
	}
}

func TestCLI_ResponsiveTableAndUIFallback(t *testing.T) {
	rt := &stubRuntime{
		listResult: []runtime.ContainerInfo{
			{
				ID:        "cid1",
				Name:      "aits-ad-corp",
				Image:     "aits/ad:latest",
				State:     "running",
				Status:    "Up 2h",
				IPAddress: "10.8.0.42",
				Labels: map[string]string{
					container.LabelName:      "ad-corp",
					container.LabelProfile:   "local/ad-lab",
					container.LabelVPN:       "corp.ovpn",
					container.LabelWorkspace: "/tmp/ws",
					container.LabelLog:       "true",
					container.LabelLogMethod: "asciinema",
				},
			},
		},
	}
	app, out, errBuf, _ := newTestApp(t, rt)

	// Narrow width drops P2 PROFILE column.
	t.Setenv("COLUMNS", "55")
	if code := app.Run(context.Background(), []string{"ls"}); code != 0 {
		t.Fatalf("ls narrow exit=%d stderr=%s", code, errBuf.String())
	}
	if strings.Contains(out.String(), "PROFILE") {
		t.Errorf("expected P2 PROFILE column to drop at 55 cols:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "ad-corp") {
		t.Errorf("expected ad-corp in narrow ls:\n%s", out.String())
	}

	// Non-TTY `aits ui` / `dash` degrades cleanly to `aits ls` snapshot.
	out.Reset()
	t.Setenv("COLUMNS", "120")
	if code := app.Run(context.Background(), []string{"dash"}); code != 0 {
		t.Fatalf("dash non-tty exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "ad-corp") || !strings.Contains(out.String(), "PROFILE") {
		t.Errorf("expected full ls snapshot from non-tty dash:\n%s", out.String())
	}

	// Help documents ui.
	out.Reset()
	if code := app.Run(context.Background(), []string{"help"}); code != 0 {
		t.Fatalf("help exit=%d", code)
	}
	if !strings.Contains(out.String(), "ui") {
		t.Errorf("expected ui in help output:\n%s", out.String())
	}
}

func TestCLI_InteractiveUI(t *testing.T) {
	rt := &stubRuntime{
		listResult: []runtime.ContainerInfo{
			{
				ID:        "cid1",
				Name:      "aits-ad-corp",
				Image:     "aits/ad:latest",
				State:     "running",
				Status:    "Up 2h",
				IPAddress: "10.8.0.42",
				Labels: map[string]string{
					container.LabelName:      "ad-corp",
					container.LabelWorkspace: "/tmp/ad-ws",
					container.LabelLog:       "true",
					container.LabelLogMethod: "asciinema",
				},
			},
			{
				ID:     "cid2",
				Name:   "aits-web-lab",
				Image:  "aits/web:latest",
				State:  "stopped",
				Status: "Exited (0)",
				Labels: map[string]string{
					container.LabelName: "web-lab",
				},
			},
		},
	}
	app, _, _, _ := newTestApp(t, rt)
	mgr, _, err := app.newManager()
	if err != nil {
		t.Fatalf("newManager: %v", err)
	}

	// Sequence: j (move to web-lab), s (start web-lab), k (back to ad-corp),
	// s (stop ad-corp), i (toggle info), x (exec ad-corp), r (refresh), q (quit).
	input := strings.NewReader("jskisxrq")
	var out bytes.Buffer
	resizeCh := make(chan struct{})
	err = runUIWithIO(
		context.Background(),
		mgr,
		input,
		&out,
		tui.PlainTheme(),
		true,
		100,
		24,
		time.Hour,
		nil,
		resizeCh,
		nil,
		nil,
	)
	if err != nil {
		t.Fatalf("runUIWithIO error: %v", err)
	}

	if len(rt.started) != 1 || rt.started[0] != "aits-web-lab" {
		t.Errorf("expected start aits-web-lab, got %v", rt.started)
	}
	if len(rt.stopped) != 1 || rt.stopped[0] != "aits-ad-corp" {
		t.Errorf("expected stop aits-ad-corp, got %v", rt.stopped)
	}
	if len(rt.execSpecs) != 1 || rt.execSpecs[0].Container != "aits-ad-corp" {
		t.Errorf("expected exec aits-ad-corp, got %+v", rt.execSpecs)
	}
	rendered := out.String()
	if strings.Contains(rendered, "\x1b[?1049h") {
		t.Errorf("ui must never enter alt-buffer")
	}
	if !strings.Contains(rendered, "aits ui") || !strings.Contains(rendered, "› ") || !strings.Contains(rendered, "ws:/tmp/ad-ws -> /workspace") {
		t.Errorf("unexpected ui output:\n%s", rendered)
	}
}

func TestCLI_StartShorthandEphemeralAndNamePrompt(t *testing.T) {
	// 1. Ephemeral box (`aits start ad --rm`): no prompt, named ad-temp, auto-removed on exit.
	rt1 := &stubRuntime{}
	app1, out1, err1, _ := newTestApp(t, rt1)
	if code := app1.Run(context.Background(), []string{"start", "ad", "--rm"}); code != 0 {
		t.Fatalf("aits start ad --rm exited %d: %s", code, err1.String())
	}
	if len(rt1.runSpecs) != 1 || rt1.runSpecs[0].Name != "aits-ad-temp" || rt1.runSpecs[0].Image != "ghcr.io/structuredstanza/aits-ad:latest" {
		t.Fatalf("unexpected ephemeral run spec: %+v", rt1.runSpecs)
	}
	if len(rt1.removed) != 1 || rt1.removed[0] != "aits-ad-temp" {
		t.Fatalf("expected aits-ad-temp to be auto-removed, got %v", rt1.removed)
	}
	if !strings.Contains(out1.String(), "Removed ephemeral container ad-temp") {
		t.Errorf("expected removal confirmation in stdout, got: %s", out1.String())
	}

	// 2. Persistent unnamed box (`aits start web`): prompts for container name from Stdin.
	rt2 := &stubRuntime{}
	app2, _, err2, _ := newTestApp(t, rt2)
	app2.Stdin = strings.NewReader("client-web\n")
	if code := app2.Run(context.Background(), []string{"start", "web", "--detach"}); code != 0 {
		t.Fatalf("aits start web --detach exited %d: %s", code, err2.String())
	}
	if len(rt2.runSpecs) != 1 || rt2.runSpecs[0].Name != "aits-client-web" || rt2.runSpecs[0].Image != "ghcr.io/structuredstanza/aits-web:latest" {
		t.Fatalf("expected prompted name aits-client-web with ghcr.io/structuredstanza/aits-web:latest, got %+v", rt2.runSpecs)
	}

	// 3. Explicit positional name + image alias (`aits start acme full --detach`): no prompt.
	rt3 := &stubRuntime{}
	app3, _, err3, _ := newTestApp(t, rt3)
	if code := app3.Run(context.Background(), []string{"start", "acme", "full", "--detach"}); code != 0 {
		t.Fatalf("aits start acme full --detach exited %d: %s", code, err3.String())
	}
	if len(rt3.runSpecs) != 1 || rt3.runSpecs[0].Name != "aits-acme" || rt3.runSpecs[0].Image != "ghcr.io/structuredstanza/aits-full:latest" {
		t.Fatalf("expected aits-acme with ghcr.io/structuredstanza/aits-full:latest, got %+v", rt3.runSpecs)
	}
}

func TestCLI_StartProfilePreservesImageAndEphemeralRace(t *testing.T) {
	// 1. `aits start --profile web-custom` without a positional name must pull and use prof.Image.
	rt1 := &stubRuntime{}
	app1, _, err1, tmp1 := newTestApp(t, rt1)
	profPath := filepath.Join(tmp1, "profiles", "local", "web-custom.yml")
	if err := os.MkdirAll(filepath.Dir(profPath), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(profPath, []byte("image: aits/web:latest\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	app1.Stdin = strings.NewReader("bounty-box\n")
	if code := app1.Run(context.Background(), []string{"start", "--profile", "web-custom", "--detach"}); code != 0 {
		t.Fatalf("start --profile web-custom exited %d: %s", code, err1.String())
	}
	if len(rt1.runSpecs) != 1 || rt1.runSpecs[0].Name != "aits-bounty-box" || rt1.runSpecs[0].Image != "ghcr.io/structuredstanza/aits-web:latest" {
		t.Fatalf("expected aits-bounty-box with ghcr.io/structuredstanza/aits-web:latest, got %+v", rt1.runSpecs)
	}

	// 2. `aits start --profile web-custom --rm` names the ephemeral box web-temp (not base-temp).
	rt2 := &stubRuntime{}
	app2, _, err2, tmp2 := newTestApp(t, rt2)
	profPath2 := filepath.Join(tmp2, "profiles", "local", "web-custom.yml")
	_ = os.MkdirAll(filepath.Dir(profPath2), 0o750)
	_ = os.WriteFile(profPath2, []byte("image: aits/web:latest\n"), 0o600)
	if code := app2.Run(context.Background(), []string{"start", "--profile", "web-custom", "--rm"}); code != 0 {
		t.Fatalf("start --profile web-custom --rm exited %d: %s", code, err2.String())
	}
	if len(rt2.runSpecs) != 1 || rt2.runSpecs[0].Name != "aits-web-temp" || rt2.runSpecs[0].Image != "ghcr.io/structuredstanza/aits-web:latest" {
		t.Fatalf("expected aits-web-temp with ghcr.io/structuredstanza/aits-web:latest, got %+v", rt2.runSpecs)
	}

	// 3. Concurrent ephemeral `--rm` name-in-use race retries cleanly with a random suffix.
	rt3 := &stubRuntime{}
	rt3.runFn = func(spec runtime.RunSpec) error {
		if spec.Name == "aits-ad-temp" {
			return errors.New(`the container name "aits-ad-temp" is already in use`)
		}
		return nil
	}
	app3, _, err3, _ := newTestApp(t, rt3)
	if code := app3.Run(context.Background(), []string{"start", "ad", "--rm"}); code != 0 {
		t.Fatalf("ephemeral race retry exited %d: %s", code, err3.String())
	}
	if len(rt3.runSpecs) != 2 || rt3.runSpecs[0].Name != "aits-ad-temp" || !strings.HasPrefix(rt3.runSpecs[1].Name, "aits-ad-temp-") {
		t.Fatalf("expected retry with random suffix after aits-ad-temp conflict, got %+v", rt3.runSpecs)
	}
}

func TestCLI_UpIdempotentAndCWDAutoContext(t *testing.T) {
	// 1. CWD auto-context with roe.yml + lab.ovpn and no explicit <name>.
	engDir := filepath.Join(t.TempDir(), "aits-acme-corp")
	if err := os.MkdirAll(engDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(engDir, "roe.yml"), []byte("engagement_name: acme-corp\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ovpnFile := filepath.Join(engDir, "lab.ovpn")
	if err := os.WriteFile(ovpnFile, []byte("client\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(engDir)

	rt1 := &stubRuntime{inspectErr: errors.New("not found")}
	app1, out1, err1, _ := newTestApp(t, rt1)
	if code := app1.Run(context.Background(), []string{"up", "--detach"}); code != 0 {
		t.Fatalf("aits up --detach exited %d: %s", code, err1.String())
	}
	if len(rt1.runSpecs) != 1 {
		t.Fatalf("expected 1 runSpec, got %d", len(rt1.runSpecs))
	}
	spec := rt1.runSpecs[0]
	if spec.Name != "aits-acme-corp" {
		t.Errorf("expected container aits-acme-corp, got %q", spec.Name)
	}
	if spec.Labels[container.LabelWorkspace] != engDir {
		t.Errorf("expected --cwd workspace %q, got %q", engDir, spec.Labels[container.LabelWorkspace])
	}
	if spec.Labels[container.LabelVPN] != "lab.ovpn" {
		t.Errorf("expected auto-wired lab.ovpn, got %q", spec.Labels[container.LabelVPN])
	}
	if !strings.Contains(err1.String(), "Auto-context acme-corp") {
		t.Errorf("expected auto-context notice on stderr, got: %s", err1.String())
	}
	if !strings.Contains(out1.String(), "Up acme-corp") {
		t.Errorf("expected Up summary on stdout, got: %s", out1.String())
	}

	// 2. Idempotent `aits up` when container already exists (stopped -> starts & attaches cleanly).
	rt2 := &stubRuntime{
		inspectInfo: &runtime.ContainerInfo{
			ID:    "cid99",
			Name:  "aits-acme-corp",
			Image: "aits/base:latest",
			State: "stopped",
			Labels: map[string]string{
				container.LabelName: "acme-corp",
			},
		},
	}
	app2, _, err2, _ := newTestApp(t, rt2)
	if code := app2.Run(context.Background(), []string{"up", "acme-corp"}); code != 0 {
		t.Fatalf("idempotent up exited %d: %s", code, err2.String())
	}
	if len(rt2.runSpecs) != 0 {
		t.Errorf("idempotent up must not recreate existing container: %+v", rt2.runSpecs)
	}
	if len(rt2.started) != 1 || rt2.started[0] != "aits-acme-corp" {
		t.Errorf("expected existing stopped container to be started, got %v", rt2.started)
	}
	if len(rt2.execSpecs) != 1 || rt2.execSpecs[0].Container != "aits-acme-corp" {
		t.Errorf("expected shell attach via exec, got %+v", rt2.execSpecs)
	}
}

func TestCLI_DownWorkspaceAndAll(t *testing.T) {
	// 1. Default `aits down <name>` stops+removes container while preserving workspace.
	rt1 := &stubRuntime{}
	app1, out1, err1, tmp1 := newTestApp(t, rt1)
	ws1 := filepath.Join(tmp1, "workspaces", "acme")
	if err := os.MkdirAll(ws1, 0o750); err != nil {
		t.Fatal(err)
	}
	if code := app1.Run(context.Background(), []string{"down", "acme"}); code != 0 {
		t.Fatalf("down acme exited %d: %s", code, err1.String())
	}
	if len(rt1.stopped) != 1 || rt1.stopped[0] != "aits-acme" || len(rt1.removed) != 1 || rt1.removed[0] != "aits-acme" {
		t.Fatalf("expected stop+remove aits-acme, got stopped=%v removed=%v", rt1.stopped, rt1.removed)
	}
	if _, err := os.Stat(ws1); err != nil {
		t.Fatalf("expected default down to preserve workspace %s: %v", ws1, err)
	}
	if !strings.Contains(out1.String(), "Down acme") {
		t.Errorf("unexpected down output: %s", out1.String())
	}

	// 2. `--wipe` without `-y` honors `n` prompt (workspace preserved).
	rt2 := &stubRuntime{}
	app2, _, err2, tmp2 := newTestApp(t, rt2)
	ws2 := filepath.Join(tmp2, "workspaces", "acme")
	if err := os.MkdirAll(ws2, 0o750); err != nil {
		t.Fatal(err)
	}
	app2.Stdin = strings.NewReader("n\n")
	if code := app2.Run(context.Background(), []string{"down", "acme", "--wipe"}); code != 0 {
		t.Fatalf("down --wipe (n) exited %d: %s", code, err2.String())
	}
	if _, err := os.Stat(ws2); err != nil {
		t.Fatalf("expected workspace %s preserved after 'n' prompt: %v", ws2, err)
	}
	if !strings.Contains(err2.String(), "Wipe workspace(s) for acme?") {
		t.Errorf("expected wipe confirmation prompt on stderr, got: %s", err2.String())
	}

	// 3. `--wipe -y` deletes workspace without prompting.
	rt3 := &stubRuntime{}
	app3, out3, err3, tmp3 := newTestApp(t, rt3)
	ws3 := filepath.Join(tmp3, "workspaces", "acme")
	if err := os.MkdirAll(ws3, 0o750); err != nil {
		t.Fatal(err)
	}
	if code := app3.Run(context.Background(), []string{"down", "acme", "--wipe", "-y"}); code != 0 {
		t.Fatalf("down --wipe -y exited %d: %s", code, err3.String())
	}
	if _, err := os.Stat(ws3); !os.IsNotExist(err) {
		t.Fatalf("expected workspace %s wiped with --wipe -y, stat err=%v", ws3, err)
	}
	if !strings.Contains(out3.String(), "workspace wiped") {
		t.Errorf("expected wiped message in stdout, got: %s", out3.String())
	}

	// 4. `--all` removes all managed boxes.
	rt4 := &stubRuntime{
		listResult: []runtime.ContainerInfo{
			{Name: "aits-box1", State: "running", Labels: map[string]string{container.LabelName: "box1"}},
			{Name: "aits-box2", State: "stopped", Labels: map[string]string{container.LabelName: "box2"}},
		},
	}
	app4, _, err4, _ := newTestApp(t, rt4)
	if code := app4.Run(context.Background(), []string{"down", "--all"}); code != 0 {
		t.Fatalf("down --all exited %d: %s", code, err4.String())
	}
	if len(rt4.stopped) != 1 || rt4.stopped[0] != "aits-box1" {
		t.Errorf("expected only running box1 stopped, got %v", rt4.stopped)
	}
	if len(rt4.removed) != 2 || rt4.removed[0] != "aits-box1" || rt4.removed[1] != "aits-box2" {
		t.Errorf("expected both boxes removed, got %v", rt4.removed)
	}
}

func TestCLI_UIUpgradesFilterCreateRemoveAndEnter(t *testing.T) {
	rt := &stubRuntime{
		inspectErr: errors.New("not found"),
		listResult: []runtime.ContainerInfo{
			{
				ID:     "cid1",
				Name:   "aits-ad-corp",
				Image:  "aits/ad:latest",
				State:  "running",
				Status: "Up 2h",
				Labels: map[string]string{
					container.LabelName:    "ad-corp",
					container.LabelProfile: "local/ad-lab",
				},
			},
			{
				ID:     "cid2",
				Name:   "aits-web-lab",
				Image:  "aits/web:latest",
				State:  "stopped",
				Status: "Exited (0)",
				Labels: map[string]string{
					container.LabelName: "web-lab",
				},
			},
		},
	}
	app, _, _, _ := newTestApp(t, rt)
	mgr, _, err := app.newManager()
	if err != nil {
		t.Fatalf("newManager: %v", err)
	}

	// Sequence (note: on non-TTY strings.Reader, \x1b consumes one following byte in readEscapeKey, so \x1b\x1b = Esc):
	// 1. `/web\r` -> filter to web-lab and apply
	// 2. `\r` -> Enter attaches/execs web-lab
	// 3. `\x1b\x1b` -> Esc clears active filter
	// 4. `i\x1b\x1b` -> toggle info drawer, then Esc closes drawer (without quitting)
	// 5. `n2box-new\r` -> [n]ew image 2(web), name "box-new", Enter creates+starts detached
	// 6. `dy` -> [d]elete selected container (ad-corp) confirmed with 'y'
	// 7. `q` -> quit
	seq := "/web\r\r\x1b\x1bi\x1b\x1bn2box-new\rdyq"
	var out bytes.Buffer
	err = runUIWithIO(
		context.Background(),
		mgr,
		strings.NewReader(seq),
		&out,
		tui.PlainTheme(),
		true,
		110,
		24,
		time.Hour,
		nil,
		make(chan struct{}),
		nil,
		nil,
	)
	if err != nil {
		t.Fatalf("runUIWithIO error: %v", err)
	}

	rendered := out.String()
	if !strings.Contains(rendered, "NAME") || !strings.Contains(rendered, "STATE") {
		t.Errorf("expected column header row rendered in UI:\n%s", rendered)
	}
	if !strings.Contains(rendered, "[2s]") {
		t.Errorf("expected [2s] refresh indicator in UI:\n%s", rendered)
	}
	if len(rt.execSpecs) != 1 || rt.execSpecs[0].Container != "aits-web-lab" {
		t.Errorf("expected Enter to exec filtered web-lab, got %+v", rt.execSpecs)
	}
	if len(rt.runSpecs) != 1 || rt.runSpecs[0].Name != "aits-box-new" || rt.runSpecs[0].Image != "ghcr.io/structuredstanza/aits-web:latest" {
		t.Errorf("expected [n] to create+start aits-box-new (web), got %+v", rt.runSpecs)
	}
	if !strings.Contains(rendered, "remove ad-corp? [y:rm  w:rm+wipe  n/Esc:cancel]") {
		t.Errorf("expected [d] inline delete confirmation prompt in UI:\n%s", rendered)
	}
	if len(rt.removed) != 1 || rt.removed[0] != "aits-ad-corp" {
		t.Errorf("expected [d]+y to remove aits-ad-corp, got %v", rt.removed)
	}

	// Verify [start-end/total] pagination indicator when len(list) > maxRows.
	offset := 0
	pgList := append(append([]runtime.ContainerInfo(nil), rt.listResult...), runtime.ContainerInfo{
		ID: "cid3", Name: "aits-osint-1", Image: "aits/osint:latest", State: "running", Status: "Up 1m",
	})
	pgLines := buildUILinesWithStatus(pgList, UIStatus{}, 0, &offset, false, "", 110, 10, tui.PlainTheme())
	if !strings.Contains(strings.Join(pgLines, "\n"), "[1-2/3]") {
		t.Errorf("expected [1-2/3] pagination indicator, got:\n%s", strings.Join(pgLines, "\n"))
	}
}

func TestCLI_ImageRecipesAndBuild(t *testing.T) {
	rt := &stubRuntime{
		images: []runtime.ImageInfo{
			{ID: "imgbase", Repository: "localhost/aits/web", Tag: "latest"},
		},
	}
	app, out, errBuf, tmp := newTestApp(t, rt)

	// 1. image create with comma-separated and repeatable flags
	if code := app.Run(context.Background(), []string{
		"image", "create", "my-web",
		"--from", "web",
		"--apt", "gobuster,nikto",
		"--apt", "jq",
		"--go", "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest",
		"--uv", "impacket==0.12.0",
		"--description", "Web custom stack",
		"--noise", "60",
	}); code != 0 {
		t.Fatalf("image create exit=%d stderr=%s", code, errBuf.String())
	}
	recipeFile := filepath.Join(tmp, "images", "my-web.yml")
	if _, err := os.Stat(recipeFile); err != nil {
		t.Fatalf("expected recipe file %s: %v", recipeFile, err)
	}
	if !strings.Contains(out.String(), "Saved recipe my-web") {
		t.Errorf("unexpected image create output: %s", out.String())
	}

	// 2. image recipes lists saved recipe
	out.Reset()
	if code := app.Run(context.Background(), []string{"image", "recipes"}); code != 0 {
		t.Fatalf("image recipes exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "my-web") || !strings.Contains(out.String(), "web") {
		t.Errorf("unexpected image recipes output:\n%s", out.String())
	}

	// 3. image build --recipe my-web --dry-run (prefers localhost/aits/web:latest, no Build call)
	out.Reset()
	if code := app.Run(context.Background(), []string{"image", "build", "--recipe", "my-web", "--dry-run"}); code != 0 {
		t.Fatalf("image build --dry-run exit=%d stderr=%s", code, errBuf.String())
	}
	if len(rt.built) != 0 {
		t.Fatalf("expected no Build call on --dry-run, got %+v", rt.built)
	}
	if !strings.Contains(out.String(), "FROM localhost/aits/web:latest") || !strings.Contains(out.String(), "gobuster nikto jq") {
		t.Errorf("unexpected dry-run Containerfile:\n%s", out.String())
	}

	// 4. image build --recipe my-web (runs Build and writes host tool-manifest JSON)
	out.Reset()
	if code := app.Run(context.Background(), []string{"image", "build", "--recipe", "my-web", "--no-cache"}); code != 0 {
		t.Fatalf("image build --recipe exit=%d stderr=%s", code, errBuf.String())
	}
	if len(rt.built) != 1 || rt.built[0].Tag != "aits/my-web:latest" || !rt.built[0].NoCache {
		t.Fatalf("unexpected Build call: %+v", rt.built)
	}
	manifestPath := filepath.Join(tmp, "tool-manifests", "my-web.json")
	data, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatalf("expected host manifest %s: %v", manifestPath, err)
	}
	if !strings.Contains(string(data), `"nuclei"`) || !strings.Contains(string(data), `"impacket"`) || !strings.Contains(string(data), `"gobuster"`) {
		t.Errorf("host manifest missing expected tools:\n%s", string(data))
	}
}

func TestCLI_CommitCleanAndGuards(t *testing.T) {
	// 1. Running managed container with default --clean=true
	rt := &stubRuntime{
		inspectInfo: &runtime.ContainerInfo{
			ID:    "cid1",
			Name:  "aits-acme",
			Image: "aits/ad:latest",
			State: "running",
			Labels: map[string]string{
				container.LabelManaged: "true",
				container.LabelName:    "acme",
			},
		},
	}
	app, out, errBuf, _ := newTestApp(t, rt)
	if code := app.Run(context.Background(), []string{"commit", "acme", "aits/acme-snap:v1", "--message", "after setup"}); code != 0 {
		t.Fatalf("commit exit=%d stderr=%s", code, errBuf.String())
	}
	if len(rt.execSpecs) != 1 || rt.execSpecs[0].Container != "aits-acme" {
		t.Fatalf("expected 1 cleanup exec on aits-acme, got %+v", rt.execSpecs)
	}
	cleanCmd := strings.Join(rt.execSpecs[0].Command, " ")
	if strings.Contains(cleanCmd, "/workspace") {
		t.Errorf("cleanup command must never touch /workspace: %q", cleanCmd)
	}
	for _, want := range []string{
		"/var/log/aits/sentinel/*",
		"/var/run/aits/wg0.conf",
		"/var/run/aits/desktop.info",
		"! -name 'tmux-*'",
		"! -name '.X11-unix'",
		"! -name 'runtime-aits'",
		"! -name '.aits.Xauthority'",
		"/var/log/aits/vpn.log",
		"/var/log/aits/setup.log",
		"/var/log/aits/desktop.log",
		"/var/lib/aits/.setup-done",
	} {
		if !strings.Contains(cleanCmd, want) {
			t.Errorf("cleanup command missing %q: %q", want, cleanCmd)
		}
	}
	if strings.Contains(cleanCmd, "rm -rf /tmp/*") {
		t.Errorf("cleanup command must not blindly nuke /tmp sockets: %q", cleanCmd)
	}
	if len(rt.commits) != 1 || rt.commits[0].Container != "aits-acme" || rt.commits[0].Image != "aits/acme-snap:v1" || rt.commits[0].Message != "after setup" {
		t.Fatalf("unexpected commit spec: %+v", rt.commits)
	}
	if !strings.Contains(out.String(), "Committed acme -> aits/acme-snap:v1 (abcdef123456)") {
		t.Errorf("unexpected commit stdout: %q", out.String())
	}

	// 1b. Desktop-enabled container with --clean=true locks root password and clears AITS_DESKTOP_PASSWORD.
	rtDesk := &stubRuntime{
		inspectInfo: &runtime.ContainerInfo{
			ID:    "cid-desk",
			Name:  "aits-desk",
			Image: "aits/ad:latest",
			State: "running",
			Labels: map[string]string{
				container.LabelManaged: "true",
				container.LabelName:    "desk",
				container.LabelDesktop: "true",
			},
		},
	}
	appDesk, _, errDesk, _ := newTestApp(t, rtDesk)
	if code := appDesk.Run(context.Background(), []string{"commit", "desk", "aits/desk-snap:v1"}); code != 0 {
		t.Fatalf("desktop commit exit=%d stderr=%s", code, errDesk.String())
	}
	if len(rtDesk.execSpecs) != 1 || !strings.Contains(strings.Join(rtDesk.execSpecs[0].Command, " "), "passwd -l root") {
		t.Errorf("expected desktop clean to lock root password, got %+v", rtDesk.execSpecs)
	}
	if len(rtDesk.commits) != 1 || len(rtDesk.commits[0].Changes) != 1 || rtDesk.commits[0].Changes[0] != "ENV AITS_DESKTOP_PASSWORD=" {
		t.Errorf("expected desktop commit to clear AITS_DESKTOP_PASSWORD via --change, got %+v", rtDesk.commits)
	}

	// 2. Stopped managed container with --clean=true must fail cleanly without lying
	rt2 := &stubRuntime{
		inspectInfo: &runtime.ContainerInfo{
			ID:    "cid2",
			Name:  "aits-acme",
			State: "exited",
			Labels: map[string]string{
				container.LabelManaged: "true",
				container.LabelName:    "acme",
			},
		},
	}
	app2, _, errBuf2, _ := newTestApp(t, rt2)
	if code := app2.Run(context.Background(), []string{"commit", "acme", "aits/acme-snap:v1"}); code == 0 {
		t.Fatalf("expected error committing stopped container with --clean=true")
	}
	if !strings.Contains(errBuf2.String(), "--clean=false") || len(rt2.commits) != 0 {
		t.Errorf("expected --clean=false guidance and no commit, stderr=%q commits=%+v", errBuf2.String(), rt2.commits)
	}

	// 3. Stopped managed container with --clean=false succeeds without exec
	if code := app2.Run(context.Background(), []string{"commit", "acme", "aits/acme-snap:v1", "--clean=false"}); code != 0 {
		t.Fatalf("commit --clean=false exit=%d stderr=%s", code, errBuf2.String())
	}
	if len(rt2.execSpecs) != 0 || len(rt2.commits) != 1 {
		t.Errorf("expected 0 execs and 1 commit with --clean=false, execs=%d commits=%d", len(rt2.execSpecs), len(rt2.commits))
	}

	// 4. Non-AITS container (missing aits.managed=true) is refused
	rt3 := &stubRuntime{
		inspectInfo: &runtime.ContainerInfo{
			ID:     "cid3",
			Name:   "random-box",
			State:  "running",
			Labels: map[string]string{},
		},
	}
	app3, _, errBuf3, _ := newTestApp(t, rt3)
	if code := app3.Run(context.Background(), []string{"commit", "random-box", "aits/nope:latest"}); code == 0 {
		t.Fatalf("expected refusal for non-AITS container")
	}
	if !strings.Contains(errBuf3.String(), "refusing to commit non-AITS container") {
		t.Errorf("expected refusal message, got: %s", errBuf3.String())
	}
}

func TestCLI_DetectCWDContextWireGuardValidation(t *testing.T) {
	// 1. Unrelated nginx.conf / tmux.conf must NOT trigger VPN auto-context.
	dir1 := filepath.Join(t.TempDir(), "web-app")
	if err := os.MkdirAll(dir1, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir1, "nginx.conf"), []byte("server { listen 80; }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if name, vpn, ok := detectCWDContext(dir1); ok || vpn != "" || name != "" {
		t.Fatalf("expected nginx.conf ignored, got name=%q vpn=%q ok=%v", name, vpn, ok)
	}

	// 2. roe.yml + unrelated tmux.conf triggers CWD context but leaves vpnPath empty.
	dir2 := filepath.Join(t.TempDir(), "eng-tmux")
	if err := os.MkdirAll(dir2, 0o750); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(dir2, "roe.yml"), []byte("engagement_name: eng-tmux\n"), 0o600)
	_ = os.WriteFile(filepath.Join(dir2, "tmux.conf"), []byte("set -g mouse on\n"), 0o600)
	name, vpn, ok := detectCWDContext(dir2)
	if !ok || name != "eng-tmux" || vpn != "" {
		t.Fatalf("expected roe.yml context with empty vpn, got name=%q vpn=%q ok=%v", name, vpn, ok)
	}

	// 3. Valid WireGuard .conf containing [Interface] and [Peer] is detected.
	dir3 := filepath.Join(t.TempDir(), "eng-wg")
	if err := os.MkdirAll(dir3, 0o750); err != nil {
		t.Fatal(err)
	}
	wgFile := filepath.Join(dir3, "wg0.conf")
	_ = os.WriteFile(wgFile, []byte("[Interface]\nPrivateKey = abc\n[Peer]\nPublicKey = def\n"), 0o600)
	name, vpn, ok = detectCWDContext(dir3)
	if !ok || name != "eng-wg" || vpn != wgFile {
		t.Fatalf("expected wg0.conf detected, got name=%q vpn=%q ok=%v", name, vpn, ok)
	}
}

func TestCLI_UIRawModeRestoreEnterAutoStartAndPolish(t *testing.T) {
	rt := &stubRuntime{
		listResult: []runtime.ContainerInfo{
			{
				ID:     "cid-stop",
				Name:   "aits-stopped-box",
				Image:  "ghcr.io/structuredstanza/aits-ad:latest",
				State:  "stopped",
				Status: "Exited (0)",
				Labels: map[string]string{
					container.LabelName:      "stopped-box",
					container.LabelShell:     "/bin/zsh",
					container.LabelWorkspace: "/very/long/path/to/workspace/for/engagement",
				},
			},
			{
				ID:     "cid-run",
				Name:   "aits-run-box",
				Image:  "localhost/aits/web:latest",
				State:  "running",
				Status: "Up 5m",
				Labels: map[string]string{container.LabelName: "run-box"},
			},
		},
	}
	app, _, _, _ := newTestApp(t, rt)
	mgr, _, err := app.newManager()
	if err != nil {
		t.Fatalf("newManager: %v", err)
	}

	restore1Calls, restore2Calls, makeRawCalls := 0, 0, 0
	restore1 := func() { restore1Calls++ }
	makeRaw := func() (func(), error) {
		makeRawCalls++
		return func() { restore2Calls++ }, nil
	}

	// Enter on stopped container auto-starts it, attaches via InteractiveShellCommand,
	// re-enters raw mode, and uppercase 'Q' exits restoring the NEW raw-mode session.
	var out bytes.Buffer
	err = runUIWithIO(
		context.Background(),
		mgr,
		strings.NewReader("\rQ"),
		&out,
		tui.NewTheme(true, true),
		true,
		100,
		24,
		time.Hour,
		nil,
		make(chan struct{}),
		restore1,
		makeRaw,
	)
	if err != nil {
		t.Fatalf("runUIWithIO error: %v", err)
	}
	if restore1Calls != 1 || makeRawCalls != 1 || restore2Calls != 1 {
		t.Fatalf("raw mode restore leak: restore1=%d makeRaw=%d restore2=%d", restore1Calls, makeRawCalls, restore2Calls)
	}
	if len(rt.started) != 1 || rt.started[0] != "aits-stopped-box" {
		t.Fatalf("expected stopped container auto-started on Enter, got %v", rt.started)
	}
	if len(rt.execSpecs) != 1 || rt.execSpecs[0].Container != "aits-stopped-box" {
		t.Fatalf("expected exec on aits-stopped-box, got %+v", rt.execSpecs)
	}
	execCmd := strings.Join(rt.execSpecs[0].Command, " ")
	if !strings.Contains(execCmd, "tmux new-session -A -s aits") || !strings.Contains(execCmd, "/bin/zsh") {
		t.Errorf("expected Enter to use InteractiveShellCommand with tmux + /bin/zsh, got %q", execCmd)
	}

	// Verify polish: shortened image prefixes, active-row Surface highlight, statusMsg before ws:..., and no 12-row cap.
	offset := 0
	lines := buildUILinesWithStatus(rt.listResult, UIStatus{}, 0, &offset, false, "started ok", 70, 24, tui.NewTheme(true, true))
	joined := strings.Join(lines, "\n")
	stripped := tui.StripANSI(joined)
	if strings.Contains(stripped, "ghcr.io/structuredstanza/aits-") || strings.Contains(stripped, "localhost/aits/") {
		t.Errorf("expected shortened image names, got:\n%s", stripped)
	}
	if !strings.Contains(stripped, "ad:latest") || !strings.Contains(stripped, "web:latest") {
		t.Errorf("expected ad:latest and web:latest in IMAGE column:\n%s", stripped)
	}
	if !strings.Contains(joined, "\x1b[48;2;16;16;16;") {
		t.Errorf("expected active row th.Surface highlight in color UI output")
	}
	footer := tui.StripANSI(lines[len(lines)-1])
	if !strings.HasPrefix(footer, "[started ok]") {
		t.Errorf("expected statusMsg before ws:... in footer, got %q", footer)
	}

	if gotMax := uiMaxRows(40, false, false); gotMax <= 12 {
		t.Errorf("expected hardcoded 12-row cap removed on tall terminal (rows=40), got %d", gotMax)
	}
}

func TestCLI_HaltAndResume(t *testing.T) {
	rt := &stubRuntime{
		listResult: []runtime.ContainerInfo{
			{Name: "aits-box1", State: "running"},
			{Name: "aits-box2", State: "exited"},
		},
	}
	app, out, errBuf, tmp := newTestApp(t, rt)

	// Start mock Oracle UDS server accepting POST /v1/halt.
	sockPath := filepath.Join(tmp, "opsec.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer ln.Close()

	var haltPayloads []map[string]any
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/halt", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		haltPayloads = append(haltPayloads, m)
		w.WriteHeader(http.StatusOK)
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	if code := app.Run(context.Background(), []string{"halt", "--reason", "blue team alert"}); code != 0 {
		t.Fatalf("halt exit=%d stderr=%s", code, errBuf.String())
	}
	if len(rt.paused) != 1 || rt.paused[0] != "aits-box1" {
		t.Fatalf("paused = %v, want [aits-box1]", rt.paused)
	}
	if !strings.Contains(out.String(), "aits-box1") || !strings.Contains(out.String(), "Oracle: halted") {
		t.Errorf("unexpected halt output:\n%s", out.String())
	}

	// Simulate box1 now paused and resume.
	rt.listResult[0].State = "paused"
	out.Reset()
	if code := app.Run(context.Background(), []string{"resume"}); code != 0 {
		t.Fatalf("resume exit=%d stderr=%s", code, errBuf.String())
	}
	if len(rt.unpaused) != 1 || rt.unpaused[0] != "aits-box1" {
		t.Fatalf("unpaused = %v, want [aits-box1]", rt.unpaused)
	}
	if len(haltPayloads) != 2 || haltPayloads[0]["halted"] != true || haltPayloads[1]["halted"] != false {
		t.Fatalf("unexpected oracle halt payloads: %+v", haltPayloads)
	}

	// Without Oracle socket running, halt still succeeds with warning.
	_ = srv.Close()
	_ = os.Remove(sockPath)
	rt.paused = nil
	rt.listResult[0].State = "running"
	errBuf.Reset()
	if code := app.Run(context.Background(), []string{"halt"}); code != 0 {
		t.Fatalf("halt without oracle exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "warn:") || len(rt.paused) != 1 {
		t.Errorf("expected warning and container pause when oracle down: stderr=%q paused=%v", errBuf.String(), rt.paused)
	}
}

func TestCLI_CloseoutReportAndSync(t *testing.T) {
	rt := &stubRuntime{inspectErr: errors.New("not found")}
	app, out, errBuf, tmp := newTestApp(t, rt)

	ws := filepath.Join(tmp, "workspaces", "acme")
	if err := os.MkdirAll(ws, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, ".aits-history.json"), []byte(`{"version":1,"next_cred_id":1,"next_host_id":2,"creds":[],"hosts":[{"id":"H-1","ip":"10.0.0.5"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}

	// Report
	reportOut := filepath.Join(tmp, "rep")
	if code := app.Run(context.Background(), []string{"report", "acme", "--format", "all", "--out", reportOut}); code != 0 {
		t.Fatalf("report exit=%d stderr=%s", code, errBuf.String())
	}
	if _, err := os.Stat(filepath.Join(reportOut, "engagement-report.html")); err != nil {
		t.Fatalf("missing html report: %v", err)
	}

	// Sync init + push + pull
	if code := app.Run(context.Background(), []string{"sync", "init", "acme"}); code != 0 {
		t.Fatalf("sync init exit=%d stderr=%s", code, errBuf.String())
	}
	if code := app.Run(context.Background(), []string{"sync", "push", "acme"}); code != 0 {
		t.Fatalf("sync push exit=%d stderr=%s", code, errBuf.String())
	}
	if code := app.Run(context.Background(), []string{"sync", "pull", "acme"}); code != 0 {
		t.Fatalf("sync pull exit=%d stderr=%s", code, errBuf.String())
	}

	// Seed sentinel directory so closeout --wipe is verified to clean workspace + sentinel + sync + sync-keys.
	sentDir := filepath.Join(tmp, "sentinel", "acme")
	if err := os.MkdirAll(sentDir, 0o750); err != nil {
		t.Fatal(err)
	}
	validChainedEvent := `{"event_id":"a6bb5e8b-993e-4f52-bf94-ab9a822de332","timestamp_start":"2026-12-29T22:38:30.838865227Z","timestamp_end":"2026-12-29T22:38:30.838865227Z","duration_ms":0,"container_name":"acme","image_tag":"","operator_host_user":"obscurity","shell_type":"bash","session_id":"","pid":3170023,"cwd":"/home/obscurity","raw_command":"id","resolved_command":"id","exit_code":0,"event_hash":"d94ca00ed4c398f88c4d940852fe7e314203bcb5f7399921a3a74c2518d70a45"}` + "\n"
	if err := os.WriteFile(filepath.Join(sentDir, "logs.json"), []byte(validChainedEvent), 0o600); err != nil {
		t.Fatal(err)
	}

	// Closeout with encryption + wipe
	t.Setenv("AITS_TEST_PASS", "archive-secret-99")
	archPath := filepath.Join(tmp, "acme.tar.gz")
	out.Reset()
	if code := app.Run(context.Background(), []string{"closeout", "acme", "--archive", archPath, "--passphrase-env", "AITS_TEST_PASS", "--wipe", "-y"}); code != 0 {
		t.Fatalf("closeout exit=%d stderr=%s", code, errBuf.String())
	}
	if _, err := os.Stat(archPath + ".enc"); err != nil {
		t.Fatalf("expected encrypted archive %s.enc: %v", archPath, err)
	}
	for _, wipedPath := range []string{
		ws,
		sentDir,
		filepath.Join(tmp, "sync", "acme"),
		filepath.Join(tmp, "sync-keys", "acme.key"),
	} {
		if _, err := os.Stat(wipedPath); !os.IsNotExist(err) {
			t.Fatalf("expected %s wiped after closeout --wipe, stat err=%v", wipedPath, err)
		}
	}

	// Closeout --wipe must fail loudly if stopping the container fails (never silently report wiped).
	rtFail := &stubRuntime{
		inspectInfo: &runtime.ContainerInfo{Name: "aits-failbox", State: "running"},
		stopErr:     errors.New("daemon busy"),
	}
	appFail, outFail, errFail, tmpFail := newTestApp(t, rtFail)
	wsFail := filepath.Join(tmpFail, "workspaces", "failbox")
	if err := os.MkdirAll(wsFail, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsFail, "notes.txt"), []byte("keep me"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := appFail.Run(context.Background(), []string{"closeout", "failbox", "--archive", filepath.Join(tmpFail, "f.tar.gz"), "--wipe", "-y"}); code == 0 {
		t.Fatalf("expected closeout --wipe to fail when container stop fails, stdout=%s", outFail.String())
	}
	if !strings.Contains(errFail.String(), "daemon busy") {
		t.Errorf("expected stop error reported on stderr, got: %s", errFail.String())
	}
	if _, err := os.Stat(wsFail); err != nil {
		t.Errorf("workspace should not be wiped when container stop failed: %v", err)
	}
}

func TestCLI_ImageLSIncludesGHCRAndRecipeFindsGHCR(t *testing.T) {
	rt := &stubRuntime{
		images: []runtime.ImageInfo{
			{ID: "img1", Repository: "localhost/aits/base", Tag: "latest", Size: "500MB", Created: "1d"},
			{ID: "img2", Repository: "ghcr.io/structuredstanza/aits-web", Tag: "latest", Size: "1.1GB", Created: "2d"},
			{ID: "img2", Repository: "ghcr.io/structuredstanza/aits-web", Tag: "latest", Size: "1.1GB", Created: "2d"},
			{ID: "img3", Repository: "docker.io/library/ubuntu", Tag: "24.04", Size: "80MB", Created: "3d"},
		},
	}
	app, out, errBuf, _ := newTestApp(t, rt)

	if code := app.Run(context.Background(), []string{"image", "ls"}); code != 0 {
		t.Fatalf("image ls exit=%d stderr=%s", code, errBuf.String())
	}
	got := out.String()
	if !strings.Contains(got, "localhost/aits/base") || !strings.Contains(got, "ghcr.io/structuredstanza/aits-web") {
		t.Errorf("image ls missing expected AITS/GHCR images:\n%s", got)
	}
	if strings.Contains(got, "ubuntu") {
		t.Errorf("image ls without --all should hide non-AITS images:\n%s", got)
	}
	if strings.Count(got, "ghcr.io/structuredstanza/aits-web") != 1 {
		t.Errorf("expected deduplicated GHCR image row:\n%s", got)
	}

	// --all includes non-AITS images too.
	out.Reset()
	if code := app.Run(context.Background(), []string{"image", "ls", "--all"}); code != 0 {
		t.Fatalf("image ls --all exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "ubuntu") {
		t.Errorf("image ls --all should show ubuntu:\n%s", out.String())
	}

	// Recipe --from web resolves to local ghcr.io/structuredstanza/aits-web:latest when localhost/aits/web is absent.
	if code := app.Run(context.Background(), []string{"image", "create", "gh-web", "--from", "web", "--apt", "jq"}); code != 0 {
		t.Fatalf("image create exit=%d stderr=%s", code, errBuf.String())
	}
	out.Reset()
	if code := app.Run(context.Background(), []string{"image", "build", "--recipe", "gh-web", "--dry-run"}); code != 0 {
		t.Fatalf("image build --dry-run exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "FROM ghcr.io/structuredstanza/aits-web:latest") {
		t.Errorf("expected FROM ghcr.io/structuredstanza/aits-web:latest, got:\n%s", out.String())
	}
}

type desktopBeforeAttachStub struct {
	stubRuntime
	out          *bytes.Buffer
	seenAtExec   string
}

func (d *desktopBeforeAttachStub) Exec(ctx context.Context, spec runtime.ExecSpec) error {
	d.seenAtExec = d.out.String()
	return d.stubRuntime.Exec(ctx, spec)
}

func TestCLI_StartDesktopPrintsBeforeAttachWithoutDuplicate(t *testing.T) {
	rt := &desktopBeforeAttachStub{
		stubRuntime: stubRuntime{inspectErr: errors.New("not found")},
	}
	app, out, errBuf, _ := newTestApp(t, rt)
	rt.out = out

	if code := app.Run(context.Background(), []string{"start", "deskbox", "--desktop"}); code != 0 {
		t.Fatalf("start --desktop exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(rt.seenAtExec, "http://127.0.0.1:6080/vnc.html") || !strings.Contains(rt.seenAtExec, "password:") {
		t.Errorf("expected desktop URL and password printed BEFORE Exec attach, got:\n%q", rt.seenAtExec)
	}
	if got := out.String(); strings.Count(got, "http://127.0.0.1:6080/vnc.html") != 1 {
		t.Errorf("expected desktop URL printed exactly once (not duplicated after exit), got:\n%s", got)
	}
}

func TestCLI_UI_PausedUnpausePersistentDefaultNameAndInspectIP(t *testing.T) {
	rt := &stubRuntime{
		listResult: []runtime.ContainerInfo{
			{
				ID:     "cid1",
				Name:   "aits-pbox",
				Image:  "aits/ad:latest",
				State:  "paused",
				Status: "Paused",
				Labels: map[string]string{
					container.LabelName: "pbox",
				},
			},
		},
		inspectInfo: &runtime.ContainerInfo{
			ID:        "cid1",
			Name:      "aits-pbox",
			State:     "paused",
			IPAddress: "10.88.0.9",
			Network:   "podman",
		},
	}
	app, _, _, _ := newTestApp(t, rt)
	mgr, _, err := app.newManager()
	if err != nil {
		t.Fatalf("newManager: %v", err)
	}

	restoreCalls := 0
	makeRawCalls := 0
	restoreFn := func() { restoreCalls++ }
	makeRawFn := func() (func(), error) {
		makeRawCalls++
		return func() { restoreCalls++ }, nil
	}

	// 1. 'i' inspects IP, 's' unpauses paused container, '\r' (Enter) on paused calls Unpause+Exec, 'n1\r' creates persistent default 'base-1'.
	var out bytes.Buffer
	err = runUIWithIO(
		context.Background(),
		mgr,
		strings.NewReader("is\rq"),
		&out,
		tui.PlainTheme(),
		true,
		110,
		24,
		time.Hour,
		nil,
		make(chan struct{}),
		restoreFn,
		makeRawFn,
	)
	if err != nil {
		t.Fatalf("runUIWithIO error: %v", err)
	}
	if len(rt.unpaused) != 2 || rt.unpaused[0] != "aits-pbox" || rt.unpaused[1] != "aits-pbox" {
		t.Errorf("expected Unpause on both 's' and Enter for paused container, got %v", rt.unpaused)
	}
	if len(rt.started) != 0 {
		t.Errorf("expected no Runtime.Start calls for paused container, got %v", rt.started)
	}
	if !strings.Contains(out.String(), "10.88.0.9") {
		t.Errorf("expected Inspect-populated IP 10.88.0.9 in UI output:\n%s", out.String())
	}

	// 2. 'n1\r' creates persistent <alias>-1 (not -temp) and restores/re-enters raw mode around Start.
	rt.inspectInfo = nil
	rt.inspectErr = errors.New("not found")
	restoreCalls = 0
	makeRawCalls = 0
	out.Reset()
	err = runUIWithIO(
		context.Background(),
		mgr,
		strings.NewReader("n1\rq"),
		&out,
		tui.PlainTheme(),
		true,
		110,
		24,
		time.Hour,
		nil,
		make(chan struct{}),
		restoreFn,
		makeRawFn,
	)
	if err != nil {
		t.Fatalf("runUIWithIO new box error: %v", err)
	}
	if len(rt.runSpecs) != 1 || rt.runSpecs[0].Name != "aits-base-1" {
		t.Errorf("expected persistent default name aits-base-1, got %+v", rt.runSpecs)
	}
	if restoreCalls < 2 || makeRawCalls != 1 {
		t.Errorf("expected raw mode restored around mgr.Start and re-entered, restore=%d makeRaw=%d", restoreCalls, makeRawCalls)
	}

	// 3. Omitting dead IP column when no container has IPAddress.
	offset := 0
	noIPLines := buildUILinesWithStatus([]runtime.ContainerInfo{{ID: "c1", Name: "aits-box", Image: "aits/base:latest", State: "running", Status: "Up"}}, UIStatus{}, 0, &offset, false, "", 120, 24, tui.PlainTheme())
	if strings.Contains(noIPLines[3], "IP") {
		t.Errorf("expected dead IP column omitted when no container has IP, header=%q", noIPLines[3])
	}
}

func TestCLI_ExpandPathOnWorkflowFlags(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	rt := &stubRuntime{inspectErr: errors.New("not found")}
	app, _, errBuf, tmp := newTestApp(t, rt)

	ws := filepath.Join(tmp, "workspaces", "acme")
	if err := os.MkdirAll(ws, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, ".aits-history.json"), []byte(`{"version":1,"next_cred_id":1,"next_host_id":1,"creds":[],"hosts":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}

	if code := app.Run(context.Background(), []string{"report", "acme", "--format", "md", "--out", "~/rep-out"}); code != 0 {
		t.Fatalf("report exit=%d stderr=%s", code, errBuf.String())
	}
	if _, err := os.Stat(filepath.Join(home, "rep-out", "engagement-report.md")); err != nil {
		t.Fatalf("expected report expanded into ~/rep-out: %v", err)
	}

	if code := app.Run(context.Background(), []string{"sync", "init", "acme", "--key-file", "~/custom.key"}); code != 0 {
		t.Fatalf("sync init exit=%d stderr=%s", code, errBuf.String())
	}
	if _, err := os.Stat(filepath.Join(home, "custom.key")); err != nil {
		t.Fatalf("expected key-file expanded into ~/custom.key: %v", err)
	}

	if code := app.Run(context.Background(), []string{"closeout", "acme", "--archive", "~/acme-out.tar.gz"}); code != 0 {
		t.Fatalf("closeout exit=%d stderr=%s", code, errBuf.String())
	}
	if _, err := os.Stat(filepath.Join(home, "acme-out.tar.gz")); err != nil {
		t.Fatalf("expected archive expanded into ~/acme-out.tar.gz: %v", err)
	}
}

func runUIWithIO(
	ctx context.Context,
	mgr *container.Manager,
	in io.Reader,
	out io.Writer,
	th tui.Theme,
	isTTY bool,
	cols, rows int,
	refreshInterval time.Duration,
	sizeFile *os.File,
	resizeCh <-chan struct{},
	restore func(),
	makeRaw func() (func(), error),
) error {
	return runUIWithDeps(ctx, mgr, in, out, th, isTTY, cols, rows, refreshInterval, sizeFile, resizeCh, restore, makeRaw, func(c context.Context, list []runtime.ContainerInfo) UIStatus {
		return FetchUIStatus(c, mgr.Config, list)
	})
}

func buildUILinesWithStatus(
	list []runtime.ContainerInfo,
	uiStatus UIStatus,
	cursor int,
	offset *int,
	showInfo bool,
	statusMsg string,
	cols, rows int,
	th tui.Theme,
) []string {
	st := uiState{
		cursor:    cursor,
		offset:    *offset,
		showInfo:  showInfo,
		statusMsg: statusMsg,
	}
	lines := buildUILinesWithState(list, uiStatus, &st, cols, rows, th)
	*offset = st.offset
	return lines
}
