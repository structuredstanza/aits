package cli

import (
	"bytes"
	"context"
	"errors"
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
	removed     []string
	pulled      []string
	built       []runtime.BuildSpec
	removedImgs []string
	listResult  []runtime.ContainerInfo
	inspectInfo *runtime.ContainerInfo
	inspectErr  error
	images      []runtime.ImageInfo
	runFn       func(spec runtime.RunSpec) error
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
	return nil
}
func (s *stubRuntime) Remove(_ context.Context, name string, _ bool) error {
	s.removed = append(s.removed, name)
	return nil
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
					container.LabelDesktopPass: "secretpass123456",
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
	if !strings.Contains(out.String(), "Desktop Pass:") || !strings.Contains(out.String(), "secretpass123456") {
		t.Errorf("info output missing desktop credentials:\n%s", out.String())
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
