package exec

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	osexec "os/exec"
	"strings"
	"sync"
	"syscall"
	"time"
)

// maxCaptureBytes caps stdout/stderr captured from synchronous OSRunner calls at 16 MiB.
const maxCaptureBytes = 16 << 20

type boundedBuffer struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	rem := b.limit - b.buf.Len()
	if rem <= 0 {
		b.truncated = true
		return len(p), nil
	}
	if len(p) > rem {
		b.truncated = true
		_, _ = b.buf.Write(p[:rem])
		return len(p), nil
	}
	return b.buf.Write(p)
}

func (b *boundedBuffer) Bytes() []byte {
	return b.buf.Bytes()
}

// Process represents a running OS or mocked background process.
type Process interface {
	Wait() (exitCode int, err error)
	Kill() error
}

// CommandRunner abstracts external CLI execution (docker/podman) for testability.
type CommandRunner interface {
	Run(ctx context.Context, name string, args ...string) (stdout, stderr []byte, exitCode int, err error)
	RunWithStdin(ctx context.Context, stdin io.Reader, name string, args ...string) (stdout, stderr []byte, exitCode int, err error)
	Start(ctx context.Context, stdout, stderr io.Writer, name string, args ...string) (Process, error)
}

// OSRunner executes commands with process-group isolation (Setpgid: true) and kills -pid on cancellation.
type OSRunner struct{}

// Run executes name with args and kills the entire process group if ctx is cancelled.
func (OSRunner) Run(ctx context.Context, name string, args ...string) ([]byte, []byte, int, error) {
	return OSRunner{}.RunWithStdin(ctx, nil, name, args...)
}

// RunWithStdin executes name with optional stdin and process-group cancellation cleanup.
func (OSRunner) RunWithStdin(ctx context.Context, stdin io.Reader, name string, args ...string) ([]byte, []byte, int, error) {
	stdout := boundedBuffer{limit: maxCaptureBytes}
	stderr := boundedBuffer{limit: maxCaptureBytes}
	cmd := osexec.Command(name, args...)
	cmd.Stdin = stdin
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	if err := cmd.Start(); err != nil {
		return nil, nil, -1, err
	}

	var mu sync.Mutex
	reaped := false
	done := make(chan error, 1)
	go func() {
		err := cmd.Wait()
		mu.Lock()
		reaped = true
		mu.Unlock()
		done <- err
	}()

	select {
	case err := <-done:
		return stdout.Bytes(), stderr.Bytes(), exitCodeFromErr(err), err
	case <-ctx.Done():
		mu.Lock()
		if !reaped && cmd.Process != nil && cmd.Process.Pid > 0 {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		mu.Unlock()
		<-done
		return stdout.Bytes(), stderr.Bytes(), -1, ctx.Err()
	}
}

type osProcess struct {
	cmd    *osexec.Cmd
	cancel context.CancelFunc
	done   chan error

	mu     sync.Mutex
	reaped bool
}

func (p *osProcess) killPGID() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.reaped {
		return nil
	}
	if p.cmd.Process != nil && p.cmd.Process.Pid > 0 {
		return syscall.Kill(-p.cmd.Process.Pid, syscall.SIGKILL)
	}
	return nil
}

func (p *osProcess) Wait() (int, error) {
	err := <-p.done
	p.cancel()
	return exitCodeFromErr(err), err
}

func (p *osProcess) Kill() error {
	p.cancel()
	return p.killPGID()
}

// Start launches a background process with its own process group and kills -pid when ctx is cancelled.
func (OSRunner) Start(ctx context.Context, stdout, stderr io.Writer, name string, args ...string) (Process, error) {
	pCtx, cancel := context.WithCancel(ctx)
	cmd := osexec.Command(name, args...)
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	if err := cmd.Start(); err != nil {
		cancel()
		return nil, err
	}

	waitDone := make(chan error, 1)
	finished := make(chan struct{})
	proc := &osProcess{cmd: cmd, cancel: cancel, done: waitDone}
	go func() {
		err := cmd.Wait()
		proc.mu.Lock()
		proc.reaped = true
		proc.mu.Unlock()
		close(finished)
		waitDone <- err
	}()

	go func() {
		select {
		case <-pCtx.Done():
			_ = proc.killPGID()
		case <-finished:
		}
	}()

	return proc, nil
}

func exitCodeFromErr(err error) int {
	if err == nil {
		return 0
	}
	var exitErr *osexec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode()
	}
	return -1
}

// ContainerInfo summarizes a container returned by list_containers.
type ContainerInfo struct {
	ID        string            `json:"id"`
	Name      string            `json:"name"`
	Image     string            `json:"image"`
	State     string            `json:"state"`
	Status    string            `json:"status"`
	Labels    map[string]string `json:"labels,omitempty"`
	Workspace string            `json:"workspace,omitempty"`
	VPN       string            `json:"vpn,omitempty"`
	Ports     string            `json:"ports,omitempty"`
}

// ContainerMount describes a container bind/volume mount.
type ContainerMount struct {
	Source      string `json:"source"`
	Destination string `json:"destination"`
	RW          bool   `json:"rw"`
}

// ContainerDetail holds detailed inspection data for a single container.
type ContainerDetail struct {
	ID        string            `json:"id"`
	Name      string            `json:"name"`
	Image     string            `json:"image"`
	State     string            `json:"state"`
	Running   bool              `json:"running"`
	Labels    map[string]string `json:"labels,omitempty"`
	Mounts    []ContainerMount  `json:"mounts,omitempty"`
	IPAddress string            `json:"ip_address,omitempty"`
	Workspace string            `json:"workspace,omitempty"`
	VPN       string            `json:"vpn,omitempty"`
}

// ImageInfo describes a local container image.
type ImageInfo struct {
	ID         string `json:"id"`
	Repository string `json:"repository"`
	Tag        string `json:"tag"`
	Size       string `json:"size,omitempty"`
	Created    string `json:"created,omitempty"`
}

// ExecRequest specifies an in-container command execution.
type ExecRequest struct {
	Container  string
	Command    string
	WorkingDir string
	Timeout    time.Duration
	Env        []string
}

// ExecResult captures the outcome of an in-container command execution.
type ExecResult struct {
	Stdout     string
	Stderr     string
	ExitCode   int
	DurationMs int64
	TimedOut   bool
}

// Runtime interacts with Docker or Podman strictly via CLI.
type Runtime struct {
	Binary string // "docker" or "podman"
	Runner CommandRunner
}

// DetectBinary selects podman or docker based on preference or PATH lookup (Podman-first).
func DetectBinary(preferred string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(preferred)) {
	case "", "auto":
		if p, err := osexec.LookPath("podman"); err == nil && p != "" {
			return "podman", nil
		}
		if p, err := osexec.LookPath("docker"); err == nil && p != "" {
			return "docker", nil
		}
		return "podman", nil // Allow startup even if runtime isn't installed yet; errors surface on call.
	case "podman", "docker":
		return strings.ToLower(strings.TrimSpace(preferred)), nil
	default:
		return "", fmt.Errorf("unsupported runtime %q (expected auto, podman, or docker)", preferred)
	}
}

// NewRuntime creates a Runtime with the given binary and runner.
func NewRuntime(binary string, runner CommandRunner) *Runtime {
	if binary == "" {
		binary = "podman"
	}
	if runner == nil {
		runner = OSRunner{}
	}
	return &Runtime{Binary: binary, Runner: runner}
}

func (r *Runtime) isPodman() bool {
	return strings.Contains(strings.ToLower(r.Binary), "podman")
}

// ListContainers lists containers filtered by label aits.managed=true.
// Supports both Docker NDJSON (`--format {{json .}}`) and Podman JSON array (`--format json`).
func (r *Runtime) ListContainers(ctx context.Context, all bool) ([]ContainerInfo, error) {
	args := []string{"ps"}
	if all {
		args = append(args, "-a")
	}
	args = append(args, "--filter", "label=aits.managed=true")
	if r.isPodman() {
		args = append(args, "--format", "json")
	} else {
		args = append(args, "--format", "{{json .}}")
	}

	stdout, stderr, _, err := r.Runner.Run(ctx, r.Binary, args...)
	if err != nil {
		return nil, fmt.Errorf("%s ps failed: %w: %s", r.Binary, err, strings.TrimSpace(string(stderr)))
	}
	return parseContainerList(stdout)
}

func parseContainerList(raw []byte) ([]ContainerInfo, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return []ContainerInfo{}, nil
	}
	// Podman returns a JSON array starting with '['.
	if trimmed[0] == '[' {
		var podmanRows []struct {
			ID     string            `json:"Id"`
			Names  []string          `json:"Names"`
			Image  string            `json:"Image"`
			State  string            `json:"State"`
			Status string            `json:"Status"`
			Labels map[string]string `json:"Labels"`
		}
		if err := json.Unmarshal(trimmed, &podmanRows); err != nil {
			return nil, fmt.Errorf("parse podman ps json: %w", err)
		}
		out := make([]ContainerInfo, 0, len(podmanRows))
		for _, row := range podmanRows {
			name := ""
			if len(row.Names) > 0 {
				name = strings.TrimPrefix(row.Names[0], "/")
			}
			out = append(out, ContainerInfo{
				ID:        row.ID,
				Name:      name,
				Image:     row.Image,
				State:     row.State,
				Status:    row.Status,
				Labels:    row.Labels,
				Workspace: row.Labels["aits.workspace"],
				VPN:       row.Labels["aits.vpn"],
			})
		}
		return out, nil
	}

	// Docker returns newline-delimited JSON objects.
	lines := bytes.Split(trimmed, []byte("\n"))
	out := make([]ContainerInfo, 0, len(lines))
	for _, line := range lines {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		var row struct {
			ID     string `json:"ID"`
			Names  string `json:"Names"`
			Image  string `json:"Image"`
			State  string `json:"State"`
			Status string `json:"Status"`
			Labels string `json:"Labels"`
			Ports  string `json:"Ports"`
		}
		if err := json.Unmarshal(line, &row); err != nil {
			return nil, fmt.Errorf("parse docker ps ndjson: %w", err)
		}
		labels := parseDockerLabelCSV(row.Labels)
		out = append(out, ContainerInfo{
			ID:        row.ID,
			Name:      strings.TrimPrefix(row.Names, "/"),
			Image:     row.Image,
			State:     row.State,
			Status:    row.Status,
			Labels:    labels,
			Workspace: labels["aits.workspace"],
			VPN:       labels["aits.vpn"],
			Ports:     row.Ports,
		})
	}
	return out, nil
}

func parseDockerLabelCSV(csv string) map[string]string {
	m := make(map[string]string)
	if strings.TrimSpace(csv) == "" {
		return m
	}
	for _, pair := range strings.Split(csv, ",") {
		k, v, ok := strings.Cut(pair, "=")
		if ok {
			m[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return m
}

// InspectContainer returns detailed inspection metadata for a single container.
func (r *Runtime) InspectContainer(ctx context.Context, name string) (*ContainerDetail, error) {
	stdout, stderr, _, err := r.Runner.Run(ctx, r.Binary, "inspect", name)
	if err != nil {
		return nil, fmt.Errorf("%s inspect %s failed: %w: %s", r.Binary, name, err, strings.TrimSpace(string(stderr)))
	}
	var raw []struct {
		ID    string `json:"Id"`
		Name  string `json:"Name"`
		State struct {
			Status  string `json:"Status"`
			Running bool   `json:"Running"`
		} `json:"State"`
		Config struct {
			Image  string            `json:"Image"`
			Labels map[string]string `json:"Labels"`
		} `json:"Config"`
		Mounts []struct {
			Source      string `json:"Source"`
			Destination string `json:"Destination"`
			RW          bool   `json:"RW"`
		} `json:"Mounts"`
		NetworkSettings struct {
			IPAddress string `json:"IPAddress"`
			Networks  map[string]struct {
				IPAddress string `json:"IPAddress"`
			} `json:"Networks"`
		} `json:"NetworkSettings"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(stdout), &raw); err != nil {
		return nil, fmt.Errorf("parse inspect json: %w", err)
	}
	if len(raw) == 0 {
		return nil, fmt.Errorf("container %q not found", name)
	}
	item := raw[0]
	ip := item.NetworkSettings.IPAddress
	if ip == "" {
		for _, net := range item.NetworkSettings.Networks {
			if net.IPAddress != "" {
				ip = net.IPAddress
				break
			}
		}
	}
	mounts := make([]ContainerMount, 0, len(item.Mounts))
	for _, m := range item.Mounts {
		mounts = append(mounts, ContainerMount{
			Source:      m.Source,
			Destination: m.Destination,
			RW:          m.RW,
		})
	}
	return &ContainerDetail{
		ID:        item.ID,
		Name:      strings.TrimPrefix(item.Name, "/"),
		Image:     item.Config.Image,
		State:     item.State.Status,
		Running:   item.State.Running,
		Labels:    item.Config.Labels,
		Mounts:    mounts,
		IPAddress: ip,
		Workspace: item.Config.Labels["aits.workspace"],
		VPN:       item.Config.Labels["aits.vpn"],
	}, nil
}

// StartContainer starts an existing container.
func (r *Runtime) StartContainer(ctx context.Context, name string) error {
	_, stderr, _, err := r.Runner.Run(ctx, r.Binary, "start", name)
	if err != nil {
		return fmt.Errorf("%s start %s failed: %w: %s", r.Binary, name, err, strings.TrimSpace(string(stderr)))
	}
	return nil
}

// StopContainer stops a running container.
func (r *Runtime) StopContainer(ctx context.Context, name string) error {
	_, stderr, _, err := r.Runner.Run(ctx, r.Binary, "stop", name)
	if err != nil {
		return fmt.Errorf("%s stop %s failed: %w: %s", r.Binary, name, err, strings.TrimSpace(string(stderr)))
	}
	return nil
}

// ListImages lists local container images supporting both Docker NDJSON and Podman JSON array.
func (r *Runtime) ListImages(ctx context.Context) ([]ImageInfo, error) {
	args := []string{"images"}
	if r.isPodman() {
		args = append(args, "--format", "json")
	} else {
		args = append(args, "--format", "{{json .}}")
	}
	stdout, stderr, _, err := r.Runner.Run(ctx, r.Binary, args...)
	if err != nil {
		return nil, fmt.Errorf("%s images failed: %w: %s", r.Binary, err, strings.TrimSpace(string(stderr)))
	}
	return parseImageList(stdout)
}

func parseImageList(raw []byte) ([]ImageInfo, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return []ImageInfo{}, nil
	}
	if trimmed[0] == '[' {
		var rows []struct {
			ID    string   `json:"Id"`
			Names []string `json:"Names"`
			Size  int64    `json:"Size"`
		}
		if err := json.Unmarshal(trimmed, &rows); err != nil {
			return nil, fmt.Errorf("parse podman images json: %w", err)
		}
		out := make([]ImageInfo, 0, len(rows))
		for _, row := range rows {
			repo, tag := "<none>", "<none>"
			if len(row.Names) > 0 {
				if r, t, ok := splitRepoTag(row.Names[0]); ok {
					repo, tag = r, t
				} else {
					repo = row.Names[0]
				}
			}
			out = append(out, ImageInfo{
				ID:         row.ID,
				Repository: repo,
				Tag:        tag,
				Size:       fmt.Sprintf("%d", row.Size),
			})
		}
		return out, nil
	}

	lines := bytes.Split(trimmed, []byte("\n"))
	out := make([]ImageInfo, 0, len(lines))
	for _, line := range lines {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		var row struct {
			ID         string `json:"ID"`
			Repository string `json:"Repository"`
			Tag        string `json:"Tag"`
			Size       string `json:"Size"`
			CreatedAt  string `json:"CreatedAt"`
		}
		if err := json.Unmarshal(line, &row); err != nil {
			return nil, fmt.Errorf("parse docker images ndjson: %w", err)
		}
		out = append(out, ImageInfo{
			ID:         row.ID,
			Repository: row.Repository,
			Tag:        row.Tag,
			Size:       row.Size,
			Created:    row.CreatedAt,
		})
	}
	return out, nil
}

func splitRepoTag(ref string) (string, string, bool) {
	idx := strings.LastIndex(ref, ":")
	if idx <= 0 || idx < strings.LastIndex(ref, "/") {
		return "", "", false
	}
	return ref[:idx], ref[idx+1:], true
}

func buildExecArgs(container, workingDir, command string, timeout time.Duration, env ...string) []string {
	args := []string{"exec"}
	if workingDir != "" {
		args = append(args, "-w", workingDir)
	}
	for _, e := range env {
		if e != "" {
			args = append(args, "-e", e)
		}
	}
	if timeout > 0 {
		sec := int((timeout + time.Second - 1) / time.Second)
		if sec < 1 {
			sec = 1
		}
		wrapper := fmt.Sprintf(`if command -v timeout >/dev/null 2>&1; then exec timeout -k 5 %d sh -c "$1"; else exec sh -c "$1"; fi`, sec)
		return append(args, container, "sh", "-c", wrapper, "_", command)
	}
	return append(args, container, "sh", "-c", command)
}

func buildJobExecArgs(container, workingDir, command, jobID string, timeout time.Duration, env ...string) []string {
	args := []string{"exec"}
	if workingDir != "" {
		args = append(args, "-w", workingDir)
	}
	for _, e := range env {
		if e != "" {
			args = append(args, "-e", e)
		}
	}
	pidFile := jobPIDFile(jobID)
	if timeout > 0 {
		sec := int((timeout + time.Second - 1) / time.Second)
		if sec < 1 {
			sec = 1
		}
		wrapper := fmt.Sprintf(`echo $$ > "$2"; if command -v timeout >/dev/null 2>&1; then exec timeout -k 5 %d sh -c "$1"; else exec sh -c "$1"; fi`, sec)
		return append(args, container, "sh", "-c", wrapper, "_", command, pidFile)
	}
	return append(args, container, "sh", "-c", `echo $$ > "$2"; exec sh -c "$1"`, "_", command, pidFile)
}

func jobPIDFile(jobID string) string {
	return "/tmp/.aits-job-" + jobID + ".pid"
}

// hostTimeoutGrace gives the in-container `timeout -k 5 <sec>` wrapper room to deliver
// SIGTERM, wait its 5s grace window, and SIGKILL before the host kills the container CLI.
const hostTimeoutGrace = 8 * time.Second

func isOSRunner(r CommandRunner) bool {
	switch r.(type) {
	case OSRunner, *OSRunner:
		return true
	default:
		return false
	}
}

func isWrapperTimeoutExit(r CommandRunner, timeout, elapsed time.Duration, exitCode int) bool {
	if timeout <= 0 {
		return false
	}
	if !isOSRunner(r) {
		return exitCode == 124 || exitCode == 137
	}
	return (exitCode == 124 && elapsed >= timeout-2*time.Second) || (exitCode == 137 && elapsed >= timeout)
}

// Exec runs a command strictly inside the target container via `docker/podman exec`.
// Zero host execution is ever performed.
func (r *Runtime) Exec(ctx context.Context, req ExecRequest) (*ExecResult, error) {
	execCtx := ctx
	var cancel context.CancelFunc
	if req.Timeout > 0 {
		execCtx, cancel = context.WithTimeout(ctx, req.Timeout+hostTimeoutGrace)
		defer cancel()
	}

	args := buildExecArgs(req.Container, req.WorkingDir, req.Command, req.Timeout, req.Env...)

	start := time.Now()
	stdout, stderr, exitCode, err := r.Runner.Run(execCtx, r.Binary, args...)
	elapsed := time.Since(start)
	dur := elapsed.Milliseconds()

	res := &ExecResult{
		Stdout:     string(stdout),
		Stderr:     string(stderr),
		ExitCode:   exitCode,
		DurationMs: dur,
	}

	if err != nil {
		if errors.Is(execCtx.Err(), context.DeadlineExceeded) {
			res.TimedOut = true
			return res, fmt.Errorf("command timed out after %s", req.Timeout)
		}
		if errors.Is(execCtx.Err(), context.Canceled) {
			return res, context.Canceled
		}
		// In-container `timeout -k 5` exits 124 on SIGTERM timeout or 137 after -k SIGKILL.
		// For OSRunner, require elapsed near req.Timeout so a user command's own `timeout` exiting 124 early isn't misclassified.
		if isWrapperTimeoutExit(r.Runner, req.Timeout, elapsed, exitCode) {
			res.TimedOut = true
			return res, fmt.Errorf("command timed out after %s", req.Timeout)
		}
		// Non-zero exit code from the in-container command is a normal execution result, not a transport error.
		var exitErr *osexec.ExitError
		if errors.As(err, &exitErr) || exitCode > 0 {
			return res, nil
		}
		return res, err
	}
	return res, nil
}

// ExecWithStdin runs argv directly (without shell interpolation) inside container with stdin attached.
func (r *Runtime) ExecWithStdin(ctx context.Context, container, workingDir string, stdin io.Reader, timeout time.Duration, env []string, argv ...string) (*ExecResult, error) {
	execCtx := ctx
	var cancel context.CancelFunc
	if timeout > 0 {
		execCtx, cancel = context.WithTimeout(ctx, timeout+hostTimeoutGrace)
		defer cancel()
	}

	args := []string{"exec", "-i"}
	if workingDir != "" {
		args = append(args, "-w", workingDir)
	}
	for _, e := range env {
		if e != "" {
			args = append(args, "-e", e)
		}
	}
	args = append(args, container)
	args = append(args, argv...)

	start := time.Now()
	stdout, stderr, exitCode, err := r.Runner.RunWithStdin(execCtx, stdin, r.Binary, args...)
	dur := time.Since(start).Milliseconds()

	res := &ExecResult{
		Stdout:     string(stdout),
		Stderr:     string(stderr),
		ExitCode:   exitCode,
		DurationMs: dur,
	}

	if err != nil {
		if errors.Is(execCtx.Err(), context.DeadlineExceeded) {
			res.TimedOut = true
			return res, fmt.Errorf("command timed out after %s", timeout)
		}
		if errors.Is(execCtx.Err(), context.Canceled) {
			return res, context.Canceled
		}
		var exitErr *osexec.ExitError
		if errors.As(err, &exitErr) || exitCode > 0 {
			return res, nil
		}
		return res, err
	}
	return res, nil
}
