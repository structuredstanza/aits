package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
)

// Kind identifies the container engine.
type Kind string

const (
	KindDocker Kind = "docker"
	KindPodman Kind = "podman"
)

// Executor abstracts os/exec so unit tests run completely without a daemon.
type Executor interface {
	Run(ctx context.Context, binary string, args ...string) ([]byte, error)
	RunInteractive(ctx context.Context, binary string, args ...string) error
}

// ExecExecutor is the default Executor backed by os/exec.
type ExecExecutor struct {
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
}

// NewExecExecutor returns an Executor wired to standard OS streams.
func NewExecExecutor() *ExecExecutor {
	return &ExecExecutor{
		Stdin:  os.Stdin,
		Stdout: os.Stdout,
		Stderr: os.Stderr,
	}
}

func (e *ExecExecutor) Run(ctx context.Context, binary string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, binary, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		errMsg := strings.TrimSpace(stderr.String())
		if errMsg == "" {
			errMsg = strings.TrimSpace(stdout.String())
		}
		redactedArgs, secrets := redactCLIArgsAndSecrets(args)
		redacted := strings.Join(redactedArgs, " ")
		if errMsg != "" {
			for _, s := range secrets {
				errMsg = strings.ReplaceAll(errMsg, s, "[REDACTED]")
			}
			return stdout.Bytes(), fmt.Errorf("%s %s: %w: %s", binary, redacted, err, errMsg)
		}
		return stdout.Bytes(), fmt.Errorf("%s %s: %w", binary, redacted, err)
	}
	return stdout.Bytes(), nil
}

func isSecretKey(key string) bool {
	u := strings.ToUpper(key)
	return strings.Contains(u, "PASS") ||
		strings.Contains(u, "TOKEN") ||
		strings.Contains(u, "SECRET") ||
		strings.Contains(u, "KEY")
}

func redactKVArg(kv string) (string, string) {
	idx := strings.IndexByte(kv, '=')
	if idx <= 0 {
		return kv, ""
	}
	k, v := kv[:idx], kv[idx+1:]
	if isSecretKey(k) {
		return k + "=[REDACTED]", v
	}
	return kv, ""
}

func redactCLIArgsAndSecrets(args []string) ([]string, []string) {
	out := make([]string, len(args))
	copy(out, args)
	var secrets []string
	record := func(redacted, secret string) string {
		if secret != "" {
			secrets = append(secrets, secret)
		}
		return redacted
	}
	for i := 0; i < len(out); i++ {
		a := out[i]
		switch {
		case a == "-e" || a == "--env" || a == "--label" || a == "-l" || a == "--build-arg":
			if i+1 < len(out) {
				out[i+1] = record(redactKVArg(out[i+1]))
				i++
			}
		default:
			for _, prefix := range []string{"-e=", "--env=", "--label=", "-l=", "--build-arg="} {
				if strings.HasPrefix(a, prefix) {
					out[i] = prefix + record(redactKVArg(strings.TrimPrefix(a, prefix)))
					break
				}
			}
		}
	}
	sort.Slice(secrets, func(i, j int) bool { return len(secrets[i]) > len(secrets[j]) })
	return out, secrets
}

func redactCLIArgs(args []string) []string {
	out, _ := redactCLIArgsAndSecrets(args)
	return out
}

func (e *ExecExecutor) RunInteractive(ctx context.Context, binary string, args ...string) error {
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Stdin = e.Stdin
	cmd.Stdout = e.Stdout
	cmd.Stderr = e.Stderr
	return cmd.Run()
}

// MountSpec represents a bind mount passed via -v.
type MountSpec struct {
	Source   string
	Target   string
	ReadOnly bool
}

func (m MountSpec) VolumeArg() string {
	if m.ReadOnly {
		return fmt.Sprintf("%s:%s:ro", m.Source, m.Target)
	}
	return fmt.Sprintf("%s:%s", m.Source, m.Target)
}

// PortSpec represents a published port mapping passed via -p.
type PortSpec struct {
	HostIP        string
	HostPort      int
	ContainerPort int
	Protocol      string
}

func (p PortSpec) PublishArg() string {
	proto := p.Protocol
	if proto == "" {
		proto = "tcp"
	}
	if p.HostIP != "" {
		return fmt.Sprintf("%s:%d:%d/%s", p.HostIP, p.HostPort, p.ContainerPort, proto)
	}
	return fmt.Sprintf("%d:%d/%s", p.HostPort, p.ContainerPort, proto)
}

// RunSpec configures `docker/podman run`.
type RunSpec struct {
	Name        string
	Image       string
	Hostname    string
	Workdir     string
	Network     string
	Env         map[string]string
	Mounts      []MountSpec
	Devices     []string
	Caps        []string
	Ports       []PortSpec
	Labels      map[string]string
	Entrypoint  string
	Command     []string
	Detached    bool
	Interactive bool
	TTY         bool
	Remove      bool
}

// ExecSpec configures `docker/podman exec`.
type ExecSpec struct {
	Container   string
	Workdir     string
	User        string
	Env         map[string]string
	Command     []string
	Interactive bool
	TTY         bool
}

// BuildSpec configures `docker/podman build`.
type BuildSpec struct {
	ContextDir string
	Dockerfile string
	Tag        string
	BuildArgs  map[string]string
	NoCache    bool
}

// CommitSpec configures `docker/podman commit`.
type CommitSpec struct {
	Container string
	Image     string
	Message   string
	Author    string
	Changes   []string
}

// ContainerInfo is the normalized representation of a container across Docker & Podman.
type ContainerInfo struct {
	ID        string
	Name      string
	Image     string
	State     string
	Status    string
	Created   string
	Labels    map[string]string
	Mounts    []string
	Ports     string
	Network   string
	IPAddress string
}

// ImageInfo is the normalized representation of an image across Docker & Podman.
type ImageInfo struct {
	ID         string
	Repository string
	Tag        string
	Size       string
	Created    string
}

// Runtime abstracts Docker and Podman container operations.
type Runtime interface {
	Kind() Kind
	Binary() string
	Run(ctx context.Context, spec RunSpec) (string, error)
	Exec(ctx context.Context, spec ExecSpec) error
	Start(ctx context.Context, name string) error
	Stop(ctx context.Context, name string, timeoutSec int) error
	Pause(ctx context.Context, name string) error
	Unpause(ctx context.Context, name string) error
	Remove(ctx context.Context, name string, force bool) error
	List(ctx context.Context, all bool, labelFilter string) ([]ContainerInfo, error)
	Inspect(ctx context.Context, name string) (*ContainerInfo, error)
	Images(ctx context.Context, filter string) ([]ImageInfo, error)
	Pull(ctx context.Context, image string) error
	Build(ctx context.Context, spec BuildSpec) error
	Commit(ctx context.Context, spec CommitSpec) (string, error)
	RemoveImage(ctx context.Context, image string, force bool) error
}

// CLIRuntime implements Runtime by invoking the docker or podman CLI.
type CLIRuntime struct {
	kind   Kind
	binary string
	exec   Executor
}

// NewCLIRuntime creates a CLIRuntime for "docker" or "podman".
func NewCLIRuntime(kind Kind, exec Executor) (*CLIRuntime, error) {
	if exec == nil {
		exec = NewExecExecutor()
	}
	switch kind {
	case KindDocker:
		return &CLIRuntime{kind: KindDocker, binary: "docker", exec: exec}, nil
	case KindPodman:
		return &CLIRuntime{kind: KindPodman, binary: "podman", exec: exec}, nil
	default:
		return nil, fmt.Errorf("unsupported runtime kind %q", kind)
	}
}

func (r *CLIRuntime) Kind() Kind     { return r.kind }
func (r *CLIRuntime) Binary() string { return r.binary }

// BuildRunArgs constructs deterministic CLI arguments for `run`.
func (r *CLIRuntime) BuildRunArgs(spec RunSpec) []string {
	args := []string{"run"}
	if spec.Detached {
		args = append(args, "-d")
	}
	if spec.Interactive {
		args = append(args, "-i")
	}
	if spec.TTY {
		args = append(args, "-t")
	}
	if spec.Remove {
		args = append(args, "--rm")
	}
	if spec.Name != "" {
		args = append(args, "--name", spec.Name)
	}
	if spec.Hostname != "" {
		args = append(args, "--hostname", spec.Hostname)
	}
	if spec.Workdir != "" {
		args = append(args, "-w", spec.Workdir)
	}
	if spec.Network != "" {
		args = append(args, "--network", spec.Network)
	}
	if spec.Entrypoint != "" {
		args = append(args, "--entrypoint", spec.Entrypoint)
	}

	for _, capName := range spec.Caps {
		args = append(args, "--cap-add", capName)
	}
	for _, dev := range spec.Devices {
		args = append(args, "--device", dev)
	}
	for _, p := range spec.Ports {
		args = append(args, "-p", p.PublishArg())
	}
	for _, m := range spec.Mounts {
		args = append(args, "-v", m.VolumeArg())
	}

	envKeys := sortedKeys(spec.Env)
	for _, k := range envKeys {
		args = append(args, "-e", fmt.Sprintf("%s=%s", k, spec.Env[k]))
	}

	labelKeys := sortedKeys(spec.Labels)
	for _, k := range labelKeys {
		args = append(args, "--label", fmt.Sprintf("%s=%s", k, spec.Labels[k]))
	}

	args = append(args, spec.Image)
	args = append(args, spec.Command...)
	return args
}

func (r *CLIRuntime) Run(ctx context.Context, spec RunSpec) (string, error) {
	if spec.Image == "" {
		return "", errors.New("container image is required")
	}
	args := r.BuildRunArgs(spec)
	if !spec.Detached && (spec.Interactive || spec.TTY) {
		return "", r.exec.RunInteractive(ctx, r.binary, args...)
	}
	out, err := r.exec.Run(ctx, r.binary, args...)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

// BuildExecArgs constructs deterministic CLI arguments for `exec`.
func (r *CLIRuntime) BuildExecArgs(spec ExecSpec) []string {
	args := []string{"exec"}
	if spec.Interactive {
		args = append(args, "-i")
	}
	if spec.TTY {
		args = append(args, "-t")
	}
	if spec.Workdir != "" {
		args = append(args, "-w", spec.Workdir)
	}
	if spec.User != "" {
		args = append(args, "-u", spec.User)
	}
	for _, k := range sortedKeys(spec.Env) {
		args = append(args, "-e", fmt.Sprintf("%s=%s", k, spec.Env[k]))
	}
	args = append(args, spec.Container)
	args = append(args, spec.Command...)
	return args
}

func (r *CLIRuntime) Exec(ctx context.Context, spec ExecSpec) error {
	if spec.Container == "" {
		return errors.New("container name is required")
	}
	if len(spec.Command) == 0 {
		return errors.New("exec command is required")
	}
	args := r.BuildExecArgs(spec)
	return r.exec.RunInteractive(ctx, r.binary, args...)
}

func (r *CLIRuntime) Start(ctx context.Context, name string) error {
	_, err := r.exec.Run(ctx, r.binary, "start", name)
	return err
}

func (r *CLIRuntime) Stop(ctx context.Context, name string, timeoutSec int) error {
	args := []string{"stop"}
	if timeoutSec > 0 {
		args = append(args, "-t", strconv.Itoa(timeoutSec))
	}
	args = append(args, name)
	_, err := r.exec.Run(ctx, r.binary, args...)
	return err
}

func (r *CLIRuntime) Pause(ctx context.Context, name string) error {
	_, err := r.exec.Run(ctx, r.binary, "pause", name)
	return err
}

func (r *CLIRuntime) Unpause(ctx context.Context, name string) error {
	_, err := r.exec.Run(ctx, r.binary, "unpause", name)
	return err
}

func (r *CLIRuntime) Remove(ctx context.Context, name string, force bool) error {
	args := []string{"rm"}
	if force {
		args = append(args, "-f")
	}
	args = append(args, name)
	_, err := r.exec.Run(ctx, r.binary, args...)
	return err
}

func (r *CLIRuntime) List(ctx context.Context, all bool, labelFilter string) ([]ContainerInfo, error) {
	args := []string{"ps"}
	if all {
		args = append(args, "-a")
	}
	if labelFilter != "" {
		args = append(args, "--filter", "label="+labelFilter)
	}
	args = append(args, "--format", "json")
	out, err := r.exec.Run(ctx, r.binary, args...)
	if err != nil {
		return nil, err
	}
	return parsePSOutput(out)
}

func (r *CLIRuntime) Inspect(ctx context.Context, name string) (*ContainerInfo, error) {
	out, err := r.exec.Run(ctx, r.binary, "inspect", "--type", "container", "--format", "json", name)
	if err != nil {
		return nil, err
	}
	return parseInspectOutput(out)
}

func (r *CLIRuntime) Images(ctx context.Context, filter string) ([]ImageInfo, error) {
	args := []string{"images", "--format", "json"}
	if filter != "" {
		args = append(args, "--filter", "reference="+filter)
	}
	out, err := r.exec.Run(ctx, r.binary, args...)
	if err != nil {
		return nil, err
	}
	return parseImagesOutput(out)
}

func (r *CLIRuntime) Pull(ctx context.Context, image string) error {
	return r.exec.RunInteractive(ctx, r.binary, "pull", image)
}

func (r *CLIRuntime) Build(ctx context.Context, spec BuildSpec) error {
	if spec.ContextDir == "" {
		spec.ContextDir = "."
	}
	args := []string{"build"}
	if spec.Dockerfile != "" {
		args = append(args, "-f", spec.Dockerfile)
	}
	if spec.Tag != "" {
		args = append(args, "-t", spec.Tag)
	}
	if spec.NoCache {
		args = append(args, "--no-cache")
	}
	for _, k := range sortedKeys(spec.BuildArgs) {
		args = append(args, "--build-arg", fmt.Sprintf("%s=%s", k, spec.BuildArgs[k]))
	}
	args = append(args, spec.ContextDir)
	return r.exec.RunInteractive(ctx, r.binary, args...)
}

// BuildCommitArgs constructs deterministic CLI arguments for `commit`.
func (r *CLIRuntime) BuildCommitArgs(spec CommitSpec) []string {
	args := []string{"commit"}
	if spec.Message != "" {
		if r.kind == KindPodman {
			// Podman defaults to OCI image format, which rejects -m; preserve message as a label.
			args = append(args, "--change", "LABEL aits.commit.message="+strconv.Quote(spec.Message))
		} else {
			args = append(args, "-m", spec.Message)
		}
	}
	if spec.Author != "" {
		if r.kind == KindPodman {
			// Podman defaults to OCI image format, which rejects -a; preserve author as a label.
			args = append(args, "--change", "LABEL aits.commit.author="+strconv.Quote(spec.Author))
		} else {
			args = append(args, "-a", spec.Author)
		}
	}
	for _, c := range spec.Changes {
		args = append(args, "--change", c)
	}
	args = append(args, spec.Container, spec.Image)
	return args
}

func (r *CLIRuntime) Commit(ctx context.Context, spec CommitSpec) (string, error) {
	if strings.TrimSpace(spec.Container) == "" {
		return "", errors.New("container name is required")
	}
	if strings.TrimSpace(spec.Image) == "" {
		return "", errors.New("target image is required")
	}
	args := r.BuildCommitArgs(spec)
	out, err := r.exec.Run(ctx, r.binary, args...)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

func (r *CLIRuntime) RemoveImage(ctx context.Context, image string, force bool) error {
	args := []string{"rmi"}
	if force {
		args = append(args, "-f")
	}
	args = append(args, image)
	_, err := r.exec.Run(ctx, r.binary, args...)
	return err
}

// --- JSON output normalization for both Docker (NDJSON) and Podman (JSON array) ---

func decodeJSONObjects(data []byte) ([]map[string]any, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, nil
	}
	if trimmed[0] == '[' {
		var arr []map[string]any
		if err := json.Unmarshal(trimmed, &arr); err != nil {
			return nil, fmt.Errorf("decode json array: %w", err)
		}
		return arr, nil
	}
	var out []map[string]any
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	for {
		var obj map[string]any
		err := dec.Decode(&obj)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("decode ndjson: %w", err)
		}
		out = append(out, obj)
	}
	return out, nil
}

func parsePSOutput(data []byte) ([]ContainerInfo, error) {
	objs, err := decodeJSONObjects(data)
	if err != nil {
		return nil, err
	}
	result := make([]ContainerInfo, 0, len(objs))
	for _, o := range objs {
		ci := ContainerInfo{
			ID:      shortID(firstString(o, "ID", "Id")),
			Image:   firstString(o, "Image"),
			State:   firstString(o, "State"),
			Status:  firstString(o, "Status"),
			Created: firstString(o, "CreatedAt", "Created"),
			Labels:  parseLabelsField(o["Labels"]),
		}
		// Name: Docker uses "Names": "foo", Podman uses "Names": ["foo"].
		if name := extractContainerName(o["Names"]); name != "" {
			ci.Name = strings.TrimPrefix(name, "/")
		}
		// Ports: Docker uses string, Podman uses array of port objects.
		ci.Ports = extractPortsString(o["Ports"])
		result = append(result, ci)
	}
	return result, nil
}

func parseInspectOutput(data []byte) (*ContainerInfo, error) {
	objs, err := decodeJSONObjects(data)
	if err != nil {
		return nil, err
	}
	if len(objs) == 0 {
		return nil, errors.New("container not found")
	}
	o := objs[0]
	ci := &ContainerInfo{
		ID:      shortID(firstString(o, "Id", "ID")),
		Name:    strings.TrimPrefix(firstString(o, "Name"), "/"),
		Created: firstString(o, "Created"),
		Labels:  map[string]string{},
	}

	if state, ok := o["State"].(map[string]any); ok {
		ci.State = firstString(state, "Status")
		if ci.State == "" {
			if running, ok := state["Running"].(bool); ok && running {
				ci.State = "running"
			} else {
				ci.State = "exited"
			}
		}
		ci.Status = ci.State
	}

	if cfg, ok := o["Config"].(map[string]any); ok {
		ci.Image = firstString(cfg, "Image")
		ci.Labels = parseLabelsField(cfg["Labels"])
	}
	if ci.Image == "" {
		ci.Image = firstString(o, "ImageName", "Image")
	}

	if mounts, ok := o["Mounts"].([]any); ok {
		for _, raw := range mounts {
			if m, ok := raw.(map[string]any); ok {
				src := firstString(m, "Source")
				dst := firstString(m, "Destination")
				if src != "" && dst != "" {
					mode := "rw"
					if rw, ok := m["RW"].(bool); ok && !rw {
						mode = "ro"
					}
					ci.Mounts = append(ci.Mounts, fmt.Sprintf("%s:%s:%s", src, dst, mode))
				}
			}
		}
	}

	if ns, ok := o["NetworkSettings"].(map[string]any); ok {
		ci.IPAddress = firstString(ns, "IPAddress")
		if nets, ok := ns["Networks"].(map[string]any); ok {
			netNames := sortedKeysAny(nets)
			if len(netNames) > 0 {
				ci.Network = strings.Join(netNames, ",")
				if ci.IPAddress == "" {
					if firstNet, ok := nets[netNames[0]].(map[string]any); ok {
						ci.IPAddress = firstString(firstNet, "IPAddress")
					}
				}
			}
		}
	}

	return ci, nil
}

func parseImagesOutput(data []byte) ([]ImageInfo, error) {
	objs, err := decodeJSONObjects(data)
	if err != nil {
		return nil, err
	}
	var out []ImageInfo
	for _, o := range objs {
		id := shortID(firstString(o, "ID", "Id"))
		size := formatSizeField(o["Size"])
		created := firstString(o, "CreatedSince", "CreatedAt", "Created")

		// Docker style: Repository + Tag
		repo := firstString(o, "Repository")
		tag := firstString(o, "Tag")
		if repo != "" {
			out = append(out, ImageInfo{
				ID:         id,
				Repository: repo,
				Tag:        tag,
				Size:       size,
				Created:    created,
			})
			continue
		}

		// Podman style: Names: ["localhost/aits/base:latest"]
		if names, ok := o["Names"].([]any); ok && len(names) > 0 {
			for _, n := range names {
				full := fmt.Sprint(n)
				r, t := splitRepoTag(full)
				out = append(out, ImageInfo{
					ID:         id,
					Repository: r,
					Tag:        t,
					Size:       size,
					Created:    created,
				})
			}
			continue
		}

		out = append(out, ImageInfo{
			ID:         id,
			Repository: "<none>",
			Tag:        "<none>",
			Size:       size,
			Created:    created,
		})
	}
	return out, nil
}

func splitRepoTag(ref string) (string, string) {
	lastColon := strings.LastIndex(ref, ":")
	lastSlash := strings.LastIndex(ref, "/")
	if lastColon > lastSlash {
		return ref[:lastColon], ref[lastColon+1:]
	}
	return ref, "<none>"
}

func firstString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			switch s := v.(type) {
			case string:
				if s != "" {
					return s
				}
			case float64:
				return strconv.FormatInt(int64(s), 10)
			}
		}
	}
	return ""
}

func extractContainerName(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case []any:
		if len(t) > 0 {
			return fmt.Sprint(t[0])
		}
	}
	return ""
}

func extractPortsString(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case []any:
		var parts []string
		for _, item := range t {
			if pm, ok := item.(map[string]any); ok {
				hostIP := firstString(pm, "host_ip")
				hostPort := firstString(pm, "host_port")
				ctrPort := firstString(pm, "container_port")
				proto := firstString(pm, "protocol")
				if hostPort != "" && ctrPort != "" {
					if hostIP != "" {
						parts = append(parts, fmt.Sprintf("%s:%s->%s/%s", hostIP, hostPort, ctrPort, proto))
					} else {
						parts = append(parts, fmt.Sprintf("%s->%s/%s", hostPort, ctrPort, proto))
					}
				}
			}
		}
		return strings.Join(parts, ", ")
	}
	return ""
}

func parseLabelsField(v any) map[string]string {
	out := map[string]string{}
	switch t := v.(type) {
	case map[string]any:
		for k, val := range t {
			out[k] = fmt.Sprint(val)
		}
	case string:
		// Docker ps --format json emits comma-separated "k=v,k2=v2".
		for _, part := range strings.Split(t, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			kv := strings.SplitN(part, "=", 2)
			if len(kv) == 2 {
				out[kv[0]] = kv[1]
			}
		}
	}
	return out
}

func formatSizeField(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case float64:
		bytesVal := int64(t)
		const (
			mb = 1024 * 1024
			gb = 1024 * mb
		)
		if bytesVal >= gb {
			return fmt.Sprintf("%.2fGB", float64(bytesVal)/float64(gb))
		}
		if bytesVal >= mb {
			return fmt.Sprintf("%.1fMB", float64(bytesVal)/float64(mb))
		}
		return fmt.Sprintf("%dB", bytesVal)
	default:
		return ""
	}
}

func shortID(id string) string {
	id = strings.TrimPrefix(id, "sha256:")
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func sortedKeysAny(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
