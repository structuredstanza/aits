package runtime

import (
	"context"
	"reflect"
	"strings"
	"testing"
)

type mockCall struct {
	interactive bool
	binary      string
	args        []string
}

type mockExecutor struct {
	calls  []mockCall
	output []byte
	err    error
}

func (m *mockExecutor) Run(_ context.Context, binary string, args ...string) ([]byte, error) {
	m.calls = append(m.calls, mockCall{binary: binary, args: args})
	return m.output, m.err
}

func (m *mockExecutor) RunInteractive(_ context.Context, binary string, args ...string) error {
	m.calls = append(m.calls, mockCall{interactive: true, binary: binary, args: args})
	return m.err
}

func TestCLIRuntime_DockerAndPodmanRunExecLifecycle(t *testing.T) {
	for _, kind := range []Kind{KindDocker, KindPodman} {
		t.Run(string(kind), func(t *testing.T) {
			mx := &mockExecutor{output: []byte("abcdef1234567890\n")}
			rt, err := NewCLIRuntime(kind, mx)
			if err != nil {
				t.Fatalf("NewCLIRuntime: %v", err)
			}

			id, err := rt.Run(context.Background(), RunSpec{
				Name:     "aits-client1",
				Image:    "aits/ad:latest",
				Hostname: "client1",
				Workdir:  "/workspace",
				Network:  "bridge",
				Detached: true,
				Caps:     []string{"NET_ADMIN"},
				Devices:  []string{"/dev/net/tun"},
				Ports:    []PortSpec{{HostIP: "127.0.0.1", HostPort: 6080, ContainerPort: 6080}},
				Mounts:   []MountSpec{{Source: "/ws", Target: "/workspace"}, {Source: "/res", Target: "/opt/resources", ReadOnly: true}},
				Env:      map[string]string{"AITS_CONTAINER": "client1", "TZ": "UTC"},
				Labels:   map[string]string{"aits.managed": "true"},
			})
			if err != nil {
				t.Fatalf("Run failed: %v", err)
			}
			if id != "abcdef1234567890" {
				t.Errorf("id = %q, want abcdef1234567890", id)
			}
			wantArgs := []string{
				"run", "-d",
				"--name", "aits-client1",
				"--hostname", "client1",
				"-w", "/workspace",
				"--network", "bridge",
				"--cap-add", "NET_ADMIN",
				"--device", "/dev/net/tun",
				"-p", "127.0.0.1:6080:6080/tcp",
				"-v", "/ws:/workspace",
				"-v", "/res:/opt/resources:ro",
				"-e", "AITS_CONTAINER=client1",
				"-e", "TZ=UTC",
				"--label", "aits.managed=true",
				"aits/ad:latest",
			}
			if mx.calls[0].binary != string(kind) {
				t.Errorf("binary = %q, want %q", mx.calls[0].binary, kind)
			}
			if !reflect.DeepEqual(mx.calls[0].args, wantArgs) {
				t.Errorf("run args:\ngot:  %v\nwant: %v", mx.calls[0].args, wantArgs)
			}

			if err := rt.Exec(context.Background(), ExecSpec{
				Container:   "aits-client1",
				Interactive: true,
				TTY:         true,
				Command:     []string{"/bin/zsh"},
			}); err != nil {
				t.Fatalf("Exec failed: %v", err)
			}
			last := mx.calls[len(mx.calls)-1]
			if !last.interactive || !reflect.DeepEqual(last.args, []string{"exec", "-i", "-t", "aits-client1", "/bin/zsh"}) {
				t.Errorf("unexpected exec call: %+v", last)
			}

			if err := rt.Start(context.Background(), "aits-client1"); err != nil {
				t.Fatalf("Start: %v", err)
			}
			if err := rt.Stop(context.Background(), "aits-client1", 5); err != nil {
				t.Fatalf("Stop: %v", err)
			}
			if err := rt.Pause(context.Background(), "aits-client1"); err != nil {
				t.Fatalf("Pause: %v", err)
			}
			if last := mx.calls[len(mx.calls)-1]; !reflect.DeepEqual(last.args, []string{"pause", "aits-client1"}) {
				t.Errorf("pause args = %v", last.args)
			}
			if err := rt.Unpause(context.Background(), "aits-client1"); err != nil {
				t.Fatalf("Unpause: %v", err)
			}
			if last := mx.calls[len(mx.calls)-1]; !reflect.DeepEqual(last.args, []string{"unpause", "aits-client1"}) {
				t.Errorf("unpause args = %v", last.args)
			}
			if err := rt.Remove(context.Background(), "aits-client1", true); err != nil {
				t.Fatalf("Remove: %v", err)
			}
			if err := rt.Pull(context.Background(), "aits/base:latest"); err != nil {
				t.Fatalf("Pull: %v", err)
			}
			if err := rt.Build(context.Background(), BuildSpec{
				ContextDir: "/tmp/ctx",
				Dockerfile: "/tmp/ctx/Dockerfile",
				Tag:        "aits/base:latest",
				BuildArgs:  map[string]string{"INSTALL_DESKTOP": "true"},
			}); err != nil {
				t.Fatalf("Build: %v", err)
			}
			commitID, err := rt.Commit(context.Background(), CommitSpec{
				Container: "aits-client1",
				Image:     "aits/client1-snap:v1",
				Message:   "post-setup snapshot",
				Author:    "operator",
				Changes:   []string{"ENV FOO=bar"},
			})
			if err != nil {
				t.Fatalf("Commit: %v", err)
			}
			if commitID != "abcdef1234567890" {
				t.Errorf("Commit id = %q, want abcdef1234567890", commitID)
			}
			commitCall := mx.calls[len(mx.calls)-1]
			wantCommitArgs := []string{"commit"}
			if kind == KindPodman {
				wantCommitArgs = append(wantCommitArgs,
					"--change", `LABEL aits.commit.message="post-setup snapshot"`,
					"--change", `LABEL aits.commit.author="operator"`,
				)
			} else {
				wantCommitArgs = append(wantCommitArgs, "-m", "post-setup snapshot", "-a", "operator")
			}
			wantCommitArgs = append(wantCommitArgs,
				"--change", "ENV FOO=bar",
				"aits-client1",
				"aits/client1-snap:v1",
			)
			if commitCall.interactive || commitCall.binary != string(kind) || !reflect.DeepEqual(commitCall.args, wantCommitArgs) {
				t.Errorf("commit call = %+v, want binary=%s args=%v", commitCall, kind, wantCommitArgs)
			}
			if err := rt.RemoveImage(context.Background(), "aits/base:latest", false); err != nil {
				t.Fatalf("RemoveImage: %v", err)
			}
		})
	}
}

func TestCLIRuntime_ListAndImagesParsing(t *testing.T) {
	// Docker NDJSON ps output
	dockerPS := `{"ID":"1111222233334444","Names":"aits-web1","Image":"aits/web:latest","State":"running","Status":"Up 2 hours","Labels":"aits.managed=true,aits.name=web1","Ports":"127.0.0.1:6080->6080/tcp"}
{"ID":"5555666677778888","Names":"aits-ad1","Image":"aits/ad:latest","State":"exited","Status":"Exited (0)","Labels":"aits.managed=true,aits.name=ad1","Ports":""}
`
	mx := &mockExecutor{output: []byte(dockerPS)}
	rt, _ := NewCLIRuntime(KindDocker, mx)
	list, err := rt.List(context.Background(), true, "aits.managed=true")
	if err != nil {
		t.Fatalf("Docker List failed: %v", err)
	}
	if len(list) != 2 || list[0].Name != "aits-web1" || list[0].Labels["aits.name"] != "web1" || list[1].State != "exited" {
		t.Errorf("unexpected Docker ps parse: %+v", list)
	}

	// Podman JSON array ps output
	podmanPS := `[{"Id":"aaaa1111bbbb2222","Names":["aits-osint"],"Image":"localhost/aits/osint:latest","State":"running","Status":"Up 5m","Labels":{"aits.managed":"true","aits.name":"osint"},"Ports":[{"host_ip":"127.0.0.1","host_port":6080,"container_port":6080,"protocol":"tcp"}]}]`
	mx2 := &mockExecutor{output: []byte(podmanPS)}
	rt2, _ := NewCLIRuntime(KindPodman, mx2)
	list2, err := rt2.List(context.Background(), true, "aits.managed=true")
	if err != nil {
		t.Fatalf("Podman List failed: %v", err)
	}
	if len(list2) != 1 || list2[0].Name != "aits-osint" || !strings.Contains(list2[0].Ports, "127.0.0.1:6080->6080/tcp") {
		t.Errorf("unexpected Podman ps parse: %+v", list2)
	}

	// Podman images output
	podmanImages := `[{"Id":"sha256:abcdef1234567890","Names":["localhost/aits/base:latest"],"Size":524288000,"CreatedSince":"2 days ago"}]`
	mx3 := &mockExecutor{output: []byte(podmanImages)}
	rt3, _ := NewCLIRuntime(KindPodman, mx3)
	imgs, err := rt3.Images(context.Background(), "aits/*")
	if err != nil {
		t.Fatalf("Podman Images failed: %v", err)
	}
	if len(imgs) != 1 || imgs[0].Repository != "localhost/aits/base" || imgs[0].Tag != "latest" || imgs[0].Size != "500.0MB" {
		t.Errorf("unexpected Podman images parse: %+v", imgs)
	}

	// Inspect output
	inspectJSON := `[{"Id":"abcdef1234567890","Name":"/aits-web1","State":{"Status":"running","Running":true},"Config":{"Image":"aits/web:latest","Labels":{"aits.managed":"true","aits.workspace":"/tmp/ws"}},"Mounts":[{"Source":"/tmp/ws","Destination":"/workspace","RW":true}],"NetworkSettings":{"Networks":{"bridge":{"IPAddress":"172.17.0.2"}}}}]`
	mx4 := &mockExecutor{output: []byte(inspectJSON)}
	rt4, _ := NewCLIRuntime(KindDocker, mx4)
	info, err := rt4.Inspect(context.Background(), "aits-web1")
	if err != nil {
		t.Fatalf("Inspect failed: %v", err)
	}
	if info.Name != "aits-web1" || info.IPAddress != "172.17.0.2" || len(info.Mounts) != 1 || info.Labels["aits.workspace"] != "/tmp/ws" {
		t.Errorf("unexpected Inspect parse: %+v", info)
	}
}

func TestExecExecutor_RedactsSecretsInErrors(t *testing.T) {
	got, secrets := redactCLIArgsAndSecrets([]string{
		"run", "-d",
		"-e", "AITS_DESKTOP_PASSWORD=SuperSecretVNC!",
		"-e", "API_TOKEN=tok_12345",
		"-e", "NORMAL_VAR=visible",
		"--env=AWS_SECRET=mysecret",
		"--label", "aits.desktop_password=leakpass",
		"--label", "aits.name=acme",
		"--build-arg", "SSH_KEY=privkey",
	})
	joined := strings.Join(got, " ")
	for _, secret := range []string{"SuperSecretVNC!", "tok_12345", "mysecret", "leakpass", "privkey"} {
		if strings.Contains(joined, secret) {
			t.Errorf("secret %q leaked in redacted args: %s", secret, joined)
		}
		found := false
		for _, s := range secrets {
			if s == secret {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("expected extracted secret %q in secrets slice: %v", secret, secrets)
		}
	}
	for _, want := range []string{
		"AITS_DESKTOP_PASSWORD=[REDACTED]",
		"API_TOKEN=[REDACTED]",
		"NORMAL_VAR=visible",
		"--env=AWS_SECRET=[REDACTED]",
		"aits.desktop_password=[REDACTED]",
		"aits.name=acme",
		"SSH_KEY=[REDACTED]",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("redacted args missing %q: %s", want, joined)
		}
	}

	// Verify real ExecExecutor.Run redacts secrets in returned error message.
	exec := NewExecExecutor()
	_, err := exec.Run(context.Background(), "/bin/sh", "-c", "echo fail >&2; exit 1", "--", "-e", "AITS_DESKTOP_PASSWORD=Hunter2Secret")
	if err == nil {
		t.Fatal("expected error from failing command")
	}
	if strings.Contains(err.Error(), "Hunter2Secret") {
		t.Fatalf("ExecExecutor.Run leaked secret in error: %v", err)
	}
	if !strings.Contains(err.Error(), "AITS_DESKTOP_PASSWORD=[REDACTED]") {
		t.Fatalf("ExecExecutor.Run missing redaction marker: %v", err)
	}

	// Verify secrets echoed in command stderr are also scrubbed from returned error.
	_, err = exec.Run(context.Background(), "/bin/sh", "-c", `echo "bad value $2" >&2; exit 1`, "--", "-e", "AITS_DESKTOP_PASSWORD=Hunter2Secret")
	if err == nil {
		t.Fatal("expected error from failing command")
	}
	if strings.Contains(err.Error(), "Hunter2Secret") {
		t.Fatalf("ExecExecutor.Run leaked echoed secret in error: %v", err)
	}
	if !strings.Contains(err.Error(), "bad value AITS_DESKTOP_PASSWORD=[REDACTED]") {
		t.Fatalf("ExecExecutor.Run did not scrub echoed secret: %v", err)
	}
}
