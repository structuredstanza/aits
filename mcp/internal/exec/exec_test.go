package exec

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

type fakeRunner struct {
	mu       sync.Mutex
	calls    [][]string
	stdinLog []string
	runFn    func(ctx context.Context, stdin io.Reader, name string, args ...string) ([]byte, []byte, int, error)
	startFn  func(ctx context.Context, stdout, stderr io.Writer, name string, args ...string) (Process, error)
}

func (f *fakeRunner) Run(ctx context.Context, name string, args ...string) ([]byte, []byte, int, error) {
	return f.RunWithStdin(ctx, nil, name, args...)
}

func (f *fakeRunner) RunWithStdin(ctx context.Context, stdin io.Reader, name string, args ...string) ([]byte, []byte, int, error) {
	f.mu.Lock()
	f.calls = append(f.calls, append([]string{name}, args...))
	var stdinStr string
	if stdin != nil {
		b, _ := io.ReadAll(stdin)
		stdinStr = string(b)
		f.stdinLog = append(f.stdinLog, stdinStr)
	}
	f.mu.Unlock()
	if f.runFn != nil {
		return f.runFn(ctx, strings.NewReader(stdinStr), name, args...)
	}
	return nil, nil, 0, nil
}

func (f *fakeRunner) Start(ctx context.Context, stdout, stderr io.Writer, name string, args ...string) (Process, error) {
	f.mu.Lock()
	f.calls = append(f.calls, append([]string{name}, args...))
	f.mu.Unlock()
	if f.startFn != nil {
		return f.startFn(ctx, stdout, stderr, name, args...)
	}
	return nil, errors.New("startFn not configured")
}

func TestDockerAndPodmanListAndInspect(t *testing.T) {
	dockerPS := `{"ID":"1111","Names":"aits-acme","Image":"aits/web:latest","State":"running","Status":"Up 1h","Labels":"aits.managed=true,aits.name=acme,aits.workspace=/tmp/acme","Ports":"127.0.0.1:8080->8080/tcp"}
{"ID":"2222","Names":"aits-ad","Image":"aits/ad:latest","State":"exited","Status":"Exited (0)","Labels":"aits.managed=true,aits.name=ad","Ports":""}`

	fr := &fakeRunner{
		runFn: func(ctx context.Context, stdin io.Reader, name string, args ...string) ([]byte, []byte, int, error) {
			switch args[0] {
			case "ps":
				return []byte(dockerPS), nil, 0, nil
			case "inspect":
				return []byte(`[{"Id":"1111","Name":"/aits-acme","State":{"Status":"running","Running":true},"Config":{"Image":"aits/web:latest","Labels":{"aits.managed":"true","aits.workspace":"/tmp/acme"}},"Mounts":[{"Source":"/tmp/acme","Destination":"/workspace","RW":true}],"NetworkSettings":{"Networks":{"bridge":{"IPAddress":"172.17.0.2"}}}}]`), nil, 0, nil
			case "images":
				return []byte(`{"ID":"img1","Repository":"aits/web","Tag":"latest","Size":"1.2GB","CreatedAt":"2026-01-01"}`), nil, 0, nil
			default:
				return nil, nil, 0, nil
			}
		},
	}

	rt := NewRuntime("docker", fr)
	list, err := rt.ListContainers(context.Background(), true)
	if err != nil {
		t.Fatalf("ListContainers docker: %v", err)
	}
	if len(list) != 2 || list[0].Name != "aits-acme" || list[0].Workspace != "/tmp/acme" || list[1].State != "exited" {
		t.Fatalf("unexpected docker list: %+v", list)
	}

	detail, err := rt.InspectContainer(context.Background(), "aits-acme")
	if err != nil {
		t.Fatalf("InspectContainer: %v", err)
	}
	if !detail.Running || detail.IPAddress != "172.17.0.2" || len(detail.Mounts) != 1 {
		t.Fatalf("unexpected detail: %+v", detail)
	}

	imgs, err := rt.ListImages(context.Background())
	if err != nil || len(imgs) != 1 || imgs[0].Repository != "aits/web" {
		t.Fatalf("unexpected docker images: %+v, err=%v", imgs, err)
	}

	// Podman JSON array format
	podmanPS := `[{"Id":"aaaa","Names":["aits-osint"],"Image":"localhost/aits/osint:latest","State":"running","Status":"Up 5m","Labels":{"aits.managed":"true","aits.name":"osint","aits.vpn":"client.ovpn"}}]`
	podmanImgs := `[{"Id":"pimg1","Names":["localhost/aits/osint:latest"],"Size":123456}]`
	frPod := &fakeRunner{
		runFn: func(ctx context.Context, stdin io.Reader, name string, args ...string) ([]byte, []byte, int, error) {
			if args[0] == "ps" {
				return []byte(podmanPS), nil, 0, nil
			}
			return []byte(podmanImgs), nil, 0, nil
		},
	}
	rtPod := NewRuntime("podman", frPod)
	pList, err := rtPod.ListContainers(context.Background(), true)
	if err != nil || len(pList) != 1 || pList[0].Name != "aits-osint" || pList[0].VPN != "client.ovpn" {
		t.Fatalf("unexpected podman list: %+v, err=%v", pList, err)
	}
	pImgs, err := rtPod.ListImages(context.Background())
	if err != nil || len(pImgs) != 1 || pImgs[0].Repository != "localhost/aits/osint" || pImgs[0].Tag != "latest" {
		t.Fatalf("unexpected podman images: %+v, err=%v", pImgs, err)
	}
}

func TestPoolSemaphoreAndCancellation(t *testing.T) {
	p := NewPool(2, 10*time.Second, 30*time.Second)
	if got := p.ClampTimeout(0); got != 10*time.Second {
		t.Fatalf("expected default 10s, got %v", got)
	}
	if got := p.ClampTimeout(90 * time.Second); got != 30*time.Second {
		t.Fatalf("expected clamped 30s, got %v", got)
	}

	r1, err := p.Acquire(context.Background())
	if err != nil {
		t.Fatalf("acquire 1: %v", err)
	}
	r2, err := p.Acquire(context.Background())
	if err != nil {
		t.Fatalf("acquire 2: %v", err)
	}

	// Third acquire must block and respect context timeout.
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := p.Acquire(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected deadline exceeded when pool full, got %v", err)
	}

	r1()
	r1() // idempotent release
	r2()

	// Both slots are available again after release.
	r3, err := p.Acquire(context.Background())
	if err != nil {
		t.Fatalf("re-acquire 1: %v", err)
	}
	r4, err := p.Acquire(context.Background())
	if err != nil {
		t.Fatalf("re-acquire 2: %v", err)
	}
	r3()
	r4()
}

func TestOSRunnerTimeoutKillsProcessGroup(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "child.pid")
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	// Spawn a subshell that launches a background grandchild `sleep 30`, records grandchild PID, and waits.
	script := "sleep 30 & echo $! > " + pidFile + "; wait"
	_, _, _, err := (OSRunner{}).Run(ctx, "sh", "-c", script)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded, got %v", err)
	}

	// Give the kernel a brief moment to reap the killed process group.
	time.Sleep(100 * time.Millisecond)
	data, readErr := os.ReadFile(pidFile)
	if readErr != nil {
		t.Fatalf("expected grandchild pid file to be written: %v", readErr)
	}
	pid, convErr := strconv.Atoi(strings.TrimSpace(string(data)))
	if convErr != nil || pid <= 0 {
		t.Fatalf("invalid grandchild pid %q: %v", string(data), convErr)
	}
	// Signal 0 checks if the grandchild is still alive; ESRCH (or Zombie state Z in a container without an init reaper)
	// proves it was cleanly killed with -pgid.
	if err := syscall.Kill(pid, 0); !errors.Is(err, syscall.ESRCH) {
		statusBytes, _ := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "status"))
		if !strings.Contains(string(statusBytes), "State:\tZ") {
			_ = syscall.Kill(pid, syscall.SIGKILL)
			t.Fatalf("grandchild pid %d survived process-group timeout kill (kill(0) err=%v, status=%s)", pid, err, string(statusBytes))
		}
	}
}

type mockProcess struct {
	stdout io.Writer
	stderr io.Writer
	done   chan struct{}
	killed atomic.Bool
}

func (m *mockProcess) Wait() (int, error) {
	<-m.done
	if m.killed.Load() {
		return -1, errors.New("killed")
	}
	return 0, nil
}

func (m *mockProcess) Kill() error {
	if m.killed.CompareAndSwap(false, true) {
		close(m.done)
	}
	return nil
}

func TestJobManagerLifecycleAndRingBuffer(t *testing.T) {
	rb := NewRingBuffer(10)
	_, _ = rb.Write([]byte("0123456789"))
	_, _ = rb.Write([]byte("abcd")) // total=14, baseOff=4, buf="456789abcd"
	got, next, trunc := rb.ReadFrom(0)
	if !trunc || got != "456789abcd" || next != 14 {
		t.Fatalf("unexpected ring buffer read: got=%q next=%d trunc=%v", got, next, trunc)
	}
	got2, next2, trunc2 := rb.ReadFrom(next)
	if trunc2 || got2 != "" || next2 != 14 {
		t.Fatalf("unexpected second read: got=%q next=%d trunc=%v", got2, next2, trunc2)
	}

	var activeProc *mockProcess
	fr := &fakeRunner{
		startFn: func(ctx context.Context, stdout, stderr io.Writer, name string, args ...string) (Process, error) {
			activeProc = &mockProcess{stdout: stdout, stderr: stderr, done: make(chan struct{})}
			_, _ = stdout.Write([]byte("line1\n"))
			return activeProc, nil
		},
	}
	rt := NewRuntime("docker", fr)
	pool := NewPool(2, 30*time.Second, 60*time.Second)
	jm := NewJobManager(rt, pool, 1024)
	defer jm.Close()

	jobID, err := jm.StartJob(context.Background(), ExecRequest{
		Container: "aits-acme",
		Command:   "nmap -p- 10.0.0.1",
	})
	if err != nil {
		t.Fatalf("StartJob: %v", err)
	}

	poll1, err := jm.PollJob(jobID, 0, 0)
	if err != nil || poll1.State != JobRunning || poll1.Stdout != "line1\n" {
		t.Fatalf("unexpected poll1: %+v, err=%v", poll1, err)
	}

	_, _ = activeProc.stdout.Write([]byte("line2\n"))
	poll2, err := jm.PollJob(jobID, poll1.NextOffset, poll1.StderrOff)
	if err != nil || poll2.Stdout != "line2\n" {
		t.Fatalf("unexpected poll2: %+v, err=%v", poll2, err)
	}

	if err := jm.KillJob(jobID); err != nil {
		t.Fatalf("KillJob: %v", err)
	}

	// Wait briefly for job goroutine to record killed state.
	deadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) {
		p, _ := jm.PollJob(jobID, poll2.NextOffset, poll2.StderrOff)
		if p.State == JobKilled {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	p, _ := jm.PollJob(jobID, poll2.NextOffset, poll2.StderrOff)
	t.Fatalf("expected job state killed, got %s", p.State)
}

func TestWorkspaceOperationsAndTraversalRejection(t *testing.T) {
	fr := &fakeRunner{
		runFn: func(ctx context.Context, stdin io.Reader, name string, args ...string) ([]byte, []byte, int, error) {
			if len(args) >= 7 && args[0] == "exec" && args[2] == "sh" && args[3] == "-c" {
				if strings.Contains(args[4], "exec head -c") {
					return []byte("hello-world"), nil, 0, nil
				}
				if strings.Contains(args[4], "exec ls -la") {
					return []byte("total 4\n-rw-r--r-- 1 root root 11 notes.txt\n"), nil, 0, nil
				}
			}
			if len(args) >= 8 && args[0] == "exec" && args[1] == "-i" && args[3] == "sh" {
				return []byte(args[len(args)-1] + "\n"), nil, 0, nil
			}
			return nil, nil, 0, nil
		},
	}
	rt := NewRuntime("docker", fr)

	// Path traversal must fail before invoking docker
	if _, _, err := rt.WorkspaceRead(context.Background(), "aits-acme", "../etc/passwd", 1024); err == nil {
		t.Fatal("expected traversal rejection on WorkspaceRead")
	}
	if _, err := rt.WorkspaceWrite(context.Background(), "aits-acme", "/etc/cron.d/pwn", "bad"); err == nil {
		t.Fatal("expected traversal rejection on WorkspaceWrite")
	}
	if _, err := rt.WorkspaceList(context.Background(), "aits-acme", "/workspace/../../root"); err == nil {
		t.Fatal("expected traversal rejection on WorkspaceList")
	}
	if len(fr.calls) != 0 {
		t.Fatalf("expected zero docker calls on rejected paths, got %d", len(fr.calls))
	}

	// Valid read, write, list, and SaveLog
	content, trunc, err := rt.WorkspaceRead(context.Background(), "aits-acme", "notes.txt", 1024)
	if err != nil || trunc || content != "hello-world" {
		t.Fatalf("WorkspaceRead failed: content=%q trunc=%v err=%v", content, trunc, err)
	}
	written, err := rt.WorkspaceWrite(context.Background(), "aits-acme", "sub/out.txt", "data123")
	if err != nil || written != "/workspace/sub/out.txt" {
		t.Fatalf("WorkspaceWrite failed: written=%q err=%v", written, err)
	}
	lsOut, err := rt.WorkspaceList(context.Background(), "aits-acme", ".")
	if err != nil || !strings.Contains(lsOut, "notes.txt") {
		t.Fatalf("WorkspaceList failed: %q err=%v", lsOut, err)
	}
	logPath, err := rt.SaveLog(context.Background(), "aits-acme", "exec-42", "full raw output")
	if err != nil || logPath != "/workspace/mcp-logs/exec-42.log" {
		t.Fatalf("SaveLog failed: %q err=%v", logPath, err)
	}
}

func TestWorkspaceSymlinkEscapeRejection(t *testing.T) {
	fr := &fakeRunner{
		runFn: func(ctx context.Context, stdin io.Reader, name string, args ...string) ([]byte, []byte, int, error) {
			if len(args) >= 7 && args[0] == "exec" && args[2] == "sh" && args[3] == "-c" {
				return nil, []byte("workspace path resolves outside /workspace (/etc/passwd)\n"), 1, errors.New("exit status 1")
			}
			if len(args) >= 6 && args[0] == "exec" && args[1] == "-i" && args[3] == "sh" {
				// Simulate atomic in-container write script rejecting a symlink escape outside /workspace.
				return nil, []byte("workspace path resolves outside /workspace (/etc/cron.d/pwn)\n"), 1, errors.New("exit status 1")
			}
			return nil, nil, 0, nil
		},
	}
	rt := NewRuntime("docker", fr)

	if _, _, err := rt.WorkspaceRead(context.Background(), "aits-acme", "escape_read", 1024); err == nil {
		t.Fatal("expected symlink escape rejection on WorkspaceRead")
	}
	if _, err := rt.WorkspaceWrite(context.Background(), "aits-acme", "escape_write", "evil"); err == nil {
		t.Fatal("expected symlink escape rejection on WorkspaceWrite")
	}
	if _, err := rt.WorkspaceList(context.Background(), "aits-acme", "escape_list"); err == nil {
		t.Fatal("expected symlink escape rejection on WorkspaceList")
	}
	if len(fr.calls) != 3 {
		t.Fatalf("expected 3 atomic single-exec calls, got %d", len(fr.calls))
	}
}

func TestWorkspaceWriteAtomicSingleExecAndTrailingSpacePreserved(t *testing.T) {
	fr := &fakeRunner{
		runFn: func(ctx context.Context, stdin io.Reader, name string, args ...string) ([]byte, []byte, int, error) {
			if len(args) >= 6 && args[0] == "exec" && args[1] == "-i" && args[3] == "sh" {
				// Preserve trailing space while trimming only CR/LF in WorkspaceWrite.
				return []byte("/workspace/sub/file \r\n"), nil, 0, nil
			}
			return nil, nil, 0, nil
		},
	}
	rt := NewRuntime("docker", fr)

	// WorkspaceWrite must collapse into a single container exec invocation and preserve trailing spaces in filenames.
	before := len(fr.calls)
	written, err := rt.WorkspaceWrite(context.Background(), "aits-acme", "sub/file ", "payload")
	if err != nil || written != "/workspace/sub/file " {
		t.Fatalf("unexpected atomic WorkspaceWrite result: %q err=%v", written, err)
	}
	if delta := len(fr.calls) - before; delta != 1 {
		t.Fatalf("expected exactly 1 container exec for atomic WorkspaceWrite, got %d (%v)", delta, fr.calls[before:])
	}
	if len(fr.stdinLog) != 1 || fr.stdinLog[0] != "payload" {
		t.Fatalf("expected stdin payload passed to atomic WorkspaceWrite, got %v", fr.stdinLog)
	}
}

func TestExecAndStartJobHostTimeoutGraceAndListJobs(t *testing.T) {
	var runRemaining, startRemaining time.Duration
	fr := &fakeRunner{
		runFn: func(ctx context.Context, stdin io.Reader, name string, args ...string) ([]byte, []byte, int, error) {
			if dl, ok := ctx.Deadline(); ok {
				runRemaining = time.Until(dl)
			}
			// Simulate in-container `timeout -k 5` exiting 124 with partial output.
			return []byte("partial-scan-line\n"), []byte(""), 124, errors.New("exit status 124")
		},
		startFn: func(ctx context.Context, stdout, stderr io.Writer, name string, args ...string) (Process, error) {
			if dl, ok := ctx.Deadline(); ok {
				startRemaining = time.Until(dl)
			}
			return &mockProcess{stdout: stdout, stderr: stderr, done: make(chan struct{})}, nil
		},
	}
	rt := NewRuntime("docker", fr)
	res, err := rt.Exec(context.Background(), ExecRequest{
		Container: "aits-acme",
		Command:   "nmap -p- 10.0.0.1",
		Timeout:   10 * time.Second,
	})
	if err == nil || res == nil || !res.TimedOut || res.Stdout != "partial-scan-line\n" {
		t.Fatalf("expected exit 124 to mark TimedOut with partial stdout, got res=%+v err=%v", res, err)
	}
	if runRemaining < 17*time.Second || runRemaining > 19*time.Second {
		t.Fatalf("expected Exec host ctx deadline ~18s (10s + 8s grace), got %v", runRemaining)
	}

	pool := NewPool(2, 10*time.Second, 30*time.Second)
	jm := NewJobManager(rt, pool, 1024)
	defer jm.Close()
	jobID, err := jm.StartJob(context.Background(), ExecRequest{
		Container: "aits-acme",
		Command:   "sleep 60",
		Timeout:   10 * time.Second,
	})
	if err != nil {
		t.Fatalf("StartJob: %v", err)
	}
	if startRemaining < 17*time.Second || startRemaining > 19*time.Second {
		t.Fatalf("expected StartJob host ctx deadline ~18s (10s + 8s grace), got %v", startRemaining)
	}

	jobs := jm.ListJobs()
	if len(jobs) != 1 || jobs[0].JobID != jobID || jobs[0].Container != "aits-acme" || jobs[0].State != JobRunning {
		t.Fatalf("unexpected ListJobs output: %+v", jobs)
	}
}

func TestRuntimeExecTimeoutWrapper(t *testing.T) {
	fr := &fakeRunner{}
	rt := NewRuntime("docker", fr)

	cmdWithQuotes := `echo 'hello "world"' && printf "$HOME"`
	if _, err := rt.Exec(context.Background(), ExecRequest{
		Container:  "aits-acme",
		Command:    cmdWithQuotes,
		WorkingDir: "/workspace",
		Timeout:    15 * time.Second,
	}); err != nil {
		t.Fatalf("Exec with timeout: %v", err)
	}
	call := fr.calls[0]
	if call[len(call)-1] != cmdWithQuotes {
		t.Fatalf("expected raw command as positional $1, got %q", call[len(call)-1])
	}
	if !strings.Contains(strings.Join(call, " "), "timeout -k 5 15 sh -c") {
		t.Fatalf("expected timeout wrapper in args: %v", call)
	}

	if _, err := rt.Exec(context.Background(), ExecRequest{
		Container: "aits-acme",
		Command:   "id",
	}); err != nil {
		t.Fatalf("Exec without timeout: %v", err)
	}
	callNoTimeout := fr.calls[1]
	if strings.Contains(strings.Join(callNoTimeout, " "), "timeout -k") {
		t.Fatalf("unexpected timeout wrapper when Timeout==0: %v", callNoTimeout)
	}
}

func TestOSRunnerRunWithStdin(t *testing.T) {
	stdout, stderr, code, err := (OSRunner{}).RunWithStdin(context.Background(), strings.NewReader("payload-123\n"), "cat")
	if err != nil || code != 0 || string(stdout) != "payload-123\n" || len(stderr) != 0 {
		t.Fatalf("RunWithStdin unexpected result: stdout=%q stderr=%q code=%d err=%v", stdout, stderr, code, err)
	}
}

func TestOSRunnerStartAndKillProcessGroup(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "bg.pid")
	var outBuf, errBuf bytes.Buffer
	script := "sleep 30 & echo $! > " + pidFile + "; wait"

	proc, err := (OSRunner{}).Start(context.Background(), &outBuf, &errBuf, "sh", "-c", script)
	if err != nil {
		t.Fatalf("Start failed: %v", err)
	}

	// Wait until grandchild PID is written.
	var pid int
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if data, readErr := os.ReadFile(pidFile); readErr == nil {
			if p, convErr := strconv.Atoi(strings.TrimSpace(string(data))); convErr == nil && p > 0 {
				pid = p
				break
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	if pid == 0 {
		_ = proc.Kill()
		t.Fatal("grandchild pid file was not written")
	}

	if err := proc.Kill(); err != nil {
		t.Fatalf("Kill failed: %v", err)
	}

	done := make(chan struct{})
	go func() {
		_, _ = proc.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("proc.Wait hung after Kill")
	}

	time.Sleep(50 * time.Millisecond)
	if err := syscall.Kill(pid, 0); !errors.Is(err, syscall.ESRCH) {
		statusBytes, _ := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "status"))
		if !strings.Contains(string(statusBytes), "State:\tZ") {
			_ = syscall.Kill(pid, syscall.SIGKILL)
			t.Fatalf("grandchild pid %d survived osProcess.Kill", pid)
		}
	}
}

func TestJobManagerEvictsOldestCompletedJobs(t *testing.T) {
	fr := &fakeRunner{
		startFn: func(ctx context.Context, stdout, stderr io.Writer, name string, args ...string) (Process, error) {
			done := make(chan struct{})
			close(done)
			return &mockProcess{stdout: stdout, stderr: stderr, done: done}, nil
		},
	}
	rt := NewRuntime("docker", fr)
	pool := NewPool(16, 10*time.Second, 30*time.Second)
	jm := NewJobManager(rt, pool, 256)
	defer jm.Close()

	total := maxCompletedJobs + 10
	ids := make([]string, 0, total)
	for i := 0; i < total; i++ {
		id, err := jm.StartJob(context.Background(), ExecRequest{
			Container: "aits-acme",
			Command:   fmt.Sprintf("echo %d", i),
		})
		if err != nil {
			t.Fatalf("StartJob %d: %v", i, err)
		}
		ids = append(ids, id)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		jm.mu.RLock()
		n := len(jm.jobs)
		jm.mu.RUnlock()
		if n == maxCompletedJobs {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	jm.mu.RLock()
	retained := len(jm.jobs)
	jm.mu.RUnlock()
	if retained != maxCompletedJobs {
		t.Fatalf("expected %d retained jobs, got %d", maxCompletedJobs, retained)
	}
	if _, err := jm.PollJob(ids[0], 0, 0); err == nil {
		t.Fatalf("expected oldest completed job %s to be evicted", ids[0])
	}
	if _, err := jm.PollJob(ids[len(ids)-1], 0, 0); err != nil {
		t.Fatalf("expected newest completed job %s to be retained: %v", ids[len(ids)-1], err)
	}
}

func TestJobManagerKillAll(t *testing.T) {
	var mu sync.Mutex
	var procs []*mockProcess
	fr := &fakeRunner{
		startFn: func(ctx context.Context, stdout, stderr io.Writer, name string, args ...string) (Process, error) {
			p := &mockProcess{stdout: stdout, stderr: stderr, done: make(chan struct{})}
			mu.Lock()
			procs = append(procs, p)
			mu.Unlock()
			return p, nil
		},
	}
	rt := NewRuntime("docker", fr)
	pool := NewPool(8, 10*time.Second, 30*time.Second)
	jm := NewJobManager(rt, pool, 1024)
	defer jm.Close()

	id1, err := jm.StartJob(context.Background(), ExecRequest{Container: "aits-acme", Command: "sleep 30"})
	if err != nil {
		t.Fatalf("StartJob 1: %v", err)
	}
	id2, err := jm.StartJob(context.Background(), ExecRequest{Container: "aits-acme", Command: "sleep 30"})
	if err != nil {
		t.Fatalf("StartJob 2: %v", err)
	}
	id3, err := jm.StartJob(context.Background(), ExecRequest{Container: "aits-acme", Command: "sleep 30"})
	if err != nil {
		t.Fatalf("StartJob 3: %v", err)
	}

	// Kill id3 first so KillAll only counts the remaining 2 running jobs.
	if err := jm.KillJob(id3); err != nil {
		t.Fatalf("KillJob(id3): %v", err)
	}

	if got := jm.KillAll(); got != 2 {
		t.Fatalf("expected KillAll() to kill 2 running jobs, got %d", got)
	}
	if got := jm.KillAll(); got != 0 {
		t.Fatalf("expected second KillAll() to return 0, got %d", got)
	}

	deadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) {
		p1, _ := jm.PollJob(id1, 0, 0)
		p2, _ := jm.PollJob(id2, 0, 0)
		if p1.State == JobKilled && p2.State == JobKilled {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	p1, _ := jm.PollJob(id1, 0, 0)
	p2, _ := jm.PollJob(id2, 0, 0)
	t.Fatalf("expected jobs killed after KillAll, got id1=%s id2=%s", p1.State, p2.State)
}

func TestWorkspaceGuardsCapFIFOAndTimeout(t *testing.T) {
	// H3.6: 4 MiB payload cap rejects before touching container runner.
	fr := &fakeRunner{}
	rt := NewRuntime("docker", fr)
	oversize := strings.Repeat("A", MaxWorkspaceWriteBytes+1)
	if _, err := rt.WorkspaceWrite(context.Background(), "aits-acme", "big.txt", oversize); err == nil || !strings.Contains(err.Error(), "exceeds max size") {
		t.Fatalf("expected 4 MiB cap error, got %v", err)
	}
	if len(fr.calls) != 0 {
		t.Fatalf("expected zero runner calls on oversized write, got %d", len(fr.calls))
	}

	// H3.6: Scripts enforce regular-file (non-FIFO, non-symlink) checks.
	for _, want := range []string{`[ ! -f "$real" ]`, `[ -L "$real" ]`} {
		if !strings.Contains(workspaceReadScript, want) {
			t.Fatalf("workspaceReadScript missing regular/symlink guard %q", want)
		}
	}
	for _, want := range []string{`[ -L "$final" ]`, `[ -e "$final" ] && [ ! -f "$final" ]`} {
		if !strings.Contains(workspaceWriteScript, want) {
			t.Fatalf("workspaceWriteScript missing regular/symlink guard %q", want)
		}
	}

	// H3.6: Context timeout cancels blocking WorkspaceRead cleanly.
	blockingRunner := &fakeRunner{
		runFn: func(ctx context.Context, stdin io.Reader, name string, args ...string) ([]byte, []byte, int, error) {
			<-ctx.Done()
			return nil, nil, -1, ctx.Err()
		},
	}
	rtBlock := NewRuntime("docker", blockingRunner)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if _, _, err := rtBlock.WorkspaceRead(ctx, "aits-acme", "fifo.txt", 1024); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded on blocking WorkspaceRead, got %v", err)
	}
}

func TestJobManagerInContainerKillCompletedNoOpAndCloseRace(t *testing.T) {
	// C8 + H3.2: Running job writes in-container PID file; KillJob invokes inContainerKillScript;
	// KillJob on already-completed job is a no-op and does not mutate state or call killInContainer.
	var (
		mu       sync.Mutex
		runCalls [][]string
	)
	doneCh := make(chan struct{})
	fr := &fakeRunner{
		runFn: func(ctx context.Context, stdin io.Reader, name string, args ...string) ([]byte, []byte, int, error) {
			mu.Lock()
			runCalls = append(runCalls, append([]string{name}, args...))
			mu.Unlock()
			return nil, nil, 0, nil
		},
		startFn: func(ctx context.Context, stdout, stderr io.Writer, name string, args ...string) (Process, error) {
			return &mockProcess{stdout: stdout, stderr: stderr, done: doneCh}, nil
		},
	}
	rt := NewRuntime("docker", fr)
	pool := NewPool(4, 10*time.Second, 30*time.Second)
	jm := NewJobManager(rt, pool, 1024)

	runningID, err := jm.StartJob(context.Background(), ExecRequest{Container: "aits-acme", Command: "sleep 60"})
	if err != nil {
		t.Fatalf("StartJob running: %v", err)
	}
	// Verify buildJobExecArgs passed the PID file path.
	lastStart := fr.calls[len(fr.calls)-1]
	if lastStart[len(lastStart)-1] != jobPIDFile(runningID) {
		t.Fatalf("expected pidFile %q in StartJob args, got %v", jobPIDFile(runningID), lastStart)
	}
	if err := jm.KillJob(runningID); err != nil {
		t.Fatalf("KillJob(runningID): %v", err)
	}
	mu.Lock()
	var sawKillExec bool
	for _, c := range runCalls {
		joined := strings.Join(c, " ")
		if strings.Contains(joined, "exec aits-acme sh -c") && strings.Contains(joined, jobPIDFile(runningID)) {
			sawKillExec = true
		}
	}
	mu.Unlock()
	if !sawKillExec {
		t.Fatalf("C8: expected KillJob to run inContainerKillScript with pidFile %q, calls=%+v", jobPIDFile(runningID), runCalls)
	}

	// H3.2: Completed job ignores KillJob.
	compDone := make(chan struct{})
	close(compDone)
	fr.startFn = func(ctx context.Context, stdout, stderr io.Writer, name string, args ...string) (Process, error) {
		return &mockProcess{stdout: stdout, stderr: stderr, done: compDone}, nil
	}
	compID, err := jm.StartJob(context.Background(), ExecRequest{Container: "aits-acme", Command: "echo done"})
	if err != nil {
		t.Fatalf("StartJob completed: %v", err)
	}
	deadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) {
		p, _ := jm.PollJob(compID, 0, 0)
		if p.State == JobCompleted {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	mu.Lock()
	beforeKillCalls := len(runCalls)
	mu.Unlock()
	if err := jm.KillJob(compID); err != nil {
		t.Fatalf("KillJob(completed) returned error: %v", err)
	}
	pComp, _ := jm.PollJob(compID, 0, 0)
	if pComp.State != JobCompleted {
		t.Fatalf("H3.2: expected completed job to remain JobCompleted, got %s", pComp.State)
	}
	mu.Lock()
	afterKillCalls := len(runCalls)
	mu.Unlock()
	if afterKillCalls != beforeKillCalls {
		t.Fatalf("H3.2: expected zero killInContainer calls on completed job, got %d", afterKillCalls-beforeKillCalls)
	}
	jm.Close()

	// H3.3: Concurrent StartJob / Close race leaves no leaked running jobs and returns shutdown error after Close.
	for iter := 0; iter < 15; iter++ {
		frRace := &fakeRunner{
			startFn: func(ctx context.Context, stdout, stderr io.Writer, name string, args ...string) (Process, error) {
				time.Sleep(2 * time.Millisecond)
				return &mockProcess{stdout: stdout, stderr: stderr, done: make(chan struct{})}, nil
			},
		}
		jmRace := NewJobManager(NewRuntime("docker", frRace), NewPool(8, 5*time.Second, 10*time.Second), 256)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, _ = jmRace.StartJob(context.Background(), ExecRequest{Container: "aits-acme", Command: "sleep 10"})
		}()
		go func() {
			defer wg.Done()
			time.Sleep(1 * time.Millisecond)
			jmRace.Close()
		}()
		wg.Wait()
		if _, err := jmRace.StartJob(context.Background(), ExecRequest{Container: "aits-acme", Command: "id"}); err == nil {
			t.Fatalf("expected StartJob after Close to fail")
		}
	}
}

func TestWrapperTimeoutExitClassification(t *testing.T) {
	// Real OSRunner: user command running `timeout 1 false` inside a 10s Exec must NOT be misclassified as TimedOut.
	if isWrapperTimeoutExit(OSRunner{}, 10*time.Second, 1*time.Second, 124) {
		t.Fatal("expected early exit 124 on OSRunner not to be classified as wrapper timeout")
	}
	if !isWrapperTimeoutExit(OSRunner{}, 10*time.Second, 9500*time.Millisecond, 124) {
		t.Fatal("expected exit 124 near timeout on OSRunner to be classified as wrapper timeout")
	}
	if isWrapperTimeoutExit(OSRunner{}, 10*time.Second, 2*time.Second, 137) {
		t.Fatal("expected early exit 137 on OSRunner not to be classified as wrapper timeout")
	}
	if !isWrapperTimeoutExit(OSRunner{}, 10*time.Second, 15*time.Second, 137) {
		t.Fatal("expected exit 137 after timeout on OSRunner to be classified as wrapper timeout")
	}
	// Mock runner: instant exit 124/137 in unit tests still triggers timeout classification.
	if !isWrapperTimeoutExit(&fakeRunner{}, 5*time.Second, time.Millisecond, 124) {
		t.Fatal("expected mock exit 124 to be classified as wrapper timeout")
	}
}
