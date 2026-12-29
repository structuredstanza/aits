package exec

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"
)

// JobState represents the lifecycle state of a background job.
type JobState string

const (
	JobRunning   JobState = "running"
	JobCompleted JobState = "completed"
	JobFailed    JobState = "failed"
	JobKilled    JobState = "killed"
	JobTimedOut  JobState = "timed_out"

	maxCompletedJobs = 128
)

// RingBuffer is a concurrency-safe capped byte buffer with monotonic offset tracking.
type RingBuffer struct {
	mu      sync.Mutex
	buf     []byte
	maxSize int
	baseOff int64 // total bytes discarded from the front
	total   int64 // total bytes ever written
}

// NewRingBuffer creates a RingBuffer capped at maxSize bytes.
func NewRingBuffer(maxSize int) *RingBuffer {
	if maxSize <= 0 {
		maxSize = 256 * 1024 // 256 KiB
	}
	return &RingBuffer{maxSize: maxSize}
}

// Write appends p to the ring buffer, discarding oldest bytes if exceeding maxSize.
func (rb *RingBuffer) Write(p []byte) (int, error) {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	n := len(p)
	rb.total += int64(n)
	if n >= rb.maxSize {
		rb.buf = append(rb.buf[:0], p[n-rb.maxSize:]...)
		rb.baseOff = rb.total - int64(len(rb.buf))
		return n, nil
	}
	rb.buf = append(rb.buf, p...)
	if len(rb.buf) > rb.maxSize {
		drop := len(rb.buf) - rb.maxSize
		copy(rb.buf, rb.buf[drop:])
		rb.buf = rb.buf[:rb.maxSize]
		rb.baseOff += int64(drop)
	}
	return n, nil
}

// ReadFrom returns bytes starting at monotonic offset along with the new nextOffset and whether earlier bytes were dropped.
func (rb *RingBuffer) ReadFrom(offset int64) (data string, nextOffset int64, truncated bool) {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	if offset < rb.baseOff {
		truncated = true
		offset = rb.baseOff
	}
	if offset >= rb.total {
		return "", rb.total, truncated
	}
	start := int(offset - rb.baseOff)
	return string(rb.buf[start:]), rb.total, truncated
}

// JobSummary describes a background job returned by ListJobs.
type JobSummary struct {
	JobID     string   `json:"job_id"`
	Container string   `json:"container"`
	Command   string   `json:"command"`
	State     JobState `json:"state"`
	ExitCode  int      `json:"exit_code"`
	ElapsedMs int64    `json:"elapsed_ms"`
	StartedAt string   `json:"started_at"`
	EndedAt   string   `json:"ended_at,omitempty"`
}

// JobPollResult is returned by PollJob.
type JobPollResult struct {
	JobID      string   `json:"job_id"`
	Container  string   `json:"container"`
	Command    string   `json:"command"`
	State      JobState `json:"state"`
	ExitCode   int      `json:"exit_code"`
	Stdout     string   `json:"stdout"`
	Stderr     string   `json:"stderr"`
	NextOffset int64    `json:"next_offset"`
	StderrOff  int64    `json:"stderr_offset"`
	Truncated  bool     `json:"truncated,omitempty"`
	StartedAt  string   `json:"started_at"`
	EndedAt    string   `json:"ended_at,omitempty"`
}

type backgroundJob struct {
	id        string
	container string
	command   string
	stdout    *RingBuffer
	stderr    *RingBuffer
	startedAt time.Time

	mu       sync.RWMutex
	state    JobState
	exitCode int
	endedAt  time.Time
	proc     Process
	cancel   context.CancelFunc
	killed   bool
}

// JobManager manages async background in-container jobs with capped buffers and clean shutdown.
type JobManager struct {
	runtime    *Runtime
	pool       *Pool
	bufferSize int

	mu        sync.RWMutex
	jobs      map[string]*backgroundJob
	completed []string
	closed    bool
}

// NewJobManager creates a JobManager backed by Runtime and Pool.
func NewJobManager(rt *Runtime, pool *Pool, bufferSize int) *JobManager {
	if bufferSize <= 0 {
		bufferSize = 256 * 1024
	}
	return &JobManager{
		runtime:    rt,
		pool:       pool,
		bufferSize: bufferSize,
		jobs:       make(map[string]*backgroundJob),
	}
}

// StartJob launches a command asynchronously inside the target container.
func (jm *JobManager) StartJob(ctx context.Context, req ExecRequest) (string, error) {
	jm.mu.RLock()
	closed := jm.closed
	jm.mu.RUnlock()
	if closed {
		return "", errors.New("job manager is shutting down")
	}

	release, err := jm.pool.Acquire(ctx)
	if err != nil {
		return "", fmt.Errorf("acquire execution slot: %w", err)
	}

	timeout := jm.pool.ClampTimeout(req.Timeout)
	hostTimeout := timeout
	if timeout > 0 {
		hostTimeout = timeout + hostTimeoutGrace
	}
	jobCtx, cancel := context.WithTimeout(context.Background(), hostTimeout)

	id := newJobID()
	args := buildJobExecArgs(req.Container, req.WorkingDir, req.Command, id, timeout, req.Env...)

	stdoutBuf := NewRingBuffer(jm.bufferSize)
	stderrBuf := NewRingBuffer(jm.bufferSize)

	proc, err := jm.runtime.Runner.Start(jobCtx, stdoutBuf, stderrBuf, jm.runtime.Binary, args...)
	if err != nil {
		cancel()
		release()
		return "", fmt.Errorf("start background job: %w", err)
	}

	job := &backgroundJob{
		id:        id,
		container: req.Container,
		command:   req.Command,
		stdout:    stdoutBuf,
		stderr:    stderrBuf,
		startedAt: time.Now().UTC(),
		state:     JobRunning,
		proc:      proc,
		cancel:    cancel,
	}

	jm.mu.Lock()
	if jm.closed {
		jm.mu.Unlock()
		jm.killInContainer(req.Container, id)
		cancel()
		_ = proc.Kill()
		_, _ = proc.Wait()
		release()
		return "", errors.New("job manager is shutting down")
	}
	jm.jobs[id] = job
	jm.mu.Unlock()

	go func() {
		defer release()
		defer cancel()
		exitCode, waitErr := proc.Wait()
		job.mu.Lock()
		job.exitCode = exitCode
		job.endedAt = time.Now().UTC()
		elapsed := time.Since(job.startedAt)
		if job.killed {
			job.state = JobKilled
		} else if errors.Is(jobCtx.Err(), context.DeadlineExceeded) ||
			isWrapperTimeoutExit(jm.runtime.Runner, timeout, elapsed, exitCode) {
			job.state = JobTimedOut
		} else if waitErr != nil || exitCode != 0 {
			job.state = JobFailed
		} else {
			job.state = JobCompleted
		}
		job.mu.Unlock()

		jm.mu.Lock()
		jm.completed = append(jm.completed, id)
		if len(jm.completed) > maxCompletedJobs {
			excess := len(jm.completed) - maxCompletedJobs
			for _, oldID := range jm.completed[:excess] {
				delete(jm.jobs, oldID)
			}
			copy(jm.completed, jm.completed[excess:])
			for i := maxCompletedJobs; i < len(jm.completed); i++ {
				jm.completed[i] = ""
			}
			jm.completed = jm.completed[:maxCompletedJobs]
		}
		jm.mu.Unlock()
	}()

	return id, nil
}

// PollJob reads incremental stdout/stderr from a job starting at stdoutOffset/stderrOffset.
func (jm *JobManager) PollJob(jobID string, stdoutOffset, stderrOffset int64) (*JobPollResult, error) {
	jm.mu.RLock()
	job, ok := jm.jobs[jobID]
	jm.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("unknown job_id %q", jobID)
	}

	outStr, nextOut, outTrunc := job.stdout.ReadFrom(stdoutOffset)
	errStr, nextErr, errTrunc := job.stderr.ReadFrom(stderrOffset)

	job.mu.RLock()
	defer job.mu.RUnlock()
	res := &JobPollResult{
		JobID:      job.id,
		Container:  job.container,
		Command:    job.command,
		State:      job.state,
		ExitCode:   job.exitCode,
		Stdout:     outStr,
		Stderr:     errStr,
		NextOffset: nextOut,
		StderrOff:  nextErr,
		Truncated:  outTrunc || errTrunc,
		StartedAt:  job.startedAt.Format(time.RFC3339),
	}
	if !job.endedAt.IsZero() {
		res.EndedAt = job.endedAt.Format(time.RFC3339)
	}
	return res, nil
}

// ListJobs returns a snapshot of all tracked background jobs ordered by start time.
func (jm *JobManager) ListJobs() []JobSummary {
	jm.mu.RLock()
	jobs := make([]*backgroundJob, 0, len(jm.jobs))
	for _, j := range jm.jobs {
		jobs = append(jobs, j)
	}
	jm.mu.RUnlock()

	now := time.Now().UTC()
	out := make([]JobSummary, 0, len(jobs))
	for _, j := range jobs {
		j.mu.RLock()
		end := now
		endedAt := ""
		if !j.endedAt.IsZero() {
			end = j.endedAt
			endedAt = j.endedAt.Format(time.RFC3339)
		}
		elapsed := end.Sub(j.startedAt).Milliseconds()
		if elapsed < 0 {
			elapsed = 0
		}
		out = append(out, JobSummary{
			JobID:     j.id,
			Container: j.container,
			Command:   j.command,
			State:     j.state,
			ExitCode:  j.exitCode,
			ElapsedMs: elapsed,
			StartedAt: j.startedAt.Format(time.RFC3339),
			EndedAt:   endedAt,
		})
		j.mu.RUnlock()
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].StartedAt != out[j].StartedAt {
			return out[i].StartedAt < out[j].StartedAt
		}
		return out[i].JobID < out[j].JobID
	})
	return out
}

const inContainerKillScript = `pid=$(cat "$1" 2>/dev/null); if [ -n "$pid" ]; then kill -TERM -"$pid" "$pid" 2>/dev/null; sleep 0.15; kill -KILL -"$pid" "$pid" 2>/dev/null; fi; rm -f "$1"`

func (jm *JobManager) killInContainer(container, jobID string) {
	if jm.runtime == nil || jm.runtime.Runner == nil || container == "" || jobID == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, _, _, _ = jm.runtime.Runner.Run(ctx, jm.runtime.Binary, "exec", container, "sh", "-c", inContainerKillScript, "_", jobPIDFile(jobID))
}

// KillJob terminates a running background job inside the container and its host process group.
func (jm *JobManager) KillJob(jobID string) error {
	jm.mu.RLock()
	job, ok := jm.jobs[jobID]
	jm.mu.RUnlock()
	if !ok {
		return fmt.Errorf("unknown job_id %q", jobID)
	}
	job.mu.Lock()
	if job.state != JobRunning || job.killed {
		job.mu.Unlock()
		return nil
	}
	job.killed = true
	container := job.container
	cancel := job.cancel
	proc := job.proc
	job.mu.Unlock()

	jm.killInContainer(container, jobID)
	if cancel != nil {
		cancel()
	}
	if proc != nil {
		_ = proc.Kill()
	}
	return nil
}

// KillAll terminates all running background jobs inside their containers and their host process groups cleanly,
// returning the number of terminated jobs.
func (jm *JobManager) KillAll() int {
	jm.mu.RLock()
	jobs := make([]*backgroundJob, 0, len(jm.jobs))
	for _, j := range jm.jobs {
		jobs = append(jobs, j)
	}
	jm.mu.RUnlock()

	type killTarget struct {
		id        string
		container string
		cancel    context.CancelFunc
		proc      Process
	}
	var targets []killTarget
	for _, j := range jobs {
		j.mu.Lock()
		if j.state == JobRunning && !j.killed {
			j.killed = true
			targets = append(targets, killTarget{
				id:        j.id,
				container: j.container,
				cancel:    j.cancel,
				proc:      j.proc,
			})
		}
		j.mu.Unlock()
	}

	var wg sync.WaitGroup
	for _, t := range targets {
		wg.Add(1)
		go func(t killTarget) {
			defer wg.Done()
			jm.killInContainer(t.container, t.id)
			if t.cancel != nil {
				t.cancel()
			}
			if t.proc != nil {
				_ = t.proc.Kill()
			}
		}(t)
	}
	wg.Wait()
	return len(targets)
}

// Close kills all active background jobs cleanly on server exit.
func (jm *JobManager) Close() {
	jm.mu.Lock()
	jm.closed = true
	jm.mu.Unlock()
	jm.KillAll()
}

func newJobID() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return "job-" + hex.EncodeToString(b[:])
}
