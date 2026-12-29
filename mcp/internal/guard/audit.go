package guard

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// AuditEvent is a single structured JSON-line audit record.
type AuditEvent struct {
	Timestamp     string `json:"timestamp"`
	Tool          string `json:"tool"`
	Container     string `json:"container,omitempty"`
	Command       string `json:"command,omitempty"`
	DurationMs    int64  `json:"duration_ms"`
	ExitCode      int    `json:"exit_code"`
	Blocked       bool   `json:"blocked,omitempty"`
	BlockedReason string `json:"blocked_reason,omitempty"`
	JobID         string `json:"job_id,omitempty"`
	Error         string `json:"error,omitempty"`
}

// AuditLogger writes structured JSONL audit records in a concurrency-safe manner.
type AuditLogger struct {
	mu     sync.Mutex
	w      io.Writer
	closer io.Closer
}

// ExpandHomePath expands a leading "~/" (or "~") using os.UserHomeDir().
func ExpandHomePath(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			if p == "~" {
				return home
			}
			return filepath.Join(home, p[2:])
		}
	}
	return p
}

// NewAuditLogger opens or creates a JSONL audit log file at path.
// If path is empty, returns a no-op AuditLogger.
func NewAuditLogger(path string) (*AuditLogger, error) {
	if path == "" {
		return &AuditLogger{}, nil
	}
	path = ExpandHomePath(path)
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return nil, err
		}
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	return &AuditLogger{w: f, closer: f}, nil
}

// NewAuditLoggerWithWriter constructs an AuditLogger writing to an arbitrary io.Writer (e.g. in tests).
func NewAuditLoggerWithWriter(w io.Writer) *AuditLogger {
	return &AuditLogger{w: w}
}

// Log writes an AuditEvent as a single JSON line.
func (a *AuditLogger) Log(ev AuditEvent) {
	if a == nil || a.w == nil {
		return
	}
	if ev.Timestamp == "" {
		ev.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	}
	data, err := json.Marshal(ev)
	if err != nil {
		return
	}
	data = append(data, '\n')
	a.mu.Lock()
	defer a.mu.Unlock()
	_, _ = a.w.Write(data)
}

// Close closes the underlying audit log file if opened by NewAuditLogger.
func (a *AuditLogger) Close() error {
	if a == nil || a.closer == nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.closer.Close()
}
