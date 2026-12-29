package guard

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"sync"
	"time"
)

const maxTaintRecordsPerAgent = 64

// TaintRecord tracks a single untrusted output observation for an agent session.
type TaintRecord struct {
	TaintID      string `json:"taint_id"`
	AgentID      string `json:"agent_id"`
	Container    string `json:"container"`
	Tool         string `json:"tool"`
	ScreenStatus string `json:"screen_status"` // "clean" | "quarantined"
	Timestamp    string `json:"timestamp"`
}

// NormalizeAgentID normalizes empty or whitespace-only agent IDs to "default".
func NormalizeAgentID(agentID string) string {
	trimmed := strings.TrimSpace(agentID)
	if trimmed == "" {
		return "default"
	}
	return trimmed
}

// ComputeTaintID computes a deterministic 12-hex-char taint identifier for a tool output.
func ComputeTaintID(container, tool, output string) string {
	sum := sha256.Sum256([]byte(container + "|" + tool + "|" + output))
	return "tnt-" + hex.EncodeToString(sum[:])[:12]
}

// TaintTracker is a thread-safe per-agent registry of untrusted output taint records.
// shortcut: in-memory taint tracker clears on aits-mcp restart; upgrade to persistent session store if long-lived cross-restart agent sessions are required.
type TaintTracker struct {
	mu      sync.RWMutex
	records map[string][]TaintRecord
}

// NewTaintTracker constructs an empty session taint tracker.
func NewTaintTracker() *TaintTracker {
	return &TaintTracker{
		records: make(map[string][]TaintRecord),
	}
}

// Record stores a taint observation for agentID, evicting the oldest record if over the per-agent cap.
func (t *TaintTracker) Record(agentID, container, tool, output, screenStatus string) TaintRecord {
	norm := NormalizeAgentID(agentID)
	rec := TaintRecord{
		TaintID:      ComputeTaintID(container, tool, output),
		AgentID:      norm,
		Container:    container,
		Tool:         tool,
		ScreenStatus: screenStatus,
		Timestamp:    time.Now().UTC().Format(time.RFC3339),
	}
	if t == nil {
		return rec
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	list := append(t.records[norm], rec)
	if len(list) > maxTaintRecordsPerAgent {
		copy(list, list[len(list)-maxTaintRecordsPerAgent:])
		list = list[:maxTaintRecordsPerAgent]
	}
	t.records[norm] = list
	return rec
}

// TaintIDs returns a copy of active taint IDs for agentID.
func (t *TaintTracker) TaintIDs(agentID string) []string {
	if t == nil {
		return []string{}
	}
	norm := NormalizeAgentID(agentID)
	t.mu.RLock()
	defer t.mu.RUnlock()
	list := t.records[norm]
	out := make([]string, len(list))
	for i, r := range list {
		out[i] = r.TaintID
	}
	return out
}

// Records returns a copy of taint records for agentID.
func (t *TaintTracker) Records(agentID string) []TaintRecord {
	if t == nil {
		return []TaintRecord{}
	}
	norm := NormalizeAgentID(agentID)
	t.mu.RLock()
	defer t.mu.RUnlock()
	list := t.records[norm]
	out := make([]TaintRecord, len(list))
	copy(out, list)
	return out
}

// IsTainted reports whether agentID has any recorded taint observations.
func (t *TaintTracker) IsTainted(agentID string) bool {
	if t == nil {
		return false
	}
	norm := NormalizeAgentID(agentID)
	t.mu.RLock()
	defer t.mu.RUnlock()
	return len(t.records[norm]) > 0
}
