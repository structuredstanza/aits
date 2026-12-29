package guard

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"sync"
	"time"
)

const (
	maxTaintRecordsPerAgent = 64
	maxTrackedAgents        = 64
)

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

// TaintTracker is a thread-safe per-agent and session-level registry of untrusted output taint records.
// shortcut: in-memory taint tracker clears on aits-mcp restart; upgrade to persistent session store if long-lived cross-restart agent sessions are required.
type TaintTracker struct {
	mu             sync.RWMutex
	records        map[string][]TaintRecord
	agentOrder     []string
	sessionRecords []TaintRecord
}

// NewTaintTracker constructs an empty session taint tracker.
func NewTaintTracker() *TaintTracker {
	return &TaintTracker{
		records: make(map[string][]TaintRecord),
	}
}

// Record stores a taint observation for agentID, evicting the oldest record if over the per-agent cap
// and evicting the least-recently-used agent if over the distinct-agent cap.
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

	if _, exists := t.records[norm]; exists {
		t.touchAgentLocked(norm)
	} else {
		for len(t.records) >= maxTrackedAgents && len(t.agentOrder) > 0 {
			oldest := t.agentOrder[0]
			t.agentOrder = t.agentOrder[1:]
			delete(t.records, oldest)
		}
		t.agentOrder = append(t.agentOrder, norm)
	}

	t.records[norm] = appendCapped(t.records[norm], rec, maxTaintRecordsPerAgent)
	t.sessionRecords = appendCapped(t.sessionRecords, rec, maxTaintRecordsPerAgent)
	return rec
}

func (t *TaintTracker) touchAgentLocked(norm string) {
	for i, id := range t.agentOrder {
		if id == norm {
			copy(t.agentOrder[i:], t.agentOrder[i+1:])
			t.agentOrder[len(t.agentOrder)-1] = norm
			return
		}
	}
	t.agentOrder = append(t.agentOrder, norm)
}

func appendCapped(list []TaintRecord, rec TaintRecord, limit int) []TaintRecord {
	list = append(list, rec)
	if len(list) > limit {
		copy(list, list[len(list)-limit:])
		list = list[:limit]
	}
	return list
}

// TaintIDs returns a copy of active taint IDs for agentID.
func (t *TaintTracker) TaintIDs(agentID string) []string {
	if t == nil {
		return []string{}
	}
	norm := NormalizeAgentID(agentID)
	t.mu.RLock()
	defer t.mu.RUnlock()
	return extractTaintIDs(t.records[norm])
}

// SessionTaintIDs returns a copy of active taint IDs recorded across the entire MCP server session.
func (t *TaintTracker) SessionTaintIDs() []string {
	if t == nil {
		return []string{}
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	return extractTaintIDs(t.sessionRecords)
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

// SessionRecords returns a copy of all session-level taint records.
func (t *TaintTracker) SessionRecords() []TaintRecord {
	if t == nil {
		return []TaintRecord{}
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	out := make([]TaintRecord, len(t.sessionRecords))
	copy(out, t.sessionRecords)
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

// IsSessionTainted reports whether any caller in this server session has recorded taint observations.
func (t *TaintTracker) IsSessionTainted() bool {
	if t == nil {
		return false
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	return len(t.sessionRecords) > 0
}

// TrackedAgentCount returns the number of distinct agent IDs currently held in the tracker.
func (t *TaintTracker) TrackedAgentCount() int {
	if t == nil {
		return 0
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	return len(t.records)
}

func extractTaintIDs(list []TaintRecord) []string {
	out := make([]string, len(list))
	for i, r := range list {
		out[i] = r.TaintID
	}
	return out
}
