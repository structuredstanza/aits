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
	mu              sync.RWMutex
	records         map[string][]TaintRecord
	agentOrder      []string
	sessionRecords  []TaintRecord
	overflowRecords []TaintRecord
	sessions        map[string][]TaintRecord
	sessionOrder    []string
	sessionOverflow []TaintRecord
}

// NewTaintTracker constructs an empty session taint tracker.
func NewTaintTracker() *TaintTracker {
	return &TaintTracker{
		records:  make(map[string][]TaintRecord),
		sessions: make(map[string][]TaintRecord),
	}
}

func recordBoundedLRU(m map[string][]TaintRecord, order *[]string, overflow *[]TaintRecord, key string, rec TaintRecord) {
	if _, exists := m[key]; exists {
		*order = touchLRU(*order, key)
	} else {
		for len(m) >= maxTrackedAgents && len(*order) > 0 {
			evictIdx := 0
			for i, candidate := range *order {
				if len(m[candidate]) == 0 {
					evictIdx = i
					break
				}
			}
			victim := (*order)[evictIdx]
			*order = append((*order)[:evictIdx], (*order)[evictIdx+1:]...)
			if evicted := m[victim]; len(evicted) > 0 {
				for _, er := range evicted {
					*overflow = appendCapped(*overflow, er, maxTaintRecordsPerAgent)
				}
			}
			delete(m, victim)
		}
		*order = append(*order, key)
	}
	m[key] = appendCapped(m[key], rec, maxTaintRecordsPerAgent)
}

func touchLRU(order []string, key string) []string {
	for i, id := range order {
		if id == key {
			copy(order[i:], order[i+1:])
			order[len(order)-1] = key
			return order
		}
	}
	return append(order, key)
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

	recordBoundedLRU(t.records, &t.agentOrder, &t.overflowRecords, norm, rec)
	t.sessionRecords = appendCapped(t.sessionRecords, rec, maxTaintRecordsPerAgent)
	return rec
}

// RecordSession binds rec to an HTTP client/session scope so agent_id rotation within the
// same HTTP session cannot shed accrued taint while distinct HTTP sessions stay isolated.
func (t *TaintTracker) RecordSession(sessionKey string, rec TaintRecord) {
	if t == nil || strings.TrimSpace(sessionKey) == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.sessions == nil {
		t.sessions = make(map[string][]TaintRecord)
	}
	recordBoundedLRU(t.sessions, &t.sessionOrder, &t.sessionOverflow, sessionKey, rec)
}

// SessionKeyTaintIDs returns active taint IDs bound to sessionKey (or overflow if evicted).
func (t *TaintTracker) SessionKeyTaintIDs(sessionKey string) []string {
	if t == nil || strings.TrimSpace(sessionKey) == "" {
		return []string{}
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	if list, ok := t.sessions[sessionKey]; ok {
		return extractTaintIDs(list)
	}
	return extractTaintIDs(t.sessionOverflow)
}

// SessionKeyRecords returns active taint records bound to sessionKey (or overflow if evicted).
func (t *TaintTracker) SessionKeyRecords(sessionKey string) []TaintRecord {
	if t == nil || strings.TrimSpace(sessionKey) == "" {
		return []TaintRecord{}
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	list, ok := t.sessions[sessionKey]
	if !ok {
		list = t.sessionOverflow
	}
	out := make([]TaintRecord, len(list))
	copy(out, list)
	return out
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
// If agentID was evicted or is unknown after a tainted eviction overflow, returns sticky overflow taint IDs.
func (t *TaintTracker) TaintIDs(agentID string) []string {
	if t == nil {
		return []string{}
	}
	norm := NormalizeAgentID(agentID)
	t.mu.RLock()
	defer t.mu.RUnlock()
	if list, ok := t.records[norm]; ok {
		return extractTaintIDs(list)
	}
	return extractTaintIDs(t.overflowRecords)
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

// Records returns a copy of taint records for agentID (falling back to sticky overflow records if evicted/unknown).
func (t *TaintTracker) Records(agentID string) []TaintRecord {
	if t == nil {
		return []TaintRecord{}
	}
	norm := NormalizeAgentID(agentID)
	t.mu.RLock()
	defer t.mu.RUnlock()
	list, ok := t.records[norm]
	if !ok {
		list = t.overflowRecords
	}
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

// IsTainted reports whether agentID has any recorded (or sticky overflow) taint observations.
func (t *TaintTracker) IsTainted(agentID string) bool {
	if t == nil {
		return false
	}
	norm := NormalizeAgentID(agentID)
	t.mu.RLock()
	defer t.mu.RUnlock()
	if list, ok := t.records[norm]; ok {
		return len(list) > 0
	}
	return len(t.overflowRecords) > 0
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
