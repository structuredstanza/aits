package guard

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	maxTaintRecordsPerAgent = 64
	maxTrackedAgents        = 64
	maxTrackedSessions      = 256

	// DefaultTaintTTL is the maximum age of persisted taint records retained across restarts.
	DefaultTaintTTL = 24 * time.Hour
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
type TaintTracker struct {
	mu              sync.RWMutex
	persistPath     string
	lastPersistErr  error
	records         map[string][]TaintRecord
	agentOrder      []string
	sessionRecords  []TaintRecord
	overflowRecords []TaintRecord
	evictedAgents   map[string]bool
	sessions        map[string][]TaintRecord
	sessionOrder    []string
	sessionOverflow []TaintRecord
	evictedSessions map[string]bool
}

type persistedTaintState struct {
	Records         map[string][]TaintRecord `json:"records,omitempty"`
	AgentOrder      []string                 `json:"agent_order,omitempty"`
	SessionRecords  []TaintRecord            `json:"session_records,omitempty"`
	OverflowRecords []TaintRecord            `json:"overflow_records,omitempty"`
	EvictedAgents   map[string]bool          `json:"evicted_agents,omitempty"`
	Sessions        map[string][]TaintRecord `json:"sessions,omitempty"`
	SessionOrder    []string                 `json:"session_order,omitempty"`
	SessionOverflow []TaintRecord            `json:"session_overflow,omitempty"`
	EvictedSessions map[string]bool          `json:"evicted_sessions,omitempty"`
}

// NewTaintTracker constructs an empty session taint tracker.
func NewTaintTracker() *TaintTracker {
	return &TaintTracker{
		records:         make(map[string][]TaintRecord),
		evictedAgents:   make(map[string]bool),
		sessions:        make(map[string][]TaintRecord),
		evictedSessions: make(map[string]bool),
	}
}

// NewPersistentTaintTracker constructs a TaintTracker backed by an atomic 0600 JSON file at path.
// If path is empty, it behaves identically to NewTaintTracker.
func NewPersistentTaintTracker(path string) (*TaintTracker, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return NewTaintTracker(), nil
	}
	path = ExpandHomePath(path)

	t := &TaintTracker{
		persistPath:     path,
		records:         make(map[string][]TaintRecord),
		evictedAgents:   make(map[string]bool),
		sessions:        make(map[string][]TaintRecord),
		evictedSessions: make(map[string]bool),
	}

	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return t, nil
		}
		return nil, fmt.Errorf("read taint store %s: %w", path, err)
	}

	var state persistedTaintState
	if err := json.Unmarshal(data, &state); err != nil {
		return nil, fmt.Errorf("parse taint store %s: %w", path, err)
	}

	cutoff := time.Now().UTC().Add(-DefaultTaintTTL)
	t.records, t.agentOrder = pruneBuckets(state.Records, state.AgentOrder, cutoff)
	t.sessions, t.sessionOrder = pruneBuckets(state.Sessions, state.SessionOrder, cutoff)
	t.sessionRecords = pruneRecords(state.SessionRecords, cutoff)
	t.overflowRecords = pruneRecords(state.OverflowRecords, cutoff)
	t.sessionOverflow = pruneRecords(state.SessionOverflow, cutoff)
	if len(t.overflowRecords) > 0 {
		for k, v := range state.EvictedAgents {
			if v {
				t.evictedAgents[k] = true
			}
		}
	}
	if len(t.sessionOverflow) > 0 {
		for k, v := range state.EvictedSessions {
			if v {
				t.evictedSessions[k] = true
			}
		}
	}
	return t, nil
}

func pruneRecords(list []TaintRecord, cutoff time.Time) []TaintRecord {
	if len(list) == 0 {
		return nil
	}
	out := make([]TaintRecord, 0, len(list))
	for _, r := range list {
		ts, err := time.Parse(time.RFC3339, r.Timestamp)
		if err == nil && !ts.Before(cutoff) {
			out = append(out, r)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func pruneBuckets(src map[string][]TaintRecord, order []string, cutoff time.Time) (map[string][]TaintRecord, []string) {
	dst := make(map[string][]TaintRecord, len(src))
	for k, list := range src {
		if kept := pruneRecords(list, cutoff); len(kept) > 0 {
			dst[k] = kept
		}
	}
	seen := make(map[string]struct{}, len(dst))
	keptOrder := make([]string, 0, len(dst))
	for _, k := range order {
		if _, ok := dst[k]; ok {
			if _, dup := seen[k]; !dup {
				seen[k] = struct{}{}
				keptOrder = append(keptOrder, k)
			}
		}
	}
	for k := range dst {
		if _, ok := seen[k]; !ok {
			keptOrder = append(keptOrder, k)
		}
	}
	return dst, keptOrder
}

func (t *TaintTracker) persistLocked() error {
	if t.persistPath == "" {
		return nil
	}
	state := persistedTaintState{
		Records:         t.records,
		AgentOrder:      t.agentOrder,
		SessionRecords:  t.sessionRecords,
		OverflowRecords: t.overflowRecords,
		EvictedAgents:   t.evictedAgents,
		Sessions:        t.sessions,
		SessionOrder:    t.sessionOrder,
		SessionOverflow: t.sessionOverflow,
		EvictedSessions: t.evictedSessions,
	}
	data, err := json.Marshal(state)
	if err != nil {
		return err
	}
	dir := filepath.Dir(t.persistPath)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	} else {
		dir = "."
	}
	tmp, err := os.CreateTemp(dir, ".mcp-taint.*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, t.persistPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func recordBoundedLRU(m map[string][]TaintRecord, order *[]string, overflow *[]TaintRecord, evictedSet map[string]bool, maxKeys int, key string, rec TaintRecord) {
	if _, exists := m[key]; exists {
		*order = touchLRU(*order, key)
	} else {
		for len(m) >= maxKeys && len(*order) > 0 {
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
				if evictedSet != nil {
					evictedSet[victim] = true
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

func (t *TaintTracker) recordLocked(norm string, rec TaintRecord) {
	if t.records == nil {
		t.records = make(map[string][]TaintRecord)
	}
	if t.evictedAgents == nil {
		t.evictedAgents = make(map[string]bool)
	}
	recordBoundedLRU(t.records, &t.agentOrder, &t.overflowRecords, t.evictedAgents, maxTrackedAgents, norm, rec)
	t.sessionRecords = appendCapped(t.sessionRecords, rec, maxTaintRecordsPerAgent)
}

func (t *TaintTracker) recordSessionLocked(sessionKey string, rec TaintRecord) {
	if strings.TrimSpace(sessionKey) == "" {
		return
	}
	if t.sessions == nil {
		t.sessions = make(map[string][]TaintRecord)
	}
	if t.evictedSessions == nil {
		t.evictedSessions = make(map[string]bool)
	}
	recordBoundedLRU(t.sessions, &t.sessionOrder, &t.sessionOverflow, t.evictedSessions, maxTrackedSessions, sessionKey, rec)
}

// RecordWithSession stores a taint observation for agentID and optionally binds it to sessionKey
// under a single lock, persisting once and returning any persistence error.
func (t *TaintTracker) RecordWithSession(agentID, sessionKey, container, tool, output, screenStatus string) (TaintRecord, error) {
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
		return rec, nil
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	t.recordLocked(norm, rec)
	t.recordSessionLocked(sessionKey, rec)
	err := t.persistLocked()
	t.lastPersistErr = err
	return rec, err
}

// Record stores a taint observation for agentID, evicting the oldest record if over the per-agent cap
// and evicting the least-recently-used agent if over the distinct-agent cap.
func (t *TaintTracker) Record(agentID, container, tool, output, screenStatus string) TaintRecord {
	rec, _ := t.RecordWithSession(agentID, "", container, tool, output, screenStatus)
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
	t.recordSessionLocked(sessionKey, rec)
	t.lastPersistErr = t.persistLocked()
}

// LastPersistErr returns the error from the most recent persistence attempt, if any.
func (t *TaintTracker) LastPersistErr() error {
	if t == nil {
		return nil
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.lastPersistErr
}

// SessionKeyTaintIDs returns active taint IDs bound to sessionKey (or overflow only if sessionKey was evicted).
func (t *TaintTracker) SessionKeyTaintIDs(sessionKey string) []string {
	if t == nil || strings.TrimSpace(sessionKey) == "" {
		return []string{}
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	if list, ok := t.sessions[sessionKey]; ok {
		return extractTaintIDs(list)
	}
	if t.evictedSessions[sessionKey] {
		return extractTaintIDs(t.sessionOverflow)
	}
	return []string{}
}

// SessionKeyRecords returns active taint records bound to sessionKey (or overflow only if sessionKey was evicted).
func (t *TaintTracker) SessionKeyRecords(sessionKey string) []TaintRecord {
	if t == nil || strings.TrimSpace(sessionKey) == "" {
		return []TaintRecord{}
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	list, ok := t.sessions[sessionKey]
	if !ok {
		if !t.evictedSessions[sessionKey] {
			return []TaintRecord{}
		}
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
// If agentID was evicted after a tainted eviction overflow, returns sticky overflow taint IDs.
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
	if t.evictedAgents[norm] {
		return extractTaintIDs(t.overflowRecords)
	}
	return []string{}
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

// Records returns a copy of taint records for agentID (falling back to sticky overflow records only if evicted).
func (t *TaintTracker) Records(agentID string) []TaintRecord {
	if t == nil {
		return []TaintRecord{}
	}
	norm := NormalizeAgentID(agentID)
	t.mu.RLock()
	defer t.mu.RUnlock()
	list, ok := t.records[norm]
	if !ok {
		if !t.evictedAgents[norm] {
			return []TaintRecord{}
		}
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

// IsTainted reports whether agentID has any recorded (or evicted sticky overflow) taint observations.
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
	return t.evictedAgents[norm] && len(t.overflowRecords) > 0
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
