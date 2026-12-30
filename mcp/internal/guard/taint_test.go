package guard

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestComputeTaintIDDeterministic(t *testing.T) {
	id1 := ComputeTaintID("aits-acme", "exec_command", "open port 80")
	id2 := ComputeTaintID("aits-acme", "exec_command", "open port 80")
	if id1 != id2 {
		t.Fatalf("expected deterministic taint ID, got %q != %q", id1, id2)
	}
	if !strings.HasPrefix(id1, "tnt-") || len(id1) != 16 {
		t.Fatalf("expected tnt- + 12 hex chars, got %q", id1)
	}

	diffContainer := ComputeTaintID("aits-other", "exec_command", "open port 80")
	diffTool := ComputeTaintID("aits-acme", "workspace_read", "open port 80")
	diffOutput := ComputeTaintID("aits-acme", "exec_command", "open port 443")
	if id1 == diffContainer || id1 == diffTool || id1 == diffOutput {
		t.Fatalf("expected distinct taint IDs for distinct inputs: base=%s container=%s tool=%s out=%s", id1, diffContainer, diffTool, diffOutput)
	}
}

func TestTaintTrackerIsolationAndCapEviction(t *testing.T) {
	tr := NewTaintTracker()

	if tr.IsTainted("") || tr.IsTainted("agent-a") {
		t.Fatal("expected new tracker to be untainted")
	}

	// Empty and whitespace agent IDs normalize to "default".
	rDefault := tr.Record("", "aits-acme", "exec_command", "out-1", "clean")
	if rDefault.AgentID != "default" {
		t.Fatalf("expected normalized agent_id 'default', got %q", rDefault.AgentID)
	}
	if !tr.IsTainted("   ") || tr.IsTainted("agent-b") {
		t.Fatal("expected default agent tainted and agent-b clean")
	}

	// Per-agent isolation.
	rA := tr.Record("agent-a", "aits-acme", "workspace_read", "secret", "quarantined")
	if len(tr.TaintIDs("agent-a")) != 1 || tr.TaintIDs("agent-a")[0] != rA.TaintID {
		t.Fatalf("unexpected agent-a taint IDs: %v", tr.TaintIDs("agent-a"))
	}
	if len(tr.TaintIDs("default")) != 1 || tr.TaintIDs("default")[0] != rDefault.TaintID {
		t.Fatalf("unexpected default taint IDs: %v", tr.TaintIDs("default"))
	}

	// Returned slices are defensive copies.
	ids := tr.TaintIDs("agent-a")
	ids[0] = "tampered"
	if tr.TaintIDs("agent-a")[0] != rA.TaintID {
		t.Fatal("mutating returned TaintIDs slice mutated tracker state")
	}

	// Cap eviction at 64 records per agent.
	total := maxTaintRecordsPerAgent + 6
	var firstID, seventhID, lastID string
	for i := 0; i < total; i++ {
		rec := tr.Record("cap-agent", "aits-acme", "exec_command", fmt.Sprintf("output-%d", i), "clean")
		switch i {
		case 0:
			firstID = rec.TaintID
		case 6:
			seventhID = rec.TaintID
		case total - 1:
			lastID = rec.TaintID
		}
	}

	gotIDs := tr.TaintIDs("cap-agent")
	if len(gotIDs) != maxTaintRecordsPerAgent {
		t.Fatalf("expected %d retained records, got %d", maxTaintRecordsPerAgent, len(gotIDs))
	}
	if gotIDs[0] != seventhID || gotIDs[len(gotIDs)-1] != lastID {
		t.Fatalf("expected oldest 6 records evicted (first=%s, got[0]=%s want=%s, last=%s)", firstID, gotIDs[0], seventhID, gotIDs[len(gotIDs)-1])
	}
	for _, id := range gotIDs {
		if id == firstID {
			t.Fatalf("evicted oldest taint ID %s still present", firstID)
		}
	}
}

func TestTaintTrackerAgentCapEvictionAndSessionTaint(t *testing.T) {
	tr := NewTaintTracker()
	if tr.IsSessionTainted() || len(tr.SessionTaintIDs()) != 0 {
		t.Fatal("expected new tracker session to be untainted")
	}

	totalAgents := maxTrackedAgents + 8
	var firstAgentID, firstTaintID, lastTaintID string
	for i := 0; i < totalAgents; i++ {
		aid := fmt.Sprintf("agent-%03d", i)
		rec := tr.Record(aid, "aits-acme", "exec_command", fmt.Sprintf("out-%d", i), "clean")
		if i == 0 {
			firstAgentID = aid
			firstTaintID = rec.TaintID
		}
		lastTaintID = rec.TaintID
	}

	if got := tr.TrackedAgentCount(); got != maxTrackedAgents {
		t.Fatalf("expected tracked agent map capped at %d, got %d", maxTrackedAgents, got)
	}
	// Evicted tainted agent retains overflow taint, while a brand-new unseen agent stays clean.
	if !tr.IsTainted(firstAgentID) {
		t.Fatalf("C9: expected evicted tainted agent %s to remain tainted via overflow bucket", firstAgentID)
	}
	var sawFirst bool
	for _, id := range tr.TaintIDs(firstAgentID) {
		if id == firstTaintID {
			sawFirst = true
			break
		}
	}
	if !sawFirst {
		t.Fatalf("C9: expected overflow taint IDs for %s to include %s, got %v", firstAgentID, firstTaintID, tr.TaintIDs(firstAgentID))
	}
	if tr.IsTainted("brand-new-eviction-probe") || len(tr.TaintIDs("brand-new-eviction-probe")) != 0 || len(tr.Records("brand-new-eviction-probe")) != 0 {
		t.Fatal("expected unknown non-evicted agent to remain clean even after eviction overflow")
	}
	if !tr.IsSessionTainted() {
		t.Fatal("expected session taint to remain set even after per-agent eviction")
	}
	sessionIDs := tr.SessionTaintIDs()
	if len(sessionIDs) != maxTaintRecordsPerAgent {
		t.Fatalf("expected %d session taint IDs, got %d", maxTaintRecordsPerAgent, len(sessionIDs))
	}
	if sessionIDs[len(sessionIDs)-1] != lastTaintID {
		t.Fatalf("expected newest session taint ID %s, got %s", lastTaintID, sessionIDs[len(sessionIDs)-1])
	}
}

func TestTaintTrackerSessionKeyIsolationAndOverflow(t *testing.T) {
	tr := NewTaintTracker()
	r1 := tr.Record("agent-a", "aits-acme", "exec_command", "out-a", "clean")
	tr.RecordSession("http-sess:room-1", r1)

	if got := tr.SessionKeyTaintIDs("http-sess:room-1"); len(got) != 1 || got[0] != r1.TaintID {
		t.Fatalf("expected room-1 session taint %s, got %v", r1.TaintID, got)
	}
	if got := tr.SessionKeyTaintIDs("http-sess:room-2"); len(got) != 0 {
		t.Fatalf("expected room-2 session clean, got %v", got)
	}

	// Overflowing session buckets (past maxTrackedSessions=256) preserves evicted taint IDs
	// without leaking overflow taint to brand-new clean sessions.
	for i := 0; i < maxTrackedSessions+2; i++ {
		rec := TaintRecord{TaintID: fmt.Sprintf("tnt-%012d", i)}
		tr.RecordSession(fmt.Sprintf("http-sess:overflow-%d", i), rec)
	}
	if got := tr.SessionKeyTaintIDs("http-sess:room-1"); len(got) == 0 {
		t.Fatal("expected evicted session key to retain overflow taint")
	}
	if got := tr.SessionKeyTaintIDs("http-sess:never-seen"); len(got) != 0 {
		t.Fatalf("expected non-evicted unseen session key to stay clean, got %v", got)
	}
}

func TestTaintTracker257SessionIsolationAndPersistence(t *testing.T) {
	dir := t.TempDir()
	storePath := filepath.Join(dir, "taint-257.json")
	tr, err := NewPersistentTaintTracker(storePath)
	if err != nil {
		t.Fatalf("NewPersistentTaintTracker: %v", err)
	}

	// Record 257 distinct sessions via RecordWithSession so session-0 is evicted.
	for i := 0; i < 257; i++ {
		sess := fmt.Sprintf("http-sess:s-%03d", i)
		agent := fmt.Sprintf("agent-%03d", i)
		if _, err := tr.RecordWithSession(agent, sess, "aits-acme", "exec_command", fmt.Sprintf("out-%d", i), "clean"); err != nil {
			t.Fatalf("RecordWithSession(%d): %v", i, err)
		}
	}

	// Evicted session-0 retains overflow taint.
	if got := tr.SessionKeyTaintIDs("http-sess:s-000"); len(got) == 0 {
		t.Fatal("expected evicted session s-000 to retain overflow taint")
	}
	// Active sessions #66..#256 keep only their own 1 taint ID (not overflow).
	for _, idx := range []int{66, 150, 256} {
		sess := fmt.Sprintf("http-sess:s-%03d", idx)
		if got := tr.SessionKeyTaintIDs(sess); len(got) != 1 {
			t.Fatalf("expected session %s to have exactly 1 own taint ID, got %d (%v)", sess, len(got), got)
		}
	}
	// Brand-new clean session #258 must NOT inherit evicted overflow taint.
	if got := tr.SessionKeyTaintIDs("http-sess:s-258"); len(got) != 0 {
		t.Fatalf("expected brand-new clean session s-258 to have 0 taint IDs, got %v", got)
	}
	if recs := tr.SessionKeyRecords("http-sess:s-258"); len(recs) != 0 {
		t.Fatalf("expected brand-new clean session s-258 to have 0 records, got %v", recs)
	}

	// Reload from disk and verify evicted vs clean isolation survives persistence.
	reloaded, err := NewPersistentTaintTracker(storePath)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if got := reloaded.SessionKeyTaintIDs("http-sess:s-000"); len(got) == 0 {
		t.Fatal("expected evicted session s-000 to retain overflow taint after reload")
	}
	if got := reloaded.SessionKeyTaintIDs("http-sess:s-258"); len(got) != 0 {
		t.Fatalf("expected brand-new clean session s-258 to stay clean after reload, got %v", got)
	}
	if got := reloaded.TaintIDs("agent-000"); len(got) == 0 {
		t.Fatal("expected evicted agent-000 to retain overflow taint after reload")
	}
	if got := reloaded.TaintIDs("brand-new-clean-agent"); len(got) != 0 {
		t.Fatalf("expected brand-new clean agent to stay clean after reload, got %v", got)
	}
}

func TestTaintTrackerPersistErrorAndRaceConcurrency(t *testing.T) {
	// Creating a regular file where the store parent dir should be forces RecordWithSession persist failure.
	dir := t.TempDir()
	blocker := filepath.Join(dir, "not-a-dir")
	tr, err := NewPersistentTaintTracker(filepath.Join(blocker, "taint.json"))
	if err != nil {
		t.Fatalf("NewPersistentTaintTracker: %v", err)
	}
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatalf("write blocker: %v", err)
	}
	if _, err := tr.RecordWithSession("agent-a", "http-sess:a", "aits-acme", "exec_command", "out", "clean"); err == nil {
		t.Fatal("expected persistence error from RecordWithSession when parent is a file")
	}
	if tr.LastPersistErr() == nil {
		t.Fatal("expected LastPersistErr() to report persistence error")
	}

	// Concurrent Record / RecordWithSession / reader stress test under -race.
	racePath := filepath.Join(dir, "race-taint.json")
	raceTr, err := NewPersistentTaintTracker(racePath)
	if err != nil {
		t.Fatalf("NewPersistentTaintTracker race: %v", err)
	}
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(gid int) {
			defer wg.Done()
			for i := 0; i < 25; i++ {
				agent := fmt.Sprintf("agent-%d-%d", gid, i%10)
				sess := fmt.Sprintf("http-sess:%d-%d", gid, i%10)
				if i%2 == 0 {
					_, _ = raceTr.RecordWithSession(agent, sess, "aits-acme", "exec_command", fmt.Sprintf("out-%d-%d", gid, i), "clean")
				} else {
					raceTr.Record(agent, "aits-acme", "workspace_read", fmt.Sprintf("read-%d-%d", gid, i), "clean")
				}
				_ = raceTr.TaintIDs(agent)
				_ = raceTr.Records(agent)
				_ = raceTr.IsTainted(agent)
				_ = raceTr.SessionKeyTaintIDs(sess)
				_ = raceTr.SessionKeyRecords(sess)
				_ = raceTr.SessionTaintIDs()
				_ = raceTr.LastPersistErr()
			}
		}(g)
	}
	wg.Wait()
	if raceTr.LastPersistErr() != nil {
		t.Fatalf("unexpected persist error during concurrent stress: %v", raceTr.LastPersistErr())
	}
}

func TestPersistentTaintTrackerRoundTripTTLAndFailClosed(t *testing.T) {
	dir := t.TempDir()
	storePath := filepath.Join(dir, "nested", "mcp-taint.json")

	// Empty path behaves identically to in-memory tracker.
	memTr, err := NewPersistentTaintTracker("")
	if err != nil {
		t.Fatalf("empty path failed: %v", err)
	}
	memTr.Record("agent-mem", "aits-acme", "exec_command", "out", "clean")

	// Non-existent file starts clean and creates 0600 store on first Record/RecordSession.
	tr, err := NewPersistentTaintTracker(storePath)
	if err != nil {
		t.Fatalf("NewPersistentTaintTracker(non-existent) failed: %v", err)
	}
	recA := tr.Record("agent-a", "aits-acme", "exec_command", "nmap-out", "clean")
	tr.RecordSession("http-sess:aits-sess-1234", recA)

	info, err := os.Stat(storePath)
	if err != nil {
		t.Fatalf("expected persisted file at %s: %v", storePath, err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Fatalf("expected file mode 0600, got %o", mode)
	}

	// Reload in a new TaintTracker instance.
	reloaded, err := NewPersistentTaintTracker(storePath)
	if err != nil {
		t.Fatalf("reload failed: %v", err)
	}
	if !reloaded.IsTainted("agent-a") || !reloaded.IsSessionTainted() {
		t.Fatal("expected agent and session taint to survive reload")
	}
	if ids := reloaded.TaintIDs("agent-a"); len(ids) != 1 || ids[0] != recA.TaintID {
		t.Fatalf("unexpected reloaded agent taint IDs: %v", ids)
	}
	if sids := reloaded.SessionKeyTaintIDs("http-sess:aits-sess-1234"); len(sids) != 1 || sids[0] != recA.TaintID {
		t.Fatalf("unexpected reloaded session-key taint IDs: %v", sids)
	}

	// Inject an expired (>24h) record + bucket alongside fresh records and verify TTL pruning.
	raw, err := os.ReadFile(storePath)
	if err != nil {
		t.Fatalf("read store failed: %v", err)
	}
	var state persistedTaintState
	if err := json.Unmarshal(raw, &state); err != nil {
		t.Fatalf("unmarshal store failed: %v", err)
	}
	expiredRec := TaintRecord{
		TaintID:      "tnt-000000000old",
		AgentID:      "agent-expired",
		Container:    "aits-acme",
		Tool:         "exec_command",
		ScreenStatus: "clean",
		Timestamp:    time.Now().UTC().Add(-(DefaultTaintTTL + time.Hour)).Format(time.RFC3339),
	}
	state.Records["agent-expired"] = []TaintRecord{expiredRec}
	state.AgentOrder = append(state.AgentOrder, "agent-expired")
	state.Sessions["http-sess:expired"] = []TaintRecord{expiredRec}
	state.SessionOrder = append(state.SessionOrder, "http-sess:expired")
	state.SessionRecords = append(state.SessionRecords, expiredRec)

	updatedRaw, err := json.Marshal(state)
	if err != nil {
		t.Fatalf("marshal updated state failed: %v", err)
	}
	if err := os.WriteFile(storePath, updatedRaw, 0o600); err != nil {
		t.Fatalf("write updated store failed: %v", err)
	}

	pruned, err := NewPersistentTaintTracker(storePath)
	if err != nil {
		t.Fatalf("reload after TTL injection failed: %v", err)
	}
	if pruned.IsTainted("agent-expired") {
		t.Fatal("expected expired agent taint to be pruned on reload")
	}
	if got := pruned.SessionKeyTaintIDs("http-sess:expired"); len(got) != 0 {
		t.Fatalf("expected expired HTTP session bucket to be pruned, got %v", got)
	}
	if !pruned.IsTainted("agent-a") || len(pruned.SessionKeyTaintIDs("http-sess:aits-sess-1234")) != 1 {
		t.Fatal("expected fresh records to remain active after pruning")
	}
	if pruned.TrackedAgentCount() != 1 {
		t.Fatalf("expected empty expired agent bucket dropped, got count %d", pruned.TrackedAgentCount())
	}

	// Corrupt JSON must fail closed.
	corruptPath := filepath.Join(dir, "corrupt.json")
	if err := os.WriteFile(corruptPath, []byte("{not-json"), 0o600); err != nil {
		t.Fatalf("write corrupt file failed: %v", err)
	}
	if _, err := NewPersistentTaintTracker(corruptPath); err == nil {
		t.Fatal("expected error loading corrupt taint store (fail closed)")
	}
}
