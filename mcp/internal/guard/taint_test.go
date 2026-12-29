package guard

import (
	"fmt"
	"strings"
	"testing"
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
	var firstAgentID, lastTaintID string
	for i := 0; i < totalAgents; i++ {
		aid := fmt.Sprintf("agent-%03d", i)
		rec := tr.Record(aid, "aits-acme", "exec_command", fmt.Sprintf("out-%d", i), "clean")
		if i == 0 {
			firstAgentID = aid
		}
		lastTaintID = rec.TaintID
	}

	if got := tr.TrackedAgentCount(); got != maxTrackedAgents {
		t.Fatalf("expected tracked agent map capped at %d, got %d", maxTrackedAgents, got)
	}
	if tr.IsTainted(firstAgentID) {
		t.Fatalf("expected oldest agent %s to be evicted from per-agent map", firstAgentID)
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
