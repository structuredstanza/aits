package sync

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSync_InitPushPullAndUnionMerge(t *testing.T) {
	tmp := t.TempDir()
	bareRemote := filepath.Join(tmp, "remote.git")
	if _, err := runGit(tmp, "init", "--bare", bareRemote); err != nil {
		t.Fatalf("git init --bare: %v", err)
	}

	opA := filepath.Join(tmp, "opA")
	opB := filepath.Join(tmp, "opB")

	initA, err := Init(Options{
		Engagement: "acme",
		BaseDir:    opA,
		Remote:     bareRemote,
	})
	if err != nil {
		t.Fatalf("Init opA: %v", err)
	}
	fi, err := os.Stat(initA.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("key permissions = %o, want 0600", fi.Mode().Perm())
	}

	// Verify .gitignore ignores plaintext JSON.
	ignoreBytes, err := os.ReadFile(filepath.Join(initA.RepoDir, ".gitignore"))
	if err != nil || !strings.Contains(string(ignoreBytes), "*.json") {
		t.Fatalf("expected *.json in .gitignore, got %q (%v)", string(ignoreBytes), err)
	}

	// Operator A writes local history and pushes.
	histA := filepath.Join(opA, "workspaces", "acme", ".aits-history.json")
	if err := os.MkdirAll(filepath.Dir(histA), 0o750); err != nil {
		t.Fatal(err)
	}
	dataA := `{
  "version": 1,
  "next_cred_id": 2,
  "next_host_id": 2,
  "creds": [{"id":"C-1","username":"alice","password":"PassA","domain":"ACME"}],
  "hosts": [{"id":"H-1","ip":"10.10.0.1","hostname":"dc01"}]
}`
	if err := os.WriteFile(histA, []byte(dataA), 0o600); err != nil {
		t.Fatal(err)
	}

	pushRes, err := Push(Options{Engagement: "acme", BaseDir: opA})
	if err != nil {
		t.Fatalf("Push opA: %v", err)
	}
	if !pushRes.Committed || !pushRes.Pushed {
		t.Fatalf("expected committed & pushed, got %+v", pushRes)
	}

	// Ensure no plaintext JSON or secret exists in sync repo.
	encBytes, err := os.ReadFile(pushRes.EncryptedPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encBytes), "PassA") || strings.Contains(string(encBytes), "10.10.0.1") {
		t.Fatal("history.enc contains plaintext secret or IP!")
	}
	if entries, _ := os.ReadDir(initA.RepoDir); len(entries) > 0 {
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ".json") {
				t.Fatalf("plaintext json file %s found in sync repo", e.Name())
			}
		}
	}

	// Operator B initializes with shared key and local non-overlapping + overlapping entries.
	initB, err := Init(Options{
		Engagement: "acme",
		BaseDir:    opB,
		Remote:     bareRemote,
		KeyFile:    initA.KeyFile,
	})
	if err != nil {
		t.Fatalf("Init opB: %v", err)
	}
	if !initB.KeyExists {
		t.Errorf("expected KeyExists=true when reusing key")
	}
	histB := filepath.Join(opB, "workspaces", "acme", ".aits-history.json")
	if err := os.MkdirAll(filepath.Dir(histB), 0o750); err != nil {
		t.Fatal(err)
	}
	// Operator B also has C-1/H-1 locally with DIFFERENT values, plus same IP 10.10.0.1? Let's test both!
	dataB := `{
  "version": 1,
  "next_cred_id": 2,
  "next_host_id": 2,
  "creds": [{"id":"C-1","username":"bob","password":"PassB","domain":"ACME"}],
  "hosts": [{"id":"H-1","ip":"10.10.0.2","hostname":"web01"}]
}`
	if err := os.WriteFile(histB, []byte(dataB), 0o600); err != nil {
		t.Fatal(err)
	}

	pullRes, err := Pull(Options{
		Engagement: "acme",
		BaseDir:    opB,
		KeyFile:    initA.KeyFile,
	})
	if err != nil {
		t.Fatalf("Pull opB: %v", err)
	}
	if !pullRes.Pulled || pullRes.AddedHosts != 1 || pullRes.AddedCreds != 1 || pullRes.TotalHosts != 2 || pullRes.TotalCreds != 2 {
		t.Fatalf("unexpected PullResult: %+v", pullRes)
	}

	mergedRaw, err := os.ReadFile(histB)
	if err != nil {
		t.Fatal(err)
	}
	var merged historyStore
	if err := json.Unmarshal(mergedRaw, &merged); err != nil {
		t.Fatal(err)
	}
	if len(merged.Hosts) != 2 || len(merged.Creds) != 2 {
		t.Fatalf("expected 2 hosts and 2 creds, got %+v", merged)
	}
	if merged.Creds[0].ID == merged.Creds[1].ID || merged.Hosts[0].ID == merged.Hosts[1].ID {
		t.Fatalf("ID collision after merge: %+v", merged)
	}

	// Pulling again must be idempotent (0 added).
	pullAgain, err := Pull(Options{
		Engagement: "acme",
		BaseDir:    opB,
		KeyFile:    initA.KeyFile,
	})
	if err != nil {
		t.Fatalf("second Pull: %v", err)
	}
	if pullAgain.AddedHosts != 0 || pullAgain.AddedCreds != 0 {
		t.Fatalf("expected idempotent pull, got %+v", pullAgain)
	}
}
