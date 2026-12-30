package sync

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/aits/workstation/internal/history"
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

	// Operator A writes local history (including Host.Tags, Pivots, NextPivotID, and legacy C-/H- IDs) and pushes.
	histA := filepath.Join(opA, "workspaces", "acme", ".aits-history.json")
	if err := os.MkdirAll(filepath.Dir(histA), 0o750); err != nil {
		t.Fatal(err)
	}
	dataA := `{
  "version": 1,
  "next_cred_id": 2,
  "next_host_id": 2,
  "next_pivot_id": 2,
  "creds": [{"id":"C-1","username":"alice","password":"PassA","domain":"ACME"}],
  "hosts": [{"id":"H-1","ip":"10.10.0.1","hostname":"dc01","tags":["88/tcp:kerberos","389/tcp:ldap"]}],
  "pivots": [{"id":"p1","name":"dmz-socks","kind":"socks5","listen_addr":"127.0.0.1:1080","target_cidr":"10.10.0.0/24"}]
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

	// Operator B initializes with shared key and colliding local IDs + overlapping host tags + another pivot.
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
	dataB := `{
  "version": 1,
  "next_cred_id": 2,
  "next_host_id": 2,
  "next_pivot_id": 2,
  "creds": [{"id":"C-1","username":"bob","password":"PassB","domain":"ACME"}],
  "hosts": [
    {"id":"H-1","ip":"10.10.0.2","hostname":"web01","tags":["443/tcp:https"]},
    {"id":"h2","ip":"10.10.0.1","tags":["445/tcp:smb"]}
  ],
  "pivots": [{"id":"p1","name":"ligolo-int","kind":"ligolo","interface":"ligolo0"}]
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
	if !pullRes.Pulled || pullRes.AddedHosts != 0 || pullRes.AddedCreds != 1 || pullRes.AddedPivots != 1 ||
		pullRes.TotalHosts != 2 || pullRes.TotalCreds != 2 || pullRes.TotalPivots != 2 {
		t.Fatalf("unexpected PullResult: %+v", pullRes)
	}

	mergedRaw, err := os.ReadFile(histB)
	if err != nil {
		t.Fatal(err)
	}
	var merged history.StoreData
	if err := json.Unmarshal(mergedRaw, &merged); err != nil {
		t.Fatal(err)
	}
	if len(merged.Hosts) != 2 || len(merged.Creds) != 2 || len(merged.Pivots) != 2 {
		t.Fatalf("expected 2 hosts, 2 creds, 2 pivots, got %+v", merged)
	}
	if merged.Creds[0].ID == merged.Creds[1].ID || merged.Hosts[0].ID == merged.Hosts[1].ID || merged.Pivots[0].ID == merged.Pivots[1].ID {
		t.Fatalf("ID collision after merge: %+v", merged)
	}
	// Newly allocated colliding IDs use history lowercase convention (c<N>, p<N>).
	if !strings.HasPrefix(merged.Creds[1].ID, "c") {
		t.Errorf("expected lowercase c<N> cred ID on collision, got %q", merged.Creds[1].ID)
	}
	if !strings.HasPrefix(merged.Pivots[1].ID, "p") {
		t.Errorf("expected lowercase p<N> pivot ID on collision, got %q", merged.Pivots[1].ID)
	}
	if merged.NextPivotID < 3 {
		t.Errorf("expected NextPivotID >= 3, got %d", merged.NextPivotID)
	}
	// Verify Host.Tags merged on matching IP 10.10.0.1 and preserved on 10.10.0.2.
	wantDC01Tags := []string{"445/tcp:smb", "88/tcp:kerberos", "389/tcp:ldap"}
	if !reflect.DeepEqual(merged.Hosts[1].Tags, wantDC01Tags) || merged.Hosts[1].Hostname != "dc01" {
		t.Errorf("dc01 merge lost tags/hostname: %+v", merged.Hosts[1])
	}
	if !reflect.DeepEqual(merged.Hosts[0].Tags, []string{"443/tcp:https"}) {
		t.Errorf("web01 tags lost: %+v", merged.Hosts[0])
	}
	// Verify lockfile was created via history.Store flock.
	if _, err := os.Stat(histB + ".lock"); err != nil {
		t.Errorf("expected history lockfile %s.lock: %v", histB, err)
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
	if pullAgain.AddedHosts != 0 || pullAgain.AddedCreds != 0 || pullAgain.AddedPivots != 0 {
		t.Fatalf("expected idempotent pull, got %+v", pullAgain)
	}
}

func TestSync_TwoOperatorDivergenceConverges(t *testing.T) {
	tmp := t.TempDir()
	bareRemote := filepath.Join(tmp, "remote.git")
	if _, err := runGit(tmp, "init", "--bare", bareRemote); err != nil {
		t.Fatalf("git init --bare: %v", err)
	}

	opA := filepath.Join(tmp, "opA")
	opB := filepath.Join(tmp, "opB")

	initA, err := Init(Options{Engagement: "corp", BaseDir: opA, Remote: bareRemote})
	if err != nil {
		t.Fatalf("Init opA: %v", err)
	}
	if _, err := Init(Options{Engagement: "corp", BaseDir: opB, Remote: bareRemote, KeyFile: initA.KeyFile}); err != nil {
		t.Fatalf("Init opB: %v", err)
	}

	storeA := history.NewStore(filepath.Join(opA, "workspaces", "corp", ".aits-history.json"))
	storeB := history.NewStore(filepath.Join(opB, "workspaces", "corp", ".aits-history.json"))

	// Seed common ancestor commit on remote via Op A, pulled by Op B.
	if _, err := storeA.AddHost(history.Host{IP: "10.0.0.1", Hostname: "dc01", Tags: []string{"88/tcp:kerberos"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := Push(Options{Engagement: "corp", BaseDir: opA}); err != nil {
		t.Fatalf("initial Push opA: %v", err)
	}
	if _, err := Pull(Options{Engagement: "corp", BaseDir: opB, KeyFile: initA.KeyFile}); err != nil {
		t.Fatalf("initial Pull opB: %v", err)
	}

	// Both operators independently add distinct hosts, creds, and pivots.
	if _, err := storeA.AddHost(history.Host{IP: "10.0.0.2", Hostname: "sql01", Tags: []string{"1433/tcp:mssql"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := storeA.AddCred(history.Credential{Username: "svc_sql", Password: "SqlPass!", Domain: "CORP"}); err != nil {
		t.Fatal(err)
	}
	if _, err := storeA.AddPivot(history.Pivot{Name: "socks-a", Kind: "socks5", ListenAddr: "127.0.0.1:1080"}); err != nil {
		t.Fatal(err)
	}
	// Op A pushes first (remote advances).
	if _, err := Push(Options{Engagement: "corp", BaseDir: opA}); err != nil {
		t.Fatalf("second Push opA: %v", err)
	}

	// Op B edits locally and attempts Push -> commits locally in Op B's sync repo, then fails non-ff push!
	if _, err := storeB.AddHost(history.Host{IP: "10.0.0.3", Hostname: "web01", Tags: []string{"443/tcp:https"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := storeB.AddCred(history.Credential{Username: "webadmin", Password: "WebPass!", Domain: "CORP"}); err != nil {
		t.Fatal(err)
	}
	if _, err := storeB.AddPivot(history.Pivot{Name: "ligolo-b", Kind: "ligolo", Interface: "ligolo0"}); err != nil {
		t.Fatal(err)
	}
	if _, err := Push(Options{Engagement: "corp", BaseDir: opB, KeyFile: initA.KeyFile}); err == nil {
		t.Fatalf("expected non-fast-forward Push error for diverged opB")
	}

	// Op B runs Pull -> must resolve divergence automatically without deadlock.
	pullB, err := Pull(Options{Engagement: "corp", BaseDir: opB, KeyFile: initA.KeyFile})
	if err != nil {
		t.Fatalf("Pull diverged opB failed: %v", err)
	}
	if pullB.TotalHosts != 3 || pullB.TotalCreds != 2 || pullB.TotalPivots != 2 {
		t.Fatalf("unexpected diverged PullResult for opB: %+v", pullB)
	}

	// Op B Push must now fast-forward cleanly!
	pushB, err := Push(Options{Engagement: "corp", BaseDir: opB, KeyFile: initA.KeyFile})
	if err != nil || !pushB.Pushed {
		t.Fatalf("Push after diverged Pull failed: res=%+v err=%v", pushB, err)
	}

	// Op A Pull converges to the exact same union of 3 hosts, 2 creds, 2 pivots.
	pullA, err := Pull(Options{Engagement: "corp", BaseDir: opA})
	if err != nil {
		t.Fatalf("final Pull opA failed: %v", err)
	}
	if pullA.TotalHosts != 3 || pullA.TotalCreds != 2 || pullA.TotalPivots != 2 {
		t.Fatalf("expected opA to converge to 3h/2c/2p, got %+v", pullA)
	}
}

func TestSync_RejectsTraversalAndRemoteOptionInjection(t *testing.T) {
	tmp := t.TempDir()
	for _, bad := range []string{"../evil", "a/b", `a\b`, "..", "."} {
		if _, err := Init(Options{Engagement: bad, BaseDir: tmp}); err == nil {
			t.Errorf("expected Init(%q) to fail", bad)
		}
	}

	// Updating remote with a value starting with '-' must not be parsed as a git option flag.
	res, err := Init(Options{Engagement: "opt-test", BaseDir: tmp, Remote: "--upload-pack=evil"})
	if err != nil {
		t.Fatalf("Init with dash-prefixed remote should treat as literal URL via --, got err: %v", err)
	}
	if res.Remote != "--upload-pack=evil" {
		t.Errorf("remote = %q, want literal --upload-pack=evil", res.Remote)
	}
}

func TestSync_InitForcesMainBranch(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("GIT_CONFIG_PARAMETERS", "'init.defaultBranch=master'")

	res, err := Init(Options{
		Engagement: "branch-test",
		BaseDir:    tmp,
	})
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	headRef, err := runGit(res.RepoDir, "symbolic-ref", "HEAD")
	if err != nil {
		t.Fatalf("git symbolic-ref HEAD: %v", err)
	}
	if strings.TrimSpace(headRef) != "refs/heads/main" {
		t.Errorf("HEAD symbolic-ref = %q, want refs/heads/main", strings.TrimSpace(headRef))
	}
}
