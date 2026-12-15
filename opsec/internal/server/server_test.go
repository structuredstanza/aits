package server

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aits/opsec/internal/eval"
	"github.com/aits/opsec/internal/roe"
	"github.com/aits/opsec/internal/scrub"
)

type alwaysUpVPN struct{}

func (alwaysUpVPN) CheckVPN(_ []string) (string, bool, error) {
	return "tun0", true, nil
}

func TestClient_FailClosedWhenSocketUnreachable(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "nonexistent.sock")
	c := NewClient(sock, 500*time.Millisecond)

	evResp := c.Evaluate(context.Background(), eval.Request{
		Caller:  "mcp",
		Command: "nmap -sS -T2 10.10.20.14",
	})
	if evResp.Verdict != eval.VerdictDeny {
		t.Fatalf("expected fail-closed DENY on unreachable socket, got %s", evResp.Verdict)
	}
	if !strings.Contains(evResp.Reason, "fail-closed") {
		t.Fatalf("expected fail-closed reason, got %q", evResp.Reason)
	}

	scResp := c.Scrub(context.Background(), "hello")
	if !scResp.Blocked {
		t.Fatal("expected fail-closed Blocked=true on unreachable socket")
	}
}

func TestServer_UDSRoundTripAnd0600Perms(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "opsec.sock")
	mapPath := filepath.Join(dir, ".aits-opsec-map.json")

	r, err := roe.Parse([]byte(roe.Template("uds-test")))
	if err != nil {
		t.Fatal(err)
	}
	ev := eval.NewEvaluator(r, nil, nil)
	ev.VPN = alwaysUpVPN{}
	ev.Now = func() time.Time { return time.Date(2026, 12, 9, 11, 0, 0, 0, time.UTC) }

	sc, err := scrub.New(scrub.Options{RoE: r, MapPath: mapPath})
	if err != nil {
		t.Fatal(err)
	}

	srv := NewServer(sock, "0.1.0-test", ev, sc, nil)
	if err := srv.Listen(); err != nil {
		t.Fatalf("Listen failed: %v", err)
	}

	// Verify socket permissions are strictly 0600
	fi, err := os.Stat(sock)
	if err != nil {
		t.Fatalf("stat socket: %v", err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Fatalf("socket perms = %o, want 0600", perm)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Serve(ctx)
	}()

	client := NewClient(sock, 2*time.Second)

	// 1. /v1/status
	st, err := client.Status(ctx)
	if err != nil {
		t.Fatalf("Status failed: %v", err)
	}
	if !st.RoELoaded || st.Engagement != "uds-test" || st.Posture != "stealth" {
		t.Fatalf("unexpected status: %+v", st)
	}

	// 2. /v1/evaluate (out-of-scope -> DENY)
	evDeny := client.Evaluate(ctx, eval.Request{Caller: "mcp", Command: "nmap -sS 8.8.8.8"})
	if evDeny.Verdict != eval.VerdictDeny {
		t.Fatalf("expected DENY for out-of-scope IP, got %s", evDeny.Verdict)
	}

	// 3. /v1/evaluate (impacket-psexec under stealth -> ASK/DENY with MITRE)
	evLoud := client.Evaluate(ctx, eval.Request{Caller: "studio", Command: "impacket-psexec acme.local/admin@10.10.20.14"})
	if evLoud.Verdict != eval.VerdictAsk && evLoud.Verdict != eval.VerdictDeny {
		t.Fatalf("expected ASK/DENY for impacket-psexec, got %s", evLoud.Verdict)
	}
	if len(evLoud.MitreIDs) == 0 {
		t.Fatal("expected MITRE IDs in evaluate response")
	}

	// 4. /v1/scrub -> /v1/rehydrate round-trip
	scRes := client.Scrub(ctx, "Target 10.10.20.14 (dc01.acme.local) for Acme Corp token ghp_1234567890abcdef1234567890abcdef1234")
	if scRes.Blocked {
		t.Fatalf("unexpected block: %s", scRes.Reason)
	}
	if strings.Contains(scRes.Scrubbed, "10.10.20.14") || strings.Contains(scRes.Scrubbed, "dc01.acme.local") || strings.Contains(scRes.Scrubbed, "ghp_") {
		t.Fatalf("leaked sensitive data in scrubbed output: %q", scRes.Scrubbed)
	}
	rehydrated, err := client.Rehydrate(ctx, scRes.Scrubbed)
	if err != nil {
		t.Fatalf("Rehydrate failed: %v", err)
	}
	if !strings.Contains(rehydrated, "10.10.20.14") || !strings.Contains(rehydrated, "dc01.acme.local") || !strings.Contains(rehydrated, "Acme Corp") {
		t.Fatalf("rehydrate did not restore targets: %q", rehydrated)
	}
	if strings.Contains(rehydrated, "ghp_") {
		t.Fatalf("rehydrate must never restore secrets: %q", rehydrated)
	}

	// 5. /v1/kb/search
	matches, err := client.KBSearch(ctx, "psexec", 5)
	if err != nil {
		t.Fatalf("KBSearch failed: %v", err)
	}
	if len(matches) == 0 {
		t.Fatal("expected KBSearch('psexec') to return matches")
	}

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("Serve returned error: %v", err)
	}
}
