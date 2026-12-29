package closeout

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEncryptDecryptBytes_RoundTripAndTamper(t *testing.T) {
	plain := []byte("top secret engagement evidence bundle")
	pass := []byte("correct-horse-battery-staple")

	enc, err := EncryptBytes(plain, pass)
	if err != nil {
		t.Fatalf("EncryptBytes: %v", err)
	}
	if !bytes.HasPrefix(enc, []byte("AITSENC1")) {
		t.Fatalf("missing AITSENC1 header: %q", enc[:8])
	}
	if bytes.Contains(enc, plain) {
		t.Fatalf("ciphertext contains plaintext")
	}

	dec, err := DecryptBytes(enc, pass)
	if err != nil {
		t.Fatalf("DecryptBytes: %v", err)
	}
	if !bytes.Equal(dec, plain) {
		t.Fatalf("DecryptBytes = %q, want %q", dec, plain)
	}

	if _, err := DecryptBytes(enc, []byte("wrong-pass")); err == nil {
		t.Fatal("expected error with wrong passphrase")
	}

	tampered := append([]byte(nil), enc...)
	tampered[len(tampered)-1] ^= 0xff
	if _, err := DecryptBytes(tampered, pass); err == nil {
		t.Fatal("expected error on tampered ciphertext")
	}

	if _, err := EncryptBytes(plain, nil); err == nil {
		t.Fatal("expected error for empty passphrase")
	}
}

func TestSecureRemoveFile(t *testing.T) {
	tmp := t.TempDir()
	p := filepath.Join(tmp, ".aits-history.json")
	if err := os.WriteFile(p, []byte(`{"secret":"hunter2"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := SecureRemoveFile(p); err != nil {
		t.Fatalf("SecureRemoveFile: %v", err)
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatalf("expected file removed, got err=%v", err)
	}
}

func TestArchive_PlainAndEncryptedWithAuditFilter(t *testing.T) {
	tmp := t.TempDir()
	ws := filepath.Join(tmp, "workspaces", "acme")
	sent := filepath.Join(tmp, "sentinel", "acme")
	if err := os.MkdirAll(ws, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(sent, 0o750); err != nil {
		t.Fatal(err)
	}

	notesBytes := []byte("finding: kerberoastable svc_sql\n")
	if err := os.WriteFile(filepath.Join(ws, "notes.txt"), notesBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sent, "logs.json"), []byte(`{"event_id":"e1"}`+"\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	auditPath := filepath.Join(tmp, "opsec-audit.ndjson")
	auditData := strings.Join([]string{
		`{"decision_id":"d1","container":"aits-acme","verdict":"allow"}`,
		`{"decision_id":"d2","container":"aits-other","verdict":"deny"}`,
		`{"decision_id":"d3","container":"acme","verdict":"ask"}`,
	}, "\n") + "\n"
	if err := os.WriteFile(auditPath, []byte(auditData), 0o600); err != nil {
		t.Fatal(err)
	}

	// Fake aits-trace script returning 0 (valid chain).
	fakeTrace := filepath.Join(tmp, "aits-trace")
	if err := os.WriteFile(fakeTrace, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	outBase := filepath.Join(tmp, "out", "acme.tar.gz")
	res, err := Archive(ArchiveOptions{
		Engagement: "acme",
		BaseDir:    tmp,
		OutputPath: outBase,
		Passphrase: "vault-passphrase-123",
		TraceBin:   fakeTrace,
	})
	if err != nil {
		t.Fatalf("Archive: %v", err)
	}
	if !res.Encrypted || res.ArchivePath != outBase+".enc" {
		t.Fatalf("unexpected ArchiveResult: %+v", res)
	}
	if res.Manifest.TraceVerified != "verified" {
		t.Errorf("TraceVerified = %q, want verified", res.Manifest.TraceVerified)
	}

	fi, err := os.Stat(res.ArchivePath)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("archive permissions = %o, want 0600", fi.Mode().Perm())
	}

	encBytes, err := os.ReadFile(res.ArchivePath)
	if err != nil {
		t.Fatal(err)
	}
	tarGz, err := DecryptBytes(encBytes, []byte("vault-passphrase-123"))
	if err != nil {
		t.Fatalf("DecryptBytes: %v", err)
	}

	gr, err := gzip.NewReader(bytes.NewReader(tarGz))
	if err != nil {
		t.Fatal(err)
	}
	defer gr.Close()
	tr := tar.NewReader(gr)
	files := map[string][]byte{}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		files[hdr.Name] = b
	}

	if !bytes.Equal(files["workspace/notes.txt"], notesBytes) {
		t.Errorf("workspace/notes.txt = %q", files["workspace/notes.txt"])
	}
	auditOut := string(files["opsec-audit.ndjson"])
	if !strings.Contains(auditOut, "d1") || !strings.Contains(auditOut, "d3") || strings.Contains(auditOut, "d2") {
		t.Errorf("filtered opsec-audit.ndjson unexpected: %q", auditOut)
	}

	var mf Manifest
	if err := json.Unmarshal(files["manifest.json"], &mf); err != nil {
		t.Fatalf("unmarshal manifest.json: %v", err)
	}
	sum := sha256.Sum256(notesBytes)
	wantHash := hex.EncodeToString(sum[:])
	foundNotes := false
	for _, f := range mf.Files {
		if f.Path == "workspace/notes.txt" && f.SHA256 == wantHash {
			foundNotes = true
		}
	}
	if !foundNotes {
		t.Errorf("manifest missing expected sha256 for workspace/notes.txt: %+v", mf.Files)
	}
}

func TestArchive_FailsClosedOnTamperedTraceUnlessForced(t *testing.T) {
	tmp := t.TempDir()
	sent := filepath.Join(tmp, "sentinel", "acme")
	if err := os.MkdirAll(sent, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sent, "logs.json"), []byte(`{"event_id":"e1"}`+"\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	badTrace := filepath.Join(tmp, "aits-trace")
	if err := os.WriteFile(badTrace, []byte("#!/bin/sh\necho tampered\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	if _, err := Archive(ArchiveOptions{
		Engagement: "acme",
		BaseDir:    tmp,
		OutputPath: filepath.Join(tmp, "fail.tar.gz"),
		TraceBin:   badTrace,
	}); err == nil {
		t.Fatal("expected Archive to fail closed on tampered trace")
	}

	res, err := Archive(ArchiveOptions{
		Engagement: "acme",
		BaseDir:    tmp,
		OutputPath: filepath.Join(tmp, "forced.tar.gz"),
		TraceBin:   badTrace,
		Force:      true,
	})
	if err != nil {
		t.Fatalf("Archive with Force=true failed: %v", err)
	}
	if res.Manifest.TraceVerified != "failed_forced" {
		t.Errorf("TraceVerified = %q, want failed_forced", res.Manifest.TraceVerified)
	}
}
