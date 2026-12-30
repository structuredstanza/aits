package closeout

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestEncryptDecryptBytes_RoundTripAndTamper(t *testing.T) {
	plain := []byte("top secret engagement evidence bundle")
	pass := []byte("correct-horse-battery-staple")

	enc, err := EncryptBytes(plain, pass)
	if err != nil {
		t.Fatalf("EncryptBytes: %v", err)
	}
	if !bytes.HasPrefix(enc, []byte(magicHeaderV2)) {
		t.Fatalf("missing %s header: %q", magicHeaderV2, enc[:8])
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

	// Backward compatibility: legacy AITSENC1 ciphertext still decrypts cleanly.
	salt := make([]byte, saltSize)
	_, _ = rand.Read(salt)
	k1 := deriveKeyV1(pass, salt)
	blk, err := aes.NewCipher(k1[:])
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, gcm.NonceSize())
	_, _ = rand.Read(nonce)
	v1Out := append(append(append([]byte(magicHeaderV1), salt...), nonce...), gcm.Seal(nil, nonce, plain, []byte(magicHeaderV1))...)
	decV1, err := DecryptBytes(v1Out, pass)
	if err != nil || !bytes.Equal(decV1, plain) {
		t.Fatalf("legacy AITSENC1 decrypt failed: %q err=%v", decV1, err)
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
	// Multi-chunk (>64 KiB) file wipes cleanly without size cap.
	p := filepath.Join(tmp, ".aits-history.json")
	if err := os.WriteFile(p, bytes.Repeat([]byte("S"), 150*1024), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := SecureRemoveFile(p); err != nil {
		t.Fatalf("SecureRemoveFile: %v", err)
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatalf("expected file removed, got err=%v", err)
	}

	// Symlink is unlinked without touching or wiping its target.
	target := filepath.Join(tmp, "keep.txt")
	if err := os.WriteFile(target, []byte("precious"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(tmp, "link.txt")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := SecureRemoveFile(link); err != nil {
		t.Fatalf("SecureRemoveFile symlink: %v", err)
	}
	got, err := os.ReadFile(target)
	if err != nil || string(got) != "precious" {
		t.Fatalf("symlink target was modified: %q err=%v", string(got), err)
	}
}

func TestArchive_SkipsFIFOAndRejectsTraversal(t *testing.T) {
	tmp := t.TempDir()
	for _, bad := range []string{"../evil", "a/b", `a\b`, ".."} {
		if _, err := Archive(ArchiveOptions{Engagement: bad, BaseDir: tmp}); err == nil {
			t.Errorf("expected Archive(%q) to reject traversal", bad)
		}
	}

	ws := filepath.Join(tmp, "workspaces", "fifo-eng")
	if err := os.MkdirAll(ws, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, "ok.txt"), []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	fifoPath := filepath.Join(ws, "trap.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Skipf("mkfifo unsupported: %v", err)
	}

	res, err := Archive(ArchiveOptions{
		Engagement: "fifo-eng",
		BaseDir:    tmp,
		OutputPath: filepath.Join(tmp, "out.tar.gz"),
	})
	if err != nil {
		t.Fatalf("Archive with FIFO failed: %v", err)
	}
	if len(res.Manifest.Files) != 1 || res.Manifest.Files[0].Path != "workspace/ok.txt" {
		t.Fatalf("expected only regular file archived (FIFO skipped), got %+v", res.Manifest.Files)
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

	// Verify atomic encrypted write left no temporary files in the output directory.
	entries, err := os.ReadDir(filepath.Dir(res.ArchivePath))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".aits-") {
			t.Errorf("leftover temp file in output dir: %s", e.Name())
		}
	}
}

func TestArchive_HandlesActiveShrinkingFileCleanly(t *testing.T) {
	tmp := t.TempDir()
	ws := filepath.Join(tmp, "workspaces", "active")
	if err := os.MkdirAll(ws, 0o750); err != nil {
		t.Fatal(err)
	}
	activePath := filepath.Join(ws, "active.log")
	if err := os.WriteFile(activePath, bytes.Repeat([]byte("A"), 4096), 0o600); err != nil {
		t.Fatal(err)
	}

	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		big := bytes.Repeat([]byte("A"), 4096)
		small := bytes.Repeat([]byte("B"), 128)
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
				if i%2 == 0 {
					_ = os.WriteFile(activePath, big, 0o600)
				} else {
					_ = os.WriteFile(activePath, small, 0o600)
				}
			}
		}
	}()

	var res *ArchiveResult
	var err error
	for i := 0; i < 5; i++ {
		res, err = Archive(ArchiveOptions{
			Engagement: "active",
			BaseDir:    tmp,
			OutputPath: filepath.Join(tmp, "active.tar.gz"),
		})
		if err != nil {
			break
		}
	}
	close(stop)
	<-done

	if err != nil {
		t.Fatalf("Archive failed on active mutating/shrinking file: %v", err)
	}
	f, err := os.Open(res.ArchivePath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	defer gr.Close()
	tr := tar.NewReader(gr)
	for {
		_, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("corrupt tar stream after active file mutation: %v", err)
		}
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
