package main

import (
	"errors"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestResolveOpsecSocket(t *testing.T) {
	t.Run("explicit path", func(t *testing.T) {
		sock, auto := resolveOpsecSocket(" /tmp/custom-opsec.sock ", false, t.TempDir())
		if sock != "/tmp/custom-opsec.sock" || auto {
			t.Fatalf("got (%q, %v), want (%q, false)", sock, auto, "/tmp/custom-opsec.sock")
		}
	})

	t.Run("no-opsec disables explicit and live socket", func(t *testing.T) {
		home := t.TempDir()
		aitsDir := filepath.Join(home, ".aits")
		if err := os.MkdirAll(aitsDir, 0o700); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		cand := filepath.Join(aitsDir, "opsec.sock")
		ln, err := net.Listen("unix", cand)
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer ln.Close()

		sock, auto := resolveOpsecSocket("/tmp/explicit.sock", true, home)
		if sock != "" || auto {
			t.Fatalf("with explicit: got (%q, %v), want (\"\", false)", sock, auto)
		}
		sock, auto = resolveOpsecSocket("", true, home)
		if sock != "" || auto {
			t.Fatalf("without explicit: got (%q, %v), want (\"\", false)", sock, auto)
		}
	})

	t.Run("auto-detects live listener", func(t *testing.T) {
		home := t.TempDir()
		aitsDir := filepath.Join(home, ".aits")
		if err := os.MkdirAll(aitsDir, 0o700); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		cand := filepath.Join(aitsDir, "opsec.sock")
		ln, err := net.Listen("unix", cand)
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer ln.Close()

		sock, auto := resolveOpsecSocket("", false, home)
		if sock != cand || !auto {
			t.Fatalf("got (%q, %v), want (%q, true)", sock, auto, cand)
		}
	})

	t.Run("ignores stale socket file", func(t *testing.T) {
		home := t.TempDir()
		aitsDir := filepath.Join(home, ".aits")
		if err := os.MkdirAll(aitsDir, 0o700); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		cand := filepath.Join(aitsDir, "opsec.sock")
		ln, err := net.Listen("unix", cand)
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		ln.(*net.UnixListener).SetUnlinkOnClose(false)
		_ = ln.Close()

		if _, err := os.Stat(cand); err != nil {
			t.Fatalf("expected stale socket file to remain: %v", err)
		}

		sock, auto := resolveOpsecSocket("", false, home)
		if sock != "" || auto {
			t.Fatalf("got (%q, %v), want (\"\", false)", sock, auto)
		}
	})
}

func TestLoadWorkflowsExpandsTildeHome(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	wfDir := filepath.Join(home, ".aits", "workflows")
	if err := os.MkdirAll(wfDir, 0o750); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	wfYAML := "name: demo_wf\ndescription: Demo\nsteps:\n  - name: step1\n    command: echo ok\n"
	if err := os.WriteFile(filepath.Join(wfDir, "demo.yml"), []byte(wfYAML), 0o600); err != nil {
		t.Fatalf("write wf: %v", err)
	}

	logger := log.New(io.Discard, "", 0)
	wfs := loadWorkflows("~/.aits/workflows", logger)
	if len(wfs) != 1 || wfs[0].Name != "demo_wf" {
		t.Fatalf("expected 1 workflow demo_wf via tilde expansion, got %+v", wfs)
	}
}

func TestIsTransientDialErr(t *testing.T) {
	if !isTransientDialErr(syscall.EAGAIN) {
		t.Fatal("expected EAGAIN to be transient")
	}
	if !isTransientDialErr(&net.OpError{Op: "dial", Err: os.ErrDeadlineExceeded}) {
		t.Fatal("expected timeout net.OpError to be transient")
	}
	if isTransientDialErr(errors.New("connection refused")) {
		t.Fatal("expected non-timeout/non-EAGAIN error not to be transient")
	}
}
