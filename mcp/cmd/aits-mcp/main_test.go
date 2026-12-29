package main

import (
	"net"
	"os"
	"path/filepath"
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
