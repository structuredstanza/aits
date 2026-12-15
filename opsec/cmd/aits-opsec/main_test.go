package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCLI_InitAndValidateRoE(t *testing.T) {
	dir := t.TempDir()
	roePath := filepath.Join(dir, "roe.yml")

	if code := run([]string{"init-roe", "--out", roePath, "--name", "cli-test"}); code != 0 {
		t.Fatalf("init-roe exited %d, want 0", code)
	}
	fi, err := os.Stat(roePath)
	if err != nil {
		t.Fatalf("roe.yml not created: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("roe.yml perms = %o, want 0600", fi.Mode().Perm())
	}

	if code := run([]string{"validate-roe", "--file", roePath}); code != 0 {
		t.Fatalf("validate-roe exited %d, want 0", code)
	}

	// Missing roe.yml must fail
	if code := run([]string{"validate-roe", "--file", filepath.Join(dir, "missing.yml")}); code == 0 {
		t.Fatal("validate-roe on missing file should exit non-zero")
	}
}

func TestCLI_EvaluateFailClosedOnMissingRoEAndUnreachableSocket(t *testing.T) {
	dir := t.TempDir()
	if code := run([]string{"evaluate", "--roe", filepath.Join(dir, "missing.yml"), "--command", "nmap -sS 10.10.20.14"}); code != 1 {
		t.Fatalf("evaluate with missing roe.yml exited %d, want 1 (DENY)", code)
	}
	if code := run([]string{"evaluate", "--socket", filepath.Join(dir, "missing.sock"), "--command", "nmap -sS 10.10.20.14"}); code != 1 {
		t.Fatalf("evaluate with unreachable socket exited %d, want 1 (DENY)", code)
	}
}

func TestCLI_ScrubHardBlockAndVersion(t *testing.T) {
	if code := run([]string{"version"}); code != 0 {
		t.Fatalf("version exited %d, want 0", code)
	}
	if code := run([]string{"scrub", "--input", "-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----"}); code != 1 {
		t.Fatalf("scrub on PEM private key exited %d, want 1 (blocked)", code)
	}
}
