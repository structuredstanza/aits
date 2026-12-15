package scrub

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aits/opsec/internal/roe"
)

func testRoE(t *testing.T) *roe.RoE {
	t.Helper()
	r, err := roe.Parse([]byte(roe.Template("acme-test")))
	if err != nil {
		t.Fatalf("roe.Parse failed: %v", err)
	}
	return r
}

func TestScrub_HardBlocksRawDumps(t *testing.T) {
	sc, err := New(Options{RoE: testRoE(t)})
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name  string
		input string
	}{
		{
			name:  "PEM private key",
			input: "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA123456\n-----END RSA PRIVATE KEY-----",
		},
		{
			name: "multi-line secretsdump block",
			input: "Administrator:500:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::\n" +
				"Guest:501:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::\n" +
				"krbtgt:502:aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c:::",
		},
		{
			name:  "ntds.dit dump",
			input: "[*] Dumping Domain Credentials (domain\\uid:rid:lmhash:nthash)\nntds.dit drsuapi extraction",
		},
		{
			name:  "ccache binary",
			input: "\x05\x04\x00\x0c\x00\x01\x00\x08krbtgt/ACME.LOCAL",
		},
		{
			name:  "LSASS minidump",
			input: "MDMP\x93\xa7raw lsass dump content",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := sc.Scrub(tc.input)
			if !res.Blocked {
				t.Fatalf("expected %s to be hard-blocked, got Scrubbed=%q", tc.name, res.Scrubbed)
			}
			if res.Scrubbed != "" {
				t.Fatalf("blocked result must have empty Scrubbed payload")
			}
		})
	}
}

func TestScrub_LocalOnlyPolicyBlocks(t *testing.T) {
	sc, err := New(Options{Policy: roe.CloudPolicyLocalOnly})
	if err != nil {
		t.Fatal(err)
	}
	res := sc.Scrub("hello world")
	if !res.Blocked {
		t.Fatal("expected local_only policy to block outbound text")
	}
}

func TestScrub_SecretAndPIIRedactionAndEntropy(t *testing.T) {
	sc, err := New(Options{Policy: roe.CloudPolicyRedactOnly})
	if err != nil {
		t.Fatal(err)
	}

	input := strings.Join([]string{
		"AWS: AKIAIOSFODNN7EXAMPLE",
		"GH: ghp_1234567890abcdef1234567890abcdef1234",
		"JWT: eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
		"Auth: Bearer superSecretBearerTokenValue998877",
		"NTLM: aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c",
		"DB: postgres://admin:Sup3rS3cret!@10.10.20.14:5432/prod",
		"Email: alice@acme.local SSN: 123-45-6789",
		"Entropy: Z9kP3mQ8xR2vL7nB4wT6yC1jH5fD0sA9",
	}, "\n")

	res := sc.Scrub(input)
	if res.Blocked {
		t.Fatalf("unexpected block: %s", res.Reason)
	}
	if res.RedactionsCount < 8 {
		t.Fatalf("expected >=8 redactions, got %d; scrubbed:\n%s", res.RedactionsCount, res.Scrubbed)
	}

	mustNotContain := []string{
		"AKIAIOSFODNN7EXAMPLE",
		"ghp_1234567890abcdef1234567890abcdef1234",
		"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
		"superSecretBearerTokenValue998877",
		"8846f7eaee8fb117ad06bdd830b7586c",
		"Sup3rS3cret!",
		"alice@acme.local",
		"123-45-6789",
		"Z9kP3mQ8xR2vL7nB4wT6yC1jH5fD0sA9",
	}
	for _, needle := range mustNotContain {
		if strings.Contains(res.Scrubbed, needle) {
			t.Errorf("secret/PII leaked in scrubbed output: %q\nfull output:\n%s", needle, res.Scrubbed)
		}
	}
}

func TestScrub_ReversiblePseudonymizeAndRehydrateWithHistoryAnd0600Map(t *testing.T) {
	dir := t.TempDir()
	mapPath := filepath.Join(dir, ".aits-opsec-map.json")
	histPath := filepath.Join(dir, ".aits-history.json")

	histJSON := `{
  "version": 1,
  "creds": [
    {"id": "c1", "username": "svc_backup", "password": "Winter2026!ChangeMe", "nt_hash": "8846f7eaee8fb117ad06bdd830b7586c", "domain": "acme.local"}
  ],
  "hosts": [
    {"id": "h1", "ip": "10.10.20.14", "hostname": "dc01.acme.local"}
  ]
}`
	if err := os.WriteFile(histPath, []byte(histJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	sc, err := New(Options{
		RoE:         testRoE(t),
		MapPath:     mapPath,
		HistoryPath: histPath,
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	prompt := "Check Acme Corp target 10.10.20.14 (dc01.acme.local in acme.local) with svc_backup and pass Winter2026!ChangeMe"
	res := sc.Scrub(prompt)
	if res.Blocked {
		t.Fatalf("unexpected block: %s", res.Reason)
	}
	if res.PseudonymsCount < 4 {
		t.Fatalf("expected >=4 pseudonyms, got %d; scrubbed=%q", res.PseudonymsCount, res.Scrubbed)
	}
	if res.RedactionsCount < 1 {
		t.Fatalf("expected >=1 secret redaction, got %d", res.RedactionsCount)
	}

	for _, leaked := range []string{"Acme Corp", "10.10.20.14", "dc01.acme.local", "acme.local", "svc_backup", "Winter2026!ChangeMe"} {
		if strings.Contains(res.Scrubbed, leaked) {
			t.Errorf("value %q leaked in scrubbed output: %q", leaked, res.Scrubbed)
		}
	}

	// Verify map file exists with 0600 permissions and NEVER stores secrets
	fi, err := os.Stat(mapPath)
	if err != nil {
		t.Fatalf("map file not created: %v", err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Fatalf("map file perms = %o, want 0600", perm)
	}
	mapBytes, err := os.ReadFile(mapPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(mapBytes), "Winter2026!ChangeMe") || strings.Contains(string(mapBytes), "8846f7eaee8fb117ad06bdd830b7586c") {
		t.Fatalf("CRITICAL: secret persisted into reversible map file!")
	}

	// Rehydrate in a fresh Scrubber instance loaded from disk
	sc2, err := New(Options{MapPath: mapPath})
	if err != nil {
		t.Fatalf("reload Scrubber failed: %v", err)
	}
	rehydrated := sc2.Rehydrate(res.Scrubbed)
	for _, want := range []string{"Acme Corp", "10.10.20.14", "dc01.acme.local", "acme.local", "svc_backup"} {
		if !strings.Contains(rehydrated, want) {
			t.Errorf("expected %q to be rehydrated, got %q", want, rehydrated)
		}
	}
	// Secret must remain irreversibly redacted
	if strings.Contains(rehydrated, "Winter2026!ChangeMe") {
		t.Errorf("secret must NEVER be rehydrated: %q", rehydrated)
	}
	if !strings.Contains(rehydrated, "[REDACTED_SECRET_") {
		t.Errorf("expected redacted secret placeholder to remain in %q", rehydrated)
	}
}
