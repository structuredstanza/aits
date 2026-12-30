package scrub

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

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
	mapPath := filepath.Join(dir, ".aits-oracle-map.json")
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

func TestGeneratedPatternCounts(t *testing.T) {
	if GitleaksRulesCompiled != 222 || GitleaksRulesFailed != 0 {
		t.Fatalf("unexpected gitleaks counts: compiled=%d failed=%d", GitleaksRulesCompiled, GitleaksRulesFailed)
	}
	if len(gitleaksRules) != 222 {
		t.Fatalf("expected 222 gitleaksRules, got %d", len(gitleaksRules))
	}
	if PresidioPatternsCompiled == 0 || PresidioPatternsSkipped == 0 {
		t.Fatalf("unexpected presidio counts: compiled=%d skipped=%d", PresidioPatternsCompiled, PresidioPatternsSkipped)
	}
	if len(presidioPatterns) != PresidioPatternsCompiled {
		t.Fatalf("presidioPatterns len %d != PresidioPatternsCompiled %d", len(presidioPatterns), PresidioPatternsCompiled)
	}
}

func TestScrub_GitleaksSecrets(t *testing.T) {
	sc, err := New(Options{Policy: roe.CloudPolicyRedactOnly})
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name   string
		input  string
		secret string
	}{
		{"AWS", "aws_access_key_id = AKIAIOSFODNN7EXAMPLE", "AKIAIOSFODNN7EXAMPLE"},
		{"GitHub", "token = ghp_1234567890abcdef1234567890abcdef1234", "ghp_1234567890abcdef1234567890abcdef1234"},
		{"Stripe", "stripe = " + "sk_live_" + "51H7abcDEF1234567890abcdef12", "sk_live_" + "51H7abcDEF1234567890abcdef12"},
		{"JWT", "jwt = eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U", "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"},
		{"GitLabPAT", "gitlab_token = glpat-1234567890abcdef1234", "glpat-1234567890abcdef1234"},
		{"SendGrid", "sendgrid = SG.abcdefghijklmnopqrstuv.1234567890abcdefghijklmnopqrstuvwxyz1234567", "SG.abcdefghijklmnopqrstuv.1234567890abcdefghijklmnopqrstuvwxyz1234567"},
		{"PyPI", "pypi = pypi-AgEIcHlwaS5vcmcCJGY4ZTI5YjQ1LTk3ZTMtNDFhYi04ZDM4LWE1ZDY2ZjE2YjE2ZgACKlszLCI1YjM5ZTY2YS03ZTMzLTQ1YjQtYjE2Yi01ZDY2ZjE2YjE2ZjAiXQAABiBHc2Q", "pypi-AgEIcHlwaS5vcmc"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := sc.Scrub(tc.input)
			if res.Blocked {
				t.Fatalf("unexpected block: %s", res.Reason)
			}
			if res.RedactionsCount < 1 {
				t.Fatalf("expected redaction for %s, got 0 (scrubbed=%q)", tc.name, res.Scrubbed)
			}
			if strings.Contains(res.Scrubbed, tc.secret) {
				t.Fatalf("secret leaked in scrubbed output: %q", res.Scrubbed)
			}
		})
	}
}

func TestValidators_LuhnIBANSSNAndOthers(t *testing.T) {
	// Luhn credit cards
	if !ValidateLuhn("4532 0151 1283 0366") {
		t.Error("expected valid Visa Luhn to pass")
	}
	if ValidateLuhn("4532 0151 1283 0367") {
		t.Error("expected invalid Luhn check digit to fail")
	}
	if ValidateLuhn("0000 0000 0000 0000") {
		t.Error("expected all-zero card to fail")
	}

	// IBAN mod-97
	if !ValidateIBAN("DE89 3704 0044 0532 0130 00") {
		t.Error("expected valid German IBAN to pass")
	}
	if !ValidateIBAN("GB29 NWBK 6016 1331 9268 19") {
		t.Error("expected valid UK IBAN to pass")
	}
	if ValidateIBAN("DE00 3704 0044 0532 0130 00") {
		t.Error("expected invalid IBAN check digits to fail")
	}

	// US SSN
	if !ValidateUSSSN("123-45-6789") {
		t.Error("expected valid SSN 123-45-6789 to pass")
	}
	for _, bad := range []string{"000-45-6789", "666-45-6789", "900-45-6789", "123-00-6789", "123-45-0000", "123-45.6789", "111-11-1111"} {
		if ValidateUSSSN(bad) {
			t.Errorf("expected invalid SSN %q to fail", bad)
		}
	}

	// MAC, Email, Phone, IPv6
	if !ValidateMAC("aa:bb:cc:dd:ee:ff") || ValidateMAC("00:00:00:00:00:00") || ValidateMAC("ff:ff:ff:ff:ff:ff") {
		t.Error("MAC validation mismatch")
	}
	if !ValidateEmail("secops@example.com") || ValidateEmail("not-an-email") {
		t.Error("Email validation mismatch")
	}
	if !ValidatePhone("+1-555-234-5678") || ValidatePhone("10.10.20.14") {
		t.Error("Phone validation mismatch")
	}
	if !ValidateIPv6("2001:db8::1") || ValidateIPv6("::1") || ValidateIPv6("10.10.20.14") {
		t.Error("IPv6 validation mismatch")
	}
}

func TestScrub_PIIValidatorsMinimizeFalsePositives(t *testing.T) {
	sc, err := New(Options{Policy: roe.CloudPolicyPseudonymize})
	if err != nil {
		t.Fatal(err)
	}

	// Valid PII should be redacted; invalid checksums/prefixes should NOT be redacted.
	input := strings.Join([]string{
		"ValidCC: 4532-0151-1283-0366",
		"InvalidCC: 4532-0151-1283-0367",
		"ValidIBAN: DE89 3704 0044 0532 0130 00",
		"InvalidIBAN: DE00 3704 0044 0532 0130 00",
		"ValidSSN: 123-45-6789",
		"InvalidSSN: 666-12-3456",
		"MAC: aa:bb:cc:dd:ee:ff",
		"Phone: +1-555-234-5678",
		"IPv6: 2001:db8::1",
	}, "\n")

	res := sc.Scrub(input)
	if res.Blocked {
		t.Fatalf("unexpected block: %s", res.Reason)
	}

	for _, mustRedact := range []string{"4532-0151-1283-0366", "DE89 3704 0044 0532 0130 00", "123-45-6789", "aa:bb:cc:dd:ee:ff", "+1-555-234-5678", "2001:db8::1"} {
		if strings.Contains(res.Scrubbed, mustRedact) {
			t.Errorf("expected %q to be scrubbed, got:\n%s", mustRedact, res.Scrubbed)
		}
	}
	for _, mustKeep := range []string{"4532-0151-1283-0367", "DE00 3704 0044 0532 0130 00", "666-12-3456"} {
		if !strings.Contains(res.Scrubbed, mustKeep) {
			t.Errorf("expected invalid/false-positive %q to be preserved, got:\n%s", mustKeep, res.Scrubbed)
		}
	}

	rehydrated := sc.Rehydrate(res.Scrubbed)
	if !strings.Contains(rehydrated, "2001:db8::1") {
		t.Errorf("expected IPv6 to be rehydrated, got:\n%s", rehydrated)
	}
}

func TestScrub_SubMillisecondLatency(t *testing.T) {
	sc, err := New(Options{RoE: testRoE(t)})
	if err != nil {
		t.Fatal(err)
	}
	prompt := "Scan host 10.10.20.14 (dc01.acme.local) for open ports 22, 80, 443, 445 and report TLS cipher suites."
	// Warm up
	_ = sc.Scrub(prompt)

	const iters = 200
	start := time.Now()
	for i := 0; i < iters; i++ {
		res := sc.Scrub(prompt)
		if res.Blocked {
			t.Fatal("unexpected block")
		}
	}
	avg := time.Since(start) / iters
	limit := 1 * time.Millisecond
	if raceDetectorEnabled {
		limit = 15 * time.Millisecond
	}
	if avg >= limit {
		t.Fatalf("Scrub latency too high: avg=%v (want < %v)", avg, limit)
	}
	t.Logf("Scrub avg latency over %d iters: %v", iters, avg)
}

func BenchmarkScrub(b *testing.B) {
	sc, err := New(Options{Policy: roe.CloudPolicyPseudonymize})
	if err != nil {
		b.Fatal(err)
	}
	prompt := "Check target 10.10.20.14 on port 443 with TLS 1.3; no secrets here."
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = sc.Scrub(prompt)
	}
}

func TestScrub_Tier1Regression_IntegrityHashesAndPublicDigests(t *testing.T) {
	dir := t.TempDir()
	histPath := filepath.Join(dir, ".aits-history.json")
	histJSON := `{"version":1,"creds":[{"username":"backup_op","nt_hash":"8846f7eaee8fb117ad06bdd830b7586c"}]}`
	if err := os.WriteFile(histPath, []byte(histJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	sc, err := New(Options{Policy: roe.CloudPolicyRedactOnly, HistoryPath: histPath})
	if err != nil {
		t.Fatal(err)
	}

	benignCases := []struct {
		name  string
		input string
	}{
		{
			name: "git log SHA-1",
			input: "commit 7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b (HEAD -> main)\n" +
				"Author: Release Bot <release-bot@localhost>\n\n" +
				"commit 3f4e5d6c7b8a90123456789abcdef0123456789a",
		},
		{
			name: "sha256sum output",
			input: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  empty.txt\n" +
				"2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824  app-linux-amd64.tar.gz",
		},
		{
			name: "md5sum output",
			input: "098f6bcd4621d373cade4e832627b4f6  /usr/bin/env\n" +
				"5d41402abc4b2a76b9719d911017c592  /usr/bin/id",
		},
		{
			name: "ssh-hostkey SHA256 fingerprint",
			input: "| ssh-hostkey:\n" +
				"|   256 SHA256:nThbg6kXUpJWGl7E1IGOCspRomTxdCARLviKw6E5SY8 (ECDSA)\n" +
				"|_  256 SHA256:p2QAMXNIC1TJYWeIOttrVc98/R1BUFWu3/LiyKgUfQM (ED25519)",
		},
		{
			name: "CSP sha256 and nonce",
			input: "Content-Security-Policy: default-src 'self'; script-src 'self' " +
				"'nonce-rAnd0mN0nc3Valu3Base64==' 'sha256-B2yPHKaXnvFWtRChIbabYmUBFZdVfKKXHbWtWidDVF8='",
		},
		{
			name: "CloudFront and CDN trace headers",
			input: "HTTP/2 200\ncontent-type: application/javascript\n" +
				"etag: \"d41d8cd98f00b204e9800998ecf8427e\"\n" +
				"via: 1.1 9a4f7c2e1b8d3e6f5a0c1d2e3f4a5b6c.cloudfront.net (CloudFront)\n" +
				"x-amz-cf-pop: FRA56-P2\n" +
				"x-amz-cf-id: K9mN3pQ7rS2tU5vW8xY1zA4bC6dE9fG2hI5jK8lM1nO4pQ7rS0tU==\n" +
				"cf-ray: 8742a9bc1f20e4a1-LHR",
		},
		{
			name: "DNSSEC RRSIG and DS",
			input: "example.org.\t3600\tIN\tRRSIG\tA 13 2 3600 20260501000000 20260401000000 41203 example.org. m9K2pL4qR7sT0vW3xY6zA8bC1dE4fG7hI0jK3lM6nO9pQ2rS5tU8vW==\n" +
				"example.org.\t3600\tIN\tDS\t41203 13 2 8A3F1C2D4E5B6A7C8D9E0F1A2B3C4D5E6F7A8B9C0D1E2F3A4B5C6D7E8F9A0B1C",
		},
	}

	for _, tc := range benignCases {
		t.Run("preserve/"+tc.name, func(t *testing.T) {
			res := sc.Scrub(tc.input)
			if res.Blocked {
				t.Fatalf("unexpected block: %s", res.Reason)
			}
			if res.RedactionsCount != 0 {
				t.Fatalf("expected 0 redactions for %s, got %d (findings=%+v)\nscrubbed:\n%s", tc.name, res.RedactionsCount, res.Findings, res.Scrubbed)
			}
		})
	}

	// Ensure aits-hist NT hash and labeled secret hex are STILL redacted.
	secretInput := "nxc smb -H 8846f7eaee8fb117ad06bdd830b7586c\n" +
		"SIGNING_SECRET=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\n" +
		`{"x_custom_sig": "Zx9Km2Pq7Rs4Tu8Vw1Xy6Za3Bc5De9Fg2Hi4"}`
	res := sc.Scrub(secretInput)
	for _, secret := range []string{
		"8846f7eaee8fb117ad06bdd830b7586c",
		"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		"Zx9Km2Pq7Rs4Tu8Vw1Xy6Za3Bc5De9Fg2Hi4",
	} {
		if strings.Contains(res.Scrubbed, secret) {
			t.Errorf("expected secret %q to be redacted, got:\n%s", secret, res.Scrubbed)
		}
	}
}

func TestScrub_Tier1Regression_PresidioDriverLicenseContextAndGuards(t *testing.T) {
	sc, err := New(Options{Policy: roe.CloudPolicyRedactOnly})
	if err != nil {
		t.Fatal(err)
	}

	httpPayload := strings.Join([]string{
		"HTTP/2 200",
		"date: Sun, 12 Apr 2026 10:22:09 GMT",
		"content-type: application/json; charset=utf-8",
		`etag: W/"661a2b3c-14f8"`,
		"x-request-id: 550e8400-e29b-41d4-a716-446655440000",
		"x-correlation-id: f47ac10b-58cc-4372-a567-0e02b2c3d479",
		"cf-ray: 8742a9bc1f20e4a1-LHR",
		"x-amz-cf-pop: FRA56-P2",
		"strict-transport-security: max-age=31536000; includeSubDomains",
		`{"status":"healthy","version":"2.14.3","uptime_sec":842191}`,
	}, "\n")

	res := sc.Scrub(httpPayload)
	if res.Blocked || res.RedactionsCount != 0 {
		t.Fatalf("expected 0 redactions on benign HTTP headers, got blocked=%v count=%d findings=%+v\n%s",
			res.Blocked, res.RedactionsCount, res.Findings, res.Scrubbed)
	}

	// Even when explicit license context is present, UUIDs and max-age/uptime_sec must remain intact,
	// while a genuine driver license number is redacted.
	mixed := "Driver license: D1234567; request_id=550e8400-e29b-41d4-a716-446655440000; max-age=31536000; uptime_sec=842191"
	resMixed := sc.Scrub(mixed)
	if strings.Contains(resMixed.Scrubbed, "D1234567") {
		t.Errorf("expected real driver license D1234567 to be redacted, got: %s", resMixed.Scrubbed)
	}
	for _, keep := range []string{"550e8400-e29b-41d4-a716-446655440000", "max-age=31536000", "uptime_sec=842191"} {
		if !strings.Contains(resMixed.Scrubbed, keep) {
			t.Errorf("expected %q to be preserved, got: %s", keep, resMixed.Scrubbed)
		}
	}
}

func TestScrub_Tier1Regression_MACVsX509Thumbprints(t *testing.T) {
	sc, err := New(Options{Policy: roe.CloudPolicyRedactOnly})
	if err != nil {
		t.Fatal(err)
	}

	certOutput := strings.Join([]string{
		"Serial Number:",
		"    4a:1c:9e:03:b7:22:8f:41:d0:6e:55:19:c8:3b:a2:74",
		"X509v3 Subject Key Identifier:",
		"    7B:41:2E:8F:90:1A:3C:5D:6E:7F:80:91:A2:B3:C4:D5:E6:F7:08:19",
		"SHA1 Fingerprint=A1:B2:C3:D4:E5:F6:07:18:29:3A:4B:5C:6D:7E:8F:90:11:22:33:44",
	}, "\n")
	resCert := sc.Scrub(certOutput)
	if resCert.RedactionsCount != 0 {
		t.Fatalf("expected X.509 serial/thumbprint to have 0 redactions, got %d (findings=%+v)\n%s",
			resCert.RedactionsCount, resCert.Findings, resCert.Scrubbed)
	}

	macOutput := "hostA=00:1A:2B:3C:4D:5E hostB=aa-bb-cc-11-22-33"
	resMAC := sc.Scrub(macOutput)
	if resMAC.RedactionsCount != 2 {
		t.Fatalf("expected 2 MAC redactions, got %d (%s)", resMAC.RedactionsCount, resMAC.Scrubbed)
	}
	if strings.Contains(resMAC.Scrubbed, "00:1A:2B:3C:4D:5E") || strings.Contains(resMAC.Scrubbed, "aa-bb-cc-11-22-33") {
		t.Fatalf("standalone MAC leaked: %s", resMAC.Scrubbed)
	}
}

func TestScrub_Tier1Regression_EnvSecretKeysAndHashChar(t *testing.T) {
	sc, err := New(Options{Policy: roe.CloudPolicyRedactOnly})
	if err != nil {
		t.Fatal(err)
	}

	input := strings.Join([]string{
		"APP_ENV=production",
		"APP_SECRET=Sup3rS3cretAppKey#2026Eval",
		"JWT_SECRET=MyJwtS3cret#998877",
		"API_KEY=liveKey#44556677",
		"DB_PASSWORD=DbPass#2026Prod",
	}, "\n")
	res := sc.Scrub(input)
	if res.Blocked {
		t.Fatalf("unexpected block: %s", res.Reason)
	}
	for _, secret := range []string{
		"Sup3rS3cretAppKey#2026Eval",
		"MyJwtS3cret#998877",
		"liveKey#44556677",
		"DbPass#2026Prod",
	} {
		if strings.Contains(res.Scrubbed, secret) {
			t.Errorf("expected env secret %q to be redacted, got:\n%s", secret, res.Scrubbed)
		}
	}
	if !strings.Contains(res.Scrubbed, "APP_ENV=production") {
		t.Errorf("expected APP_ENV=production to be preserved, got:\n%s", res.Scrubbed)
	}
}

func TestScrub_Tier1Regression_PGPBlockAndMultilineCCacheHardBlocks(t *testing.T) {
	sc, err := New(Options{RoE: testRoE(t)})
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name     string
		input    string
		wantRule string
	}{
		{
			name: "PGP armored private key block",
			input: "$ gpg --export-secret-keys --armor ops@example.org\n" +
				"-----BEGIN PGP PRIVATE KEY BLOCK-----\n" +
				"Version: GnuPG v2\n\n" +
				"lQOYBGSyntheticGnuPGArmoredPrivateKeyBlockTestOnly0123456789==\n" +
				"-----END PGP PRIVATE KEY BLOCK-----",
			wantRule: "pem_private_key",
		},
		{
			name: "multi-line ccache base64",
			input: "# Exported TGT (KRB5CCNAME=administrator.ccache):\n" +
				"BQQAAgAMAAgABAAAAAAAAAABAAlDT1JQLkFDTUUAAQ1hZG1pbmlzdHJhdG9yAAAACQ==",
			wantRule: "ccache_base64",
		},
		{
			name: "multi-line kirbi krbtgt base64",
			input: "# kirbi krbtgt ticket:\n" +
				"doIFRjCCBUKgAwIBBaEDAgEWooIEVDCCBFBhggRMMIIESKADAgEFoQ4bDENPUlAuQUNNRS5MT0NBTA==",
			wantRule: "ccache_base64",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := sc.Scrub(tc.input)
			if !res.Blocked {
				t.Fatalf("expected %s to be hard-blocked, got Scrubbed=%q", tc.name, res.Scrubbed)
			}
			if len(res.Findings) == 0 || res.Findings[0].Rule != tc.wantRule {
				t.Fatalf("expected rule %q, got findings=%+v", tc.wantRule, res.Findings)
			}
		})
	}
}

func TestScrub_Tier1Regression_Amex465CreditCard(t *testing.T) {
	sc, err := New(Options{Policy: roe.CloudPolicyRedactOnly})
	if err != nil {
		t.Fatal(err)
	}

	input := "ValidAmexDash=3782-822463-10005 ValidAmexSpace=3782 822463 10005 InvalidAmex=3782-822463-10006"
	res := sc.Scrub(input)
	if res.Blocked {
		t.Fatalf("unexpected block: %s", res.Reason)
	}
	if strings.Contains(res.Scrubbed, "3782-822463-10005") || strings.Contains(res.Scrubbed, "3782 822463 10005") {
		t.Fatalf("expected valid 4-6-5 AmEx cards to be redacted, got: %s", res.Scrubbed)
	}
	if !strings.Contains(res.Scrubbed, "3782-822463-10006") {
		t.Fatalf("expected invalid Luhn 4-6-5 AmEx to be preserved, got: %s", res.Scrubbed)
	}
}

func TestScrub_StructuralDLPFixes(t *testing.T) {
	sc, err := New(Options{RoE: testRoE(t), Policy: roe.CloudPolicyPseudonymize})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Clean technical outputs must NOT be over-redacted or misclassified as IPv6/phone/secrets.
	cleanInputs := []string{
		"SHA256 Fingerprint=AB:CD:EF:01:23:45:67:89:9A:BC:DE:F0:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:12:34:56:78",
		"x-trace-id: 4bf92f3577b34da6a3ce929d0e0e4736\nx-b3-traceid: 80f198ee56343ba864fe8b2a57d3eff7",
		"golang.org/x/sys v0.21.0 h1:rF+pYz3DAGSQAxAu1CbC7catS4ebC4UIeIhKxBZvwsI=",
		"sha512: cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
		"payload=eyJzZXJ2aWNlIjoiYXBpLWdhdGV3YXkiLCJ2ZXJzaW9uIjoiMi40LjEiLCJzdGF0dXMiOiJoZWFsdGh5In0=",
		"oid=1.202.555.0199",
	}
	for _, in := range cleanInputs {
		res := sc.Scrub(in)
		if res.Blocked || res.RedactionsCount > 0 || res.PseudonymsCount > 0 {
			t.Errorf("unexpected over-redaction on clean input %q: blocked=%v redactions=%d pseudonyms=%d scrubbed=%q findings=%+v",
				in, res.Blocked, res.RedactionsCount, res.PseudonymsCount, res.Scrubbed, res.Findings)
		}
	}

	// 2. Real IPv6 still gets pseudonymized.
	v6 := sc.Scrub("target host 2001:db8:85a3::8a2e:370:7334 responded")
	if v6.PseudonymsCount == 0 || strings.Contains(v6.Scrubbed, "2001:db8") {
		t.Errorf("expected real IPv6 to be pseudonymized, got: %+v", v6)
	}

	// 3. CLI inline credentials and Kerberoast hashes MUST be redacted (including '@' in password).
	credRes := sc.Scrub("curl -u deploy:Tr0ub4dor&3! https://admin:P@ssw0rd99@10.10.20.14/api")
	if credRes.Blocked || strings.Contains(credRes.Scrubbed, "Tr0ub4dor&3!") || strings.Contains(credRes.Scrubbed, "P@ssw0rd99") || strings.Contains(credRes.Scrubbed, "ssw0rd99") {
		t.Errorf("expected inline CLI/URL passwords to be redacted, got: %s", credRes.Scrubbed)
	}

	// 4. pypykatz text dump MUST be hard-blocked.
	pypy := "== LogonSession ==\nauthentication_id 999\n\tmsv :\n\t\tUsername: Administrator\n\t\tNT: 8846f7eaee8fb117ad06bdd830b7586c\n"
	if res := sc.Scrub(pypy); !res.Blocked {
		t.Errorf("expected pypykatz LSASS block to be hard-blocked, got: %+v", res)
	}

	// 5. Avenue 3A envelope-first HTTP header grammar: novel APM/CDN telemetry headers preserved, auth headers redacted.
	novelTelemetry := strings.Join([]string{
		"X-Datadog-Trace-Id: 9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d",
		"X-NewRelic-Span-Id: AbCdEf1234567890GhIjKlMnOpQrStUv",
		"X-Akamai-Request-Id: R9kP3mQ8xR2vL7nB4wT6yC1jH5fD0sA9",
		"image_digest: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
	}, "\n")
	if res := sc.Scrub(novelTelemetry); res.Blocked || res.RedactionsCount > 0 {
		t.Errorf("expected 0 redactions on novel telemetry headers & bare SHA-256, got: %+v", res)
	}
	authHdr := "X-Custom-Api-Key: Z9kP3mQ8xR2vL7nB4wT6yC1jH5fD0sA9"
	if res := sc.Scrub(authHdr); res.Blocked || strings.Contains(res.Scrubbed, "Z9kP3mQ8xR2vL7nB4wT6yC1jH5fD0sA9") {
		t.Errorf("expected auth HTTP header value to be redacted, got: %+v", res)
	}

	// 6. Avenue 3B: smbclient -U dom/user%pass & generic tool-agnostic credential cluster hard-block.
	smbCmd := "smbclient //10.10.20.14/C$ -U acme/backup_svc%Winter2026!#"
	if res := sc.Scrub(smbCmd); res.Blocked || strings.Contains(res.Scrubbed, "Winter2026!#") {
		t.Errorf("expected -U dom/user%%pass password to be redacted, got: %+v", res)
	}
	genericCluster := "User: svc_deploy\nDomain: ACME\nNTLM: 8846f7eaee8fb117ad06bdd830b7586c\nSHA1: a94a8fe5ccb19ba61c4c0873d391e987982fbbd3\n"
	if res := sc.Scrub(genericCluster); !res.Blocked {
		t.Errorf("expected generic 10-line credential cluster to be hard-blocked, got: %+v", res)
	}
}

func TestScrub_MapSaveFailureFailClosedAndMerge(t *testing.T) {
	dir := t.TempDir()
	mapPath := filepath.Join(dir, ".aits-oracle-map.json")

	// 1. Save error must fail closed (Blocked=true) rather than silently ignoring persistence error.
	scFail, err := New(Options{RoE: testRoE(t), MapPath: mapPath, Policy: roe.CloudPolicyPseudonymize})
	if err != nil {
		t.Fatal(err)
	}
	// Replace target map path with a directory after init so saveMapUnlocked fails reliably even as root.
	if err := os.Mkdir(mapPath, 0o700); err != nil {
		t.Fatal(err)
	}
	resFail := scFail.Scrub("target host 10.10.20.14 responded")
	if !resFail.Blocked || !strings.Contains(resFail.Reason, "persist pseudonym map") {
		t.Fatalf("expected fail-closed block on map save failure, got %+v", resFail)
	}

	// 2. Two independent Scrubber instances sharing a mapPath merge mappings without clobbering.
	sharedMap := filepath.Join(t.TempDir(), ".aits-oracle-map.json")
	scA, err := New(Options{RoE: testRoE(t), MapPath: sharedMap, Policy: roe.CloudPolicyPseudonymize})
	if err != nil {
		t.Fatal(err)
	}
	scB, err := New(Options{RoE: testRoE(t), MapPath: sharedMap, Policy: roe.CloudPolicyPseudonymize})
	if err != nil {
		t.Fatal(err)
	}
	resA := scA.Scrub("target 10.10.20.14")
	resB := scB.Scrub("client Acme Corp")
	if resA.Blocked || resB.Blocked {
		t.Fatalf("unexpected block during concurrent map writes: A=%+v B=%+v", resA, resB)
	}
	reloaded, err := New(Options{RoE: testRoE(t), MapPath: sharedMap, Policy: roe.CloudPolicyPseudonymize})
	if err != nil {
		t.Fatal(err)
	}
	got := reloaded.Rehydrate(resA.Scrubbed + " | " + resB.Scrubbed)
	if !strings.Contains(got, "10.10.20.14") || !strings.Contains(got, "Acme Corp") {
		t.Fatalf("expected reload-merge to preserve both processes' mappings, got %q", got)
	}
}

func TestScrub_RehydrateDollarAndSecretCacheCap(t *testing.T) {
	dir := t.TempDir()
	histPath := filepath.Join(dir, ".aits-history.json")
	hist := `{"creds":[{"username":"svc$admin","password":"SuperSecretValue1!"}],"hosts":[{"ip":"10.10.20.10","hostname":"DC01$"}]}`
	if err := os.WriteFile(histPath, []byte(hist), 0o600); err != nil {
		t.Fatal(err)
	}

	sc, err := New(Options{
		RoE:         testRoE(t),
		MapPath:     filepath.Join(dir, "map.json"),
		HistoryPath: histPath,
		Policy:      roe.CloudPolicyPseudonymize,
	})
	if err != nil {
		t.Fatal(err)
	}

	in := "Machine DC01$ authenticated as svc$admin"
	res := sc.Scrub(in)
	if res.Blocked {
		t.Fatalf("unexpected block: %s", res.Reason)
	}
	if strings.Contains(res.Scrubbed, "DC01$") || strings.Contains(res.Scrubbed, "svc$admin") {
		t.Fatalf("expected DC01$ and svc$admin to be pseudonymized, got %q", res.Scrubbed)
	}
	rehydrated := sc.Rehydrate(res.Scrubbed)
	if rehydrated != in {
		t.Fatalf("Rehydrate corrupted '$' values: got %q, want %q", rehydrated, in)
	}

	// Secret cache must stay capped at maxSecretCacheEntries.
	for i := 0; i < maxSecretCacheEntries+25; i++ {
		_ = sc.Scrub(fmt.Sprintf("token=AKIA%016d", i))
	}
	if sc.secretCache.Len() > maxSecretCacheEntries {
		t.Fatalf("secretCache exceeded cap %d: got %d", maxSecretCacheEntries, sc.secretCache.Len())
	}
}

func TestScrub_IPv4BoundaryPreservesOIDsAndVersionQuads(t *testing.T) {
	sc, err := New(Options{Policy: roe.CloudPolicyPseudonymize})
	if err != nil {
		t.Fatal(err)
	}

	cleanSamples := []string{
		"OpenSSL 3.0.13.1 30 Jan 2024 (Library: OpenSSL 3.0.13.1)",
		"ldap attributeID: 1.2.840.113556.1.4.803 (LDAP_MATCHING_RULE_BIT_AND)",
		"release version=1.14.2.0 tag=v2.4.1.0 artifact=org.apache.logging:log4j-core:2.17.1.0",
		"build_version=\"1.2.3.4\" package 1.4.2.0-SNAPSHOT",
		"null route 0.1.2.3",
		"SNMPv2-MIB::enterprises.1.3.6.1.4.1.8072.3.2.10 = INTEGER: 42",
		"DNSKEY 257 3 13 mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ==",
	}
	for _, sample := range cleanSamples {
		res := sc.Scrub(sample)
		if res.Blocked || res.PseudonymsCount != 0 || res.RedactionsCount != 0 || res.Scrubbed != sample {
			t.Errorf("version/OID sample should stay untouched:\n  in:  %q\n  out: %q (findings=%+v)", sample, res.Scrubbed, res.Findings)
		}
	}

	// Genuine IPv4 addresses must still be pseudonymized and rehydrated cleanly.
	real := "Server: 10.10.20.14 connected to 192.168.50.10:445 and 172.16.0.5"
	res := sc.Scrub(real)
	if res.Blocked || res.PseudonymsCount != 3 {
		t.Fatalf("expected 3 IPv4 pseudonyms, got blocked=%v count=%d scrubbed=%q", res.Blocked, res.PseudonymsCount, res.Scrubbed)
	}
	if got := sc.Rehydrate(res.Scrubbed); got != real {
		t.Fatalf("rehydrate mismatch: got %q, want %q", got, real)
	}
}

func TestScrub_Wave1And2Regressions(t *testing.T) {
	// C4: unrecognized Policy in scrub.New() fails closed to CloudPolicyLocalOnly.
	scInvalid, err := New(Options{Policy: roe.CloudLLMPolicy("local-only")})
	if err != nil {
		t.Fatalf("New with invalid policy returned error: %v", err)
	}
	if res := scInvalid.Scrub("harmless text"); !res.Blocked {
		t.Fatalf("expected invalid Policy to fail closed and block outbound text, got %+v", res)
	}

	// H1.5: Base64 secret containing '/' caught by Stage 4 entropy while Unix paths stay intact.
	scRedact, err := New(Options{Policy: roe.CloudPolicyRedactOnly})
	if err != nil {
		t.Fatal(err)
	}
	b64Secret := "Z9kP3mQ8/xR2vL7n/B4wT6yC1jH5fD0sA9=="
	resB64 := scRedact.Scrub("payload=" + b64Secret + " path=src/internal/MyLongCamelModuleName.go")
	if resB64.Blocked {
		t.Fatalf("unexpected block: %s", resB64.Reason)
	}
	if strings.Contains(resB64.Scrubbed, b64Secret) {
		t.Fatalf("expected Base64 secret with '/' to be redacted, got %q", resB64.Scrubbed)
	}
	if !strings.Contains(resB64.Scrubbed, "src/internal/MyLongCamelModuleName.go") {
		t.Fatalf("expected source path to remain preserved, got %q", resB64.Scrubbed)
	}

	// M1.4: Client name ending with punctuation ("Acme Corp.") must be redacted/pseudonymized.
	rClient, err := roe.Parse([]byte(`
engagement_name: client-dot
posture: stealth
in_scope: [10.10.20.0/24]
client_names: ["Acme Corp."]
`))
	if err != nil {
		t.Fatal(err)
	}
	scClient, err := New(Options{RoE: rClient, Policy: roe.CloudPolicyPseudonymize})
	if err != nil {
		t.Fatal(err)
	}
	resClient := scClient.Scrub("Authorized assessment for Acme Corp. infrastructure.")
	if resClient.Blocked {
		t.Fatalf("unexpected block: %s", resClient.Reason)
	}
	if strings.Contains(resClient.Scrubbed, "Acme Corp.") || resClient.PseudonymsCount < 1 {
		t.Fatalf("expected 'Acme Corp.' client name to be pseudonymized, got %+v", resClient)
	}
	if got := scClient.Rehydrate(resClient.Scrubbed); !strings.Contains(got, "Acme Corp.") {
		t.Fatalf("expected 'Acme Corp.' to rehydrate, got %q", got)
	}
}

func TestLRUCache_EvictionOrderAndCap(t *testing.T) {
	c := newLRUCache[string, int](3)
	c.Put("a", 1)
	c.Put("b", 2)
	c.Put("c", 3)
	if c.Len() != 3 {
		t.Fatalf("Len = %d, want 3", c.Len())
	}

	// Touch "a" via Get so "b" becomes least-recently-used.
	if v, ok := c.Get("a"); !ok || v != 1 {
		t.Fatalf("Get(a) = %d, %v; want 1, true", v, ok)
	}
	// Update "c" via Put so order from MRU->LRU is c, a, b.
	c.Put("c", 30)

	// Inserting "d" must evict "b", keeping "a", "c", "d".
	c.Put("d", 4)
	if c.Len() != 3 {
		t.Fatalf("Len after eviction = %d, want 3", c.Len())
	}
	if _, ok := c.Get("b"); ok {
		t.Fatal("expected least-recently-used key 'b' to be evicted")
	}
	if v, ok := c.Get("a"); !ok || v != 1 {
		t.Fatalf("expected hot key 'a' to remain, got %d, %v", v, ok)
	}
	if v, ok := c.Get("c"); !ok || v != 30 {
		t.Fatalf("expected updated key 'c' to remain with 30, got %d, %v", v, ok)
	}
	if v, ok := c.Get("d"); !ok || v != 4 {
		t.Fatalf("expected new key 'd' to remain, got %d, %v", v, ok)
	}

	// Zero-cap cache never stores entries.
	z := newLRUCache[string, int](0)
	z.Put("x", 1)
	if z.Len() != 0 {
		t.Fatalf("zero-cap cache Len = %d, want 0", z.Len())
	}
	if _, ok := z.Get("x"); ok {
		t.Fatal("zero-cap cache Get should return false")
	}
}

func TestScrub_ConcurrentSameCategoryMapNoCollision(t *testing.T) {
	sharedMap := filepath.Join(t.TempDir(), ".aits-oracle-map.json")
	r := testRoE(t)

	scA, err := New(Options{RoE: r, MapPath: sharedMap, Policy: roe.CloudPolicyPseudonymize})
	if err != nil {
		t.Fatal(err)
	}
	scB, err := New(Options{RoE: r, MapPath: sharedMap, Policy: roe.CloudPolicyPseudonymize})
	if err != nil {
		t.Fatal(err)
	}

	var resA, resB Result
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		resA = scA.Scrub("target A 10.10.20.14")
	}()
	go func() {
		defer wg.Done()
		resB = scB.Scrub("target B 10.10.20.15")
	}()
	wg.Wait()

	if resA.Blocked || resB.Blocked {
		t.Fatalf("unexpected block: A=%+v B=%+v", resA, resB)
	}
	if resA.Scrubbed == "target A "+strings.TrimPrefix(resB.Scrubbed, "target B ") {
		t.Fatalf("concurrent scrubbers collided on same IP alias: A=%q B=%q", resA.Scrubbed, resB.Scrubbed)
	}

	reloaded, err := New(Options{RoE: r, MapPath: sharedMap, Policy: roe.CloudPolicyPseudonymize})
	if err != nil {
		t.Fatal(err)
	}
	gotA := reloaded.Rehydrate(resA.Scrubbed)
	gotB := reloaded.Rehydrate(resB.Scrubbed)
	if gotA != "target A 10.10.20.14" || gotB != "target B 10.10.20.15" {
		t.Fatalf("rehydration lost mapping: gotA=%q gotB=%q", gotA, gotB)
	}
}

func TestScrub_RehydrateCombinedRegexPrefixesAndInvalidation(t *testing.T) {
	sc, err := New(Options{RoE: testRoE(t), Policy: roe.CloudPolicyPseudonymize})
	if err != nil {
		t.Fatal(err)
	}

	// Inject prefix-overlapping aliases (IP_1 vs IP_10) to verify longest-first alternation.
	sc.mu.Lock()
	sc.data.Reverse["IP_1"] = "10.10.20.1"
	sc.data.Reverse["IP_10"] = "10.10.20.10"
	sc.reverseGen++
	sc.mu.Unlock()

	if got := sc.Rehydrate("hosts IP_10 and IP_1"); got != "hosts 10.10.20.10 and 10.10.20.1" {
		t.Fatalf("prefix alias collision in Rehydrate: got %q", got)
	}

	// Adding new alias via Scrub must invalidate the cached Rehydrate regex.
	res := sc.Scrub("new host 10.10.20.99")
	if res.Blocked {
		t.Fatalf("unexpected block: %s", res.Reason)
	}
	combined := "IP_10, IP_1, and " + strings.TrimPrefix(res.Scrubbed, "new host ")
	if got := sc.Rehydrate(combined); got != "10.10.20.10, 10.10.20.1, and 10.10.20.99" {
		t.Fatalf("cached regex failed to update after new alias: got %q", got)
	}
}
