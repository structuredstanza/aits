package report

import (
	"encoding/csv"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGenerate_CSVFormulaInjectionAndMaskedCredsAndHTMLXSS(t *testing.T) {
	tmp := t.TempDir()
	ws := filepath.Join(tmp, "workspaces", "acme")
	sent := filepath.Join(tmp, "sentinel", "acme")
	if err := os.MkdirAll(ws, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(sent, 0o750); err != nil {
		t.Fatal(err)
	}

	histJSON := `{
  "version": 1,
  "next_cred_id": 2,
  "next_host_id": 2,
  "creds": [
    {"id": "C-1", "username": "svc_sql<script>alert(1)</script>", "password": "SuperSecretPassword123!", "nt_hash": "aad3b435b51404eeaad3b435b51404ee", "domain": "ACME", "service": "mssql", "notes": "kerberoasted"}
  ],
  "hosts": [
    {"id": "H-1", "ip": "10.10.10.5", "hostname": "dc01.acme.local", "role": "DC", "os": "Windows Server 2022", "notes": "primary"}
  ]
}`
	if err := os.WriteFile(filepath.Join(ws, ".aits-history.json"), []byte(histJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	traceNDJSON := strings.Join([]string{
		`{"event_id":"ev1","timestamp_start":"2026-12-29T10:00:00Z","container_name":"aits-acme","agent_id":"ag1","shell_type":"fish","raw_command":"=cmd|'/C calc'!A0","resolved_command":"=cmd|'/C calc'!A0","exit_code":0,"opsec_decision_id":"dec-1","opsec_noise_score":35,"artifact_id":"art-1","event_hash":"abc123"}`,
		`{"event_id":"ev2","timestamp_start":"2026-12-29T10:05:00Z","container_name":"aits-acme","shell_type":"zsh","resolved_command":"+1+1","exit_code":1,"opsec_decision_id":"dec-2"}`,
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(sent, "logs.json"), []byte(traceNDJSON), 0o640); err != nil {
		t.Fatal(err)
	}

	auditNDJSON := strings.Join([]string{
		`{"decision_id":"dec-1","timestamp":"2026-12-29T10:00:00Z","verdict":"allow","noise_score":35,"mitre_ids":["T1558.003","T1087"],"container":"aits-acme"}`,
		`{"decision_id":"dec-2","timestamp":"2026-12-29T10:05:00Z","verdict":"deny","noise_score":80,"mitre_ids":["T1558.003"],"container":"aits-acme"}`,
		`{"decision_id":"dec-3","timestamp":"2026-12-29T10:06:00Z","verdict":"allow","noise_score":10,"mitre_ids":["T1003"],"container":"aits-other"}`,
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(tmp, "opsec-audit.ndjson"), []byte(auditNDJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	outDir := filepath.Join(tmp, "out")
	sum, err := Generate(Options{
		Engagement: "acme",
		Format:     "all",
		OutDir:     outDir,
		BaseDir:    tmp,
	})
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if len(sum.WrittenFiles) != 3 {
		t.Fatalf("expected 3 written files, got %v", sum.WrittenFiles)
	}

	// Verify CSV formula injection protection & decision correlation.
	csvFile, err := os.Open(filepath.Join(outDir, "soc-deconfliction.csv"))
	if err != nil {
		t.Fatal(err)
	}
	defer csvFile.Close()
	rows, err := csv.NewReader(csvFile).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 {
		t.Fatalf("expected header + 2 rows, got %d", len(rows))
	}
	if rows[1][6] != "allow" || rows[1][7] != "'=cmd|'/C calc'!A0" {
		t.Errorf("unexpected row 1: %v", rows[1])
	}
	if rows[2][6] != "deny" || rows[2][7] != "'+1+1" || rows[2][5] != "80" {
		t.Errorf("unexpected row 2: %v", rows[2])
	}

	// Verify Markdown masks secrets and aggregates MITRE only for acme.
	mdBytes, err := os.ReadFile(filepath.Join(outDir, "engagement-report.md"))
	if err != nil {
		t.Fatal(err)
	}
	md := string(mdBytes)
	if strings.Contains(md, "SuperSecretPassword123!") || strings.Contains(md, "aad3b435b51404eeaad3b435b51404ee") {
		t.Fatalf("markdown report leaked plaintext password or NT hash!")
	}
	if !strings.Contains(md, "password+nt_hash:[MASKED]") || !strings.Contains(md, "dc01.acme.local") {
		t.Errorf("markdown missing expected masked cred or host:\n%s", md)
	}
	if !strings.Contains(md, "| T1558.003 | 2 |") || strings.Contains(md, "T1003") {
		t.Errorf("markdown MITRE breakdown incorrect:\n%s", md)
	}

	// Verify HTML escapes script tags and masks secrets.
	htmlBytes, err := os.ReadFile(filepath.Join(outDir, "engagement-report.html"))
	if err != nil {
		t.Fatal(err)
	}
	html := string(htmlBytes)
	if strings.Contains(html, "<script>alert(1)</script>") || strings.Contains(html, "SuperSecretPassword123!") {
		t.Fatalf("HTML report unescaped script or leaked password:\n%s", html)
	}
	if !strings.Contains(html, "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Errorf("expected HTML-escaped username in report:\n%s", html)
	}
}

func TestGenerate_HardeningRedactionCSVSanitizationChainAndTraversal(t *testing.T) {
	tmp := t.TempDir()

	// 1. Reject traversal engagement names.
	for _, bad := range []string{"../evil", "a/b", `a\b`, ".."} {
		if _, err := Generate(Options{Engagement: bad, BaseDir: tmp}); err == nil {
			t.Errorf("expected Generate(%q) to fail", bad)
		}
	}

	// 2. SanitizeCSVCell protects leading newline and whitespace-prefixed formulas.
	for _, tc := range []struct {
		in   string
		want string
	}{
		{"\n=cmd|'calc'!A0", "'\n=cmd|'calc'!A0"},
		{"  =SUM(A1:A2)", "'  =SUM(A1:A2)"},
		{" \t+1+1", "' \t+1+1"},
		{"safe command", "safe command"},
	} {
		if got := SanitizeCSVCell(tc.in); got != tc.want {
			t.Errorf("SanitizeCSVCell(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	// 3. Redact secrets from ResolvedCommand in soc-deconfliction.csv while preserving port specs;
	//    also verify ChainValid fails when unchained event precedes a chained event.
	ws := filepath.Join(tmp, "workspaces", "sec")
	sent := filepath.Join(tmp, "sentinel", "sec")
	if err := os.MkdirAll(ws, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(sent, 0o750); err != nil {
		t.Fatal(err)
	}
	histJSON := `{"version":1,"creds":[{"id":"c1","username":"admin","password":"VaultOnlySecret!99"}],"hosts":[]}`
	if err := os.WriteFile(filepath.Join(ws, ".aits-history.json"), []byte(histJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	// First event is unchained, second event has a valid self-hash with empty prev_event_hash -> ChainValid must be false.
	ev2 := sentinelEvent{
		EventID:         "ev2",
		TimestampStart:  "2026-12-29T10:01:00Z",
		ContainerName:   "aits-sec",
		ResolvedCommand: `nxc smb 10.0.0.1 -u admin -p 'S3cr3tPass!' -H 31d6cfe0d16ae931b73c59d7e0c089c0`,
	}
	h2, err := computeEventHash(ev2)
	if err != nil {
		t.Fatal(err)
	}
	ev2.EventHash = h2

	traceLines := strings.Join([]string{
		`{"event_id":"ev1","timestamp_start":"2026-12-29T10:00:00Z","container_name":"aits-sec","resolved_command":"nmap -p 445,3389 10.0.0.1 && curl -H 'Authorization: Bearer myjwttoken123' https://api.local && evil-tool --custom VaultOnlySecret!99"}`,
		`{"event_id":"ev2","timestamp_start":"2026-12-29T10:01:00Z","container_name":"aits-sec","resolved_command":"nxc smb 10.0.0.1 -u admin -p 'S3cr3tPass!' -H 31d6cfe0d16ae931b73c59d7e0c089c0","event_hash":"` + h2 + `"}`,
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(sent, "logs.json"), []byte(traceLines), 0o600); err != nil {
		t.Fatal(err)
	}

	outDir := filepath.Join(tmp, "out")
	sum, err := Generate(Options{Engagement: "sec", Format: "csv", OutDir: outDir, BaseDir: tmp})
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if sum.ChainValid {
		t.Errorf("expected ChainValid=false when unchained event precedes chained event")
	}

	csvRaw, err := os.ReadFile(filepath.Join(outDir, "soc-deconfliction.csv"))
	if err != nil {
		t.Fatal(err)
	}
	csvText := string(csvRaw)
	for _, secret := range []string{"S3cr3tPass!", "31d6cfe0d16ae931b73c59d7e0c089c0", "myjwttoken123", "VaultOnlySecret!99"} {
		if strings.Contains(csvText, secret) {
			t.Errorf("soc-deconfliction.csv leaked secret %q:\n%s", secret, csvText)
		}
	}
	if !strings.Contains(csvText, "nmap -p 445,3389 10.0.0.1") {
		t.Errorf("expected nmap port list preserved in CSV:\n%s", csvText)
	}
}

func TestLoadSentinelEvents_StrictVerifierParity(t *testing.T) {
	validEv1 := sentinelEvent{EventID: "ev1", TimestampStart: "2026-12-29T10:00:00Z", ContainerName: "aits-sec", ResolvedCommand: "id"}
	h1, err := computeEventHash(validEv1)
	if err != nil {
		t.Fatal(err)
	}
	validEv2 := sentinelEvent{EventID: "ev2", TimestampStart: "2026-12-29T10:01:00Z", ContainerName: "aits-sec", ResolvedCommand: "whoami", PrevEventHash: h1}
	h2, err := computeEventHash(validEv2)
	if err != nil {
		t.Fatal(err)
	}
	validLine1 := `{"event_id":"ev1","timestamp_start":"2026-12-29T10:00:00Z","container_name":"aits-sec","resolved_command":"id","event_hash":"` + h1 + `"}`
	validLine2 := `{"event_id":"ev2","timestamp_start":"2026-12-29T10:01:00Z","container_name":"aits-sec","resolved_command":"whoami","prev_event_hash":"` + h1 + `","event_hash":"` + h2 + `"}`

	cases := []struct {
		name      string
		content   string
		wantValid bool
	}{
		{
			name:      "valid hash chain",
			content:   validLine1 + "\n" + validLine2 + "\n",
			wantValid: true,
		},
		{
			name:      "unchained only log fails",
			content:   `{"event_id":"ev1","timestamp_start":"2026-12-29T10:00:00Z","container_name":"aits-sec","resolved_command":"id"}` + "\n",
			wantValid: false,
		},
		{
			name:      "case-insensitive duplicate json key fails",
			content:   `{"event_id":"ev1","EVENT_ID":"ev1","timestamp_start":"2026-12-29T10:00:00Z","container_name":"aits-sec","resolved_command":"id","event_hash":"` + h1 + `"}` + "\n",
			wantValid: false,
		},
		{
			name:      "unknown json field fails",
			content:   `{"event_id":"ev1","extra_unknown":"x","timestamp_start":"2026-12-29T10:00:00Z","container_name":"aits-sec","resolved_command":"id","event_hash":"` + h1 + `"}` + "\n",
			wantValid: false,
		},
		{
			name:      "trailing json token fails",
			content:   validLine1 + ` {"trailing":true}` + "\n",
			wantValid: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "logs.json")
			if err := os.WriteFile(p, []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}
			_, valid, _, errs, err := loadSentinelEvents(p)
			if err != nil {
				t.Fatalf("loadSentinelEvents error: %v", err)
			}
			if valid != tc.wantValid {
				t.Errorf("valid = %v, want %v (errs=%v)", valid, tc.wantValid, errs)
			}
		})
	}
}

func TestRedactCommandSecrets_ParityRules(t *testing.T) {
	cmd := strings.Join([]string{
		"echo '-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAsecret\n-----END RSA PRIVATE KEY-----'",
		"echo '-----BEGIN OPENSSH PRIVATE KEY-----'",
		"curl -H 'X-Key: AIzaSyDaGmWKa4JsXZ_HjGw7ISLn3namBG12345' https://maps.googleapis.com",
		"export ANTHROPIC=sk-ant-api03-1234567890abcdef OR=sk-or-v1-1234567890abcdef OA=sk-proj-1234567890abcdef",
		"git clone https://github_pat_11AAAAAA00000000000000_BBBBBBBBBBBBBB@github.com/org/repo.git",
		"echo AKIAIOSFODNN7EXAMPLE ASIAIOSFODNN7EXAMPLE AIDAIOSFODNN7EXAMPLE AROAIOSFODNN7EXAMPLE",
		"curl -u alice:CurlSecret1 --user bob:CurlSecret2 --user=carol:CurlSecret3 --proxy-user dave:ProxySecret4 https://api.local",
		"nxc smb 10.0.0.1 -u admin",
	}, " && ")

	got := redactCommandSecrets(cmd, nil)
	for _, secret := range []string{
		"MIIEowIBAAKCAQEAsecret",
		"-----BEGIN OPENSSH PRIVATE KEY-----",
		"AIzaSyDaGmWKa4JsXZ_HjGw7ISLn3namBG12345",
		"sk-ant-api03-1234567890abcdef",
		"sk-or-v1-1234567890abcdef",
		"sk-proj-1234567890abcdef",
		"github_pat_11AAAAAA00000000000000_BBBBBBBBBBBBBB",
		"AKIAIOSFODNN7EXAMPLE",
		"ASIAIOSFODNN7EXAMPLE",
		"AIDAIOSFODNN7EXAMPLE",
		"AROAIOSFODNN7EXAMPLE",
		"CurlSecret1",
		"CurlSecret2",
		"CurlSecret3",
		"ProxySecret4",
	} {
		if strings.Contains(got, secret) {
			t.Errorf("secret %q leaked in redacted output:\n%s", secret, got)
		}
	}
	if !strings.Contains(got, "nxc smb 10.0.0.1 -u admin") {
		t.Errorf("expected non-secret -u username preserved:\n%s", got)
	}
}
