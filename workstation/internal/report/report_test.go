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
