package kb

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDefaultIndex_AnalyzeCommand(t *testing.T) {
	idx := DefaultIndex()
	if idx == nil {
		t.Fatal("DefaultIndex() returned nil")
	}
	if matches := idx.AnalyzeCommand(""); len(matches) != 0 {
		t.Fatalf("expected 0 matches for empty command, got %d", len(matches))
	}

	// Stealth nmap should stay <= 40 noise and NOT trigger aggressive rule.
	stealth := idx.AnalyzeCommand("nmap -sS -T2 -p 22,443 10.10.20.14")
	if len(stealth) == 0 {
		t.Fatal("expected match for stealth nmap")
	}
	if stealth[0].NoiseScore > 40 {
		t.Fatalf("expected stealth nmap noise <= 40, got %d (%s)", stealth[0].NoiseScore, stealth[0].ID)
	}

	// Aggressive nmap should trigger high-noise rule and NOT stealth rule.
	agg := idx.AnalyzeCommand("nmap -A -T5 10.10.20.14")
	if len(agg) == 0 {
		t.Fatal("expected match for aggressive nmap")
	}
	if agg[0].NoiseScore < 75 {
		t.Fatalf("expected aggressive nmap noise >= 75, got %d", agg[0].NoiseScore)
	}
	for _, m := range agg {
		if m.ID == "aits-nmap-low-rate" {
			t.Fatal("aggressive nmap should be excluded from aits-nmap-low-rate")
		}
	}

	// Standard authorized assessment tools coverage.
	cases := []struct {
		cmd      string
		minNoise int
		wantID   string
	}{
		{"masscan 10.10.20.0/24 -p80,443 --rate 1000", 85, "aits-masscan-high-rate"},
		{"impacket-psexec acme.local/svc@10.10.20.14", 85, "aits-impacket-psexec"},
		{"impacket-secretsdump acme.local/admin@10.10.20.14", 90, "aits-impacket-secretsdump"},
		{"impacket-GetUserSPNs acme.local/user -dc-ip 10.10.20.10", 65, "aits-impacket-getuserspns"},
		{"nxc smb 10.10.20.0/24", 70, "aits-netexec-audit"},
		{"certipy find -u user@acme.local -dc-ip 10.10.20.10", 50, "aits-certipy-adcs"},
		{"bloodhound-python -d acme.local -c All", 75, "aits-bloodhound-python"},
		{"ffuf -u https://app.acme.local/FUZZ -w wordlist.txt", 65, "aits-ffuf-web-fuzz"},
		{"nuclei -u https://app.acme.local", 70, "aits-nuclei-scan"},
		{"sqlmap -u https://app.acme.local/item?id=1 --batch", 85, "aits-sqlmap-scan"},
		{"ligolo-ng -connect 10.10.20.5:11601", 50, "aits-ligolo-ng-tunnel"},
		{"chisel client 10.10.20.5:8000 R:socks", 50, "aits-chisel-tunnel"},
		{"powershell.exe -enc SQBFAFgA", 80, "aits-win-encoded-powershell"},
		{"whoami", 10, "aits-linux-admin-discovery"},
	}

	for _, tc := range cases {
		matches := idx.AnalyzeCommand(tc.cmd)
		if len(matches) == 0 {
			t.Errorf("command %q: expected at least 1 match, got 0", tc.cmd)
			continue
		}
		if matches[0].NoiseScore < tc.minNoise {
			t.Errorf("command %q: top noise = %d, want >= %d", tc.cmd, matches[0].NoiseScore, tc.minNoise)
		}
		found := false
		for _, m := range matches {
			if m.ID == tc.wantID {
				found = true
				if len(m.MitreIDs) == 0 {
					t.Errorf("rule %s missing MitreIDs", m.ID)
				}
				if len(m.Detections) == 0 {
					t.Errorf("rule %s missing Detections", m.ID)
				}
				if len(m.SaferAlternatives) == 0 {
					t.Errorf("rule %s missing SaferAlternatives", m.ID)
				}
			}
		}
		if !found {
			t.Errorf("command %q: expected rule %q in matches %+v", tc.cmd, tc.wantID, matches)
		}
		// Verify descending NoiseScore order.
		for i := 1; i < len(matches); i++ {
			if matches[i].NoiseScore > matches[i-1].NoiseScore {
				t.Errorf("command %q: matches not sorted descending by NoiseScore", tc.cmd)
			}
		}
	}
}

func TestDefaultIndex_Search(t *testing.T) {
	idx := DefaultIndex()

	// MITRE ID search
	res := idx.Search("T1046", 5)
	if len(res) == 0 {
		t.Fatal("expected matches for T1046")
	}
	if len(res) > 5 {
		t.Fatalf("limit not respected: got %d", len(res))
	}

	// Keyword search
	ps := idx.Search("psexec", 5)
	if len(ps) == 0 || ps[0].ID != "aits-impacket-psexec" {
		t.Fatalf("expected top match aits-impacket-psexec for 'psexec', got %+v", ps)
	}

	// Limit of 2 on empty query returns top 2 by noise score
	top := idx.Search("", 2)
	if len(top) != 2 {
		t.Fatalf("expected 2 results for empty query with limit 2, got %d", len(top))
	}
	if top[0].NoiseScore < top[1].NoiseScore {
		t.Fatalf("expected descending noise order for empty query")
	}
}

func TestLoadDir_RepoKBFiles(t *testing.T) {
	kbDir := filepath.Join("..", "..", "kb")
	idx, err := LoadDir(kbDir)
	if err != nil {
		t.Fatalf("LoadDir(%q) failed: %v", kbDir, err)
	}

	// Should include merged rules from tool-profiles.yml and sigma-core.yml.
	m := idx.Search("profile-nmap-stealth", 5)
	if len(m) == 0 {
		t.Fatal("expected profile-nmap-stealth loaded from opsec/kb/tool-profiles.yml")
	}
	sig := idx.Search("sigma-aits-linux-crontab", 5)
	if len(sig) == 0 {
		t.Fatal("expected sigma-aits-linux-crontab loaded from opsec/kb/sigma-core.yml")
	}

	// Error cases
	if _, err := LoadDir(filepath.Join(t.TempDir(), "does-not-exist")); err == nil {
		t.Fatal("expected error for missing directory")
	}
	tmpFile := filepath.Join(t.TempDir(), "file.txt")
	if err := os.WriteFile(tmpFile, []byte("hi"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadDir(tmpFile); err == nil {
		t.Fatal("expected error when path is a file, not directory")
	}
}

func TestCompileBundle_STIXSigmaAndProfiles(t *testing.T) {
	srcDir := t.TempDir()
	outDir := t.TempDir()
	outPath := filepath.Join(outDir, "opsec-bundle.json")

	// 1. MITRE ATT&CK STIX JSON fixture
	stixJSON := `{
  "type": "bundle",
  "objects": [
    {
      "type": "attack-pattern",
      "name": "Network Service Discovery",
      "x_mitre_data_sources": ["Network Traffic: Network Traffic Flow", "Command: Command Execution"],
      "external_references": [{"source_name": "mitre-attack", "external_id": "T1046"}],
      "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "discovery"}]
    },
    {
      "type": "attack-pattern",
      "name": "Deprecated Technique",
      "revoked": true,
      "external_references": [{"source_name": "mitre-attack", "external_id": "T9999"}]
    }
  ]
}`
	if err := os.WriteFile(filepath.Join(srcDir, "mitre.json"), []byte(stixJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	// 2. SigmaHQ YAML fixture
	sigmaYAML := `title: Custom Test Scanner
id: sigma-custom-scanner
description: Detects custom-scan invocation.
logsource:
  product: linux
  category: process_creation
detection:
  selection:
    CommandLine|contains:
      - 'custom-scan --fast'
  condition: selection
level: high
tags:
  - attack.discovery
  - attack.t1046
safer_alternatives:
  - Use custom-scan --slow
`
	if err := os.WriteFile(filepath.Join(srcDir, "sigma.yml"), []byte(sigmaYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	// 3. AITS Tool Profile YAML fixture
	profileYAML := `rules:
  - id: custom-tool-rule
    name: Custom Tool Rule
    tool: mytool
    severity: medium
    noise_score: 55
    patterns: ["--audit"]
    mitre_ids: [T1046]
    detections: ["Audit log entry"]
    safer_alternatives: ["Use --dry-run"]
`
	if err := os.WriteFile(filepath.Join(srcDir, "profile.yml"), []byte(profileYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	count, err := CompileBundle(srcDir, outPath)
	if err != nil {
		t.Fatalf("CompileBundle failed: %v", err)
	}
	if count != 2 {
		t.Fatalf("compiled rule count = %d, want 2", count)
	}

	fi, err := os.Stat(outPath)
	if err != nil {
		t.Fatalf("stat bundle: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("bundle perms = %o, want 0600", fi.Mode().Perm())
	}

	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	var bundle Bundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		t.Fatalf("unmarshal bundle: %v", err)
	}
	if len(bundle.Techniques) != 1 {
		t.Fatalf("expected 1 non-revoked MITRE technique, got %d", len(bundle.Techniques))
	}
	if _, ok := bundle.Techniques["T1046"]; !ok {
		t.Fatal("expected T1046 in compiled techniques")
	}

	// Verify MITRE STIX enrichment was appended to rule detections.
	enriched := false
	for _, r := range bundle.Rules {
		for _, d := range r.Detections {
			if strings.Contains(d, "MITRE ATT&CK T1046: Network Service Discovery") {
				enriched = true
			}
		}
	}
	if !enriched {
		t.Fatal("expected compiled rules to be enriched with MITRE ATT&CK T1046 metadata")
	}

	// Verify compiled bundle round-trips cleanly through LoadDir.
	idx, err := LoadDir(outDir)
	if err != nil {
		t.Fatalf("LoadDir(outDir) failed: %v", err)
	}
	hits := idx.AnalyzeCommand("mytool --audit target")
	if len(hits) == 0 || hits[0].ID != "custom-tool-rule" {
		t.Fatalf("expected custom-tool-rule match after loading compiled bundle, got %+v", hits)
	}
}
