package kb

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseToolManifest_ValidAndInvalid(t *testing.T) {
	validJSON := []byte(`{
		"schema_version": 1,
		"image": "aits/custom-web:latest",
		"base": "aits/base:latest",
		"generated_at": "2026-12-28T22:00:00Z",
		"tools": [
			{
				"name": "nuclei",
				"source": "go",
				"package": "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest",
				"binary_path": "/opt/tools/bin/nuclei",
				"category": "custom",
				"noise_score": 55
			}
		]
	}`)
	m, err := ParseToolManifest(validJSON)
	if err != nil {
		t.Fatalf("ParseToolManifest valid failed: %v", err)
	}
	if m.SchemaVersion != 1 || m.Image != "aits/custom-web:latest" || len(m.Tools) != 1 || m.Tools[0].Name != "nuclei" {
		t.Fatalf("unexpected parsed manifest: %+v", m)
	}

	emptyToolsV1 := []byte(`{"schema_version": 1, "image": "aits/base:latest", "tools": []}`)
	if mEmpty, err := ParseToolManifest(emptyToolsV1); err != nil || len(mEmpty.Tools) != 0 {
		t.Fatalf("expected empty tools slice with schema_version 1 to succeed, got m=%+v err=%v", mEmpty, err)
	}

	invalidCases := []struct {
		name string
		data string
	}{
		{"empty", ""},
		{"bad_json", "{not-json"},
		{"zero_version", `{"schema_version": 0, "tools": [{"name": "customprobe-h4"}]}`},
		{"missing_tools", `{"schema_version": 1, "image": "aits/custom:latest"}`},
		{"empty_tools_v2", `{"schema_version": 2, "image": "aits/custom:latest", "tools": []}`},
	}
	for _, tc := range invalidCases {
		if _, err := ParseToolManifest([]byte(tc.data)); err == nil {
			t.Errorf("%s: expected ParseToolManifest error, got nil", tc.name)
		}
	}
}

func TestMergeToolManifest_MatchingPrecedenceBenignAndLint(t *testing.T) {
	idx := DefaultIndex()
	nmapBefore := len(idx.byTool["nmap"])
	ffufBefore := len(idx.byTool["ffuf"])
	if nmapBefore == 0 || ffufBefore == 0 {
		t.Fatal("expected nmap and ffuf to exist in DefaultIndex")
	}

	m := &ToolManifest{
		SchemaVersion: 1,
		Image:         "aits/custom-web:latest",
		Tools: []ManifestTool{
			{Name: "customprobe-h4", Source: "go", Category: "custom"},                 // defaults to 55
			{Name: "/opt/tools/bin/CustomScript.py", Source: "pip", NoiseScore: 150}, // clamped to 95
			{Name: "quietprobe", Source: "cargo", NoiseScore: 5},                     // clamped to 10
			{Name: "nmap", Source: "apt", NoiseScore: 15},                            // must NOT overwrite curated
			{Name: "ffuf", Source: "go", NoiseScore: 20},                             // must NOT overwrite curated
			{Name: "ls", Source: "apt", NoiseScore: 50},                              // benign -> skipped
			{Name: "bash", Source: "apt", NoiseScore: 50},                            // benign -> skipped
			{Name: "jq", Source: "apt", NoiseScore: 50},                              // benign -> skipped
			{Name: "curl", Source: "apt", NoiseScore: 50},                            // benign -> skipped
			{Name: "bad token", Source: "go", NoiseScore: 50},                        // whitespace -> rejected
			{Name: "x", Source: "go", NoiseScore: 50},                                // len < 2 -> rejected
		},
	}

	added := idx.MergeToolManifest(m)
	if added != 3 {
		t.Fatalf("MergeToolManifest added = %d, want 3", added)
	}

	// Custom tool matches at command position with default NoiseScore == 55.
	matches := idx.AnalyzeCommand("customprobe-h4 -t 10.10.20.5")
	if len(matches) == 0 {
		t.Fatal("expected customprobe-h4 to match at command position")
	}
	if matches[0].Tool != "customprobe-h4" || matches[0].NoiseScore != 55 || matches[0].ID != "manifest:aits-custom-web-latest:customprobe-h4" {
		t.Fatalf("unexpected match for customprobe-h4: %+v", matches[0])
	}

	// Custom tool does NOT match when appearing only as a filename/argument.
	if argMatches := idx.AnalyzeCommand("echo customprobe-h4"); len(argMatches) != 0 {
		t.Fatalf("expected 0 matches for argument-only echo customprobe-h4, got %+v", argMatches)
	}

	// Normalized .py script + clamped NoiseScore (95 / 10).
	pyMatches := idx.AnalyzeCommand("customscript --target 10.10.20.5")
	if len(pyMatches) == 0 || pyMatches[0].NoiseScore != 95 {
		t.Fatalf("expected customscript match with clamped NoiseScore 95, got %+v", pyMatches)
	}
	quietMatches := idx.AnalyzeCommand("quietprobe 10.10.20.5")
	if len(quietMatches) == 0 || quietMatches[0].NoiseScore != 10 {
		t.Fatalf("expected quietprobe match with clamped NoiseScore 10, got %+v", quietMatches)
	}

	// Curated/taxonomy rules for nmap & ffuf were NOT overwritten or duplicated.
	if len(idx.byTool["nmap"]) != nmapBefore || len(idx.byTool["ffuf"]) != ffufBefore {
		t.Fatalf("curated tools altered: nmap %d->%d ffuf %d->%d", nmapBefore, len(idx.byTool["nmap"]), ffufBefore, len(idx.byTool["ffuf"]))
	}

	// Ubiquitous benign tools were NOT added.
	for _, benign := range []string{"ls", "bash", "jq", "curl"} {
		for _, pos := range idx.byTool[benign] {
			if idx.rules[pos].rule.Source == "tool-manifest:aits/custom-web:latest" {
				t.Fatalf("benign tool %q should have been skipped", benign)
			}
		}
	}

	// LintIndex must report 0 issues after merging custom tool manifests.
	if issues := LintIndex(idx); len(issues) != 0 {
		t.Fatalf("expected 0 LintIndex issues after MergeToolManifest, got %+v", issues)
	}
}

func TestMergeToolManifestDir_And_LoadIndexJSON(t *testing.T) {
	idx := DefaultIndex()

	// Nonexistent directory returns (0, nil).
	n, err := idx.MergeToolManifestDir(filepath.Join(t.TempDir(), "does-not-exist"))
	if err != nil || n != 0 {
		t.Fatalf("MergeToolManifestDir missing dir = (%d, %v), want (0, nil)", n, err)
	}

	dir := t.TempDir()
	m1 := `{"schema_version":1,"image":"aits/img1:v1","tools":[{"name":"alpha-probe","source":"go","noise_score":60}]}`
	m2 := `{"schema_version":1,"image":"aits/img2:v1","tools":[{"name":"beta-probe","source":"cargo","noise_score":72},{"name":"alpha-probe","source":"go","noise_score":20}]}`
	if err := os.WriteFile(filepath.Join(dir, "01.json"), []byte(m1), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "02.json"), []byte(m2), 0o600); err != nil {
		t.Fatal(err)
	}
	// Non-JSON files are ignored.
	if err := os.WriteFile(filepath.Join(dir, "README.txt"), []byte("ignore"), 0o600); err != nil {
		t.Fatal(err)
	}

	n, err = idx.MergeToolManifestDir(dir)
	if err != nil {
		t.Fatalf("MergeToolManifestDir failed: %v", err)
	}
	if n != 2 {
		t.Fatalf("MergeToolManifestDir added = %d, want 2", n)
	}
	if m := idx.AnalyzeCommand("alpha-probe 10.10.20.5"); len(m) == 0 || m[0].NoiseScore != 60 {
		t.Fatalf("expected alpha-probe NoiseScore 60 from sorted 01.json, got %+v", m)
	}
	if m := idx.AnalyzeCommand("beta-probe 10.10.20.5"); len(m) == 0 || m[0].NoiseScore != 72 {
		t.Fatalf("expected beta-probe NoiseScore 72 from 02.json, got %+v", m)
	}

	// LoadIndex / LoadDir also support ToolManifest JSON files cleanly without overwriting curated tools.
	manifestFile := filepath.Join(t.TempDir(), "tool-manifest.json")
	if err := os.WriteFile(manifestFile, []byte(`{"schema_version":1,"image":"aits/ext:v1","tools":[{"name":"gamma-probe","source":"go","noise_score":55},{"name":"nmap","source":"apt","noise_score":10}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	loadedIdx, err := LoadIndex(manifestFile)
	if err != nil {
		t.Fatalf("LoadIndex(manifest) failed: %v", err)
	}
	if m := loadedIdx.AnalyzeCommand("gamma-probe -u https://target"); len(m) == 0 || m[0].NoiseScore != 55 {
		t.Fatalf("expected gamma-probe match via LoadIndex, got %+v", m)
	}
	if issues := LintIndex(loadedIdx); len(issues) != 0 {
		t.Fatalf("expected 0 LintIndex issues via LoadIndex(manifest), got %+v", issues)
	}
}
