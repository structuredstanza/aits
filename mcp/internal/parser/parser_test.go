package parser

import (
	"strings"
	"testing"
)

const sampleNmapXML = `<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -sC -sV -oX - 10.10.10.10">
  <host>
    <status state="up" reason="echo-reply"/>
    <address addr="10.10.10.10" addrtype="ipv4"/>
    <hostnames><hostname name="dc01.acme.local" type="PTR"/></hostnames>
    <ports>
      <port protocol="tcp" portid="80">
        <state state="open" reason="syn-ack"/>
        <service name="http" product="Apache httpd" version="2.4.57" extrainfo="Debian"/>
        <script id="http-title" output="ACME Intranet Portal"/>
      </port>
      <port protocol="tcp" portid="445">
        <state state="open" reason="syn-ack"/>
        <service name="microsoft-ds" product="Windows Server 2022"/>
      </port>
      <port protocol="tcp" portid="22">
        <state state="closed" reason="reset"/>
        <service name="ssh"/>
      </port>
    </ports>
    <os><osmatch name="Microsoft Windows Server 2022" accuracy="96"/></os>
  </host>
  <host>
    <status state="down" reason="no-response"/>
    <address addr="10.10.10.11" addrtype="ipv4"/>
  </host>
</nmaprun>`

const sampleFfufJSON = `{
  "commandline": "ffuf -u http://10.10.10.10/FUZZ -w common.txt -o out.json",
  "results": [
    {
      "input": {"FUZZ": "admin"},
      "status": 301,
      "length": 178,
      "words": 10,
      "lines": 5,
      "redirectlocation": "http://10.10.10.10/admin/",
      "url": "http://10.10.10.10/admin"
    },
    {
      "input": {"FUZZ": "api"},
      "status": 200,
      "length": 4096,
      "words": 210,
      "lines": 42,
      "url": "http://10.10.10.10/api"
    }
  ]
}`

const sampleNucleiJSONL = `{"template-id":"http-missing-security-headers","matcher-name":"x-frame-options","host":"http://10.10.10.10","matched-at":"http://10.10.10.10","info":{"name":"HTTP Missing Security Headers","severity":"info"}}
{"template-id":"cve-2023-22515","host":"http://10.10.10.10","matched-at":"http://10.10.10.10/setup/setupadministrator.action","info":{"name":"Atlassian Confluence Broken Access Control","severity":"critical"}}
{"template-id":"exposed-git-config","host":"http://10.10.10.10","matched-at":"http://10.10.10.10/.git/config","info":{"name":"Git Config File Exposure","severity":"medium"}}
`

const sampleNetExec = `
banner noise line that should be ignored
` + "\x1b[1;34mSMB\x1b[0m         10.10.10.10     445    DC01             [*] Windows 10 / Server 2022 Build 20348 x64 (name:DC01) (domain:acme.local) (signing:True) (SMBv1:False)" + `
SMB         10.10.10.11     445    SRV01            [*] Windows Server 2019 (name:SRV01) (domain:acme.local) (signing:False) (SMBv1:False)
SMB         10.10.10.11     445    SRV01            [+] acme.local\jdoe:Winter2026! (Pwn3d!)
SMB         10.10.10.12     445    WKSTN01          [-] acme.local\jdoe:Winter2026! STATUS_LOGON_FAILURE
SMB         10.10.10.11     445    SRV01            [+] acme.local\jdoe:Winter2026! (Pwn3d!)
`

func TestSummarizeNmap(t *testing.T) {
	s := Summarize("nmap", sampleNmapXML, 8192)
	if s.Format != "nmap" {
		t.Fatalf("expected format nmap, got %q", s.Format)
	}
	if s.Truncated {
		t.Fatalf("did not expect truncation")
	}
	if s.RawBytes != len(sampleNmapXML) {
		t.Fatalf("expected raw_bytes=%d, got %d", len(sampleNmapXML), s.RawBytes)
	}
	for _, want := range []string{"10.10.10.10", "dc01.acme.local", "80/tcp", "Apache httpd 2.4.57", "445/tcp", "http-title: ACME Intranet Portal"} {
		if !strings.Contains(s.Text, want) {
			t.Errorf("expected nmap summary to contain %q, got:\n%s", want, s.Text)
		}
	}
	if strings.Contains(s.Text, "22/tcp") {
		t.Errorf("expected closed port 22/tcp to be excluded, got:\n%s", s.Text)
	}
	if strings.Contains(s.Text, "10.10.10.11") {
		t.Errorf("expected down host 10.10.10.11 to be excluded, got:\n%s", s.Text)
	}
	if s.Metadata["hosts_up"] != 1 || s.Metadata["open_ports"] != 2 {
		t.Errorf("unexpected metadata: %#v", s.Metadata)
	}
}

func TestSummarizeFfuf(t *testing.T) {
	s := Summarize("ffuf", sampleFfufJSON, 8192)
	if s.Format != "ffuf" {
		t.Fatalf("expected format ffuf, got %q", s.Format)
	}
	if !strings.Contains(s.Text, "2 matches") {
		t.Errorf("expected 2 matches, got:\n%s", s.Text)
	}
	// Status 200 should be sorted before 301.
	idx200 := strings.Index(s.Text, "http://10.10.10.10/api")
	idx301 := strings.Index(s.Text, "http://10.10.10.10/admin -> http://10.10.10.10/admin/")
	if idx200 < 0 || idx301 < 0 || idx200 >= idx301 {
		t.Errorf("expected 200 /api before 301 /admin redirect, got:\n%s", s.Text)
	}
	if s.Metadata["total_results"] != 2 {
		t.Errorf("unexpected metadata: %#v", s.Metadata)
	}
}

func TestSummarizeNuclei(t *testing.T) {
	s := Summarize("nuclei", sampleNucleiJSONL, 8192)
	if s.Format != "nuclei" {
		t.Fatalf("expected format nuclei, got %q", s.Format)
	}
	idxCrit := strings.Index(s.Text, "[CRITICAL]")
	idxMed := strings.Index(s.Text, "[MEDIUM]")
	idxInfo := strings.Index(s.Text, "[INFO]")
	if idxCrit < 0 || idxMed < 0 || idxInfo < 0 {
		t.Fatalf("missing severity groups in:\n%s", s.Text)
	}
	if !(idxCrit < idxMed && idxMed < idxInfo) {
		t.Errorf("expected severity order CRITICAL < MEDIUM < INFO, got:\n%s", s.Text)
	}
	if !strings.Contains(s.Text, "cve-2023-22515") || !strings.Contains(s.Text, "http-missing-security-headers:x-frame-options") {
		t.Errorf("missing expected findings:\n%s", s.Text)
	}
	if s.Metadata["total_findings"] != 3 {
		t.Errorf("unexpected metadata: %#v", s.Metadata)
	}
}

func TestSummarizeNetExec(t *testing.T) {
	s := Summarize("netexec", sampleNetExec, 8192)
	if s.Format != "netexec" {
		t.Fatalf("expected format netexec, got %q", s.Format)
	}
	if strings.Contains(s.Text, "banner noise") {
		t.Errorf("expected banner noise to be stripped")
	}
	if strings.Contains(s.Text, "\x1b[") {
		t.Errorf("expected ANSI escape sequences to be stripped")
	}
	if strings.Count(s.Text, "(Pwn3d!)") != 1 {
		t.Errorf("expected duplicate Pwn3d! line to be deduplicated, got:\n%s", s.Text)
	}
	if s.Metadata["pwned_count"] != 1 || s.Metadata["signing_false_count"] != 1 || s.Metadata["error_count"] != 1 {
		t.Errorf("unexpected metadata: %#v", s.Metadata)
	}
}

func TestSummarizeAutoDetect(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want string
	}{
		{"nmap", sampleNmapXML, "nmap"},
		{"ffuf", sampleFfufJSON, "ffuf"},
		{"nuclei", sampleNucleiJSONL, "nuclei"},
		{"netexec", sampleNetExec, "netexec"},
		{"raw", "plain text output\nline 2\nline 3", "raw"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := Summarize("auto", tc.raw, 8192)
			if s.Format != tc.want {
				t.Errorf("auto-detect %s: want %q, got %q", tc.name, tc.want, s.Format)
			}
		})
	}
}

func TestSummarizeTruncation(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 200; i++ {
		b.WriteString("line-payload-0123456789abcdefghijklmnopqrstuvwxyz\n")
	}
	raw := b.String()

	s := Summarize("raw", raw, 512)
	if !s.Truncated {
		t.Fatalf("expected Truncated=true")
	}
	if len(s.Text) > 512 {
		t.Fatalf("expected len(Text) <= 512, got %d", len(s.Text))
	}
	if !strings.Contains(s.Text, "[truncated ") {
		t.Errorf("expected truncation marker in text: %q", s.Text)
	}
	if !strings.HasPrefix(s.Text, "line-payload-") {
		t.Errorf("expected head to be preserved")
	}
	if !strings.HasSuffix(strings.TrimSpace(s.Text), "0123456789abcdefghijklmnopqrstuvwxyz") {
		t.Errorf("expected tail to be preserved, got tail: %q", s.Text[len(s.Text)-40:])
	}
}

func TestSummarizeMalformedInputsFallback(t *testing.T) {
	if s := Summarize("nmap", "<not-valid-xml", 4096); s.Metadata["parse_error"] == nil {
		t.Errorf("expected parse_error for invalid nmap XML")
	}
	if s := Summarize("ffuf", "{not-json", 4096); s.Metadata["parse_error"] == nil {
		t.Errorf("expected parse_error for invalid ffuf JSON")
	}
	if s := Summarize("nuclei", "not-jsonl-at-all\n", 4096); s.Metadata["parse_errors"] == nil {
		t.Errorf("expected parse_errors for invalid nuclei JSONL")
	}
}

func TestSummarizeNmapHostScript(t *testing.T) {
	xmlInput := `<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap">
  <host>
    <status state="up"/>
    <address addr="10.10.20.10" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="445"><state state="open"/><service name="microsoft-ds"/></port>
    </ports>
    <hostscript>
      <script id="smb-os-discovery" output="OS: Windows Server 2022&#xa;Computer name: DC01"/>
      <script id="smb2-security-mode" output="Message signing enabled and required"/>
    </hostscript>
  </host>
</nmaprun>`
	s := Summarize("nmap", xmlInput, 8192)
	for _, want := range []string{"HOST SCRIPTS", "smb-os-discovery", "Windows Server 2022 | Computer name: DC01", "smb2-security-mode"} {
		if !strings.Contains(s.Text, want) {
			t.Fatalf("H3.5: expected %q in nmap hostscript output, got:\n%s", want, s.Text)
		}
	}
}
