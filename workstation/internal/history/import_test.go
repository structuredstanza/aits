package history

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestParseNmapXML(t *testing.T) {
	xmlData := `<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap">
  <host>
    <status state="down" reason="no-response"/>
    <address addr="10.10.20.99" addrtype="ipv4"/>
  </host>
  <host>
    <status state="up" reason="syn-ack"/>
    <address addr="10.10.20.14" addrtype="ipv4"/>
    <address addr="00:11:22:33:44:55" addrtype="mac"/>
    <hostnames>
      <hostname name="dc01.acme.local" type="PTR"/>
    </hostnames>
    <ports>
      <port protocol="tcp" portid="88"><state state="open"/><service name="kerberos"/></port>
      <port protocol="tcp" portid="389"><state state="open"/><service name="ldap"/></port>
      <port protocol="tcp" portid="445"><state state="open"/><service name="microsoft-ds"/></port>
      <port protocol="tcp" portid="3389"><state state="closed"/><service name="ms-wbt-server"/></port>
    </ports>
    <os>
      <osmatch name="Microsoft Windows Server 2022" accuracy="98"/>
      <osmatch name="Microsoft Windows Server 2019" accuracy="91"/>
    </os>
  </host>
  <host>
    <status state="up" reason="syn-ack"/>
    <address addr="fd00::20" addrtype="ipv6"/>
    <hostnames>
      <hostname name="web01.acme.local" type="user"/>
    </hostnames>
    <ports>
      <port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port>
      <port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port>
    </ports>
  </host>
</nmaprun>`

	hosts, err := ParseNmapXML([]byte(xmlData))
	if err != nil {
		t.Fatalf("ParseNmapXML: %v", err)
	}
	if len(hosts) != 2 {
		t.Fatalf("expected 2 up hosts, got %d: %+v", len(hosts), hosts)
	}

	dc := hosts[0]
	if dc.IP != "10.10.20.14" || dc.Hostname != "dc01.acme.local" || dc.Role != "dc" || dc.OS != "Microsoft Windows Server 2022" {
		t.Fatalf("unexpected DC host: %+v", dc)
	}
	wantTags := []string{"88/tcp:kerberos", "389/tcp:ldap", "445/tcp:microsoft-ds"}
	if !reflect.DeepEqual(dc.Tags, wantTags) {
		t.Fatalf("dc.Tags = %v, want %v", dc.Tags, wantTags)
	}

	web := hosts[1]
	if web.IP != "fd00::20" || web.Hostname != "web01.acme.local" || web.Role != "web" {
		t.Fatalf("unexpected web host: %+v", web)
	}

	if _, err := ParseNmapXML([]byte("<invalid")); err == nil {
		t.Fatal("expected error for invalid XML")
	}
}

func TestParseGnmap(t *testing.T) {
	gnmapData := `# Nmap 7.94 scan initiated
Host: 10.10.20.14 (dc01.acme.local)	Status: Up
Host: 10.10.20.14 (dc01.acme.local)	Ports: 22/open/tcp//ssh///, 88/open/tcp//kerberos///, 389/open/tcp//ldap///, 999/closed/tcp//abyss///	OS: Windows Server 2022
Host: 10.10.20.25 ()	Ports: 8080/open/tcp//http-proxy///, 8443/open/tcp//https-alt///
Host: 10.10.20.99 ()	Status: Down
`
	hosts, err := ParseGnmap([]byte(gnmapData))
	if err != nil {
		t.Fatalf("ParseGnmap: %v", err)
	}
	if len(hosts) != 2 {
		t.Fatalf("expected 2 hosts, got %d: %+v", len(hosts), hosts)
	}
	if hosts[0].IP != "10.10.20.14" || hosts[0].Hostname != "dc01.acme.local" || hosts[0].Role != "dc" || hosts[0].OS != "Windows Server 2022" {
		t.Fatalf("unexpected gnmap host 0: %+v", hosts[0])
	}
	wantTags := []string{"22/tcp:ssh", "88/tcp:kerberos", "389/tcp:ldap"}
	if !reflect.DeepEqual(hosts[0].Tags, wantTags) {
		t.Fatalf("hosts[0].Tags = %v, want %v", hosts[0].Tags, wantTags)
	}
	if hosts[1].IP != "10.10.20.25" || hosts[1].Role != "web" {
		t.Fatalf("unexpected gnmap host 1: %+v", hosts[1])
	}
}

func TestParseNetExec(t *testing.T) {
	nxcData := "\x1b[1;34mSMB\x1b[0m         10.10.20.14     445    DC01             \x1b[1;34m[*]\x1b[0m Windows Server 2022 Build 20348 x64 (name:DC01) (domain:acme.local) (signing:True) (SMBv1:False)\n" +
		"\x1b[1;34mSMB\x1b[0m         10.10.20.14     445    DC01             \x1b[1;32m[+]\x1b[0m acme.local\\jdoe:Winter2026! \x1b[1;33m(Pwn3d!)\x1b[0m\n" +
		"SMB         10.10.20.14     445    DC01             [+] acme.local\\svc_sql:aad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0\n" +
		"SMB         10.10.20.14     445    DC01             [+] acme.local\\svc_nt:8846f7eaee8fb117ad06bdd830b7586c\n" +
		"SMB         10.10.20.14     445    DC01             [+] Share: SYSVOL\n" +
		"SMB         10.10.20.14     445    DC01             [+] Domain: acme.local\n" +
		"SMB         10.10.20.14     445    DC01             [+] URL: https://dc01.acme.local\n" +
		"SMB         10.10.20.14     445    DC01             [+] Signing: True\n" +
		"SMB         10.10.20.14     445    DC01             [+] Status: OK\n" +
		"SMB         10.10.20.14     445    DC01             [+] DC: dc01.acme.local\n" +
		"WINRM       10.10.20.15     5985   WS01             [-] acme.local\\guest:badpass\n" +
		"SMB         10.10.20.14     445    DC01             [+] Enumerated domain users\n"

	hosts, creds, err := ParseNetExec([]byte(nxcData))
	if err != nil {
		t.Fatalf("ParseNetExec: %v", err)
	}
	if len(hosts) != 2 {
		t.Fatalf("expected 2 hosts, got %d: %+v", len(hosts), hosts)
	}
	if hosts[0].IP != "10.10.20.14" || hosts[0].Hostname != "DC01" || hosts[0].OS != "Windows Server 2022 Build 20348 x64" {
		t.Fatalf("unexpected NetExec host 0: %+v", hosts[0])
	}
	if !reflect.DeepEqual(hosts[0].Tags, []string{"445/tcp:smb"}) {
		t.Fatalf("unexpected host 0 tags: %v", hosts[0].Tags)
	}
	if hosts[1].IP != "10.10.20.15" || hosts[1].Hostname != "WS01" {
		t.Fatalf("unexpected NetExec host 1: %+v", hosts[1])
	}

	if len(creds) != 3 {
		t.Fatalf("expected 3 creds (metadata lines ignored), got %d: %+v", len(creds), creds)
	}
	if creds[0].Domain != "acme.local" || creds[0].Username != "jdoe" || creds[0].Password != "Winter2026!" || creds[0].Notes != "Pwn3d!" || creds[0].Service != "smb" {
		t.Fatalf("unexpected cred 0: %+v", creds[0])
	}
	if creds[1].Domain != "acme.local" || creds[1].Username != "svc_sql" || creds[1].Password != "" || creds[1].NTHash != "31d6cfe0d16ae931b73c59d7e0c089c0" {
		t.Fatalf("unexpected cred 1: %+v", creds[1])
	}
	if creds[2].Domain != "acme.local" || creds[2].Username != "svc_nt" || creds[2].Password != "" || creds[2].NTHash != "8846f7eaee8fb117ad06bdd830b7586c" {
		t.Fatalf("unexpected standalone NT hash cred 2: %+v", creds[2])
	}
}

func TestStoreImportHostsAndCredsDeduplication(t *testing.T) {
	store := NewStore(filepath.Join(t.TempDir(), ".aits-history.json"))

	// Seed an existing host with operator notes.
	existing, err := store.AddHost(Host{
		IP:    "10.10.20.14",
		Notes: "Primary target - keep notes",
		Tags:  []string{"445/tcp:microsoft-ds"},
	})
	if err != nil {
		t.Fatalf("AddHost: %v", err)
	}

	added, updated, err := store.ImportHosts([]Host{
		{
			IP:       "10.10.20.14",
			Hostname: "dc01.acme.local",
			Role:     "dc",
			OS:       "Windows Server 2022",
			Tags:     []string{"88/tcp:kerberos", "445/tcp:microsoft-ds"},
			Notes:    "should not overwrite",
		},
		{
			IP:       "10.10.20.30",
			Hostname: "web01.acme.local",
			Role:     "web",
			Tags:     []string{"443/tcp:https"},
		},
	})
	if err != nil || added != 1 || updated != 1 {
		t.Fatalf("ImportHosts = (%d, %d, %v), want (1, 1, nil)", added, updated, err)
	}

	got, err := store.GetHost(existing.ID)
	if err != nil {
		t.Fatalf("GetHost: %v", err)
	}
	if got.ID != existing.ID || got.Notes != "Primary target - keep notes" {
		t.Fatalf("existing ID/notes not preserved: %+v", got)
	}
	if got.Hostname != "dc01.acme.local" || got.Role != "dc" || got.OS != "Windows Server 2022" {
		t.Fatalf("empty fields not filled: %+v", got)
	}
	if !reflect.DeepEqual(got.Tags, []string{"445/tcp:microsoft-ds", "88/tcp:kerberos"}) {
		t.Fatalf("merged tags = %v", got.Tags)
	}

	// Re-importing identical host data should produce 0 added, 0 updated.
	added2, updated2, err := store.ImportHosts([]Host{{
		IP:   "10.10.20.14",
		Tags: []string{"88/tcp:kerberos"},
	}})
	if err != nil || added2 != 0 || updated2 != 0 {
		t.Fatalf("re-import = (%d, %d, %v), want (0, 0, nil)", added2, updated2, err)
	}

	// Cred deduplication (case-insensitive domain & username + password + ntHash).
	cAdded, err := store.ImportCreds([]Cred{
		{Domain: "ACME.LOCAL", Username: "JDoe", Password: "Winter2026!"},
		{Domain: "acme.local", Username: "jdoe", Password: "Winter2026!"},
		{Domain: "acme.local", Username: "jdoe", NTHash: "31d6cfe0d16ae931b73c59d7e0c089c0"},
	})
	if err != nil || cAdded != 2 {
		t.Fatalf("ImportCreds = (%d, %v), want (2, nil)", cAdded, err)
	}
	cAdded2, err := store.ImportCreds([]Cred{
		{Domain: "Acme.Local", Username: "jdoe", Password: "Winter2026!"},
	})
	if err != nil || cAdded2 != 0 {
		t.Fatalf("re-import creds = (%d, %v), want (0, nil)", cAdded2, err)
	}
	creds, err := store.ListCreds("")
	if err != nil || len(creds) != 2 || !strings.HasPrefix(creds[0].ID, "c") {
		t.Fatalf("ListCreds = %+v, err=%v", creds, err)
	}
}

func TestStoreImportErrorsPropagated(t *testing.T) {
	corruptPath := filepath.Join(t.TempDir(), ".aits-history.json")
	if err := os.WriteFile(corruptPath, []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	store := NewStore(corruptPath)

	added, updated, err := store.ImportHosts([]Host{{IP: "10.0.0.1"}})
	if err == nil || added != 0 || updated != 0 {
		t.Fatalf("expected error & zero counts on corrupt store, got (%d, %d, %v)", added, updated, err)
	}
	cAdded, err := store.ImportCreds([]Cred{{Username: "alice", Password: "pw"}})
	if err == nil || cAdded != 0 {
		t.Fatalf("expected error & zero count on corrupt store, got (%d, %v)", cAdded, err)
	}
}
