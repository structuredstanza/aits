package history

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeFileInfo struct {
	os.FileInfo
	dir bool
}

func (f fakeFileInfo) IsDir() bool { return f.dir }

func TestResolveDefaultStorePath(t *testing.T) {
	t.Run("env var takes precedence", func(t *testing.T) {
		got := resolveDefaultStorePath(
			func(k string) string {
				if k == EnvHistoryFile {
					return "/custom/eng.json"
				}
				return ""
			},
			func(string) (os.FileInfo, error) { return fakeFileInfo{dir: true}, nil },
		)
		if got != "/custom/eng.json" {
			t.Fatalf("got %q, want /custom/eng.json", got)
		}
	})

	t.Run("workspace dir when present", func(t *testing.T) {
		got := resolveDefaultStorePath(
			func(string) string { return "" },
			func(p string) (os.FileInfo, error) {
				if p == "/workspace" {
					return fakeFileInfo{dir: true}, nil
				}
				return nil, os.ErrNotExist
			},
		)
		if got != "/workspace/.aits-history.json" {
			t.Fatalf("got %q, want /workspace/.aits-history.json", got)
		}
	})

	t.Run("fallback to current directory", func(t *testing.T) {
		got := resolveDefaultStorePath(
			func(string) string { return "" },
			func(string) (os.FileInfo, error) { return nil, os.ErrNotExist },
		)
		if got != ".aits-history.json" {
			t.Fatalf("got %q, want .aits-history.json", got)
		}
	})
}

func TestCredCRUDAndPermissions(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sub", ".aits-history.json")
	store := NewStore(path)

	// Empty list before file exists.
	creds, err := store.ListCreds("")
	if err != nil {
		t.Fatalf("ListCreds empty: %v", err)
	}
	if len(creds) != 0 {
		t.Fatalf("expected 0 creds, got %d", len(creds))
	}

	// Validation error on missing username.
	if _, err := store.AddCred(Credential{Password: "secret"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected ErrInvalid, got %v", err)
	}

	// Add two creds.
	c1, err := store.AddCred(Credential{
		Username: "administrator",
		Password: "P@ss'word$(id)",
		NTHash:   "aad3b435b51404eeaad3b435b51404ee",
		Domain:   "CORP.LOCAL",
		Service:  "smb",
		Notes:    "Domain Admin from DC01",
	})
	if err != nil {
		t.Fatalf("AddCred c1: %v", err)
	}
	if c1.ID != "c1" || c1.CreatedAt.IsZero() {
		t.Fatalf("unexpected c1: %+v", c1)
	}

	c2, err := store.AddCred(Credential{
		Username: "svc_sql",
		Password: "SqlPassword123!",
		Domain:   "CORP.LOCAL",
		Service:  "mssql",
		Notes:    "Kerberoasted",
	})
	if err != nil {
		t.Fatalf("AddCred c2: %v", err)
	}
	if c2.ID != "c2" {
		t.Fatalf("expected c2, got %q", c2.ID)
	}

	// Check 0600 permissions and no leftover temp files.
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat store: %v", err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Fatalf("store permissions = %o, want 0600", perm)
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Fatalf("leftover temp file: %s", e.Name())
		}
	}

	// Get.
	got, err := store.GetCred("c1")
	if err != nil {
		t.Fatalf("GetCred: %v", err)
	}
	if got.Username != "administrator" || got.Password != "P@ss'word$(id)" {
		t.Fatalf("unexpected cred: %+v", got)
	}

	// Filter.
	filtered, err := store.ListCreds("kerberoast")
	if err != nil {
		t.Fatalf("ListCreds filter: %v", err)
	}
	if len(filtered) != 1 || filtered[0].ID != "c2" {
		t.Fatalf("unexpected filtered creds: %+v", filtered)
	}

	// Update.
	c2.Notes = "Kerberoasted + cracked"
	c2.Password = "NewPass!"
	updated, err := store.UpdateCred(c2)
	if err != nil {
		t.Fatalf("UpdateCred: %v", err)
	}
	if updated.Password != "NewPass!" || !updated.CreatedAt.Equal(c2.CreatedAt) {
		t.Fatalf("unexpected updated cred: %+v", updated)
	}

	// Delete and verify next ID continues monotonically.
	if err := store.DeleteCred("c1"); err != nil {
		t.Fatalf("DeleteCred: %v", err)
	}
	if _, err := store.GetCred("c1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound after delete, got %v", err)
	}
	c3, err := store.AddCred(Credential{Username: "jdoe"})
	if err != nil {
		t.Fatalf("AddCred c3: %v", err)
	}
	if c3.ID != "c3" {
		t.Fatalf("expected monotonic ID c3, got %q", c3.ID)
	}
}

func TestHostCRUDAndFilter(t *testing.T) {
	store := NewStore(filepath.Join(t.TempDir(), ".aits-history.json"))

	if _, err := store.AddHost(Host{Hostname: "dc01.corp.local"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected ErrInvalid on missing IP, got %v", err)
	}

	h1, err := store.AddHost(Host{
		IP:       "10.10.10.10",
		Hostname: "dc01.corp.local",
		Role:     "dc",
		OS:       "Windows Server 2022",
		Notes:    "Primary DC",
	})
	if err != nil {
		t.Fatalf("AddHost h1: %v", err)
	}
	if h1.ID != "h1" {
		t.Fatalf("expected h1, got %q", h1.ID)
	}

	h2, err := store.AddHost(Host{
		IP:       "10.10.10.20",
		Hostname: "web01.corp.local",
		Role:     "web",
		OS:       "Ubuntu 22.04",
	})
	if err != nil {
		t.Fatalf("AddHost h2: %v", err)
	}

	got, err := store.GetHost(h2.ID)
	if err != nil || got.Hostname != "web01.corp.local" {
		t.Fatalf("GetHost: %+v, err=%v", got, err)
	}

	filtered, err := store.ListHosts("ubuntu")
	if err != nil {
		t.Fatalf("ListHosts filter: %v", err)
	}
	if len(filtered) != 1 || filtered[0].ID != h2.ID {
		t.Fatalf("unexpected filtered hosts: %+v", filtered)
	}

	h2.Role = "pivot"
	if _, err := store.UpdateHost(h2); err != nil {
		t.Fatalf("UpdateHost: %v", err)
	}
	got, _ = store.GetHost(h2.ID)
	if got.Role != "pivot" {
		t.Fatalf("expected updated role pivot, got %q", got.Role)
	}

	if err := store.DeleteHost(h1.ID); err != nil {
		t.Fatalf("DeleteHost: %v", err)
	}
	if err := store.DeleteHost("nonexistent"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestConcurrentWrites(t *testing.T) {
	store := NewStore(filepath.Join(t.TempDir(), ".aits-history.json"))

	const workers = 12
	var wg sync.WaitGroup
	errs := make(chan error, workers*2)

	for i := 0; i < workers; i++ {
		wg.Add(2)
		go func(n int) {
			defer wg.Done()
			_, err := store.AddCred(Credential{Username: fmt.Sprintf("user%d", n)})
			if err != nil {
				errs <- err
			}
		}(i)
		go func(n int) {
			defer wg.Done()
			_, err := store.AddHost(Host{IP: fmt.Sprintf("10.0.0.%d", n+1)})
			if err != nil {
				errs <- err
			}
		}(i)
	}
	wg.Wait()
	close(errs)

	for err := range errs {
		t.Fatalf("concurrent write error: %v", err)
	}

	creds, err := store.ListCreds("")
	if err != nil || len(creds) != workers {
		t.Fatalf("expected %d creds, got %d (err=%v)", workers, len(creds), err)
	}
	hosts, err := store.ListHosts("")
	if err != nil || len(hosts) != workers {
		t.Fatalf("expected %d hosts, got %d (err=%v)", workers, len(hosts), err)
	}
}

func TestShellQuoteInjectionSafety(t *testing.T) {
	payloads := []string{
		"simple",
		"",
		"P@ss'word",
		"$(touch /tmp/pwned)",
		"`touch /tmp/pwned`",
		"'; echo INJECTED; '",
		`"double" $HOME \backslash`,
		"line1\nline2",
		"semi;colon|pipe&bg>redir<in",
	}

	shPath, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh not found in PATH")
	}

	for _, payload := range payloads {
		cred := Credential{
			ID:       "c1",
			Username: payload,
			Password: payload,
			NTHash:   payload,
			Domain:   payload,
		}
		exports := FormatCredEnv(cred)

		// Evaluate the generated exports in a real POSIX shell and print back the values.
		script := exports + `printf '%s|%s|%s|%s|%s' "$USER" "$PASSWORD" "$NT_HASH" "$DOMAIN" "$AITS_CRED_ID"`
		cmd := exec.Command(shPath, "-c", script)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("sh eval failed for payload %q: %v (output=%q)", payload, err, string(out))
		}
		want := fmt.Sprintf("%s|%s|%s|%s|c1", payload, payload, payload, payload)
		if string(out) != want {
			t.Fatalf("payload %q mismatch:\n got: %q\nwant: %q", payload, string(out), want)
		}
	}

	// Verify NUL bytes are stripped safely.
	if got := ShellQuote("a\x00b"); got != "'ab'" {
		t.Fatalf("ShellQuote NUL = %q, want 'ab'", got)
	}
}

func TestFormatHostEnvAndUnset(t *testing.T) {
	dc := Host{ID: "h1", IP: "10.10.10.10", Hostname: "dc01.corp.local", Role: "DC"}
	dcOut := FormatHostEnv(dc)
	for _, want := range []string{
		"export IP='10.10.10.10'",
		"export TARGET='10.10.10.10'",
		"export HOSTNAME='dc01.corp.local'",
		"export DC_IP='10.10.10.10'",
		"export ROLE='DC'",
		"export AITS_HOST_ID='h1'",
	} {
		if !strings.Contains(dcOut, want) {
			t.Fatalf("DC host env missing %q:\n%s", want, dcOut)
		}
	}

	web := Host{ID: "h2", IP: "10.10.10.20", Hostname: "web01.corp.local", Role: "web"}
	webOut := FormatHostEnv(web)
	if strings.Contains(webOut, "DC_IP=") {
		t.Fatalf("non-DC host should not export DC_IP:\n%s", webOut)
	}

	uCreds, err := FormatUnset("creds")
	if err != nil || !strings.Contains(uCreds, "unset USER PASSWORD NT_HASH DOMAIN AITS_CRED_ID") {
		t.Fatalf("FormatUnset(creds) = %q, err=%v", uCreds, err)
	}
	uHosts, err := FormatUnset("hosts")
	if err != nil || !strings.Contains(uHosts, "unset IP TARGET HOSTNAME DC_IP ROLE AITS_HOST_ID") {
		t.Fatalf("FormatUnset(hosts) = %q, err=%v", uHosts, err)
	}
	uAll, err := FormatUnset("")
	if err != nil || !strings.Contains(uAll, "AITS_CRED_ID") || !strings.Contains(uAll, "AITS_HOST_ID") {
		t.Fatalf("FormatUnset(all) = %q, err=%v", uAll, err)
	}
	if _, err := FormatUnset("bogus"); err == nil {
		t.Fatal("expected error for invalid unset scope")
	}
}

func TestExports(t *testing.T) {
	ts := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	creds := []Credential{
		{ID: "c1", Username: "admin", Password: "secret,value", Domain: "CORP", CreatedAt: ts},
	}
	hosts := []Host{
		{ID: "h1", IP: "10.10.10.10", Hostname: "dc01.corp.local", Role: "dc", OS: "Windows", CreatedAt: ts},
		{ID: "h2", IP: "10.10.10.20", Hostname: "", Role: "web", CreatedAt: ts},
		{ID: "h3", IP: "10.10.10.30", Hostname: "app01.corp.local\ninjected", Role: "web\nline", CreatedAt: ts},
	}

	// JSON
	jb, err := ExportCredsJSON(creds)
	if err != nil {
		t.Fatalf("ExportCredsJSON: %v", err)
	}
	var parsedCreds []Credential
	if err := json.Unmarshal(jb, &parsedCreds); err != nil || len(parsedCreds) != 1 {
		t.Fatalf("unmarshal creds JSON: %v, len=%d", err, len(parsedCreds))
	}

	hjb, err := ExportHostsJSON(hosts)
	if err != nil {
		t.Fatalf("ExportHostsJSON: %v", err)
	}
	var parsedHosts []Host
	if err := json.Unmarshal(hjb, &parsedHosts); err != nil || len(parsedHosts) != 3 {
		t.Fatalf("unmarshal hosts JSON: %v, len=%d", err, len(parsedHosts))
	}

	// CSV
	csvStr, err := ExportCredsCSV(creds)
	if err != nil {
		t.Fatalf("ExportCredsCSV: %v", err)
	}
	rows, err := csv.NewReader(strings.NewReader(csvStr)).ReadAll()
	if err != nil || len(rows) != 2 || rows[1][2] != "secret,value" {
		t.Fatalf("unexpected cred CSV rows: %v, err=%v", rows, err)
	}

	hcsvStr, err := ExportHostsCSV(hosts)
	if err != nil {
		t.Fatalf("ExportHostsCSV: %v", err)
	}
	hrows, err := csv.NewReader(strings.NewReader(hcsvStr)).ReadAll()
	if err != nil || len(hrows) != 4 || hrows[1][1] != "10.10.10.10" {
		t.Fatalf("unexpected host CSV rows: %v, err=%v", hrows, err)
	}

	// /etc/hosts
	etc := ExportEtcHosts(hosts)
	lines := strings.Split(strings.TrimSpace(etc), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 /etc/hosts lines (skipping empty hostname), got %d:\n%s", len(lines), etc)
	}
	if lines[0] != "10.10.10.10\tdc01.corp.local # dc" {
		t.Fatalf("unexpected line 0: %q", lines[0])
	}
	if lines[1] != "10.10.10.30\tapp01.corp.local # web line" {
		t.Fatalf("unexpected line 1: %q", lines[1])
	}
}

func TestFishExportAndQuoting(t *testing.T) {
	c := Credential{
		ID:       "c9",
		Username: `CORP\admin`,
		Password: `p@ss'$(id)\end`,
		NTHash:   "aad3b435",
		Domain:   "CORP.LOCAL",
	}
	out := FormatCredEnvFish(c)
	if !strings.Contains(out, `set -gx USER 'CORP\\admin'`) {
		t.Errorf("expected escaped backslash in Fish USER, got:\n%s", out)
	}
	if !strings.Contains(out, `set -gx PASSWORD 'p@ss\'$(id)\\end'`) {
		t.Errorf("expected Fish-safe PASSWORD quote, got:\n%s", out)
	}

	hout := FormatHostEnvFish(Host{ID: "h3", IP: "10.10.10.5", Hostname: "dc01", Role: "dc"})
	if !strings.Contains(hout, "set -gx DC_IP '10.10.10.5'") {
		t.Errorf("expected DC_IP in Fish host export, got:\n%s", hout)
	}

	uout, err := FormatUnsetFish("creds")
	if err != nil || strings.TrimSpace(uout) != "set -e USER PASSWORD NT_HASH DOMAIN AITS_CRED_ID" {
		t.Errorf("unexpected FormatUnsetFish: %q, err=%v", uout, err)
	}
}

func TestPivotCRUDProxychainsAndShellExport(t *testing.T) {
	storePath := filepath.Join(t.TempDir(), ".aits-history.json")

	// Backward compatibility: load an older store JSON without pivots/next_pivot_id.
	legacyJSON := `{"version":1,"next_cred_id":1,"next_host_id":1,"creds":[],"hosts":[]}`
	if err := os.WriteFile(storePath, []byte(legacyJSON), 0o600); err != nil {
		t.Fatalf("write legacy store: %v", err)
	}
	store := NewStore(storePath)

	if _, err := store.AddPivot(Pivot{Name: "bad", Kind: "wireguard"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected ErrInvalid for unsupported pivot kind, got %v", err)
	}

	p1, err := store.AddPivot(Pivot{
		Name:       "corp-socks",
		Kind:       "socks5",
		ListenAddr: "127.0.0.1:1080",
		TargetCIDR: "10.10.20.0/24",
		Krb5CCName: "/workspace/admin.ccache",
		Notes:      "chisel pivot",
	})
	if err != nil {
		t.Fatalf("AddPivot p1: %v", err)
	}
	if p1.ID != "p1" {
		t.Fatalf("expected p1, got %q", p1.ID)
	}

	p2, err := store.AddPivot(Pivot{
		Name:       "ligolo-dmz",
		Kind:       "ligolo",
		Interface:  "ligolo0",
		TargetCIDR: "172.16.10.0/24",
	})
	if err != nil {
		t.Fatalf("AddPivot p2: %v", err)
	}

	found, err := store.FindPivot("CORP-SOCKS")
	if err != nil || found.ID != p1.ID {
		t.Fatalf("FindPivot by name: %+v, err=%v", found, err)
	}
	listed, err := store.ListPivots("ligolo0")
	if err != nil || len(listed) != 1 || listed[0].ID != p2.ID {
		t.Fatalf("ListPivots filter: %+v, err=%v", listed, err)
	}

	// Shell export with proxychains + KRB5CCNAME.
	sh := ExportPivotShell(p1, "/workspace/proxychains.conf")
	for _, want := range []string{
		"export AITS_PIVOT='corp-socks'",
		"export AITS_PIVOT_KIND='socks5'",
		"export AITS_SOCKS_ADDR='127.0.0.1:1080'",
		"export AITS_PIVOT_TARGET='10.10.20.0/24'",
		"export PROXYCHAINS_CONF_FILE='/workspace/proxychains.conf'",
		"export KRB5CCNAME='/workspace/admin.ccache'",
	} {
		if !strings.Contains(sh, want) {
			t.Fatalf("ExportPivotShell missing %q:\n%s", want, sh)
		}
	}

	// Non-proxy ligolo pivot without proxychainsPath or Krb5CCName omits those two exports.
	shLigolo := ExportPivotShell(p2, "")
	if strings.Contains(shLigolo, "PROXYCHAINS_CONF_FILE") || strings.Contains(shLigolo, "KRB5CCNAME") {
		t.Fatalf("unexpected PROXYCHAINS_CONF_FILE/KRB5CCNAME in ligolo export:\n%s", shLigolo)
	}

	// proxychains4.conf generation skips ligolo/ssh and formats proxy host+port.
	conf := ExportProxychainsConf([]Pivot{
		p1,
		p2,
		{Name: "burp", Kind: "http", ListenAddr: ":8080"},
		{Name: "old", Kind: "socks4", ListenAddr: "127.0.0.1:9050"},
	})
	for _, want := range []string{
		"strict_chain",
		"proxy_dns",
		"tcp_read_time_out 15000",
		"tcp_connect_time_out 8000",
		"[ProxyList]",
		"socks5 127.0.0.1 1080",
		"http 127.0.0.1 8080",
		"socks4 127.0.0.1 9050",
	} {
		if !strings.Contains(conf, want) {
			t.Fatalf("ExportProxychainsConf missing %q:\n%s", want, conf)
		}
	}
	if strings.Contains(conf, "ligolo") {
		t.Fatalf("proxychains conf should not contain ligolo:\n%s", conf)
	}

	// UnsetShell includes all pivot + Kerberos variables.
	uAll, err := UnsetShell("")
	if err != nil {
		t.Fatalf("UnsetShell: %v", err)
	}
	for _, v := range PivotEnvVars {
		if !strings.Contains(uAll, v) {
			t.Fatalf("UnsetShell(\"\") missing %s: %q", v, uAll)
		}
	}
	uPivots, err := UnsetShell("pivots")
	if err != nil || !strings.Contains(uPivots, "KRB5CCNAME") || strings.Contains(uPivots, "AITS_CRED_ID") {
		t.Fatalf("UnsetShell(\"pivots\") unexpected: %q, err=%v", uPivots, err)
	}

	// RemovePivot by name.
	if err := store.RemovePivot("corp-socks"); err != nil {
		t.Fatalf("RemovePivot: %v", err)
	}
	if _, err := store.FindPivot("p1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound after RemovePivot, got %v", err)
	}
}

func TestUpdatePivotAndExportHostsCSVTags(t *testing.T) {
	storePath := filepath.Join(t.TempDir(), ".aits-history.json")
	store := NewStore(storePath)

	p, err := store.AddPivot(Pivot{Name: "socks1", Kind: "socks5", ListenAddr: "127.0.0.1:1080"})
	if err != nil {
		t.Fatalf("AddPivot: %v", err)
	}
	p.Kind = "http"
	p.ListenAddr = "127.0.0.1:8080"
	p.TargetCIDR = "10.10.0.0/16"
	p.Notes = "burp upstream"
	updated, err := store.UpdatePivot(p)
	if err != nil {
		t.Fatalf("UpdatePivot: %v", err)
	}
	if updated.Kind != "http" || updated.ListenAddr != "127.0.0.1:8080" || updated.TargetCIDR != "10.10.0.0/16" || updated.Notes != "burp upstream" {
		t.Fatalf("unexpected updated pivot: %+v", updated)
	}

	csvStr, err := ExportHostsCSV([]Host{{ID: "h1", IP: "10.10.10.10", Hostname: "dc01", Role: "dc", OS: "Windows", Tags: []string{"smb", "kerberos"}, Notes: "primary"}})
	if err != nil {
		t.Fatalf("ExportHostsCSV: %v", err)
	}
	rows, err := csv.NewReader(strings.NewReader(csvStr)).ReadAll()
	if err != nil || len(rows) != 2 {
		t.Fatalf("unexpected CSV rows: %v, err=%v", rows, err)
	}
	if rows[0][5] != "tags" || rows[1][5] != "smb,kerberos" {
		t.Fatalf("expected tags column in host CSV, got header=%v row=%v", rows[0], rows[1])
	}
}
