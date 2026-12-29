package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aits/tui"
	"github.com/aits/workstation/internal/history"
)

func TestCLIWorkflow(t *testing.T) {
	storePath := filepath.Join(t.TempDir(), ".aits-history.json")
	env := map[string]string{
		history.EnvHistoryFile: storePath,
	}
	getenv := func(k string) string { return env[k] }
	noSelect := func(tui.PickerConfig) (tui.PickerItem, error) {
		t.Fatal("selector should not have been called")
		return tui.PickerItem{}, nil
	}

	execCLI := func(args ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		code := run(args, &out, &errBuf, getenv, noSelect)
		return code, out.String(), errBuf.String()
	}

	// 1. Add creds
	code, out, errOut := execCLI("add", "creds", "-u", "administrator", "-p", "S3cr3t'$(id)", "-H", "aad3b435:31d6cfe0", "-d", "CORP.LOCAL", "-s", "smb", "-n", "DA")
	if code != 0 || !strings.Contains(out, "c1") {
		t.Fatalf("add creds failed: code=%d out=%q err=%q", code, out, errOut)
	}

	// 2. Add hosts (DC + web)
	code, out, errOut = execCLI("add", "hosts", "--ip", "10.10.10.10", "-n", "dc01.corp.local", "-r", "dc", "--os", "Windows Server 2022", "--notes", "Primary DC")
	if code != 0 || !strings.Contains(out, "h1") {
		t.Fatalf("add hosts dc failed: code=%d out=%q err=%q", code, out, errOut)
	}
	code, out, errOut = execCLI("add", "hosts", "--ip", "10.10.10.20", "-n", "web01.corp.local", "-r", "web", "--os", "Ubuntu")
	if code != 0 || !strings.Contains(out, "h2") {
		t.Fatalf("add hosts web failed: code=%d out=%q err=%q", code, out, errOut)
	}

	// 3. ls creds masks password by default
	code, out, _ = execCLI("ls", "creds")
	if code != 0 {
		t.Fatalf("ls creds failed: code=%d", code)
	}
	if strings.Contains(out, "S3cr3t") {
		t.Fatalf("password should be masked by default:\n%s", out)
	}
	if !strings.Contains(out, maskedSecret) {
		t.Fatalf("expected masked secret in ls creds:\n%s", out)
	}

	// 4. ls creds --reveal shows password
	code, out, _ = execCLI("ls", "creds", "--reveal")
	if code != 0 || !strings.Contains(out, "S3cr3t'$(id)") {
		t.Fatalf("ls creds --reveal failed: code=%d out=%q", code, out)
	}

	// 5. ls hosts --filter --json
	code, out, _ = execCLI("ls", "hosts", "--filter", "dc01", "--json")
	if code != 0 {
		t.Fatalf("ls hosts --json failed: code=%d", code)
	}
	var hosts []history.Host
	if err := json.Unmarshal([]byte(out), &hosts); err != nil || len(hosts) != 1 || hosts[0].ID != "h1" {
		t.Fatalf("unexpected JSON hosts: %q (err=%v)", out, err)
	}

	// 6. set creds c1
	code, out, _ = execCLI("set", "creds", "c1")
	if code != 0 {
		t.Fatalf("set creds c1 failed: code=%d", code)
	}
	if !strings.Contains(out, `export PASSWORD='S3cr3t'\''$(id)'`) {
		t.Fatalf("expected shell-safe PASSWORD export, got:\n%s", out)
	}

	// 7. set hosts h1 (role=dc => includes DC_IP)
	code, out, _ = execCLI("set", "hosts", "h1")
	if code != 0 || !strings.Contains(out, "export DC_IP='10.10.10.10'") {
		t.Fatalf("set hosts h1 failed: code=%d out=%q", code, out)
	}

	// 8. set creds via interactive selector (no ID)
	var selOut, selErr bytes.Buffer
	code = run([]string{"set", "creds"}, &selOut, &selErr, getenv, func(cfg tui.PickerConfig) (tui.PickerItem, error) {
		if len(cfg.Items) != 1 || cfg.Items[0].ID != "c1" {
			t.Fatalf("unexpected selector items: %+v", cfg.Items)
		}
		return cfg.Items[0], nil
	})
	if code != 0 || !strings.HasPrefix(selOut.String(), "export USER='administrator'\n") {
		t.Fatalf("interactive set creds failed: code=%d out=%q err=%q", code, selOut.String(), selErr.String())
	}

	// 9. set creds canceled
	selOut.Reset()
	selErr.Reset()
	code = run([]string{"set", "creds"}, &selOut, &selErr, getenv, func(tui.PickerConfig) (tui.PickerItem, error) {
		return tui.PickerItem{}, ErrSelectionCanceled
	})
	if code != 130 || selOut.Len() != 0 {
		t.Fatalf("expected cancel exit 130 and empty stdout, got code=%d out=%q", code, selOut.String())
	}

	// 10. unset
	code, out, _ = execCLI("unset", "creds")
	if code != 0 || !strings.Contains(out, "unset USER PASSWORD NT_HASH DOMAIN AITS_CRED_ID") {
		t.Fatalf("unset creds failed: code=%d out=%q", code, out)
	}
	code, out, _ = execCLI("unset")
	if code != 0 || !strings.Contains(out, "AITS_HOST_ID") {
		t.Fatalf("unset all failed: code=%d out=%q", code, out)
	}

	// 11. export hosts --etc-hosts
	code, out, _ = execCLI("export", "hosts", "--etc-hosts")
	if code != 0 || !strings.Contains(out, "10.10.10.10\tdc01.corp.local # dc") || !strings.Contains(out, "10.10.10.20\tweb01.corp.local # web") {
		t.Fatalf("export --etc-hosts failed: code=%d out=%q", code, out)
	}

	// 12. env command (masked vs --reveal)
	env["USER"] = "administrator"
	env["PASSWORD"] = "TopSecret!"
	env["IP"] = "10.10.10.10"
	env["DC_IP"] = "10.10.10.10"
	code, out, _ = execCLI("env")
	if code != 0 || strings.Contains(out, "TopSecret!") || !strings.Contains(out, maskedSecret) {
		t.Fatalf("env masked failed: code=%d out=%q", code, out)
	}
	code, out, _ = execCLI("env", "--reveal")
	if code != 0 || !strings.Contains(out, "TopSecret!") {
		t.Fatalf("env --reveal failed: code=%d out=%q", code, out)
	}

	// 13. update and rm
	code, out, _ = execCLI("update", "hosts", "h2", "-r", "pivot")
	if code != 0 || !strings.Contains(out, "Updated host h2") {
		t.Fatalf("update host failed: code=%d out=%q", code, out)
	}
	code, out, _ = execCLI("rm", "creds", "c1")
	if code != 0 || !strings.Contains(out, "Removed credential c1") {
		t.Fatalf("rm cred failed: code=%d out=%q", code, out)
	}
}

func TestPickerAndActiveIndicators(t *testing.T) {
	creds := []history.Credential{
		{ID: "c1", Username: "svc_sql", Password: "SqlSecret!1", Domain: "CORP", Service: "mssql", Notes: "roastable"},
		{ID: "c2", Username: "svc_web", NTHash: "31d6cfe0d16ae931b73c59d7e0c089c0", Domain: "CORP", Service: "http"},
	}
	cfg := buildCredPickerConfig(creds)
	if !cfg.AllowReveal || len(cfg.Items) != 2 {
		t.Fatalf("unexpected cred picker config: %+v", cfg)
	}
	if strings.Contains(cfg.Items[0].MaskedPreview, "SqlSecret!1") {
		t.Fatalf("masked preview leaked password: %q", cfg.Items[0].MaskedPreview)
	}
	if !strings.Contains(cfg.Items[0].Preview, "SqlSecret!1") {
		t.Fatalf("revealed preview missing password: %q", cfg.Items[0].Preview)
	}

	// Test live reveal toggle (Tab) + filter ('web') + Enter via tui.Picker.RunWithIO.
	var out bytes.Buffer
	chosen, err := tui.NewPicker(cfg).RunWithIO(strings.NewReader("\tweb\r"), &out, 100, 24)
	if err != nil || chosen.ID != "c2" {
		t.Fatalf("picker filter+enter got id=%q err=%v", chosen.ID, err)
	}
	if strings.Contains(out.String(), "\x1b[?1049h") {
		t.Fatalf("picker must not use alt-buffer")
	}
	if !strings.Contains(out.String(), "SqlSecret!1") {
		t.Fatalf("expected [Tab] reveal to show password in preview before filtering")
	}

	// Cancel via Ctrl-C.
	out.Reset()
	_, err = tui.NewPicker(cfg).RunWithIO(strings.NewReader("\x03"), &out, 80, 24)
	if err != ErrSelectionCanceled {
		t.Fatalf("expected ErrSelectionCanceled, got %v", err)
	}

	// Host picker.
	hosts := []history.Host{
		{ID: "h1", IP: "10.10.10.10", Hostname: "dc01.corp.local", Role: "dc"},
		{ID: "h2", IP: "10.10.10.20", Hostname: "web01.corp.local", Role: "web"},
	}
	hcfg := buildHostPickerConfig(hosts)
	out.Reset()
	chosenHost, err := tui.NewPicker(hcfg).RunWithIO(strings.NewReader("\x1b[B\r"), &out, 80, 24)
	if err != nil || chosenHost.ID != "h2" {
		t.Fatalf("host picker arrow+enter got id=%q err=%v", chosenHost.ID, err)
	}

	// Active indicator '*' and responsive column dropping in ls creds / ls hosts.
	var tblOut bytes.Buffer
	t.Setenv("COLUMNS", "120")
	renderCredsTable(&tblOut, creds, false, "c2")
	if !strings.Contains(tblOut.String(), "*   c2") && !strings.Contains(tblOut.String(), "*  c2") {
		t.Errorf("expected '*' active indicator for c2:\n%s", tblOut.String())
	}

	tblOut.Reset()
	t.Setenv("COLUMNS", "45")
	renderCredsTable(&tblOut, creds, false, "c1")
	if strings.Contains(tblOut.String(), "NOTES") {
		t.Errorf("expected P2 NOTES column to drop at 45 cols:\n%s", tblOut.String())
	}
}

func TestCLI_FishSetAndUnset(t *testing.T) {
	storePath := filepath.Join(t.TempDir(), ".aits-history.json")
	env := map[string]string{history.EnvHistoryFile: storePath}
	getenv := func(k string) string { return env[k] }
	noSelect := func(tui.PickerConfig) (tui.PickerItem, error) {
		return tui.PickerItem{}, nil
	}

	var out, errBuf bytes.Buffer
	if code := run([]string{"add", "creds", "-u", `CORP\svc`, "-p", `p@'\s`}, &out, &errBuf, getenv, noSelect); code != 0 {
		t.Fatalf("add creds failed: %d %s", code, errBuf.String())
	}

	out.Reset()
	if code := run([]string{"set", "creds", "--fish", "c1"}, &out, &errBuf, getenv, noSelect); code != 0 {
		t.Fatalf("set --fish failed: %d %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `set -gx USER 'CORP\\svc'`) || !strings.Contains(out.String(), `set -gx PASSWORD 'p@\'\\s'`) {
		t.Errorf("unexpected fish set output:\n%s", out.String())
	}

	out.Reset()
	if code := run([]string{"unset", "creds", "--fish"}, &out, &errBuf, getenv, noSelect); code != 0 {
		t.Fatalf("unset --fish failed: %d %s", code, errBuf.String())
	}
	if strings.TrimSpace(out.String()) != "set -e USER PASSWORD NT_HASH DOMAIN AITS_CRED_ID" {
		t.Errorf("unexpected fish unset output: %q", out.String())
	}
}

func TestNTHashMaskedByDefault(t *testing.T) {
	storePath := filepath.Join(t.TempDir(), ".aits-history.json")
	const ntHash = "31d6cfe0d16ae931b73c59d7e0c089c0"
	env := map[string]string{
		history.EnvHistoryFile: storePath,
		"USER":                 "svc_web",
		"NT_HASH":              ntHash,
	}
	getenv := func(k string) string { return env[k] }
	noSelect := func(tui.PickerConfig) (tui.PickerItem, error) { return tui.PickerItem{}, nil }

	execCLI := func(args ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		code := run(args, &out, &errBuf, getenv, noSelect)
		return code, out.String(), errBuf.String()
	}

	if code, _, errOut := execCLI("add", "creds", "-u", "svc_web", "-H", ntHash, "-d", "CORP"); code != 0 {
		t.Fatalf("add creds failed: %d %s", code, errOut)
	}

	// 1. ls creds table masks NTHash by default; --reveal shows it.
	code, out, _ := execCLI("ls", "creds")
	if code != 0 || strings.Contains(out, ntHash) || !strings.Contains(out, maskedSecret) {
		t.Fatalf("ls creds leaked NT_HASH or missing mask: code=%d out=%q", code, out)
	}
	code, out, _ = execCLI("ls", "creds", "--reveal")
	if code != 0 || !strings.Contains(out, ntHash) {
		t.Fatalf("ls creds --reveal missing NT_HASH: code=%d out=%q", code, out)
	}

	// 2. ls creds --json masks NTHash by default; --reveal shows it.
	code, out, _ = execCLI("ls", "creds", "--json")
	if code != 0 || strings.Contains(out, ntHash) || !strings.Contains(out, maskedSecret) {
		t.Fatalf("ls creds --json leaked NT_HASH: code=%d out=%q", code, out)
	}
	code, out, _ = execCLI("ls", "creds", "--json", "--reveal")
	if code != 0 || !strings.Contains(out, ntHash) {
		t.Fatalf("ls creds --json --reveal missing NT_HASH: code=%d out=%q", code, out)
	}

	// 3. Picker masks NTHash in Columns and MaskedPreview; Preview keeps plaintext for Tab reveal.
	cfg := buildCredPickerConfig([]history.Credential{{ID: "c1", Username: "svc_web", NTHash: ntHash}})
	if strings.Contains(strings.Join(cfg.Items[0].Columns, " "), ntHash[:8]) {
		t.Fatalf("picker columns leaked NTHash prefix: %v", cfg.Items[0].Columns)
	}
	if strings.Contains(cfg.Items[0].MaskedPreview, ntHash) || !strings.Contains(cfg.Items[0].MaskedPreview, maskedSecret) {
		t.Fatalf("picker MaskedPreview leaked NTHash: %q", cfg.Items[0].MaskedPreview)
	}
	if !strings.Contains(cfg.Items[0].Preview, ntHash) {
		t.Fatalf("picker Preview missing NTHash for reveal: %q", cfg.Items[0].Preview)
	}

	// 4. env masks NT_HASH by default; --reveal shows it.
	code, out, _ = execCLI("env")
	if code != 0 || strings.Contains(out, ntHash) || !strings.Contains(out, maskedSecret) {
		t.Fatalf("env leaked NT_HASH: code=%d out=%q", code, out)
	}
	code, out, _ = execCLI("env", "--reveal")
	if code != 0 || !strings.Contains(out, ntHash) {
		t.Fatalf("env --reveal missing NT_HASH: code=%d out=%q", code, out)
	}
}

func TestCLI_ImportAndPivotWorkflow(t *testing.T) {
	dir := t.TempDir()
	storePath := filepath.Join(dir, ".aits-history.json")
	pcPath := filepath.Join(dir, "proxychains.conf")
	env := map[string]string{
		history.EnvHistoryFile:  storePath,
		"AITS_PROXYCHAINS_CONF": pcPath,
	}
	getenv := func(k string) string { return env[k] }
	noSelect := func(tui.PickerConfig) (tui.PickerItem, error) {
		t.Fatal("selector should not have been called")
		return tui.PickerItem{}, nil
	}

	execCLI := func(stdin string, args ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		code := runWithStdin(args, strings.NewReader(stdin), &out, &errBuf, getenv, noSelect)
		return code, out.String(), errBuf.String()
	}

	// 1. Import Nmap XML via stdin (-).
	nmapXML := `<nmaprun><host><status state="up"/><address addr="10.10.20.14" addrtype="ipv4"/><hostnames><hostname name="dc01.acme.local"/></hostnames><ports><port protocol="tcp" portid="88"><state state="open"/><service name="kerberos"/></port><port protocol="tcp" portid="389"><state state="open"/><service name="ldap"/></port></ports></host></nmaprun>`
	code, out, errOut := execCLI(nmapXML, "import", "--nmap", "-", "--json")
	if code != 0 {
		t.Fatalf("import --nmap - failed: code=%d out=%q err=%q", code, out, errOut)
	}
	var summary struct {
		HostsAdded   int `json:"hosts_added"`
		HostsUpdated int `json:"hosts_updated"`
		CredsAdded   int `json:"creds_added"`
	}
	if err := json.Unmarshal([]byte(out), &summary); err != nil || summary.HostsAdded != 1 {
		t.Fatalf("unexpected import JSON summary: %q (err=%v)", out, err)
	}

	// 2. Import NetExec from file.
	nxcFile := filepath.Join(dir, "nxc.txt")
	nxcContent := "SMB 10.10.20.14 445 DC01 [*] Windows Server 2022 (name:DC01) (domain:acme.local)\n" +
		"SMB 10.10.20.14 445 DC01 [+] acme.local\\jdoe:Winter2026! (Pwn3d!)\n"
	if err := os.WriteFile(nxcFile, []byte(nxcContent), 0o600); err != nil {
		t.Fatalf("write nxc file: %v", err)
	}
	code, out, errOut = execCLI("", "import", "--nxc", nxcFile)
	if code != 0 || !strings.Contains(out, "0 added, 1 updated; creds: 1 added") {
		t.Fatalf("import --nxc failed: code=%d out=%q err=%q", code, out, errOut)
	}

	// 3. Add pivots, list, set (writes proxychains.conf & exports KRB5CCNAME), export --proxychains, env, rm.
	code, out, errOut = execCLI("", "add", "pivots", "--name", "corp-socks", "--kind", "socks5", "--listen", "127.0.0.1:1080", "--target", "10.10.20.0/24", "--krb5", "/workspace/admin.ccache", "--notes", "chisel")
	if code != 0 || !strings.Contains(out, "Added pivot p1") {
		t.Fatalf("add pivots failed: code=%d out=%q err=%q", code, out, errOut)
	}
	code, out, errOut = execCLI("", "add", "pivots", "--name", "ligolo0", "--kind", "ligolo", "--iface", "ligolo0", "--target", "172.16.0.0/16")
	if code != 0 || !strings.Contains(out, "Added pivot p2") {
		t.Fatalf("add ligolo pivot failed: code=%d out=%q err=%q", code, out, errOut)
	}

	code, out, _ = execCLI("", "ls", "pivots")
	if code != 0 || !strings.Contains(out, "corp-socks") || !strings.Contains(out, "127.0.0.1:1080") {
		t.Fatalf("ls pivots failed: code=%d out=%q", code, out)
	}

	code, out, errOut = execCLI("", "set", "pivots", "corp-socks")
	if code != 0 {
		t.Fatalf("set pivots failed: code=%d out=%q err=%q", code, out, errOut)
	}
	for _, want := range []string{
		"export AITS_PIVOT='corp-socks'",
		"export AITS_PIVOT_KIND='socks5'",
		"export AITS_SOCKS_ADDR='127.0.0.1:1080'",
		"export PROXYCHAINS_CONF_FILE='" + pcPath + "'",
		"export KRB5CCNAME='/workspace/admin.ccache'",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("set pivots missing %q:\n%s", want, out)
		}
	}
	pcRaw, err := os.ReadFile(pcPath)
	if err != nil || !strings.Contains(string(pcRaw), "socks5 127.0.0.1 1080") {
		t.Fatalf("proxychains.conf not written properly: %q (err=%v)", string(pcRaw), err)
	}

	// export pivots --proxychains --out
	outPC := filepath.Join(dir, "exported-pc.conf")
	code, out, errOut = execCLI("", "export", "pivots", "--proxychains", "--out", outPC)
	if code != 0 || !strings.Contains(out, outPC) {
		t.Fatalf("export pivots --proxychains --out failed: code=%d out=%q err=%q", code, out, errOut)
	}
	exportedRaw, err := os.ReadFile(outPC)
	if err != nil || !strings.Contains(string(exportedRaw), "socks5 127.0.0.1 1080") || strings.Contains(string(exportedRaw), "ligolo") {
		t.Fatalf("exported proxychains invalid: %q (err=%v)", string(exportedRaw), err)
	}

	// env displays active pivot + KRB5CCNAME.
	env["AITS_PIVOT"] = "corp-socks"
	env["KRB5CCNAME"] = "/workspace/admin.ccache"
	code, out, _ = execCLI("", "env")
	if code != 0 || !strings.Contains(out, "AITS_PIVOT") || !strings.Contains(out, "KRB5CCNAME") {
		t.Fatalf("env missing pivot/KRB5CCNAME: code=%d out=%q", code, out)
	}

	// Interactive set pivots (omitted ID/name) on ligolo pivot omits PROXYCHAINS_CONF_FILE.
	var selOut, selErr bytes.Buffer
	code = runWithStdin([]string{"set", "pivots"}, strings.NewReader(""), &selOut, &selErr, getenv, func(cfg tui.PickerConfig) (tui.PickerItem, error) {
		if len(cfg.Items) != 2 || cfg.Items[1].ID != "p2" {
			t.Fatalf("unexpected pivot picker items: %+v", cfg.Items)
		}
		return cfg.Items[1], nil
	})
	if code != 0 || !strings.Contains(selOut.String(), "export AITS_PIVOT='ligolo0'") || strings.Contains(selOut.String(), "PROXYCHAINS_CONF_FILE") {
		t.Fatalf("interactive set pivots (ligolo) unexpected: code=%d out=%q err=%q", code, selOut.String(), selErr.String())
	}

	// Import gnmap from stdin.
	gnmap := "Host: 10.10.20.80 (web01.acme.local)\tPorts: 80/open/tcp//http///\n"
	code, out, errOut = execCLI(gnmap, "import", "--gnmap", "-")
	if code != 0 || !strings.Contains(out, "1 added, 0 updated") {
		t.Fatalf("import --gnmap - failed: code=%d out=%q err=%q", code, out, errOut)
	}

	// rm pivots by name.
	code, out, errOut = execCLI("", "rm", "pivots", "corp-socks")
	if code != 0 || !strings.Contains(out, "Removed pivot corp-socks") {
		t.Fatalf("rm pivots failed: code=%d out=%q err=%q", code, out, errOut)
	}
}

func TestCLI_HelpExitZeroUpdatePivotAndInvalidListenWarn(t *testing.T) {
	dir := t.TempDir()
	storePath := filepath.Join(dir, ".aits-history.json")
	pcPath := filepath.Join(dir, "proxychains.conf")
	env := map[string]string{
		"AITS_HISTORY_FILE":     storePath,
		"AITS_PROXYCHAINS_CONF": pcPath,
	}
	getenv := func(k string) string { return env[k] }

	// --help on subcommands must exit 0 with no "error: flag: help requested".
	for _, args := range [][]string{{"ls", "--help"}, {"add", "creds", "--help"}} {
		var out, errOut bytes.Buffer
		code := runWithStdin(args, strings.NewReader(""), &out, &errOut, getenv, selectFromTTY)
		if code != 0 {
			t.Fatalf("%v exited %d (stderr=%q)", args, code, errOut.String())
		}
		if strings.Contains(errOut.String(), "flag: help requested") {
			t.Fatalf("%v leaked flag: help requested error: %q", args, errOut.String())
		}
	}

	// Add pivot with invalid listen address -> set pivots warns and does not write proxychains.conf.
	var out, errOut bytes.Buffer
	code := runWithStdin([]string{"add", "pivots", "--name", "bad-socks", "--kind", "socks5", "--listen", "1080"}, strings.NewReader(""), &out, &errOut, getenv, selectFromTTY)
	if code != 0 {
		t.Fatalf("add pivot failed: code=%d err=%q", code, errOut.String())
	}
	out.Reset()
	errOut.Reset()
	if helpCode := runWithStdin([]string{"update", "pivots", "p1", "--help"}, strings.NewReader(""), &out, &errOut, getenv, selectFromTTY); helpCode != 0 || strings.Contains(errOut.String(), "flag: help requested") {
		t.Fatalf("update pivots --help failed: code=%d err=%q", helpCode, errOut.String())
	}
	out.Reset()
	errOut.Reset()
	code = runWithStdin([]string{"set", "pivots", "bad-socks"}, strings.NewReader(""), &out, &errOut, getenv, selectFromTTY)
	if code != 0 {
		t.Fatalf("set pivots failed: code=%d err=%q", code, errOut.String())
	}
	if !strings.Contains(errOut.String(), "warning:") || !strings.Contains(errOut.String(), "1080") {
		t.Errorf("expected stderr warning for invalid ListenAddr, got %q", errOut.String())
	}
	if _, err := os.Stat(pcPath); !os.IsNotExist(err) {
		t.Errorf("proxychains.conf should not be written for invalid ListenAddr")
	}

	// update pivots fixes listen address and type/notes.
	out.Reset()
	errOut.Reset()
	code = runWithStdin([]string{"update", "pivots", "p1", "--name", "good-socks", "--type", "http", "--listen", "127.0.0.1:8080", "--target", "10.10.0.0/16", "--notes", "fixed"}, strings.NewReader(""), &out, &errOut, getenv, selectFromTTY)
	if code != 0 || !strings.Contains(out.String(), "Updated pivot p1 (good-socks / http)") {
		t.Fatalf("update pivots failed: code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
	out.Reset()
	errOut.Reset()
	code = runWithStdin([]string{"set", "pivots", "good-socks"}, strings.NewReader(""), &out, &errOut, getenv, selectFromTTY)
	if code != 0 {
		t.Fatalf("set updated pivot failed: code=%d err=%q", code, errOut.String())
	}
	pcRaw, err := os.ReadFile(pcPath)
	if err != nil || !strings.Contains(string(pcRaw), "http 127.0.0.1 8080") {
		t.Fatalf("expected atomic proxychains.conf write, got %q (err=%v)", string(pcRaw), err)
	}
}
