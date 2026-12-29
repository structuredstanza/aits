package main

import (
	"bytes"
	"encoding/json"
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
