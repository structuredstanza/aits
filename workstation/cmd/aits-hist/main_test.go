package main

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aits/workstation/internal/history"
)

func TestCLIWorkflow(t *testing.T) {
	storePath := filepath.Join(t.TempDir(), ".aits-history.json")
	env := map[string]string{
		history.EnvHistoryFile: storePath,
	}
	getenv := func(k string) string { return env[k] }
	noSelect := func(string, []selectorItem) (int, error) {
		t.Fatal("selector should not have been called")
		return -1, nil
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
	code = run([]string{"set", "creds"}, &selOut, &selErr, getenv, func(title string, items []selectorItem) (int, error) {
		if len(items) != 1 || items[0].ID != "c1" {
			t.Fatalf("unexpected selector items: %+v", items)
		}
		return 0, nil
	})
	if code != 0 || !strings.HasPrefix(selOut.String(), "export USER='administrator'\n") {
		t.Fatalf("interactive set creds failed: code=%d out=%q err=%q", code, selOut.String(), selErr.String())
	}

	// 9. set creds canceled
	selOut.Reset()
	selErr.Reset()
	code = run([]string{"set", "creds"}, &selOut, &selErr, getenv, func(string, []selectorItem) (int, error) {
		return -1, ErrSelectionCanceled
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

func TestSelectors(t *testing.T) {
	items := []selectorItem{
		{ID: "h1", Label: "h1 10.10.10.10 dc01 [dc]", Search: "h1 10.10.10.10 dc01 dc"},
		{ID: "h2", Label: "h2 10.10.10.20 web01 [web]", Search: "h2 10.10.10.20 web01 web"},
	}

	// Line selector picks item 2.
	var out bytes.Buffer
	idx, err := runLineSelector(strings.NewReader("2\n"), &out, "Select Host", items)
	if err != nil || idx != 1 {
		t.Fatalf("runLineSelector got idx=%d err=%v", idx, err)
	}

	// Raw selector: type "web" then Enter -> selects item index 1.
	out.Reset()
	idx, err = runRawSelector(strings.NewReader("web\r"), &out, "Select Host", items)
	if err != nil || idx != 1 {
		t.Fatalf("runRawSelector filter got idx=%d err=%v", idx, err)
	}

	// Raw selector: Down arrow then Enter -> selects item index 1.
	out.Reset()
	idx, err = runRawSelector(strings.NewReader("\x1b[B\r"), &out, "Select Host", items)
	if err != nil || idx != 1 {
		t.Fatalf("runRawSelector arrow got idx=%d err=%v", idx, err)
	}

	// Raw selector: Ctrl-C cancels.
	out.Reset()
	_, err = runRawSelector(strings.NewReader("\x03"), &out, "Select Host", items)
	if err != ErrSelectionCanceled {
		t.Fatalf("expected ErrSelectionCanceled, got %v", err)
	}
}
