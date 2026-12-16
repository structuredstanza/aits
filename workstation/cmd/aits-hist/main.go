package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/aits/tui"
	"github.com/aits/workstation/internal/history"
)

const maskedSecret = "********"

// ErrSelectionCanceled is returned when the operator cancels interactive selection.
var ErrSelectionCanceled = tui.ErrCanceled

type selectorFunc func(cfg tui.PickerConfig) (tui.PickerItem, error)

func selectFromTTY(cfg tui.PickerConfig) (tui.PickerItem, error) {
	chosen, err := tui.NewPicker(cfg).RunTTY()
	if err != nil {
		if errors.Is(err, tui.ErrCanceled) {
			return tui.PickerItem{}, ErrSelectionCanceled
		}
		return tui.PickerItem{}, fmt.Errorf("interactive selection requires a TTY (pass an ID explicitly): %w", err)
	}
	return chosen, nil
}

func main() {
	code := run(os.Args[1:], os.Stdout, os.Stderr, os.Getenv, selectFromTTY)
	os.Exit(code)
}

func run(args []string, stdout, stderr io.Writer, getenv func(string) string, selector selectorFunc) int {
	// Parse optional global -f/--file flag before the subcommand.
	var storePath string
	for len(args) > 0 {
		switch {
		case args[0] == "-f" || args[0] == "--file":
			if len(args) < 2 {
				fmt.Fprintln(stderr, "error: --file requires a path argument")
				return 2
			}
			storePath = args[1]
			args = args[2:]
		case strings.HasPrefix(args[0], "--file="):
			storePath = strings.TrimPrefix(args[0], "--file=")
			args = args[1:]
		default:
			goto dispatch
		}
	}

dispatch:
	if len(args) == 0 {
		printUsage(stdout)
		return 0
	}

	sub := args[0]
	rest := args[1:]

	if sub == "-h" || sub == "--help" || sub == "help" {
		printUsage(stdout)
		return 0
	}

	if storePath == "" {
		if envPath := strings.TrimSpace(getenv(history.EnvHistoryFile)); envPath != "" {
			storePath = envPath
		}
	}
	store := history.NewStore(storePath)

	var err error
	switch sub {
	case "add":
		err = cmdAdd(store, rest, stdout, stderr)
	case "ls", "list":
		err = cmdList(store, rest, stdout, stderr, getenv)
	case "rm", "del", "delete":
		err = cmdRemove(store, rest, stdout, stderr)
	case "update", "edit":
		err = cmdUpdate(store, rest, stdout, stderr)
	case "set":
		err = cmdSet(store, rest, stdout, stderr, selector, getenv)
	case "unset":
		err = cmdUnset(rest, stdout, stderr, getenv)
	case "export":
		err = cmdExport(store, rest, stdout, stderr)
	case "env":
		err = cmdEnv(rest, stdout, stderr, getenv)
	default:
		fmt.Fprintf(stderr, "error: unknown subcommand %q\n\n", sub)
		printUsage(stderr)
		return 2
	}

	if err != nil {
		if errors.Is(err, ErrSelectionCanceled) {
			return 130
		}
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	return 0
}

func printUsage(w io.Writer) {
	fmt.Fprint(w, `aits-hist (aih) - AITS Workstation Credential & Host Manager

Usage:
  aits-hist [--file PATH] <command> [arguments]

Commands:
  add creds  -u USER [-p PASS] [-H NT_HASH] [-d DOMAIN] [-s SERVICE] [-n NOTES]
  add hosts  --ip IP [-n HOSTNAME] [-r ROLE] [--os OS] [--notes NOTES]
  ls         [creds|hosts] [--filter QUERY] [--json] [--reveal]
  rm         <creds|hosts> <id>
  update     <creds|hosts> <id> [flags]
  set        <creds|hosts> [<id>] [--fish]  Emit shell exports (interactive TTY selector if <id> omitted)
  unset      [creds|hosts] [--fish]         Emit shell unset statements
  export     <creds|hosts> [--etc-hosts | --csv | --json]
  env        [--reveal]                  Show active AITS target environment variables

Shell integration example:
  eval "$(aits-hist set creds)"
  eval "$(aits-hist set hosts)"
  eval "$(aits-hist unset)"
`)
}

func normalizeKind(s string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "creds", "cred", "c":
		return "creds", true
	case "hosts", "host", "h":
		return "hosts", true
	default:
		return "", false
	}
}

func cmdAdd(store *history.Store, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: aits-hist add <creds|hosts> [flags]")
	}
	kind, ok := normalizeKind(args[0])
	if !ok {
		return fmt.Errorf("unknown resource %q (expected creds or hosts)", args[0])
	}

	switch kind {
	case "creds":
		fs := flag.NewFlagSet("add creds", flag.ContinueOnError)
		fs.SetOutput(stderr)
		var c history.Credential
		fs.StringVar(&c.Username, "u", "", "username (required)")
		fs.StringVar(&c.Username, "user", "", "username (required)")
		fs.StringVar(&c.Password, "p", "", "password")
		fs.StringVar(&c.Password, "password", "", "password")
		fs.StringVar(&c.NTHash, "H", "", "NT hash")
		fs.StringVar(&c.NTHash, "nt-hash", "", "NT hash")
		fs.StringVar(&c.Domain, "d", "", "domain")
		fs.StringVar(&c.Domain, "domain", "", "domain")
		fs.StringVar(&c.Service, "s", "", "service/protocol")
		fs.StringVar(&c.Service, "service", "", "service/protocol")
		fs.StringVar(&c.Notes, "n", "", "notes")
		fs.StringVar(&c.Notes, "notes", "", "notes")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		created, err := store.AddCred(c)
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "Added credential %s (%s)\n", created.ID, created.Username)
		return nil

	case "hosts":
		fs := flag.NewFlagSet("add hosts", flag.ContinueOnError)
		fs.SetOutput(stderr)
		var h history.Host
		fs.StringVar(&h.IP, "ip", "", "IP address (required)")
		fs.StringVar(&h.IP, "i", "", "IP address (required)")
		fs.StringVar(&h.Hostname, "n", "", "hostname")
		fs.StringVar(&h.Hostname, "hostname", "", "hostname")
		fs.StringVar(&h.Role, "r", "", "role (e.g., dc, web, pivot, workstation)")
		fs.StringVar(&h.Role, "role", "", "role")
		fs.StringVar(&h.OS, "os", "", "operating system")
		fs.StringVar(&h.Notes, "notes", "", "notes")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		created, err := store.AddHost(h)
		if err != nil {
			return err
		}
		label := created.IP
		if created.Hostname != "" {
			label = fmt.Sprintf("%s / %s", created.IP, created.Hostname)
		}
		fmt.Fprintf(stdout, "Added host %s (%s)\n", created.ID, label)
		return nil
	}
	return nil
}

func cmdUpdate(store *history.Store, args []string, stdout, stderr io.Writer) error {
	if len(args) < 2 {
		return errors.New("usage: aits-hist update <creds|hosts> <id> [flags]")
	}
	kind, ok := normalizeKind(args[0])
	if !ok {
		return fmt.Errorf("unknown resource %q (expected creds or hosts)", args[0])
	}
	id := args[1]

	switch kind {
	case "creds":
		existing, err := store.GetCred(id)
		if err != nil {
			return err
		}
		fs := flag.NewFlagSet("update creds", flag.ContinueOnError)
		fs.SetOutput(stderr)
		fs.StringVar(&existing.Username, "u", existing.Username, "username")
		fs.StringVar(&existing.Username, "user", existing.Username, "username")
		fs.StringVar(&existing.Password, "p", existing.Password, "password")
		fs.StringVar(&existing.Password, "password", existing.Password, "password")
		fs.StringVar(&existing.NTHash, "H", existing.NTHash, "NT hash")
		fs.StringVar(&existing.NTHash, "nt-hash", existing.NTHash, "NT hash")
		fs.StringVar(&existing.Domain, "d", existing.Domain, "domain")
		fs.StringVar(&existing.Domain, "domain", existing.Domain, "domain")
		fs.StringVar(&existing.Service, "s", existing.Service, "service/protocol")
		fs.StringVar(&existing.Service, "service", existing.Service, "service/protocol")
		fs.StringVar(&existing.Notes, "n", existing.Notes, "notes")
		fs.StringVar(&existing.Notes, "notes", existing.Notes, "notes")
		if err := fs.Parse(args[2:]); err != nil {
			return err
		}
		updated, err := store.UpdateCred(existing)
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "Updated credential %s (%s)\n", updated.ID, updated.Username)
		return nil

	case "hosts":
		existing, err := store.GetHost(id)
		if err != nil {
			return err
		}
		fs := flag.NewFlagSet("update hosts", flag.ContinueOnError)
		fs.SetOutput(stderr)
		fs.StringVar(&existing.IP, "ip", existing.IP, "IP address")
		fs.StringVar(&existing.IP, "i", existing.IP, "IP address")
		fs.StringVar(&existing.Hostname, "n", existing.Hostname, "hostname")
		fs.StringVar(&existing.Hostname, "hostname", existing.Hostname, "hostname")
		fs.StringVar(&existing.Role, "r", existing.Role, "role")
		fs.StringVar(&existing.Role, "role", existing.Role, "role")
		fs.StringVar(&existing.OS, "os", existing.OS, "operating system")
		fs.StringVar(&existing.Notes, "notes", existing.Notes, "notes")
		if err := fs.Parse(args[2:]); err != nil {
			return err
		}
		updated, err := store.UpdateHost(existing)
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "Updated host %s (%s)\n", updated.ID, updated.IP)
		return nil
	}
	return nil
}

func cmdList(store *history.Store, args []string, stdout, stderr io.Writer, getenv func(string) string) error {
	var kind string
	flagArgs := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		k, ok := normalizeKind(args[0])
		if !ok {
			return fmt.Errorf("unknown resource %q (expected creds or hosts)", args[0])
		}
		kind = k
		flagArgs = args[1:]
	}

	fs := flag.NewFlagSet("ls", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var filter string
	var asJSON bool
	var reveal bool
	fs.StringVar(&filter, "filter", "", "case-insensitive search filter")
	fs.BoolVar(&asJSON, "json", false, "output JSON")
	fs.BoolVar(&reveal, "reveal", false, "show plaintext passwords")
	if err := fs.Parse(flagArgs); err != nil {
		return err
	}
	if kind == "" && fs.NArg() > 0 {
		k, ok := normalizeKind(fs.Arg(0))
		if !ok {
			return fmt.Errorf("unknown resource %q (expected creds or hosts)", fs.Arg(0))
		}
		kind = k
	}

	switch kind {
	case "creds":
		creds, err := store.ListCreds(filter)
		if err != nil {
			return err
		}
		if asJSON {
			out, err := history.ExportCredsJSON(maskCreds(creds, reveal))
			if err != nil {
				return err
			}
			_, err = stdout.Write(out)
			return err
		}
		renderCredsTable(stdout, creds, reveal, getenv("AITS_CRED_ID"))
		return nil

	case "hosts":
		hosts, err := store.ListHosts(filter)
		if err != nil {
			return err
		}
		if asJSON {
			out, err := history.ExportHostsJSON(hosts)
			if err != nil {
				return err
			}
			_, err = stdout.Write(out)
			return err
		}
		renderHostsTable(stdout, hosts, getenv("AITS_HOST_ID"))
		return nil

	default:
		creds, err := store.ListCreds(filter)
		if err != nil {
			return err
		}
		hosts, err := store.ListHosts(filter)
		if err != nil {
			return err
		}
		if asJSON {
			payload := struct {
				Creds []history.Credential `json:"creds"`
				Hosts []history.Host       `json:"hosts"`
			}{
				Creds: maskCreds(creds, reveal),
				Hosts: hosts,
			}
			enc, err := json.MarshalIndent(payload, "", "  ")
			if err != nil {
				return err
			}
			_, err = stdout.Write(append(enc, '\n'))
			return err
		}
		fmt.Fprintln(stdout, "CREDENTIALS")
		renderCredsTable(stdout, creds, reveal, getenv("AITS_CRED_ID"))
		fmt.Fprintln(stdout)
		fmt.Fprintln(stdout, "HOSTS")
		renderHostsTable(stdout, hosts, getenv("AITS_HOST_ID"))
		return nil
	}
}

func maskCreds(creds []history.Credential, reveal bool) []history.Credential {
	if reveal {
		return creds
	}
	out := make([]history.Credential, len(creds))
	copy(out, creds)
	for i := range out {
		if out[i].Password != "" {
			out[i].Password = maskedSecret
		}
	}
	return out
}

func detectRenderContext(w io.Writer) (tui.Theme, int, bool) {
	if f, ok := w.(*os.File); ok {
		th := tui.DetectTheme(f)
		isTTY := tui.IsTTY(f)
		cols, _ := tui.Size(f.Fd())
		if cols <= 0 {
			cols = 80
		}
		return th, cols, isTTY
	}
	cols := 120
	if v, err := strconv.Atoi(os.Getenv("COLUMNS")); err == nil && v > 0 {
		cols = v
	}
	return tui.PlainTheme(), cols, false
}

func renderHistTable(w io.Writer, cols []tui.Column, rows [][]string) {
	th, width, isTTY := detectRenderContext(w)
	tbl := tui.Table{
		Columns: cols,
		Rows:    rows,
		Theme:   th,
		Plain:   !isTTY,
	}
	if out := tbl.Render(width); out != "" {
		fmt.Fprintln(w, out)
	}
}

func renderCredsTable(w io.Writer, creds []history.Credential, reveal bool, activeID string) {
	if len(creds) == 0 {
		fmt.Fprintln(w, "(no credentials)")
		return
	}
	th, _, _ := detectRenderContext(w)
	rows := make([][]string, 0, len(creds))
	for _, c := range creds {
		active := ""
		if activeID != "" && c.ID == activeID {
			active = th.Accent("*")
		}
		pw := ""
		if c.Password != "" {
			if reveal {
				pw = th.Warn(c.Password)
			} else {
				pw = th.Dim(maskedSecret)
			}
		}
		rows = append(rows, []string{
			active,
			th.Primary(c.ID),
			th.Primary(c.Username),
			pw,
			th.Dim(c.NTHash),
			th.Muted(c.Domain),
			th.Muted(c.Service),
			th.Muted(c.Notes),
		})
	}
	renderHistTable(w, []tui.Column{
		{Header: "*", Priority: tui.P0, MinWidth: 1, MaxWidth: 1},
		{Header: "ID", Priority: tui.P0, MinWidth: 3},
		{Header: "USERNAME", Priority: tui.P0, MinWidth: 8},
		{Header: "PASSWORD", Priority: tui.P1, MinWidth: 8},
		{Header: "NT_HASH", Priority: tui.P2, MinWidth: 8},
		{Header: "DOMAIN", Priority: tui.P1, MinWidth: 6},
		{Header: "SERVICE", Priority: tui.P2, MinWidth: 7},
		{Header: "NOTES", Priority: tui.P2, MinWidth: 8},
	}, rows)
}

func renderHostsTable(w io.Writer, hosts []history.Host, activeID string) {
	if len(hosts) == 0 {
		fmt.Fprintln(w, "(no hosts)")
		return
	}
	th, _, _ := detectRenderContext(w)
	rows := make([][]string, 0, len(hosts))
	for _, h := range hosts {
		active := ""
		if activeID != "" && h.ID == activeID {
			active = th.Accent("*")
		}
		rows = append(rows, []string{
			active,
			th.Primary(h.ID),
			th.Primary(h.IP),
			th.Muted(h.Hostname),
			th.Accent(h.Role),
			th.Muted(h.OS),
			th.Muted(h.Notes),
		})
	}
	renderHistTable(w, []tui.Column{
		{Header: "*", Priority: tui.P0, MinWidth: 1, MaxWidth: 1},
		{Header: "ID", Priority: tui.P0, MinWidth: 3},
		{Header: "IP", Priority: tui.P0, MinWidth: 7},
		{Header: "HOSTNAME", Priority: tui.P1, MinWidth: 8},
		{Header: "ROLE", Priority: tui.P1, MinWidth: 4},
		{Header: "OS", Priority: tui.P2, MinWidth: 6},
		{Header: "NOTES", Priority: tui.P2, MinWidth: 8},
	}, rows)
}

func cmdRemove(store *history.Store, args []string, stdout, _ io.Writer) error {
	if len(args) != 2 {
		return errors.New("usage: aits-hist rm <creds|hosts> <id>")
	}
	kind, ok := normalizeKind(args[0])
	if !ok {
		return fmt.Errorf("unknown resource %q (expected creds or hosts)", args[0])
	}
	id := args[1]

	switch kind {
	case "creds":
		if err := store.DeleteCred(id); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "Removed credential %s\n", id)
	case "hosts":
		if err := store.DeleteHost(id); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "Removed host %s\n", id)
	}
	return nil
}

func useFishShell(flagVal bool, getenv func(string) string) bool {
	if flagVal {
		return true
	}
	if getenv != nil {
		return strings.EqualFold(strings.TrimSpace(getenv("AITS_HIST_SHELL")), "fish")
	}
	return false
}

func cmdSet(store *history.Store, args []string, stdout, stderr io.Writer, selector selectorFunc, getenv func(string) string) error {
	var pos []string
	fishFlag := false
	for _, a := range args {
		if a == "--fish" {
			fishFlag = true
			continue
		}
		if strings.HasPrefix(a, "-") {
			fs := flag.NewFlagSet("set", flag.ContinueOnError)
			fs.SetOutput(stderr)
			fs.BoolVar(&fishFlag, "fish", fishFlag, "emit Fish shell syntax")
			if err := fs.Parse([]string{a}); err != nil {
				return err
			}
			continue
		}
		pos = append(pos, a)
	}
	if len(pos) < 1 || len(pos) > 2 {
		return errors.New("usage: aits-hist set <creds|hosts> [<id>] [--fish]")
	}
	kind, ok := normalizeKind(pos[0])
	if !ok {
		return fmt.Errorf("unknown resource %q (expected creds or hosts)", pos[0])
	}
	fish := useFishShell(fishFlag, getenv)

	switch kind {
	case "creds":
		var cred history.Credential
		var err error
		if len(pos) == 2 {
			cred, err = store.GetCred(pos[1])
			if err != nil {
				return err
			}
		} else {
			creds, err := store.ListCreds("")
			if err != nil {
				return err
			}
			if len(creds) == 0 {
				return errors.New("no credentials stored")
			}
			cfg := buildCredPickerConfig(creds)
			chosen, err := selector(cfg)
			if err != nil {
				return err
			}
			for _, c := range creds {
				if c.ID == chosen.ID {
					cred = c
					break
				}
			}
			if cred.ID == "" {
				return fmt.Errorf("credential %q not found", chosen.ID)
			}
		}
		out := history.FormatCredEnv(cred)
		if fish {
			out = history.FormatCredEnvFish(cred)
		}
		_, err = io.WriteString(stdout, out)
		return err

	case "hosts":
		var host history.Host
		var err error
		if len(pos) == 2 {
			host, err = store.GetHost(pos[1])
			if err != nil {
				return err
			}
		} else {
			hosts, err := store.ListHosts("")
			if err != nil {
				return err
			}
			if len(hosts) == 0 {
				return errors.New("no hosts stored")
			}
			cfg := buildHostPickerConfig(hosts)
			chosen, err := selector(cfg)
			if err != nil {
				return err
			}
			for _, h := range hosts {
				if h.ID == chosen.ID {
					host = h
					break
				}
			}
			if host.ID == "" {
				return fmt.Errorf("host %q not found", chosen.ID)
			}
		}
		out := history.FormatHostEnv(host)
		if fish {
			out = history.FormatHostEnvFish(host)
		}
		_, err = io.WriteString(stdout, out)
		return err
	}
	return nil
}

func cmdUnset(args []string, stdout, stderr io.Writer, getenv func(string) string) error {
	var pos []string
	fishFlag := false
	for _, a := range args {
		if a == "--fish" {
			fishFlag = true
			continue
		}
		if strings.HasPrefix(a, "-") {
			fs := flag.NewFlagSet("unset", flag.ContinueOnError)
			fs.SetOutput(stderr)
			fs.BoolVar(&fishFlag, "fish", fishFlag, "emit Fish shell syntax")
			if err := fs.Parse([]string{a}); err != nil {
				return err
			}
			continue
		}
		pos = append(pos, a)
	}
	if len(pos) > 1 {
		return errors.New("usage: aits-hist unset [creds|hosts] [--fish]")
	}
	scope := ""
	if len(pos) == 1 {
		scope = pos[0]
	}
	var out string
	var err error
	if useFishShell(fishFlag, getenv) {
		out, err = history.FormatUnsetFish(scope)
	} else {
		out, err = history.FormatUnset(scope)
	}
	if err != nil {
		return err
	}
	_, err = io.WriteString(stdout, out)
	return err
}

func cmdExport(store *history.Store, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: aits-hist export <creds|hosts> [--etc-hosts | --csv | --json]")
	}
	var kind string
	flagArgs := args
	if !strings.HasPrefix(args[0], "-") {
		k, ok := normalizeKind(args[0])
		if !ok {
			return fmt.Errorf("unknown resource %q (expected creds or hosts)", args[0])
		}
		kind = k
		flagArgs = args[1:]
	}

	fs := flag.NewFlagSet("export", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var etcHosts bool
	var asCSV bool
	var asJSON bool
	var filter string
	fs.BoolVar(&etcHosts, "etc-hosts", false, "output /etc/hosts format (hosts only)")
	fs.BoolVar(&asCSV, "csv", false, "output CSV format")
	fs.BoolVar(&asJSON, "json", false, "output JSON format")
	fs.StringVar(&filter, "filter", "", "case-insensitive search filter")
	if err := fs.Parse(flagArgs); err != nil {
		return err
	}
	if kind == "" && fs.NArg() > 0 {
		k, ok := normalizeKind(fs.Arg(0))
		if !ok {
			return fmt.Errorf("unknown resource %q (expected creds or hosts)", fs.Arg(0))
		}
		kind = k
	}
	if kind == "" {
		return errors.New("usage: aits-hist export <creds|hosts> [--etc-hosts | --csv | --json]")
	}

	switch kind {
	case "creds":
		if etcHosts {
			return errors.New("--etc-hosts is only supported for hosts")
		}
		creds, err := store.ListCreds(filter)
		if err != nil {
			return err
		}
		if asCSV {
			csvOut, err := history.ExportCredsCSV(creds)
			if err != nil {
				return err
			}
			_, err = io.WriteString(stdout, csvOut)
			return err
		}
		// Default to JSON.
		jsonOut, err := history.ExportCredsJSON(creds)
		if err != nil {
			return err
		}
		_, err = stdout.Write(jsonOut)
		return err

	case "hosts":
		hosts, err := store.ListHosts(filter)
		if err != nil {
			return err
		}
		if etcHosts {
			_, err = io.WriteString(stdout, history.ExportEtcHosts(hosts))
			return err
		}
		if asCSV {
			csvOut, err := history.ExportHostsCSV(hosts)
			if err != nil {
				return err
			}
			_, err = io.WriteString(stdout, csvOut)
			return err
		}
		jsonOut, err := history.ExportHostsJSON(hosts)
		if err != nil {
			return err
		}
		_, err = stdout.Write(jsonOut)
		return err
	}
	return nil
}

func cmdEnv(args []string, stdout, stderr io.Writer, getenv func(string) string) error {
	fs := flag.NewFlagSet("env", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var reveal bool
	fs.BoolVar(&reveal, "reveal", false, "show plaintext PASSWORD")
	if err := fs.Parse(args); err != nil {
		return err
	}

	th, _, _ := detectRenderContext(stdout)
	vars := make([]string, 0, len(history.CredEnvVars)+len(history.HostEnvVars))
	vars = append(vars, history.CredEnvVars...)
	vars = append(vars, history.HostEnvVars...)

	rows := make([][]string, 0, len(vars))
	for _, k := range vars {
		v := getenv(k)
		if v == "" {
			continue
		}
		valStr := th.Primary(v)
		if k == "PASSWORD" && !reveal {
			valStr = th.Dim(maskedSecret)
		}
		rows = append(rows, []string{th.Accent(k), valStr})
	}
	if len(rows) == 0 {
		fmt.Fprintln(stdout, "(no active AITS target environment variables)")
		return nil
	}
	renderHistTable(stdout, []tui.Column{
		{Header: "VARIABLE", Priority: tui.P0, MinWidth: 10},
		{Header: "VALUE", Priority: tui.P0, MinWidth: 12},
	}, rows)
	return nil
}

func buildCredPickerConfig(creds []history.Credential) tui.PickerConfig {
	items := make([]tui.PickerItem, len(creds))
	for i, c := range creds {
		var cols []string
		cols = append(cols, c.ID, c.Username)
		if c.Domain != "" {
			cols = append(cols, "@"+c.Domain)
		}
		if c.Password != "" {
			cols = append(cols, "pass: "+maskedSecret)
		} else if c.NTHash != "" {
			h := c.NTHash
			if len(h) > 12 {
				h = h[:8] + "…" + h[len(h)-4:]
			}
			cols = append(cols, "hash: "+h)
		}
		if c.Service != "" {
			cols = append(cols, "["+c.Service+"]")
		}
		if c.Notes != "" {
			cols = append(cols, c.Notes)
		}
		items[i] = tui.PickerItem{
			ID:            c.ID,
			Columns:       cols,
			Preview:       formatOneLineExport(history.FormatCredEnv(c)),
			MaskedPreview: formatOneLineExport(history.FormatCredEnv(maskCred(c))),
			SearchText:    strings.Join([]string{c.ID, c.Username, c.Domain, c.Service, c.Notes}, " "),
		}
	}
	return tui.PickerConfig{
		Title:       "aih set creds",
		Items:       items,
		AllowReveal: true,
	}
}

func buildHostPickerConfig(hosts []history.Host) tui.PickerConfig {
	items := make([]tui.PickerItem, len(hosts))
	for i, h := range hosts {
		var cols []string
		cols = append(cols, h.ID, h.IP)
		if h.Hostname != "" {
			cols = append(cols, h.Hostname)
		}
		if h.Role != "" {
			cols = append(cols, "["+h.Role+"]")
		}
		if h.OS != "" {
			cols = append(cols, "("+h.OS+")")
		}
		if h.Notes != "" {
			cols = append(cols, h.Notes)
		}
		items[i] = tui.PickerItem{
			ID:         h.ID,
			Columns:    cols,
			Preview:    formatOneLineExport(history.FormatHostEnv(h)),
			SearchText: strings.Join([]string{h.ID, h.IP, h.Hostname, h.Role, h.OS, h.Notes}, " "),
		}
	}
	return tui.PickerConfig{
		Title: "aih set hosts",
		Items: items,
	}
}

func maskCred(c history.Credential) history.Credential {
	if c.Password != "" {
		c.Password = maskedSecret
	}
	return c
}

func formatOneLineExport(multiLine string) string {
	lines := strings.Split(strings.TrimSpace(multiLine), "\n")
	if len(lines) == 0 {
		return ""
	}
	parts := make([]string, 0, len(lines))
	for i, ln := range lines {
		ln = strings.TrimSpace(ln)
		if ln == "" {
			continue
		}
		if i > 0 {
			ln = strings.TrimPrefix(ln, "export ")
		}
		parts = append(parts, ln)
	}
	return strings.Join(parts, " ")
}
