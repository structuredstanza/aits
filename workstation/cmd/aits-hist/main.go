package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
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
	return runWithStdin(args, os.Stdin, stdout, stderr, getenv, selector)
}

func runWithStdin(args []string, stdin io.Reader, stdout, stderr io.Writer, getenv func(string) string, selector selectorFunc) int {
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
	case "import":
		err = cmdImport(store, rest, stdin, stdout, stderr)
	case "env":
		err = cmdEnv(rest, stdout, stderr, getenv)
	default:
		fmt.Fprintf(stderr, "error: unknown subcommand %q\n\n", sub)
		printUsage(stderr)
		return 2
	}

	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		if errors.Is(err, ErrSelectionCanceled) {
			return 130
		}
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	return 0
}

func printUsage(w io.Writer) {
	fmt.Fprint(w, `aits-hist (aih) - AITS Core Credential, Host & Pivot Manager

Usage:
  aits-hist [--file PATH] <command> [arguments]

Commands:
  add creds   -u USER [-p PASS] [-H NT_HASH] [-d DOMAIN] [-s SERVICE] [-n NOTES]
  add hosts   --ip IP [-n HOSTNAME] [-r ROLE] [--os OS] [--notes NOTES]
  add pivots  --name NAME --kind <socks5|socks4|http|ligolo|ssh> [--listen ADDR] [--target CIDR] [--iface IFACE] [--krb5 PATH] [--notes NOTES]
  import      [--nmap FILE|-] [--gnmap FILE|-] [--nxc FILE|-] [--json]
  ls          [creds|hosts|pivots] [--filter QUERY] [--json] [--reveal]
  rm          <creds|hosts|pivots> <id|name>
  update      <creds|hosts|pivots> <id|name> [flags]
  set         <creds|hosts|pivots> [<id|name>] [--fish]  Emit shell exports (interactive TTY selector if omitted)
  unset       [creds|hosts|pivots] [--fish]              Emit shell unset statements
  export      <creds|hosts|pivots> [--etc-hosts | --csv | --json | --proxychains] [--out PATH]
  env         [--reveal]                                 Show active AITS target environment variables

Shell integration example:
  eval "$(aits-hist set creds)"
  eval "$(aits-hist set hosts)"
  eval "$(aits-hist set pivots)"
  eval "$(aits-hist unset)"
`)
}

func normalizeKind(s string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "creds", "cred", "c":
		return "creds", true
	case "hosts", "host", "h":
		return "hosts", true
	case "pivots", "pivot", "p":
		return "pivots", true
	default:
		return "", false
	}
}

func cmdAdd(store *history.Store, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: aits-hist add <creds|hosts|pivots> [flags]")
	}
	kind, ok := normalizeKind(args[0])
	if !ok {
		return fmt.Errorf("unknown resource %q (expected creds, hosts, or pivots)", args[0])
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

	case "pivots":
		fs := flag.NewFlagSet("add pivots", flag.ContinueOnError)
		fs.SetOutput(stderr)
		var p history.Pivot
		fs.StringVar(&p.Name, "name", "", "pivot name (required)")
		fs.StringVar(&p.Kind, "kind", "", "pivot kind: socks5|socks4|http|ligolo|ssh (required)")
		fs.StringVar(&p.ListenAddr, "listen", "", "listen address (e.g. 127.0.0.1:1080)")
		fs.StringVar(&p.TargetCIDR, "target", "", "target CIDR (e.g. 10.10.20.0/24)")
		fs.StringVar(&p.Interface, "iface", "", "tunnel interface (e.g. ligolo0)")
		fs.StringVar(&p.Krb5CCName, "krb5", "", "Kerberos ccache path (e.g. /workspace/t.ccache)")
		fs.StringVar(&p.Notes, "notes", "", "notes")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		created, err := store.AddPivot(p)
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "Added pivot %s (%s / %s)\n", created.ID, created.Name, created.Kind)
		return nil
	}
	return nil
}

func cmdUpdate(store *history.Store, args []string, stdout, stderr io.Writer) error {
	if len(args) < 2 {
		return errors.New("usage: aits-hist update <creds|hosts|pivots> <id|name> [flags]")
	}
	kind, ok := normalizeKind(args[0])
	if !ok {
		return fmt.Errorf("unknown resource %q (expected creds, hosts, or pivots)", args[0])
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

	case "pivots":
		existing, err := store.FindPivot(id)
		if err != nil {
			return err
		}
		fs := flag.NewFlagSet("update pivots", flag.ContinueOnError)
		fs.SetOutput(stderr)
		fs.StringVar(&existing.Name, "name", existing.Name, "pivot name")
		fs.StringVar(&existing.Kind, "kind", existing.Kind, "pivot kind: socks5|socks4|http|ligolo|ssh")
		fs.StringVar(&existing.Kind, "type", existing.Kind, "pivot kind: socks5|socks4|http|ligolo|ssh")
		fs.StringVar(&existing.ListenAddr, "listen", existing.ListenAddr, "listen address (host:port)")
		fs.StringVar(&existing.TargetCIDR, "target", existing.TargetCIDR, "target CIDR")
		fs.StringVar(&existing.Interface, "iface", existing.Interface, "tunnel interface")
		fs.StringVar(&existing.Krb5CCName, "krb5", existing.Krb5CCName, "Kerberos ccache path")
		fs.StringVar(&existing.Notes, "notes", existing.Notes, "notes")
		if err := fs.Parse(args[2:]); err != nil {
			return err
		}
		updated, err := store.UpdatePivot(existing)
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "Updated pivot %s (%s / %s)\n", updated.ID, updated.Name, updated.Kind)
		return nil

	default:
		return fmt.Errorf("unknown resource %q (expected creds, hosts, or pivots)", args[0])
	}
}

func cmdList(store *history.Store, args []string, stdout, stderr io.Writer, getenv func(string) string) error {
	var kind string
	flagArgs := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		k, ok := normalizeKind(args[0])
		if !ok {
			return fmt.Errorf("unknown resource %q (expected creds, hosts, or pivots)", args[0])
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
	fs.BoolVar(&reveal, "reveal", false, "show plaintext passwords and NT hashes")
	if err := fs.Parse(flagArgs); err != nil {
		return err
	}
	if kind == "" && fs.NArg() > 0 {
		k, ok := normalizeKind(fs.Arg(0))
		if !ok {
			return fmt.Errorf("unknown resource %q (expected creds, hosts, or pivots)", fs.Arg(0))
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

	case "pivots":
		pivots, err := store.ListPivots(filter)
		if err != nil {
			return err
		}
		if asJSON {
			out, err := history.ExportPivotsJSON(pivots)
			if err != nil {
				return err
			}
			_, err = stdout.Write(out)
			return err
		}
		renderPivotsTable(stdout, pivots, getenv("AITS_PIVOT"))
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
		pivots, err := store.ListPivots(filter)
		if err != nil {
			return err
		}
		if asJSON {
			payload := struct {
				Creds  []history.Credential `json:"creds"`
				Hosts  []history.Host       `json:"hosts"`
				Pivots []history.Pivot      `json:"pivots"`
			}{
				Creds:  maskCreds(creds, reveal),
				Hosts:  hosts,
				Pivots: pivots,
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
		fmt.Fprintln(stdout)
		fmt.Fprintln(stdout, "PIVOTS")
		renderPivotsTable(stdout, pivots, getenv("AITS_PIVOT"))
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
		out[i] = maskCred(out[i])
	}
	return out
}

func renderCredsTable(w io.Writer, creds []history.Credential, reveal bool, activeID string) {
	if len(creds) == 0 {
		fmt.Fprintln(w, "(no credentials)")
		return
	}
	th, _, _ := tui.DetectRenderContext(w)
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
		nt := ""
		if c.NTHash != "" {
			if reveal {
				nt = th.Warn(c.NTHash)
			} else {
				nt = th.Dim(maskedSecret)
			}
		}
		rows = append(rows, []string{
			active,
			th.Primary(c.ID),
			th.Primary(c.Username),
			pw,
			nt,
			th.Muted(c.Domain),
			th.Muted(c.Service),
			th.Muted(c.Notes),
		})
	}
	tui.RenderTable(w, []tui.Column{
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
	th, _, _ := tui.DetectRenderContext(w)
	rows := make([][]string, 0, len(hosts))
	for _, h := range hosts {
		active := ""
		if activeID != "" && h.ID == activeID {
			active = th.Accent("*")
		}
		notes := h.Notes
		if len(h.Tags) > 0 {
			tagStr := strings.Join(h.Tags, ", ")
			if notes == "" {
				notes = tagStr
			} else {
				notes = notes + " [" + tagStr + "]"
			}
		}
		rows = append(rows, []string{
			active,
			th.Primary(h.ID),
			th.Primary(h.IP),
			th.Muted(h.Hostname),
			th.Accent(h.Role),
			th.Muted(h.OS),
			th.Muted(notes),
		})
	}
	tui.RenderTable(w, []tui.Column{
		{Header: "*", Priority: tui.P0, MinWidth: 1, MaxWidth: 1},
		{Header: "ID", Priority: tui.P0, MinWidth: 3},
		{Header: "IP", Priority: tui.P0, MinWidth: 7},
		{Header: "HOSTNAME", Priority: tui.P1, MinWidth: 8},
		{Header: "ROLE", Priority: tui.P1, MinWidth: 4},
		{Header: "OS", Priority: tui.P2, MinWidth: 6},
		{Header: "NOTES", Priority: tui.P2, MinWidth: 8},
	}, rows)
}

func renderPivotsTable(w io.Writer, pivots []history.Pivot, activeName string) {
	if len(pivots) == 0 {
		fmt.Fprintln(w, "(no pivots)")
		return
	}
	th, _, _ := tui.DetectRenderContext(w)
	rows := make([][]string, 0, len(pivots))
	for _, p := range pivots {
		active := ""
		if activeName != "" && (strings.EqualFold(p.Name, activeName) || p.ID == activeName) {
			active = th.Accent("*")
		}
		endpoint := p.ListenAddr
		if endpoint == "" {
			endpoint = p.Interface
		}
		rows = append(rows, []string{
			active,
			th.Primary(p.ID),
			th.Primary(p.Name),
			th.Accent(p.Kind),
			th.Muted(endpoint),
			th.Muted(p.TargetCIDR),
			th.Muted(p.Krb5CCName),
			th.Muted(p.Notes),
		})
	}
	tui.RenderTable(w, []tui.Column{
		{Header: "*", Priority: tui.P0, MinWidth: 1, MaxWidth: 1},
		{Header: "ID", Priority: tui.P0, MinWidth: 3},
		{Header: "NAME", Priority: tui.P0, MinWidth: 6},
		{Header: "KIND", Priority: tui.P0, MinWidth: 6},
		{Header: "LISTEN/IFACE", Priority: tui.P1, MinWidth: 12},
		{Header: "TARGET", Priority: tui.P1, MinWidth: 10},
		{Header: "KRB5CCNAME", Priority: tui.P2, MinWidth: 10},
		{Header: "NOTES", Priority: tui.P2, MinWidth: 8},
	}, rows)
}

func cmdRemove(store *history.Store, args []string, stdout, _ io.Writer) error {
	if len(args) != 2 {
		return errors.New("usage: aits-hist rm <creds|hosts|pivots> <id|name>")
	}
	kind, ok := normalizeKind(args[0])
	if !ok {
		return fmt.Errorf("unknown resource %q (expected creds, hosts, or pivots)", args[0])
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
	case "pivots":
		if err := store.RemovePivot(id); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "Removed pivot %s\n", id)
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
		return errors.New("usage: aits-hist set <creds|hosts|pivots> [<id|name>] [--fish]")
	}
	kind, ok := normalizeKind(pos[0])
	if !ok {
		return fmt.Errorf("unknown resource %q (expected creds, hosts, or pivots)", pos[0])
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

	case "pivots":
		var pivot history.Pivot
		var err error
		if len(pos) == 2 {
			pivot, err = store.FindPivot(pos[1])
			if err != nil {
				return err
			}
		} else {
			pivots, err := store.ListPivots("")
			if err != nil {
				return err
			}
			if len(pivots) == 0 {
				return errors.New("no pivots stored")
			}
			cfg := buildPivotPickerConfig(pivots)
			chosen, err := selector(cfg)
			if err != nil {
				return err
			}
			for _, p := range pivots {
				if p.ID == chosen.ID {
					pivot = p
					break
				}
			}
			if pivot.ID == "" {
				return fmt.Errorf("pivot %q not found", chosen.ID)
			}
		}

		proxychainsPath := ""
		if isProxyPivot(pivot) {
			conf := history.ExportProxychainsConf([]history.Pivot{pivot})
			if !strings.HasSuffix(strings.TrimSpace(conf), "[ProxyList]") {
				proxychainsPath = resolveProxychainsPath(store, getenv)
				if err := os.MkdirAll(filepath.Dir(proxychainsPath), 0o700); err != nil {
					return fmt.Errorf("create proxychains dir: %w", err)
				}
				if err := writeFileAtomic(proxychainsPath, []byte(conf), 0o600); err != nil {
					return fmt.Errorf("write proxychains config: %w", err)
				}
			} else if _, _, err := net.SplitHostPort(strings.TrimSpace(pivot.ListenAddr)); err != nil {
				fmt.Fprintf(stderr, "warning: pivot %q listen address %q is invalid host:port (%v); proxychains.conf not written\n", pivot.Name, pivot.ListenAddr, err)
			} else {
				fmt.Fprintf(stderr, "warning: pivot %q listen address %q has invalid port; proxychains.conf not written\n", pivot.Name, pivot.ListenAddr)
			}
		}

		out := history.ExportPivotShell(pivot, proxychainsPath)
		if fish {
			out = history.ExportPivotShellFish(pivot, proxychainsPath)
		}
		_, err = io.WriteString(stdout, out)
		return err
	}
	return nil
}

func isProxyPivot(p history.Pivot) bool {
	switch strings.ToLower(strings.TrimSpace(p.Kind)) {
	case "socks5", "socks4", "http":
		return strings.TrimSpace(p.ListenAddr) != ""
	default:
		return false
	}
}

func resolveProxychainsPath(store *history.Store, getenv func(string) string) string {
	if getenv != nil {
		if p := strings.TrimSpace(getenv("AITS_PROXYCHAINS_CONF")); p != "" {
			return p
		}
	}
	if fi, err := os.Stat("/workspace"); err == nil && fi.IsDir() {
		return "/workspace/proxychains.conf"
	}
	return filepath.Join(filepath.Dir(store.Path()), "proxychains.conf")
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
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
		return errors.New("usage: aits-hist unset [creds|hosts|pivots] [--fish]")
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
		return errors.New("usage: aits-hist export <creds|hosts|pivots> [--etc-hosts | --csv | --json | --proxychains] [--out PATH]")
	}
	var kind string
	flagArgs := args
	if !strings.HasPrefix(args[0], "-") {
		k, ok := normalizeKind(args[0])
		if !ok {
			return fmt.Errorf("unknown resource %q (expected creds, hosts, or pivots)", args[0])
		}
		kind = k
		flagArgs = args[1:]
	}

	fs := flag.NewFlagSet("export", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var etcHosts bool
	var asCSV bool
	var asJSON bool
	var proxychains bool
	var outPath string
	var filter string
	fs.BoolVar(&etcHosts, "etc-hosts", false, "output /etc/hosts format (hosts only)")
	fs.BoolVar(&asCSV, "csv", false, "output CSV format")
	fs.BoolVar(&asJSON, "json", false, "output JSON format")
	fs.BoolVar(&proxychains, "proxychains", false, "output proxychains4.conf format (pivots only)")
	fs.StringVar(&outPath, "out", "", "write output to file path instead of stdout")
	fs.StringVar(&filter, "filter", "", "case-insensitive search filter")
	if err := fs.Parse(flagArgs); err != nil {
		return err
	}
	if kind == "" && fs.NArg() > 0 {
		k, ok := normalizeKind(fs.Arg(0))
		if !ok {
			return fmt.Errorf("unknown resource %q (expected creds, hosts, or pivots)", fs.Arg(0))
		}
		kind = k
	}
	if kind == "" {
		return errors.New("usage: aits-hist export <creds|hosts|pivots> [--etc-hosts | --csv | --json | --proxychains] [--out PATH]")
	}

	switch kind {
	case "creds":
		if etcHosts || proxychains {
			return errors.New("--etc-hosts and --proxychains are not supported for creds")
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
			return writeExportOutput(stdout, outPath, []byte(csvOut))
		}
		// Default to JSON.
		jsonOut, err := history.ExportCredsJSON(creds)
		if err != nil {
			return err
		}
		return writeExportOutput(stdout, outPath, jsonOut)

	case "hosts":
		if proxychains {
			return errors.New("--proxychains is only supported for pivots")
		}
		hosts, err := store.ListHosts(filter)
		if err != nil {
			return err
		}
		if etcHosts {
			return writeExportOutput(stdout, outPath, []byte(history.ExportEtcHosts(hosts)))
		}
		if asCSV {
			csvOut, err := history.ExportHostsCSV(hosts)
			if err != nil {
				return err
			}
			return writeExportOutput(stdout, outPath, []byte(csvOut))
		}
		jsonOut, err := history.ExportHostsJSON(hosts)
		if err != nil {
			return err
		}
		return writeExportOutput(stdout, outPath, jsonOut)

	case "pivots":
		if etcHosts || asCSV {
			return errors.New("--etc-hosts and --csv are not supported for pivots")
		}
		pivots, err := store.ListPivots(filter)
		if err != nil {
			return err
		}
		if proxychains {
			conf := history.ExportProxychainsConf(pivots)
			return writeExportOutput(stdout, outPath, []byte(conf))
		}
		jsonOut, err := history.ExportPivotsJSON(pivots)
		if err != nil {
			return err
		}
		return writeExportOutput(stdout, outPath, jsonOut)
	}
	return nil
}

func writeExportOutput(stdout io.Writer, outPath string, content []byte) error {
	if strings.TrimSpace(outPath) == "" {
		_, err := stdout.Write(content)
		return err
	}
	if err := os.MkdirAll(filepath.Dir(outPath), 0o700); err != nil {
		return fmt.Errorf("create output directory: %w", err)
	}
	if err := os.WriteFile(outPath, content, 0o600); err != nil {
		return fmt.Errorf("write output file: %w", err)
	}
	fmt.Fprintf(stdout, "Wrote %s\n", outPath)
	return nil
}

func cmdImport(store *history.Store, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("import", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var nmapPath string
	var gnmapPath string
	var nxcPath string
	var asJSON bool
	fs.StringVar(&nmapPath, "nmap", "", "Nmap XML file path (or - for stdin)")
	fs.StringVar(&gnmapPath, "gnmap", "", "Nmap grepable file path (or - for stdin)")
	fs.StringVar(&nxcPath, "nxc", "", "NetExec/CrackMapExec output file path (or - for stdin)")
	fs.BoolVar(&asJSON, "json", false, "output JSON summary")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if nmapPath == "" && gnmapPath == "" && nxcPath == "" {
		return errors.New("usage: aits-hist import [--nmap <file|->] [--gnmap <file|->] [--nxc <file|->] [--json]")
	}

	var allHosts []history.Host
	var allCreds []history.Cred
	stdinUsed := false

	if nmapPath != "" {
		raw, err := readImportSource(nmapPath, stdin, &stdinUsed)
		if err != nil {
			return fmt.Errorf("read --nmap: %w", err)
		}
		hosts, err := history.ParseNmapXML(raw)
		if err != nil {
			return err
		}
		allHosts = append(allHosts, hosts...)
	}
	if gnmapPath != "" {
		raw, err := readImportSource(gnmapPath, stdin, &stdinUsed)
		if err != nil {
			return fmt.Errorf("read --gnmap: %w", err)
		}
		hosts, err := history.ParseGnmap(raw)
		if err != nil {
			return err
		}
		allHosts = append(allHosts, hosts...)
	}
	if nxcPath != "" {
		raw, err := readImportSource(nxcPath, stdin, &stdinUsed)
		if err != nil {
			return fmt.Errorf("read --nxc: %w", err)
		}
		hosts, creds, err := history.ParseNetExec(raw)
		if err != nil {
			return err
		}
		allHosts = append(allHosts, hosts...)
		allCreds = append(allCreds, creds...)
	}

	hostsAdded, hostsUpdated, err := store.ImportHosts(allHosts)
	if err != nil {
		return fmt.Errorf("import hosts: %w", err)
	}
	credsAdded, err := store.ImportCreds(allCreds)
	if err != nil {
		return fmt.Errorf("import creds: %w", err)
	}

	if asJSON {
		payload := struct {
			HostsAdded   int `json:"hosts_added"`
			HostsUpdated int `json:"hosts_updated"`
			CredsAdded   int `json:"creds_added"`
		}{
			HostsAdded:   hostsAdded,
			HostsUpdated: hostsUpdated,
			CredsAdded:   credsAdded,
		}
		enc, err := json.MarshalIndent(payload, "", "  ")
		if err != nil {
			return err
		}
		_, err = stdout.Write(append(enc, '\n'))
		return err
	}
	fmt.Fprintf(stdout, "Imported hosts: %d added, %d updated; creds: %d added\n", hostsAdded, hostsUpdated, credsAdded)
	return nil
}

func readImportSource(path string, stdin io.Reader, stdinUsed *bool) ([]byte, error) {
	if strings.TrimSpace(path) == "-" {
		if *stdinUsed {
			return nil, errors.New("stdin (-) can only be used for one input flag")
		}
		*stdinUsed = true
		return io.ReadAll(stdin)
	}
	return os.ReadFile(path)
}

func cmdEnv(args []string, stdout, stderr io.Writer, getenv func(string) string) error {
	fs := flag.NewFlagSet("env", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var reveal bool
	fs.BoolVar(&reveal, "reveal", false, "show plaintext PASSWORD and NT_HASH")
	if err := fs.Parse(args); err != nil {
		return err
	}

	th, _, _ := tui.DetectRenderContext(stdout)
	vars := make([]string, 0, len(history.CredEnvVars)+len(history.HostEnvVars)+len(history.PivotEnvVars))
	vars = append(vars, history.CredEnvVars...)
	vars = append(vars, history.HostEnvVars...)
	vars = append(vars, history.PivotEnvVars...)

	rows := make([][]string, 0, len(vars))
	for _, k := range vars {
		v := getenv(k)
		if v == "" {
			continue
		}
		valStr := th.Primary(v)
		if (k == "PASSWORD" || k == "NT_HASH") && !reveal {
			valStr = th.Dim(maskedSecret)
		}
		rows = append(rows, []string{th.Accent(k), valStr})
	}
	if len(rows) == 0 {
		fmt.Fprintln(stdout, "(no active AITS target environment variables)")
		return nil
	}
	tui.RenderTable(stdout, []tui.Column{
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
			cols = append(cols, "hash: "+maskedSecret)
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

func buildPivotPickerConfig(pivots []history.Pivot) tui.PickerConfig {
	items := make([]tui.PickerItem, len(pivots))
	for i, p := range pivots {
		var cols []string
		cols = append(cols, p.ID, p.Name, "["+p.Kind+"]")
		if p.ListenAddr != "" {
			cols = append(cols, p.ListenAddr)
		} else if p.Interface != "" {
			cols = append(cols, p.Interface)
		}
		if p.TargetCIDR != "" {
			cols = append(cols, "-> "+p.TargetCIDR)
		}
		if p.Krb5CCName != "" {
			cols = append(cols, "krb5:"+p.Krb5CCName)
		}
		if p.Notes != "" {
			cols = append(cols, p.Notes)
		}
		items[i] = tui.PickerItem{
			ID:         p.ID,
			Columns:    cols,
			Preview:    formatOneLineExport(history.ExportPivotShell(p, "")),
			SearchText: strings.Join([]string{p.ID, p.Name, p.Kind, p.ListenAddr, p.TargetCIDR, p.Interface, p.Krb5CCName, p.Notes}, " "),
		}
	}
	return tui.PickerConfig{
		Title: "aih set pivots",
		Items: items,
	}
}

func maskCred(c history.Credential) history.Credential {
	if c.Password != "" {
		c.Password = maskedSecret
	}
	if c.NTHash != "" {
		c.NTHash = maskedSecret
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
