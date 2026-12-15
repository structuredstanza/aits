package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/aits/workstation/internal/history"
)

const maskedSecret = "********"

type selectorFunc func(title string, items []selectorItem) (int, error)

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
		err = cmdList(store, rest, stdout, stderr)
	case "rm", "del", "delete":
		err = cmdRemove(store, rest, stdout, stderr)
	case "update", "edit":
		err = cmdUpdate(store, rest, stdout, stderr)
	case "set":
		err = cmdSet(store, rest, stdout, stderr, selector)
	case "unset":
		err = cmdUnset(rest, stdout, stderr)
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
  set        <creds|hosts> [<id>]        Emit shell exports (interactive TTY selector if <id> omitted)
  unset      [creds|hosts]               Emit shell unset statements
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

func cmdList(store *history.Store, args []string, stdout, stderr io.Writer) error {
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
		renderCredsTable(stdout, creds, reveal)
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
		renderHostsTable(stdout, hosts)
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
		renderCredsTable(stdout, creds, reveal)
		fmt.Fprintln(stdout)
		fmt.Fprintln(stdout, "HOSTS")
		renderHostsTable(stdout, hosts)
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

func renderCredsTable(w io.Writer, creds []history.Credential, reveal bool) {
	if len(creds) == 0 {
		fmt.Fprintln(w, "(no credentials)")
		return
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tUSERNAME\tPASSWORD\tNT_HASH\tDOMAIN\tSERVICE\tNOTES")
	for _, c := range creds {
		pw := ""
		if c.Password != "" {
			if reveal {
				pw = c.Password
			} else {
				pw = maskedSecret
			}
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			c.ID, c.Username, pw, c.NTHash, c.Domain, c.Service, c.Notes)
	}
	_ = tw.Flush()
}

func renderHostsTable(w io.Writer, hosts []history.Host) {
	if len(hosts) == 0 {
		fmt.Fprintln(w, "(no hosts)")
		return
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tIP\tHOSTNAME\tROLE\tOS\tNOTES")
	for _, h := range hosts {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n",
			h.ID, h.IP, h.Hostname, h.Role, h.OS, h.Notes)
	}
	_ = tw.Flush()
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

func cmdSet(store *history.Store, args []string, stdout, _ io.Writer, selector selectorFunc) error {
	if len(args) < 1 || len(args) > 2 {
		return errors.New("usage: aits-hist set <creds|hosts> [<id>]")
	}
	kind, ok := normalizeKind(args[0])
	if !ok {
		return fmt.Errorf("unknown resource %q (expected creds or hosts)", args[0])
	}

	switch kind {
	case "creds":
		var cred history.Credential
		var err error
		if len(args) == 2 {
			cred, err = store.GetCred(args[1])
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
			items := make([]selectorItem, len(creds))
			for i, c := range creds {
				label := fmt.Sprintf("%-4s %-20s", c.ID, c.Username)
				if c.Domain != "" {
					label += " @" + c.Domain
				}
				if c.Service != "" {
					label += " [" + c.Service + "]"
				}
				if c.Notes != "" {
					label += " - " + c.Notes
				}
				items[i] = selectorItem{
					ID:     c.ID,
					Label:  label,
					Search: strings.Join([]string{c.ID, c.Username, c.Domain, c.Service, c.Notes}, " "),
				}
			}
			idx, err := selector("Select Credential", items)
			if err != nil {
				return err
			}
			cred = creds[idx]
		}
		_, err = io.WriteString(stdout, history.FormatCredEnv(cred))
		return err

	case "hosts":
		var host history.Host
		var err error
		if len(args) == 2 {
			host, err = store.GetHost(args[1])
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
			items := make([]selectorItem, len(hosts))
			for i, h := range hosts {
				label := fmt.Sprintf("%-4s %-16s %-24s", h.ID, h.IP, h.Hostname)
				if h.Role != "" {
					label += " [" + h.Role + "]"
				}
				if h.OS != "" {
					label += " (" + h.OS + ")"
				}
				items[i] = selectorItem{
					ID:     h.ID,
					Label:  label,
					Search: strings.Join([]string{h.ID, h.IP, h.Hostname, h.Role, h.OS, h.Notes}, " "),
				}
			}
			idx, err := selector("Select Host", items)
			if err != nil {
				return err
			}
			host = hosts[idx]
		}
		_, err = io.WriteString(stdout, history.FormatHostEnv(host))
		return err
	}
	return nil
}

func cmdUnset(args []string, stdout, _ io.Writer) error {
	if len(args) > 1 {
		return errors.New("usage: aits-hist unset [creds|hosts]")
	}
	scope := ""
	if len(args) == 1 {
		scope = args[0]
	}
	out, err := history.FormatUnset(scope)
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

	tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "VARIABLE\tVALUE")
	vars := make([]string, 0, len(history.CredEnvVars)+len(history.HostEnvVars))
	vars = append(vars, history.CredEnvVars...)
	vars = append(vars, history.HostEnvVars...)

	anySet := false
	for _, k := range vars {
		v := getenv(k)
		if v == "" {
			continue
		}
		anySet = true
		if k == "PASSWORD" && !reveal {
			v = maskedSecret
		}
		fmt.Fprintf(tw, "%s\t%s\n", k, v)
	}
	if !anySet {
		fmt.Fprintln(stdout, "(no active AITS target environment variables)")
		return nil
	}
	return tw.Flush()
}
