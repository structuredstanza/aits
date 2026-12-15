package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/aits/opsec/internal/eval"
	"github.com/aits/opsec/internal/kb"
	"github.com/aits/opsec/internal/roe"
	"github.com/aits/opsec/internal/scrub"
	"github.com/aits/opsec/internal/server"
)

const Version = "0.1.0"

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		printUsage(os.Stderr)
		return 1
	}

	switch args[0] {
	case "serve":
		return cmdServe(args[1:])
	case "evaluate", "eval":
		return cmdEvaluate(args[1:])
	case "scrub":
		return cmdScrub(args[1:])
	case "rehydrate":
		return cmdRehydrate(args[1:])
	case "validate-roe":
		return cmdValidateRoE(args[1:])
	case "init-roe":
		return cmdInitRoE(args[1:])
	case "kb":
		return cmdKB(args[1:])
	case "status":
		return cmdStatus(args[1:])
	case "version", "--version", "-v":
		fmt.Printf("aits-opsec %s\n", Version)
		return 0
	case "help", "--help", "-h":
		printUsage(os.Stdout)
		return 0
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n\n", args[0])
		printUsage(os.Stderr)
		return 1
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintf(w, `aits-opsec %s - Fail-Closed OPSEC Oracle & Cloud LLM Scrubber

Usage:
  aits-opsec <command> [flags]

Commands:
  serve         Run the local-only Unix Domain Socket daemon (~/.aits/opsec.sock)
  evaluate      Evaluate a command against roe.yml, VPN kill-switch, and OPSEC KB
  scrub         Scrub & pseudonymize text before sending to a Cloud LLM
  rehydrate     Restore pseudonymized aliases locally after Cloud LLM response
  validate-roe  Strictly validate a roe.yml engagement policy file
  init-roe      Generate a starter roe.yml policy file
  kb search     Search the offline OPSEC Knowledge Base (MITRE/Sigma/tools)
  status        Query the running aits-opsec UDS daemon status
  version       Print version information
`, Version)
}

func defaultRoEPath() string {
	if p := strings.TrimSpace(os.Getenv("AITS_ROE_FILE")); p != "" {
		return p
	}
	if _, err := os.Stat("/workspace/roe.yml"); err == nil {
		return "/workspace/roe.yml"
	}
	return "roe.yml"
}

func defaultMapPath(roePath string) string {
	if p := strings.TrimSpace(os.Getenv("AITS_OPSEC_MAP")); p != "" {
		return p
	}
	if fi, err := os.Stat("/workspace"); err == nil && fi.IsDir() {
		return "/workspace/.aits-opsec-map.json"
	}
	if roePath != "" {
		return filepath.Join(filepath.Dir(roePath), ".aits-opsec-map.json")
	}
	return ".aits-opsec-map.json"
}

func defaultHistoryPath() string {
	if p := strings.TrimSpace(os.Getenv("AITS_HISTORY_FILE")); p != "" {
		return p
	}
	if _, err := os.Stat("/workspace/.aits-history.json"); err == nil {
		return "/workspace/.aits-history.json"
	}
	return ".aits-history.json"
}

func loadKB(dir string) (*kb.Index, error) {
	if strings.TrimSpace(dir) == "" {
		return kb.DefaultIndex(), nil
	}
	return kb.LoadDir(dir)
}

func cmdServe(args []string) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	sock := fs.String("socket", server.DefaultSocketPath(), "Unix domain socket path (0600)")
	roePath := fs.String("roe", defaultRoEPath(), "Path to authoritative roe.yml")
	mapPath := fs.String("map", "", "Path to 0600 pseudonymization map (.aits-opsec-map.json)")
	histPath := fs.String("history", defaultHistoryPath(), "Path to optional aits-hist .aits-history.json")
	kbDir := fs.String("kb-dir", "", "Optional directory of custom/compiled OPSEC KB files")
	auditLog := fs.String("audit-log", "", "Optional JSONL audit log path for signed decision receipts")
	if err := fs.Parse(args); err != nil {
		return 1
	}

	idx, err := loadKB(*kbDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error loading KB: %v\n", err)
		return 1
	}

	r, roeErr := roe.LoadFile(*roePath)
	if roeErr != nil {
		fmt.Fprintf(os.Stderr, "warning: starting in fail-closed DENY mode (%v)\n", roeErr)
	}

	mp := *mapPath
	if mp == "" {
		mp = defaultMapPath(*roePath)
	}

	sc, err := scrub.New(scrub.Options{
		RoE:         r,
		MapPath:     mp,
		HistoryPath: *histPath,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "error initializing scrubber: %v\n", err)
		return 1
	}

	ev := eval.NewEvaluator(r, roeErr, idx)
	ev.AuditLogPath = *auditLog

	srv := server.NewServer(*sock, Version, ev, sc, idx)
	if err := srv.Listen(); err != nil {
		fmt.Fprintf(os.Stderr, "error binding UDS %s: %v\n", *sock, err)
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	fmt.Fprintf(os.Stderr, "aits-opsec %s listening on unix://%s (0600)\n", Version, *sock)
	if err := srv.Serve(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "server error: %v\n", err)
		return 1
	}
	return 0
}

func cmdEvaluate(args []string) int {
	fs := flag.NewFlagSet("evaluate", flag.ContinueOnError)
	command := fs.String("command", "", "Command line to evaluate")
	tool := fs.String("tool", "", "Optional tool name")
	caller := fs.String("caller", "cli", "Caller identity (cli, mcp, studio, workstation, agent)")
	container := fs.String("container", "", "Optional container name")
	targets := fs.String("targets", "", "Optional comma-separated target hosts/IPs/CIDRs")
	mode := fs.String("mode", "", "Optional evaluation mode (e.g. strict, autonomous)")
	roePath := fs.String("roe", "", "Path to roe.yml for direct local evaluation")
	sock := fs.String("socket", "", "Unix domain socket path to query a running daemon")
	kbDir := fs.String("kb-dir", "", "Optional KB directory (direct mode)")
	auditLog := fs.String("audit-log", "", "Optional JSONL audit log path (direct mode)")
	if err := fs.Parse(args); err != nil {
		return 1
	}

	cmdText := strings.TrimSpace(*command)
	if cmdText == "" && fs.NArg() > 0 {
		cmdText = strings.Join(fs.Args(), " ")
	}
	if cmdText == "" {
		fmt.Fprintln(os.Stderr, "error: --command (or positional command) is required")
		return 1
	}

	var targetHosts []string
	if strings.TrimSpace(*targets) != "" {
		for _, t := range strings.Split(*targets, ",") {
			if s := strings.TrimSpace(t); s != "" {
				targetHosts = append(targetHosts, s)
			}
		}
	}

	req := eval.Request{
		Caller:      *caller,
		Container:   *container,
		Command:     cmdText,
		Tool:        *tool,
		TargetHosts: targetHosts,
		Mode:        *mode,
	}

	var resp eval.Response
	if strings.TrimSpace(*sock) != "" {
		client := server.NewClient(*sock, 3*time.Second)
		resp = client.Evaluate(context.Background(), req)
	} else {
		rp := *roePath
		if rp == "" {
			rp = defaultRoEPath()
		}
		idx, err := loadKB(*kbDir)
		if err != nil {
			idx = kb.DefaultIndex()
		}
		r, roeErr := roe.LoadFile(rp)
		ev := eval.NewEvaluator(r, roeErr, idx)
		ev.AuditLogPath = *auditLog
		resp = ev.Evaluate(req)
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(resp)

	switch resp.Verdict {
	case eval.VerdictAllow:
		return 0
	case eval.VerdictAsk:
		return 2
	default:
		return 1
	}
}

func cmdScrub(args []string) int {
	fs := flag.NewFlagSet("scrub", flag.ContinueOnError)
	input := fs.String("input", "", "Input text (or pass via stdin / positional arg)")
	roePath := fs.String("roe", "", "Optional roe.yml for client_names, internal_domains, cloud_llm_policy")
	mapPath := fs.String("map", "", "Path to 0600 pseudonymization map (.aits-opsec-map.json)")
	histPath := fs.String("history", defaultHistoryPath(), "Optional aits-hist .aits-history.json path")
	policy := fs.String("policy", "", "Override cloud_llm_policy (pseudonymize|redact_only|local_only)")
	sock := fs.String("socket", "", "Unix domain socket path to query a running daemon")
	asJSON := fs.Bool("json", false, "Output full JSON result")
	if err := fs.Parse(args); err != nil {
		return 1
	}

	text, err := readTextInput(*input, fs.Args())
	if err != nil {
		fmt.Fprintf(os.Stderr, "error reading input: %v\n", err)
		return 1
	}

	var res scrub.Result
	if strings.TrimSpace(*sock) != "" {
		client := server.NewClient(*sock, 3*time.Second)
		res = client.Scrub(context.Background(), text)
	} else {
		var r *roe.RoE
		if strings.TrimSpace(*roePath) != "" {
			loaded, err := roe.LoadFile(*roePath)
			if err != nil {
				res = scrub.Result{Blocked: true, Reason: fmt.Sprintf("fail-closed: invalid roe.yml: %v", err)}
				return emitScrubResult(res, *asJSON)
			}
			r = loaded
		}
		mp := *mapPath
		if mp == "" {
			mp = defaultMapPath(*roePath)
		}
		sc, err := scrub.New(scrub.Options{
			RoE:         r,
			MapPath:     mp,
			HistoryPath: *histPath,
			Policy:      roe.CloudLLMPolicy(strings.ToLower(strings.TrimSpace(*policy))),
		})
		if err != nil {
			res = scrub.Result{Blocked: true, Reason: fmt.Sprintf("fail-closed: scrubber init: %v", err)}
			return emitScrubResult(res, *asJSON)
		}
		res = sc.Scrub(text)
	}

	return emitScrubResult(res, *asJSON)
}

func emitScrubResult(res scrub.Result, asJSON bool) int {
	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
		if res.Blocked {
			return 1
		}
		return 0
	}
	if res.Blocked {
		fmt.Fprintf(os.Stderr, "BLOCKED: %s\n", res.Reason)
		return 1
	}
	fmt.Print(res.Scrubbed)
	if !strings.HasSuffix(res.Scrubbed, "\n") {
		fmt.Println()
	}
	return 0
}

func cmdRehydrate(args []string) int {
	fs := flag.NewFlagSet("rehydrate", flag.ContinueOnError)
	input := fs.String("input", "", "Input text (or pass via stdin / positional arg)")
	mapPath := fs.String("map", defaultMapPath(""), "Path to 0600 pseudonymization map")
	sock := fs.String("socket", "", "Unix domain socket path to query a running daemon")
	if err := fs.Parse(args); err != nil {
		return 1
	}

	text, err := readTextInput(*input, fs.Args())
	if err != nil {
		fmt.Fprintf(os.Stderr, "error reading input: %v\n", err)
		return 1
	}

	var out string
	if strings.TrimSpace(*sock) != "" {
		client := server.NewClient(*sock, 3*time.Second)
		out, err = client.Rehydrate(context.Background(), text)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
	} else {
		sc, err := scrub.New(scrub.Options{MapPath: *mapPath})
		if err != nil {
			fmt.Fprintf(os.Stderr, "error loading map: %v\n", err)
			return 1
		}
		out = sc.Rehydrate(text)
	}

	fmt.Print(out)
	if !strings.HasSuffix(out, "\n") {
		fmt.Println()
	}
	return 0
}

func cmdValidateRoE(args []string) int {
	fs := flag.NewFlagSet("validate-roe", flag.ContinueOnError)
	filePath := fs.String("file", "", "Path to roe.yml")
	if err := fs.Parse(args); err != nil {
		return 1
	}

	p := strings.TrimSpace(*filePath)
	if p == "" && fs.NArg() > 0 {
		p = fs.Arg(0)
	}
	if p == "" {
		p = defaultRoEPath()
	}

	r, err := roe.LoadFile(p)
	if err != nil {
		fmt.Fprintf(os.Stderr, "INVALID roe.yml (%s): %v\n", p, err)
		return 1
	}

	summary := map[string]any{
		"valid":            true,
		"file":             p,
		"engagement_name":  r.EngagementName,
		"posture":          r.Posture,
		"max_noise_score":  r.Posture.MaxNoiseScore(),
		"in_scope_count":   len(r.InScope),
		"out_of_scope_cnt": len(r.OutOfScope),
		"require_vpn":      r.RequireVPN,
		"cloud_llm_policy": r.CloudLLMPolicy,
		"roe_hash":         r.RoEHash,
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(summary)
	return 0
}

func cmdInitRoE(args []string) int {
	fs := flag.NewFlagSet("init-roe", flag.ContinueOnError)
	outPath := fs.String("out", "roe.yml", "Destination path for roe.yml")
	fileAlias := fs.String("file", "", "Alias for --out")
	name := fs.String("name", "acme-internal-2026", "Engagement name")
	force := fs.Bool("force", false, "Overwrite existing roe.yml")
	if err := fs.Parse(args); err != nil {
		return 1
	}

	dest := *outPath
	if strings.TrimSpace(*fileAlias) != "" {
		dest = *fileAlias
	}

	if !*force {
		if _, err := os.Stat(dest); err == nil {
			fmt.Fprintf(os.Stderr, "error: %s already exists (use --force to overwrite)\n", dest)
			return 1
		}
	}

	if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil && filepath.Dir(dest) != "." {
		fmt.Fprintf(os.Stderr, "error creating directory: %v\n", err)
		return 1
	}
	if err := os.WriteFile(dest, []byte(roe.Template(*name)), 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "error writing %s: %v\n", dest, err)
		return 1
	}
	fmt.Printf("wrote %s (0600)\n", dest)
	return 0
}

func cmdKB(args []string) int {
	if len(args) == 0 || args[0] != "search" {
		fmt.Fprintln(os.Stderr, "usage: aits-opsec kb search [--limit N] [--kb-dir DIR] [--socket SOCK] [--json] <query>")
		return 1
	}
	fs := flag.NewFlagSet("kb search", flag.ContinueOnError)
	limit := fs.Int("limit", 10, "Maximum matches to return")
	kbDir := fs.String("kb-dir", "", "Optional KB directory")
	sock := fs.String("socket", "", "Optional UDS daemon socket")
	asJSON := fs.Bool("json", false, "Output JSON")
	if err := fs.Parse(args[1:]); err != nil {
		return 1
	}

	query := strings.TrimSpace(strings.Join(fs.Args(), " "))
	if query == "" {
		fmt.Fprintln(os.Stderr, "error: search query is required")
		return 1
	}

	var matches []kb.Match
	var err error
	if strings.TrimSpace(*sock) != "" {
		client := server.NewClient(*sock, 3*time.Second)
		matches, err = client.KBSearch(context.Background(), query, *limit)
	} else {
		var idx *kb.Index
		idx, err = loadKB(*kbDir)
		if err == nil {
			matches = idx.Search(query, *limit)
		}
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(matches)
		return 0
	}
	if len(matches) == 0 {
		fmt.Println("no matches found")
		return 0
	}
	for _, m := range matches {
		fmt.Printf("[%s] %s (tool=%s, severity=%s, noise=%d, mitre=%s)\n",
			m.ID, m.Name, m.Tool, m.Severity, m.NoiseScore, strings.Join(m.MitreIDs, ","))
		for _, alt := range m.SaferAlternatives {
			fmt.Printf("  safer: %s\n", alt)
		}
	}
	return 0
}

func cmdStatus(args []string) int {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	sock := fs.String("socket", server.DefaultSocketPath(), "Unix domain socket path")
	if err := fs.Parse(args); err != nil {
		return 1
	}
	client := server.NewClient(*sock, 3*time.Second)
	st, err := client.Status(context.Background())
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(st)
	return 0
}

func readTextInput(flagVal string, positional []string) (string, error) {
	if flagVal != "" {
		return flagVal, nil
	}
	if len(positional) > 0 {
		return strings.Join(positional, " "), nil
	}
	fi, err := os.Stdin.Stat()
	if err != nil {
		return "", err
	}
	if fi.Mode()&os.ModeCharDevice != 0 {
		return "", errors.New("no input provided (use --input, positional text, or pipe stdin)")
	}
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, 4<<20))
	if err != nil {
		return "", err
	}
	return string(raw), nil
}
