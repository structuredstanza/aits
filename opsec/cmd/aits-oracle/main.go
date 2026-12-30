package main

import (
	"bufio"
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
	"github.com/aits/opsec/internal/judge"
	"github.com/aits/opsec/internal/kb"
	"github.com/aits/opsec/internal/roe"
	"github.com/aits/opsec/internal/scrub"
	"github.com/aits/opsec/internal/server"
	"github.com/aits/opsec/internal/telemetry"
	"github.com/aits/tui"
)

var Version = "0.1.0"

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
	case "lint":
		return cmdLint(args[1:])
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
	case "telemetry":
		return cmdTelemetry(args[1:])
	case "session":
		return cmdSession(args[1:])
	case "approvals":
		return cmdApprovals(args[1:])
	case "halt":
		return cmdHalt(args[1:])
	case "resume":
		return cmdResume(args[1:])
	case "tui":
		return cmdTUI(args[1:])
	case "version", "--version", "-v":
		fmt.Printf("aits-oracle %s\n", Version)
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
	fmt.Fprintf(w, `aits-oracle %s - Fail-Closed OPSEC Oracle & Cloud LLM Scrubber

Usage:
  aits-oracle <command> [flags]

Commands:
  serve         Run the local-only Unix Domain Socket daemon (~/.aits/opsec.sock)
  evaluate      Evaluate a command against roe.yml, VPN kill-switch, and OPSEC KB
  lint          Statically lint shell scripts and YAML workflows (SARIF/JSON/text)
  scrub         Scrub & pseudonymize text before sending to a Cloud LLM
  rehydrate     Restore pseudonymized aliases locally after Cloud LLM response
  validate-roe  Strictly validate a roe.yml engagement policy file
  init-roe      Generate a starter roe.yml policy file
  kb search     Search the offline OPSEC Knowledge Base (MITRE/Sigma/tools)
  kb compile    Compile offline KB sources into a single JSON bundle
  status        Query the running aits-oracle UDS daemon status
  telemetry     Query live container runtime behavioral telemetry from the daemon
  session       Manage session state (on | off | status | tier2 on|off)
  approvals     List, approve, or deny pending human-approval requests
  halt          Engage global emergency stop (blocks all evaluations immediately)
  resume        Clear global emergency stop and resume normal evaluation
  tui           Launch opt-in inline live audit-log & status view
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
		return "/workspace/.aits-oracle-map.json"
	}
	if roePath != "" {
		return filepath.Join(filepath.Dir(roePath), ".aits-oracle-map.json")
	}
	return ".aits-oracle-map.json"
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

func resolveAITSHome() string {
	if h := strings.TrimSpace(os.Getenv("AITS_HOME")); h != "" {
		return h
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	return filepath.Join(home, ".aits")
}

func defaultApprovalsPath() string {
	if aitsHome := resolveAITSHome(); aitsHome != "" {
		return filepath.Join(aitsHome, "opsec-approvals.json")
	}
	return filepath.Join(".aits", "opsec-approvals.json")
}

func loadKB(dir string) (*kb.Index, error) {
	return loadKBWithManifest(dir, "")
}

func loadKBWithManifest(dir, manifestPath string) (*kb.Index, error) {
	var idx *kb.Index
	var err error
	if strings.TrimSpace(dir) == "" {
		idx = kb.DefaultIndex()
	} else {
		idx, err = kb.LoadIndex(dir)
		if err != nil {
			return nil, err
		}
	}

	if _, err := idx.MergeToolManifestFile(kb.DefaultContainerToolManifestPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("container tool manifest %s: %w", kb.DefaultContainerToolManifestPath, err)
	}

	if aitsHome := resolveAITSHome(); aitsHome != "" {
		manifestsDir := filepath.Join(aitsHome, "tool-manifests")
		if _, err := idx.MergeToolManifestDir(manifestsDir); err != nil {
			return nil, fmt.Errorf("tool manifests dir %s: %w", manifestsDir, err)
		}
	}

	explicit := strings.TrimSpace(manifestPath)
	if explicit == "" {
		explicit = strings.TrimSpace(os.Getenv("AITS_TOOL_MANIFEST"))
	}
	if explicit != "" {
		if _, err := idx.MergeToolManifestFile(explicit); err != nil {
			return nil, fmt.Errorf("tool manifest %s: %w", explicit, err)
		}
	}

	return idx, nil
}

func judgeConfigFromRoE(r *roe.RoE) judge.Config {
	jCfg := judge.DefaultConfig()
	if r != nil && r.Judge != nil {
		jCfg.Enabled = r.Judge.Enabled
		jCfg.Required = r.Judge.Required
		if strings.TrimSpace(r.Judge.Socket) != "" {
			jCfg.SocketPath = r.Judge.Socket
		}
		if r.Judge.TimeoutMS > 0 {
			jCfg.Timeout = time.Duration(r.Judge.TimeoutMS) * time.Millisecond
		}
		if r.Judge.TauLow > 0 {
			jCfg.TauLow = r.Judge.TauLow
		}
		if r.Judge.TauHigh > 0 {
			jCfg.TauHigh = r.Judge.TauHigh
		}
	}
	return jCfg
}

func cmdServe(args []string) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	sock := fs.String("socket", server.DefaultSocketPath(), "Unix domain socket path (0600)")
	containerSock := fs.String("container-socket", server.DefaultContainerSocketPath(server.DefaultSocketPath()), "Restricted container Unix domain socket path (0600; pass \"\" to disable)")
	roePath := fs.String("roe", defaultRoEPath(), "Path to authoritative roe.yml")
	mapPath := fs.String("map", "", "Path to 0600 pseudonymization map (.aits-oracle-map.json)")
	histPath := fs.String("history", defaultHistoryPath(), "Path to optional aits-hist .aits-history.json")
	kbDir := fs.String("kb-dir", "", "Optional directory or compiled JSON bundle of OPSEC KB rules")
	kbBundle := fs.String("kb-bundle", "", "Alias for --kb-dir (compiled JSON bundle path)")
	toolManifest := fs.String("tool-manifest", "", "Optional build-time tool manifest JSON path")
	auditLog := fs.String("audit-log", defaultAuditLogPath(), "JSONL/NDJSON audit log path for signed decision receipts")
	approvalsFile := fs.String("approvals-file", defaultApprovalsPath(), "0600 JSON persistence file for human approvals (pass \"\" to disable)")
	judgeSock := fs.String("judge-socket", judge.DefaultSocketPath(), "Tier-2 UDS judge socket path (0600)")
	judgeEnabled := fs.Bool("judge-enabled", false, "Enable Tier-2 UDS HALO Judge")
	judgeRequired := fs.Bool("judge-required", false, "Fail-closed DENY (instead of ASK) when Tier-2 judge fails")
	resolveDNS := fs.Bool("resolve-dns", false, "Enable pre-flight DNS-to-CIDR scope resolution")
	telemetryEnabled := fs.Bool("telemetry", true, "Enable rootless container runtime behavioral telemetry (/proc/net)")
	telemetryInterval := fs.Duration("telemetry-interval", telemetry.DefaultInterval, "Container runtime telemetry poll interval")
	if err := fs.Parse(args); err != nil {
		return 1
	}

	visited := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		visited[f.Name] = true
	})

	kbPath := *kbDir
	if kbPath == "" {
		kbPath = *kbBundle
	}
	idx, err := loadKBWithManifest(kbPath, *toolManifest)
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

	ev := eval.NewEvaluator(r, roeErr, idx, eval.Config{ApprovalsFile: *approvalsFile})
	if ev.ApprovalsError != nil {
		fmt.Fprintf(os.Stderr, "error loading approvals file %s: %v\n", *approvalsFile, ev.ApprovalsError)
		return 1
	}
	ev.AuditLogPath = *auditLog
	if *resolveDNS {
		ev.ResolveDNS = true
	}

	jCfg := judgeConfigFromRoE(r)
	if visited["judge-socket"] {
		jCfg.SocketPath = *judgeSock
	}
	if visited["judge-enabled"] {
		jCfg.Enabled = *judgeEnabled
	}
	if visited["judge-required"] {
		jCfg.Required = *judgeRequired
	}
	jc, err := judge.NewClient(jCfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error configuring tier-2 judge: %v\n", err)
		return 1
	}
	ev.Judge = jc

	srv := server.NewServer(*sock, Version, ev, sc, idx)
	cSock := *containerSock
	if !visited["container-socket"] {
		cSock = server.DefaultContainerSocketPath(*sock)
	}
	srv.ContainerSocketPath = cSock
	var col *telemetry.Collector
	if *telemetryEnabled {
		col = telemetry.NewCollector(telemetry.Config{
			Interval: *telemetryInterval,
			RoE:      r,
			OnAlert: func(m telemetry.ContainerMetrics) {
				ev.RecordRuntimeAlert(m.Container, m.RuntimeNoiseScore, m.Alerts, m.OutOfScopeIPs)
			},
		})
		ev.Telemetry = col
		srv.Telemetry = col
	}
	if err := srv.Listen(); err != nil {
		fmt.Fprintf(os.Stderr, "error binding UDS %s: %v\n", *sock, err)
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if col != nil {
		go col.Run(ctx)
	}

	fmt.Fprintf(os.Stderr, "aits-oracle %s listening on unix://%s (0600)\n", Version, *sock)
	if cSock != "" && filepath.Clean(cSock) != filepath.Clean(*sock) {
		fmt.Fprintf(os.Stderr, "aits-oracle %s restricted container socket on unix://%s (0600)\n", Version, cSock)
	}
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
	kbBundle := fs.String("kb-bundle", "", "Alias for --kb-dir (compiled JSON bundle path)")
	toolManifest := fs.String("tool-manifest", "", "Optional build-time tool manifest JSON path (direct mode)")
	auditLog := fs.String("audit-log", "", "Optional JSONL audit log path (direct mode)")
	resolveDNS := fs.Bool("resolve-dns", false, "Enable pre-flight DNS-to-CIDR scope resolution (direct mode)")
	approvalID := fs.String("approval-id", "", "Optional operator approval ID for gated actions")
	agentID := fs.String("agent-id", "", "Optional agent session identifier")
	taintIDsRaw := fs.String("taint-ids", "", "Optional comma-separated taint IDs")
	interactive := fs.Bool("interactive", false, "Prompt interactively on ASK verdict for human callers")
	nonInteractive := fs.Bool("non-interactive", false, "Strictly fail-closed on ASK verdict without prompting")
	asJSON := fs.Bool("json", false, "Output JSON (also automatic when stdout is not a TTY)")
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

	var taintIDs []string
	if strings.TrimSpace(*taintIDsRaw) != "" {
		for _, t := range strings.Split(*taintIDsRaw, ",") {
			if s := strings.TrimSpace(t); s != "" {
				taintIDs = append(taintIDs, s)
			}
		}
	}

	req := eval.Request{
		Caller:      *caller,
		AgentID:     strings.TrimSpace(*agentID),
		Container:   *container,
		Command:     cmdText,
		Tool:        *tool,
		TargetHosts: targetHosts,
		Mode:        *mode,
		TaintIDs:    taintIDs,
		ApprovalID:  strings.TrimSpace(*approvalID),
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
		kbPath := *kbDir
		if kbPath == "" {
			kbPath = *kbBundle
		}
		idx, err := loadKBWithManifest(kbPath, *toolManifest)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error loading KB: %v\n", err)
			return 1
		}
		r, roeErr := roe.LoadFile(rp)
		ev := eval.NewEvaluator(r, roeErr, idx)
		ev.AuditLogPath = *auditLog
		if *resolveDNS {
			ev.ResolveDNS = true
		}
		if r != nil && r.Judge != nil && r.Judge.Enabled {
			jc, err := judge.NewClient(judgeConfigFromRoE(r))
			if err != nil {
				fmt.Fprintf(os.Stderr, "error configuring tier-2 judge: %v\n", err)
				return 1
			}
			ev.Judge = jc
		}
		resp = ev.Evaluate(req)
	}

	useJSON := *asJSON || !tui.IsTTY(os.Stdout)
	renderedTTY := !useJSON
	if renderedTTY {
		fmt.Print(formatEvaluateTTY(resp, termWidth(), tui.DetectTheme(os.Stdout)))
	}

	exitCode := 1
	switch resp.Verdict {
	case eval.VerdictAllow:
		exitCode = 0
	case eval.VerdictAsk:
		exitCode = handleAskVerdictWithTTY(resp, *caller, *interactive, *nonInteractive || *asJSON, *auditLog, askPromptReader, os.Stderr, renderedTTY)
	default:
		exitCode = 1
	}

	if useJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(resp)
	}

	return exitCode
}

var (
	askPromptReader io.Reader = os.Stdin
	askIsTTY                  = func() bool {
		fi, err := os.Stdin.Stat()
		return err == nil && (fi.Mode()&os.ModeCharDevice) != 0
	}
)

func isAgentCaller(caller string) bool {
	lc := strings.ToLower(strings.TrimSpace(caller))
	return strings.Contains(lc, "mcp") || strings.Contains(lc, "agent") || strings.Contains(lc, "studio")
}

func handleAskVerdictWithTTY(resp eval.Response, caller string, interactive, nonInteractive bool, auditLogPath string, in io.Reader, errOut io.Writer, renderedTTY bool) int {
	if nonInteractive || isAgentCaller(caller) || (!interactive && !askIsTTY()) {
		fmt.Fprintf(errOut, "ASK_REQUIRED: decision_id=%s requires explicit operator approval (%s)\n", resp.DecisionID, resp.Reason)
		return 2
	}

	if renderedTTY {
		fmt.Fprint(errOut, "Proceed with ASK override? [y/N/reason]: ")
	} else {
		fmt.Fprintf(errOut, "OPSEC ASK [decision_id=%s, noise=%d]: %s\nApprove execution? [y/N/reason]: ",
			resp.DecisionID, resp.NoiseScore, resp.Reason)
	}

	reader := bufio.NewReader(in)
	line, _ := reader.ReadString('\n')
	approved, reason := parseOperatorPrompt(line)

	decision := "denied"
	exitCode := 2
	if approved {
		decision = "approved"
		exitCode = 0
	}
	appendOperatorDecisionLog(auditLogPath, resp.DecisionID, caller, decision, reason)
	fmt.Fprintf(errOut, "operator %s decision_id=%s reason=%q\n", decision, resp.DecisionID, reason)
	return exitCode
}

func parseOperatorPrompt(line string) (approved bool, reason string) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return false, ""
	}
	lower := strings.ToLower(trimmed)
	switch {
	case lower == "y" || lower == "yes":
		return true, ""
	case strings.HasPrefix(lower, "y ") || strings.HasPrefix(lower, "y:"):
		return true, strings.TrimSpace(trimmed[2:])
	case strings.HasPrefix(lower, "yes ") || strings.HasPrefix(lower, "yes:"):
		return true, strings.TrimSpace(trimmed[4:])
	case lower == "n" || lower == "no":
		return false, ""
	case strings.HasPrefix(lower, "n ") || strings.HasPrefix(lower, "n:"):
		return false, strings.TrimSpace(trimmed[2:])
	case strings.HasPrefix(lower, "no ") || strings.HasPrefix(lower, "no:"):
		return false, strings.TrimSpace(trimmed[3:])
	default:
		return false, trimmed
	}
}

func appendOperatorDecisionLog(auditLogPath, decisionID, caller, decision, reason string) {
	if strings.TrimSpace(auditLogPath) == "" {
		return
	}
	if err := os.MkdirAll(filepath.Dir(auditLogPath), 0o700); err != nil {
		return
	}
	entry := struct {
		Timestamp        string `json:"timestamp"`
		DecisionID       string `json:"decision_id"`
		Caller           string `json:"caller"`
		OperatorDecision string `json:"operator_decision"`
		OperatorReason   string `json:"operator_reason,omitempty"`
	}{
		Timestamp:        time.Now().UTC().Format(time.RFC3339Nano),
		DecisionID:       decisionID,
		Caller:           caller,
		OperatorDecision: decision,
		OperatorReason:   reason,
	}
	raw, err := json.Marshal(entry)
	if err != nil {
		return
	}
	raw = append(raw, '\n')
	f, err := os.OpenFile(auditLogPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(raw)
}

func cmdLint(args []string) int {
	fs := flag.NewFlagSet("lint", flag.ContinueOnError)
	format := fs.String("format", "sarif", "Output format: sarif, json, or text")
	roePath := fs.String("roe", "", "Optional path to roe.yml for scope/posture checks")
	kbPath := fs.String("kb", "", "Optional path to custom OPSEC KB directory")
	if err := fs.Parse(args); err != nil {
		return 1
	}

	files := fs.Args()
	if len(files) == 0 {
		fmt.Fprintln(os.Stderr, "usage: aits-oracle lint [--format sarif|json|text] [--roe path] [--kb path] <file...>")
		return 1
	}

	var r *roe.RoE
	if strings.TrimSpace(*roePath) != "" {
		loaded, err := roe.LoadFile(*roePath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error loading roe.yml (%s): %v\n", *roePath, err)
			return 1
		}
		r = loaded
	}

	idx, err := loadKB(*kbPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error loading KB: %v\n", err)
		return 1
	}

	report, err := eval.LintFiles(files, r, idx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "lint error: %v\n", err)
		return 1
	}
	if err := eval.WriteLintReport(os.Stdout, report, *format, Version); err != nil {
		fmt.Fprintf(os.Stderr, "error writing lint output: %v\n", err)
		return 1
	}
	return 0
}

func cmdScrub(args []string) int {
	fs := flag.NewFlagSet("scrub", flag.ContinueOnError)
	input := fs.String("input", "", "Input text (or pass via stdin / positional arg)")
	roePath := fs.String("roe", "", "Optional roe.yml for client_names, internal_domains, cloud_llm_policy")
	mapPath := fs.String("map", "", "Path to 0600 pseudonymization map (.aits-oracle-map.json)")
	histPath := fs.String("history", defaultHistoryPath(), "Optional aits-hist .aits-history.json path")
	policy := fs.String("policy", "", "Override cloud_llm_policy (pseudonymize|redact_only|local_only)")
	sock := fs.String("socket", "", "Unix domain socket path to query a running daemon")
	asJSON := fs.Bool("json", false, "Output full JSON result")
	if err := fs.Parse(args); err != nil {
		return 1
	}

	pol := roe.CloudLLMPolicy(strings.ToLower(strings.TrimSpace(*policy)))
	switch pol {
	case "", roe.CloudPolicyLocalOnly, roe.CloudPolicyPseudonymize, roe.CloudPolicyRedactOnly:
	default:
		fmt.Fprintf(os.Stderr, "error: invalid --policy %q (must be pseudonymize, redact_only, or local_only)\n", *policy)
		return 2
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
	asJSON := fs.Bool("json", false, "Output JSON (also automatic when stdout is not a TTY)")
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

	useJSON := *asJSON || !tui.IsTTY(os.Stdout)
	r, err := roe.LoadFile(p)
	if err != nil {
		if !useJSON {
			fmt.Print(formatValidateRoEFailTTY(p, err, termWidth(), tui.DetectTheme(os.Stdout)))
		} else {
			fmt.Fprintf(os.Stderr, "INVALID roe.yml (%s): %v\n", p, err)
		}
		return 1
	}

	if !useJSON {
		fmt.Print(formatValidateRoETTY(p, r, termWidth(), tui.DetectTheme(os.Stdout)))
		return 0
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
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: aits-oracle kb <search|compile> [flags]")
		return 1
	}
	switch args[0] {
	case "compile":
		fs := flag.NewFlagSet("kb compile", flag.ContinueOnError)
		src := fs.String("src", "", "Directory containing offline OPSEC KB sources")
		out := fs.String("out", "", "Output path for compiled JSON bundle")
		asJSON := fs.Bool("json", false, "Output JSON")
		if err := fs.Parse(args[1:]); err != nil {
			return 1
		}
		if strings.TrimSpace(*src) == "" || strings.TrimSpace(*out) == "" {
			fmt.Fprintln(os.Stderr, "usage: aits-oracle kb compile --src <dir> --out <bundle.json> [--json]")
			return 1
		}
		count, err := kb.CompileBundle(*src, *out)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error compiling KB bundle: %v\n", err)
			return 1
		}
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(map[string]any{"compiled_rules": count, "out": *out})
			return 0
		}
		fmt.Printf("compiled %d rules to %s\n", count, *out)
		return 0
	case "search":
	default:
		fmt.Fprintln(os.Stderr, "usage: aits-oracle kb <search|compile> [flags]")
		return 1
	}
	fs := flag.NewFlagSet("kb search", flag.ContinueOnError)
	limit := fs.Int("limit", 10, "Maximum matches to return")
	kbDir := fs.String("kb-dir", "", "Optional KB directory")
	kbBundle := fs.String("kb-bundle", "", "Alias for --kb-dir (compiled JSON bundle path)")
	toolManifest := fs.String("tool-manifest", "", "Optional build-time tool manifest JSON path")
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
		kbPath := *kbDir
		if kbPath == "" {
			kbPath = *kbBundle
		}
		var idx *kb.Index
		idx, err = loadKBWithManifest(kbPath, *toolManifest)
		if err == nil {
			matches = idx.Search(query, *limit)
		}
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	if *asJSON {
		if matches == nil {
			matches = []kb.Match{}
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(matches)
		return 0
	}
	if len(matches) == 0 {
		fmt.Println("no matches found")
		return 0
	}
	isTTY := tui.IsTTY(os.Stdout)
	width := termWidth()
	if !isTTY {
		width = 120
	}
	fmt.Print(formatKBSearchTTY(matches, width, tui.DetectTheme(os.Stdout), !isTTY))
	return 0
}

func cmdStatus(args []string) int {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	sock := fs.String("socket", server.DefaultSocketPath(), "Unix domain socket path")
	asJSON := fs.Bool("json", false, "Output JSON (also automatic when stdout is not a TTY)")
	if err := fs.Parse(args); err != nil {
		return 1
	}
	client := server.NewClient(*sock, 3*time.Second)
	st, err := client.Status(context.Background())
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	if *asJSON || !tui.IsTTY(os.Stdout) {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(st)
		return 0
	}
	fmt.Print(formatStatusTTY(*st, termWidth(), tui.DetectTheme(os.Stdout)))
	return 0
}

func cmdTelemetry(args []string) int {
	fs := flag.NewFlagSet("telemetry", flag.ContinueOnError)
	sock := fs.String("socket", server.DefaultSocketPath(), "Unix domain socket path")
	asJSON := fs.Bool("json", false, "Output JSON (also automatic when stdout is not a TTY)")
	if err := fs.Parse(args); err != nil {
		return 1
	}
	client := server.NewClient(*sock, 3*time.Second)
	containers, err := client.Telemetry(context.Background())
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	if containers == nil {
		containers = []telemetry.ContainerMetrics{}
	}
	if *asJSON || !tui.IsTTY(os.Stdout) {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(containers)
		return 0
	}
	fmt.Print(formatTelemetryTTY(containers, termWidth(), tui.DetectTheme(os.Stdout)))
	return 0
}

func cmdSession(args []string) int {
	// Separate flags and positional tokens so callers can pass flags before or after the subcommand.
	var flagArgs, posArgs []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			flagArgs = append(flagArgs, a)
			if !strings.Contains(a, "=") && (a == "--socket" || a == "-socket") && i+1 < len(args) {
				i++
				flagArgs = append(flagArgs, args[i])
			}
			continue
		}
		posArgs = append(posArgs, a)
	}

	fs := flag.NewFlagSet("session", flag.ContinueOnError)
	sock := fs.String("socket", server.DefaultSocketPath(), "Unix domain socket path")
	asJSON := fs.Bool("json", false, "Output JSON (also automatic when stdout is not a TTY)")
	if err := fs.Parse(flagArgs); err != nil {
		return 1
	}
	posArgs = append(posArgs, fs.Args()...)

	if len(posArgs) == 0 {
		fmt.Fprintln(os.Stderr, "usage: aits-oracle session <on|off|status|tier2 on|off> [--socket SOCK] [--json]")
		return 1
	}

	client := server.NewClient(*sock, 3*time.Second)
	var st *server.StatusResponse
	var err error

	action := strings.ToLower(strings.TrimSpace(posArgs[0]))
	switch action {
	case "status":
		st, err = client.Status(context.Background())
	case "on":
		v := true
		st, err = client.SetConfig(context.Background(), server.ConfigRequest{OracleEnabled: &v})
	case "off":
		v := false
		st, err = client.SetConfig(context.Background(), server.ConfigRequest{OracleEnabled: &v})
	case "tier2":
		if len(posArgs) < 2 {
			fmt.Fprintln(os.Stderr, "usage: aits-oracle session tier2 <on|off> [--socket SOCK] [--json]")
			return 1
		}
		sub := strings.ToLower(strings.TrimSpace(posArgs[1]))
		switch sub {
		case "on":
			v := true
			st, err = client.SetConfig(context.Background(), server.ConfigRequest{JudgeEnabled: &v})
		case "off":
			v := false
			st, err = client.SetConfig(context.Background(), server.ConfigRequest{JudgeEnabled: &v})
		default:
			fmt.Fprintf(os.Stderr, "unknown tier2 action %q (expected on or off)\n", posArgs[1])
			return 1
		}
	default:
		fmt.Fprintf(os.Stderr, "unknown session action %q (expected on, off, status, or tier2 on|off)\n", posArgs[0])
		return 1
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	if *asJSON || !tui.IsTTY(os.Stdout) {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(st)
		return 0
	}
	fmt.Print(formatStatusTTY(*st, termWidth(), tui.DetectTheme(os.Stdout)))
	return 0
}

func cmdApprovals(args []string) int {
	var flagArgs, posArgs []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			flagArgs = append(flagArgs, a)
			if !strings.Contains(a, "=") && (a == "--socket" || a == "-socket" || a == "--reason" || a == "-reason" || a == "--status" || a == "-status") && i+1 < len(args) {
				i++
				flagArgs = append(flagArgs, args[i])
			}
			continue
		}
		posArgs = append(posArgs, a)
	}

	fs := flag.NewFlagSet("approvals", flag.ContinueOnError)
	sock := fs.String("socket", server.DefaultSocketPath(), "Unix domain socket path")
	reason := fs.String("reason", "", "Optional operator reason for approve/deny")
	statusFilter := fs.String("status", "", "Filter list by status (pending|approved|denied|consumed|expired|all)")
	asJSON := fs.Bool("json", false, "Output JSON (also automatic when stdout is not a TTY)")
	if err := fs.Parse(flagArgs); err != nil {
		return 1
	}
	posArgs = append(posArgs, fs.Args()...)

	action := "ls"
	if len(posArgs) > 0 {
		action = strings.ToLower(strings.TrimSpace(posArgs[0]))
	}

	client := server.NewClient(*sock, 3*time.Second)
	useJSON := *asJSON || !tui.IsTTY(os.Stdout)

	switch action {
	case "ls", "list":
		recs, err := client.ListApprovals(context.Background(), *statusFilter)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		if recs == nil {
			recs = []eval.ApprovalRecord{}
		}
		if useJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(recs)
			return 0
		}
		fmt.Print(formatApprovalsTTY(recs, termWidth(), tui.DetectTheme(os.Stdout)))
		return 0
	case "approve", "deny":
		if len(posArgs) < 2 || strings.TrimSpace(posArgs[1]) == "" {
			fmt.Fprintf(os.Stderr, "usage: aits-oracle approvals %s <decision_id> [--reason \"...\"] [--socket SOCK] [--json]\n", action)
			return 1
		}
		rec, err := client.DecideApproval(context.Background(), posArgs[1], action, *reason)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		if useJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(rec)
			return 0
		}
		fmt.Print(formatApprovalDecisionTTY(rec, termWidth(), tui.DetectTheme(os.Stdout)))
		return 0
	default:
		fmt.Fprintf(os.Stderr, "unknown approvals action %q (expected ls, approve <id>, or deny <id>)\n", action)
		return 1
	}
}

func cmdHalt(args []string) int {
	return runHaltCommand(args, true)
}

func cmdResume(args []string) int {
	return runHaltCommand(args, false)
}

func runHaltCommand(args []string, halted bool) int {
	name := "resume"
	if halted {
		name = "halt"
	}
	var flagArgs, posArgs []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			flagArgs = append(flagArgs, a)
			if !strings.Contains(a, "=") && (a == "--socket" || a == "-socket" || (halted && (a == "--reason" || a == "-reason"))) && i+1 < len(args) {
				i++
				flagArgs = append(flagArgs, args[i])
			}
			continue
		}
		posArgs = append(posArgs, a)
	}

	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	sock := fs.String("socket", server.DefaultSocketPath(), "Unix domain socket path")
	var reason *string
	if halted {
		reason = fs.String("reason", "", "Reason for engaging global emergency halt")
	}
	asJSON := fs.Bool("json", false, "Output JSON (also automatic when stdout is not a TTY)")
	if err := fs.Parse(flagArgs); err != nil {
		return 1
	}
	posArgs = append(posArgs, fs.Args()...)

	reasonVal := ""
	if halted && reason != nil {
		reasonVal = strings.TrimSpace(*reason)
		if reasonVal == "" && len(posArgs) > 0 {
			reasonVal = strings.TrimSpace(strings.Join(posArgs, " "))
		}
	}

	client := server.NewClient(*sock, 3*time.Second)
	st, err := client.SetHalt(context.Background(), halted, reasonVal)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	if *asJSON || !tui.IsTTY(os.Stdout) {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(st)
		return 0
	}
	fmt.Print(formatStatusTTY(*st, termWidth(), tui.DetectTheme(os.Stdout)))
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
	const maxStdinBytes = 4 << 20
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, maxStdinBytes+1))
	if err != nil {
		return "", err
	}
	if len(raw) > maxStdinBytes {
		return "", fmt.Errorf("stdin input exceeds maximum size of %d bytes (4 MiB)", maxStdinBytes)
	}
	return string(raw), nil
}
