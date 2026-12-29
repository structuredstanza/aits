package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/aits/sentinel/internal/event"
	"github.com/aits/sentinel/internal/trigger"
)

// Version is the build version of aits-trace (overridable via -ldflags).
var Version = "0.1.0"

const (
	defaultLogFile      = "/var/log/aits/sentinel/logs.json"
	defaultArtifactsDir = "/var/log/aits/sentinel/artifacts"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 1
	}

	switch args[0] {
	case "tui":
		return runTUI(args[1:], stdout, stderr)
	case "record":
		return runRecord(args[1:], stderr)
	case "verify":
		return runVerify(args[1:], stdout, stderr)
	case "query":
		return runQuery(args[1:], stdout, stderr)
	case "triggers":
		return runTriggers(args[1:], stdout, stderr)
	case "init-dir":
		return runInitDir(args[1:], stdout, stderr)
	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "aits-trace %s\n", Version)
		return 0
	case "help", "--help", "-h":
		printUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "aits-trace: unknown subcommand %q\n", args[0])
		printUsage(stderr)
		return 1
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, `Usage: aits-trace <command> [flags]

Commands:
  tui       Interactive inline live-tail & filter view
  query     Search and filter recorded audit events
  verify    Verify NDJSON schema and SHA-256 hash chain integrity
  record    Record a single shell command event (sub-10ms hook entry point)
  triggers  List or validate Trigger-Action YAML rule profiles (ls | validate)
  init-dir  Initialize a host-mirrored AITS Trace directory with 0750 permissions
  version   Print aits-trace version`)
}

func runRecord(args []string, _ io.Writer) int {
	fs := flag.NewFlagSet("record", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	rawCmd := fs.String("raw", "", "raw command typed by operator")
	resolvedCmd := fs.String("resolved", "", "post-alias resolved command")
	exitCode := fs.Int("exit-code", 0, "command exit code")
	startNS := fs.Int64("start-ns", 0, "command start timestamp in Unix nanoseconds")
	endNS := fs.Int64("end-ns", 0, "command end timestamp in Unix nanoseconds")
	shellType := fs.String("shell", "", "shell type (zsh, bash)")
	sessionID := fs.String("session-id", "", "shell session identifier")
	pid := fs.Int("pid", 0, "shell process ID")
	cwd := fs.String("cwd", "", "working directory")
	container := fs.String("container", "", "container name")
	image := fs.String("image", "", "container image tag")
	operator := fs.String("operator", "", "operator host username")
	logFile := fs.String("log-file", envOrDefault("AITS_SENTINEL_LOG", defaultLogFile), "path to NDJSON log file")
	artifactsDir := fs.String("artifacts-dir", envOrDefault("AITS_SENTINEL_ARTIFACTS", defaultArtifactsDir), "path to disk-backed artifacts directory")
	triggersFile := fs.String("triggers", os.Getenv("AITS_SENTINEL_TRIGGERS"), "path to Trigger-Action YAML profile")
	redact := fs.Bool("redact", true, "redact sensitive referenced environment variables")
	redactPatternsRaw := fs.String("redact-patterns", "", "comma-separated custom redaction substrings")
	hashChain := fs.Bool("hash-chain", false, "enable SHA-256 hash chaining")
	groupGID := fs.Int("group-gid", -1, "optional group GID for newly created log files")

	defaultNoiseScore := 0
	if rawScore := os.Getenv("AITS_OPSEC_NOISE_SCORE"); rawScore != "" {
		if parsed, err := strconv.Atoi(rawScore); err == nil {
			defaultNoiseScore = parsed
		}
	}
	opsecDecisionID := fs.String("opsec-decision-id", os.Getenv("AITS_OPSEC_DECISION_ID"), "OPSEC decision ID for audit correlation")
	opsecNoiseScore := fs.Int("opsec-noise-score", defaultNoiseScore, "OPSEC noise score for audit correlation")
	opsecContextHash := fs.String("opsec-context-hash", os.Getenv("AITS_OPSEC_CONTEXT_HASH"), "OPSEC context hash for audit correlation")
	agentID := fs.String("agent-id", os.Getenv("AITS_AGENT_ID"), "agent identifier for per-agent attribution")

	if err := fs.Parse(args); err != nil {
		// Never disrupt operator shells on hook invocation errors.
		return 0
	}

	nowNS := time.Now().UTC().UnixNano()
	sNS := *startNS
	eNS := *endNS
	if eNS <= 0 {
		eNS = nowNS
	}
	if sNS <= 0 {
		sNS = eNS
	}
	durationMS := (eNS - sNS) / int64(time.Millisecond)
	if durationMS < 0 {
		durationMS = 0
	}

	workDir := *cwd
	if workDir == "" {
		if d, err := os.Getwd(); err == nil {
			workDir = d
		}
	}
	procPID := *pid
	if procPID == 0 {
		procPID = os.Getppid()
	}
	opUser := *operator
	if opUser == "" {
		opUser = envOrDefault("AITS_OPERATOR", os.Getenv("USER"))
	}
	contName := *container
	if contName == "" {
		if c := os.Getenv("AITS_CONTAINER"); c != "" {
			contName = c
		} else if h, err := os.Hostname(); err == nil {
			contName = h
		}
	}
	imgTag := *image
	if imgTag == "" {
		imgTag = os.Getenv("AITS_IMAGE")
	}

	resCmd := *resolvedCmd
	if resCmd == "" {
		resCmd = *rawCmd
	}

	var patterns []string
	if *redactPatternsRaw != "" {
		for _, p := range strings.Split(*redactPatternsRaw, ",") {
			if t := strings.TrimSpace(p); t != "" {
				patterns = append(patterns, t)
			}
		}
	}

	refEnv := event.ExtractReferencedEnvVars(*rawCmd, *redact, patterns)
	if resCmd != "" && resCmd != *rawCmd {
		for k, v := range event.ExtractReferencedEnvVars(resCmd, *redact, patterns) {
			if refEnv == nil {
				refEnv = make(map[string]string)
			}
			if _, exists := refEnv[k]; !exists {
				refEnv[k] = v
			}
		}
	}

	// Evaluate Trigger-Action rules safely under hard-capped timeout.
	// Failures never abort logging or disrupt the interactive shell.
	var artifactID string
	if *triggersFile != "" {
		if rules, err := trigger.LoadRules(*triggersFile); err == nil {
			matched := trigger.Match(rules, *rawCmd, resCmd, *exitCode)
			if len(matched) > 0 {
				artDir := *artifactsDir
				if artDir == "" {
					artDir = filepath.Join(filepath.Dir(*logFile), "artifacts")
				}
				if manifest, err := trigger.Execute(context.Background(), matched, artDir, *redact, patterns); err == nil && manifest != nil {
					artifactID = manifest.ArtifactID
				}
			}
		}
	}

	evID, err := event.NewUUID()
	if err != nil {
		return 0
	}

	loggedRaw := *rawCmd
	loggedResolved := resCmd
	if *redact {
		loggedRaw = event.RedactCommand(loggedRaw)
		loggedResolved = event.RedactCommand(loggedResolved)
	}

	ev := &event.Event{
		EventID:           evID,
		TimestampStart:    event.FormatTimestamp(sNS),
		TimestampEnd:      event.FormatTimestamp(eNS),
		DurationMS:        durationMS,
		ContainerName:     contName,
		ImageTag:          imgTag,
		OperatorHostUser:  opUser,
		ShellType:         *shellType,
		SessionID:         *sessionID,
		PID:               procPID,
		CWD:               workDir,
		RawCommand:        loggedRaw,
		ResolvedCommand:   loggedResolved,
		ReferencedEnvVars: refEnv,
		ExitCode:          *exitCode,
		ArtifactID:        artifactID,
		OpsecDecisionID:   *opsecDecisionID,
		OpsecNoiseScore:   *opsecNoiseScore,
		OpsecContextHash:  *opsecContextHash,
		AgentID:           strings.TrimSpace(*agentID),
	}

	_ = event.Append(*logFile, ev, *hashChain, *groupGID)
	return 0
}

func runVerify(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(stderr)

	logFile := fs.String("log-file", envOrDefault("AITS_SENTINEL_LOG", defaultLogFile), "path to NDJSON log file")
	asJSON := fs.Bool("json", false, "output verification result as JSON")

	if err := fs.Parse(args); err != nil {
		return 1
	}

	res, err := event.VerifyChain(*logFile)
	if err != nil {
		fmt.Fprintf(stderr, "verify error: %v\n", err)
		return 1
	}

	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
	} else {
		theme := themeForWriter(stdout)
		if res.Valid {
			fmt.Fprintf(stdout, "%s  %d events verified (%d hash-chained)  %s\n",
				theme.Badge("PASS", "pass"), res.TotalEvents, res.HashChained, *logFile)
		} else {
			fmt.Fprintf(stdout, "%s  %d events checked (%d hash-chained), %d error(s)  %s\n",
				theme.Badge("FAIL", "fail"), res.TotalEvents, res.HashChained, len(res.Errors), *logFile)
			for _, e := range res.Errors {
				fmt.Fprintf(stdout, "  - %s\n", e)
			}
		}
	}

	if !res.Valid {
		return 1
	}
	return 0
}

type optionalInt struct {
	set bool
	val int
}

func (o *optionalInt) String() string {
	if !o.set {
		return ""
	}
	return strconv.Itoa(o.val)
}

func (o *optionalInt) Set(s string) error {
	v, err := strconv.Atoi(s)
	if err != nil {
		return err
	}
	o.val = v
	o.set = true
	return nil
}

func runQuery(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("query", flag.ContinueOnError)
	fs.SetOutput(stderr)

	logFile := fs.String("log-file", envOrDefault("AITS_SENTINEL_LOG", defaultLogFile), "path to NDJSON log file")
	filterStr := fs.String("filter", "", "substring or regex filter")
	var exitCodeFlag optionalInt
	fs.Var(&exitCodeFlag, "exit-code", "filter by exact exit code")
	container := fs.String("container", "", "filter by container name")
	agentID := fs.String("agent-id", "", "filter by agent ID")
	artifactsOnly := fs.Bool("artifacts-only", false, "only return events with an artifact_id")
	limit := fs.Int("limit", 0, "maximum number of most recent events to return (0 = all)")
	asJSON := fs.Bool("json", false, "output matching events as JSON")

	if err := fs.Parse(args); err != nil {
		return 1
	}

	f := event.Filter{
		Query:         *filterStr,
		Container:     *container,
		AgentID:       *agentID,
		ArtifactsOnly: *artifactsOnly,
	}
	if exitCodeFlag.set {
		v := exitCodeFlag.val
		f.ExitCode = &v
	}

	events, err := event.Query(*logFile, f)
	if err != nil {
		fmt.Fprintf(stderr, "query error: %v\n", err)
		return 1
	}
	if *limit > 0 && len(events) > *limit {
		events = events[len(events)-*limit:]
	}

	if *asJSON {
		if events == nil {
			events = []event.Event{}
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(events)
		return 0
	}

	if len(events) == 0 {
		return 0
	}

	cols, _ := terminalSize(stdout)
	theme := themeForWriter(stdout)
	fmt.Fprintln(stdout, renderQueryTable(events, cols, theme))
	return 0
}

func runTriggers(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "Usage: aits-trace triggers <ls|validate> --file <path>")
		return 1
	}
	sub := args[0]
	fs := flag.NewFlagSet("triggers "+sub, flag.ContinueOnError)
	fs.SetOutput(stderr)

	filePath := fs.String("file", os.Getenv("AITS_SENTINEL_TRIGGERS"), "path to Trigger-Action YAML profile")
	if err := fs.Parse(args[1:]); err != nil {
		return 1
	}
	if *filePath == "" {
		fmt.Fprintln(stderr, "triggers error: --file is required")
		return 1
	}

	rules, err := trigger.LoadRules(*filePath)
	if err != nil {
		fmt.Fprintf(stderr, "triggers %s failed: %v\n", sub, err)
		return 1
	}

	switch sub {
	case "validate":
		fmt.Fprintf(stdout, "VALID: %d trigger rule(s) in %s\n", len(rules), *filePath)
		return 0
	case "ls":
		for _, r := range rules {
			var actions []string
			if len(r.SnapshotFiles) > 0 {
				actions = append(actions, fmt.Sprintf("snapshot_files(%d)", len(r.SnapshotFiles)))
			}
			if r.EnvDump {
				actions = append(actions, "env_dump")
			}
			if len(r.RunCommands) > 0 {
				actions = append(actions, fmt.Sprintf("run_command(%d)", len(r.RunCommands)))
			}
			var exitParts []string
			for _, ec := range r.ExitCodes {
				exitParts = append(exitParts, strconv.Itoa(ec))
			}
			fmt.Fprintf(stdout, "%-28s timeout=%dms  binaries=[%s]  command_regex=%q  exit_codes=[%s]  actions=[%s]\n",
				r.Name,
				r.EffectiveTimeoutMS(),
				strings.Join(r.Binaries, ","),
				r.CommandRegex,
				strings.Join(exitParts, ","),
				strings.Join(actions, ","),
			)
		}
		return 0
	default:
		fmt.Fprintf(stderr, "triggers: unknown subcommand %q (expected ls or validate)\n", sub)
		return 1
	}
}

func runInitDir(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("init-dir", flag.ContinueOnError)
	fs.SetOutput(stderr)

	dirPath := fs.String("path", "", "directory path to initialize")
	groupGID := fs.Int("group-gid", -1, "optional group GID for least-privilege SIEM access")

	if err := fs.Parse(args); err != nil {
		return 1
	}
	if *dirPath == "" {
		fmt.Fprintln(stderr, "init-dir error: --path is required")
		return 1
	}

	if err := event.InitDir(*dirPath, *groupGID); err != nil {
		fmt.Fprintf(stderr, "init-dir error: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "Initialized AITS Trace directory: %s (mode 0750)\n", *dirPath)
	return 0
}

func envOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
