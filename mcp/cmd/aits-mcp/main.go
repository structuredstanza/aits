package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/aits/mcp/internal/exec"
	"github.com/aits/mcp/internal/guard"
	"github.com/aits/mcp/internal/protocol"
	"github.com/aits/mcp/internal/server"
	"github.com/aits/mcp/internal/workflow"
)

// Version is the build version of aits-mcp (overridable via -ldflags).
var Version = "0.1.0"

type flexDuration time.Duration

func (d *flexDuration) String() string {
	return time.Duration(*d).String()
}

func (d *flexDuration) Set(s string) error {
	s = strings.TrimSpace(s)
	if secs, err := strconv.Atoi(s); err == nil {
		*d = flexDuration(time.Duration(secs) * time.Second)
		return nil
	}
	parsed, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	*d = flexDuration(parsed)
	return nil
}

func main() {
	server.Version = Version

	// Strictly log to stderr so stdio JSON-RPC stdout is never corrupted.
	logger := log.New(os.Stderr, "[aits-mcp] ", log.LstdFlags)

	var (
		transport         = flag.String("transport", "stdio", "MCP transport: stdio or http")
		listen            = flag.String("listen", "127.0.0.1:8787", "Listen address for Streamable HTTP transport")
		authToken         = flag.String("auth-token", "", "Bearer auth token for Streamable HTTP transport (or env AITS_MCP_AUTH_TOKEN)")
		allowNonLocalhost = flag.Bool("allow-non-localhost", false, "Allow binding Streamable HTTP on non-localhost addresses (requires --auth-token)")
		runtimePref       = flag.String("runtime", "auto", "Container runtime: auto, docker, or podman")
		allowContainers   = flag.String("allow-containers", "", "Comma-separated allowlist of AITS container names")
		denylist          = flag.String("denylist", "", "Comma-separated extra regex patterns to block in commands")
		maxConcurrency    = flag.Int("max-concurrency", 5, "Maximum concurrent in-container command executions")
		defaultTimeout    = flexDuration(600 * time.Second)
		maxTimeout        = flexDuration(3600 * time.Second)
		maxOutputBytes    = flag.Int("max-output-bytes", 32768, "Max bytes of tool output returned before smart truncation")
		workflowsDir      = flag.String("workflows-dir", "", "Directory containing YAML workflow definitions")
		redact            = flag.Bool("redact", false, "Enable regex secret/PII redaction on tool outputs")
		auditLogPath      = flag.String("audit-log", "", "Path to structured JSONL audit log file")
		taintStorePath    = flag.String("taint-store", "~/.aits/mcp-taint.json", "Path to persistent 0600 JSON taint store (empty disables persistence)")
		opsecSocket       = flag.String("opsec-socket", os.Getenv("AITS_OPSEC_SOCKET"), "Path to AITS Oracle Unix domain socket (or env AITS_OPSEC_SOCKET)")
		noOpsec           = flag.Bool("no-opsec", false, "Disable automatic detection of ~/.aits/opsec.sock")
		showVersion       = flag.Bool("version", false, "Print version and exit")
	)
	flag.Var(&defaultTimeout, "default-timeout", "Default execution timeout (e.g. 600s or 600)")
	flag.Var(&maxTimeout, "max-timeout", "Maximum execution timeout (e.g. 3600s or 3600)")
	flag.Parse()

	if *showVersion {
		fmt.Fprintf(os.Stdout, "aits-mcp %s\n", Version)
		return
	}

	token := *authToken
	if token == "" {
		token = os.Getenv("AITS_MCP_AUTH_TOKEN")
	}

	bin, err := exec.DetectBinary(*runtimePref)
	if err != nil {
		logger.Fatalf("runtime error: %v", err)
	}

	policy, err := guard.NewPolicy(guard.Config{
		AllowContainers: splitCSV(*allowContainers),
		ExtraDenylist:   splitCSV(*denylist),
	})
	if err != nil {
		logger.Fatalf("policy config error: %v", err)
	}

	redactor, err := guard.NewRedactor(*redact, nil)
	if err != nil {
		logger.Fatalf("redactor config error: %v", err)
	}

	auditLogger, err := guard.NewAuditLogger(*auditLogPath)
	if err != nil {
		logger.Fatalf("audit log error: %v", err)
	}

	taintPath := ""
	if trimmed := strings.TrimSpace(*taintStorePath); trimmed != "" {
		taintPath = guard.ExpandHomePath(trimmed)
	}
	taintTracker, err := guard.NewPersistentTaintTracker(taintPath)
	if err != nil {
		logger.Fatalf("taint store error: %v", err)
	}

	homeDir, _ := os.UserHomeDir()
	sock, autoDetected := resolveOpsecSocket(*opsecSocket, *noOpsec, homeDir)
	var opsecClient *guard.OpsecClient
	if sock != "" {
		opsecClient, err = guard.NewOpsecClient(sock, 5*time.Second)
		if err != nil {
			logger.Fatalf("opsec socket config error: %v", err)
		}
		if autoDetected {
			logger.Printf("OPSEC oracle fail-closed gating enabled (auto-detected socket=%s)", opsecClient.SocketPath())
		} else {
			logger.Printf("OPSEC oracle fail-closed gating enabled (socket=%s)", opsecClient.SocketPath())
		}
	} else {
		logger.Printf("warning: OPSEC oracle not active (running without pre-flight RoE gating; pass --opsec-socket or start aits-oracle serve)")
	}

	wfs := loadWorkflows(*workflowsDir, logger)

	rt := exec.NewRuntime(bin, exec.OSRunner{})
	pool := exec.NewPool(*maxConcurrency, time.Duration(defaultTimeout), time.Duration(maxTimeout))
	jobs := exec.NewJobManager(rt, pool, 256*1024)

	transportMode := strings.ToLower(strings.TrimSpace(*transport))
	// Stdio uses one server-wide taint session; HTTP binds taint per server-issued Mcp-Session-Id (or auth/default fallback).
	singleSession := transportMode == "stdio"

	srv := server.New(server.Options{
		Runtime:        rt,
		Pool:           pool,
		Jobs:           jobs,
		Policy:         policy,
		Redactor:       redactor,
		Audit:          auditLogger,
		Opsec:          opsecClient,
		TaintTracker:   taintTracker,
		Workflows:      wfs,
		MaxOutputBytes: *maxOutputBytes,
		SingleSession:  singleSession,
	})
	defer srv.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	switch transportMode {
	case "stdio":
		if err := protocol.ServeStdio(ctx, os.Stdin, os.Stdout, srv.Dispatcher()); err != nil && ctx.Err() == nil {
			logger.Fatalf("stdio transport error: %v", err)
		}
	case "http":
		cfg := protocol.HTTPConfig{
			Listen:            *listen,
			AuthToken:         token,
			AllowNonLocalhost: *allowNonLocalhost,
		}
		logger.Printf("starting Streamable HTTP MCP server on %s (runtime=%s, workflows=%d)", cfg.Listen, bin, len(wfs))
		if err := protocol.ServeHTTP(ctx, cfg, srv.Dispatcher()); err != nil {
			logger.Fatalf("http transport error: %v", err)
		}
	default:
		logger.Fatalf("unsupported --transport %q (expected stdio or http)", *transport)
	}
}

func splitCSV(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func loadWorkflows(explicitDir string, logger *log.Logger) []workflow.Workflow {
	candidates := []string{}
	if explicitDir != "" {
		candidates = append(candidates, guard.ExpandHomePath(explicitDir))
	} else {
		candidates = append(candidates, "./workflows", "./mcp/workflows")
		if exe, err := os.Executable(); err == nil {
			exeDir := filepath.Dir(exe)
			candidates = append(candidates,
				filepath.Join(exeDir, "workflows"),
				filepath.Join(exeDir, "..", "mcp", "workflows"),
				filepath.Join(exeDir, "..", "share", "aits", "workflows"),
			)
		}
		candidates = append(candidates, "/usr/share/aits/workflows")
	}

	for _, dir := range candidates {
		if info, err := os.Stat(dir); err == nil && info.IsDir() {
			wfs, err := workflow.LoadDir(dir)
			if err != nil {
				logger.Printf("warning: failed loading workflows from %s: %v", dir, err)
				continue
			}
			return wfs
		}
	}
	return nil
}

// resolveOpsecSocket selects the OPSEC oracle UDS path from explicit flags,
// opt-out, or a live ~/.aits/opsec.sock listener.
func resolveOpsecSocket(explicit string, noOpsec bool, homeDir string) (sock string, autoDetected bool) {
	if noOpsec {
		return "", false
	}
	if s := strings.TrimSpace(explicit); s != "" {
		return s, false
	}
	if strings.TrimSpace(homeDir) == "" {
		return "", false
	}
	cand := filepath.Join(homeDir, ".aits", "opsec.sock")
	for attempt := 0; attempt < 2; attempt++ {
		conn, err := net.DialTimeout("unix", cand, time.Second)
		if err == nil {
			_ = conn.Close()
			return cand, true
		}
		if attempt == 0 && isTransientDialErr(err) {
			time.Sleep(100 * time.Millisecond)
			continue
		}
		break
	}
	return "", false
}

func isTransientDialErr(err error) bool {
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	return errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EINTR)
}
