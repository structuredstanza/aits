package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/aits/workstation/internal/closeout"
	"github.com/aits/workstation/internal/config"
	"github.com/aits/workstation/internal/container"
	"github.com/aits/workstation/internal/report"
	aitssync "github.com/aits/workstation/internal/sync"
)

func (a *App) cmdHalt(ctx context.Context, st Styler, args []string) error {
	fs := flag.NewFlagSet("halt", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var reason string
	fs.StringVar(&reason, "reason", "", "Reason for emergency halt")
	fs.Usage = func() {
		fmt.Fprintf(a.Stderr, "%s\n  aits halt [--reason \"...\"]\n", st.Bold("Usage:"))
		fs.PrintDefaults()
	}
	reordered := reorderFlags(args, map[string]bool{"h": true, "help": true})
	if err := fs.Parse(reordered); err != nil {
		return err
	}

	mgr, cfg, err := a.newManager()
	if err != nil {
		return err
	}

	sock := resolveOracleSocket(cfg.Paths.BaseDir)
	oracleState := "halted"
	if err := postOracleHalt(ctx, sock, true, reason); err != nil {
		oracleState = "unreachable (warn only)"
		fmt.Fprintf(a.Stderr, "%s Oracle halt skipped (%s): %v\n", st.Yellow("warn:"), sock, err)
	}

	list, err := mgr.List(ctx, false)
	if err != nil {
		return err
	}
	var paused []string
	var pauseErrs []string
	for _, c := range list {
		if c.State != "" && !strings.EqualFold(c.State, "running") {
			continue
		}
		if err := mgr.Runtime.Pause(ctx, c.Name); err != nil {
			pauseErrs = append(pauseErrs, fmt.Sprintf("%s: %v", c.Name, err))
			continue
		}
		paused = append(paused, c.Name)
	}

	fmt.Fprintf(a.Stdout, "%s Emergency halt executed (Oracle: %s)\n", st.Yellow("!"), oracleState)
	if reason != "" {
		fmt.Fprintf(a.Stdout, "  Reason:    %s\n", reason)
	}
	if len(paused) == 0 {
		fmt.Fprintln(a.Stdout, "  Paused:    none")
	} else {
		fmt.Fprintf(a.Stdout, "  Paused:    %s\n", strings.Join(paused, ", "))
	}
	if len(pauseErrs) > 0 {
		return fmt.Errorf("failed to pause container(s): %s", strings.Join(pauseErrs, "; "))
	}
	return nil
}

func (a *App) cmdResume(ctx context.Context, st Styler, args []string) error {
	fs := flag.NewFlagSet("resume", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	fs.Usage = func() {
		fmt.Fprintf(a.Stderr, "%s\n  aits resume\n", st.Bold("Usage:"))
	}
	if err := fs.Parse(args); err != nil {
		return err
	}

	mgr, cfg, err := a.newManager()
	if err != nil {
		return err
	}

	list, err := mgr.List(ctx, true)
	if err != nil {
		return err
	}
	var resumed []string
	var resumeErrs []string
	for _, c := range list {
		if !strings.EqualFold(c.State, "paused") {
			continue
		}
		if err := mgr.Runtime.Unpause(ctx, c.Name); err != nil {
			resumeErrs = append(resumeErrs, fmt.Sprintf("%s: %v", c.Name, err))
			continue
		}
		resumed = append(resumed, c.Name)
	}

	sock := resolveOracleSocket(cfg.Paths.BaseDir)
	oracleState := "resumed"
	if err := postOracleHalt(ctx, sock, false, ""); err != nil {
		oracleState = "unreachable (warn only)"
		fmt.Fprintf(a.Stderr, "%s Oracle resume skipped (%s): %v\n", st.Yellow("warn:"), sock, err)
	}

	fmt.Fprintf(a.Stdout, "%s Resume executed (Oracle: %s)\n", st.Green("✓"), oracleState)
	if len(resumed) == 0 {
		fmt.Fprintln(a.Stdout, "  Unpaused:  none")
	} else {
		fmt.Fprintf(a.Stdout, "  Unpaused:  %s\n", strings.Join(resumed, ", "))
	}
	if len(resumeErrs) > 0 {
		return fmt.Errorf("failed to unpause container(s): %s", strings.Join(resumeErrs, "; "))
	}
	return nil
}

func postOracleHalt(ctx context.Context, sockPath string, halted bool, reason string) error {
	fi, err := os.Stat(sockPath)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("%s is not a Unix socket", sockPath)
	}

	body, err := json.Marshal(struct {
		Halted bool   `json:"halted"`
		Reason string `json:"reason,omitempty"`
	}{
		Halted: halted,
		Reason: reason,
	})
	if err != nil {
		return err
	}

	callCtx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()

	transport := &http.Transport{
		DialContext: func(dctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(dctx, "unix", sockPath)
		},
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{Transport: transport, Timeout: time.Second}
	req, err := http.NewRequestWithContext(callCtx, http.MethodPost, "http://unix/v1/halt", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("oracle returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func (a *App) cmdCloseout(ctx context.Context, st Styler, args []string) error {
	fs := flag.NewFlagSet("closeout", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var (
		archivePath   string
		passphraseEnv string
		wipe          bool
		force         bool
		yes           bool
	)
	fs.StringVar(&archivePath, "archive", "", "Output archive path (.tar.gz or .tar.gz.enc)")
	fs.StringVar(&passphraseEnv, "passphrase-env", "", "Environment variable containing encryption passphrase")
	fs.BoolVar(&wipe, "wipe", false, "Securely wipe workspace & remove container after archiving")
	fs.BoolVar(&force, "force", false, "Archive even if sentinel trace verification fails")
	fs.BoolVar(&yes, "y", false, "Skip wipe confirmation prompt")
	fs.BoolVar(&yes, "yes", false, "Skip wipe confirmation prompt")

	reordered := reorderFlags(args, map[string]bool{
		"wipe": true, "force": true, "y": true, "yes": true, "h": true, "help": true,
	})
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return errors.New("usage: aits closeout <name> [--archive <path>] [--passphrase-env <VAR>] [--wipe] [--force] [-y]")
	}

	eng := container.EngagementName(fs.Arg(0))
	if err := container.ValidateName(eng); err != nil {
		return err
	}

	passphrase := ""
	if passphraseEnv != "" {
		passphrase = os.Getenv(passphraseEnv)
		if passphrase == "" {
			return fmt.Errorf("passphrase environment variable %q is empty or unset", passphraseEnv)
		}
	}

	cfg, _, err := a.loadConfig()
	if err != nil {
		return err
	}

	archivePath = config.ExpandPath(archivePath)
	res, err := closeout.Archive(closeout.ArchiveOptions{
		Engagement:    eng,
		BaseDir:       cfg.Paths.BaseDir,
		WorkspacesDir: cfg.Paths.Workspaces,
		SentinelDir:   cfg.Paths.Sentinel,
		OutputPath:    archivePath,
		Passphrase:    passphrase,
		Force:         force,
	})
	if err != nil {
		return err
	}

	fmt.Fprintf(a.Stdout, "%s Archived %s (%d files, trace=%s)\n",
		st.Green("✓"), st.Bold(res.ArchivePath), len(res.Manifest.Files), res.Manifest.TraceVerified)

	if wipe {
		doWipe := true
		if !yes && !a.confirmPrompt(st, fmt.Sprintf("Securely wipe workspace and container for %s? [y/N]: ", eng)) {
			doWipe = false
			fmt.Fprintf(a.Stderr, "%s Workspace preserved\n", st.Cyan("i"))
		}
		if doWipe {
			mgr, _, mErr := a.newManager()
			if mErr != nil {
				return fmt.Errorf("initialize container runtime for wipe: %w", mErr)
			}
			info, iErr := mgr.Info(ctx, eng)
			if iErr != nil && !isContainerNotFound(iErr) {
				return fmt.Errorf("inspect container %s for wipe: %w", eng, iErr)
			}
			if iErr == nil && info != nil {
				if strings.EqualFold(info.State, "running") {
					if stopErr := mgr.Stop(ctx, eng); stopErr != nil {
						return fmt.Errorf("stop container %s before wipe: %w", eng, stopErr)
					}
				}
				if rmErr := mgr.Runtime.Remove(ctx, container.ContainerName(eng), true); rmErr != nil {
					return fmt.Errorf("remove container %s before wipe: %w", eng, rmErr)
				}
			}
			if err := secureWipeEngagementState(cfg.Paths.BaseDir, cfg.Paths.Workspaces, cfg.Paths.Sentinel, eng); err != nil {
				return err
			}
			fmt.Fprintf(a.Stdout, "%s Wiped workspace, sentinel, sync state & container for %s\n", st.Green("✓"), st.Bold(eng))
		}
	}
	return nil
}

func isContainerNotFound(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "not found") ||
		strings.Contains(msg, "no such container") ||
		strings.Contains(msg, "no container with")
}

func safeChildPath(parent, child string) (string, error) {
	base := filepath.Clean(parent)
	target := filepath.Clean(filepath.Join(base, child))
	rel, err := filepath.Rel(base, target)
	if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
		return "", fmt.Errorf("refusing to wipe unsafe path %s", target)
	}
	return target, nil
}

func secureWipeEngagementState(baseDir, workspacesDir, sentinelDir, eng string) error {
	if workspacesDir != "" {
		wsPath, err := safeChildPath(workspacesDir, eng)
		if err != nil {
			return err
		}
		for _, sensitive := range []string{".aits-history.json", ".aits-oracle-map.json"} {
			p := filepath.Join(wsPath, sensitive)
			if err := closeout.SecureRemoveFile(p); err != nil && !os.IsNotExist(err) {
				return err
			}
		}
		if err := os.RemoveAll(wsPath); err != nil {
			return fmt.Errorf("wipe workspace %s: %w", wsPath, err)
		}
	}

	if sentinelDir == "" && baseDir != "" {
		sentinelDir = filepath.Join(baseDir, "sentinel")
	}
	if sentinelDir != "" {
		sentPath, err := safeChildPath(sentinelDir, eng)
		if err != nil {
			return err
		}
		if err := os.RemoveAll(sentPath); err != nil {
			return fmt.Errorf("wipe sentinel dir %s: %w", sentPath, err)
		}
	}

	if baseDir != "" {
		syncDir, err := safeChildPath(filepath.Join(baseDir, "sync"), eng)
		if err != nil {
			return err
		}
		if err := closeout.SecureRemoveFile(filepath.Join(syncDir, "history.enc")); err != nil && !os.IsNotExist(err) {
			return err
		}
		if err := os.RemoveAll(syncDir); err != nil {
			return fmt.Errorf("wipe sync dir %s: %w", syncDir, err)
		}

		syncKeyPath, err := safeChildPath(filepath.Join(baseDir, "sync-keys"), eng+".key")
		if err != nil {
			return err
		}
		if err := closeout.SecureRemoveFile(syncKeyPath); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("wipe sync key %s: %w", syncKeyPath, err)
		}
	}
	return nil
}

func (a *App) cmdReport(st Styler, args []string) error {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var format, outDir string
	fs.StringVar(&format, "format", "all", "Output format: md, csv, html, or all")
	fs.StringVar(&outDir, "out", "", "Output directory (default: workspace reports/)")

	reordered := reorderFlags(args, map[string]bool{"h": true, "help": true})
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return errors.New("usage: aits report <name> [--format md|csv|html|all] [--out <dir>]")
	}

	eng := container.EngagementName(fs.Arg(0))
	if err := container.ValidateName(eng); err != nil {
		return err
	}

	cfg, _, err := a.loadConfig()
	if err != nil {
		return err
	}

	outDir = config.ExpandPath(outDir)
	sum, err := report.Generate(report.Options{
		Engagement:    eng,
		Format:        format,
		OutDir:        outDir,
		BaseDir:       cfg.Paths.BaseDir,
		WorkspacesDir: cfg.Paths.Workspaces,
		SentinelDir:   cfg.Paths.Sentinel,
	})
	if err != nil {
		return err
	}

	fmt.Fprintf(a.Stdout, "%s Generated report for %s (%d events, %d hosts, %d creds)\n",
		st.Green("✓"), st.Bold(eng), sum.TotalEvents, len(sum.Hosts), len(sum.Creds))
	for _, p := range sum.WrittenFiles {
		fmt.Fprintf(a.Stdout, "  %s\n", p)
	}
	return nil
}

func (a *App) cmdSync(st Styler, args []string) error {
	if len(args) == 0 || isHelpArg(args[0]) {
		fmt.Fprintf(a.Stdout, "%s\n  aits sync init <name> [--remote <git-url>] [--key-file <path>]\n  aits sync push <name> [--key-file <path>]\n  aits sync pull <name> [--key-file <path>]\n", st.Bold("Usage:"))
		return nil
	}
	sub := args[0]
	rest := args[1:]

	cfg, _, err := a.loadConfig()
	if err != nil {
		return err
	}

	switch sub {
	case "init":
		fs := flag.NewFlagSet("sync init", flag.ContinueOnError)
		fs.SetOutput(a.Stderr)
		var remote, keyFile string
		fs.StringVar(&remote, "remote", "", "Git remote URL for encrypted sync repo")
		fs.StringVar(&keyFile, "key-file", "", "Path to 32-byte hex encryption key file")
		reordered := reorderFlags(rest, map[string]bool{"h": true, "help": true})
		if err := fs.Parse(reordered); err != nil {
			return err
		}
		if fs.NArg() < 1 {
			return errors.New("usage: aits sync init <name> [--remote <git-url>] [--key-file <path>]")
		}
		eng := container.EngagementName(fs.Arg(0))
		if err := container.ValidateName(eng); err != nil {
			return err
		}
		keyFile = config.ExpandPath(keyFile)
		res, err := aitssync.Init(aitssync.Options{
			Engagement:    eng,
			BaseDir:       cfg.Paths.BaseDir,
			WorkspacesDir: cfg.Paths.Workspaces,
			Remote:        remote,
			KeyFile:       keyFile,
		})
		if err != nil {
			return err
		}
		fmt.Fprintf(a.Stdout, "%s Initialized encrypted sync for %s\n", st.Green("✓"), st.Bold(eng))
		fmt.Fprintf(a.Stdout, "  Repo: %s\n  Key:  %s\n", res.RepoDir, res.KeyFile)
		if res.Remote != "" {
			fmt.Fprintf(a.Stdout, "  Remote: %s\n", res.Remote)
		}
		return nil

	case "push":
		fs := flag.NewFlagSet("sync push", flag.ContinueOnError)
		fs.SetOutput(a.Stderr)
		var keyFile string
		fs.StringVar(&keyFile, "key-file", "", "Path to 32-byte hex encryption key file")
		reordered := reorderFlags(rest, map[string]bool{"h": true, "help": true})
		if err := fs.Parse(reordered); err != nil {
			return err
		}
		if fs.NArg() < 1 {
			return errors.New("usage: aits sync push <name> [--key-file <path>]")
		}
		eng := container.EngagementName(fs.Arg(0))
		if err := container.ValidateName(eng); err != nil {
			return err
		}
		keyFile = config.ExpandPath(keyFile)
		res, err := aitssync.Push(aitssync.Options{
			Engagement:    eng,
			BaseDir:       cfg.Paths.BaseDir,
			WorkspacesDir: cfg.Paths.Workspaces,
			KeyFile:       keyFile,
		})
		if err != nil {
			return err
		}
		fmt.Fprintf(a.Stdout, "%s Synced encrypted history for %s (committed=%t pushed=%t)\n",
			st.Green("✓"), st.Bold(eng), res.Committed, res.Pushed)
		return nil

	case "pull":
		fs := flag.NewFlagSet("sync pull", flag.ContinueOnError)
		fs.SetOutput(a.Stderr)
		var keyFile string
		fs.StringVar(&keyFile, "key-file", "", "Path to 32-byte hex encryption key file")
		reordered := reorderFlags(rest, map[string]bool{"h": true, "help": true})
		if err := fs.Parse(reordered); err != nil {
			return err
		}
		if fs.NArg() < 1 {
			return errors.New("usage: aits sync pull <name> [--key-file <path>]")
		}
		eng := container.EngagementName(fs.Arg(0))
		if err := container.ValidateName(eng); err != nil {
			return err
		}
		keyFile = config.ExpandPath(keyFile)
		res, err := aitssync.Pull(aitssync.Options{
			Engagement:    eng,
			BaseDir:       cfg.Paths.BaseDir,
			WorkspacesDir: cfg.Paths.Workspaces,
			KeyFile:       keyFile,
		})
		if err != nil {
			return err
		}
		fmt.Fprintf(a.Stdout, "%s Merged history for %s (+%d hosts, +%d creds; totals: %d hosts, %d creds)\n",
			st.Green("✓"), st.Bold(eng), res.AddedHosts, res.AddedCreds, res.TotalHosts, res.TotalCreds)
		return nil

	default:
		return fmt.Errorf("unknown sync subcommand %q (expected init, push, pull)", sub)
	}
}
