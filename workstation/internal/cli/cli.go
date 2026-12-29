package cli

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/aits/tui"
	"github.com/aits/workstation/internal/config"
	"github.com/aits/workstation/internal/container"
	"github.com/aits/workstation/internal/profile"
	"github.com/aits/workstation/internal/recipe"
	"github.com/aits/workstation/internal/runtime"
)

// Version is overridden at build time via -ldflags.
var Version = "0.1.0"

// App encapsulates the AITS Core CLI.
type App struct {
	Stdout         io.Writer
	Stderr         io.Writer
	Stdin          io.Reader
	Version        string
	ConfigPath     string
	RuntimeFactory func(cfg *config.Config) (runtime.Runtime, error)
}

// NewApp constructs a production CLI App.
func NewApp() *App {
	return &App{
		Stdout:  os.Stdout,
		Stderr:  os.Stderr,
		Stdin:   os.Stdin,
		Version: Version,
	}
}

// Run executes the CLI with args (excluding argv[0]) and returns an exit code.
func (a *App) Run(ctx context.Context, args []string) int {
	st := NewStyler(a.Stdout)
	if len(args) == 0 {
		a.printRootHelp(st)
		return 0
	}

	cmd := args[0]
	rest := args[1:]

	var err error
	switch cmd {
	case "-h", "--help", "help":
		a.printRootHelp(st)
		return 0
	case "version", "--version", "-v":
		fmt.Fprintf(a.Stdout, "aits core %s\n", a.version())
		return 0
	case "up":
		err = a.cmdUp(ctx, st, rest)
	case "down":
		err = a.cmdDown(ctx, st, rest)
	case "start":
		err = a.cmdStart(ctx, st, rest)
	case "stop":
		err = a.cmdStop(ctx, st, rest)
	case "restart":
		err = a.cmdRestart(ctx, st, rest)
	case "exec":
		err = a.cmdExec(ctx, st, rest)
	case "commit":
		err = a.cmdCommit(ctx, st, rest)
	case "rm", "remove":
		err = a.cmdRemove(ctx, st, rest)
	case "ls", "list", "ps":
		err = a.cmdList(ctx, st, rest)
	case "ui", "dash":
		err = a.cmdUI(ctx, rest)
	case "info":
		err = a.cmdInfo(ctx, st, rest)
	case "halt":
		err = a.cmdHalt(ctx, st, rest)
	case "resume":
		err = a.cmdResume(ctx, st, rest)
	case "closeout":
		err = a.cmdCloseout(ctx, st, rest)
	case "report":
		err = a.cmdReport(st, rest)
	case "sync":
		err = a.cmdSync(st, rest)
	case "image", "images":
		err = a.cmdImage(ctx, st, rest)
	case "profile", "profiles":
		err = a.cmdProfile(st, rest)
	case "config":
		err = a.cmdConfig(st, rest)
	default:
		err = fmt.Errorf("unknown command %q (run `aits --help` for usage)", cmd)
	}

	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		errSt := NewStyler(a.Stderr)
		fmt.Fprintf(a.Stderr, "%s %v\n", errSt.Red("error:"), err)
		return 1
	}
	return 0
}

func (a *App) version() string {
	if a.Version != "" {
		return a.Version
	}
	return Version
}

func (a *App) loadConfig() (*config.Config, string, error) {
	path := a.ConfigPath
	if path == "" {
		var err error
		path, err = config.ConfigPath()
		if err != nil {
			return nil, "", err
		}
	}
	cfg, err := config.Load(path)
	if err != nil {
		return nil, path, err
	}
	return cfg, path, nil
}

func (a *App) newManager() (*container.Manager, *config.Config, error) {
	cfg, _, err := a.loadConfig()
	if err != nil {
		return nil, nil, err
	}
	var rt runtime.Runtime
	if a.RuntimeFactory != nil {
		rt, err = a.RuntimeFactory(cfg)
	} else {
		rtName, detErr := config.DetectRuntime(cfg.Runtime, nil)
		if detErr != nil {
			return nil, nil, detErr
		}
		execImpl := &runtime.ExecExecutor{
			Stdin:  a.Stdin,
			Stdout: a.Stdout,
			Stderr: a.Stderr,
		}
		rt, err = runtime.NewCLIRuntime(runtime.Kind(rtName), execImpl)
	}
	if err != nil {
		return nil, nil, err
	}
	mgr := container.NewManager(cfg, rt)
	mgr.Stdin = a.Stdin
	mgr.Stdout = a.Stdout
	mgr.Stderr = a.Stderr
	return mgr, cfg, nil
}

// --- Commands ---

func (a *App) cmdUp(ctx context.Context, st Styler, args []string) error {
	fs := flag.NewFlagSet("up", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)

	var (
		image      string
		profileRef string
		vpnPath    string
		cwd        bool
		detach     bool
		ephemeral  bool
		noTmux     bool
	)

	fs.StringVar(&image, "image", "", "Container image or short alias (base, web, ad, osint, full)")
	fs.StringVar(&profileRef, "profile", "", "Declarative YAML profile (<name> or <source>/<name>)")
	fs.StringVar(&vpnPath, "vpn", "", "Path to OpenVPN (.ovpn) or WireGuard (.conf) config")
	fs.BoolVar(&cwd, "cwd", false, "Mount current working directory as /workspace")
	fs.BoolVar(&detach, "detach", false, "Start container in background without attaching shell")
	fs.BoolVar(&ephemeral, "rm", false, "Ephemeral box (<base>-temp): auto-remove container and workspace on exit")
	fs.BoolVar(&noTmux, "no-tmux", false, "Attach raw shell without tmux graphical topbar")

	fs.Usage = func() {
		fmt.Fprintf(a.Stderr, "%s\n  aits up [name] [alias] [flags]\n\n%s\n  aits up                     # auto-context from ./roe.yml or single .ovpn/.conf\n  aits up acme ad             # idempotent create/start/attach\n  aits up web --rm            # ephemeral web-temp box\n\n%s\n", st.Bold("Usage:"), st.Bold("Examples:"), st.Bold("Flags:"))
		fs.PrintDefaults()
	}

	reordered := reorderFlags(args, map[string]bool{
		"cwd": true, "detach": true, "rm": true, "no-tmux": true, "h": true, "help": true,
	})
	if err := fs.Parse(reordered); err != nil {
		return err
	}

	mgr, cfg, err := a.newManager()
	if err != nil {
		return err
	}

	var name string
	needsNamePrompt := false
	applyCWDContext := func() bool {
		wd, wdErr := mgr.Getwd()
		if wdErr != nil {
			return false
		}
		ctxName, ctxVPN, ok := detectCWDContext(wd)
		if !ok {
			return false
		}
		name = ctxName
		cwd = true
		if vpnPath == "" && ctxVPN != "" {
			vpnPath = ctxVPN
		}
		note := fmt.Sprintf("Auto-context %s (--cwd", name)
		if ctxVPN != "" && vpnPath == ctxVPN {
			note += ", --vpn " + filepath.Base(ctxVPN)
		}
		note += ")"
		fmt.Fprintf(a.Stderr, "%s %s\n", st.Dim("▸"), note)
		return true
	}

	switch fs.NArg() {
	case 0:
		if !applyCWDContext() {
			if ephemeral {
				// autoEphemeralName below
			} else if image != "" || profileRef != "" {
				needsNamePrompt = true
			} else {
				return errors.New("usage: aits up [name] [alias] [flags] (or run in a directory with roe.yml or a single .ovpn/.conf)")
			}
		}
	case 1:
		arg0 := fs.Arg(0)
		if image == "" && container.IsImageAlias(arg0) {
			if ephemeral {
				image = arg0
			} else if existing, iErr := mgr.Runtime.Inspect(ctx, container.ContainerName(arg0)); iErr == nil && existing != nil {
				name = arg0
			} else {
				image = arg0
				if !applyCWDContext() {
					needsNamePrompt = true
				}
			}
		} else {
			name = arg0
		}
	default:
		name = fs.Arg(0)
		if image == "" {
			image = fs.Arg(1)
		}
	}

	resolvedImage := image
	if resolvedImage == "" && profileRef != "" {
		prof, pErr := profile.Find(cfg.Paths.Profiles, profileRef)
		if pErr != nil {
			return fmt.Errorf("load profile %q: %w", profileRef, pErr)
		}
		if prof.Image != "" {
			resolvedImage = prof.Image
		}
	}
	if resolvedImage == "" {
		resolvedImage = cfg.DefaultImage
	}
	resolvedImage = container.ResolveImageAlias(resolvedImage, cfg.DefaultImage)

	autoEphemeralName := ephemeral && name == ""
	if autoEphemeralName {
		name = container.EphemeralName(resolvedImage, func(cand string) bool {
			info, iErr := mgr.Runtime.Inspect(ctx, container.ContainerName(cand))
			return iErr == nil && info != nil
		})
	} else if needsNamePrompt {
		pulledImg, err := mgr.EnsureImage(ctx, resolvedImage, func(img string) {
			fmt.Fprintf(a.Stderr, "%s Pulling %s...\n", st.Dim("▸"), img)
		})
		if err != nil {
			return err
		}
		if pulledImg != "" {
			image = pulledImg
		}
		defName := container.DefaultEngagementName(resolvedImage, time.Now())
		name = a.promptContainerName(st, defName)
	}

	autoPull := !needsNamePrompt
	opts := container.StartOptions{
		Name:       name,
		Image:      image,
		ProfileRef: profileRef,
		VPNPath:    vpnPath,
		CWD:        cwd,
		Detach:     detach,
		Ephemeral:  ephemeral,
		NoTmux:     noTmux,
		AutoPull:   &autoPull,
		OnPull: func(img string) {
			fmt.Fprintf(a.Stderr, "%s Pulling %s...\n", st.Dim("▸"), img)
		},
	}

	var meta *container.EngagementMeta
	for attempt := 0; attempt < 5; attempt++ {
		meta, err = mgr.Start(ctx, opts)
		if err == nil || !autoEphemeralName || !isContainerNameConflict(err) {
			break
		}
		opts.Name = container.RandomEphemeralName(resolvedImage)
	}
	if err != nil {
		return err
	}

	if meta.EphemeralRemoved {
		fmt.Fprintf(a.Stdout, "%s Removed ephemeral container %s\n", st.Green("✓"), st.Bold(meta.EngagementName))
	} else if detach {
		fmt.Fprintf(a.Stdout, "%s Up %s (%s)\n", st.Green("✓"), st.Bold(meta.EngagementName), meta.Image)
		if meta.WorkspaceHost != "" {
			fmt.Fprintf(a.Stdout, "  Workspace: %s -> /workspace\n", meta.WorkspaceHost)
		}
	}
	return nil
}

func (a *App) cmdDown(ctx context.Context, st Styler, args []string) error {
	fs := flag.NewFlagSet("down", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var wipe, all, yes bool
	fs.BoolVar(&wipe, "wipe", false, "Delete ~/.aits/workspaces/<name> after confirmation")
	fs.BoolVar(&all, "all", false, "Stop and remove all managed aits-* containers")
	fs.BoolVar(&yes, "y", false, "Skip wipe confirmation prompt")
	fs.BoolVar(&yes, "yes", false, "Skip wipe confirmation prompt")

	reordered := reorderFlags(args, map[string]bool{
		"wipe": true, "all": true, "y": true, "yes": true, "h": true, "help": true,
	})
	if err := fs.Parse(reordered); err != nil {
		return err
	}

	mgr, _, err := a.newManager()
	if err != nil {
		return err
	}

	var targets []runtime.ContainerInfo
	if all {
		list, err := mgr.List(ctx, true)
		if err != nil {
			return err
		}
		if len(list) == 0 {
			fmt.Fprintln(a.Stdout, st.Dim("No managed AITS containers found."))
			return nil
		}
		targets = list
	} else {
		var name string
		if fs.NArg() >= 1 {
			name = fs.Arg(0)
		} else if wd, wdErr := mgr.Getwd(); wdErr == nil {
			if ctxName, _, ok := detectCWDContext(wd); ok {
				name = ctxName
			}
		}
		if name == "" {
			return errors.New("usage: aits down [name] [--wipe] [--all] [-y|--yes]")
		}
		targets = []runtime.ContainerInfo{{Name: container.ContainerName(container.EngagementName(name))}}
	}

	names := make([]string, len(targets))
	for i, c := range targets {
		names[i] = engagementName(c)
	}

	doWipe := wipe
	if doWipe && !yes {
		if !a.confirmPrompt(st, fmt.Sprintf("Wipe workspace(s) for %s? [y/N]: ", strings.Join(names, ", "))) {
			doWipe = false
			fmt.Fprintf(a.Stderr, "%s Workspace preserved\n", st.Cyan("i"))
		}
	}

	for i, c := range targets {
		eng := names[i]
		if all {
			if strings.EqualFold(c.State, "running") {
				_ = mgr.Stop(ctx, eng)
			}
		} else {
			info, inspectErr := mgr.Info(ctx, eng)
			if inspectErr == nil && (info == nil || strings.EqualFold(info.State, "running")) {
				_ = mgr.Stop(ctx, eng)
			}
		}
		if err := mgr.Remove(ctx, eng, true, doWipe); err != nil {
			return err
		}
		msg := fmt.Sprintf("%s Down %s", st.Green("✓"), st.Bold(eng))
		if doWipe {
			msg += " (workspace wiped)"
		}
		fmt.Fprintln(a.Stdout, msg)
	}
	return nil
}

func detectCWDContext(wd string) (name string, vpnPath string, ok bool) {
	if wd == "" {
		return "", "", false
	}
	hasRoE := false
	if fi, err := os.Stat(filepath.Join(wd, "roe.yml")); err == nil && !fi.IsDir() {
		hasRoE = true
	}

	var vpnFiles []string
	for _, pat := range []string{"*.ovpn", "*.conf"} {
		matches, _ := filepath.Glob(filepath.Join(wd, pat))
		for _, m := range matches {
			if fi, err := os.Stat(m); err == nil && !fi.IsDir() {
				if pat == "*.conf" && !isWireGuardConfigFile(m) {
					continue
				}
				vpnFiles = append(vpnFiles, m)
			}
		}
	}
	sort.Strings(vpnFiles)
	if len(vpnFiles) == 1 {
		vpnPath = vpnFiles[0]
	}
	if !hasRoE && vpnPath == "" {
		return "", "", false
	}
	return sanitizeEngagementName(filepath.Base(wd)), vpnPath, true
}

func isWireGuardConfigFile(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	sc := bufio.NewScanner(io.LimitReader(f, 64*1024))
	hasInterface, hasPeer := false, false
	for sc.Scan() {
		line := sc.Text()
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		switch strings.TrimSpace(line) {
		case "[Interface]":
			hasInterface = true
		case "[Peer]":
			hasPeer = true
		}
		if hasInterface && hasPeer {
			return true
		}
	}
	return false
}

func sanitizeEngagementName(raw string) string {
	s := container.EngagementName(strings.TrimSpace(raw))
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '.' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	clean := strings.TrimLeft(b.String(), "_.-")
	if len(clean) > 63 {
		clean = clean[:63]
	}
	if clean == "" {
		return "workspace"
	}
	return clean
}

func (a *App) confirmPrompt(st Styler, prompt string) bool {
	if a.Stdin == nil {
		return false
	}
	if f, ok := a.Stdin.(*os.File); ok {
		if fi, err := f.Stat(); err != nil || (fi.Mode()&os.ModeCharDevice) == 0 {
			return false
		}
	}
	fmt.Fprintf(a.Stderr, "%s %s", st.Bold("?"), prompt)
	reader := bufio.NewReader(a.Stdin)
	line, err := reader.ReadString('\n')
	if err != nil && len(line) == 0 {
		return false
	}
	ans := strings.ToLower(strings.TrimSpace(line))
	return ans == "y" || ans == "yes"
}

func (a *App) cmdStart(ctx context.Context, st Styler, args []string) error {
	fs := flag.NewFlagSet("start", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)

	var (
		image       string
		profileRef  string
		vpnPath     string
		gui         bool
		desktop     bool
		desktopPort int
		logFlag     bool
		logMethod   string
		logCompress bool
		network     string
		cwd         bool
		shell       string
		tz          string
		detach      bool
		ephemeral   bool
		noTmux      bool
		mounts      stringSliceFlag
		devices     stringSliceFlag
		caps        stringSliceFlag
		envs        stringSliceFlag
	)

	fs.StringVar(&image, "image", "", "Container image or short alias (base, web, ad, osint, full)")
	fs.StringVar(&profileRef, "profile", "", "Declarative YAML profile (<name> or <source>/<name>)")
	fs.StringVar(&vpnPath, "vpn", "", "Path to OpenVPN (.ovpn) or WireGuard (.conf) config")
	fs.BoolVar(&gui, "gui", false, "Enable native X11/Wayland GUI forwarding")
	fs.BoolVar(&desktop, "desktop", false, "Enable containerized XFCE + noVNC desktop")
	fs.IntVar(&desktopPort, "desktop-port", container.DefaultDesktopPort, "Localhost port for noVNC desktop")
	fs.BoolVar(&logFlag, "log", false, "Record shell session logs to /workspace/logs")
	fs.StringVar(&logMethod, "log-method", "", "Session log recorder: asciinema or script")
	fs.BoolVar(&logCompress, "log-compress", false, "Compress recorded session logs with gzip")
	fs.StringVar(&network, "network", "", "Container network mode (bridge, host, or custom network)")
	fs.BoolVar(&cwd, "cwd", false, "Mount current working directory as /workspace")
	fs.Var(&mounts, "mount", "Extra bind mount host:container[:ro|rw] (repeatable)")
	fs.Var(&devices, "device", "Host device passthrough e.g. /dev/bus/usb (repeatable)")
	fs.Var(&caps, "cap", "Extra Linux capability e.g. NET_RAW (repeatable)")
	fs.Var(&envs, "env", "Environment variable KEY=VALUE (repeatable)")
	fs.StringVar(&shell, "shell", "", "Interactive shell inside container (default: /usr/bin/fish)")
	fs.StringVar(&tz, "tz", "", "Container timezone (e.g. UTC, America/New_York)")
	fs.BoolVar(&detach, "detach", false, "Start container in background without attaching shell")
	fs.BoolVar(&ephemeral, "rm", false, "Ephemeral box (<base>-temp): auto-remove container and workspace on exit")
	fs.BoolVar(&noTmux, "no-tmux", false, "Attach raw shell without tmux graphical topbar")

	fs.Usage = func() {
		fmt.Fprintf(a.Stderr, "%s\n  aits start [name] [image-alias] [flags]\n\n%s\n  aits start ad --rm          # disposable ad-temp box, auto-removed on exit\n  aits start web              # pull if needed, prompt for name, attach shell\n  aits start acme ad          # persistent box named acme from aits/ad:latest\n\n%s\n", st.Bold("Usage:"), st.Bold("Examples:"), st.Bold("Flags:"))
		fs.PrintDefaults()
	}

	reordered := reorderFlags(args, map[string]bool{
		"gui": true, "desktop": true, "log": true, "log-compress": true,
		"cwd": true, "detach": true, "rm": true, "no-tmux": true, "h": true, "help": true,
	})
	if err := fs.Parse(reordered); err != nil {
		return err
	}

	mgr, cfg, err := a.newManager()
	if err != nil {
		return err
	}

	var name string
	needsNamePrompt := false
	switch fs.NArg() {
	case 0:
		if !ephemeral && image == "" && profileRef == "" {
			return errors.New("usage: aits start [name] [image-alias] [flags] (e.g. aits start ad --rm)")
		}
		if !ephemeral {
			needsNamePrompt = true
		}
	case 1:
		arg0 := fs.Arg(0)
		// If a single positional arg is a short image alias (ad, web, full, osint, base):
		// - With --rm (ephemeral), ALWAYS treat it as the image alias (<alias>-temp).
		// - Otherwise treat it as the image unless a container literally named aits-<alias> exists.
		if image == "" && container.IsImageAlias(arg0) {
			if ephemeral {
				image = arg0
			} else if existing, iErr := mgr.Runtime.Inspect(ctx, container.ContainerName(arg0)); iErr != nil || existing == nil {
				image = arg0
				needsNamePrompt = true
			} else {
				name = arg0
			}
		} else {
			name = arg0
		}
	default:
		name = fs.Arg(0)
		if image == "" {
			image = fs.Arg(1)
		}
	}

	resolvedImage := image
	if resolvedImage == "" && profileRef != "" {
		prof, pErr := profile.Find(cfg.Paths.Profiles, profileRef)
		if pErr != nil {
			return fmt.Errorf("load profile %q: %w", profileRef, pErr)
		}
		if prof.Image != "" {
			resolvedImage = prof.Image
		}
	}
	if resolvedImage == "" {
		resolvedImage = cfg.DefaultImage
	}
	resolvedImage = container.ResolveImageAlias(resolvedImage, cfg.DefaultImage)

	autoEphemeralName := ephemeral && name == ""
	if autoEphemeralName {
		// Ephemeral boxes do not prompt for a name: always <base>-temp (auto-suffixed only on collision).
		name = container.EphemeralName(resolvedImage, func(cand string) bool {
			info, iErr := mgr.Runtime.Inspect(ctx, container.ContainerName(cand))
			return iErr == nil && info != nil
		})
	} else if needsNamePrompt {
		// Ensure image is present first (auto-pull if missing), then prompt for container name on TTY.
		pulledImg, err := mgr.EnsureImage(ctx, resolvedImage, func(img string) {
			fmt.Fprintf(a.Stderr, "%s Pulling %s...\n", st.Dim("▸"), img)
		})
		if err != nil {
			return err
		}
		if pulledImg != "" {
			image = pulledImg
		}
		defName := container.DefaultEngagementName(resolvedImage, time.Now())
		name = a.promptContainerName(st, defName)
	}

	// Track which bool flags were explicitly passed so we don't clobber profile settings.
	setFlags := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })

	printSummary := func(m *container.EngagementMeta) {
		fmt.Fprintf(a.Stdout, "%s Started %s (%s)\n", st.Green("✓"), st.Bold(m.EngagementName), m.Image)
		if m.WorkspaceHost != "" {
			fmt.Fprintf(a.Stdout, "  Workspace: %s -> /workspace\n", m.WorkspaceHost)
		}
		if m.DesktopEnabled {
			if m.DesktopPassword != "" {
				fmt.Fprintf(a.Stdout, "  Desktop:   http://127.0.0.1:%d/vnc.html (password: %s)\n", m.DesktopPort, st.Yellow(m.DesktopPassword))
			} else {
				fmt.Fprintf(a.Stdout, "  Desktop:   http://127.0.0.1:%d/vnc.html\n", m.DesktopPort)
			}
		}
	}

	printedBeforeAttach := false
	autoPull := !needsNamePrompt
	opts := container.StartOptions{
		Name:        name,
		Image:       image,
		ProfileRef:  profileRef,
		VPNPath:     vpnPath,
		DesktopPort: desktopPort,
		Shell:       shell,
		LogMethod:   logMethod,
		Network:     network,
		CWD:         cwd,
		Mounts:      mounts,
		Devices:     devices,
		Caps:        caps,
		Env:         envs,
		Timezone:    tz,
		Detach:      detach,
		Ephemeral:   ephemeral,
		NoTmux:      noTmux,
		AutoPull:    &autoPull,
		OnPull: func(img string) {
			fmt.Fprintf(a.Stderr, "%s Pulling %s...\n", st.Dim("▸"), img)
		},
		OnBeforeAttach: func(m *container.EngagementMeta) {
			if m != nil && m.DesktopEnabled {
				printSummary(m)
				printedBeforeAttach = true
			}
		},
	}
	if setFlags["gui"] {
		v := gui
		opts.GUI = &v
	}
	if setFlags["desktop"] {
		v := desktop
		opts.Desktop = &v
	}
	if setFlags["log"] {
		v := logFlag
		opts.Log = &v
	}
	if setFlags["log-compress"] {
		v := logCompress
		opts.LogCompress = &v
	}

	var meta *container.EngagementMeta
	for attempt := 0; attempt < 5; attempt++ {
		meta, err = mgr.Start(ctx, opts)
		if err == nil || !autoEphemeralName || !isContainerNameConflict(err) {
			break
		}
		// Another ephemeral launch claimed the name between check and create; retry with a random suffix.
		opts.Name = container.RandomEphemeralName(resolvedImage)
	}
	if err != nil {
		return err
	}

	if meta.EphemeralRemoved {
		fmt.Fprintf(a.Stdout, "%s Removed ephemeral container %s\n", st.Green("✓"), st.Bold(meta.EngagementName))
	} else if !printedBeforeAttach && (detach || meta.DesktopEnabled) {
		printSummary(meta)
	}
	return nil
}

func (a *App) promptContainerName(st Styler, defaultName string) string {
	// Skip interactive prompt if stdin is nil or not a terminal (unless non-*os.File test reader).
	if a.Stdin == nil {
		return defaultName
	}
	if f, ok := a.Stdin.(*os.File); ok {
		if fi, err := f.Stat(); err != nil || (fi.Mode()&os.ModeCharDevice) == 0 {
			return defaultName
		}
	}
	fmt.Fprintf(a.Stderr, "%s Name this container [%s]: ", st.Bold("?"), defaultName)
	reader := bufio.NewReader(a.Stdin)
	line, err := reader.ReadString('\n')
	if err != nil && len(line) == 0 {
		return defaultName
	}
	chosen := strings.TrimSpace(line)
	if chosen == "" {
		return defaultName
	}
	return chosen
}

func (a *App) cmdStop(ctx context.Context, st Styler, args []string) error {
	if len(args) < 1 || isHelpArg(args[0]) {
		return errors.New("usage: aits stop <name>")
	}
	mgr, _, err := a.newManager()
	if err != nil {
		return err
	}
	if err := mgr.Stop(ctx, args[0]); err != nil {
		return err
	}
	fmt.Fprintf(a.Stdout, "%s Stopped %s\n", st.Green("✓"), st.Bold(container.EngagementName(args[0])))
	return nil
}

func (a *App) cmdRestart(ctx context.Context, st Styler, args []string) error {
	if len(args) < 1 || isHelpArg(args[0]) {
		return errors.New("usage: aits restart <name>")
	}
	mgr, _, err := a.newManager()
	if err != nil {
		return err
	}
	if err := mgr.Restart(ctx, args[0]); err != nil {
		return err
	}
	fmt.Fprintf(a.Stdout, "%s Restarted %s\n", st.Green("✓"), st.Bold(container.EngagementName(args[0])))
	return nil
}

func (a *App) cmdExec(ctx context.Context, _ Styler, args []string) error {
	if len(args) < 1 || isHelpArg(args[0]) {
		return errors.New("usage: aits exec <name> -- <cmd...>")
	}
	name := args[0]
	cmdArgs := args[1:]
	if len(cmdArgs) > 0 && cmdArgs[0] == "--" {
		cmdArgs = cmdArgs[1:]
	}
	mgr, _, err := a.newManager()
	if err != nil {
		return err
	}
	return mgr.Exec(ctx, name, cmdArgs)
}

func (a *App) cmdCommit(ctx context.Context, st Styler, args []string) error {
	fs := flag.NewFlagSet("commit", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var clean bool
	var message string
	fs.BoolVar(&clean, "clean", true, "Clean temporary files, shell histories, and sentinel logs before committing")
	fs.StringVar(&message, "message", "", "Commit message")
	fs.StringVar(&message, "m", "", "Commit message (shorthand)")

	fs.Usage = func() {
		fmt.Fprintf(a.Stderr, "%s\n  aits commit <container> <target-image> [--clean=true] [--message \"...\"]\n\n%s\n", st.Bold("Usage:"), st.Bold("Flags:"))
		fs.PrintDefaults()
	}

	reordered := reorderFlags(args, map[string]bool{"clean": true, "h": true, "help": true})
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	if fs.NArg() != 2 {
		return errors.New(`usage: aits commit <container> <target-image> [--clean=true] [--message "..."]`)
	}

	targetCtr := fs.Arg(0)
	targetImage := fs.Arg(1)

	mgr, _, err := a.newManager()
	if err != nil {
		return err
	}
	info, err := mgr.Info(ctx, targetCtr)
	if err != nil {
		return err
	}
	if info == nil || info.Labels[container.LabelManaged] != "true" {
		return fmt.Errorf("refusing to commit non-AITS container %q (missing %s=true label)", targetCtr, container.LabelManaged)
	}

	engName := info.Labels[container.LabelName]
	if engName == "" {
		engName = container.EngagementName(info.Name)
	}
	ctrName := info.Name
	if ctrName == "" {
		ctrName = container.ContainerName(engName)
	}

	desktopEnabled := info.Labels[container.LabelDesktop] == "true"
	var changes []string
	if clean {
		if !strings.EqualFold(info.State, "running") {
			return fmt.Errorf("container %s is %s; start it first (`aits start %s`) or pass --clean=false", engName, info.State, engName)
		}
		cleanScript := "find /tmp -mindepth 1 -maxdepth 1 ! -name 'tmux-*' ! -name '.X11-unix' ! -name 'runtime-aits' ! -name '.aits.Xauthority' -exec rm -rf -- {} + 2>/dev/null || true; " +
			"rm -rf /var/tmp/* /var/run/aits/wg0.conf /var/run/aits/desktop.info /var/log/aits/vpn.log /var/log/aits/setup.log /var/log/aits/desktop.log /var/lib/aits/.setup-done /root/.bash_history /root/.zsh_history /root/.local/share/fish/fish_history /var/log/aits/sentinel/* 2>/dev/null || true"
		if desktopEnabled {
			cleanScript += "; passwd -l root >/dev/null 2>&1 || true"
			changes = append(changes, "ENV AITS_DESKTOP_PASSWORD=")
		}
		if err := mgr.Runtime.Exec(ctx, runtime.ExecSpec{
			Container: ctrName,
			Command:   []string{"/bin/sh", "-c", cleanScript},
		}); err != nil {
			return fmt.Errorf("clean container %s before commit: %w", engName, err)
		}
	}

	imgID, err := mgr.Runtime.Commit(ctx, runtime.CommitSpec{
		Container: ctrName,
		Image:     targetImage,
		Message:   message,
		Changes:   changes,
	})
	if err != nil {
		return err
	}
	short := strings.TrimPrefix(imgID, "sha256:")
	if len(short) > 12 {
		short = short[:12]
	}
	if short != "" {
		fmt.Fprintf(a.Stdout, "%s Committed %s -> %s (%s)\n", st.Green("✓"), st.Bold(engName), targetImage, short)
	} else {
		fmt.Fprintf(a.Stdout, "%s Committed %s -> %s\n", st.Green("✓"), st.Bold(engName), targetImage)
	}
	return nil
}

func (a *App) cmdRemove(ctx context.Context, st Styler, args []string) error {
	fs := flag.NewFlagSet("rm", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var wipeWorkspace bool
	var force bool
	fs.BoolVar(&wipeWorkspace, "wipe-workspace", false, "Also delete ~/.aits/workspaces/<name>")
	fs.BoolVar(&force, "force", false, "Force remove a running container")
	fs.BoolVar(&force, "f", false, "Force remove a running container (shorthand)")

	reordered := reorderFlags(args, map[string]bool{
		"wipe-workspace": true, "force": true, "f": true, "h": true, "help": true,
	})
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return errors.New("usage: aits rm <name> [--wipe-workspace] [--force]")
	}
	name := fs.Arg(0)

	mgr, _, err := a.newManager()
	if err != nil {
		return err
	}
	if err := mgr.Remove(ctx, name, force, wipeWorkspace); err != nil {
		return err
	}
	msg := fmt.Sprintf("%s Removed %s", st.Green("✓"), st.Bold(container.EngagementName(name)))
	if wipeWorkspace {
		msg += " (workspace wiped)"
	}
	fmt.Fprintln(a.Stdout, msg)
	return nil
}

func (a *App) cmdList(ctx context.Context, st Styler, args []string) error {
	fs := flag.NewFlagSet("ls", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var all bool
	fs.BoolVar(&all, "all", true, "Show stopped containers as well")
	fs.BoolVar(&all, "a", true, "Show stopped containers as well")
	if err := fs.Parse(args); err != nil {
		return err
	}

	mgr, _, err := a.newManager()
	if err != nil {
		return err
	}
	list, err := mgr.List(ctx, all)
	if err != nil {
		return err
	}
	if len(list) == 0 {
		fmt.Fprintln(a.Stdout, st.Dim("No AITS containers found. Start one with `aits start <name>`."))
		return nil
	}

	th, _, _ := tui.DetectRenderContext(a.Stdout)
	rows := make([][]string, 0, len(list))
	for _, c := range list {
		engName := c.Labels[container.LabelName]
		if engName == "" {
			engName = container.EngagementName(c.Name)
		}
		var flags []string
		if c.Labels[container.LabelVPN] != "" {
			flags = append(flags, "vpn:"+c.Labels[container.LabelVPN])
		}
		if c.Labels[container.LabelGUI] != "" {
			flags = append(flags, "gui:"+c.Labels[container.LabelGUI])
		}
		if c.Labels[container.LabelDesktop] == "true" {
			flags = append(flags, "desktop:"+c.Labels[container.LabelDesktopPort])
		}
		if c.Labels[container.LabelLog] == "true" {
			flags = append(flags, "log")
		}
		featStr := strings.Join(flags, ",")
		if featStr == "" {
			featStr = "-"
		}
		profStr := c.Labels[container.LabelProfile]
		if profStr == "" {
			profStr = "-"
		}
		rows = append(rows, []string{
			th.Primary(engName),
			styleState(th, c.State),
			th.Muted(c.Image),
			th.Muted(profStr),
			th.Muted(featStr),
			th.Muted(c.Status),
		})
	}
	tui.RenderTable(a.Stdout, []tui.Column{
		{Header: "NAME", Priority: tui.P0, MinWidth: 8},
		{Header: "STATE", Priority: tui.P0, MinWidth: 7},
		{Header: "IMAGE", Priority: tui.P1, MinWidth: 12},
		{Header: "PROFILE", Priority: tui.P2, MinWidth: 8},
		{Header: "FEATURES", Priority: tui.P1, MinWidth: 8},
		{Header: "STATUS", Priority: tui.P1, MinWidth: 8},
	}, rows)
	return nil
}

func (a *App) cmdInfo(ctx context.Context, st Styler, args []string) error {
	fs := flag.NewFlagSet("info", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var profileRef string
	fs.StringVar(&profileRef, "profile", "", "Inspect a YAML container profile instead of a container")
	reordered := reorderFlags(args, map[string]bool{"h": true, "help": true})
	if err := fs.Parse(reordered); err != nil {
		return err
	}

	if profileRef != "" {
		return a.showProfile(st, profileRef)
	}
	if fs.NArg() == 0 {
		return a.cmdList(ctx, st, nil)
	}

	name := fs.Arg(0)
	mgr, _, err := a.newManager()
	if err != nil {
		return err
	}
	info, err := mgr.Info(ctx, name)
	if err != nil {
		return err
	}

	th, width, _ := tui.DetectRenderContext(a.Stdout)
	engName := info.Labels[container.LabelName]
	if engName == "" {
		engName = container.EngagementName(info.Name)
	}
	fmt.Fprintf(a.Stdout, "%s %s\n", th.Accent("Container:"), th.Primary(engName))
	fmt.Fprintln(a.Stdout, tui.Rule(width, th))

	const keyW = 14
	kv := func(k, v string) {
		fmt.Fprintln(a.Stdout, tui.KVLine(k, v, keyW, width, th))
	}
	kv("Runtime Name", info.Name)
	kv("ID", info.ID)
	kv("Image", info.Image)
	kv("State", styleState(th, info.State))
	if info.Network != "" {
		kv("Network", info.Network)
	}
	if info.IPAddress != "" {
		kv("IP Address", info.IPAddress)
	}
	if ws := info.Labels[container.LabelWorkspace]; ws != "" {
		kv("Workspace", ws+" -> /workspace")
	}
	if prof := info.Labels[container.LabelProfile]; prof != "" {
		kv("Profile", prof)
	}
	if vpn := info.Labels[container.LabelVPN]; vpn != "" {
		kv("VPN", vpn+" (isolated netns)")
	}
	if gui := info.Labels[container.LabelGUI]; gui != "" {
		kv("GUI", gui)
	}
	if info.Labels[container.LabelDesktop] == "true" {
		port := info.Labels[container.LabelDesktopPort]
		kv("Desktop URL", fmt.Sprintf("http://127.0.0.1:%s/vnc.html", port))
		kv("Desktop Auth", "PAM password printed at container start (not stored in labels)")
	}
	if info.Labels[container.LabelLog] == "true" {
		kv("Logging", fmt.Sprintf("%s (/workspace/logs)", info.Labels[container.LabelLogMethod]))
	}
	for idx, m := range info.Mounts {
		k := ""
		if idx == 0 {
			k = "Mounts"
		}
		kv(k, m)
	}
	return nil
}

func (a *App) cmdImage(ctx context.Context, st Styler, args []string) error {
	if len(args) == 0 || isHelpArg(args[0]) {
		fmt.Fprintf(a.Stdout, "%s\n  aits image ls [--all]\n  aits image pull <image>\n  aits image build [-f Dockerfile] -t <tag> [context]\n  aits image build --recipe <name|file.yml> [-t <tag>] [--no-cache] [--dry-run]\n  aits image create <name> --from <alias|image> [--apt a,b] [--go a,b] [--uv a,b] [--description ...] [--noise 55] [--force]\n  aits image recipes\n  aits image rm <image> [--force]\n", st.Bold("Usage:"))
		return nil
	}
	sub := args[0]
	rest := args[1:]

	mgr, cfg, err := a.newManager()
	if err != nil {
		return err
	}
	rt := mgr.Runtime

	switch sub {
	case "ls", "list":
		fs := flag.NewFlagSet("image ls", flag.ContinueOnError)
		fs.SetOutput(a.Stderr)
		var all bool
		fs.BoolVar(&all, "all", false, "Show all images, not only AITS images")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		rawImgs, err := rt.Images(ctx, "")
		if err != nil {
			return err
		}
		imgs := filterAndDedupeImages(rawImgs, all)
		if len(imgs) == 0 {
			fmt.Fprintln(a.Stdout, st.Dim("No matching images found."))
			return nil
		}
		th, _, _ := tui.DetectRenderContext(a.Stdout)
		rows := make([][]string, 0, len(imgs))
		for _, img := range imgs {
			rows = append(rows, []string{
				th.Primary(img.Repository),
				th.Accent(img.Tag),
				th.Dim(img.ID),
				th.Muted(img.Size),
				th.Muted(img.Created),
			})
		}
		tui.RenderTable(a.Stdout, []tui.Column{
			{Header: "REPOSITORY", Priority: tui.P0, MinWidth: 12},
			{Header: "TAG", Priority: tui.P0, MinWidth: 6},
			{Header: "IMAGE ID", Priority: tui.P1, MinWidth: 10},
			{Header: "SIZE", Priority: tui.P2, MinWidth: 6},
			{Header: "CREATED", Priority: tui.P1, MinWidth: 8},
		}, rows)
		return nil

	case "pull":
		if len(rest) < 1 {
			return errors.New("usage: aits image pull <image|alias>")
		}
		target := container.RemoteImageRef(container.ResolveImageAlias(rest[0], cfg.DefaultImage))
		return rt.Pull(ctx, target)

	case "create":
		fs := flag.NewFlagSet("image create", flag.ContinueOnError)
		fs.SetOutput(a.Stderr)
		var from, description string
		var noise int
		var force bool
		var aptFlags, goFlags, uvFlags stringSliceFlag
		fs.StringVar(&from, "from", "", "Base image alias (base|web|ad|osint|full) or full image reference")
		fs.Var(&aptFlags, "apt", "APT package(s) to install (repeatable or comma-separated)")
		fs.Var(&goFlags, "go", "Go package(s) to install via go install (repeatable or comma-separated)")
		fs.Var(&uvFlags, "uv", "Python tool(s) to install via uv tool install (repeatable or comma-separated)")
		fs.StringVar(&description, "description", "", "Human-readable recipe description")
		fs.IntVar(&noise, "noise", 0, "Default OPSEC noise score (10-95; defaults to 55 if unset)")
		fs.BoolVar(&force, "force", false, "Overwrite existing recipe")
		reordered := reorderFlags(rest, map[string]bool{"force": true, "h": true, "help": true})
		if err := fs.Parse(reordered); err != nil {
			return err
		}
		if fs.NArg() < 1 {
			return errors.New("usage: aits image create <name> --from <alias|image> [--apt a,b] [--go a,b] [--uv a,b] [--description ...] [--noise 55] [--force]")
		}
		rec := &recipe.Recipe{
			Name:              fs.Arg(0),
			From:              from,
			Description:       description,
			Apt:               splitCommaList(aptFlags),
			Go:                splitCommaList(goFlags),
			UV:                splitCommaList(uvFlags),
			DefaultNoiseScore: noise,
		}
		savedPath, err := recipe.Save(recipe.RecipesDir(cfg.Paths.BaseDir), rec, force)
		if err != nil {
			return err
		}
		fmt.Fprintf(a.Stdout, "%s Saved recipe %s (%s)\n", st.Green("✓"), st.Bold(rec.Name), savedPath)
		return nil

	case "recipes":
		recipes, err := recipe.List(recipe.RecipesDir(cfg.Paths.BaseDir))
		if err != nil {
			return err
		}
		if len(recipes) == 0 {
			fmt.Fprintln(a.Stdout, st.Dim("No image recipes found. Create one with `aits image create <name> --from <base>`."))
			return nil
		}
		th, _, _ := tui.DetectRenderContext(a.Stdout)
		rows := make([][]string, 0, len(recipes))
		for _, r := range recipes {
			desc := r.Description
			if desc == "" {
				desc = "-"
			}
			rows = append(rows, []string{
				th.Primary(r.Name),
				th.Accent(r.From),
				th.Muted(fmt.Sprintf("%d", len(r.Apt))),
				th.Muted(fmt.Sprintf("%d", len(r.Go))),
				th.Muted(fmt.Sprintf("%d", len(r.UV))),
				th.Muted(fmt.Sprintf("%d", r.EffectiveNoiseScore())),
				th.Muted(desc),
			})
		}
		tui.RenderTable(a.Stdout, []tui.Column{
			{Header: "NAME", Priority: tui.P0, MinWidth: 8},
			{Header: "FROM", Priority: tui.P0, MinWidth: 8},
			{Header: "APT", Priority: tui.P1, MinWidth: 3},
			{Header: "GO", Priority: tui.P1, MinWidth: 3},
			{Header: "UV", Priority: tui.P1, MinWidth: 3},
			{Header: "NOISE", Priority: tui.P2, MinWidth: 5},
			{Header: "DESCRIPTION", Priority: tui.P2, MinWidth: 10},
		}, rows)
		return nil

	case "build":
		fs := flag.NewFlagSet("image build", flag.ContinueOnError)
		fs.SetOutput(a.Stderr)
		var dockerfile, tag, recipeRef string
		var noCache, dryRun bool
		var buildArgs stringSliceFlag
		fs.StringVar(&dockerfile, "f", "", "Path to Dockerfile")
		fs.StringVar(&dockerfile, "file", "", "Path to Dockerfile")
		fs.StringVar(&tag, "t", "", "Image name and tag (e.g. aits/base:latest)")
		fs.StringVar(&tag, "tag", "", "Image name and tag")
		fs.StringVar(&recipeRef, "recipe", "", "Declarative recipe name or YAML file path")
		fs.BoolVar(&noCache, "no-cache", false, "Do not use cache when building image")
		fs.BoolVar(&dryRun, "dry-run", false, "Print rendered Containerfile for --recipe without building")
		fs.Var(&buildArgs, "build-arg", "Build-time variable KEY=VALUE (repeatable)")

		reordered := reorderFlags(rest, map[string]bool{"no-cache": true, "dry-run": true, "h": true, "help": true})
		if err := fs.Parse(reordered); err != nil {
			return err
		}
		baMap := map[string]string{}
		for _, kv := range buildArgs {
			parts := strings.SplitN(kv, "=", 2)
			if len(parts) != 2 {
				return fmt.Errorf("invalid --build-arg %q: expected KEY=VALUE", kv)
			}
			baMap[parts[0]] = parts[1]
		}
		if recipeRef != "" {
			recPath, err := recipe.Resolve(recipe.RecipesDir(cfg.Paths.BaseDir), recipeRef)
			if err != nil {
				return err
			}
			rec, err := recipe.Load(recPath)
			if err != nil {
				return err
			}
			if err := rec.Validate(); err != nil {
				return err
			}
			baseImageRef := resolveRecipeBaseImage(ctx, rt, rec.From, cfg.DefaultImage)
			if tag == "" {
				tag = fmt.Sprintf("aits/%s:latest", rec.Name)
			}
			cf := recipe.RenderContainerfile(rec, baseImageRef, tag)
			if dryRun {
				fmt.Fprint(a.Stdout, cf)
				return nil
			}
			tmpDir, err := os.MkdirTemp("", "aits-recipe-build-*")
			if err != nil {
				return fmt.Errorf("create temp build context: %w", err)
			}
			defer os.RemoveAll(tmpDir)
			cfPath := filepath.Join(tmpDir, "Containerfile")
			if err := os.WriteFile(cfPath, []byte(cf), 0o600); err != nil {
				return fmt.Errorf("write Containerfile: %w", err)
			}
			if err := rt.Build(ctx, runtime.BuildSpec{
				ContextDir: tmpDir,
				Dockerfile: cfPath,
				Tag:        tag,
				BuildArgs:  baMap,
				NoCache:    noCache,
			}); err != nil {
				return err
			}
			manifestPath, err := recipe.ExportHostManifest(rec, baseImageRef, tag, cfg.Paths.BaseDir)
			if err != nil {
				return err
			}
			fmt.Fprintf(a.Stdout, "%s Built %s from recipe %s\n", st.Green("✓"), st.Bold(tag), rec.Name)
			fmt.Fprintf(a.Stdout, "  Tool manifest: %s\n", manifestPath)
			return nil
		}
		ctxDir := "."
		if fs.NArg() > 0 {
			ctxDir = fs.Arg(0)
		}
		return rt.Build(ctx, runtime.BuildSpec{
			ContextDir: ctxDir,
			Dockerfile: dockerfile,
			Tag:        tag,
			BuildArgs:  baMap,
			NoCache:    noCache,
		})

	case "rm", "remove":
		fs := flag.NewFlagSet("image rm", flag.ContinueOnError)
		fs.SetOutput(a.Stderr)
		var force bool
		fs.BoolVar(&force, "force", false, "Force image removal")
		fs.BoolVar(&force, "f", false, "Force image removal")
		reordered := reorderFlags(rest, map[string]bool{"force": true, "f": true, "h": true, "help": true})
		if err := fs.Parse(reordered); err != nil {
			return err
		}
		if fs.NArg() < 1 {
			return errors.New("usage: aits image rm <image> [--force]")
		}
		if err := rt.RemoveImage(ctx, fs.Arg(0), force); err != nil {
			return err
		}
		fmt.Fprintf(a.Stdout, "%s Removed image %s\n", st.Green("✓"), fs.Arg(0))
		return nil

	default:
		return fmt.Errorf("unknown image subcommand %q (expected ls, pull, build, create, recipes, rm)", sub)
	}
}

func (a *App) cmdProfile(st Styler, args []string) error {
	if len(args) == 0 || isHelpArg(args[0]) {
		fmt.Fprintf(a.Stdout, "%s\n  aits profile ls\n  aits profile show <name>\n  aits profile validate <name|path>\n  aits profile init <name> [--source local] [--force]\n", st.Bold("Usage:"))
		return nil
	}
	sub := args[0]
	rest := args[1:]

	cfg, _, err := a.loadConfig()
	if err != nil {
		return err
	}

	switch sub {
	case "ls", "list":
		list, err := profile.List(cfg.Paths.Profiles)
		if err != nil {
			return err
		}
		if len(list) == 0 {
			fmt.Fprintln(a.Stdout, st.Dim("No profiles found. Create one with `aits profile init <name>`."))
			return nil
		}
		th, _, _ := tui.DetectRenderContext(a.Stdout)
		rows := make([][]string, 0, len(list))
		for _, p := range list {
			netStr := p.Network
			if netStr == "" {
				netStr = "-"
			}
			rows = append(rows, []string{
				th.Primary(p.Source + "/" + p.Name),
				th.Muted(p.Image),
				th.Muted(netStr),
				th.Muted(p.Description),
			})
		}
		tui.RenderTable(a.Stdout, []tui.Column{
			{Header: "PROFILE", Priority: tui.P0, MinWidth: 10},
			{Header: "IMAGE", Priority: tui.P1, MinWidth: 12},
			{Header: "NETWORK", Priority: tui.P2, MinWidth: 7},
			{Header: "DESCRIPTION", Priority: tui.P1, MinWidth: 12},
		}, rows)
		return nil

	case "show":
		if len(rest) < 1 {
			return errors.New("usage: aits profile show <name>")
		}
		return a.showProfile(st, rest[0])

	case "validate":
		if len(rest) < 1 {
			return errors.New("usage: aits profile validate <name|path>")
		}
		p, err := profile.Find(cfg.Paths.Profiles, rest[0])
		if err != nil {
			return err
		}
		fmt.Fprintf(a.Stdout, "%s Profile %s is valid and secret-free (%s)\n", st.Green("✓"), st.Bold(p.Source+"/"+p.Name), p.FilePath)
		return nil

	case "init":
		fs := flag.NewFlagSet("profile init", flag.ContinueOnError)
		fs.SetOutput(a.Stderr)
		var source string
		var force bool
		fs.StringVar(&source, "source", "local", "Profile source namespace (directory under profiles/)")
		fs.BoolVar(&force, "force", false, "Overwrite existing profile")
		reordered := reorderFlags(rest, map[string]bool{"force": true, "h": true, "help": true})
		if err := fs.Parse(reordered); err != nil {
			return err
		}
		if fs.NArg() < 1 {
			return errors.New("usage: aits profile init <name> [--source local] [--force]")
		}
		createdPath, err := profile.Init(cfg.Paths.Profiles, source, fs.Arg(0), force)
		if err != nil {
			return err
		}
		fmt.Fprintf(a.Stdout, "%s Created profile %s\n", st.Green("✓"), createdPath)
		return nil

	default:
		return fmt.Errorf("unknown profile subcommand %q (expected ls, show, validate, init)", sub)
	}
}

func (a *App) showProfile(st Styler, ref string) error {
	cfg, _, err := a.loadConfig()
	if err != nil {
		return err
	}
	p, err := profile.Find(cfg.Paths.Profiles, ref)
	if err != nil {
		return err
	}
	th, width, _ := tui.DetectRenderContext(a.Stdout)
	fmt.Fprintf(a.Stdout, "%s %s\n", th.Accent("Profile:"), th.Primary(p.Source+"/"+p.Name))
	fmt.Fprintln(a.Stdout, tui.Rule(width, th))

	const keyW = 12
	kv := func(k, v string) {
		fmt.Fprintln(a.Stdout, tui.KVLine(k, v, keyW, width, th))
	}
	kv("File", p.FilePath)
	if p.Description != "" {
		kv("Description", p.Description)
	}
	if p.Image != "" {
		kv("Image", p.Image)
	}
	if p.Network != "" {
		kv("Network", p.Network)
	}
	if p.VPNPath != "" {
		kv("VPN Path", p.VPNPath)
	}
	if p.GUI != nil {
		kv("GUI", fmt.Sprintf("%t", *p.GUI))
	}
	if p.Desktop != nil {
		kv("Desktop", fmt.Sprintf("%t", *p.Desktop))
	}
	if p.Shell != "" {
		kv("Shell", p.Shell)
	}
	if p.Log != nil {
		kv("Log", fmt.Sprintf("%t (%s)", *p.Log, p.LogMethod))
	}
	if p.Timezone != "" {
		kv("Timezone", p.Timezone)
	}
	if len(p.Env) > 0 {
		keys := make([]string, 0, len(p.Env))
		for k := range p.Env {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for idx, k := range keys {
			label := ""
			if idx == 0 {
				label = "Env"
			}
			kv(label, fmt.Sprintf("%s=%s", k, p.Env[k]))
		}
	}
	if len(p.Mounts) > 0 {
		kv("Mounts", strings.Join(p.Mounts, ", "))
	}
	if len(p.Devices) > 0 {
		kv("Devices", strings.Join(p.Devices, ", "))
	}
	if len(p.Caps) > 0 {
		kv("Caps", strings.Join(p.Caps, ", "))
	}
	return nil
}

func (a *App) cmdConfig(st Styler, args []string) error {
	if len(args) == 0 || isHelpArg(args[0]) {
		fmt.Fprintf(a.Stdout, "%s\n  aits config show\n  aits config init [--force]\n  aits config path\n", st.Bold("Usage:"))
		return nil
	}
	sub := args[0]
	rest := args[1:]

	cfgPath := a.ConfigPath
	if cfgPath == "" {
		var err error
		cfgPath, err = config.ConfigPath()
		if err != nil {
			return err
		}
	}

	switch sub {
	case "path":
		fmt.Fprintln(a.Stdout, cfgPath)
		return nil

	case "init":
		fs := flag.NewFlagSet("config init", flag.ContinueOnError)
		fs.SetOutput(a.Stderr)
		var force bool
		fs.BoolVar(&force, "force", false, "Overwrite existing config.yml")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		_, created, err := config.Init(cfgPath, force)
		if err != nil {
			return err
		}
		if created {
			fmt.Fprintf(a.Stdout, "%s Initialized AITS config at %s\n", st.Green("✓"), cfgPath)
		} else {
			fmt.Fprintf(a.Stdout, "%s Config already exists at %s (use --force to reset)\n", st.Cyan("i"), cfgPath)
		}
		return nil

	case "show":
		cfg, err := config.Load(cfgPath)
		if err != nil {
			return err
		}
		fmt.Fprint(a.Stdout, cfg.MarshalYAML())
		return nil

	default:
		return fmt.Errorf("unknown config subcommand %q (expected show, init, path)", sub)
	}
}

func (a *App) printRootHelp(st Styler) {
	fmt.Fprintf(a.Stdout, `%s — Isolated Containerized Offensive Security Environments

%s
  aits <command> [arguments]

%s
  %s         Idempotent create/start/attach (auto-detects CWD roe.yml/VPN)
  %s       Stop & remove container(s) (optional --wipe, --all)
  %s      Create/start an engagement container and attach shell
  %s       Stop a running engagement container
  %s    Restart an engagement container
  %s       Execute a command inside a running container
  %s     Commit a container to a new image (cleans temp/history)
  %s         Remove a container (optional --wipe-workspace)
  %s         List AITS engagement containers
  %s         Interactive inline container watch (alias: dash)
  %s       Show detailed container or --profile metadata

%s
  %s       Pause all running containers & lock OPSEC Oracle
  %s     Unpause paused containers & unlock OPSEC Oracle
  %s   Bundle/encrypt evidence archive (optional --wipe)
  %s     Generate SOC deconfliction CSV & MD/HTML report
  %s       Encrypted Git-backed team sync (init, push, pull)

%s
  %s      Manage container images (ls, pull, build, create, recipes, rm)
  %s    Manage declarative YAML profiles (ls, show, validate, init)
  %s     Manage global configuration (show, init, path)
  %s    Print version information

%s
  aits up                     # auto-context from ./roe.yml or single .ovpn/.conf
  aits up acme ad             # idempotent create/start/attach
  aits down acme              # stop & remove container, preserve workspace
  aits start acme --image aits/ad:latest --vpn ~/acme.ovpn --log
  aits start web-lab --profile web --gui --cwd
  aits info acme
  aits exec acme -- aih ls creds
  aits rm acme --wipe-workspace
`,
		st.BoldCyan("AITS Core"),
		st.Bold("Usage:"),
		st.Bold("Container Lifecycle:"),
		st.Cyan("up"),
		st.Cyan("down"),
		st.Cyan("start"),
		st.Cyan("stop"),
		st.Cyan("restart"),
		st.Cyan("exec"),
		st.Cyan("commit"),
		st.Cyan("rm"),
		st.Cyan("ls"),
		st.Cyan("ui"),
		st.Cyan("info"),
		st.Bold("Operator Workflows:"),
		st.Cyan("halt"),
		st.Cyan("resume"),
		st.Cyan("closeout"),
		st.Cyan("report"),
		st.Cyan("sync"),
		st.Bold("Management:"),
		st.Cyan("image"),
		st.Cyan("profile"),
		st.Cyan("config"),
		st.Cyan("version"),
		st.Bold("Examples:"),
	)
}

// --- Helpers ---

type stringSliceFlag []string

func (s *stringSliceFlag) String() string { return strings.Join(*s, ",") }
func (s *stringSliceFlag) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func splitCommaList(vals []string) []string {
	var out []string
	for _, raw := range vals {
		for _, part := range strings.Split(raw, ",") {
			if p := strings.TrimSpace(part); p != "" {
				out = append(out, p)
			}
		}
	}
	return out
}

func filterAndDedupeImages(raw []runtime.ImageInfo, all bool) []runtime.ImageInfo {
	seen := make(map[string]bool, len(raw))
	out := make([]runtime.ImageInfo, 0, len(raw))
	for _, img := range raw {
		repo := strings.ToLower(strings.TrimSpace(img.Repository))
		if !all && !isAITSImageRepo(repo) {
			continue
		}
		key := repo + ":" + strings.ToLower(strings.TrimSpace(img.Tag))
		if repo == "" || repo == "<none>" {
			key = img.ID + "|" + key
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, img)
	}
	return out
}

func isAITSImageRepo(lowerRepo string) bool {
	if strings.HasPrefix(lowerRepo, "aits/") || strings.HasPrefix(lowerRepo, "localhost/aits/") {
		return true
	}
	return strings.HasPrefix(lowerRepo, strings.ToLower(container.DefaultGHCRPrefix))
}

func resolveRecipeBaseImage(ctx context.Context, rt runtime.Runtime, from, defaultImage string) string {
	resolved := container.ResolveImageAlias(from, defaultImage)
	if container.IsImageAlias(from) && rt != nil {
		if imgs, err := rt.Images(ctx, ""); err == nil {
			base := strings.ToLower(strings.TrimSpace(from))
			wantTag := "latest"
			if idx := strings.IndexByte(base, ':'); idx > 0 {
				wantTag = base[idx+1:]
				if wantTag == "" {
					wantTag = "latest"
				}
				base = base[:idx]
			}
			wantLocal := "localhost/aits/" + base
			wantShort := "aits/" + base
			wantRemoteRef := container.RemoteImageRef(wantShort + ":" + wantTag)
			wantRemoteRepo := strings.TrimSuffix(wantRemoteRef, ":"+wantTag)
			for _, candidateRepo := range []string{wantLocal, wantShort, wantRemoteRepo} {
				for _, img := range imgs {
					tag := img.Tag
					if tag == "" || tag == "<none>" {
						tag = "latest"
					}
					if strings.EqualFold(img.Repository, candidateRepo) && tag == wantTag {
						return img.Repository + ":" + tag
					}
				}
			}
		}
	}
	return resolved
}

func isHelpArg(s string) bool {
	return s == "-h" || s == "--help" || s == "help"
}

func isContainerNameConflict(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "already in use") ||
		strings.Contains(msg, "already exists") ||
		strings.Contains(msg, "name is in use") ||
		strings.Contains(msg, "conflict") ||
		strings.Contains(msg, "cannot use --rm on existing container")
}

// reorderFlags moves flags before positional arguments so operators can write
// either `aits start --gui acme` or `aits start acme --gui`. Stops at `--`.
func reorderFlags(args []string, boolFlags map[string]bool) []string {
	var flags, positionals, afterDash []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			afterDash = args[i:]
			break
		}
		if strings.HasPrefix(arg, "-") && arg != "-" {
			flags = append(flags, arg)
			if strings.Contains(arg, "=") {
				continue
			}
			name := strings.TrimLeft(arg, "-")
			if !boolFlags[name] && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
		} else {
			positionals = append(positionals, arg)
		}
	}
	out := make([]string, 0, len(args))
	out = append(out, flags...)
	out = append(out, positionals...)
	out = append(out, afterDash...)
	return out
}
