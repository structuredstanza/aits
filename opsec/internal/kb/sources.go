package kb

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/aits/opsec/internal/yamlutil"
)

var atomicArgRe = regexp.MustCompile(`#\{([a-zA-Z0-9_.-]+)\}`)

func mapPlatformTelemetry(platforms []string) []string {
	var tel []string
	for _, p := range platforms {
		pl := strings.ToLower(strings.TrimSpace(p))
		switch {
		case strings.Contains(pl, "windows"):
			tel = append(tel, TelemetryWindowsSysmon)
		case strings.Contains(pl, "linux"):
			tel = append(tel, TelemetryLinuxAuditd)
		case strings.Contains(pl, "macos"):
			tel = append(tel, TelemetryMacOSES)
		}
	}
	return dedupeStrings(tel)
}

func extractFirstCommandToken(cmd string) string {
	for _, line := range strings.Split(strings.ReplaceAll(cmd, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "REM ") {
			continue
		}
		_, lowerTokens, basenames, _ := tokenizeCommand(line)
		for i, b := range basenames {
			if b == "" || strings.HasPrefix(b, "-") || strings.HasPrefix(b, "$") || strings.ContainsAny(b, "=<>|;") {
				continue
			}
			// Skip common shell wrappers to get the actual binary if possible.
			if (b == "sudo" || b == "env" || b == "cmd.exe" || b == "cmd") && i+1 < len(basenames) {
				continue
			}
			if len(b) >= 2 && len(b) <= 64 {
				return b
			}
		}
		for _, tok := range lowerTokens {
			if tok != "" && !strings.HasPrefix(tok, "-") && len(tok) <= 64 {
				return tok
			}
		}
		break
	}
	return ""
}

// parseAtomicRedTeamYAML parses Atomic Red Team atomics/T*/T*.yaml files.
func parseAtomicRedTeamYAML(data []byte, source string) ([]Rule, error) {
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")

	var techniqueID, displayName string
	type atomicTest struct {
		name      string
		guid      string
		platforms []string
		defaults  map[string]string
		command   string
	}
	var tests []atomicTest
	var cur *atomicTest

	inTests := false
	subSection := "" // "supported_platforms", "input_arguments", "executor"
	curArgName := ""

	flush := func() {
		if cur != nil && cur.name != "" && strings.TrimSpace(cur.command) != "" {
			tests = append(tests, *cur)
		}
		cur = nil
		subSection = ""
		curArgName = ""
	}

	for i := 0; i < len(lines); i++ {
		raw := lines[i]
		cleaned := yamlutil.StripYAMLComment(raw)
		trimmed := strings.TrimSpace(cleaned)
		if trimmed == "" || trimmed == "---" || trimmed == "..." {
			continue
		}
		indent := yamlutil.CountLeadingSpaces(cleaned)

		if indent == 0 && !strings.HasPrefix(trimmed, "- ") {
			if k, v, ok := yamlutil.SplitYAMLKV(trimmed); ok {
				kLower := strings.ToLower(k)
				if ind, isBlock := isYAMLBlockScalar(v); isBlock {
					blockVal, nextIdx := readYAMLBlockScalar(lines, i+1, indent, ind)
					i = nextIdx
					v = blockVal
				}
				switch kLower {
				case "attack_technique":
					techniqueID = strings.ToUpper(yamlutil.UnquoteYAML(v))
				case "display_name":
					displayName = yamlutil.UnquoteYAML(v)
				case "atomic_tests":
					inTests = true
				default:
					if inTests {
						flush()
						inTests = false
					}
				}
			}
			continue
		}

		if !inTests {
			continue
		}

		if subSection == "supported_platforms" && strings.HasPrefix(trimmed, "- ") && !strings.Contains(trimmed, ":") {
			p := yamlutil.UnquoteYAML(strings.TrimSpace(strings.TrimPrefix(trimmed, "- ")))
			if p != "" {
				cur.platforms = append(cur.platforms, p)
			}
			continue
		}

		if indent <= 2 && strings.HasPrefix(trimmed, "- ") {
			flush()
			cur = &atomicTest{defaults: make(map[string]string)}
			rest := strings.TrimSpace(strings.TrimPrefix(trimmed, "- "))
			if k, v, ok := yamlutil.SplitYAMLKV(rest); ok && strings.EqualFold(k, "name") {
				cur.name = yamlutil.UnquoteYAML(v)
			}
			continue
		}
		if cur == nil {
			continue
		}

		if k, v, ok := yamlutil.SplitYAMLKV(trimmed); ok {
			kLower := strings.ToLower(k)
			if ind, isBlock := isYAMLBlockScalar(v); isBlock {
				blockVal, nextIdx := readYAMLBlockScalar(lines, i+1, indent, ind)
				i = nextIdx
				v = blockVal
			}
			if indent <= 2 {
				subSection = ""
				curArgName = ""
				switch kLower {
				case "name":
					cur.name = yamlutil.UnquoteYAML(v)
				case "auto_generated_guid":
					cur.guid = strings.ToLower(yamlutil.UnquoteYAML(v))
				case "supported_platforms":
					subSection = "supported_platforms"
					if strings.HasPrefix(v, "[") && strings.HasSuffix(v, "]") {
						if items, err := yamlutil.ParseInlineList(v); err == nil {
							cur.platforms = append(cur.platforms, items...)
						}
					}
				case "input_arguments":
					subSection = "input_arguments"
				case "executor":
					subSection = "executor"
				}
				continue
			}

			switch subSection {
			case "input_arguments":
				if indent == 4 && v == "" {
					curArgName = k
				} else if kLower == "default" && curArgName != "" {
					cur.defaults[curArgName] = yamlutil.UnquoteYAML(v)
				}
			case "executor":
				if kLower == "command" {
					cur.command = yamlutil.UnquoteYAML(v)
				}
			}
		}
	}
	flush()

	if techniqueID == "" || len(tests) == 0 {
		return nil, nil
	}

	var rules []Rule
	for idx, t := range tests {
		cmd := atomicArgRe.ReplaceAllStringFunc(t.command, func(match string) string {
			sub := atomicArgRe.FindStringSubmatch(match)
			if len(sub) == 2 {
				if def, ok := t.defaults[sub[1]]; ok && def != "" {
					return def
				}
			}
			return ""
		})
		cmd = strings.TrimSpace(cmd)
		if cmd == "" {
			continue
		}

		tool := extractFirstCommandToken(cmd)
		var patterns []string
		for _, line := range strings.Split(cmd, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if len(line) > 120 {
				line = line[:120]
			}
			patterns = append(patterns, line)
			break
		}
		if tool == "" && len(patterns) == 0 {
			continue
		}

		// Fix 2: Atomic Red Team precision — skip mundane bare/benign invocations
		// (e.g., `date`, `date -u`, `env`, `id`, `whoami`, `ps aux`, `ls -la`, `ping -c 1`)
		// so ubiquitous discovery commands do not fire at noise 75.
		if isUbiquitousBenignTool(tool) {
			if len(patterns) == 0 || !isDistinctiveOffensiveAtomicCmd(tool, patterns[0]) {
				continue
			}
		}

		id := t.guid
		if id == "" {
			id = fmt.Sprintf("%s-%d", strings.ToLower(techniqueID), idx+1)
		}
		id = "atomic-" + id

		name := t.name
		if displayName != "" {
			name = fmt.Sprintf("%s (%s)", t.name, displayName)
		}

		rule := Rule{
			ID:         id,
			Name:       name,
			Tool:       tool,
			Severity:   "high",
			NoiseScore: 75,
			Patterns:   dedupeStrings(patterns),
			MitreIDs:   []string{techniqueID},
			Detections: []string{fmt.Sprintf("Atomic Red Team %s: %s", techniqueID, t.name)},
			Tags:       []string{"atomic-red-team", strings.ToLower(techniqueID)},
			Telemetry:  mapPlatformTelemetry(t.platforms),
			Source:     source,
		}
		if sanitized, ok := sanitizeExternalRule(rule); ok {
			rules = append(rules, sanitized)
		}
	}
	return rules, nil
}

// isDistinctiveOffensiveAtomicCmd checks whether an Atomic Red Team command using a
// ubiquitous utility carries genuinely offensive/sensitive flags, subcommands, or targets.
func isDistinctiveOffensiveAtomicCmd(tool, line string) bool {
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return false
	}
	lower := strings.ToLower(strings.TrimSpace(line))
	// Reject well-known benign single-utility invocations.
	benignExact := map[string]bool{
		"date": true, "date -u": true, "env": true, "printenv": true, "set": true,
		"id": true, "id -a": true, "whoami": true, "pwd": true, "hostname": true,
		"uname": true, "uname -a": true, "uname -r": true, "uname -s": true,
		"ps": true, "ps aux": true, "ps -ef": true, "ps -aux": true, "ps ax": true,
		"ls": true, "ls -la": true, "ls -l": true, "ls -a": true, "ls -al": true, "ls -lh": true,
		"df": true, "df -h": true, "uptime": true, "w": true, "who": true, "last": true,
		"ifconfig": true, "ifconfig -a": true, "ip a": true, "ip addr": true, "ip route": true, "ip r": true,
		"netstat -an": true, "netstat -rn": true, "netstat -tulnp": true, "ss -tulnp": true, "arp -a": true,
		"ipconfig": true, "ipconfig /all": true, "systeminfo": true, "tasklist": true, "route print": true,
	}
	if benignExact[lower] {
		return false
	}
	// Require at least one high-signal offensive/sensitive indicator in the command.
	offensiveHints := []string{
		"/etc/shadow", "/etc/passwd", "/etc/sudoers", "/etc/crontab", "/etc/ld.so.preload",
		"authorized_keys", "id_rsa", ".bash_history", ".zsh_history", "/proc/",
		"lsass", "ntds.dit", "sam", "security", "system", "hkcu\\", "hklm\\",
		"sekurlsa", "dcsync", "mimikatz", "procdump", "rubeus", "sharphound", "bloodhound", "lazagne",
		"-accepteula", "shadowcopy", "vssadmin", "wbadmin", "bcdedit", "wevtutil", "ntdsutil",
		"-enc", "-encodedcommand", "downloadstring", "downloadfile", "invoke-expression", "iex ", "iex(", "frombase64string",
		"chmod +s", "chmod 4755", "chmod u+s", "chattr ", "shred ", "history -c",
		"/dev/tcp/", "/dev/udp/", "| sh", "| bash", "|/bin/sh", "|/bin/bash",
		"base64 -d", "base64 --decode", "-exec ", "--checkpoint-action", "os.system", "pty.spawn", "socket.socket",
		"crontab -", "/var/log/", "iptables ", "ufw ", "useradd ", "adduser ", "usermod ",
		"net user", "net localgroup", "net group", "net share",
		"reg save", "reg add", "reg export", "reg delete",
		"sc create", "sc config", "sc delete", "schtasks /create", "schtasks /run",
		"wmic ", "mshta", "rundll32", "regsvr32", "certutil", "bitsadmin", "msiexec", "cmstp",
		"nc -e", "ncat ", "socat ", "chisel", "ligolo", "impacket", "secretsdump", "psexec", "smbexec", "wmiexec",
		"nmap -s", "nmap -a", "--script", "masscan", "rustscan", "hydra", "sqlmap", "kerbrute", "responder", "mitm6",
		"reverse", "shell", "payload", "exploit", "bypass", "disable", "tamper", "evade", "inject", "dump", "crack",
		"http://", "https://", "ftp://", "smb://", "ldap://", "ldaps://",
	}
	for _, hint := range offensiveHints {
		if strings.Contains(lower, hint) {
			// Guard against benign `curl -sI http://...` or `dig` or `ping -c 1`
			stem := normalizeToolStem(tool)
			if (stem == "curl" || stem == "wget") && (hint == "http://" || hint == "https://") {
				// Only consider curl/wget offensive if piping to shell, posting data, or downloading executables/scripts
				if !(strings.Contains(lower, "|") || strings.Contains(lower, ".sh") || strings.Contains(lower, ".ps1") ||
					strings.Contains(lower, ".exe") || strings.Contains(lower, ".elf") || strings.Contains(lower, "-o ") ||
					strings.Contains(lower, "--upload-file") || strings.Contains(lower, "-d ") || strings.Contains(lower, "--data")) {
					continue
				}
			}
			return true
		}
	}
	return false
}

// parseLOLBASYAML parses LOLBAS yml/**/*.yml files.
func parseLOLBASYAML(data []byte, source string) ([]Rule, error) {
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")

	var (
		name        string
		description string
		commands    []string
		mitreIDs    []string
		categories  []string
	)
	section := ""
	inCommands := false

	for i := 0; i < len(lines); i++ {
		raw := lines[i]
		cleaned := yamlutil.StripYAMLComment(raw)
		trimmed := strings.TrimSpace(cleaned)
		if trimmed == "" || trimmed == "---" || trimmed == "..." {
			continue
		}
		indent := yamlutil.CountLeadingSpaces(cleaned)

		if indent == 0 && !strings.HasPrefix(trimmed, "- ") {
			inCommands = false
			if k, v, ok := yamlutil.SplitYAMLKV(trimmed); ok {
				kLower := strings.ToLower(k)
				section = kLower
				if ind, isBlock := isYAMLBlockScalar(v); isBlock {
					blockVal, nextIdx := readYAMLBlockScalar(lines, i+1, indent, ind)
					i = nextIdx
					v = blockVal
				}
				switch kLower {
				case "name":
					name = yamlutil.UnquoteYAML(v)
				case "description":
					description = yamlutil.UnquoteYAML(v)
				case "commands":
					inCommands = true
				}
			}
			continue
		}

		if inCommands || section == "commands" {
			rest := trimmed
			if strings.HasPrefix(rest, "- ") {
				rest = strings.TrimSpace(strings.TrimPrefix(rest, "- "))
			}
			if k, v, ok := yamlutil.SplitYAMLKV(rest); ok {
				if ind, isBlock := isYAMLBlockScalar(v); isBlock {
					blockVal, nextIdx := readYAMLBlockScalar(lines, i+1, indent, ind)
					i = nextIdx
					v = blockVal
				}
				switch strings.ToLower(k) {
				case "command":
					if c := yamlutil.UnquoteYAML(v); c != "" {
						commands = append(commands, c)
					}
				case "mitreid":
					if m := strings.ToUpper(yamlutil.UnquoteYAML(v)); m != "" {
						mitreIDs = append(mitreIDs, m)
					}
				case "category":
					if cat := strings.ToLower(yamlutil.UnquoteYAML(v)); cat != "" {
						categories = append(categories, cat)
					}
				}
			}
		}
	}

	if name == "" {
		return nil, nil
	}
	tool := strings.ToLower(strings.TrimSpace(name))
	var patterns []string
	if isUbiquitousBenignTool(tool) {
		// For ubiquitous tools present in LOLBAS (e.g., tar.exe, ssh.exe, scp.exe, bash.exe, cmd.exe),
		// NEVER match on bare tool name or mundane 2-char flags — require concrete abuse flags.
		for _, c := range commands {
			for _, tok := range strings.Fields(c) {
				if (strings.HasPrefix(tok, "--") || strings.HasPrefix(tok, "-") || strings.HasPrefix(tok, "/")) && len(tok) >= 4 && len(tok) <= 48 {
					if !isTrivialScopedArg(tok) && !strings.ContainsAny(tok, "{}<>") {
						patterns = append(patterns, tok)
					}
				}
			}
		}
		if len(patterns) == 0 {
			return nil, nil
		}
	}
	// For specialized Windows LOLBins (mshta.exe, wmic.exe, msiexec.exe, vssadmin.exe, certutil.exe,
	// rundll32.exe, addinutil.exe, etc.), leave Patterns nil so tool-match + `.exe` stem normalization
	// catches both `mshta.exe ...` and bare `mshta ...`.

	det := fmt.Sprintf("LOLBAS Living-Off-the-Land Binary: %s", name)
	if description != "" {
		desc := strings.TrimSpace(description)
		if len(desc) > 200 {
			desc = desc[:197] + "..."
		}
		det = fmt.Sprintf("%s — %s", det, desc)
	}

	tags := []string{"lolbas"}
	tags = append(tags, dedupeStrings(categories)...)

	rule := Rule{
		ID:         "lolbas-" + slugify(name),
		Name:       "LOLBAS: " + name,
		Tool:       tool,
		Severity:   "medium",
		NoiseScore: 60,
		Patterns:   dedupeStrings(patterns),
		MitreIDs:   dedupeStrings(mitreIDs),
		Detections: []string{det},
		Tags:       tags,
		Telemetry:  []string{TelemetryWindowsSysmon},
		Source:     source,
	}
	sanitized, ok := sanitizeExternalRule(rule)
	if !ok {
		return nil, nil
	}
	return []Rule{sanitized}, nil
}

// gtfobinsAbuseSnippets lists high-signal GTFOBins abuse substrings/flags that distinguish
// actual privilege escalation, shell escape, or reverse-shell abuse from routine utility use.
var gtfobinsAbuseSnippets = []string{
	"--checkpoint-action",
	"--to-command",
	"--rsh-command",
	"--xform",
	"-execdir",
	"-exec",
	"-ttar",
	"os.system",
	"os.execl",
	"os.execv",
	"os.setuid",
	"pty.spawn",
	"socket.socket",
	"cdll.loadlibrary",
	"subprocess.call",
	"subprocess.popen",
	"urlretrieve",
	"urllib.request",
	"begin {system",
	"system(\"/bin/",
	"!/bin/sh",
	":/bin/sh",
	":!sh",
	":!bash",
	":py ",
	":lua ",
	"exec:/bin/",
	"tcp-connect:",
	"tcp-listen:",
	"/bin/sh",
	"/bin/bash",
	"/dev/tcp/",
	"chroot ",
	"--privileged",
	"dump value",
	"ld_preload",
	"io.popen",
	"os.execute",
	"open3.popen",
	"fsockopen",
	"runtime.getruntime",
	"-e /bin/sh",
	"-e /bin/bash",
	"--interactive",
	"--script=",
	"--eval",
}

// parseGTFOBinsYAML parses GTFOBins _gtfobins/* extensionless files.
// Fix 2: NEVER emits bare `Patterns: []string{tool}` at noise_score = 50.
// Extracts actual discriminating abuse flags/snippets from `code:` blocks; skips
// bare-utility entries (e.g., cat, jq, sort, wc, cut, uniq, diff, tee, date) that have none.
func parseGTFOBinsYAML(data []byte, binName, source string) ([]Rule, error) {
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	var functions []string
	var codeBlocks []string
	inFunctions := false

	for i := 0; i < len(lines); i++ {
		raw := lines[i]
		cleaned := yamlutil.StripYAMLComment(raw)
		trimmed := strings.TrimSpace(cleaned)
		if trimmed == "" || trimmed == "---" || trimmed == "..." {
			continue
		}
		indent := yamlutil.CountLeadingSpaces(cleaned)
		if indent == 0 && !strings.HasPrefix(trimmed, "- ") {
			if k, _, ok := yamlutil.SplitYAMLKV(trimmed); ok {
				inFunctions = strings.ToLower(k) == "functions"
			}
			continue
		}
		if !inFunctions {
			continue
		}
		if indent == 2 && !strings.HasPrefix(trimmed, "-") {
			if k, _, ok := yamlutil.SplitYAMLKV(trimmed); ok {
				functions = append(functions, strings.ToLower(k))
			}
			continue
		}
		// Extract `code:` block scalars inside functions.
		rest := trimmed
		if strings.HasPrefix(rest, "- ") {
			rest = strings.TrimSpace(strings.TrimPrefix(rest, "- "))
		}
		if k, v, ok := yamlutil.SplitYAMLKV(rest); ok && strings.EqualFold(k, "code") {
			if ind, isBlock := isYAMLBlockScalar(v); isBlock {
				blockVal, nextIdx := readYAMLBlockScalar(lines, i+1, indent, ind)
				i = nextIdx
				v = blockVal
			}
			if v = strings.TrimSpace(yamlutil.UnquoteYAML(v)); v != "" {
				codeBlocks = append(codeBlocks, v)
			}
		}
	}

	if binName == "" || len(functions) == 0 {
		return nil, nil
	}

	tool := strings.ToLower(strings.TrimSpace(binName))
	patterns := extractGTFOBinsAbusePatterns(codeBlocks)
	if len(patterns) == 0 {
		// Skip bare-name-only GTFOBins utilities (cat, jq, sort, wc, cut, uniq, diff, tee, date, etc.).
		return nil, nil
	}

	tags := append([]string{"gtfobins"}, dedupeStrings(functions)...)

	rule := Rule{
		ID:         "gtfobins-" + slugify(tool),
		Name:       "GTFOBins: " + binName,
		Tool:       tool,
		Severity:   "medium",
		NoiseScore: 55,
		Patterns:   dedupeStrings(patterns),
		Detections: []string{fmt.Sprintf("GTFOBins Unix binary abuse (%s): functions [%s]", binName, strings.Join(dedupeStrings(functions), ", "))},
		Tags:       tags,
		Telemetry:  []string{TelemetryLinuxAuditd},
		Source:     source,
	}
	sanitized, ok := sanitizeExternalRule(rule)
	if !ok {
		return nil, nil
	}
	return []Rule{sanitized}, nil
}

func extractGTFOBinsAbusePatterns(codeBlocks []string) []string {
	var patterns []string
	for _, block := range codeBlocks {
		lower := strings.ToLower(block)
		for _, snip := range gtfobinsAbuseSnippets {
			if strings.Contains(lower, snip) {
				patterns = append(patterns, snip)
			}
		}
		// Also extract distinct long abuse flags (e.g., --checkpoint-action=..., --rsh-command=..., --upload-file)
		// and special short flags like -TT.
		for _, tok := range strings.Fields(block) {
			tok = strings.Trim(tok, `"'();,`)
			if tok == "-TT" {
				patterns = append(patterns, tok)
				continue
			}
			if strings.HasPrefix(tok, "--") && len(tok) >= 6 && len(tok) <= 40 {
				flagName := tok
				if eq := strings.IndexByte(flagName, '='); eq > 0 {
					flagName = flagName[:eq]
				}
				if !isTrivialScopedArg(flagName) && isGTFOBinsAbuseFlag(flagName) {
					patterns = append(patterns, flagName)
				}
			}
		}
	}
	return dedupeStrings(patterns)
}

func isGTFOBinsAbuseFlag(flag string) bool {
	fl := strings.ToLower(flag)
	abuseSubstrings := []string{
		"exec", "command", "shell", "eval", "script", "checkpoint", "rsh",
		"xform", "upload", "post-file", "data-binary", "privileged", "interactive",
		"preload", "plugin", "module", "hook", "filter", "to-command", "use-compress-program",
	}
	for _, sub := range abuseSubstrings {
		if strings.Contains(fl, sub) {
			return true
		}
	}
	return false
}

// parseWADComsMarkdown parses WADComs _wadcoms/*.md YAML frontmatter.
func parseWADComsMarkdown(data []byte, baseName, source string) ([]Rule, error) {
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	if !strings.HasPrefix(strings.TrimSpace(text), "---") {
		return nil, nil
	}
	parts := strings.SplitN(text, "---", 3)
	if len(parts) < 3 {
		return nil, nil
	}
	lines := strings.Split(parts[1], "\n")

	var (
		command     string
		description string
		oses        []string
		attackTypes []string
		services    []string
	)
	section := ""

	for i := 0; i < len(lines); i++ {
		raw := lines[i]
		cleaned := yamlutil.StripYAMLComment(raw)
		trimmed := strings.TrimSpace(cleaned)
		if trimmed == "" {
			continue
		}
		indent := yamlutil.CountLeadingSpaces(cleaned)

		if indent == 0 && !strings.HasPrefix(trimmed, "- ") {
			if k, v, ok := yamlutil.SplitYAMLKV(trimmed); ok {
				kLower := strings.ToLower(k)
				section = kLower
				if ind, isBlock := isYAMLBlockScalar(v); isBlock {
					blockVal, nextIdx := readYAMLBlockScalar(lines, i+1, indent, ind)
					i = nextIdx
					v = blockVal
				}
				switch kLower {
				case "command":
					command = yamlutil.UnquoteYAML(v)
				case "description":
					description = yamlutil.UnquoteYAML(v)
				}
			}
			continue
		}

		if strings.HasPrefix(trimmed, "- ") {
			val := yamlutil.UnquoteYAML(strings.TrimSpace(strings.TrimPrefix(trimmed, "- ")))
			if val == "" {
				continue
			}
			switch section {
			case "os":
				oses = append(oses, val)
			case "attack_types":
				attackTypes = append(attackTypes, strings.ToLower(val))
			case "services":
				services = append(services, strings.ToLower(val))
			}
		}
	}

	if strings.TrimSpace(command) == "" {
		return nil, nil
	}

	tool := extractFirstCommandToken(command)
	var patterns []string
	if tool == "" {
		return nil, nil
	}
	if isUbiquitousBenignTool(tool) {
		// For ubiquitous tools in WADComs (e.g., cat, nmap, python3, reg.exe, export),
		// never match bare tool name or trivial 2-char flags — require concrete offensive args.
		for _, tok := range strings.Fields(command) {
			if len(tok) >= 5 && !isTrivialScopedArg(tok) && !strings.ContainsAny(tok, "<>{}") {
				if strings.HasPrefix(tok, "--") || strings.Contains(strings.ToLower(tok), "script") ||
					strings.Contains(strings.ToLower(tok), "impacket") || strings.Contains(strings.ToLower(tok), "bloodhound") ||
					strings.Contains(strings.ToLower(tok), "certipy") || strings.Contains(strings.ToLower(tok), "secretsdump") ||
					strings.Contains(strings.ToLower(tok), "hklm\\") {
					patterns = append(patterns, tok)
				}
			}
		}
		if len(patterns) == 0 {
			return nil, nil
		}
	}
	// For dedicated offensive tools in WADComs (bloodhound.py, rubeus.exe, sharphound.exe,
	// responder, mitm6, kerbrute, evil-winrm, lsassy, winpeas.exe, etc.), leave Patterns nil
	// so tool-match (with .exe/.py stem normalization) triggers cleanly.

	title := strings.TrimSuffix(baseName, filepath.Ext(baseName))
	det := fmt.Sprintf("WADComs: %s", title)
	if description != "" {
		desc := strings.TrimSpace(description)
		if len(desc) > 200 {
			desc = desc[:197] + "..."
		}
		det = fmt.Sprintf("%s — %s", det, desc)
	}

	tags := []string{"wadcoms"}
	tags = append(tags, dedupeStrings(attackTypes)...)
	tags = append(tags, dedupeStrings(services)...)

	rule := Rule{
		ID:         "wadcoms-" + slugify(title),
		Name:       "WADComs: " + title,
		Tool:       tool,
		Severity:   "high",
		NoiseScore: 70,
		Patterns:   dedupeStrings(patterns),
		Detections: []string{det},
		Tags:       tags,
		Telemetry:  mapPlatformTelemetry(oses),
		Source:     source,
	}
	sanitized, ok := sanitizeExternalRule(rule)
	if !ok {
		return nil, nil
	}
	return []Rule{sanitized}, nil
}

// parseHijackLibsYAML parses HijackLibs yml/**/*.yml files.
func parseHijackLibsYAML(data []byte, source string) ([]Rule, error) {
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")

	var (
		name       string
		vendor     string
		vulnExes   []string
	)
	section := ""

	for _, raw := range lines {
		cleaned := yamlutil.StripYAMLComment(raw)
		trimmed := strings.TrimSpace(cleaned)
		if trimmed == "" || trimmed == "---" || trimmed == "..." {
			continue
		}
		indent := yamlutil.CountLeadingSpaces(cleaned)

		if indent == 0 && !strings.HasPrefix(trimmed, "- ") {
			if k, v, ok := yamlutil.SplitYAMLKV(trimmed); ok {
				kLower := strings.ToLower(k)
				section = kLower
				switch kLower {
				case "name":
					name = yamlutil.UnquoteYAML(v)
				case "vendor":
					vendor = yamlutil.UnquoteYAML(v)
				}
			}
			continue
		}

		if section == "vulnerableexecutables" {
			rest := trimmed
			if strings.HasPrefix(rest, "- ") {
				rest = strings.TrimSpace(strings.TrimPrefix(rest, "- "))
			}
			if k, v, ok := yamlutil.SplitYAMLKV(rest); ok && strings.EqualFold(k, "path") {
				p := yamlutil.UnquoteYAML(v)
				if idx := strings.LastIndexAny(p, `/\`); idx >= 0 {
					p = p[idx+1:]
				}
				if p != "" {
					vulnExes = append(vulnExes, p)
				}
			}
		}
	}

	if name == "" {
		return nil, nil
	}

	dll := strings.ToLower(strings.TrimSpace(name))
	det := fmt.Sprintf("HijackLibs DLL Hijacking: %s", name)
	if vendor != "" {
		det = fmt.Sprintf("%s (Vendor: %s)", det, vendor)
	}
	if len(vulnExes) > 0 {
		exes := dedupeStrings(vulnExes)
		if len(exes) > 3 {
			exes = exes[:3]
		}
		det = fmt.Sprintf("%s [Vulnerable: %s]", det, strings.Join(exes, ", "))
	}

	return []Rule{{
		ID:         "hijacklibs-" + slugify(dll),
		Name:       "HijackLibs: " + name,
		Tool:       dll,
		Severity:   "medium",
		NoiseScore: 60,
		Patterns:   []string{dll},
		MitreIDs:   []string{"T1574.001"},
		Detections: []string{det},
		Tags:       []string{"hijacklibs", "dll-sideloading"},
		Telemetry:  []string{TelemetryWindowsSysmon},
		Source:     source,
	}}, nil
}
