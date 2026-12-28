package kb

import (
	"regexp"
	"strings"
)

// ubiquitousBenignTools lists standard Unix/Windows CLI utilities and quiet recon binaries
// that must NEVER trigger an external KB rule on their bare binary name alone (without a
// genuinely offensive/discriminating command-line argument or flag).
var ubiquitousBenignTools = map[string]bool{
	"ls": true, "dir": true, "cd": true, "pwd": true,
	"cat": true, "tac": true, "head": true, "tail": true, "less": true, "more": true, "nl": true, "rev": true,
	"grep": true, "egrep": true, "fgrep": true, "rg": true, "ag": true, "findstr": true,
	"awk": true, "gawk": true, "mawk": true, "nawk": true, "sed": true, "tr": true, "cut": true,
	"sort": true, "uniq": true, "diff": true, "comm": true, "cmp": true, "wc": true, "jq": true, "yq": true,
	"find": true, "fd": true, "locate": true, "xargs": true, "tee": true, "column": true, "paste": true, "join": true, "split": true, "fold": true, "fmt": true,
	"cp": true, "mv": true, "rm": true, "mkdir": true, "rmdir": true, "touch": true, "ln": true, "stat": true, "file": true, "chmod": true, "chown": true, "chgrp": true,
	"tar": true, "gzip": true, "gunzip": true, "zcat": true, "bzip2": true, "bunzip2": true, "xz": true, "zstd": true, "unzstd": true, "zip": true, "unzip": true, "7z": true, "7za": true, "rar": true, "unrar": true,
	"git": true, "svn": true, "hg": true,
	"vim": true, "vi": true, "nvim": true, "nano": true, "emacs": true, "ed": true, "pico": true,
	"env": true, "printenv": true, "set": true, "export": true, "id": true, "whoami": true, "groups": true, "who": true, "w": true, "last": true,
	"ps": true, "top": true, "htop": true, "pgrep": true, "pkill": true, "kill": true, "killall": true, "lsof": true,
	"date": true, "cal": true, "uptime": true, "uname": true, "hostname": true, "df": true, "du": true, "free": true, "lsblk": true, "mount": true, "umount": true,
	"base64": true, "base32": true, "basenc": true, "xxd": true, "hexdump": true, "od": true, "strings": true,
	"md5sum": true, "sha1sum": true, "sha256sum": true, "sha512sum": true, "cksum": true, "shasum": true,
	"tmux": true, "screen": true, "echo": true, "printf": true, "yes": true, "seq": true, "sleep": true, "true": true, "false": true, "test": true, "expr": true, "bc": true,
	"which": true, "whereis": true, "type": true, "man": true, "help": true, "clear": true, "history": true, "alias": true, "watch": true, "timeout": true, "nice": true, "nohup": true,
	"python": true, "python2": true, "python3": true, "perl": true, "ruby": true, "node": true, "nodejs": true, "php": true, "lua": true, "java": true, "javac": true, "dotnet": true,
	"sh": true, "bash": true, "dash": true, "zsh": true, "ash": true, "ksh": true, "csh": true, "tcsh": true, "fish": true, "busybox": true,
	"cmd": true, "powershell": true, "pwsh": true, "conhost": true,
	"curl": true, "wget": true, "ssh": true, "scp": true, "sftp": true, "rsync": true, "ssh-keygen": true, "openssl": true,
	"ping": true, "ping6": true, "dig": true, "nslookup": true, "host": true, "whois": true, "traceroute": true, "tracepath": true, "mtr": true,
	"ip": true, "ss": true, "netstat": true, "ifconfig": true, "arp": true, "route": true, "ipconfig": true, "nmcli": true,
	"nmap": true,
	"sudo": true, "su": true, "doas": true, "crontab": true, "at": true, "systemctl": true, "service": true, "journalctl": true, "dmesg": true,
	"make": true, "cmake": true, "gcc": true, "g++": true, "cc": true, "clang": true, "ld": true, "as": true, "ar": true,
	"go": true, "cargo": true, "rustc": true, "npm": true, "npx": true, "yarn": true, "pip": true, "pip3": true, "uv": true,
	"docker": true, "podman": true, "kubectl": true, "helm": true, "terraform": true, "ansible": true,
	"sqlite3": true, "mysql": true, "psql": true, "redis-cli": true,
	"reg": true, "sc": true, "net": true, "net1": true, "schtasks": true, "tasklist": true, "taskkill": true, "systeminfo": true, "netsh": true,
	"nc": true, "ncat": true, "netcat": true, "socat": true, "telnet": true, "ftp": true,
}

// noisyGenericPatterns lists substrings that are far too generic to ever serve as an unscoped
// detection pattern (or as the sole pattern of a ubiquitous benign tool).
var noisyGenericPatterns = map[string]bool{
	"/": true, "\\": true, "$": true, ".": true, "*": true, "-": true, "_": true, ":": true, ";": true, "|": true, "&": true,
	"0": true, "1": true, "2": true, "3": true, "4": true, "5": true, "6": true, "7": true, "8": true, "9": true,
	"a": true, "b": true, "c": true, "d": true, "e": true, "f": true, "g": true, "h": true, "i": true, "j": true,
	"k": true, "l": true, "m": true, "n": true, "o": true, "p": true, "q": true, "r": true, "s": true, "t": true,
	"u": true, "v": true, "w": true, "x": true, "y": true, "z": true,
	"ls": true, "cd": true, "cp": true, "mv": true, "rm": true, "ps": true, "id": true, "sh": true, "vi": true, "jq": true, "tr": true, "wc": true,
	".txt": true, ".log": true, ".json": true, ".jsonl": true, ".yml": true, ".yaml": true, ".toml": true, ".xml": true,
	".csv": true, ".md": true, ".sh": true, ".py": true, ".go": true, ".js": true, ".ts": true, ".rb": true, ".pl": true,
	".zip": true, ".tar": true, ".gz": true, ".tgz": true, ".7z": true, ".rar": true, ".bak": true, ".tmp": true, ".out": true,
	".conf": true, ".cfg": true, ".ini": true, ".html": true, ".css": true, ".pdf": true, ".png": true, ".jpg": true, ".pub": true, ".pem": true,
	".exe": true, ".dll": true, ".bat": true, ".cmd": true, ".ps1": true, ".vbs": true, ".php": true, ".jsp": true, ".asp": true, ".aspx": true, ".sql": true,
	"http://": true, "https://": true, "http:": true, "https:": true, "http": true, "https": true,
	"/tmp/": true, "/etc/": true, "/var/": true, "/usr/": true, "/bin/": true, "/dev/": true, "/home/": true, "/root/": true, "/opt/": true, "/proc/": true,
	"c:\\": true, "c:\\windows": true, "c:\\users": true, "c:\\temp": true,
	"admin": true, "users": true, "hosts": true, "notes": true, "report": true, "results": true, "archive": true,
	"local": true, "workspace": true, "status": true, "clone": true, "print": true, "select": true, "false": true, "true": true,
	"linux": true, "windows": true, "macos": true, "error": true, "index": true, "default": true, "config": true,
	"output": true, "input": true, "system": true, "shell": true, "script": true, "process": true, "service": true,
	"command": true, "check": true, "scope": true, "data": true, "file": true, "files": true, "path": true, "name": true, "names": true,
	"test": true, "temp": true, "root": true, "user": true, "group": true, "server": true, "client": true, "host": true,
	"localhost": true, "127.0.0.1": true, "0.0.0.0": true, "10.10.": true, "192.168.": true,
	"start": true, "stop": true, "list": true, "show": true, "info": true, "help": true, "version": true, "debug": true,
	"query": true, "search": true, "read": true, "write": true, "open": true, "close": true, "copy": true, "move": true,
	"delete": true, "create": true, "approve": true, "verify": true, "update": true, "remove": true, "build": true,
	"account": true, "challenge": true, "captcha": true, "finger": true, "deploy": true, "install": true, "apply": true,
	"enable": true, "disable": true, "export": true, "import": true, "format": true, "reset": true, "clean": true,
	"sync": true, "fetch": true, "upload": true, "download": true, "login": true, "logout": true, "connect": true, "disconnect": true,
}

// trivialScopedArgs lists short or mundane arguments that cannot by themselves distinguish
// an offensive invocation of a ubiquitous benign utility from daily operator use.
var trivialScopedArgs = map[string]bool{
	"-a": true, "-b": true, "-c": true, "-d": true, "-e": true, "-f": true, "-g": true, "-h": true, "-i": true, "-j": true,
	"-k": true, "-l": true, "-m": true, "-n": true, "-o": true, "-p": true, "-q": true, "-r": true, "-s": true, "-t": true,
	"-u": true, "-v": true, "-w": true, "-x": true, "-y": true, "-z": true,
	"-la": true, "-lh": true, "-al": true, "-rn": true, "-nr": true, "-rf": true, "-fr": true, "-ef": true, "-aux": true,
	"-si": true, "-sk": true, "-sl": true, "-rr": true, "-n1": true, "-c1": true,
	"aux": true, "czf": true, "xzf": true, "tzf": true, "xvf": true, "cvf": true, "zxf": true, "zcf": true,
	"status": true, "diff": true, "log": true, "branch": true, "checkout": true, "fetch": true, "pull": true, "push": true, "commit": true, "add": true, "clone": true,
	"pid": true, "ppid": true, "comm": true, "args": true, "cmd": true, "command": true, "user": true,
	"print": true, "begin": true, "end": true, "utf-8": true, "ascii": true, "upper": true, "lower": true,
	"--help": true, "--version": true, "--verbose": true, "--quiet": true, "--all": true, "--oneline": true,
	"--color": true, "--no-color": true, "--json": true, "--format": true, "--output": true, "--file": true,
	"--name": true, "--type": true, "--line-number": true, "--recursive": true, "--ignore-case": true,
	"--system": true, "--install": true, "--user": true,
	"-name": true, "-type": true, "-iname": true, "-maxdepth": true, "-mindepth": true,
	"http://": true, "https://": true, "http": true, "https": true,
	"/tmp": true, "/tmp/": true, "/etc": true, "/etc/": true, "/var": true, "/var/": true, "/usr": true, "/usr/": true,
	"/dev/null": true, "2>&1": true, "1>&2": true,
}

func normalizeToolStem(tool string) string {
	t := strings.ToLower(strings.TrimSpace(tool))
	t = strings.TrimSuffix(t, ".exe")
	t = strings.TrimSuffix(t, ".py")
	t = strings.TrimSuffix(t, ".sh")
	return t
}

func isUbiquitousBenignTool(tool string) bool {
	stem := normalizeToolStem(tool)
	if stem == "" {
		return false
	}
	return ubiquitousBenignTools[stem]
}

var inlineExecInterpreters = map[string]bool{
	"sh": true, "bash": true, "dash": true, "zsh": true, "ash": true, "ksh": true, "fish": true,
	"cmd": true, "powershell": true, "pwsh": true,
	"python": true, "python2": true, "python3": true, "perl": true, "ruby": true, "node": true, "nodejs": true, "php": true,
}

// IsUbiquitousBenignCommand reports whether every command-position binary in cmd is a standard
// ubiquitous OS/DevOps utility AND the invocation does not execute inline shell/script code
// (e.g. `python3 -c`, `bash -lc`, `pwsh -enc`). Used to avoid escalating routine benign commands
// to Tier-2 Head 1 while still escalating unknown/custom binaries and inline script stagers.
func IsUbiquitousBenignCommand(cmd string) bool {
	trimmed := strings.TrimSpace(cmd)
	if trimmed == "" {
		return false
	}
	_, lowerTokens, _, cmdPositions := tokenizeCommand(trimmed)
	if len(cmdPositions) == 0 {
		return false
	}
	hasInterpreter := false
	for _, cp := range cmdPositions {
		stem := stripBinaryExt(cp)
		if !isUbiquitousBenignTool(stem) {
			return false
		}
		if inlineExecInterpreters[stem] {
			hasInterpreter = true
		}
	}
	if hasInterpreter {
		for _, tok := range lowerTokens {
			if tok == "-c" || tok == "-e" || tok == "-r" || tok == "-enc" || tok == "-encodedcommand" ||
				tok == "-command" || tok == "--command" || tok == "/c" || isShellExecFlag("bash", tok) {
				return false
			}
		}
	}
	return true
}

func isTrivialScopedArg(p string) bool {
	trimmed := strings.TrimSpace(p)
	if trimmed == "" {
		return true
	}
	if strings.HasPrefix(trimmed, "re:") {
		expr := strings.TrimPrefix(trimmed, "re:")
		return len(expr) < 4
	}
	lower := strings.ToLower(trimmed)
	if len(lower) <= 1 {
		return true
	}
	if noisyGenericPatterns[lower] || trivialScopedArgs[lower] {
		return true
	}
	// Bare two-character short flags like "-n", "/s", "-c" are not discriminating on their own.
	if len(lower) == 2 && (lower[0] == '-' || lower[0] == '/') {
		return true
	}
	return false
}

// LintIssue describes a KB quality gate violation on an unscoped rule.
type LintIssue struct {
	RuleID   string
	RuleName string
	Pattern  string
	Reason   string
}

// LintIndex checks every unscoped rule (Tool == "" and no ToolPrefixes) in idx and
// reports any pattern violating the unscoped short-flag / punctuation-fragment gate.
func LintIndex(idx *Index) []LintIssue {
	if idx == nil {
		return nil
	}
	var issues []LintIssue
	for i := range idx.rules {
		r := idx.rules[i].rule
		if strings.TrimSpace(r.Tool) != "" || len(r.ToolPrefixes) > 0 {
			continue
		}
		issues = append(issues, lintUnscopedRule(r)...)
	}
	return issues
}

var concreteSigmaTools = []string{
	"qemu", "plink", "putty", "psexec", "sharpersist", "certutil", "bitsadmin",
	"powershell", "pwsh", "mshta", "rundll32", "regsvr32", "wmic", "schtasks",
	"netsh", "vssadmin", "wevtutil", "ntdsutil", "cscript", "wscript",
}

func findNamedConcreteTool(name string) (string, []string) {
	lower := strings.ToLower(name)
	if strings.Contains(lower, "renamed") {
		return "", nil
	}
	words := strings.FieldsFunc(lower, func(r rune) bool {
		return !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'))
	})
	wordSet := make(map[string]bool, len(words))
	for _, w := range words {
		wordSet[w] = true
	}
	for _, ct := range concreteSigmaTools {
		if wordSet[ct] {
			var aliases []string
			if ct == "psexec" && wordSet["paexec"] {
				aliases = append(aliases, "paexec")
			}
			if ct == "powershell" {
				aliases = append(aliases, "pwsh")
			}
			return ct, aliases
		}
	}
	return "", nil
}

func isShortFlagToken(tok string) bool {
	return len(tok) >= 2 && len(tok) <= 3 && (tok[0] == '-' || tok[0] == '/')
}

func alnumCount(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			n++
		}
	}
	return n
}

func isDigitsOnly(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isFlagPattern(p string) bool {
	t := strings.TrimSpace(p)
	if t == "" || strings.HasPrefix(t, "re:") {
		return false
	}
	return t[0] == '-' || t[0] == '/'
}

func hasOnlyShortFlagPatterns(r Rule) bool {
	check := func(list []string) bool {
		if len(list) == 0 {
			return false
		}
		for _, p := range list {
			if !isFlagPattern(p) {
				return false
			}
		}
		return true
	}
	if len(r.Patterns) > 0 {
		return check(r.Patterns)
	}
	return check(r.MatchAll)
}

func isStrongUnscopedRegex(p string) bool {
	expr := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(p), "re:"))
	if expr == "" {
		return false
	}
	// Detect simple unanchored alternation wrappers like (?i)(?:a|b|c) without regex escapes/classes.
	unwrapped := strings.TrimPrefix(expr, "(?i)")
	if strings.HasPrefix(unwrapped, "(?:") && strings.HasSuffix(unwrapped, ")") &&
		!strings.ContainsAny(unwrapped[3:len(unwrapped)-1], `\[]{}*+?^$()`) {
		alts := strings.Split(unwrapped[3:len(unwrapped)-1], "|")
		hasValid := false
		for _, alt := range alts {
			a := strings.TrimSpace(alt)
			if len(a) < 3 || isShortFlagToken(a) || isUbiquitousBenignTool(a) {
				return false
			}
			if isValidUnscopedPattern(a) {
				hasValid = true
			}
		}
		return hasValid
	}
	return true
}

func unscopedPatternIssue(p string) string {
	trimmed := strings.TrimSpace(p)
	if trimmed == "" {
		return "empty unscoped pattern"
	}
	if strings.HasPrefix(trimmed, "re:") {
		expr := strings.TrimSpace(strings.TrimPrefix(trimmed, "re:"))
		if len(expr) < 5 {
			return "unscoped regex too short (<5 chars)"
		}
		if _, err := regexp.Compile(expr); err != nil {
			return "invalid unscoped regex"
		}
		// Require explicit anchoring (\b, ^, $, \A, \z) or substantial literal specificity.
		anchored := strings.ContainsAny(expr, "^$") || strings.Contains(expr, `\b`) || strings.Contains(expr, `\A`) || strings.Contains(expr, `\z`)
		if !anchored && len(expr) < 12 {
			return "unanchored short unscoped regex (<12 chars)"
		}
		return ""
	}
	if len(trimmed) < 5 {
		return "unscoped literal too short (<5 chars)"
	}
	lower := strings.ToLower(trimmed)
	if noisyGenericPatterns[lower] || trivialScopedArgs[lower] || isUbiquitousBenignTool(lower) {
		return "generic or ubiquitous benign unscoped token"
	}
	fields := strings.Fields(trimmed)
	shortFlags := 0
	discriminating := 0
	hasStrongToken := false
	for _, tok := range fields {
		if isShortFlagToken(tok) {
			shortFlags++
			continue
		}
		tl := strings.ToLower(tok)
		if alnumCount(tok) < 3 || isDigitsOnly(tok) || noisyGenericPatterns[tl] || trivialScopedArgs[tl] || isUbiquitousBenignTool(tl) {
			continue
		}
		discriminating++
		if len(tok) >= 8 || strings.ContainsAny(tok, "-.:\\/=") {
			hasStrongToken = true
		}
	}
	if discriminating == 0 {
		return "punctuation fragment or short-flag/generic-only unscoped pattern"
	}
	if len(trimmed) < 16 && shortFlags > 0 && shortFlags >= discriminating && !hasStrongToken {
		return "short-flag dominated unscoped pattern"
	}
	return ""
}

// isValidUnscopedPattern enforces strict precision for unscoped rules (Tool == ""):
// rejects short generic substrings (len < 5 unless explicitly regex-anchored),
// punctuation fragments, and short-flag dominated patterns without a paired binary/cmdlet/protocol.
func isValidUnscopedPattern(p string) bool {
	return unscopedPatternIssue(p) == ""
}

func analyzeUnscopedMatchAll(matchAll, patterns []string) (hasLiteralStrong, hasRegexStrong, hasValidOr bool, shortTokenErr string) {
	for _, p := range matchAll {
		t := strings.TrimSpace(p)
		if len(t) < 2 {
			shortTokenErr = "unscoped match_all token too short (<2 chars)"
			continue
		}
		if strings.HasPrefix(t, "re:") {
			if isValidUnscopedPattern(t) && isStrongUnscopedRegex(t) {
				hasRegexStrong = true
			}
		} else if isValidUnscopedPattern(t) {
			hasLiteralStrong = true
		}
	}
	for _, p := range patterns {
		if isValidUnscopedPattern(p) {
			hasValidOr = true
			break
		}
	}
	return hasLiteralStrong, hasRegexStrong, hasValidOr, shortTokenErr
}

func isFragmentOrMultiTokenShortFlag(p string) bool {
	t := strings.TrimSpace(p)
	if len(t) < 2 || strings.HasPrefix(t, "re:") || len(t) >= 16 {
		return false
	}
	if alnumCount(t) < 2 && !strings.HasPrefix(t, "#") {
		return true
	}
	if (t[0] == '-' || strings.HasPrefix(strings.ToLower(t), ".exe ")) && strings.ContainsAny(t, " \t") && !isValidUnscopedPattern(t) {
		return true
	}
	return false
}

func lintUnscopedRule(r Rule) []LintIssue {
	var issues []LintIssue
	if len(r.MatchAll) == 0 {
		if len(r.Patterns) == 0 {
			return []LintIssue{{RuleID: r.ID, RuleName: r.Name, Reason: "unscoped rule has no patterns"}}
		}
		for _, p := range r.Patterns {
			if reason := unscopedPatternIssue(p); reason != "" {
				issues = append(issues, LintIssue{RuleID: r.ID, RuleName: r.Name, Pattern: p, Reason: reason})
			}
		}
		return issues
	}

	hasLit, hasRe, hasValidOr, shortErr := analyzeUnscopedMatchAll(r.MatchAll, r.Patterns)
	if shortErr != "" {
		issues = append(issues, LintIssue{RuleID: r.ID, RuleName: r.Name, Pattern: strings.Join(r.MatchAll, " && "), Reason: shortErr})
	}
	if !hasLit && !(hasRe && (len(r.Patterns) == 0 || hasValidOr)) {
		issues = append(issues, LintIssue{
			RuleID:   r.ID,
			RuleName: r.Name,
			Pattern:  strings.Join(r.MatchAll, " && "),
			Reason:   "unscoped match_all lacks discriminating binary/cmdlet/protocol token",
		})
	}
	for _, p := range r.Patterns {
		t := strings.TrimSpace(p)
		if len(t) < 2 || noisyGenericPatterns[strings.ToLower(t)] {
			issues = append(issues, LintIssue{RuleID: r.ID, RuleName: r.Name, Pattern: p, Reason: "generic or tiny unscoped OR pattern alongside match_all"})
			continue
		}
		if isFragmentOrMultiTokenShortFlag(p) {
			issues = append(issues, LintIssue{RuleID: r.ID, RuleName: r.Name, Pattern: p, Reason: unscopedPatternIssue(p)})
		}
	}
	return issues
}

// sanitizeExternalRule enforces Tier-1 precision invariants on compiled external rules
// (Sigma, Elastic, Atomic Red Team, GTFOBins, LOLBAS, WADComs).
func sanitizeExternalRule(r Rule) (Rule, bool) {
	// Normalize tool + aliases.
	var tools []string
	if t := strings.ToLower(strings.TrimSpace(r.Tool)); t != "" {
		tools = append(tools, t)
	}
	for _, a := range r.Aliases {
		if a = strings.ToLower(strings.TrimSpace(a)); a != "" {
			tools = append(tools, a)
		}
	}
	tools = dedupeStrings(tools)

	r.Patterns = dedupeStrings(r.Patterns)
	r.MatchAll = dedupeStrings(r.MatchAll)

	// Scope unscoped Sigma rules whose Name explicitly names a concrete tool when the
	// rule's patterns are only short-flag combinations.
	if len(tools) == 0 && len(r.ToolPrefixes) == 0 {
		if tool, aliases := findNamedConcreteTool(r.Name); tool != "" && hasOnlyShortFlagPatterns(r) {
			tools = dedupeStrings(append([]string{tool}, aliases...))
		}
	}

	// Check if any tool in the rule is a ubiquitous benign utility.
	hasBenignTool := false
	benignToolSet := make(map[string]bool)
	for _, t := range tools {
		if isUbiquitousBenignTool(t) {
			hasBenignTool = true
			benignToolSet[t] = true
			benignToolSet[normalizeToolStem(t)] = true
		}
	}

	if hasBenignTool {
		// Strip bare benign tool names from Patterns so tool+arg conjunction is never bypassed.
		if len(r.Patterns) > 0 {
			filtered := make([]string, 0, len(r.Patterns))
			for _, p := range r.Patterns {
				pl := strings.ToLower(strings.TrimSpace(p))
				if benignToolSet[pl] || benignToolSet[normalizeToolStem(pl)] {
					continue
				}
				if len(r.MatchAll) == 0 && isTrivialScopedArg(p) {
					continue
				}
				filtered = append(filtered, p)
			}
			r.Patterns = filtered
		}

		// Check if the rule still has at least one genuinely discriminating argument/pattern.
		hasDiscriminating := false
		for _, p := range r.MatchAll {
			pl := strings.ToLower(strings.TrimSpace(p))
			if !benignToolSet[pl] && !isTrivialScopedArg(p) {
				hasDiscriminating = true
				break
			}
		}
		if !hasDiscriminating {
			for _, p := range r.Patterns {
				pl := strings.ToLower(strings.TrimSpace(p))
				if !benignToolSet[pl] && !isTrivialScopedArg(p) {
					hasDiscriminating = true
					break
				}
			}
		}

		if !hasDiscriminating {
			// Remove benign tools; keep the rule only if non-benign offensive tools remain.
			var nonBenign []string
			for _, t := range tools {
				if !isUbiquitousBenignTool(t) {
					nonBenign = append(nonBenign, t)
				}
			}
			if len(nonBenign) == 0 {
				return Rule{}, false
			}
			tools = nonBenign
			// Also clear trivial/empty patterns if we're falling back to offensive tool-only match.
			r.Patterns = nil
			r.MatchAll = nil
		}
	}

	if len(tools) > 0 {
		r.Tool = tools[0]
		if len(tools) > 1 {
			r.Aliases = tools[1:]
		} else {
			r.Aliases = nil
		}
	} else {
		r.Tool = ""
		r.Aliases = nil
	}

	// Unscoped rule (Tool == "") strict validation.
	if r.Tool == "" && len(r.ToolPrefixes) == 0 {
		if len(r.Patterns) == 0 && len(r.MatchAll) == 0 {
			return Rule{}, false
		}
		if len(r.MatchAll) == 0 {
			// Filter OR patterns to keep only strong unscoped patterns (preserving high-signal
			// branches when a rule mixes e.g. "smbrelay" with a fragment like ".exe -t * -p").
			kept := make([]string, 0, len(r.Patterns))
			for _, p := range r.Patterns {
				if isValidUnscopedPattern(p) {
					kept = append(kept, p)
				}
			}
			if len(kept) == 0 {
				return Rule{}, false
			}
			r.Patterns = kept
		} else {
			hasLit, hasRe, hasValidOr, shortErr := analyzeUnscopedMatchAll(r.MatchAll, r.Patterns)
			if shortErr != "" {
				return Rule{}, false
			}
			if !hasLit && !(hasRe && (len(r.Patterns) == 0 || hasValidOr)) {
				return Rule{}, false
			}
			// Filter out tiny/generic noise and fragment/short-flag combos in Patterns alongside MatchAll.
			if len(r.Patterns) > 0 {
				kept := make([]string, 0, len(r.Patterns))
				for _, p := range r.Patterns {
					t := strings.TrimSpace(p)
					if len(t) >= 2 && !noisyGenericPatterns[strings.ToLower(t)] && !isFragmentOrMultiTokenShortFlag(p) {
						kept = append(kept, p)
					}
				}
				if len(kept) == 0 {
					return Rule{}, false
				}
				r.Patterns = kept
			}
		}
	}

	return r, true
}
