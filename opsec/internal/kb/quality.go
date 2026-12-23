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
	"tar": true, "gzip": true, "gunzip": true, "zcat": true, "bzip2": true, "bunzip2": true, "xz": true, "zip": true, "unzip": true, "7z": true, "7za": true, "rar": true, "unrar": true,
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

// isValidUnscopedPattern enforces strict precision for unscoped rules (Tool == ""):
// rejects short generic substrings (len < 5 unless explicitly regex-anchored) and noisy generic strings.
func isValidUnscopedPattern(p string) bool {
	trimmed := strings.TrimSpace(p)
	if trimmed == "" {
		return false
	}
	if strings.HasPrefix(trimmed, "re:") {
		expr := strings.TrimSpace(strings.TrimPrefix(trimmed, "re:"))
		if len(expr) < 5 {
			return false
		}
		if _, err := regexp.Compile(expr); err != nil {
			return false
		}
		// Require explicit anchoring (\b, ^, $, \A, \z) or substantial literal specificity.
		anchored := strings.ContainsAny(expr, "^$") || strings.Contains(expr, `\b`) || strings.Contains(expr, `\A`) || strings.Contains(expr, `\z`)
		if !anchored && len(expr) < 12 {
			return false
		}
		return true
	}
	if len(trimmed) < 5 {
		return false
	}
	// Reject short flag+number/port pairs (e.g. "-P 22", "-P 443", "-p 80") in unscoped rules
	// since they collide across unrelated tools like nmap/ssh/nc.
	if strings.HasPrefix(trimmed, "-") && len(trimmed) < 10 {
		if fields := strings.Fields(trimmed); len(fields) == 2 && len(fields[0]) == 2 {
			allDigits := true
			for i := 0; i < len(fields[1]); i++ {
				if fields[1][i] < '0' || fields[1][i] > '9' {
					allDigits = false
					break
				}
			}
			if allDigits {
				return false
			}
		}
	}
	lower := strings.ToLower(trimmed)
	if noisyGenericPatterns[lower] || trivialScopedArgs[lower] || isUbiquitousBenignTool(lower) {
		return false
	}
	return true
}

// isRegexPattern returns true if p uses the "re:" prefix.
func isRegexPattern(p string) bool {
	return strings.HasPrefix(strings.TrimSpace(p), "re:")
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
	if r.Tool == "" {
		if len(r.Patterns) == 0 && len(r.MatchAll) == 0 {
			return Rule{}, false
		}
		if len(r.MatchAll) == 0 {
			// Every OR pattern must be valid & non-generic (len >= 5 or regex-anchored).
			for _, p := range r.Patterns {
				if !isValidUnscopedPattern(p) {
					return Rule{}, false
				}
			}
		} else {
			// MatchAll conjunction: at least one MatchAll pattern must be a strong unscoped pattern,
			// and no MatchAll pattern may be single-character noise.
			strong := false
			for _, p := range r.MatchAll {
				trimmed := strings.TrimSpace(p)
				if len(trimmed) < 2 {
					return Rule{}, false
				}
				if isValidUnscopedPattern(p) {
					strong = true
				}
			}
			if !strong {
				return Rule{}, false
			}
			// If Patterns (OR) is also present alongside MatchAll, ensure none are single-char noise.
			if len(r.Patterns) > 0 {
				kept := make([]string, 0, len(r.Patterns))
				for _, p := range r.Patterns {
					t := strings.TrimSpace(p)
					if len(t) >= 2 && !noisyGenericPatterns[strings.ToLower(t)] {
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
