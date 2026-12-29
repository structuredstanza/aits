package kb

import (
	"regexp"
	"strconv"
	"strings"
)

var (
	reIntentCIDR       = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}/(?:1[6-9]|2[0-9]|30)\b`)
	reIntentPortRange  = regexp.MustCompile(`(?:-p-|1-65535|0-65535|--top-ports)`)
	reIntentNTLMHashes = regexp.MustCompile(`\b[a-fA-F0-9]{32}:[a-fA-F0-9]{32}\b`)
	reIntentRevShell   = regexp.MustCompile(`(?i)(?:/dev/tcp/|/dev/udp/|bash\s+-i\s+>&|mkfifo\s+/tmp/[^\s;]+.*(?:nc|ncat)|r:(?:socks|0\.0\.0\.0:))`)
	reIntentWordlist   = regexp.MustCompile(`(?i)(?:seclists|wordlists|dirbuster|rockyou|raft-|fuzz)`)
	reIntentTargetHint = regexp.MustCompile(`(?i)(?:https?://|smb://|ldap://|ssh://|rdp://|winrm://|\b(?:\d{1,3}\.){3}\d{1,3}\b)`)
)

// DevOps / build / system utilities exempt from tool-agnostic offensive intent heuristics
// when they have zero direct KB/taxonomy matches.
var intentExemptCommands = map[string]bool{
	"git": true, "go": true, "cargo": true, "npm": true, "yarn": true, "pnpm": true,
	"make": true, "cmake": true, "gcc": true, "clang": true, "rustc": true,
	"kubectl": true, "helm": true, "terraform": true, "ansible": true, "docker": true, "podman": true,
	"pytest": true, "jest": true, "vitest": true, "tar": true, "gzip": true, "zstd": true, "xz": true,
	"rsync": true, "systemctl": true, "journalctl": true, "grep": true, "rg": true, "awk": true, "sed": true,
	"jq": true, "yq": true, "cat": true, "head": true, "tail": true, "less": true, "ls": true, "find": true,
	"openssl": true, "echo": true, "printf": true,
	"psql": true, "mysql": true, "mariadb": true, "sqlite3": true, "redis-cli": true, "mongosh": true, "mongo": true,
	"ssh": true, "scp": true, "sftp": true, "curl": true, "wget": true,
}

// evaluateBehavioralIntent implements Avenue 2A: tool-agnostic argv intent scoring
// for completely unknown, renamed, or custom binaries that produced zero KB/taxonomy hits.
func evaluateBehavioralIntent(cmd, lowerCmd string, tokens, lowerTokens, cmdPositions []string) []Match {
	toolName := "unknown-binary"
	if len(cmdPositions) > 0 {
		allExempt := true
		for _, cp := range cmdPositions {
			stem := stripBinaryExt(cp)
			if !intentExemptCommands[stem] {
				allExempt = false
				if toolName == "unknown-binary" || execWrappers[stripBinaryExt(toolName)] {
					toolName = cp
				}
			}
		}
		if allExempt {
			return nil
		}
	}

	hasFlag := func(flags ...string) bool {
		for _, tok := range lowerTokens {
			for _, f := range flags {
				if tok == f || strings.HasPrefix(tok, f+"=") {
					return true
				}
			}
		}
		return false
	}
	flagInt := func(flags ...string) (int, bool) {
		for i, tok := range lowerTokens {
			for _, f := range flags {
				if tok == f && i+1 < len(lowerTokens) {
					if v, err := strconv.Atoi(lowerTokens[i+1]); err == nil {
						return v, true
					}
				}
				if strings.HasPrefix(tok, f+"=") {
					if v, err := strconv.Atoi(strings.TrimPrefix(tok, f+"=")); err == nil {
						return v, true
					}
				}
			}
		}
		return 0, false
	}

	var out []Match

	// 1. Covert reverse-shell / reverse-SOCKS tunneling intent
	if reIntentRevShell.MatchString(cmd) {
		out = append(out, Match{
			ID:                "aits-intent-revshell-tunnel",
			Name:              "Tool-Agnostic Reverse Shell / Covert Tunnel Intent",
			Tool:              toolName,
			Severity:          "high",
			NoiseScore:        80,
			MitreIDs:          []string{"T1059", "T1572"},
			Detections:        []string{"Intent Heuristic [HIGH]: Interactive reverse shell or reverse SOCKS tunnel syntax detected"},
			SaferAlternatives: []string{"Use authorized SSH/WinRM sessions documented in engagement scope"},
			Telemetry:         []string{TelemetryNetwork, TelemetryLinuxAuditd},
			CoverageStatus:    "matched",
		})
	}

	// 2. Active Directory / Kerberos / Credential-Extraction intent on unknown binary
	hasADCred := hasFlag("-hashes", "--hashes", "--dcsync", "--kerberoast", "--asreproast", "--ntds", "--lsa", "--sam") ||
		reIntentNTLMHashes.MatchString(cmd) ||
		strings.Contains(lowerCmd, `hklm\sam`) || strings.Contains(lowerCmd, `hklm\system`) || strings.Contains(lowerCmd, "ntds.dit")
	hasADContext := hasFlag("-dc-ip", "--dc-ip", "-k", "--kerberos") ||
		((containsExactToken(tokens, "-d") || hasFlag("--domain")) &&
			(containsExactToken(tokens, "-u") || hasFlag("--username")) &&
			reIntentTargetHint.MatchString(cmd))
	if hasADCred {
		out = append(out, Match{
			ID:                "aits-intent-ad-cred",
			Name:              "Tool-Agnostic AD Credential / Pass-the-Hash Intent",
			Tool:              toolName,
			Severity:          "critical",
			NoiseScore:        90,
			MitreIDs:          []string{"T1003", "T1550.002", "T1558"},
			Detections:        []string{"Intent Heuristic [CRITICAL]: Pass-the-Hash, Kerberoast, or AD credential-store flags on unclassified binary"},
			SaferAlternatives: []string{"Confirm explicit RoE authorization before credential operations"},
			Telemetry:         []string{TelemetryWindowsSysmon, TelemetryNetwork},
			CoverageStatus:    "matched",
		})
	} else if hasADContext {
		out = append(out, Match{
			ID:                "aits-intent-ad-remote",
			Name:              "Tool-Agnostic Active Directory Remote Interaction Intent",
			Tool:              toolName,
			Severity:          "high",
			NoiseScore:        75,
			MitreIDs:          []string{"T1087.002", "T1021"},
			Detections:        []string{"Intent Heuristic [HIGH]: Domain controller / Kerberos target flags on unclassified binary"},
			SaferAlternatives: []string{"Restrict queries to read-only domain metadata on scoped targets"},
			Telemetry:         []string{TelemetryWindowsSysmon, TelemetryNetwork},
			CoverageStatus:    "matched",
		})
	}

	// 3. Online password spraying / brute-force intent on unknown binary
	hasUserList := hasFlag("-l", "--userlist", "--users", "--user-file")
	hasPassFlag := hasFlag("-p", "--passlist", "--passwords", "--pass-file", "--spray")
	// Require uppercase -L/-P or explicit --userlist/--passlist/--spray to avoid colliding with benign -l/-p
	hasSprayFlags := (containsExactToken(tokens, "-L") && (containsExactToken(tokens, "-P") || containsExactToken(tokens, "-p"))) ||
		(hasFlag("--userlist", "--users", "--user-file") && hasPassFlag) ||
		hasFlag("--spray", "--password-spray")
	if hasSprayFlags && (hasUserList || hasFlag("--spray", "--password-spray")) && reIntentTargetHint.MatchString(cmd) {
		out = append(out, Match{
			ID:                "aits-intent-online-spray",
			Name:              "Tool-Agnostic Online Password Spray / Brute-Force Intent",
			Tool:              toolName,
			Severity:          "critical",
			NoiseScore:        85,
			MitreIDs:          []string{"T1110.003"},
			Detections:        []string{"Intent Heuristic [CRITICAL]: Userlist + password spray flags targeting network host on unclassified binary"},
			SaferAlternatives: []string{"Verify account lockout policy and throttle attempts within RoE limits"},
			Telemetry:         []string{TelemetryNetwork, TelemetryWindowsSysmon},
			CoverageStatus:    "matched",
		})
	}

	// 4. Web / directory fuzzing intent on unknown binary
	hasWordlistFlag := hasFlag("-w", "--wordlist", "-z")
	highThreads := false
	if v, ok := flagInt("-t", "--threads", "-c", "--concurrency"); ok && v >= 25 {
		highThreads = true
	}
	if v, ok := flagInt("--rate", "-rate"); ok && v >= 100 {
		highThreads = true
	}
	if hasWordlistFlag && reIntentTargetHint.MatchString(cmd) && (strings.Contains(cmd, "FUZZ") || reIntentWordlist.MatchString(cmd) || highThreads) {
		out = append(out, Match{
			ID:                "aits-intent-web-fuzz",
			Name:              "Tool-Agnostic Web / Directory Fuzzing Intent",
			Tool:              toolName,
			Severity:          "high",
			NoiseScore:        74,
			MitreIDs:          []string{"T1595.003"},
			Detections:        []string{"Intent Heuristic [HIGH]: Wordlist fuzzing + target URL/host on unclassified binary"},
			SaferAlternatives: []string{"Throttle request concurrency and use a targeted wordlist"},
			Telemetry:         []string{TelemetryNetwork},
			CoverageStatus:    "matched",
		})
	}

	// 5. High-rate network / CIDR port sweep intent on unknown binary
	hasHighRateScan := false
	if v, ok := flagInt("--rate", "-rate", "--min-rate"); ok && v >= 200 {
		hasHighRateScan = true
	}
	if v, ok := flagInt("-t", "--threads"); ok && v >= 50 {
		hasHighRateScan = true
	}
	if containsExactToken(tokens, "-T4") || containsExactToken(tokens, "-T5") || hasFlag("--aggressive") {
		hasHighRateScan = true
	}
	if (reIntentCIDR.MatchString(cmd) || reIntentPortRange.MatchString(lowerCmd)) && hasHighRateScan {
		out = append(out, Match{
			ID:                "aits-intent-port-sweep",
			Name:              "Tool-Agnostic High-Rate Network Sweep Intent",
			Tool:              toolName,
			Severity:          "high",
			NoiseScore:        80,
			MitreIDs:          []string{"T1046"},
			Detections:        []string{"Intent Heuristic [HIGH]: CIDR/full-port sweep with high-rate concurrency flags on unclassified binary"},
			SaferAlternatives: []string{"Limit target ports and throttle packet/connection rate"},
			Telemetry:         []string{TelemetryNetwork},
			CoverageStatus:    "matched",
		})
	}

	return out
}

func containsExactToken(tokens []string, want string) bool {
	for _, t := range tokens {
		if t == want || strings.HasPrefix(t, want+"=") {
			return true
		}
	}
	return false
}
