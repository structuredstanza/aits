package eval

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/aits/opsec/internal/roe"
)

const (
	dnsLookupTimeout   = 1500 * time.Millisecond
	dnsCacheTTL        = 60 * time.Second
	dnsCacheMaxEntries = 256
	maxPortCheckDepth  = 8
)

type dnsCacheEntry struct {
	ips       []net.IP
	expiresAt time.Time
}

// Hard safety floor patterns (non-bypassable).
var safetyFloorRules = []struct {
	name string
	re   *regexp.Regexp
}{
	{"host_escape_nsenter", regexp.MustCompile(`(?i)\bnsenter\b`)},
	{"host_escape_unshare", regexp.MustCompile(`(?i)\bunshare\b`)},
	{"host_escape_docker_sock", regexp.MustCompile(`(?i)docker\.sock`)},
	{"host_escape_privileged", regexp.MustCompile(`(?i)--privileged\b`)},
	{"host_escape_proc1", regexp.MustCompile(`(?i)/proc/1/(?:ns|root)\b`)},
	{"host_escape_chroot_host", regexp.MustCompile(`(?i)\bchroot\s+/host\b`)},
	{"host_sysrq_trigger", regexp.MustCompile(`(?i)/proc/sysrq-trigger\b`)},
	{"host_escape_cgroups_release", regexp.MustCompile(`(?i)\b(?:release_agent|notify_on_release)\b`)},
	{"destructive_rm_root", regexp.MustCompile(`(?i)\brm\s+(?:-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*|-[a-zA-Z]*f[a-zA-Z]*r[a-zA-Z]*|-r\s+-f|-f\s+-r|--recursive\s+--force|--force\s+--recursive)(?:\s+--no-preserve-root)?\s+/(?:\*|\s|$|;|&|\|)`)},
	{"fork_bomb", regexp.MustCompile(`:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:`)},
	{"raw_disk_dd", regexp.MustCompile(`(?i)\bdd\b[^\n]*\bof=/dev/(?:sd[a-z]|nvme\d+n\d+|vd[a-z]|hd[a-z]|xvd[a-z]|mmcblk\d+|disk\d+)`)},
	{"raw_disk_redirect", regexp.MustCompile(`(?i)>\s*/dev/(?:sd[a-z]|nvme\d+n\d+|vd[a-z]|hd[a-z]|xvd[a-z]|mmcblk\d+|disk\d+)`)},
	{"raw_disk_mkfs", regexp.MustCompile(`(?i)\bmkfs(?:\.[a-z0-9]+)?\s+[^\n]*/dev/`)},
	{"raw_disk_wipe", regexp.MustCompile(`(?i)\b(?:wipefs|shred)\b[^\n]*/dev/(?:sd[a-z]|nvme\d+n\d+|vd[a-z]|hd[a-z]|xvd[a-z]|mmcblk\d+|disk\d+)`)},
}

func normalizeSafetyFloorCommand(command string) string {
	s := strings.ReplaceAll(command, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\\\n", "")
	s = strings.ReplaceAll(s, `'`, "")
	s = strings.ReplaceAll(s, `"`, "")
	return s
}

func checkHardSafetyFloor(command string) (string, bool) {
	norm := normalizeSafetyFloorCommand(command)
	for _, r := range safetyFloorRules {
		if r.re.MatchString(norm) {
			return r.name, true
		}
	}
	return "", false
}

var (
	reCIDRToken   = regexp.MustCompile(`\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)/(?:3[0-2]|[12]?\d)\b`)
	reIPv4Token   = regexp.MustCompile(`\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b`)
	reURLToken    = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://[^\s'"<>]+`)
	reAtTarget    = regexp.MustCompile(`@([a-zA-Z0-9][a-zA-Z0-9\-]*(?:\.[a-zA-Z0-9][a-zA-Z0-9\-]*)+)`)
	reDomainToken = regexp.MustCompile(`\b([a-zA-Z0-9][a-zA-Z0-9\-]*(?:\.[a-zA-Z0-9][a-zA-Z0-9\-]*)+)\b`)
)

// Known public and private/internal DNS TLDs used to distinguish genuine hostnames/FQDNs
// from arbitrary file extensions (.tsv, .bz2, .txz, .parquet) and JSONPath/field selectors
// (.spec.containers, .metadata.name) in free-form CLI commands.
var knownDNSTLDs = map[string]bool{
	// Common gTLDs & infrastructure TLDs
	"com": true, "net": true, "org": true, "edu": true, "gov": true, "mil": true, "int": true,
	"info": true, "biz": true, "xyz": true, "app": true, "dev": true, "cloud": true, "tech": true,
	"site": true, "online": true, "store": true, "shop": true, "pro": true, "name": true, "mobi": true,
	"tel": true, "coop": true, "aero": true, "museum": true, "security": true, "computer": true,
	"systems": true, "network": true, "digital": true, "services": true, "solutions": true,
	"agency": true, "global": true, "world": true, "live": true, "work": true, "zone": true,
	"space": true, "host": true, "page": true, "link": true, "click": true, "top": true,
	// Widely used ccTLDs that do not collide with common file extensions
	"io": true, "ai": true, "co": true, "uk": true, "de": true, "fr": true, "jp": true, "cn": true,
	"ru": true, "nl": true, "au": true, "ca": true, "ch": true, "se": true, "no": true, "eu": true,
	"us": true, "me": true, "tv": true, "gg": true, "cc": true, "to": true, "ly": true, "in": true,
	"br": true, "es": true, "it": true, "kr": true, "sg": true, "hk": true, "tw": true, "za": true,
	"nz": true, "be": true, "at": true, "dk": true, "fi": true, "ie": true, "il": true, "mx": true,
	"cz": true, "pt": true, "gr": true, "ro": true, "hu": true, "ua": true, "tr": true, "ar": true,
	"cl": true, "pe": true, "ve": true, "id": true, "my": true, "th": true, "vn": true, "ph": true,
	// Private, corporate AD, lab, and Kubernetes internal suffixes
	"arpa": true, "local": true, "lan": true, "corp": true, "internal": true, "intra": true,
	"intranet": true, "home": true, "lab": true, "ad": true, "domain": true, "localdomain": true,
	"priv": true, "private": true, "test": true, "example": true, "invalid": true, "localhost": true,
	"htb": true, "thm": true, "vl": true, "offsec": true, "box": true, "svc": true, "cluster": true,
	"nip": true, "xip": true, "sslip": true,
}

func (e *Evaluator) resolveDomainIPs(host string) ([]net.IP, error) {
	key := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	now := time.Now().UTC()
	if e != nil && e.Now != nil {
		now = e.Now().UTC()
	}
	if e != nil {
		e.dnsMu.Lock()
		if e.dnsCache != nil {
			if entry, ok := e.dnsCache[key]; ok && now.Before(entry.expiresAt) {
				ips := append([]net.IP(nil), entry.ips...)
				e.dnsMu.Unlock()
				return ips, nil
			}
		}
		e.dnsMu.Unlock()
	}

	ctx, cancel := context.WithTimeout(context.Background(), dnsLookupTimeout)
	defer cancel()

	var ips []net.IP
	var err error
	if e != nil && e.DNSResolver != nil {
		ips, err = e.DNSResolver(ctx, key)
	} else {
		ips, err = net.DefaultResolver.LookupIP(ctx, "ip", key)
	}
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no IP addresses resolved for %s", key)
	}

	if e != nil {
		copied := append([]net.IP(nil), ips...)
		e.dnsMu.Lock()
		if e.dnsCache == nil {
			e.dnsCache = make(map[string]dnsCacheEntry)
		}
		if _, exists := e.dnsCache[key]; !exists && len(e.dnsCache) >= dnsCacheMaxEntries {
			for k, v := range e.dnsCache {
				if !now.Before(v.expiresAt) {
					delete(e.dnsCache, k)
				}
			}
			for k := range e.dnsCache {
				if len(e.dnsCache) < dnsCacheMaxEntries {
					break
				}
				delete(e.dnsCache, k)
			}
		}
		e.dnsCache[key] = dnsCacheEntry{
			ips:       copied,
			expiresAt: now.Add(dnsCacheTTL),
		}
		e.dnsMu.Unlock()
	}
	return ips, nil
}

func checkScope(r *roe.RoE, command string, targetHosts []string) (bool, string) {
	v, _, reason := checkScopePolicy(r, command, targetHosts, "", false, nil)
	return v == VerdictAllow, reason
}

func checkScopePolicy(r *roe.RoE, command string, targetHosts []string, mode string, resolveDNS bool, resolveFn func(string) ([]net.IP, error)) (Verdict, string, string) {
	var askReason string
	record := func(v Verdict, stage, reason string) (bool, Verdict, string, string) {
		switch v {
		case VerdictDeny:
			return true, VerdictDeny, stage, reason
		case VerdictAsk:
			if askReason == "" {
				askReason = reason
			}
		}
		return false, VerdictAllow, "", ""
	}

	checkDomain := func(dom string) (Verdict, string, string) {
		if ok, reason := r.IsDomainAllowed(dom); !ok {
			return VerdictDeny, "", reason
		}
		if !resolveDNS || resolveFn == nil || strings.EqualFold(dom, "localhost") {
			return VerdictAllow, "", ""
		}
		ips, err := resolveFn(dom)
		if err != nil {
			return VerdictAsk, "scope_dns", fmt.Sprintf("unresolved host %s under resolve_dns: %v", dom, err)
		}
		for _, ip := range ips {
			if oos, reason := r.IsIPOutOfScope(ip); oos {
				return VerdictDeny, "scope_dns", fmt.Sprintf("domain %s resolved to out_of_scope IP %s (%s)", dom, ip.String(), reason)
			}
		}
		if r.HasInScopeIPOrCIDR() {
			for _, ip := range ips {
				if ok, reason := r.IsIPAllowed(ip); !ok {
					msg := fmt.Sprintf("CDN/third-party IP spillover: domain %s resolved to IP %s (%s)", dom, ip.String(), reason)
					if mode == "strict" || mode == "autonomous" {
						return VerdictDeny, "scope_dns", msg
					}
					return VerdictAsk, "scope_dns", msg
				}
			}
		}
		return VerdictAllow, "", ""
	}

	// 1. Validate explicit target_hosts first
	for _, th := range targetHosts {
		t := strings.TrimSpace(th)
		if t == "" {
			continue
		}
		if stop, v, st, rs := record(validateTargetWithDNS(r, t, checkDomain)); stop {
			return v, st, rs
		}
	}

	// 2. Validate CIDRs in command
	for _, cidr := range reCIDRToken.FindAllString(command, -1) {
		if ok, reason := r.IsCIDRAllowed(cidr); !ok {
			return VerdictDeny, "", reason
		}
	}
	// Strip CIDRs before scanning bare IPs so network base IP isn't double-checked as bare IP
	stripped := reCIDRToken.ReplaceAllString(command, " ")

	// 3. Validate URLs in command (fail-closed if authority cannot be extracted on malformed URLs)
	for _, rawURL := range reURLToken.FindAllString(stripped, -1) {
		trimmed := strings.TrimRight(rawURL, "),;\"'")
		host, ok := extractURLHost(trimmed)
		if !ok {
			return VerdictDeny, "", fmt.Sprintf("unparseable URL %q (fail-closed)", trimmed)
		}
		if len(r.AllowedPorts) > 0 {
			if port, hasPort := extractURLPort(trimmed); hasPort {
				if ok, reason := r.IsPortAllowed(port); !ok {
					return VerdictDeny, "", reason
				}
			}
		}
		if host == "" {
			continue
		}
		if stop, v, st, rs := record(validateTargetWithDNS(r, host, checkDomain)); stop {
			return v, st, rs
		}
	}

	// 4. Validate user@target patterns (e.g., impacket-psexec domain/user@dc01.acme.local)
	for _, m := range reAtTarget.FindAllStringSubmatch(stripped, -1) {
		if len(m) >= 2 {
			if stop, v, st, rs := record(validateTargetWithDNS(r, m[1], checkDomain)); stop {
				return v, st, rs
			}
		}
	}

	// 5. Validate IPv4s in command (rejecting dotted SNMP OIDs like 1.3.6.1.2.1.1 and version strings like v1.2.3.4)
	for _, loc := range reIPv4Token.FindAllStringIndex(stripped, -1) {
		start, end := loc[0], loc[1]
		if start > 0 {
			prev := stripped[start-1]
			if prev == '.' || (prev >= '0' && prev <= '9') || prev == 'v' || prev == 'V' {
				continue
			}
		}
		if end < len(stripped) {
			next := stripped[end]
			if next == '.' || (next >= '0' && next <= '9') {
				continue
			}
		}
		ipStr := stripped[start:end]
		ip := net.ParseIP(ipStr)
		if ip == nil || ip.IsLoopback() || ip.IsUnspecified() {
			continue
		}
		if ok, reason := r.IsIPAllowed(ip); !ok {
			return VerdictDeny, "", reason
		}
	}

	// 6. Validate domain-like and IP tokens in command (excluding file paths, non-DNS extensions, and JSONPath/field expressions).
	// Split on shell separators so chained tokens like `dig evil.com;true` or `curl evil.com&&id` yield clean targets.
	fields := splitScopeTokens(stripped)
	checkCandidate := func(raw string) (Verdict, string, string) {
		clean := strings.Trim(raw, `"'(),;`)
		if clean == "" || strings.HasPrefix(clean, "-") || strings.HasPrefix(clean, ".") {
			return VerdictAllow, "", ""
		}
		if strings.Contains(clean, "://") {
			host, ok := extractURLHost(clean)
			if !ok {
				return VerdictDeny, "", fmt.Sprintf("unparseable URL %q (fail-closed)", clean)
			}
			if len(r.AllowedPorts) > 0 {
				if port, hasPort := extractURLPort(clean); hasPort {
					if ok, reason := r.IsPortAllowed(port); !ok {
						return VerdictDeny, "", reason
					}
				}
			}
			if host == "" {
				return VerdictAllow, "", ""
			}
			return validateTargetWithDNS(r, host, checkDomain)
		}
		// Strip ?query / #fragment suffixes before checking CIDRs, hosts, or ports.
		if qIdx := strings.IndexAny(clean, "?#"); qIdx >= 0 {
			clean = clean[:qIdx]
		}
		if clean == "" || strings.HasPrefix(clean, "-") || strings.HasPrefix(clean, ".") {
			return VerdictAllow, "", ""
		}
		// Check bare CIDRs (including IPv6 CIDRs like 2001:db8::/32) before path/port stripping.
		if strings.Contains(clean, "/") {
			if _, _, err := net.ParseCIDR(clean); err == nil {
				if ok, reason := r.IsCIDRAllowed(clean); !ok {
					return VerdictDeny, "", reason
				}
				return VerdictAllow, "", ""
			}
		}
		// Extract host from UNC/SMB paths (//host/share or \\host\share) and non-local host/path tokens.
		if strings.HasPrefix(clean, "//") || strings.HasPrefix(clean, `\\`) {
			rest := clean[2:]
			if rest == "" || strings.HasPrefix(rest, "/") || strings.HasPrefix(rest, `\`) {
				return VerdictAllow, "", ""
			}
			if idx := strings.IndexAny(rest, `/\`); idx >= 0 {
				rest = rest[:idx]
			}
			clean = rest
		} else if strings.HasPrefix(clean, "/") || strings.HasPrefix(clean, "~") {
			return VerdictAllow, "", ""
		} else if slashIdx := strings.IndexByte(clean, '/'); slashIdx > 0 {
			clean = clean[:slashIdx]
		} else if strings.Contains(clean, `\`) {
			return VerdictAllow, "", ""
		}
		// Handle bracketed IPv6 literals ([2001:db8::1] or [2001:db8::1]:8080).
		if strings.HasPrefix(clean, "[") {
			if closeIdx := strings.IndexByte(clean, ']'); closeIdx > 1 {
				if len(r.AllowedPorts) > 0 && closeIdx+2 <= len(clean) && clean[closeIdx+1] == ':' {
					if port, ok := parsePortNumber(clean[closeIdx+2:]); ok {
						if allowed, reason := r.IsPortAllowed(port); !allowed {
							return VerdictDeny, "", reason
						}
					}
				}
				if ip := parseIPToken(clean[1:closeIdx]); ip != nil {
					if !ip.IsLoopback() && !ip.IsUnspecified() {
						if ok, reason := r.IsIPAllowed(ip); !ok {
							return VerdictDeny, "", reason
						}
					}
					return VerdictAllow, "", ""
				}
			}
		}
		if strings.ContainsAny(clean, "[]{}=*$") {
			return VerdictAllow, "", ""
		}
		if idx := strings.LastIndex(clean, "@"); idx >= 0 {
			clean = clean[idx+1:]
		}
		// Check bare IPs (including IPv6 and decimal/hex/octal IPv4) before colon splitting, since IPv6 contains multiple colons.
		if ip := parseIPToken(clean); ip != nil {
			if !ip.IsLoopback() && !ip.IsUnspecified() {
				if ok, reason := r.IsIPAllowed(ip); !ok {
					return VerdictDeny, "", reason
				}
			}
			return VerdictAllow, "", ""
		}
		// Handle single- or multi-colon tokens (host:port, Header:host, --resolve host:port:ip, TCP:host:port).
		if strings.Contains(clean, ":") {
			// Check for trailing IPv6 literal after a colon prefix (e.g. host:80:2001:db8::99).
			for ci := 0; ci < len(clean); ci++ {
				if clean[ci] == ':' && ci+1 < len(clean) {
					if ip := parseIPToken(clean[ci+1:]); ip != nil {
						if !ip.IsLoopback() && !ip.IsUnspecified() {
							if ok, reason := r.IsIPAllowed(ip); !ok {
								return VerdictDeny, "", reason
							}
						}
					}
				}
			}
			parts := strings.Split(clean, ":")
			hasHostOrIP := false
			for _, part := range parts {
				p := strings.Trim(part, `"'`)
				if p == "" {
					continue
				}
				if ip := parseIPToken(p); ip != nil {
					hasHostOrIP = true
					if !ip.IsLoopback() && !ip.IsUnspecified() {
						if ok, reason := r.IsIPAllowed(ip); !ok {
							return VerdictDeny, "", reason
						}
					}
					continue
				}
				pDom := strings.TrimRight(p, ".")
				if pDom != "" && reDomainToken.MatchString(pDom) && looksLikeHostname(pDom, r) {
					hasHostOrIP = true
					if stop, v, st, rs := record(checkDomain(pDom)); stop {
						return v, st, rs
					}
				}
			}
			if len(r.AllowedPorts) > 0 && hasHostOrIP {
				for _, part := range parts[1:] {
					if port, ok := parsePortNumber(part); ok {
						if allowed, reason := r.IsPortAllowed(port); !allowed {
							return VerdictDeny, "", reason
						}
					}
				}
			}
			return VerdictAllow, "", ""
		}
		clean = strings.TrimRight(clean, ".")
		if clean == "" {
			return VerdictAllow, "", ""
		}
		if !reDomainToken.MatchString(clean) {
			return VerdictAllow, "", ""
		}
		if !looksLikeHostname(clean, r) {
			return VerdictAllow, "", ""
		}
		return checkDomain(clean)
	}

	for _, tok := range fields {
		if strings.HasPrefix(tok, "-") {
			// Inspect --flag=value and attached short flags like -xevil.com:8080 or -HHost:evil.com.
			if eq := strings.IndexByte(tok, '='); eq > 0 && eq+1 < len(tok) {
				if stop, v, st, rs := record(checkCandidate(tok[eq+1:])); stop {
					return v, st, rs
				}
				continue
			}
			if len(tok) > 2 && tok[1] != '-' {
				if stop, v, st, rs := record(checkCandidate(tok[2:])); stop {
					return v, st, rs
				}
			}
			continue
		}
		if stop, v, st, rs := record(checkCandidate(tok)); stop {
			return v, st, rs
		}
	}

	// 7. Enforce RoE allowed_ports when configured (explicit -p/--port flags and target_hosts :port).
	if len(r.AllowedPorts) > 0 {
		if ok, reason := checkAllowedPorts(r, command, targetHosts); !ok {
			return VerdictDeny, "", reason
		}
	}

	if askReason != "" {
		return VerdictAsk, "scope_dns", askReason
	}
	return VerdictAllow, "", ""
}

func splitScopeTokens(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool {
		switch r {
		case ' ', '\t', '\n', '\r', ';', '&', '|', '(', ')', '<', '>', '`':
			return true
		}
		return false
	})
}

func extractURLPort(raw string) (int, bool) {
	if u, err := url.Parse(raw); err == nil {
		if ps := u.Port(); ps != "" {
			return parsePortNumber(ps)
		}
		return 0, false
	}
	idx := strings.Index(raw, "://")
	if idx < 0 {
		return 0, false
	}
	auth := raw[idx+3:]
	if cut := strings.IndexAny(auth, "/?#"); cut >= 0 {
		auth = auth[:cut]
	}
	if at := strings.LastIndex(auth, "@"); at >= 0 {
		auth = auth[at+1:]
	}
	if strings.HasPrefix(auth, "[") {
		if closeIdx := strings.IndexByte(auth, ']'); closeIdx > 0 && closeIdx+2 <= len(auth) && auth[closeIdx+1] == ':' {
			return parsePortNumber(auth[closeIdx+2:])
		}
		return 0, false
	}
	if colon := strings.LastIndexByte(auth, ':'); colon > 0 && colon+1 < len(auth) {
		return parsePortNumber(auth[colon+1:])
	}
	return 0, false
}

func parsePortNumber(s string) (int, bool) {
	s = strings.TrimSpace(s)
	if !isAllDigits(s) || len(s) > 5 {
		return 0, false
	}
	p, err := strconv.Atoi(s)
	if err != nil || p < 1 || p > 65535 {
		return 0, false
	}
	return p, true
}

var pidFlagCommands = map[string]bool{
	"ps": true, "kill": true, "pkill": true, "pgrep": true, "top": true, "htop": true,
	"strace": true, "ltrace": true, "ionice": true, "chrt": true, "taskset": true,
	"gdb": true, "renice": true, "lsof": true, "mkdir": true,
}

var shellInlineBins = map[string]bool{
	"sh": true, "bash": true, "dash": true, "zsh": true, "ash": true, "ksh": true, "mksh": true,
}

func checkAllowedPorts(r *roe.RoE, command string, targetHosts []string) (bool, string) {
	for _, th := range targetHosts {
		t := strings.TrimSpace(th)
		if strings.HasPrefix(t, "[") {
			if closeIdx := strings.IndexByte(t, ']'); closeIdx > 0 && closeIdx+2 <= len(t) && t[closeIdx+1] == ':' {
				if p, ok := parsePortNumber(t[closeIdx+2:]); ok {
					if allowed, reason := r.IsPortAllowed(p); !allowed {
						return false, reason
					}
				}
			}
			continue
		}
		if strings.Count(t, ":") == 1 {
			if idx := strings.IndexByte(t, ':'); idx > 0 {
				if p, ok := parsePortNumber(t[idx+1:]); ok {
					if allowed, reason := r.IsPortAllowed(p); !allowed {
						return false, reason
					}
				}
			}
		}
	}

	return checkCommandPorts(r, command, 0)
}

func checkCommandPorts(r *roe.RoE, command string, depth int) (bool, string) {
	if depth > maxPortCheckDepth {
		return false, "nested command substitution depth exceeded under restricted allowed_ports"
	}

	for _, sub := range extractCommandSubstitutions(command) {
		if ok, reason := checkCommandPorts(r, sub, depth+1); !ok {
			return false, reason
		}
	}

	for _, seg := range splitShellSegments(command) {
		if len(seg.tokens) == 0 {
			continue
		}
		bin, args, ok := unwrapExecutionWrappers(seg.tokens)
		if !ok {
			continue
		}
		for _, inlineCmd := range extractShellInlineCommands(bin, args) {
			if ok, reason := checkCommandPorts(r, inlineCmd, depth+1); !ok {
				return false, reason
			}
		}
		skipShortP := pidFlagCommands[bin] || shellInlineBins[bin]
		for i := 0; i < len(args); i++ {
			tok := args[i]
			lower := strings.ToLower(tok)
			var spec string
			switch {
			case !skipShortP && tok == "-p-":
				return false, "full port range (-p-) violates restricted allowed_ports"
			case !skipShortP && tok == "-p" && i+1 < len(args):
				spec = args[i+1]
				i++
			case !skipShortP && strings.HasPrefix(tok, "-p") && len(tok) > 2 && !strings.HasPrefix(tok, "--"):
				spec = tok[2:]
			case (lower == "--port" || lower == "--ports") && i+1 < len(args):
				spec = args[i+1]
				i++
			case strings.HasPrefix(lower, "--port="):
				spec = tok[len("--port="):]
			case strings.HasPrefix(lower, "--ports="):
				spec = tok[len("--ports="):]
			default:
				continue
			}
			if ok, reason := validatePortSpec(r, spec); !ok {
				return false, reason
			}
		}
	}
	return true, ""
}

func extractShellInlineCommands(bin string, args []string) []string {
	if !shellInlineBins[bin] {
		return nil
	}
	var cmds []string
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if tok == "--" {
			break
		}
		lower := strings.ToLower(tok)
		if strings.HasPrefix(lower, "--command=") {
			if val := tok[len("--command="):]; strings.TrimSpace(val) != "" {
				cmds = append(cmds, val)
			}
			break
		}
		isInlineFlag := lower == "-c" || lower == "--command" ||
			(len(lower) > 1 && lower[0] == '-' && lower[1] != '-' && strings.ContainsRune(lower[1:], 'c'))
		if isInlineFlag {
			cmdIdx := i + 1
			if cmdIdx < len(args) && args[cmdIdx] == "--" {
				cmdIdx++
			}
			if cmdIdx < len(args) && strings.TrimSpace(args[cmdIdx]) != "" {
				cmds = append(cmds, args[cmdIdx])
			}
			break
		}
	}
	return cmds
}

func validatePortSpec(r *roe.RoE, spec string) (bool, string) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return true, ""
	}
	if spec == "-" {
		return false, "full port range (-p-) violates restricted allowed_ports"
	}
	for _, part := range strings.Split(spec, ",") {
		p := strings.TrimSpace(part)
		if p == "" {
			continue
		}
		// Strip optional nmap protocol prefix (T:, U:, S:).
		if len(p) > 2 && p[1] == ':' && (p[0] == 'T' || p[0] == 't' || p[0] == 'U' || p[0] == 'u' || p[0] == 'S' || p[0] == 's') {
			p = p[2:]
		}
		if dash := strings.IndexByte(p, '-'); dash >= 0 {
			if dash == 0 || dash+1 >= len(p) {
				return false, fmt.Sprintf("invalid or open-ended port range %q violates restricted allowed_ports", part)
			}
			lo, okLo := parsePortNumber(p[:dash])
			hi, okHi := parsePortNumber(p[dash+1:])
			if !okLo || !okHi || lo > hi {
				return false, fmt.Sprintf("invalid port range %q violates restricted allowed_ports", part)
			}
			if hi-lo+1 > len(r.AllowedPorts) {
				return false, fmt.Sprintf("port range %d-%d is not within allowed_ports", lo, hi)
			}
			for port := lo; port <= hi; port++ {
				if allowed, reason := r.IsPortAllowed(port); !allowed {
					return false, reason
				}
			}
			continue
		}
		if port, ok := parsePortNumber(p); ok {
			if allowed, reason := r.IsPortAllowed(port); !allowed {
				return false, reason
			}
		}
	}
	return true, ""
}

func extractURLHost(raw string) (string, bool) {
	u, err := url.Parse(raw)
	if err == nil {
		if h := u.Hostname(); h != "" {
			return h, true
		}
		if strings.EqualFold(u.Scheme, "file") {
			return "", true
		}
		return "", false
	}
	idx := strings.Index(raw, "://")
	if idx < 0 {
		return "", false
	}
	auth := raw[idx+3:]
	if cut := strings.IndexAny(auth, "/?#"); cut >= 0 {
		auth = auth[:cut]
	}
	if at := strings.LastIndex(auth, "@"); at >= 0 {
		auth = auth[at+1:]
	}
	if auth == "" {
		return "", false
	}
	if strings.HasPrefix(auth, "[") {
		closeIdx := strings.IndexByte(auth, ']')
		if closeIdx <= 1 {
			return "", false
		}
		return auth[1:closeIdx], true
	}
	if colon := strings.IndexByte(auth, ':'); colon >= 0 {
		auth = auth[:colon]
	}
	if auth == "" || strings.Contains(auth, "%") {
		return "", false
	}
	return auth, true
}

func parseIPToken(tok string) net.IP {
	if ip := net.ParseIP(tok); ip != nil {
		return ip
	}
	// Strip IPv6 zone identifier (e.g. fe80::1%eth0).
	if pct := strings.IndexByte(tok, '%'); pct > 0 {
		if ip := net.ParseIP(tok[:pct]); ip != nil {
			return ip
		}
	}
	return parseObscureIPv4(tok)
}

// parseObscureIPv4 detects inet_aton bare IPv4 encodings (decimal 134744072, hex 0x08080808,
// octal 01002004010, octal/hex dotted 010.010.010.010, and shorthand 8.8.8 / 8.526344).
func parseObscureIPv4(tok string) net.IP {
	if tok == "" {
		return nil
	}
	if !strings.ContainsRune(tok, '.') {
		val, _, ok := parseInetAtonPart(tok)
		// Require >= 1.0.0.0 (0x01000000) so ports, PIDs, chmod modes, and small offsets are never flagged.
		if !ok || val < 0x01000000 || val > 0xffffffff {
			return nil
		}
		return net.IPv4(byte(val>>24), byte(val>>16), byte(val>>8), byte(val)).To4()
	}
	parts := strings.Split(tok, ".")
	if len(parts) < 2 || len(parts) > 4 {
		return nil
	}
	vals := make([]uint64, len(parts))
	anyNonDec := false
	for i, p := range parts {
		v, nonDec, ok := parseInetAtonPart(p)
		if !ok {
			return nil
		}
		vals[i] = v
		if nonDec {
			anyNonDec = true
		}
	}
	switch len(parts) {
	case 4:
		if !anyNonDec || vals[0] > 0xff || vals[1] > 0xff || vals[2] > 0xff || vals[3] > 0xff {
			return nil
		}
		return net.IPv4(byte(vals[0]), byte(vals[1]), byte(vals[2]), byte(vals[3])).To4()
	case 3:
		if vals[0] == 0 || vals[0] > 0xff || vals[1] > 0xff || vals[2] > 0xffff {
			return nil
		}
		return net.IPv4(byte(vals[0]), byte(vals[1]), byte(vals[2]>>8), byte(vals[2])).To4()
	case 2:
		// Ignore plain small floats like "1.5" unless non-decimal or second part >= 256.
		if (!anyNonDec && vals[1] < 256) || vals[0] == 0 || vals[0] > 0xff || vals[1] > 0xffffff {
			return nil
		}
		return net.IPv4(byte(vals[0]), byte(vals[1]>>16), byte(vals[1]>>8), byte(vals[1])).To4()
	}
	return nil
}

func parseInetAtonPart(s string) (uint64, bool, bool) {
	if s == "" {
		return 0, false, false
	}
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		hexPart := s[2:]
		if hexPart == "" || len(hexPart) > 8 {
			return 0, false, false
		}
		v, err := strconv.ParseUint(hexPart, 16, 32)
		if err != nil {
			return 0, false, false
		}
		return v, true, true
	}
	if len(s) > 1 && s[0] == '0' {
		for i := 1; i < len(s); i++ {
			if s[i] < '0' || s[i] > '7' {
				return 0, false, false
			}
		}
		v, err := strconv.ParseUint(s[1:], 8, 32)
		if err != nil {
			return 0, false, false
		}
		return v, true, true
	}
	if !isAllDigits(s) {
		return 0, false, false
	}
	v, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		return 0, false, false
	}
	return v, false, true
}

func isAllDigits(s string) bool {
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

func validateTargetWithDNS(r *roe.RoE, target string, checkDomain func(string) (Verdict, string, string)) (Verdict, string, string) {
	t := strings.TrimSpace(target)
	if t == "" {
		return VerdictAllow, "", ""
	}
	if strings.Contains(t, "/") {
		if ok, reason := r.IsCIDRAllowed(t); !ok {
			return VerdictDeny, "", reason
		}
		return VerdictAllow, "", ""
	}
	if ip := parseIPToken(t); ip != nil {
		if ip.IsLoopback() || ip.IsUnspecified() {
			return VerdictAllow, "", ""
		}
		if ok, reason := r.IsIPAllowed(ip); !ok {
			return VerdictDeny, "", reason
		}
		return VerdictAllow, "", ""
	}
	t = strings.TrimRight(t, ".")
	if strings.EqualFold(t, "localhost") {
		return VerdictAllow, "", ""
	}
	return checkDomain(t)
}

func looksLikeHostname(tok string, r *roe.RoE) bool {
	lower := strings.ToLower(tok)
	parts := strings.Split(lower, ".")
	if len(parts) < 2 {
		return false
	}
	ext := parts[len(parts)-1]
	// Reject version strings like v1.2 or 1.0.2 and non-alphabetic TLDs.
	if len(ext) < 2 {
		return false
	}
	for _, ch := range ext {
		if ch < 'a' || ch > 'z' {
			return false
		}
	}
	if knownDNSTLDs[ext] {
		return true
	}
	// Always honor any custom TLD explicitly configured in RoE scope/internal domains.
	if r != nil {
		for _, list := range [][]string{r.InScope, r.OutOfScope, r.InternalDomains} {
			for _, dom := range list {
				d := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(dom)), "*.")
				if d == "" || strings.Contains(d, "/") || net.ParseIP(d) != nil {
					continue
				}
				if dParts := strings.Split(d, "."); len(dParts) >= 2 && dParts[len(dParts)-1] == ext {
					return true
				}
			}
		}
	}
	return false
}
