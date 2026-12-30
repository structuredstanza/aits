package scrub

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"unicode/utf8"

	"github.com/aits/opsec/internal/roe"
)

// Options configures a Scrubber instance.
type Options struct {
	RoE         *roe.RoE
	MapPath     string
	HistoryPath string
	Policy      roe.CloudLLMPolicy
}

// Finding records a single hard-block, secret redaction, PII redaction, or pseudonymization.
type Finding struct {
	Type        string `json:"type"` // hard_block | secret | pii | pseudonym
	Rule        string `json:"rule"`
	Replacement string `json:"replacement,omitempty"`
}

// Result is returned by Scrubber.Scrub.
type Result struct {
	Blocked         bool      `json:"blocked"`
	Reason          string    `json:"reason,omitempty"`
	Scrubbed        string    `json:"scrubbed"`
	RedactionsCount int       `json:"redactions_count"`
	PseudonymsCount int       `json:"pseudonyms_count"`
	Findings        []Finding `json:"findings,omitempty"`
}

// mapData is the 0600 on-disk reversible pseudonymization map.
// Secrets are NEVER stored in this structure.
type mapData struct {
	Version  int               `json:"version"`
	Counters map[string]int    `json:"counters"`
	Forward  map[string]string `json:"forward"` // category|canonical_real -> alias (e.g. "IP|10.10.20.14" -> "IP_01")
	Reverse  map[string]string `json:"reverse"` // alias -> original real value (e.g. "IP_01" -> "10.10.20.14")
}

// historyStore mirrors aits-hist's .aits-history.json format.
type historyStore struct {
	Creds []struct {
		Username string `json:"username"`
		Password string `json:"password"`
		NTHash   string `json:"nt_hash"`
		Domain   string `json:"domain"`
	} `json:"creds"`
	Hosts []struct {
		IP       string `json:"ip"`
		Hostname string `json:"hostname"`
	} `json:"hosts"`
}

// Scrubber performs fail-closed Cloud LLM egress scrubbing and reversible pseudonymization.
type Scrubber struct {
	mu      sync.Mutex
	roe     *roe.RoE
	policy  roe.CloudLLMPolicy
	mapPath string

	data *mapData

	// Dynamic engagement context (from RoE + aits-hist)
	knownSecrets    []string // irreversibly redacted, NEVER persisted to map
	knownUsers      []string
	knownHosts      []string
	knownDomains    []string
	knownClients    []string
	customRegexes   []*regexp.Regexp
	dynRegexCache   *lruCache[string, *regexp.Regexp]
	redactionSeq    int
	secretCache     *lruCache[[32]byte, string] // in-memory per-run dedup only (hashed, bounded LRU), never written to disk
	reverseGen      uint64
	rehydrateGen    uint64
	rehydrateRe     *regexp.Regexp
}

const (
	maxSecretCacheEntries   = 4096
	maxDynRegexCacheEntries = 2048
)

// New initializes a Scrubber, loading any existing pseudonym map and optional aits-hist context.
func New(opts Options) (*Scrubber, error) {
	policy := roe.CloudLLMPolicy(strings.ToLower(strings.TrimSpace(string(opts.Policy))))
	if policy == "" && opts.RoE != nil {
		policy = roe.CloudLLMPolicy(strings.ToLower(strings.TrimSpace(string(opts.RoE.CloudLLMPolicy))))
	}
	if policy == "" {
		policy = roe.CloudPolicyPseudonymize
	}
	switch policy {
	case roe.CloudPolicyLocalOnly, roe.CloudPolicyPseudonymize, roe.CloudPolicyRedactOnly:
	default:
		// Fail closed on unrecognized policy values instead of silently allowing egress.
		policy = roe.CloudPolicyLocalOnly
	}

	s := &Scrubber{
		roe:     opts.RoE,
		policy:  policy,
		mapPath: strings.TrimSpace(opts.MapPath),
		data: &mapData{
			Version:  1,
			Counters: make(map[string]int),
			Forward:  make(map[string]string),
			Reverse:  make(map[string]string),
		},
		dynRegexCache: newLRUCache[string, *regexp.Regexp](maxDynRegexCacheEntries),
		secretCache:   newLRUCache[[32]byte, string](maxSecretCacheEntries),
	}

	if opts.RoE != nil {
		s.knownClients = append(s.knownClients, opts.RoE.ClientNames...)
		s.knownDomains = append(s.knownDomains, opts.RoE.InternalDomains...)
		s.customRegexes = append(s.customRegexes, opts.RoE.CompiledCustomRegex()...)
	}

	if s.mapPath != "" {
		if err := s.loadMapUnlocked(); err != nil {
			return nil, err
		}
	}

	if strings.TrimSpace(opts.HistoryPath) != "" {
		if err := s.LoadHistory(opts.HistoryPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}

	return s, nil
}

// LoadHistory ingests credentials and hosts from an aits-hist .aits-history.json file.
func (s *Scrubber) LoadHistory(path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil
	}
	var hs historyStore
	if err := json.Unmarshal(raw, &hs); err != nil {
		return fmt.Errorf("parse history %s: %w", path, err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	for _, c := range hs.Creds {
		if pw := strings.TrimSpace(c.Password); len(pw) >= 4 {
			s.knownSecrets = appendUnique(s.knownSecrets, pw)
		}
		if nt := strings.TrimSpace(c.NTHash); len(nt) >= 16 {
			s.knownSecrets = appendUnique(s.knownSecrets, nt)
		}
		if u := strings.TrimSpace(c.Username); len(u) >= 2 {
			s.knownUsers = appendUnique(s.knownUsers, u)
		}
		if d := strings.TrimSpace(c.Domain); strings.Contains(d, ".") {
			s.knownDomains = appendUnique(s.knownDomains, d)
		}
	}
	for _, h := range hs.Hosts {
		if hn := strings.TrimSpace(h.Hostname); len(hn) >= 2 {
			s.knownHosts = appendUnique(s.knownHosts, hn)
		}
	}
	return nil
}

// Hard-block detectors for raw sensitive dumps.
var (
	rePEMPrivateKey = regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----`)
	reSecretsDumpLn = regexp.MustCompile(`(?m)^[^\s:]{1,128}:\d+:[a-fA-F0-9]{32}:[a-fA-F0-9]{32}:::`)
	reKerbDumpLn    = regexp.MustCompile(`(?m)^[^\s:]{1,128}:aes(?:256|128)-cts-hmac-sha1-96:[a-fA-F0-9]{32,}`)
	reNTDSMarker    = regexp.MustCompile(`(?i)(?:dumping domain credentials.*lmhash:nthash|ntds\.dit\b.*(?:hash|drsuapi|bootkey|pek|aes256|secretsdump)|drsuapi.*dumping)`)
	reCCacheBase64  = regexp.MustCompile(`(?is)(?:\.ccache|krb5cc|krbtgt)[\s\S]{0,240}?(?:BQQ[A-Za-z0-9+/=]{24,}|doI[A-Za-z0-9+/=]{40,})`)
	reLSASSDump     = regexp.MustCompile(`(?i)(?:TURNUJOn|lsass\.dmp.*(?:base64|raw|minidump|sekurlsa::minidump))`)
	rePypykatzBlock = regexp.MustCompile(`(?im)(?:==\s*LogonSession\s*==|^\s*sekurlsa::|\bmsv\s*:[\s\S]{0,400}?\b(?:NT|LM|SHA1)\s*:\s*[a-f0-9]{32})`)
	reLabeledNTLine = regexp.MustCompile(`(?im)^\s*NT\s*:\s*[a-f0-9]{32}\b`)
)

func checkHardBlocks(text string) (string, string, bool) {
	if rePEMPrivateKey.MatchString(text) {
		return "pem_private_key", "hard-blocked: raw PEM private key detected; never send private keys to Cloud LLMs", true
	}
	if matches := reSecretsDumpLn.FindAllString(text, 3); len(matches) >= 3 {
		return "secretsdump_block", "hard-blocked: multi-line secretsdump NTLM hash block detected", true
	}
	if matches := reKerbDumpLn.FindAllString(text, 2); len(matches) >= 2 {
		return "kerberos_key_dump", "hard-blocked: multi-line Kerberos key dump block detected", true
	}
	if rePypykatzBlock.MatchString(text) || len(reLabeledNTLine.FindAllString(text, 2)) >= 2 || hasCredentialCluster(text) {
		return "lsass_credential_dump", "hard-blocked: structured LSASS/credential dump cluster detected", true
	}
	if reNTDSMarker.MatchString(text) || strings.Contains(text, "\xef\xcd\xab\x89") {
		return "ntds_dit_dump", "hard-blocked: raw NTDS.dit credential dump artifact detected", true
	}
	if strings.Contains(text, "\x05\x04") && strings.Contains(strings.ToLower(text), "krbtgt") {
		return "ccache_binary", "hard-blocked: raw binary Kerberos .ccache ticket detected", true
	}
	if reCCacheBase64.MatchString(text) {
		return "ccache_base64", "hard-blocked: base64-encoded Kerberos .ccache/.kirbi ticket detected", true
	}
	if strings.Contains(text, "MDMP\x93\xa7") || reLSASSDump.MatchString(text) {
		return "lsass_raw_dump", "hard-blocked: raw LSASS minidump artifact detected", true
	}
	return "", "", false
}

type secretRule struct {
	name     string
	kind     string // "secret" | "pii"
	re       *regexp.Regexp
	groupIdx int // 0 = full match, >0 = capture group to redact
}

var secretRules = []secretRule{
	{name: "aws_access_key", kind: "secret", re: regexp.MustCompile(`\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b`)},
	{name: "github_token", kind: "secret", re: regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b`)},
	{name: "slack_token", kind: "secret", re: regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z-]{10,}\b`)},
	{name: "stripe_key", kind: "secret", re: regexp.MustCompile(`\b(?:sk|rk|pk)_live_[0-9A-Za-z]{16,}\b`)},
	{name: "anthropic_key", kind: "secret", re: regexp.MustCompile(`\bsk-ant-[A-Za-z0-9\-_]{20,}\b`)},
	{name: "openai_key", kind: "secret", re: regexp.MustCompile(`\bsk-(?:proj-)?[A-Za-z0-9\-_]{20,}\b`)},
	{name: "google_api_key", kind: "secret", re: regexp.MustCompile(`\bAIza[0-9A-Za-z\-_]{35}\b`)},
	{name: "jwt_token", kind: "secret", re: regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)},
	{name: "net_ntlmv2_hash", kind: "secret", re: regexp.MustCompile(`\b[^\s:]{1,64}::[^\s:]{1,64}:[a-fA-F0-9]{16}:[a-fA-F0-9]{32}:[a-fA-F0-9]{32,}\b`)},
	{name: "ntlm_hash_pair", kind: "secret", re: regexp.MustCompile(`\b[a-fA-F0-9]{32}:[a-fA-F0-9]{32}\b`)},
	{name: "labeled_nt_hash", kind: "secret", re: regexp.MustCompile(`(?i)(?:ntlm|nt_hash|nthash|lmhash|hash|\bnt|\blm)\s*[:=]\s*([a-fA-F0-9]{32})\b`), groupIdx: 1},
	{name: "kerberos_roast_hash", kind: "secret", re: regexp.MustCompile(`\$krb5(?:tgs|asrep)\$\d+\$[^\s'"]+`)},
	{name: "db_connection_uri", kind: "secret", re: regexp.MustCompile(`(?i)\b(?:postgres|postgresql|mysql|mongodb|mongodb\+srv|redis|amqp|mssql)://[^\s'"<>]+`)},
	{name: "url_inline_cred", kind: "secret", re: regexp.MustCompile(`(?i)\b(?:https?|ftp|sftp|ldaps?|smb|ssh|rdp|winrm)://[^\s:/@'"]+:([^\s/'"<>]+)@[^\s/@'"<>]+`), groupIdx: 1},
	{name: "cli_basic_auth_flag", kind: "secret", re: regexp.MustCompile(`(?:^|\s)(?:-u|--user|--proxy-user)(?:\s+|=)['"]?[^\s:'"]+:([^\s'"]+)['"]?`), groupIdx: 1},
	{name: "cli_percent_auth_flag", kind: "secret", re: regexp.MustCompile(`(?:^|\s)(?:-U|--user)(?:\s+|=)['"]?[^\s%'"]+%([^\s'"]+)['"]?`), groupIdx: 1},
	{name: "bearer_token", kind: "secret", re: regexp.MustCompile(`(?i)\b(?:Bearer|Basic)\s+([A-Za-z0-9\-._~+/=]{12,})`), groupIdx: 1},
	{name: "generic_secret_kv", kind: "secret", re: regexp.MustCompile(`(?i)\b(?:[A-Za-z0-9_-]*_)?(?:password|passwd|pwd|secret|api_key|apikey|access_token|auth_token|client_secret|aws_secret_access_key|secret_key|private_key|signing_key)\b['"]?\s*[:=]\s*['"]?([^\s'",;]{6,})['"]?`), groupIdx: 1},
}

type validatedPIIRule struct {
	name     string
	re       *regexp.Regexp
	validate func(string) bool
}

var corePIIRules = []validatedPIIRule{
	{name: "pii_credit_card", re: reCreditCard, validate: ValidateLuhn},
	{name: "pii_iban", re: reIBAN, validate: ValidateIBAN},
	{name: "pii_ssn", re: reUSSSN, validate: ValidateUSSSN},
	{name: "pii_email", re: reEmail, validate: ValidateEmail},
	{name: "pii_mac", re: reMAC, validate: ValidateMAC},
	{name: "pii_phone", re: rePhone, validate: ValidatePhone},
}

var skipPresidioEntities = map[string]bool{
	"DATE_TIME":     true,
	"UUID":          true,
	"IP_ADDRESS":    true,
	"EMAIL_ADDRESS": true,
	"MAC_ADDRESS":   true,
	"US_SSN":        true,
}

var (
	reCandidateToken       = regexp.MustCompile(`[A-Za-z0-9+/_\-]{20,}={0,2}`)
	reIPv4                 = regexp.MustCompile(`\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b`)
	reDomainBackslashUser  = regexp.MustCompile(`\b([A-Za-z0-9._\-]{2,32})\\([A-Za-z0-9._\-]{2,64})\b`)
	rePlaceholder          = regexp.MustCompile(`^(?:\[REDACTED_SECRET_\d+\]|(?:IP|HOST|DOMAIN|USER|CLIENT)_\d+)$`)
	reHexOnly              = regexp.MustCompile(`^[a-fA-F0-9]+$`)
	reUUID                 = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	reUUIDInText           = regexp.MustCompile(`\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b`)
	rePresidioBenignPrefix = regexp.MustCompile(`(?i)(?:max-age|uptime_sec|content-length|cache-control|age|port|pid|uid|gid|ttl|timeout|expires|timestamp|epoch|x-amz-cf-pop|x-request-id|x-correlation-id|cf-ray|etag)["']?\s*[:=]\s*["']?$`)
	reDNSSECLine           = regexp.MustCompile(`(?i)(?:\bIN\s+(?:RRSIG|DS|DNSKEY|NSEC3|TLSA)\b|^\s*(?:RRSIG|DNSKEY|NSEC3)\s+\d+\s|\bRRSIG\s|\bDS\s+\d+\s+\d+\s+\d+\s)`)
	reChecksumLine         = regexp.MustCompile(`^[a-f0-9]{32}(?:[a-f0-9]{8}|[a-f0-9]{32}|[a-f0-9]{64}|[a-f0-9]{96})?\s+\*?\S+`)
	reGitCommitRef         = regexp.MustCompile(`(?i)(?:^|\s)(?:commit|tree|parent|merge)\s+[a-f0-9]{40}\b`)
	reSecretLineLabel      = regexp.MustCompile(`(?i)(?:^|[^a-z0-9])(?:secret|password|passwd|pwd|token|api[_-]?key|apikey|auth|bearer|ntlm|nt_hash|nthash|lmhash|private[_-]?key|signing[_-]?key|access[_-]?key)(?:$|[^a-z0-9])`)
	reHashPrefixBefore     = regexp.MustCompile(`(?i)(?:sha256|sha384|sha512|sha1|md5|blake2b|blake3|h1)\s*[:=-]\s*['"]?$`)
	reVersionPrefixBefore  = regexp.MustCompile(`(?i)(?:^|[\s(,;{["'])(?:version|ver|release|openssl|libssl|libcrypto|schema|oid|artifact|pkg|chart|maven|gradle|tag|build_version|app_version|pkg_version|image_tag|runtime_version)[\s/_:=@"'\-]+v?$`)
	reSemverSuffixAfter    = regexp.MustCompile(`(?i)^-(?:alpha|beta|rc|dev|snapshot|final|patch|pre|post)\b`)
)

var nonSecretCDNHeaderPrefixes = []string{
	"x-amz-cf-id:",
	"x-amzn-trace-id:",
	"x-cloud-trace-context:",
	"x-trace-id:",
	"x-b3-traceid:",
	"x-b3-spanid:",
	"x-b3-parentspanid:",
	"traceparent:",
	"tracestate:",
	"cf-ray:",
	"via:",
	"etag:",
	"x-request-id:",
	"x-correlation-id:",
	"x-fastly-request-id:",
	"x-served-by:",
	"x-timer:",
}

var integrityLineKeywords = []string{
	"sha256sum",
	"sha384sum",
	"md5sum",
	"sha1sum",
	"sha512sum",
	"shasum",
	"sha256:",
	"sha256-",
	"sha384:",
	"sha384-",
	"sha1:",
	"md5:",
	"sha512:",
	"sha512-",
	"h1:",
	"checksum",
	"digest",
	"fingerprint",
	"integrity",
	"commit ",
}

// Scrub processes outbound text according to the configured CloudLLMPolicy.
func (s *Scrubber) Scrub(text string) Result {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.policy == roe.CloudPolicyLocalOnly {
		return Result{
			Blocked: true,
			Reason:  "cloud_llm_policy is local_only; outbound Cloud LLM transmission is denied",
			Findings: []Finding{{
				Type: "hard_block",
				Rule: "local_only_policy",
			}},
		}
	}

	if rule, reason, blocked := checkHardBlocks(text); blocked {
		return Result{
			Blocked: true,
			Reason:  reason,
			Findings: []Finding{{
				Type: "hard_block",
				Rule: rule,
			}},
		}
	}

	out := text
	var findings []Finding
	redactions := 0
	pseudonyms := 0

	nextSecretPlaceholder := func(secret string) string {
		sum := sha256.Sum256([]byte(secret))
		if existing, ok := s.secretCache.Get(sum); ok {
			return existing
		}
		s.redactionSeq++
		ph := fmt.Sprintf("[REDACTED_SECRET_%02d]", s.redactionSeq)
		s.secretCache.Put(sum, ph)
		return ph
	}

	// 1. Dynamic known secrets from aits-hist (longest-first, irreversible)
	sortedSecrets := append([]string(nil), s.knownSecrets...)
	sort.Slice(sortedSecrets, func(i, j int) bool { return len(sortedSecrets[i]) > len(sortedSecrets[j]) })
	for _, sec := range sortedSecrets {
		if sec == "" || !strings.Contains(out, sec) {
			continue
		}
		ph := nextSecretPlaceholder(sec)
		count := strings.Count(out, sec)
		out = strings.ReplaceAll(out, sec, ph)
		redactions += count
		findings = append(findings, Finding{Type: "secret", Rule: "aits_hist_secret", Replacement: ph})
	}

	// 2. Custom RoE regexes (irreversible)
	for i, re := range s.customRegexes {
		out = re.ReplaceAllStringFunc(out, func(m string) string {
			if isAlreadyScrubbed(m) {
				return m
			}
			ph := nextSecretPlaceholder(m)
			redactions++
			findings = append(findings, Finding{Type: "secret", Rule: fmt.Sprintf("custom_regex_%d", i+1), Replacement: ph})
			return ph
		})
	}

	// 3. Built-in Gitleaks/TruffleHog-style secret regexes
	for _, rule := range secretRules {
		if rule.groupIdx == 0 {
			out = rule.re.ReplaceAllStringFunc(out, func(m string) string {
				if isAlreadyScrubbed(m) {
					return m
				}
				ph := nextSecretPlaceholder(m)
				redactions++
				findings = append(findings, Finding{Type: rule.kind, Rule: rule.name, Replacement: ph})
				return ph
			})
		} else {
			out = replaceSubmatch(out, rule.re, rule.groupIdx, func(m string) string {
				if isAlreadyScrubbed(m) {
					return m
				}
				ph := nextSecretPlaceholder(m)
				redactions++
				findings = append(findings, Finding{Type: rule.kind, Rule: rule.name, Replacement: ph})
				return ph
			})
		}
	}

	// 3a. Core PII patterns with pure-Go checksum/format validators
	for _, rule := range corePIIRules {
		if rule.name == "pii_phone" {
			// Avoid partial matches inside longer hyphen/space-separated numbers (e.g. CC or IBAN).
			idxs := rule.re.FindAllStringIndex(out, -1)
			if len(idxs) > 0 {
				var b strings.Builder
				last := 0
				for _, loc := range idxs {
					start, end := loc[0], loc[1]
					if start < last {
						continue
					}
					if start > 0 && (out[start-1] == '-' || out[start-1] == '.' || (out[start-1] >= '0' && out[start-1] <= '9')) {
						continue
					}
					if end < len(out) && (out[end] == '-' || out[end] == '.' || (out[end] >= '0' && out[end] <= '9')) {
						continue
					}
					m := out[start:end]
					if isAlreadyScrubbed(m) || (rule.validate != nil && !rule.validate(m)) {
						continue
					}
					ph := nextSecretPlaceholder(m)
					redactions++
					findings = append(findings, Finding{Type: "pii", Rule: rule.name, Replacement: ph})
					b.WriteString(out[last:start])
					b.WriteString(ph)
					last = end
				}
				if last > 0 {
					b.WriteString(out[last:])
					out = b.String()
				}
			}
			continue
		}
		if rule.name == "pii_mac" {
			// Avoid greedily slicing 6-byte chunks out of longer colon/hyphen/dot-separated hex sequences
			// such as 16-byte X.509 certificate serial numbers or 20-byte SHA-1 thumbprints.
			idxs := rule.re.FindAllStringIndex(out, -1)
			if len(idxs) > 0 {
				var b strings.Builder
				last := 0
				for _, loc := range idxs {
					start, end := loc[0], loc[1]
					if start < last {
						continue
					}
					m := out[start:end]
					if start > 0 && (out[start-1] == ':' || isHexByte(out[start-1]) || (strings.ContainsRune(m, '-') && out[start-1] == '-') || (strings.ContainsRune(m, '.') && out[start-1] == '.')) {
						continue
					}
					if end < len(out) && (out[end] == ':' || isHexByte(out[end]) || (strings.ContainsRune(m, '-') && out[end] == '-') || (strings.ContainsRune(m, '.') && out[end] == '.')) {
						continue
					}
					if isAlreadyScrubbed(m) || (rule.validate != nil && !rule.validate(m)) {
						continue
					}
					ph := nextSecretPlaceholder(m)
					redactions++
					findings = append(findings, Finding{Type: "pii", Rule: rule.name, Replacement: ph})
					b.WriteString(out[last:start])
					b.WriteString(ph)
					last = end
				}
				if last > 0 {
					b.WriteString(out[last:])
					out = b.String()
				}
			}
			continue
		}
		out = rule.re.ReplaceAllStringFunc(out, func(m string) string {
			if isAlreadyScrubbed(m) {
				return m
			}
			if rule.validate != nil && !rule.validate(m) {
				return m
			}
			ph := nextSecretPlaceholder(m)
			redactions++
			findings = append(findings, Finding{Type: "pii", Rule: rule.name, Replacement: ph})
			return ph
		})
	}

	// 3b. Generated 222 Gitleaks rules with fast keyword pre-filtering + entropy threshold
	lowerOut := strings.ToLower(out)
	for _, rule := range gitleaksRules {
		if rule.Regex == nil {
			continue
		}
		if len(rule.Keywords) > 0 && !containsAnyKeyword(lowerOut, rule.Keywords) {
			continue
		}
		changed := false
		out = replaceSubmatch(out, rule.Regex, rule.SecretGroup, func(m string) string {
			if isAlreadyScrubbed(m) {
				return m
			}
			if rule.Entropy > 0 && ShannonEntropy(m) < rule.Entropy {
				return m
			}
			ph := nextSecretPlaceholder(m)
			redactions++
			changed = true
			findings = append(findings, Finding{Type: "secret", Rule: "gitleaks:" + rule.ID, Replacement: ph})
			return ph
		})
		if changed {
			lowerOut = strings.ToLower(out)
		}
	}

	// 3c. Generated RE2-safe Presidio patterns with fast word-boundary context pre-filtering
	var uuidSpans [][]int
	uuidSpansReady := false
	for _, p := range presidioPatterns {
		if skipPresidioEntities[p.Entity] || p.Regex == nil {
			continue
		}
		if len(p.Context) > 0 {
			if !containsAnyContextWord(lowerOut, p.Context) {
				continue
			}
		} else if p.Score < 0.5 {
			continue
		}
		idxs := p.Regex.FindAllStringIndex(out, -1)
		if len(idxs) == 0 {
			continue
		}
		if !uuidSpansReady {
			uuidSpans = reUUIDInText.FindAllStringIndex(out, -1)
			uuidSpansReady = true
		}
		var b strings.Builder
		last := 0
		changed := false
		for _, loc := range idxs {
			start, end := loc[0], loc[1]
			if start < last {
				continue
			}
			m := out[start:end]
			if isAlreadyScrubbed(m) || overlapsSpan(start, end, uuidSpans) {
				continue
			}
			lineStart := strings.LastIndexByte(out[:start], '\n') + 1
			if rePresidioBenignPrefix.MatchString(out[lineStart:start]) {
				continue
			}
			if p.Entity == "US_DRIVER_LICENSE" {
				if len(m) < 4 {
					continue
				}
				if (start > 0 && out[start-1] == '-') || (end < len(out) && out[end] == '-') {
					continue
				}
			}
			ph := nextSecretPlaceholder(m)
			redactions++
			changed = true
			findings = append(findings, Finding{Type: "pii", Rule: "presidio:" + strings.ToLower(p.Entity), Replacement: ph})
			b.WriteString(out[last:start])
			b.WriteString(ph)
			last = end
		}
		if changed {
			b.WriteString(out[last:])
			out = b.String()
			lowerOut = strings.ToLower(out)
			uuidSpansReady = false
		}
	}

	// 4. Shannon entropy scanner for uncategorized high-entropy secrets
	if idxs := reCandidateToken.FindAllStringIndex(out, -1); len(idxs) > 0 {
		var b strings.Builder
		last := 0
		for _, loc := range idxs {
			start, end := loc[0], loc[1]
			if start < last {
				continue
			}
			tok := out[start:end]
			if isAlreadyScrubbed(tok) || shouldSkipEntropy(tok) || !isHighEntropySecret(tok) {
				continue
			}
			if shouldSkipEntropyContext(out, start, end, tok) {
				continue
			}
			ph := nextSecretPlaceholder(tok)
			redactions++
			findings = append(findings, Finding{Type: "secret", Rule: "high_entropy", Replacement: ph})
			b.WriteString(out[last:start])
			b.WriteString(ph)
			last = end
		}
		if last > 0 {
			b.WriteString(out[last:])
			out = b.String()
		}
	}

	// 5. Reversible pseudonymization (when policy == pseudonymize)
	mapDirty := false
	var mapSnapshot *mapData
	var unlockMap func()
	if s.policy == roe.CloudPolicyPseudonymize {
		if s.mapPath != "" {
			var err error
			unlockMap, err = s.lockMapFile()
			if err != nil {
				return Result{
					Blocked: true,
					Reason:  fmt.Sprintf("fail-closed: persist pseudonym map: %v", err),
				}
			}
			// Reload/merge disk mappings BEFORE allocating aliases so concurrent processes never collide.
			if err := s.mergeDiskMapLocked(); err != nil {
				unlockMap()
				return Result{
					Blocked: true,
					Reason:  fmt.Sprintf("fail-closed: persist pseudonym map: %v", err),
				}
			}
			mapSnapshot = cloneMapData(s.data)
		}
		// 5a. Client names (longest first, case-insensitive)
		clients := append([]string(nil), s.knownClients...)
		sort.Slice(clients, func(i, j int) bool { return len(clients[i]) > len(clients[j]) })
		for _, client := range clients {
			if strings.TrimSpace(client) == "" {
				continue
			}
			re := s.compiledDynRegex(wordBoundPattern(client, true))
			out = re.ReplaceAllStringFunc(out, func(m string) string {
				alias := s.aliasUnlocked("CLIENT", strings.ToLower(client), client)
				mapDirty = true
				pseudonyms++
				findings = append(findings, Finding{Type: "pseudonym", Rule: "client", Replacement: alias})
				return alias
			})
		}

		// 5b. FQDNs under internal domains (e.g. dc01.acme.local -> HOST_01) BEFORE bare internal domains
		domains := append([]string(nil), s.knownDomains...)
		sort.Slice(domains, func(i, j int) bool { return len(domains[i]) > len(domains[j]) })
		for _, dom := range domains {
			d := strings.ToLower(strings.TrimSpace(dom))
			if d == "" {
				continue
			}
			reHost := s.compiledDynRegex(`(?i)\b([a-z0-9][a-z0-9\-]*(?:\.[a-z0-9][a-z0-9\-]*)*\.` + regexp.QuoteMeta(d) + `)\b`)
			out = reHost.ReplaceAllStringFunc(out, func(m string) string {
				alias := s.aliasUnlocked("HOST", strings.ToLower(m), m)
				mapDirty = true
				pseudonyms++
				findings = append(findings, Finding{Type: "pseudonym", Rule: "host", Replacement: alias})
				return alias
			})
		}

		// 5c. Known hostnames from aits-hist (longest first)
		hosts := append([]string(nil), s.knownHosts...)
		sort.Slice(hosts, func(i, j int) bool { return len(hosts[i]) > len(hosts[j]) })
		for _, host := range hosts {
			if strings.TrimSpace(host) == "" {
				continue
			}
			re := s.compiledDynRegex(wordBoundPattern(host, true))
			out = re.ReplaceAllStringFunc(out, func(m string) string {
				alias := s.aliasUnlocked("HOST", strings.ToLower(host), m)
				mapDirty = true
				pseudonyms++
				findings = append(findings, Finding{Type: "pseudonym", Rule: "host", Replacement: alias})
				return alias
			})
		}

		// 5d. Internal domains (longest first)
		for _, dom := range domains {
			d := strings.TrimSpace(dom)
			if d == "" {
				continue
			}
			re := s.compiledDynRegex(`(?i)\b` + regexp.QuoteMeta(d) + `\b`)
			out = re.ReplaceAllStringFunc(out, func(m string) string {
				alias := s.aliasUnlocked("DOMAIN", strings.ToLower(d), d)
				mapDirty = true
				pseudonyms++
				findings = append(findings, Finding{Type: "pseudonym", Rule: "domain", Replacement: alias})
				return alias
			})
		}

		// 5e. IPv4 and IPv6 addresses (excluding loopback, unspecified, OIDs, version quads, and colon-hex cert fingerprints)
		if idxs := reIPv4.FindAllStringIndex(out, -1); len(idxs) > 0 {
			var b strings.Builder
			last := 0
			for _, loc := range idxs {
				start, end := loc[0], loc[1]
				if start < last {
					continue
				}
				if isNonIPIPv4Context(out, start, end) {
					continue
				}
				ipStr := out[start:end]
				if strings.HasPrefix(ipStr, "0.") || !ValidateIPv4(ipStr) {
					continue
				}
				alias := s.aliasUnlocked("IP", ipStr, ipStr)
				mapDirty = true
				pseudonyms++
				findings = append(findings, Finding{Type: "pseudonym", Rule: "ip", Replacement: alias})
				b.WriteString(out[last:start])
				b.WriteString(alias)
				last = end
			}
			if last > 0 {
				b.WriteString(out[last:])
				out = b.String()
			}
		}
		if idxs := reIPv6.FindAllStringIndex(out, -1); len(idxs) > 0 {
			var b strings.Builder
			last := 0
			for _, loc := range idxs {
				start, end := loc[0], loc[1]
				if start < last {
					continue
				}
				if start > 0 && (out[start-1] == ':' || isAlnumByte(out[start-1])) {
					continue
				}
				if end < len(out) && (out[end] == ':' || isAlnumByte(out[end])) {
					continue
				}
				ipStr := out[start:end]
				if isColonHexFingerprint(ipStr) || !ValidateIPv6(ipStr) {
					continue
				}
				alias := s.aliasUnlocked("IP", strings.ToLower(ipStr), ipStr)
				mapDirty = true
				pseudonyms++
				findings = append(findings, Finding{Type: "pseudonym", Rule: "ip", Replacement: alias})
				b.WriteString(out[last:start])
				b.WriteString(alias)
				last = end
			}
			if last > 0 {
				b.WriteString(out[last:])
				out = b.String()
			}
		}

		// 5f. Known usernames from aits-hist
		users := append([]string(nil), s.knownUsers...)
		sort.Slice(users, func(i, j int) bool { return len(users[i]) > len(users[j]) })
		for _, user := range users {
			if strings.TrimSpace(user) == "" {
				continue
			}
			re := s.compiledDynRegex(wordBoundPattern(user, false))
			out = re.ReplaceAllStringFunc(out, func(m string) string {
				alias := s.aliasUnlocked("USER", strings.ToLower(user), user)
				mapDirty = true
				pseudonyms++
				findings = append(findings, Finding{Type: "pseudonym", Rule: "user", Replacement: alias})
				return alias
			})
		}

		// 5g. DOMAIN\username patterns
		out = replaceSubmatch(out, reDomainBackslashUser, 2, func(u string) string {
			if isAlreadyScrubbed(u) {
				return u
			}
			alias := s.aliasUnlocked("USER", strings.ToLower(u), u)
			mapDirty = true
			pseudonyms++
			findings = append(findings, Finding{Type: "pseudonym", Rule: "user", Replacement: alias})
			return alias
		})
	}

	if mapDirty && s.mapPath != "" {
		if err := s.writeMapLocked(); err != nil {
			if unlockMap != nil {
				unlockMap()
			}
			if mapSnapshot != nil {
				s.data = mapSnapshot
				s.reverseGen++
			}
			return Result{
				Blocked: true,
				Reason:  fmt.Sprintf("fail-closed: persist pseudonym map: %v", err),
			}
		}
	}
	if unlockMap != nil {
		unlockMap()
	}

	return Result{
		Blocked:         false,
		Scrubbed:        out,
		RedactionsCount: redactions,
		PseudonymsCount: pseudonyms,
		Findings:        findings,
	}
}

func isAlnumByte(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func isNonIPIPv4Context(text string, start, end int) bool {
	if start > 0 {
		prev := text[start-1]
		if prev == '.' || (prev >= '0' && prev <= '9') || prev == 'v' || prev == 'V' {
			return true
		}
	}
	if end < len(text) {
		next := text[end]
		if next == '.' || (next >= '0' && next <= '9') {
			return true
		}
		if next == '-' && reSemverSuffixAfter.MatchString(text[end:]) {
			return true
		}
	}
	lineStart := strings.LastIndexByte(text[:start], '\n') + 1
	if reVersionPrefixBefore.MatchString(text[lineStart:start]) {
		return true
	}
	// Maven/Gradle/Docker coordinate version quads like `org.apache.lib:artifact:1.2.3.4` or `pkg-1.2.3.4`
	if start > 0 && text[start-1] == ':' {
		prefix := text[lineStart : start-1]
		if colon := strings.LastIndexAny(prefix, " \t\"'("); colon >= 0 {
			prefix = prefix[colon+1:]
		}
		if strings.Contains(prefix, ":") && strings.Contains(prefix, ".") {
			return true
		}
	}
	return false
}

// Rehydrate restores pseudonymized aliases (IP_01, HOST_01, DOMAIN_01, USER_01, CLIENT_01)
// back to their real engagement values locally. Irreversible [REDACTED_SECRET_NN] tokens are untouched.
func (s *Scrubber) Rehydrate(text string) string {
	s.mu.Lock()
	defer s.mu.Unlock()

	if len(s.data.Reverse) == 0 {
		return text
	}

	if s.rehydrateRe == nil || s.rehydrateGen != s.reverseGen {
		aliases := make([]string, 0, len(s.data.Reverse))
		for alias := range s.data.Reverse {
			if alias != "" {
				aliases = append(aliases, alias)
			}
		}
		if len(aliases) == 0 {
			return text
		}
		// Match longest aliases first so IP_10 is matched before IP_1.
		sort.Slice(aliases, func(i, j int) bool {
			if len(aliases[i]) != len(aliases[j]) {
				return len(aliases[i]) > len(aliases[j])
			}
			return aliases[i] < aliases[j]
		})
		quoted := make([]string, len(aliases))
		for i, alias := range aliases {
			quoted[i] = regexp.QuoteMeta(alias)
		}
		s.rehydrateRe = regexp.MustCompile(`\b(?:` + strings.Join(quoted, "|") + `)\b`)
		s.rehydrateGen = s.reverseGen
	}

	return s.rehydrateRe.ReplaceAllStringFunc(text, func(alias string) string {
		if realVal, ok := s.data.Reverse[alias]; ok {
			return realVal
		}
		return alias
	})
}

// SaveMap atomically writes the reversible pseudonym map with 0600 permissions.
func (s *Scrubber) SaveMap() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.mapPath == "" {
		return nil
	}
	return s.saveMapUnlocked()
}

func (s *Scrubber) aliasUnlocked(category, canonicalKey, realVal string) string {
	fwdKey := category + "|" + canonicalKey
	if existing, ok := s.data.Forward[fwdKey]; ok {
		return existing
	}
	s.data.Counters[category]++
	alias := fmt.Sprintf("%s_%02d", category, s.data.Counters[category])
	s.data.Forward[fwdKey] = alias
	s.data.Reverse[alias] = realVal
	s.reverseGen++
	return alias
}

func (s *Scrubber) loadMapUnlocked() error {
	raw, err := os.ReadFile(s.mapPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read pseudonym map %s: %w", s.mapPath, err)
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil
	}
	var loaded mapData
	if err := json.Unmarshal(raw, &loaded); err != nil {
		return fmt.Errorf("parse pseudonym map %s: %w", s.mapPath, err)
	}
	if loaded.Counters == nil {
		loaded.Counters = make(map[string]int)
	}
	if loaded.Forward == nil {
		loaded.Forward = make(map[string]string)
	}
	if loaded.Reverse == nil {
		loaded.Reverse = make(map[string]string)
	}
	s.data = &loaded
	s.reverseGen++
	return nil
}

func cloneMapData(src *mapData) *mapData {
	if src == nil {
		return nil
	}
	dst := &mapData{
		Version:  src.Version,
		Counters: make(map[string]int, len(src.Counters)),
		Forward:  make(map[string]string, len(src.Forward)),
		Reverse:  make(map[string]string, len(src.Reverse)),
	}
	for k, v := range src.Counters {
		dst.Counters[k] = v
	}
	for k, v := range src.Forward {
		dst.Forward[k] = v
	}
	for k, v := range src.Reverse {
		dst.Reverse[k] = v
	}
	return dst
}

func (s *Scrubber) lockMapFile() (func(), error) {
	dir := filepath.Dir(s.mapPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create map dir: %w", err)
	}

	lockPath := s.mapPath + ".lock"
	lockFile, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open map lock: %w", err)
	}
	if err := syscall.Flock(int(lockFile.Fd()), syscall.LOCK_EX); err != nil {
		_ = lockFile.Close()
		return nil, fmt.Errorf("lock pseudonym map: %w", err)
	}
	return func() {
		_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
		_ = lockFile.Close()
	}, nil
}

func (s *Scrubber) saveMapUnlocked() error {
	snapshot := cloneMapData(s.data)
	restoreOnErr := func(err error) error {
		if snapshot != nil {
			s.data = snapshot
			s.reverseGen++
		}
		return err
	}

	unlock, err := s.lockMapFile()
	if err != nil {
		return restoreOnErr(err)
	}
	defer unlock()

	// Reload and merge any concurrent mappings written by another process before atomic rename.
	if err := s.mergeDiskMapLocked(); err != nil {
		return restoreOnErr(err)
	}
	if err := s.writeMapLocked(); err != nil {
		return restoreOnErr(err)
	}
	return nil
}

func (s *Scrubber) writeMapLocked() error {
	dir := filepath.Dir(s.mapPath)
	payload, err := json.MarshalIndent(s.data, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal pseudonym map: %w", err)
	}
	payload = append(payload, '\n')

	tmp, err := os.CreateTemp(dir, ".aits-oracle-map-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp map: %w", err)
	}
	tmpPath := tmp.Name()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if _, err := tmp.Write(payload); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, s.mapPath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Chmod(s.mapPath, 0o600); err != nil {
		return err
	}
	return nil
}

func (s *Scrubber) mergeDiskMapLocked() error {
	raw, err := os.ReadFile(s.mapPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("reload pseudonym map %s: %w", s.mapPath, err)
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil
	}
	var disk mapData
	if err := json.Unmarshal(raw, &disk); err != nil {
		return fmt.Errorf("parse pseudonym map %s: %w", s.mapPath, err)
	}
	changed := false
	for cat, cnt := range disk.Counters {
		if cnt > s.data.Counters[cat] {
			s.data.Counters[cat] = cnt
		}
	}
	for fwdKey, alias := range disk.Forward {
		if _, exists := s.data.Forward[fwdKey]; !exists {
			if _, aliasUsed := s.data.Reverse[alias]; !aliasUsed {
				s.data.Forward[fwdKey] = alias
				if rv, ok := disk.Reverse[alias]; ok {
					s.data.Reverse[alias] = rv
					changed = true
				}
			}
		}
	}
	for alias, rv := range disk.Reverse {
		if _, exists := s.data.Reverse[alias]; !exists {
			s.data.Reverse[alias] = rv
			changed = true
		}
	}
	if changed {
		s.reverseGen++
	}
	return nil
}

// ShannonEntropy computes the Shannon entropy in bits per byte of s.
func ShannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	freq := make(map[byte]float64)
	for i := 0; i < len(s); i++ {
		freq[s[i]]++
	}
	n := float64(len(s))
	var ent float64
	for _, count := range freq {
		p := count / n
		ent -= p * math.Log2(p)
	}
	return ent
}

func isHighEntropySecret(tok string) bool {
	if len(tok) < 20 {
		return false
	}
	// Require mixed character classes for non-hex tokens to avoid flagging long CLI flags/identifiers
	hasUpper, hasLower, hasDigit := false, false, false
	for i := 0; i < len(tok); i++ {
		c := tok[i]
		switch {
		case c >= 'A' && c <= 'Z':
			hasUpper = true
		case c >= 'a' && c <= 'z':
			hasLower = true
		case c >= '0' && c <= '9':
			hasDigit = true
		}
	}
	ent := ShannonEntropy(tok)
	if reHexOnly.MatchString(tok) {
		return len(tok) >= 32 && hasDigit && (hasLower || hasUpper) && ent >= 3.5
	}
	return hasUpper && hasLower && hasDigit && ent >= 4.3
}

var unixPathPrefixes = []string{
	"usr/", "etc/", "var/", "home/", "opt/", "tmp/", "bin/", "sbin/", "lib/",
	"dev/", "proc/", "sys/", "root/", "mnt/", "srv/", "run/", "workspace/",
	"src/", "pkg/", "cmd/", "internal/", "node_modules/", "vendor/",
}

var pathFileExtensions = []string{
	".go", ".py", ".js", ".ts", ".yml", ".yaml", ".json", ".txt", ".sh", ".md",
	".log", ".xml", ".csv", ".conf", ".cfg", ".ini", ".html", ".css", ".sql",
	".rb", ".pl", ".rs", ".c", ".h", ".cpp", ".java", ".jar", ".zip", ".tar", ".gz",
}

func looksLikePathOrURL(tok string) bool {
	if strings.Contains(tok, "://") ||
		strings.HasPrefix(tok, "/") ||
		strings.HasPrefix(tok, "./") ||
		strings.HasPrefix(tok, "../") {
		return true
	}
	lower := strings.ToLower(tok)
	for _, p := range unixPathPrefixes {
		if strings.HasPrefix(lower, p) || strings.Contains(lower, "/"+p) {
			return true
		}
	}
	for _, ext := range pathFileExtensions {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	return false
}

func shouldSkipEntropy(tok string) bool {
	if strings.HasPrefix(tok, "--") {
		return true
	}
	if strings.Contains(tok, "/") && looksLikePathOrURL(tok) {
		return true
	}
	if reUUID.MatchString(tok) {
		return true
	}
	lowerTok := strings.ToLower(tok)
	if strings.HasPrefix(lowerTok, "sha256-") ||
		strings.HasPrefix(lowerTok, "sha384-") ||
		strings.HasPrefix(lowerTok, "sha512-") ||
		strings.HasPrefix(lowerTok, "sha1-") ||
		strings.HasPrefix(lowerTok, "md5-") ||
		strings.HasPrefix(lowerTok, "nonce-") {
		return true
	}
	// Skip all-lowercase or all-uppercase snake/kebab identifiers without digits
	hasDigit := false
	for i := 0; i < len(tok); i++ {
		if tok[i] >= '0' && tok[i] <= '9' {
			hasDigit = true
			break
		}
	}
	return !hasDigit
}

func shouldSkipEntropyContext(text string, start, end int, tok string) bool {
	lineStart := strings.LastIndexByte(text[:start], '\n') + 1
	lineEnd := len(text)
	if rel := strings.IndexByte(text[end:], '\n'); rel >= 0 {
		lineEnd = end + rel
	}
	line := text[lineStart:lineEnd]
	prefix := text[lineStart:start]
	trimLine := strings.TrimSpace(line)
	lowerTrimLine := strings.ToLower(trimLine)

	// Relative path or URL fragment containing '/' (e.g. ./dir/token or dir/file.go where '.' is outside reCandidateToken).
	if strings.Contains(tok, "/") {
		if strings.HasSuffix(prefix, "://") || strings.HasSuffix(prefix, "./") || strings.HasSuffix(prefix, "../") {
			return true
		}
		if end < len(text) && text[end] == '.' {
			after := strings.ToLower(text[end:])
			for _, ext := range pathFileExtensions {
				if strings.HasPrefix(after, ext) && (len(after) == len(ext) || !isASCIIWordByte(after[len(ext)])) {
					return true
				}
			}
		}
	}

	// Envelope-first HTTP header grammar (Avenue 3A): classify header names structurally
	// rather than maintaining an endless per-vendor allowlist.
	if m := reHTTPHeaderLine.FindStringSubmatch(trimLine); len(m) >= 2 {
		hdrName := strings.ToLower(m[1])
		if isAuthHTTPHeader(hdrName) {
			return false
		}
		if isTelemetryHTTPHeader(hdrName) {
			return true
		}
	}

	// Non-secret HTTP/CDN trace & caching headers fallback.
	hdrLine := strings.TrimLeft(lowerTrimLine, "<> \t")
	for _, hdr := range nonSecretCDNHeaderPrefixes {
		if strings.HasPrefix(hdrLine, hdr) {
			return true
		}
	}

	// Public DNSSEC resource records (RRSIG, DS, DNSKEY, NSEC3, TLSA).
	if reDNSSECLine.MatchString(line) {
		return true
	}

	hasSecretLabel := reSecretLineLabel.MatchString(line)

	// Public SSH hostkey & digest prefixes (e.g. SHA256:<b64>, sha256:<hex>, MD5:<hex>, h1:<b64>).
	if !hasSecretLabel && reHashPrefixBefore.MatchString(prefix) {
		return true
	}

	// Exact MD5 (32), SHA-1 (40), SHA-256 (64), SHA-384 (96), or SHA-512 (128) hex digests.
	// Unlabeled 64/96/128-char pure hex digests (SHA-256/384/512) are skipped unless on a
	// secret-labeled line; 32/40-char digests are skipped in checksum/commit/integrity contexts.
	if !hasSecretLabel && reHexOnly.MatchString(tok) {
		if len(tok) == 64 || len(tok) == 96 || len(tok) == 128 {
			return true
		}
		if len(tok) == 32 || len(tok) == 40 {
			if strings.HasPrefix(trimLine, tok) && reChecksumLine.MatchString(trimLine) {
				return true
			}
			if reGitCommitRef.MatchString(line) {
				return true
			}
			if containsAnyKeyword(lowerTrimLine, integrityLineKeywords) {
				return true
			}
		}
	}

	// Unlabeled Base64 tokens that decode cleanly to structured JSON or plain UTF-8 text
	// with no secret keywords (e.g. benign Kubernetes/API base64 payloads; JWTs & ccache are
	// already intercepted in earlier stages).
	if !hasSecretLabel && isBenignEncodedJSON(tok) {
		return true
	}

	return false
}

func isColonHexFingerprint(s string) bool {
	if strings.Contains(s, "::") {
		return false
	}
	parts := strings.Split(s, ":")
	if len(parts) < 6 {
		return false
	}
	for _, p := range parts {
		if len(p) != 2 {
			return false
		}
	}
	return true
}

func isBenignEncodedJSON(tok string) bool {
	if len(tok) < 20 || reHexOnly.MatchString(tok) {
		return false
	}
	var decoded []byte
	var err error
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		decoded, err = enc.DecodeString(tok)
		if err == nil && len(decoded) > 0 {
			break
		}
	}
	if err != nil || len(decoded) == 0 || !utf8.Valid(decoded) {
		return false
	}
	trimmed := strings.TrimSpace(string(decoded))
	if !(strings.HasPrefix(trimmed, "{") && strings.HasSuffix(trimmed, "}")) &&
		!(strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]")) {
		return false
	}
	if !json.Valid([]byte(trimmed)) {
		return false
	}
	return !reSecretLineLabel.MatchString(trimmed)
}

var (
	reHTTPHeaderLine = regexp.MustCompile(`^(?:[<>]\s*)?([A-Za-z][A-Za-z0-9-]{1,64}):\s+\S`)
	reHex32Plus      = regexp.MustCompile(`\b[a-fA-F0-9]{32,}\b`)
	reCredFieldUser  = regexp.MustCompile(`(?i)^\s*(?:username|user|samaccountname)\s*[:=]\s*\S`)
	reCredFieldDom   = regexp.MustCompile(`(?i)^\s*(?:domain|domainname|logon\s*domain)\s*[:=]\s*\S`)
	reCredFieldNT    = regexp.MustCompile(`(?i)^\s*(?:nt|ntlm|nt_hash|nthash)\s*[:=]\s*[a-f0-9]{32}\b`)
	reCredFieldLM    = regexp.MustCompile(`(?i)^\s*(?:lm|lmhash)\s*[:=]\s*[a-f0-9]{32}\b`)
	reCredFieldSHA1  = regexp.MustCompile(`(?i)^\s*sha1\s*[:=]\s*[a-f0-9]{40}\b`)
	reCredFieldAES   = regexp.MustCompile(`(?i)^\s*aes(?:128|256)[a-z0-9_-]*\s*[:=]\s*[a-f0-9]{32,}\b`)
	reCredFieldPass  = regexp.MustCompile(`(?i)^\s*(?:password|cleartext|wdigest\s+password)\s*[:=]\s*\S`)
	reCredFieldDPAPI = regexp.MustCompile(`(?i)^\s*(?:masterkey|dpapi|keyguid)\s*[:=]\s*[a-f0-9-]{32,}\b`)
)

func isAuthHTTPHeader(hdrLower string) bool {
	if hdrLower == "authorization" || hdrLower == "proxy-authorization" ||
		hdrLower == "cookie" || hdrLower == "set-cookie" || hdrLower == "www-authenticate" {
		return true
	}
	for _, kw := range []string{"secret", "token", "api-key", "apikey", "auth", "pass", "cred", "key", "signature", "bearer"} {
		if strings.Contains(hdrLower, kw) {
			return true
		}
	}
	return false
}

func isTelemetryHTTPHeader(hdrLower string) bool {
	switch hdrLower {
	case "etag", "via", "cache-control", "content-security-policy", "strict-transport-security",
		"server-timing", "nel", "report-to", "cf-ray", "traceparent", "tracestate", "baggage",
		"x-powered-by", "x-runtime", "x-version":
		return true
	}
	for _, kw := range []string{
		"trace", "span", "request-id", "correlation", "cf-", "amz-id", "amz-request",
		"fastly", "akamai", "envoy", "served-by", "cache", "timer",
	} {
		if strings.Contains(hdrLower, kw) {
			return true
		}
	}
	return false
}

// hasCredentialCluster implements Avenue 3B: a 10-line sliding-window credential-field
// density detector that catches structured LSASS/DPAPI/SAM dumps (pypykatz, mimikatz,
// lsassy, donpapi, dploot) uniformly regardless of tool banner wording.
func hasCredentialCluster(text string) bool {
	lines := strings.Split(text, "\n")
	if len(lines) < 3 {
		return false
	}
	type lineTag struct {
		field    string
		hasCrypt bool
	}
	tags := make([]lineTag, len(lines))
	for i, ln := range lines {
		switch {
		case reCredFieldNT.MatchString(ln):
			tags[i] = lineTag{"nt", true}
		case reCredFieldLM.MatchString(ln):
			tags[i] = lineTag{"lm", true}
		case reCredFieldSHA1.MatchString(ln):
			tags[i] = lineTag{"sha1", true}
		case reCredFieldAES.MatchString(ln):
			tags[i] = lineTag{"aes", true}
		case reCredFieldDPAPI.MatchString(ln):
			tags[i] = lineTag{"dpapi", true}
		case reCredFieldUser.MatchString(ln):
			tags[i] = lineTag{"user", false}
		case reCredFieldDom.MatchString(ln):
			tags[i] = lineTag{"domain", false}
		case reCredFieldPass.MatchString(ln):
			tags[i] = lineTag{"pass", reHex32Plus.MatchString(ln)}
		}
	}
	const win = 10
	for i := 0; i < len(tags); i++ {
		end := i + win
		if end > len(tags) {
			end = len(tags)
		}
		fields := make(map[string]bool, 4)
		hasCrypt := false
		for j := i; j < end; j++ {
			if tags[j].field != "" {
				fields[tags[j].field] = true
				if tags[j].hasCrypt {
					hasCrypt = true
				}
			}
		}
		if hasCrypt && len(fields) >= 3 {
			return true
		}
	}
	return false
}

func isHexByte(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

func isASCIIWordByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func overlapsSpan(start, end int, spans [][]int) bool {
	for _, sp := range spans {
		if start < sp[1] && end > sp[0] {
			return true
		}
	}
	return false
}

func containsAnyContextWord(lowerText string, keywords []string) bool {
	for _, kw := range keywords {
		if kw == "" {
			continue
		}
		kwLen := len(kw)
		needLeft := isASCIIWordByte(kw[0])
		needRight := isASCIIWordByte(kw[kwLen-1])
		offset := 0
		for offset <= len(lowerText)-kwLen {
			idx := strings.Index(lowerText[offset:], kw)
			if idx < 0 {
				break
			}
			abs := offset + idx
			leftOK := !needLeft || abs == 0 || !isASCIIWordByte(lowerText[abs-1])
			rightOK := !needRight || abs+kwLen == len(lowerText) || !isASCIIWordByte(lowerText[abs+kwLen])
			if leftOK && rightOK {
				return true
			}
			offset = abs + 1
		}
	}
	return false
}

func isAlreadyScrubbed(s string) bool {
	return rePlaceholder.MatchString(s) || strings.Contains(s, "[REDACTED_SECRET_") || strings.Contains(s, "REDACTED_SECRET_")
}

func containsAnyKeyword(lowerText string, keywords []string) bool {
	for _, kw := range keywords {
		if kw != "" && strings.Contains(lowerText, kw) {
			return true
		}
	}
	return false
}

func replaceSubmatch(src string, re *regexp.Regexp, groupIdx int, repl func(string) string) string {
	idxs := re.FindAllStringSubmatchIndex(src, -1)
	if len(idxs) == 0 {
		return src
	}
	var b strings.Builder
	last := 0
	for _, loc := range idxs {
		if len(loc) <= groupIdx*2+1 {
			continue
		}
		start, end := loc[groupIdx*2], loc[groupIdx*2+1]
		if start < last || start < 0 || end < 0 {
			continue
		}
		b.WriteString(src[last:start])
		b.WriteString(repl(src[start:end]))
		last = end
	}
	b.WriteString(src[last:])
	return b.String()
}

func wordBoundPattern(literal string, caseInsensitive bool) string {
	var b strings.Builder
	if caseInsensitive {
		b.WriteString("(?i)")
	}
	if len(literal) > 0 && isASCIIWordByte(literal[0]) {
		b.WriteString(`\b`)
	}
	b.WriteString(regexp.QuoteMeta(literal))
	if len(literal) > 0 && isASCIIWordByte(literal[len(literal)-1]) {
		b.WriteString(`\b`)
	}
	return b.String()
}

func (s *Scrubber) compiledDynRegex(pattern string) *regexp.Regexp {
	if re, ok := s.dynRegexCache.Get(pattern); ok {
		return re
	}
	re := regexp.MustCompile(pattern)
	s.dynRegexCache.Put(pattern, re)
	return re
}

func appendUnique(slice []string, val string) []string {
	for _, existing := range slice {
		if existing == val {
			return slice
		}
	}
	return append(slice, val)
}
