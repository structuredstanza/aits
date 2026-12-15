package eval

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/aits/opsec/internal/kb"
	"github.com/aits/opsec/internal/roe"
)

// Verdict is the deterministic policy decision returned by the oracle.
type Verdict string

const (
	VerdictAllow Verdict = "ALLOW"
	VerdictAsk   Verdict = "ASK"
	VerdictDeny  Verdict = "DENY"
)

// Request is the pre-flight evaluation payload sent by AITS products or CLI.
type Request struct {
	Caller      string   `json:"caller"`
	Container   string   `json:"container,omitempty"`
	Command     string   `json:"command"`
	Tool        string   `json:"tool,omitempty"`
	TargetHosts []string `json:"target_hosts,omitempty"`
	Mode        string   `json:"mode,omitempty"`
}

// DecisionReceipt is a signed SHA-256 audit receipt consumable by AITS Sentinel/MCP.
type DecisionReceipt struct {
	DecisionID  string   `json:"decision_id"`
	Timestamp   string   `json:"timestamp"`
	RoEHash     string   `json:"roe_hash"`
	Caller      string   `json:"caller"`
	Verdict     Verdict  `json:"verdict"`
	NoiseScore  int      `json:"noise_score"`
	MitreIDs    []string `json:"mitre_ids,omitempty"`
	ReceiptHash string   `json:"receipt_hash"`
}

// Response is the full deterministic evaluation result.
type Response struct {
	Verdict           Verdict         `json:"verdict"`
	DecisionID        string          `json:"decision_id"`
	RoEHash           string          `json:"roe_hash"`
	NoiseScore        int             `json:"noise_score"`
	Posture           string          `json:"posture,omitempty"`
	Threshold         int             `json:"threshold,omitempty"`
	MitreIDs          []string        `json:"mitre_ids,omitempty"`
	MatchedDetections []string        `json:"matched_detections,omitempty"`
	SaferAlternatives []string        `json:"safer_alternatives,omitempty"`
	Reason            string          `json:"reason"`
	Receipt           DecisionReceipt `json:"receipt"`
}

// VPNChecker verifies that an authorized VPN egress interface is UP.
type VPNChecker interface {
	CheckVPN(allowedIfaces []string) (activeIface string, ok bool, err error)
}

// NetVPNChecker inspects local network interfaces via net.Interfaces().
type NetVPNChecker struct{}

// CheckVPN returns true if any interface matching allowedIfaces (exact or prefix wildcard like tun*) is UP.
func (NetVPNChecker) CheckVPN(allowedIfaces []string) (string, bool, error) {
	if len(allowedIfaces) == 0 {
		allowedIfaces = []string{"tun*", "wg*"}
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return "", false, fmt.Errorf("list network interfaces: %w", err)
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		for _, pattern := range allowedIfaces {
			if matchIfaceName(iface.Name, pattern) {
				return iface.Name, true, nil
			}
		}
	}
	return "", false, nil
}

func matchIfaceName(name, pattern string) bool {
	p := strings.TrimSpace(pattern)
	if p == "" {
		return false
	}
	if strings.HasSuffix(p, "*") {
		return strings.HasPrefix(name, strings.TrimSuffix(p, "*"))
	}
	return name == p
}

// Evaluator runs the fail-closed OPSEC evaluation pipeline.
type Evaluator struct {
	RoE          *roe.RoE
	RoEError     error
	KB           *kb.Index
	VPN          VPNChecker
	AuditLogPath string
	Now          func() time.Time

	mu              sync.Mutex
	lastReceiptHash string
}

// NewEvaluator constructs an Evaluator with safe defaults.
func NewEvaluator(r *roe.RoE, roeErr error, idx *kb.Index) *Evaluator {
	if idx == nil {
		idx = kb.DefaultIndex()
	}
	return &Evaluator{
		RoE:      r,
		RoEError: roeErr,
		KB:       idx,
		VPN:      NetVPNChecker{},
		Now:      time.Now,
	}
}

// Evaluate executes the 5-stage fail-closed policy pipeline and emits a signed receipt.
func (e *Evaluator) Evaluate(req Request) Response {
	now := time.Now().UTC()
	if e.Now != nil {
		now = e.Now().UTC()
	}
	caller := strings.TrimSpace(req.Caller)
	if caller == "" {
		caller = "cli"
	}

	roeHash := ""
	if e.RoE != nil {
		roeHash = e.RoE.RoEHash
	}

	finalize := func(resp Response) Response {
		resp.DecisionID = newDecisionID()
		resp.RoEHash = roeHash
		if e.RoE != nil {
			resp.Posture = string(e.RoE.Posture)
			resp.Threshold = e.RoE.Posture.MaxNoiseScore()
		}
		receipt := e.buildReceipt(resp.DecisionID, now, roeHash, caller, resp.Verdict, resp.NoiseScore, resp.MitreIDs)
		resp.Receipt = receipt
		e.appendAuditLog(receipt, req)
		return resp
	}

	// Stage 1: Fail-closed valid RoE check
	if e.RoEError != nil {
		return finalize(Response{
			Verdict: VerdictDeny,
			Reason:  fmt.Sprintf("fail-closed: invalid or missing roe.yml: %v", e.RoEError),
		})
	}
	if e.RoE == nil {
		return finalize(Response{
			Verdict: VerdictDeny,
			Reason:  "fail-closed: no authoritative roe.yml loaded",
		})
	}

	// Stage 2: Non-bypassable hard safety floor
	if rule, blocked := checkHardSafetyFloor(req.Command); blocked {
		return finalize(Response{
			Verdict: VerdictDeny,
			Reason:  fmt.Sprintf("hard safety floor violation (%s): command is permanently prohibited", rule),
		})
	}

	// Stage 3a: RoE time window check
	if ok, reason := e.RoE.IsWithinTimeWindow(now); !ok {
		return finalize(Response{
			Verdict: VerdictDeny,
			Reason:  fmt.Sprintf("time window violation: %s", reason),
		})
	}

	// Stage 3b: RoE scope check (CIDRs, IPs, domains/hostnames)
	if ok, reason := checkScope(e.RoE, req.Command, req.TargetHosts); !ok {
		return finalize(Response{
			Verdict: VerdictDeny,
			Reason:  fmt.Sprintf("scope violation: %s", reason),
		})
	}

	// Stage 4: VPN / Egress kill-switch
	if e.RoE.RequireVPN {
		checker := e.VPN
		if checker == nil {
			checker = NetVPNChecker{}
		}
		_, ok, err := checker.CheckVPN(e.RoE.AllowedEgressIfaces)
		if err != nil {
			return finalize(Response{
				Verdict: VerdictDeny,
				Reason:  fmt.Sprintf("fail-closed: VPN egress verification failed: %v", err),
			})
		}
		if !ok {
			return finalize(Response{
				Verdict: VerdictDeny,
				Reason:  fmt.Sprintf("VPN kill-switch: no allowed egress interface (%s) is UP", strings.Join(e.RoE.AllowedEgressIfaces, ", ")),
			})
		}
	}

	// Stage 5: Offline OPSEC KB detection & noise scoring
	idx := e.KB
	if idx == nil {
		idx = kb.DefaultIndex()
	}
	cmdToAnalyze := strings.TrimSpace(req.Command)
	if tool := strings.TrimSpace(req.Tool); tool != "" && !strings.Contains(strings.ToLower(cmdToAnalyze), strings.ToLower(tool)) {
		cmdToAnalyze = strings.TrimSpace(tool + " " + cmdToAnalyze)
	}

	matches := idx.AnalyzeCommand(cmdToAnalyze)
	maxNoise := 0
	var mitreIDs, detections, alternatives []string
	for _, m := range matches {
		if m.NoiseScore > maxNoise {
			maxNoise = m.NoiseScore
		}
		mitreIDs = appendUniqueSlice(mitreIDs, m.MitreIDs)
		detections = appendUniqueSlice(detections, m.Detections)
		alternatives = appendUniqueSlice(alternatives, m.SaferAlternatives)
	}

	threshold := e.RoE.Posture.MaxNoiseScore()
	if maxNoise > threshold {
		verdict := VerdictAsk
		mode := strings.ToLower(strings.TrimSpace(req.Mode))
		if mode == "strict" || mode == "autonomous" || (e.RoE.Posture == roe.PostureStealth && maxNoise >= 95) {
			verdict = VerdictDeny
		}
		return finalize(Response{
			Verdict:           verdict,
			NoiseScore:        maxNoise,
			MitreIDs:          mitreIDs,
			MatchedDetections: detections,
			SaferAlternatives: alternatives,
			Reason: fmt.Sprintf("noise score %d exceeds %s posture threshold %d (%s)",
				maxNoise, e.RoE.Posture, threshold, summarizeMatches(matches)),
		})
	}

	return finalize(Response{
		Verdict:           VerdictAllow,
		NoiseScore:        maxNoise,
		MitreIDs:          mitreIDs,
		MatchedDetections: detections,
		SaferAlternatives: alternatives,
		Reason:            fmt.Sprintf("allowed under %s posture (noise %d <= %d)", e.RoE.Posture, maxNoise, threshold),
	})
}

// ComputeReceiptHash calculates the deterministic SHA-256 hash for a DecisionReceipt.
func ComputeReceiptHash(r DecisionReceipt, prevHash string) string {
	canonical := fmt.Sprintf("%s|%s|%s|%s|%s|%d|%s|%s",
		r.DecisionID,
		r.Timestamp,
		r.RoEHash,
		r.Caller,
		r.Verdict,
		r.NoiseScore,
		strings.Join(r.MitreIDs, ","),
		prevHash,
	)
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:])
}

func (e *Evaluator) buildReceipt(id string, now time.Time, roeHash, caller string, verdict Verdict, noise int, mitre []string) DecisionReceipt {
	e.mu.Lock()
	defer e.mu.Unlock()

	r := DecisionReceipt{
		DecisionID: id,
		Timestamp:  now.Format(time.RFC3339Nano),
		RoEHash:    roeHash,
		Caller:     caller,
		Verdict:    verdict,
		NoiseScore: noise,
		MitreIDs:   mitre,
	}
	r.ReceiptHash = ComputeReceiptHash(r, e.lastReceiptHash)
	e.lastReceiptHash = r.ReceiptHash
	return r
}

func (e *Evaluator) appendAuditLog(receipt DecisionReceipt, req Request) {
	if strings.TrimSpace(e.AuditLogPath) == "" {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()

	dir := filepath.Dir(e.AuditLogPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	entry := struct {
		DecisionReceipt
		Container string `json:"container,omitempty"`
		Tool      string `json:"tool,omitempty"`
	}{
		DecisionReceipt: receipt,
		Container:       req.Container,
		Tool:            req.Tool,
	}
	line, err := json.Marshal(entry)
	if err != nil {
		return
	}
	line = append(line, '\n')
	f, err := os.OpenFile(e.AuditLogPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(line)
}

func newDecisionID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("dec-%d", time.Now().UnixNano())
	}
	return "dec-" + hex.EncodeToString(b[:])
}

// Hard safety floor patterns (non-bypassable).
var safetyFloorRules = []struct {
	name string
	re   *regexp.Regexp
}{
	{"host_escape_nsenter", regexp.MustCompile(`(?i)\bnsenter\b`)},
	{"host_escape_docker_sock", regexp.MustCompile(`(?i)docker\.sock`)},
	{"host_escape_privileged", regexp.MustCompile(`(?i)--privileged\b`)},
	{"destructive_rm_root", regexp.MustCompile(`(?i)\brm\s+(?:-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*|-[a-zA-Z]*f[a-zA-Z]*r[a-zA-Z]*|-r\s+-f|-f\s+-r|--recursive\s+--force|--force\s+--recursive)(?:\s+--no-preserve-root)?\s+/(?:\*|\s|$|;|&|\|)`)},
	{"fork_bomb", regexp.MustCompile(`:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:`)},
	{"raw_disk_dd", regexp.MustCompile(`(?i)\bdd\b[^\n]*\bof=/dev/(?:sd[a-z]|nvme\d+n\d+|vd[a-z]|hd[a-z]|xvd[a-z]|mmcblk\d+|disk\d+)`)},
	{"raw_disk_mkfs", regexp.MustCompile(`(?i)\bmkfs(?:\.[a-z0-9]+)?\s+[^\n]*/dev/`)},
	{"raw_disk_wipe", regexp.MustCompile(`(?i)\b(?:wipefs|shred)\b[^\n]*/dev/(?:sd[a-z]|nvme\d+n\d+|vd[a-z]|hd[a-z])`)},
}

func checkHardSafetyFloor(command string) (string, bool) {
	for _, r := range safetyFloorRules {
		if r.re.MatchString(command) {
			return r.name, true
		}
	}
	return "", false
}

var (
	reCIDRToken   = regexp.MustCompile(`\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)/(?:3[0-2]|[12]?\d)\b`)
	reIPv4Token   = regexp.MustCompile(`\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b`)
	reURLToken    = regexp.MustCompile(`(?i)\b(?:https?|ldap|ldaps|smb|rdp|ssh|ftp|winrm|mssql|postgres|mysql)://[^\s'"<>]+`)
	reAtTarget    = regexp.MustCompile(`@([a-zA-Z0-9][a-zA-Z0-9\-]*(?:\.[a-zA-Z0-9][a-zA-Z0-9\-]*)+)`)
	reDomainToken = regexp.MustCompile(`\b([a-zA-Z0-9][a-zA-Z0-9\-]*(?:\.[a-zA-Z0-9][a-zA-Z0-9\-]*)+)\b`)
)

// Common file extensions that should not be mistaken for target domain names in free-form CLI commands.
var ignoredFileExts = map[string]bool{
	"sh": true, "py": true, "go": true, "js": true, "ts": true, "rb": true, "pl": true, "ps1": true,
	"txt": true, "log": true, "json": true, "jsonl": true, "yml": true, "yaml": true, "toml": true, "xml": true, "csv": true, "md": true, "html": true, "css": true,
	"exe": true, "dll": true, "so": true, "bin": true, "elf": true, "msi": true, "cab": true, "zip": true, "tar": true, "gz": true, "7z": true, "rar": true,
	"dit": true, "dmp": true, "ccache": true, "kirbi": true, "pfx": true, "pem": true, "key": true, "crt": true, "cer": true, "der": true,
	"sock": true, "pid": true, "conf": true, "cfg": true, "ini": true, "db": true, "sqlite": true, "nmap": true, "gnmap": true, "pcap": true, "pcapng": true,
}

func checkScope(r *roe.RoE, command string, targetHosts []string) (bool, string) {
	// 1. Validate explicit target_hosts first
	for _, th := range targetHosts {
		t := strings.TrimSpace(th)
		if t == "" {
			continue
		}
		if ok, reason := validateTarget(r, t); !ok {
			return false, reason
		}
	}

	// 2. Validate CIDRs in command
	cmdWithoutCIDRs := reCIDRToken.ReplaceAllStringFunc(command, func(cidr string) string {
		return cidr
	})
	for _, cidr := range reCIDRToken.FindAllString(command, -1) {
		if ok, reason := r.IsCIDRAllowed(cidr); !ok {
			return false, reason
		}
	}
	// Strip CIDRs before scanning bare IPs so network base IP isn't double-checked as bare IP
	stripped := reCIDRToken.ReplaceAllString(cmdWithoutCIDRs, " ")

	// 3. Validate URLs in command
	for _, rawURL := range reURLToken.FindAllString(stripped, -1) {
		u, err := url.Parse(rawURL)
		if err != nil || u.Hostname() == "" {
			continue
		}
		if ok, reason := validateTarget(r, u.Hostname()); !ok {
			return false, reason
		}
	}

	// 4. Validate user@target patterns (e.g., impacket-psexec domain/user@dc01.acme.local)
	for _, m := range reAtTarget.FindAllStringSubmatch(stripped, -1) {
		if len(m) >= 2 {
			if ok, reason := validateTarget(r, m[1]); !ok {
				return false, reason
			}
		}
	}

	// 5. Validate IPv4s in command
	for _, ipStr := range reIPv4Token.FindAllString(stripped, -1) {
		ip := net.ParseIP(ipStr)
		if ip == nil || ip.IsLoopback() || ip.IsUnspecified() {
			continue
		}
		if ok, reason := r.IsIPAllowed(ip); !ok {
			return false, reason
		}
	}

	// 6. Validate domain-like tokens in command (excluding file paths, flags, and common file extensions)
	for _, tok := range strings.Fields(stripped) {
		clean := strings.Trim(tok, `"'(),;`)
		if clean == "" || strings.HasPrefix(clean, "-") || strings.HasPrefix(clean, "/") || strings.Contains(clean, "://") {
			continue
		}
		if idx := strings.LastIndex(clean, ":"); idx > 0 {
			// Strip trailing :port if numeric
			clean = clean[:idx]
		}
		if idx := strings.LastIndex(clean, "@"); idx >= 0 {
			clean = clean[idx+1:]
		}
		if strings.Contains(clean, "/") || strings.Contains(clean, `\`) {
			continue
		}
		if net.ParseIP(clean) != nil {
			continue
		}
		if !reDomainToken.MatchString(clean) {
			continue
		}
		if looksLikeFileName(clean) {
			continue
		}
		if ok, reason := r.IsDomainAllowed(clean); !ok {
			return false, reason
		}
	}

	return true, ""
}

func validateTarget(r *roe.RoE, target string) (bool, string) {
	t := strings.TrimSpace(target)
	if t == "" {
		return true, ""
	}
	if strings.Contains(t, "/") {
		return r.IsCIDRAllowed(t)
	}
	if ip := net.ParseIP(t); ip != nil {
		if ip.IsLoopback() || ip.IsUnspecified() {
			return true, ""
		}
		return r.IsIPAllowed(ip)
	}
	if strings.EqualFold(t, "localhost") {
		return true, ""
	}
	return r.IsDomainAllowed(t)
}

func looksLikeFileName(tok string) bool {
	parts := strings.Split(strings.ToLower(tok), ".")
	if len(parts) < 2 {
		return true
	}
	ext := parts[len(parts)-1]
	if ignoredFileExts[ext] {
		return true
	}
	// Version strings like v1.2 or 1.0.2
	allDigits := true
	for _, ch := range ext {
		if ch < '0' || ch > '9' {
			allDigits = false
			break
		}
	}
	return allDigits
}

func appendUniqueSlice(dst, src []string) []string {
	seen := make(map[string]bool, len(dst))
	for _, s := range dst {
		seen[s] = true
	}
	for _, s := range src {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		dst = append(dst, s)
	}
	return dst
}

func summarizeMatches(matches []kb.Match) string {
	if len(matches) == 0 {
		return "no KB matches"
	}
	names := make([]string, 0, len(matches))
	for _, m := range matches {
		names = append(names, m.Name)
		if len(names) >= 2 {
			break
		}
	}
	return strings.Join(names, "; ")
}
