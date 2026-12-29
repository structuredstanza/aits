package roe

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Posture defines the operational noise tolerance of an engagement.
type Posture string

const (
	PostureStealth  Posture = "stealth"
	PostureStandard Posture = "standard"
	PostureLoud     Posture = "loud"
)

// MaxNoiseScore returns the maximum noise score permitted before ASK/DENY.
func (p Posture) MaxNoiseScore() int {
	switch p {
	case PostureStealth:
		return 40
	case PostureStandard:
		return 75
	case PostureLoud:
		return 100
	default:
		return 0
	}
}

// CloudLLMPolicy controls how outbound payloads to Cloud LLMs are handled.
type CloudLLMPolicy string

const (
	CloudPolicyPseudonymize CloudLLMPolicy = "pseudonymize"
	CloudPolicyRedactOnly   CloudLLMPolicy = "redact_only"
	CloudPolicyLocalOnly    CloudLLMPolicy = "local_only"
)

// TimeWindow constrains when active operations are permitted.
type TimeWindow struct {
	Days     []string `json:"days,omitempty"`
	Start    string   `json:"start,omitempty"`
	End      string   `json:"end,omitempty"`
	Timezone string   `json:"timezone,omitempty"`

	loc       *time.Location
	daySet    map[time.Weekday]bool
	startMins int
	endMins   int
	hasRange  bool
}

// JudgeConfig configures the optional Tier-2 UDS HALO Judge sidecar in roe.yml.
type JudgeConfig struct {
	Enabled   bool    `json:"judge_enabled"`
	Required  bool    `json:"judge_required"`
	Socket    string  `json:"judge_socket,omitempty"`
	TimeoutMS int     `json:"judge_timeout_ms,omitempty"`
	TauLow    float64 `json:"judge_tau_low,omitempty"`
	TauHigh   float64 `json:"judge_tau_high,omitempty"`
}

// RoE represents the authoritative engagement Rules of Engagement policy.
type RoE struct {
	EngagementName      string         `json:"engagement_name"`
	Posture             Posture        `json:"posture"`
	InScope             []string       `json:"in_scope"`
	OutOfScope          []string       `json:"out_of_scope,omitempty"`
	AllowedPorts        []int          `json:"allowed_ports,omitempty"`
	TimeWindow          *TimeWindow    `json:"time_window,omitempty"`
	RequireVPN          bool           `json:"require_vpn"`
	AllowedEgressIfaces []string       `json:"allowed_egress_ifaces,omitempty"`
	ExpectedEgressCIDRs []string       `json:"expected_egress_cidrs,omitempty"`
	ResolveDNS          bool           `json:"resolve_dns,omitempty"`
	CloudLLMPolicy      CloudLLMPolicy `json:"cloud_llm_policy"`
	ClientNames         []string       `json:"client_names,omitempty"`
	InternalDomains     []string       `json:"internal_domains,omitempty"`
	CustomRegex         []string       `json:"custom_regex,omitempty"`
	Judge               *JudgeConfig   `json:"judge,omitempty"`

	RoEHash    string `json:"roe_hash"`
	SourcePath string `json:"source_path,omitempty"`

	// Compiled scope matchers
	inNets         []*net.IPNet
	inIPs          []net.IP
	inDomains      []string
	outNets        []*net.IPNet
	outIPs         []net.IP
	outDomains     []string
	allowedPortSet map[int]bool

	// Compiled custom regexes
	compiledCustomRegex []*regexp.Regexp
}

// LoadFile reads, parses, and strictly validates a roe.yml file.
// Missing or invalid files always return an error (fail-closed).
func LoadFile(path string) (*RoE, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("roe.yml path is empty")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read roe.yml: %w", err)
	}
	r, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	r.SourcePath = path
	return r, nil
}

// Parse parses YAML bytes into a validated RoE and computes its deterministic SHA-256 hash.
func Parse(data []byte) (*RoE, error) {
	if len(strings.TrimSpace(string(data))) == 0 {
		return nil, errors.New("roe.yml is empty")
	}

	r := &RoE{}
	if err := parseSimpleYAML(string(data), r); err != nil {
		return nil, err
	}

	sum := sha256.Sum256(data)
	r.RoEHash = hex.EncodeToString(sum[:])

	if err := r.Validate(); err != nil {
		return nil, err
	}
	return r, nil
}

// Validate enforces strict schema validation and compiles scope/time/regex matchers.
func (r *RoE) Validate() error {
	if r == nil {
		return errors.New("roe is nil")
	}
	r.EngagementName = strings.TrimSpace(r.EngagementName)
	if r.EngagementName == "" {
		return errors.New("engagement_name is required")
	}

	switch r.Posture {
	case PostureStealth, PostureStandard, PostureLoud:
	default:
		return fmt.Errorf("invalid posture %q: must be stealth, standard, or loud", r.Posture)
	}

	if r.CloudLLMPolicy == "" {
		r.CloudLLMPolicy = CloudPolicyPseudonymize
	}
	switch r.CloudLLMPolicy {
	case CloudPolicyPseudonymize, CloudPolicyRedactOnly, CloudPolicyLocalOnly:
	default:
		return fmt.Errorf("invalid cloud_llm_policy %q: must be pseudonymize, redact_only, or local_only", r.CloudLLMPolicy)
	}

	if len(r.InScope) == 0 {
		return errors.New("in_scope must contain at least one CIDR, IP, or domain")
	}

	r.inNets, r.inIPs, r.inDomains = nil, nil, nil
	for _, entry := range r.InScope {
		if err := classifyScopeEntry(entry, &r.inNets, &r.inIPs, &r.inDomains); err != nil {
			return fmt.Errorf("invalid in_scope entry %q: %w", entry, err)
		}
	}

	r.outNets, r.outIPs, r.outDomains = nil, nil, nil
	for _, entry := range r.OutOfScope {
		if err := classifyScopeEntry(entry, &r.outNets, &r.outIPs, &r.outDomains); err != nil {
			return fmt.Errorf("invalid out_of_scope entry %q: %w", entry, err)
		}
	}

	for _, cidr := range r.ExpectedEgressCIDRs {
		if _, _, err := net.ParseCIDR(strings.TrimSpace(cidr)); err != nil {
			return fmt.Errorf("invalid expected_egress_cidrs entry %q: %w", cidr, err)
		}
	}

	r.allowedPortSet = nil
	if len(r.AllowedPorts) > 0 {
		r.allowedPortSet = make(map[int]bool, len(r.AllowedPorts))
		for _, p := range r.AllowedPorts {
			if p < 1 || p > 65535 {
				return fmt.Errorf("invalid allowed_ports entry %d: must be in 1..65535", p)
			}
			r.allowedPortSet[p] = true
		}
	}

	if r.RequireVPN && len(r.AllowedEgressIfaces) == 0 {
		r.AllowedEgressIfaces = []string{"tun0", "wg0"}
	}

	if r.TimeWindow != nil {
		if err := r.TimeWindow.compile(); err != nil {
			return fmt.Errorf("invalid time_window: %w", err)
		}
	}

	if r.Judge != nil {
		if err := r.Judge.validate(); err != nil {
			return fmt.Errorf("invalid judge config: %w", err)
		}
	}

	r.compiledCustomRegex = nil
	for _, pattern := range r.CustomRegex {
		re, err := regexp.Compile(pattern)
		if err != nil {
			return fmt.Errorf("invalid custom_regex %q: %w", pattern, err)
		}
		r.compiledCustomRegex = append(r.compiledCustomRegex, re)
	}

	if r.RoEHash == "" {
		h := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%v|%v|%v|%s",
			r.EngagementName, r.Posture, r.InScope, r.OutOfScope, r.RequireVPN, r.CloudLLMPolicy)))
		r.RoEHash = hex.EncodeToString(h[:])
	}

	return nil
}

// CompiledCustomRegex returns the compiled custom redaction regexes.
func (r *RoE) CompiledCustomRegex() []*regexp.Regexp {
	if r == nil {
		return nil
	}
	return r.compiledCustomRegex
}

// IsIPOutOfScope checks whether an IP address matches any explicit out_of_scope IP or CIDR.
func (r *RoE) IsIPOutOfScope(ip net.IP) (bool, string) {
	if r == nil || ip == nil {
		return false, ""
	}
	for _, exIP := range r.outIPs {
		if exIP.Equal(ip) {
			return true, fmt.Sprintf("IP %s is explicitly in out_of_scope", ip.String())
		}
	}
	for _, exNet := range r.outNets {
		if exNet.Contains(ip) {
			return true, fmt.Sprintf("IP %s is within out_of_scope CIDR %s", ip.String(), exNet.String())
		}
	}
	return false, ""
}

// HasInScopeIPOrCIDR reports whether the RoE defines any explicit in_scope IPs or CIDRs.
func (r *RoE) HasInScopeIPOrCIDR() bool {
	return r != nil && (len(r.inIPs) > 0 || len(r.inNets) > 0)
}

// IsIPAllowed checks whether an IP address is permitted by the RoE.
// out_of_scope exclusions always take precedence over in_scope.
func (r *RoE) IsIPAllowed(ip net.IP) (bool, string) {
	if r == nil {
		return false, "fail-closed: no RoE loaded"
	}
	if ip == nil {
		return false, "invalid IP address"
	}

	if oos, reason := r.IsIPOutOfScope(ip); oos {
		return false, reason
	}

	for _, inIP := range r.inIPs {
		if inIP.Equal(ip) {
			return true, ""
		}
	}
	for _, inNet := range r.inNets {
		if inNet.Contains(ip) {
			return true, ""
		}
	}

	return false, fmt.Sprintf("IP %s is not in in_scope", ip.String())
}

// IsCIDRAllowed checks whether an entire target CIDR is within in_scope and does not overlap out_of_scope.
func (r *RoE) IsCIDRAllowed(cidr string) (bool, string) {
	if r == nil {
		return false, "fail-closed: no RoE loaded"
	}
	_, targetNet, err := net.ParseCIDR(strings.TrimSpace(cidr))
	if err != nil {
		return false, fmt.Sprintf("invalid CIDR %q", cidr)
	}

	// Check out_of_scope overlap
	for _, exIP := range r.outIPs {
		if targetNet.Contains(exIP) {
			return false, fmt.Sprintf("CIDR %s contains out_of_scope IP %s", cidr, exIP.String())
		}
	}
	for _, exNet := range r.outNets {
		if cidrsOverlap(targetNet, exNet) {
			return false, fmt.Sprintf("CIDR %s overlaps out_of_scope CIDR %s", cidr, exNet.String())
		}
	}

	// Must be fully contained in at least one in_scope CIDR
	for _, inNet := range r.inNets {
		if cidrContains(inNet, targetNet) {
			return true, ""
		}
	}
	// Or exact /32 matching an in_scope IP
	ones, bits := targetNet.Mask.Size()
	if ones == bits {
		for _, inIP := range r.inIPs {
			if inIP.Equal(targetNet.IP) {
				return true, ""
			}
		}
	}

	return false, fmt.Sprintf("CIDR %s is not contained within in_scope", cidr)
}

// IsDomainAllowed checks whether a domain/hostname is within in_scope and not in out_of_scope.
func (r *RoE) IsDomainAllowed(domain string) (bool, string) {
	if r == nil {
		return false, "fail-closed: no RoE loaded"
	}
	d := normalizeDomain(domain)
	if d == "" {
		return false, "empty domain"
	}

	for _, ex := range r.outDomains {
		if matchDomainOutOfScope(d, ex) {
			return false, fmt.Sprintf("domain %s matches out_of_scope %s", d, ex)
		}
	}
	for _, in := range r.inDomains {
		if matchDomainInScope(d, in) {
			return true, ""
		}
	}
	return false, fmt.Sprintf("domain %s is not in in_scope", d)
}

// IsPortAllowed reports whether port is permitted when allowed_ports is configured.
// When allowed_ports is empty, all valid ports are allowed.
func (r *RoE) IsPortAllowed(port int) (bool, string) {
	if r == nil {
		return false, "fail-closed: no RoE loaded"
	}
	if len(r.AllowedPorts) == 0 {
		return true, ""
	}
	if port < 1 || port > 65535 {
		return false, fmt.Sprintf("port %d is out of valid range 1..65535", port)
	}
	if len(r.allowedPortSet) > 0 {
		if r.allowedPortSet[port] {
			return true, ""
		}
	} else {
		for _, p := range r.AllowedPorts {
			if p == port {
				return true, ""
			}
		}
	}
	return false, fmt.Sprintf("port %d is not in allowed_ports", port)
}

// IsWithinTimeWindow returns true if now falls within the configured engagement time window.
func (r *RoE) IsWithinTimeWindow(now time.Time) (bool, string) {
	if r == nil {
		return false, "fail-closed: no RoE loaded"
	}
	if r.TimeWindow == nil {
		return true, ""
	}
	if r.TimeWindow.loc == nil {
		if err := r.TimeWindow.compile(); err != nil {
			return false, fmt.Sprintf("invalid time_window: %v", err)
		}
	}
	local := now.In(r.TimeWindow.loc)
	checkDay := local.Weekday()
	if r.TimeWindow.hasRange {
		curMins := local.Hour()*60 + local.Minute()
		inRange := false
		if r.TimeWindow.startMins <= r.TimeWindow.endMins {
			inRange = curMins >= r.TimeWindow.startMins && curMins <= r.TimeWindow.endMins
		} else {
			// Overnight window (e.g. 22:00 - 06:00): after-midnight times belong to the previous day's shift.
			if curMins >= r.TimeWindow.startMins {
				inRange = true
			} else if curMins <= r.TimeWindow.endMins {
				inRange = true
				checkDay = local.AddDate(0, 0, -1).Weekday()
			}
		}
		if !inRange {
			return false, fmt.Sprintf("current time %02d:%02d %s is outside allowed window %s-%s",
				local.Hour(), local.Minute(), r.TimeWindow.Timezone, r.TimeWindow.Start, r.TimeWindow.End)
		}
	}
	if len(r.TimeWindow.daySet) > 0 {
		if !r.TimeWindow.daySet[checkDay] {
			return false, fmt.Sprintf("current day %s is outside allowed engagement days (%s)", checkDay.String(), strings.Join(r.TimeWindow.Days, ","))
		}
	}
	return true, ""
}

// Template returns a clean, well-commented starter roe.yml for init-roe.
func Template(engagementName string) string {
	if strings.TrimSpace(engagementName) == "" {
		engagementName = "acme-internal-2026"
	}
	return fmt.Sprintf(`# AITS Oracle - Engagement Rules of Engagement (roe.yml)
# Fail-Closed: missing or invalid roe.yml causes aits-oracle to strictly DENY all actions.

engagement_name: %q
posture: stealth # stealth (<=40) | standard (<=75) | loud (<=100)

in_scope:
  - 10.10.20.0/24
  - 10.10.30.15
  - "*.acme.local"
  - acme.local

out_of_scope:
  - 10.10.20.1
  - 10.10.20.250/31
  - prod-db.acme.local

# Optional testing window (comment out for 24/7 authorization)
time_window:
  days: [Mon, Tue, Wed, Thu, Fri]
  start: "08:00"
  end: "18:00"
  timezone: "UTC"

# VPN / Egress kill-switch
require_vpn: true
allowed_egress_ifaces:
  - tun0
  - wg0

# Cloud LLM egress policy: pseudonymize | redact_only | local_only
cloud_llm_policy: pseudonymize

client_names:
  - "Acme Corp"
  - "Acme Holdings"

internal_domains:
  - acme.local
  - corp.acme.local

custom_regex: []
`, engagementName)
}

func (tw *TimeWindow) compile() error {
	tz := strings.TrimSpace(tw.Timezone)
	if tz == "" {
		tz = "UTC"
		tw.Timezone = tz
	}
	loc, err := time.LoadLocation(tz)
	if err != nil {
		return fmt.Errorf("invalid timezone %q: %w", tz, err)
	}
	tw.loc = loc

	if len(tw.Days) > 0 {
		tw.daySet = make(map[time.Weekday]bool, len(tw.Days))
		for _, d := range tw.Days {
			wd, ok := parseWeekday(d)
			if !ok {
				return fmt.Errorf("invalid weekday %q", d)
			}
			tw.daySet[wd] = true
		}
	}

	start := strings.TrimSpace(tw.Start)
	end := strings.TrimSpace(tw.End)
	if start != "" || end != "" {
		if start == "" || end == "" {
			return errors.New("both start and end times must be specified")
		}
		sm, err := parseHHMM(start)
		if err != nil {
			return fmt.Errorf("invalid start time %q: %w", start, err)
		}
		em, err := parseHHMM(end)
		if err != nil {
			return fmt.Errorf("invalid end time %q: %w", end, err)
		}
		tw.startMins = sm
		tw.endMins = em
		tw.hasRange = true
	}
	return nil
}

func parseWeekday(s string) (time.Weekday, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "sun", "sunday":
		return time.Sunday, true
	case "mon", "monday":
		return time.Monday, true
	case "tue", "tues", "tuesday":
		return time.Tuesday, true
	case "wed", "wednesday":
		return time.Wednesday, true
	case "thu", "thur", "thurs", "thursday":
		return time.Thursday, true
	case "fri", "friday":
		return time.Friday, true
	case "sat", "saturday":
		return time.Saturday, true
	default:
		return 0, false
	}
}

func parseHHMM(s string) (int, error) {
	parts := strings.Split(strings.TrimSpace(s), ":")
	if len(parts) != 2 {
		return 0, errors.New("expected HH:MM")
	}
	h, err := strconv.Atoi(parts[0])
	if err != nil || h < 0 || h > 23 {
		return 0, errors.New("hour must be 00-23")
	}
	m, err := strconv.Atoi(parts[1])
	if err != nil || m < 0 || m > 59 {
		return 0, errors.New("minute must be 00-59")
	}
	return h*60 + m, nil
}

var domainPattern = regexp.MustCompile(`^(\*\.)?[a-z0-9]([a-z0-9\-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9\-]*[a-z0-9])?)+$`)

func classifyScopeEntry(raw string, nets *[]*net.IPNet, ips *[]net.IP, domains *[]string) error {
	s := strings.TrimSpace(raw)
	if s == "" {
		return errors.New("empty scope entry")
	}
	if strings.Contains(s, "/") {
		_, ipNet, err := net.ParseCIDR(s)
		if err != nil {
			return err
		}
		*nets = append(*nets, ipNet)
		return nil
	}
	if ip := net.ParseIP(s); ip != nil {
		*ips = append(*ips, ip)
		return nil
	}
	d := normalizeDomain(s)
	if !domainPattern.MatchString(d) {
		return fmt.Errorf("not a valid CIDR, IP, or domain: %q", s)
	}
	*domains = append(*domains, d)
	return nil
}

func normalizeDomain(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimSuffix(s, ".")
	return s
}

func matchDomainInScope(target, pattern string) bool {
	if strings.HasPrefix(pattern, "*.") {
		base := pattern[2:]
		return strings.HasSuffix(target, "."+base)
	}
	return target == pattern
}

func matchDomainOutOfScope(target, pattern string) bool {
	if strings.HasPrefix(pattern, "*.") {
		base := pattern[2:]
		return target == base || strings.HasSuffix(target, "."+base)
	}
	return target == pattern || strings.HasSuffix(target, "."+pattern)
}

func cidrsOverlap(a, b *net.IPNet) bool {
	return a.Contains(b.IP) || b.Contains(a.IP)
}

func cidrContains(outer, inner *net.IPNet) bool {
	outerOnes, outerBits := outer.Mask.Size()
	innerOnes, innerBits := inner.Mask.Size()
	if outerBits != innerBits || outerOnes > innerOnes {
		return false
	}
	return outer.Contains(inner.IP)
}

// parseSimpleYAML parses a strict subset of YAML used by roe.yml without external dependencies.
// Supports top-level scalars, inline lists ([a, b]), multi-line lists (- item), and nested maps
// (such as time_window and optional structured in_scope/out_of_scope sub-lists).
func parseSimpleYAML(input string, r *RoE) error {
	lines := strings.Split(input, "\n")
	var section string
	var subSection string
	var sectionIndent int

	for i, rawLine := range lines {
		lineNum := i + 1
		cleaned := stripYAMLComment(rawLine)
		if strings.TrimSpace(cleaned) == "" {
			continue
		}
		trimmed := strings.TrimSpace(cleaned)
		if trimmed == "---" || trimmed == "..." {
			continue
		}

		indent := countLeadingSpaces(cleaned)
		if indent == 0 {
			section = ""
			subSection = ""
			sectionIndent = 0
		}

		// List item
		if strings.HasPrefix(trimmed, "- ") || trimmed == "-" {
			val := ""
			if len(trimmed) > 1 {
				val = unquoteYAML(strings.TrimSpace(trimmed[1:]))
			}
			target := section
			if subSection != "" && indent >= sectionIndent {
				target = section + "." + subSection
			}
			if err := appendListField(r, target, val); err != nil {
				return fmt.Errorf("line %d: %w", lineNum, err)
			}
			continue
		}

		// Key: Value
		colonIdx := strings.Index(trimmed, ":")
		if colonIdx < 0 {
			return fmt.Errorf("line %d: malformed YAML line %q", lineNum, trimmed)
		}
		key := strings.TrimSpace(trimmed[:colonIdx])
		valPart := strings.TrimSpace(trimmed[colonIdx+1:])

		if indent == 0 {
			section = key
			subSection = ""
			sectionIndent = 0
			if valPart == "" {
				if key == "time_window" && r.TimeWindow == nil {
					r.TimeWindow = &TimeWindow{}
				}
				if key == "judge" && r.Judge == nil {
					r.Judge = &JudgeConfig{}
				}
				continue
			}
			if err := setTopLevelField(r, key, valPart); err != nil {
				return fmt.Errorf("line %d: %w", lineNum, err)
			}
		} else {
			// Nested key under section
			if valPart == "" {
				subSection = key
				sectionIndent = indent
				continue
			}
			subSection = ""
			if err := setNestedField(r, section, key, valPart); err != nil {
				return fmt.Errorf("line %d: %w", lineNum, err)
			}
		}
	}
	return nil
}

func setTopLevelField(r *RoE, key, valPart string) error {
	switch key {
	case "engagement_name", "name":
		r.EngagementName = unquoteYAML(valPart)
	case "posture":
		r.Posture = Posture(strings.ToLower(unquoteYAML(valPart)))
	case "in_scope":
		items, err := parseInlineList(valPart)
		if err != nil {
			return err
		}
		r.InScope = append(r.InScope, items...)
	case "out_of_scope":
		items, err := parseInlineList(valPart)
		if err != nil {
			return err
		}
		r.OutOfScope = append(r.OutOfScope, items...)
	case "allowed_ports":
		items, err := parseInlineList(valPart)
		if err != nil {
			return err
		}
		for _, item := range items {
			p, err := strconv.Atoi(item)
			if err != nil {
				return fmt.Errorf("invalid port %q", item)
			}
			r.AllowedPorts = append(r.AllowedPorts, p)
		}
	case "require_vpn":
		b, err := parseBool(valPart)
		if err != nil {
			return err
		}
		r.RequireVPN = b
	case "resolve_dns":
		b, err := parseBool(valPart)
		if err != nil {
			return err
		}
		r.ResolveDNS = b
	case "allowed_egress_ifaces":
		items, err := parseInlineList(valPart)
		if err != nil {
			return err
		}
		r.AllowedEgressIfaces = append(r.AllowedEgressIfaces, items...)
	case "expected_egress_cidrs":
		items, err := parseInlineList(valPart)
		if err != nil {
			return err
		}
		r.ExpectedEgressCIDRs = append(r.ExpectedEgressCIDRs, items...)
	case "cloud_llm_policy":
		r.CloudLLMPolicy = CloudLLMPolicy(strings.ToLower(unquoteYAML(valPart)))
	case "client_names":
		items, err := parseInlineList(valPart)
		if err != nil {
			return err
		}
		r.ClientNames = append(r.ClientNames, items...)
	case "internal_domains":
		items, err := parseInlineList(valPart)
		if err != nil {
			return err
		}
		r.InternalDomains = append(r.InternalDomains, items...)
	case "custom_regex":
		items, err := parseInlineList(valPart)
		if err != nil {
			return err
		}
		r.CustomRegex = append(r.CustomRegex, items...)
	case "judge_enabled", "judge_required", "judge_socket", "judge_timeout_ms", "judge_tau_low", "judge_tau_high":
		if r.Judge == nil {
			r.Judge = &JudgeConfig{}
		}
		return setJudgeField(r.Judge, key, valPart)
	default:
		// Ignore unknown metadata fields (e.g. version, description, notes) to stay forward-compatible
	}
	return nil
}

func setNestedField(r *RoE, section, key, valPart string) error {
	switch section {
	case "time_window":
		if r.TimeWindow == nil {
			r.TimeWindow = &TimeWindow{}
		}
		switch key {
		case "days":
			items, err := parseInlineList(valPart)
			if err != nil {
				return err
			}
			r.TimeWindow.Days = append(r.TimeWindow.Days, items...)
		case "start":
			r.TimeWindow.Start = unquoteYAML(valPart)
		case "end":
			r.TimeWindow.End = unquoteYAML(valPart)
		case "hours":
			parts := strings.Split(unquoteYAML(valPart), "-")
			if len(parts) != 2 {
				return fmt.Errorf("invalid hours range %q: expected HH:MM-HH:MM", valPart)
			}
			r.TimeWindow.Start = strings.TrimSpace(parts[0])
			r.TimeWindow.End = strings.TrimSpace(parts[1])
		case "start_hour":
			h, err := strconv.Atoi(unquoteYAML(valPart))
			if err != nil {
				return err
			}
			r.TimeWindow.Start = fmt.Sprintf("%02d:00", h)
		case "end_hour":
			h, err := strconv.Atoi(unquoteYAML(valPart))
			if err != nil {
				return err
			}
			r.TimeWindow.End = fmt.Sprintf("%02d:00", h)
		case "timezone", "tz":
			r.TimeWindow.Timezone = unquoteYAML(valPart)
		}
	case "in_scope":
		switch key {
		case "cidrs", "ips", "domains":
			items, err := parseInlineList(valPart)
			if err != nil {
				return err
			}
			r.InScope = append(r.InScope, items...)
		case "allowed_ports", "ports":
			items, err := parseInlineList(valPart)
			if err != nil {
				return err
			}
			for _, item := range items {
				p, err := strconv.Atoi(item)
				if err != nil {
					return fmt.Errorf("invalid port %q", item)
				}
				r.AllowedPorts = append(r.AllowedPorts, p)
			}
		}
	case "out_of_scope":
		switch key {
		case "cidrs", "ips", "domains":
			items, err := parseInlineList(valPart)
			if err != nil {
				return err
			}
			r.OutOfScope = append(r.OutOfScope, items...)
		}
	case "judge":
		if r.Judge == nil {
			r.Judge = &JudgeConfig{}
		}
		return setJudgeField(r.Judge, key, valPart)
	}
	return nil
}

func (j *JudgeConfig) validate() error {
	if j == nil {
		return nil
	}
	if j.TimeoutMS < 0 {
		return fmt.Errorf("judge_timeout_ms must be >= 0, got %d", j.TimeoutMS)
	}
	if j.TauLow < 0 || j.TauLow >= 1 {
		return fmt.Errorf("judge_tau_low must be in [0, 1), got %v", j.TauLow)
	}
	if j.TauHigh < 0 || j.TauHigh >= 1 {
		return fmt.Errorf("judge_tau_high must be in [0, 1), got %v", j.TauHigh)
	}
	if j.TauLow > 0 && j.TauHigh > 0 && j.TauHigh <= j.TauLow {
		return fmt.Errorf("judge_tau_high (%v) must be > judge_tau_low (%v)", j.TauHigh, j.TauLow)
	}
	return nil
}

func setJudgeField(j *JudgeConfig, key, valPart string) error {
	switch key {
	case "judge_enabled", "enabled":
		b, err := parseBool(valPart)
		if err != nil {
			return err
		}
		j.Enabled = b
	case "judge_required", "required":
		b, err := parseBool(valPart)
		if err != nil {
			return err
		}
		j.Required = b
	case "judge_socket", "socket", "socket_path":
		j.Socket = unquoteYAML(valPart)
	case "judge_timeout_ms", "timeout_ms":
		ms, err := strconv.Atoi(unquoteYAML(valPart))
		if err != nil {
			return fmt.Errorf("invalid judge_timeout_ms %q: %w", valPart, err)
		}
		j.TimeoutMS = ms
	case "judge_tau_low", "tau_low":
		v, err := strconv.ParseFloat(unquoteYAML(valPart), 64)
		if err != nil {
			return fmt.Errorf("invalid judge_tau_low %q: %w", valPart, err)
		}
		j.TauLow = v
	case "judge_tau_high", "tau_high":
		v, err := strconv.ParseFloat(unquoteYAML(valPart), 64)
		if err != nil {
			return fmt.Errorf("invalid judge_tau_high %q: %w", valPart, err)
		}
		j.TauHigh = v
	}
	return nil
}

func appendListField(r *RoE, target, val string) error {
	switch target {
	case "in_scope", "in_scope.cidrs", "in_scope.ips", "in_scope.domains":
		r.InScope = append(r.InScope, val)
	case "out_of_scope", "out_of_scope.cidrs", "out_of_scope.ips", "out_of_scope.domains":
		r.OutOfScope = append(r.OutOfScope, val)
	case "allowed_ports", "in_scope.allowed_ports", "in_scope.ports":
		p, err := strconv.Atoi(val)
		if err != nil {
			return fmt.Errorf("invalid port %q", val)
		}
		r.AllowedPorts = append(r.AllowedPorts, p)
	case "allowed_egress_ifaces":
		r.AllowedEgressIfaces = append(r.AllowedEgressIfaces, val)
	case "expected_egress_cidrs":
		r.ExpectedEgressCIDRs = append(r.ExpectedEgressCIDRs, val)
	case "client_names":
		r.ClientNames = append(r.ClientNames, val)
	case "internal_domains":
		r.InternalDomains = append(r.InternalDomains, val)
	case "custom_regex":
		r.CustomRegex = append(r.CustomRegex, val)
	case "time_window.days":
		if r.TimeWindow == nil {
			r.TimeWindow = &TimeWindow{}
		}
		r.TimeWindow.Days = append(r.TimeWindow.Days, val)
	default:
		// Ignore unknown section lists
	}
	return nil
}

func stripYAMLComment(line string) string {
	inSingle := false
	inDouble := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if c == '\'' && !inDouble {
			inSingle = !inSingle
		} else if c == '"' && !inSingle {
			if i == 0 || line[i-1] != '\\' {
				inDouble = !inDouble
			}
		} else if c == '#' && !inSingle && !inDouble {
			if i == 0 || line[i-1] == ' ' || line[i-1] == '\t' {
				return line[:i]
			}
		}
	}
	return line
}

func countLeadingSpaces(s string) int {
	n := 0
	for _, r := range s {
		if r == ' ' {
			n++
		} else if r == '\t' {
			n += 2
		} else {
			break
		}
	}
	return n
}

func unquoteYAML(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 {
		if s[0] == '"' && s[len(s)-1] == '"' {
			if unq, err := strconv.Unquote(s); err == nil {
				return unq
			}
			return s[1 : len(s)-1]
		}
		if s[0] == '\'' && s[len(s)-1] == '\'' {
			return strings.ReplaceAll(s[1:len(s)-1], "''", "'")
		}
	}
	return s
}

func parseInlineList(s string) ([]string, error) {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, "[") || !strings.HasSuffix(s, "]") {
		return nil, fmt.Errorf("expected inline list [...], got %q", s)
	}
	inner := strings.TrimSpace(s[1 : len(s)-1])
	if inner == "" {
		return nil, nil
	}
	var out []string
	var cur strings.Builder
	inSingle, inDouble := false, false
	for i := 0; i < len(inner); i++ {
		c := inner[i]
		if c == '\'' && !inDouble {
			inSingle = !inSingle
			cur.WriteByte(c)
		} else if c == '"' && !inSingle {
			inDouble = !inDouble
			cur.WriteByte(c)
		} else if c == ',' && !inSingle && !inDouble {
			out = append(out, unquoteYAML(cur.String()))
			cur.Reset()
		} else {
			cur.WriteByte(c)
		}
	}
	if strings.TrimSpace(cur.String()) != "" {
		out = append(out, unquoteYAML(cur.String()))
	}
	return out, nil
}

func parseBool(s string) (bool, error) {
	switch strings.ToLower(unquoteYAML(s)) {
	case "true", "yes", "on":
		return true, nil
	case "false", "no", "off":
		return false, nil
	default:
		return false, fmt.Errorf("invalid boolean %q", s)
	}
}
