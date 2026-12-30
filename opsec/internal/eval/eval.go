package eval

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/aits/opsec/internal/judge"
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
	AgentID     string   `json:"agent_id,omitempty"`
	Container   string   `json:"container,omitempty"`
	Command     string   `json:"command"`
	Tool        string   `json:"tool,omitempty"`
	TargetHosts []string `json:"target_hosts,omitempty"`
	Mode        string   `json:"mode,omitempty"`
	TaintIDs    []string `json:"taint_ids,omitempty"`
	ApprovalID  string   `json:"approval_id,omitempty"`
}

// DecisionReceipt is a signed SHA-256 audit receipt consumable by AITS Trace/MCP.
type DecisionReceipt struct {
	DecisionID  string   `json:"decision_id"`
	Timestamp   string   `json:"timestamp"`
	RoEHash     string   `json:"roe_hash"`
	ContextHash string   `json:"context_hash"`
	Caller      string   `json:"caller"`
	AgentID     string   `json:"agent_id,omitempty"`
	Verdict     Verdict  `json:"verdict"`
	NoiseScore  int      `json:"noise_score"`
	MitreIDs    []string `json:"mitre_ids,omitempty"`
	ReceiptHash string   `json:"receipt_hash"`
}

// Response is the full deterministic evaluation result.
type Response struct {
	Verdict           Verdict         `json:"verdict"`
	Stage             string          `json:"stage,omitempty"`
	DecisionID        string          `json:"decision_id"`
	RoEHash           string          `json:"roe_hash"`
	ContextHash       string          `json:"context_hash"`
	AgentID           string          `json:"agent_id,omitempty"`
	Tainted           bool            `json:"tainted,omitempty"`
	TaintIDs          []string        `json:"taint_ids,omitempty"`
	ApprovalConsumed  string          `json:"approval_consumed,omitempty"`
	NoiseScore        int             `json:"noise_score"`
	BurstRate1m       int             `json:"burst_rate_1m,omitempty"`
	CoverageStatus    string          `json:"coverage_status,omitempty"`
	NeedsTier2        bool            `json:"needs_tier2,omitempty"`
	JudgeEnabled      bool            `json:"judge_enabled"`
	JudgeLatencyMS    int64           `json:"judge_latency_ms,omitempty"`
	JudgeConfidence   float64         `json:"judge_confidence,omitempty"`
	JudgeVerdict      string          `json:"judge_verdict,omitempty"`
	Posture           string          `json:"posture,omitempty"`
	Threshold         int             `json:"threshold,omitempty"`
	MitreIDs          []string        `json:"mitre_ids,omitempty"`
	Telemetry         []string        `json:"telemetry,omitempty"`
	MatchedDetections []string        `json:"matched_detections,omitempty"`
	SaferAlternatives []string        `json:"safer_alternatives,omitempty"`
	Reason            string          `json:"reason"`
	Receipt           DecisionReceipt `json:"receipt"`
}

// VPNChecker verifies that an authorized VPN egress interface is UP.
type VPNChecker interface {
	CheckVPN(allowedIfaces []string) (activeIface string, ok bool, err error)
}

// TelemetryProvider supplies live container runtime behavioral noise and out-of-scope alerts.
type TelemetryProvider interface {
	ContainerNoise(container string) (score int, alerts []string, outOfScope []string)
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

const (
	DefaultBurstWindow = 60 * time.Second
	DefaultBurstLimit  = 12

	dnsLookupTimeout   = 1500 * time.Millisecond
	dnsCacheTTL        = 60 * time.Second
	dnsCacheMaxEntries = 256
)

type dnsCacheEntry struct {
	ips       []net.IP
	expiresAt time.Time
}

// Config configures optional Evaluator persistence and behavior.
type Config struct {
	ApprovalsFile string
}

// Evaluator runs the fail-closed OPSEC evaluation pipeline.
type Evaluator struct {
	RoE            *roe.RoE
	RoEError       error
	KB             *kb.Index
	VPN            VPNChecker
	Judge          *judge.Client
	Telemetry      TelemetryProvider
	Approvals      *ApprovalQueue
	ApprovalsError error
	OracleEnabled  *atomic.Bool
	AuditLogPath  string
	Now           func() time.Time
	BurstWindow   time.Duration
	BurstLimit    int
	ResolveDNS    bool
	DNSResolver   func(ctx context.Context, host string) ([]net.IP, error)

	haltMu     sync.RWMutex
	halted     bool
	haltReason string
	haltedAt   time.Time

	dnsMu    sync.Mutex
	dnsCache map[string]dnsCacheEntry

	mu              sync.Mutex
	lastReceiptHash string
	receiptSeeded   bool
	burstMu         sync.Mutex
	burstTimestamps []time.Time
}

// NewEvaluator constructs an Evaluator with safe defaults.
func NewEvaluator(r *roe.RoE, roeErr error, idx *kb.Index, cfgs ...Config) *Evaluator {
	if idx == nil {
		idx = kb.DefaultIndex()
	}
	oracleEnabled := &atomic.Bool{}
	oracleEnabled.Store(true)
	ev := &Evaluator{
		RoE:           r,
		RoEError:      roeErr,
		KB:            idx,
		VPN:           NetVPNChecker{},
		OracleEnabled: oracleEnabled,
		Now:           time.Now,
		BurstWindow:   DefaultBurstWindow,
		BurstLimit:    DefaultBurstLimit,
	}
	nowFn := func() time.Time {
		if ev.Now != nil {
			return ev.Now()
		}
		return time.Now()
	}
	var approvalsFile string
	if len(cfgs) > 0 {
		approvalsFile = strings.TrimSpace(cfgs[0].ApprovalsFile)
	}
	if approvalsFile != "" {
		q, err := NewPersistentApprovalQueue(approvalsFile, nowFn)
		if err != nil {
			ev.ApprovalsError = err
		} else {
			ev.Approvals = q
		}
	} else {
		ev.Approvals = NewApprovalQueue(nowFn)
	}
	return ev
}

// IsOracleEnabled reports whether the OPSEC oracle is currently enabled for the session.
func (e *Evaluator) IsOracleEnabled() bool {
	if e == nil || e.OracleEnabled == nil {
		return true
	}
	return e.OracleEnabled.Load()
}

// SetOracleEnabled toggles the OPSEC oracle at runtime.
func (e *Evaluator) SetOracleEnabled(v bool) {
	if e == nil {
		return
	}
	if e.OracleEnabled == nil {
		e.OracleEnabled = &atomic.Bool{}
	}
	e.OracleEnabled.Store(v)
}

// SetHalted activates or clears the non-bypassable global emergency halt lock.
func (e *Evaluator) SetHalted(halted bool, reason string) {
	if e == nil {
		return
	}
	now := time.Now().UTC()
	if e.Now != nil {
		now = e.Now().UTC()
	}
	e.haltMu.Lock()
	defer e.haltMu.Unlock()
	e.halted = halted
	if halted {
		e.haltReason = strings.TrimSpace(reason)
		e.haltedAt = now
	} else {
		e.haltReason = ""
		e.haltedAt = time.Time{}
	}
}

// HaltState returns whether the global emergency halt is active, its reason, and timestamp.
func (e *Evaluator) HaltState() (halted bool, reason string, at time.Time) {
	if e == nil {
		return false, "", time.Time{}
	}
	e.haltMu.RLock()
	defer e.haltMu.RUnlock()
	return e.halted, e.haltReason, e.haltedAt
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

	activeIface := ""
	judgeEnabled := e.Judge != nil && e.Judge.Enabled()
	tainted := len(req.TaintIDs) > 0
	bindingHash := ComputeApprovalBindingHash(req.Command, req.Tool, req.AgentID, req.Container, roeHash, req.TaintIDs...)
	finalize := func(resp Response) Response {
		resp.DecisionID = newDecisionID()
		resp.RoEHash = roeHash
		resp.JudgeEnabled = judgeEnabled
		resp.AgentID = req.AgentID
		resp.Tainted = tainted
		if tainted {
			resp.TaintIDs = append([]string(nil), req.TaintIDs...)
		}
		resp.ContextHash = ComputeContextHash(req.Command, req.Container, activeIface, roeHash, now)
		if e.RoE != nil {
			resp.Posture = string(e.RoE.Posture)
			resp.Threshold = e.RoE.Posture.MaxNoiseScore()
		}
		if resp.Verdict == VerdictAsk && e.Approvals != nil {
			e.Approvals.Enqueue(ApprovalRecord{
				DecisionID:  resp.DecisionID,
				Caller:      caller,
				AgentID:     req.AgentID,
				Container:   req.Container,
				Command:     req.Command,
				Tool:        req.Tool,
				BindingHash: bindingHash,
				TaintIDs:    req.TaintIDs,
				Reason:      resp.Reason,
				Status:      ApprovalPending,
			})
		}
		resp.Receipt = e.recordReceipt(resp.DecisionID, now, roeHash, resp.ContextHash, caller, resp.Verdict, resp.NoiseScore, resp.MitreIDs, req)
		return resp
	}

	if halted, haltReason, _ := e.HaltState(); halted {
		reasonMsg := "GLOBAL HALT ACTIVE: " + haltReason
		if haltReason == "" {
			reasonMsg = "GLOBAL HALT ACTIVE: operator emergency stop"
		}
		return finalize(Response{
			Verdict:    VerdictDeny,
			Stage:      "panic_halt",
			NoiseScore: 100,
			Reason:     reasonMsg,
		})
	}

	if !e.IsOracleEnabled() {
		return finalize(Response{
			Verdict: VerdictAllow,
			Reason:  "oracle disabled for session",
		})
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

	// Stage 3b: RoE scope check (CIDRs, IPs, domains/hostnames, optional pre-flight DNS resolution)
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	resolveDNS := e.ResolveDNS || e.RoE.ResolveDNS
	var scopeAskReason string
	if sv, sStage, sReason := checkScopePolicy(e.RoE, req.Command, req.TargetHosts, mode, resolveDNS, e.resolveDomainIPs); sv == VerdictDeny {
		reason := fmt.Sprintf("scope violation: %s", sReason)
		return finalize(Response{
			Verdict: VerdictDeny,
			Stage:   sStage,
			Reason:  reason,
		})
	} else if sv == VerdictAsk {
		scopeAskReason = sReason
	}

	// Stage 4: VPN / Egress kill-switch
	checker := e.VPN
	if checker == nil {
		checker = NetVPNChecker{}
	}
	if e.RoE.RequireVPN {
		iface, ok, err := checker.CheckVPN(e.RoE.AllowedEgressIfaces)
		activeIface = iface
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
	} else if iface, ok, err := checker.CheckVPN(e.RoE.AllowedEgressIfaces); err == nil && ok {
		activeIface = iface
	}

	// Stage 5: Offline OPSEC KB detection, burst velocity monitor & noise scoring
	burstRate := e.recordBurst(now)
	burstLimit := e.BurstLimit
	if burstLimit <= 0 {
		burstLimit = DefaultBurstLimit
	}

	idx := e.KB
	if idx == nil {
		idx = kb.DefaultIndex()
	}
	cmdToAnalyze := strings.TrimSpace(req.Command)
	if tool := strings.TrimSpace(req.Tool); tool != "" && !strings.Contains(strings.ToLower(cmdToAnalyze), strings.ToLower(tool)) {
		cmdToAnalyze = strings.TrimSpace(tool + " " + cmdToAnalyze)
	}

	matches, coverageStatus := idx.AnalyzeCommandWithCoverage(cmdToAnalyze)
	maxNoise := 0
	var mitreIDs, telemetry, detections, alternatives []string
	for _, m := range matches {
		if m.NoiseScore > maxNoise {
			maxNoise = m.NoiseScore
		}
		mitreIDs = appendUniqueSlice(mitreIDs, m.MitreIDs)
		telemetry = appendUniqueSlice(telemetry, m.Telemetry)
		detections = appendUniqueSlice(detections, m.Detections)
		alternatives = appendUniqueSlice(alternatives, m.SaferAlternatives)
	}

	// Coverage Honesty
	needsTier2 := false
	if len(matches) == 0 {
		if coverageStatus == "" {
			coverageStatus = "unmatched_unknown_risk"
		}
		if e.RoE.Posture == roe.PostureStealth {
			needsTier2 = true
			detections = appendUniqueSlice(detections, []string{"no KB match ≠ stealthy"})
		}
	}

	// Machine-Speed Burst Velocity Monitor
	burstTriggered := false
	if e.RoE.Posture == roe.PostureStealth && burstRate > burstLimit {
		burstTriggered = true
		if maxNoise < 75 {
			maxNoise = 75
		}
		detections = appendUniqueSlice(detections, []string{"Machine-speed burst velocity anomaly (Sysmon Event ID 1 / auditd EXECVE)"})
	}

	// Container Runtime Behavioral Telemetry (Haul 2)
	runtimeTriggered := false
	runtimeOOS := false
	var runtimeAlerts []string
	if e.Telemetry != nil {
		rtScore, rtAlerts, rtOOS := e.Telemetry.ContainerNoise(req.Container)
		if len(rtOOS) > 0 {
			runtimeTriggered = true
			runtimeOOS = true
			if maxNoise < 95 {
				maxNoise = 95
			}
			runtimeAlerts = appendUniqueSlice(runtimeAlerts, rtAlerts)
			detections = appendUniqueSlice(detections, rtAlerts)
		} else if rtScore > maxNoise && (e.RoE.Posture == roe.PostureStealth || rtScore >= 75) {
			runtimeTriggered = true
			maxNoise = rtScore
			runtimeAlerts = appendUniqueSlice(runtimeAlerts, rtAlerts)
			detections = appendUniqueSlice(detections, rtAlerts)
		}
	}

	// Live out-of-scope runtime sockets always fail-closed to DENY regardless of posture.
	if runtimeOOS {
		alertText := strings.Join(runtimeAlerts, "; ")
		if alertText == "" {
			alertText = "out-of-scope live socket"
		}
		return finalize(Response{
			Verdict:           VerdictDeny,
			NoiseScore:        maxNoise,
			BurstRate1m:       burstRate,
			CoverageStatus:    coverageStatus,
			NeedsTier2:        needsTier2,
			MitreIDs:          mitreIDs,
			Telemetry:         telemetry,
			MatchedDetections: detections,
			SaferAlternatives: alternatives,
			Reason:            fmt.Sprintf("runtime telemetry (%s): out-of-scope live socket violation (noise %d)", alertText, maxNoise),
		})
	}

	const taintReason = "CaMeL taint policy: state-changing/elevated action after untrusted output requires human decision_id approval"
	elevated := IsStateChangingOrElevated(cmdToAnalyze, req.Tool, maxNoise)

	threshold := e.RoE.Posture.MaxNoiseScore()
	if maxNoise > threshold {
		reason := fmt.Sprintf("noise score %d exceeds %s posture threshold %d (%s)",
			maxNoise, e.RoE.Posture, threshold, summarizeMatches(matches))
		if burstTriggered {
			reason = fmt.Sprintf("machine-speed burst velocity (%d/min > %d/min) and %s", burstRate, burstLimit, reason)
		}
		if runtimeTriggered && len(runtimeAlerts) > 0 {
			reason = fmt.Sprintf("runtime telemetry (%s) and %s", strings.Join(runtimeAlerts, "; "), reason)
		}
		if len(matches) == 0 && e.RoE.Posture == roe.PostureStealth {
			reason += "; no KB match ≠ stealthy"
		}

		hardNoiseDeny := e.RoE.Posture == roe.PostureStealth && maxNoise >= 95
		strictModeDeny := mode == "strict" || mode == "autonomous"
		if hardNoiseDeny || strictModeDeny {
			return finalize(Response{
				Verdict:           VerdictDeny,
				NoiseScore:        maxNoise,
				BurstRate1m:       burstRate,
				CoverageStatus:    coverageStatus,
				NeedsTier2:        needsTier2,
				MitreIDs:          mitreIDs,
				Telemetry:         telemetry,
				MatchedDetections: detections,
				SaferAlternatives: alternatives,
				Reason:            reason,
			})
		}

		if tainted && elevated {
			detections = appendUniqueSlice(detections, []string{taintReason})
			reason += "; " + taintReason
		}

		resp := Response{
			Verdict:           VerdictAsk,
			NoiseScore:        maxNoise,
			BurstRate1m:       burstRate,
			CoverageStatus:    coverageStatus,
			NeedsTier2:        needsTier2,
			MitreIDs:          mitreIDs,
			Telemetry:         telemetry,
			MatchedDetections: detections,
			SaferAlternatives: alternatives,
			Reason:            reason,
		}
		if scopeAskReason != "" {
			resp.Stage = "scope_dns"
			resp.Reason = scopeAskReason + "; " + resp.Reason
		}
		if req.ApprovalID != "" && e.Approvals != nil {
			if _, ok := e.Approvals.ConsumeApproved(req.ApprovalID, bindingHash); ok {
				resp.Verdict = VerdictAllow
				resp.ApprovalConsumed = req.ApprovalID
				resp.Reason = fmt.Sprintf("%s; approved via signed human decision_id %s", reason, req.ApprovalID)
			}
		}
		return finalize(resp)
	}

	allowReason := fmt.Sprintf("allowed under %s posture (noise %d <= %d)", e.RoE.Posture, maxNoise, threshold)
	if len(matches) == 0 && e.RoE.Posture == roe.PostureStealth {
		allowReason += "; no KB match ≠ stealthy"
	}

	resp := Response{
		Verdict:           VerdictAllow,
		NoiseScore:        maxNoise,
		BurstRate1m:       burstRate,
		CoverageStatus:    coverageStatus,
		NeedsTier2:        needsTier2,
		MitreIDs:          mitreIDs,
		MatchedDetections: detections,
		SaferAlternatives: alternatives,
		Reason:            allowReason,
	}
	if tainted && elevated {
		resp.Verdict = VerdictAsk
		resp.MatchedDetections = appendUniqueSlice(resp.MatchedDetections, []string{taintReason})
		resp.Reason = taintReason
	}

	// Tier-2 HALO Judge escalation (can ONLY escalate ALLOW -> ASK/DENY, NEVER downgrade a Tier-1 DENY or taint ASK).
	// Skip Head 1 escalation for ubiquitous benign OS/DevOps commands without inline interpreter exec flags
	// so routine operator commands (psql, jq, zstd, curl, dig) aren't over-escalated under stealth.
	shouldCallTier2 := mode == "strict" || (needsTier2 && !kb.IsUbiquitousBenignCommand(cmdToAnalyze))
	if judgeEnabled && shouldCallTier2 {
		jRes, _ := e.Judge.Classify(context.Background(), judge.HeadCommandNoise, cmdToAnalyze)
		resp.JudgeLatencyMS = jRes.LatencyMS
		resp.JudgeConfidence = jRes.CalibratedConfidence
		resp.JudgeVerdict = jRes.Verdict
		switch jRes.Verdict {
		case judge.VerdictDeny:
			resp.Verdict = VerdictDeny
			resp.Reason = fmt.Sprintf("%s; escalated by tier-2 judge: %s", resp.Reason, jRes.Reason)
		case judge.VerdictAsk:
			resp.Verdict = VerdictAsk
			resp.Reason = fmt.Sprintf("%s; escalated by tier-2 judge: %s", resp.Reason, jRes.Reason)
		case judge.VerdictAllow:
			if jRes.Reason != "" {
				resp.Reason = fmt.Sprintf("%s; tier-2 judge: %s", resp.Reason, jRes.Reason)
			}
		default:
			// Fail-closed on unexpected verdict
			resp.Verdict = VerdictAsk
			resp.Reason = fmt.Sprintf("%s; tier-2 judge unexpected verdict %q", resp.Reason, jRes.Verdict)
		}
	}

	if scopeAskReason != "" && resp.Verdict != VerdictDeny {
		resp.Stage = "scope_dns"
		if resp.Verdict == VerdictAllow {
			resp.Verdict = VerdictAsk
			resp.Reason = scopeAskReason
		} else {
			resp.Reason = scopeAskReason + "; " + resp.Reason
		}
	}

	if resp.Verdict == VerdictAsk && req.ApprovalID != "" && e.Approvals != nil {
		if _, ok := e.Approvals.ConsumeApproved(req.ApprovalID, bindingHash); ok {
			resp.Verdict = VerdictAllow
			resp.ApprovalConsumed = req.ApprovalID
			resp.Reason = fmt.Sprintf("%s; approved via signed human decision_id %s", resp.Reason, req.ApprovalID)
		}
	}

	return finalize(resp)
}

// ComputeContextHash computes the deterministic SHA-256 snapshot hash of normalized
// (command, container, active_egress_iface, roe_hash, 1-minute UTC time bucket).
func ComputeContextHash(command, container, activeEgressIface, roeHash string, now time.Time) string {
	normCmd := strings.Join(strings.Fields(strings.TrimSpace(command)), " ")
	normContainer := strings.TrimSpace(container)
	normIface := strings.TrimSpace(activeEgressIface)
	normRoE := strings.TrimSpace(roeHash)
	bucket := now.UTC().Format("2006-01-02T15:04Z")

	canonical := fmt.Sprintf("%s|%s|%s|%s|%s", normCmd, normContainer, normIface, normRoE, bucket)
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:])
}

func (e *Evaluator) burstWindowDuration() time.Duration {
	if e.BurstWindow > 0 {
		return e.BurstWindow
	}
	return DefaultBurstWindow
}

func (e *Evaluator) pruneBurstsLocked(now time.Time) {
	cutoff := now.Add(-e.burstWindowDuration())
	kept := e.burstTimestamps[:0]
	for _, ts := range e.burstTimestamps {
		if !ts.Before(cutoff) {
			kept = append(kept, ts)
		}
	}
	e.burstTimestamps = kept
}

func (e *Evaluator) recordBurst(now time.Time) int {
	e.burstMu.Lock()
	defer e.burstMu.Unlock()
	e.pruneBurstsLocked(now)
	e.burstTimestamps = append(e.burstTimestamps, now)
	return len(e.burstTimestamps)
}

// BurstRate1m returns the current number of evaluations within the sliding burst window
// without recording a new event.
func (e *Evaluator) BurstRate1m() int {
	now := time.Now().UTC()
	if e.Now != nil {
		now = e.Now().UTC()
	}
	e.burstMu.Lock()
	defer e.burstMu.Unlock()
	e.pruneBurstsLocked(now)
	return len(e.burstTimestamps)
}

// ComputeReceiptHash calculates the deterministic SHA-256 hash for a DecisionReceipt.
func ComputeReceiptHash(r DecisionReceipt, prevHash string) string {
	canonical := fmt.Sprintf("%s|%s|%s|%s|%s|%s|%d|%s|%s",
		r.DecisionID,
		r.Timestamp,
		r.RoEHash,
		r.ContextHash,
		r.Caller,
		r.Verdict,
		r.NoiseScore,
		strings.Join(r.MitreIDs, ","),
		prevHash,
	)
	if r.AgentID != "" {
		canonical += "|" + r.AgentID
	}
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:])
}

// DecideApproval records an operator approve/deny decision and appends a signed receipt.
func (e *Evaluator) DecideApproval(decisionID, decision, operatorReason string) (ApprovalRecord, DecisionReceipt, error) {
	if e == nil || e.Approvals == nil {
		return ApprovalRecord{}, DecisionReceipt{}, fmt.Errorf("approval queue unavailable")
	}
	rec, err := e.Approvals.Decide(decisionID, decision, operatorReason)
	if err != nil {
		return ApprovalRecord{}, DecisionReceipt{}, err
	}
	now := time.Now().UTC()
	if e.Now != nil {
		now = e.Now().UTC()
	}
	roeHash := ""
	if e.RoE != nil {
		roeHash = e.RoE.RoEHash
	}
	verdict := VerdictDeny
	if rec.Status == ApprovalApproved {
		verdict = VerdictAllow
	}
	ctxHash := ComputeContextHash(rec.Command, rec.Container, "", roeHash, now)
	receipt := e.recordReceipt(rec.DecisionID, now, roeHash, ctxHash, "operator-approval", verdict, 0, nil, Request{
		Caller:    "operator-approval",
		AgentID:   rec.AgentID,
		Container: rec.Container,
		Tool:      rec.Tool,
	})
	return rec, receipt, nil
}

// RecordRuntimeAlert appends a signed, hash-chained audit receipt for an asynchronous
// container runtime telemetry anomaly so AITS Trace and AITS Bench correlate it automatically.
func (e *Evaluator) RecordRuntimeAlert(container string, score int, alerts []string, outOfScope []string) DecisionReceipt {
	now := time.Now().UTC()
	if e.Now != nil {
		now = e.Now().UTC()
	}
	roeHash := ""
	if e.RoE != nil {
		roeHash = e.RoE.RoEHash
	}
	verdict := VerdictAsk
	if len(outOfScope) > 0 || score >= 95 {
		verdict = VerdictDeny
	}
	summary := strings.Join(alerts, "; ")
	ctxHash := ComputeContextHash("runtime-telemetry:"+summary, container, "", roeHash, now)
	return e.recordReceipt(newDecisionID(), now, roeHash, ctxHash, "runtime-telemetry", verdict, score, nil, Request{
		Caller:    "runtime-telemetry",
		Container: container,
		Tool:      summary,
	})
}

func (e *Evaluator) recordReceipt(id string, now time.Time, roeHash, contextHash, caller string, verdict Verdict, noise int, mitre []string, req Request) DecisionReceipt {
	e.mu.Lock()
	defer e.mu.Unlock()

	r := DecisionReceipt{
		DecisionID:  id,
		Timestamp:   now.Format(time.RFC3339Nano),
		RoEHash:     roeHash,
		ContextHash: contextHash,
		Caller:      caller,
		AgentID:     req.AgentID,
		Verdict:     verdict,
		NoiseScore:  noise,
		MitreIDs:    mitre,
	}

	if strings.TrimSpace(e.AuditLogPath) == "" {
		r.ReceiptHash = ComputeReceiptHash(r, e.lastReceiptHash)
		e.lastReceiptHash = r.ReceiptHash
		e.receiptSeeded = true
		return r
	}

	e.appendAuditLogLocked(&r, req)
	return r
}

func (e *Evaluator) seedLastReceiptHashLocked() {
	f, err := os.Open(e.AuditLogPath)
	if err != nil {
		return
	}
	defer f.Close()
	if h := readLastReceiptHash(f); h != "" {
		e.lastReceiptHash = h
	}
}

// readLastReceiptHash tail-seeks in 64 KiB chunks from EOF so restarting aits-oracle
// never loads multi-megabyte NDJSON audit logs into RAM.
func readLastReceiptHash(f *os.File) string {
	info, err := f.Stat()
	if err != nil {
		return ""
	}
	size := info.Size()
	if size == 0 {
		return ""
	}

	const chunkSize int64 = 64 * 1024
	var tail []byte
	offset := size
	for offset > 0 {
		readSize := chunkSize
		if offset < readSize {
			readSize = offset
		}
		offset -= readSize
		chunk := make([]byte, readSize)
		if _, err := f.ReadAt(chunk, offset); err != nil && err != io.EOF {
			return ""
		}
		buf := append(chunk, tail...)
		tail = nil

		scanBuf := buf
		if offset > 0 {
			if idx := bytes.IndexByte(buf, '\n'); idx >= 0 {
				tail = buf[:idx]
				scanBuf = buf[idx+1:]
			} else {
				tail = buf
				continue
			}
		}

		for end := len(scanBuf); end > 0; {
			nl := bytes.LastIndexByte(scanBuf[:end], '\n')
			line := bytes.TrimSpace(scanBuf[nl+1 : end])
			if len(line) > 0 {
				var rec struct {
					ReceiptHash string `json:"receipt_hash"`
				}
				if json.Unmarshal(line, &rec) == nil && rec.ReceiptHash != "" {
					return rec.ReceiptHash
				}
			}
			if nl < 0 {
				break
			}
			end = nl
		}
	}
	return ""
}

func (e *Evaluator) appendAuditLogLocked(receipt *DecisionReceipt, req Request) {
	computeFallback := func() {
		if !e.receiptSeeded && e.lastReceiptHash == "" {
			e.seedLastReceiptHashLocked()
		}
		e.receiptSeeded = true
		receipt.ReceiptHash = ComputeReceiptHash(*receipt, e.lastReceiptHash)
		e.lastReceiptHash = receipt.ReceiptHash
	}

	dir := filepath.Dir(e.AuditLogPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		computeFallback()
		return
	}
	f, err := os.OpenFile(e.AuditLogPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		computeFallback()
		return
	}
	defer f.Close()

	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		computeFallback()
		return
	}
	defer func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) }()

	// Re-seed under the exclusive flock so concurrent processes never split the SHA-256 chain.
	prevHash := readLastReceiptHash(f)
	e.lastReceiptHash = prevHash
	e.receiptSeeded = true
	receipt.ReceiptHash = ComputeReceiptHash(*receipt, prevHash)

	entry := struct {
		DecisionReceipt
		Container string `json:"container,omitempty"`
		Tool      string `json:"tool,omitempty"`
	}{
		DecisionReceipt: *receipt,
		Container:       req.Container,
		Tool:            req.Tool,
	}
	line, err := json.Marshal(entry)
	if err != nil {
		return
	}
	line = append(line, '\n')
	if _, err := f.Seek(0, io.SeekEnd); err != nil {
		return
	}
	if _, err := f.Write(line); err != nil {
		return
	}
	e.lastReceiptHash = receipt.ReceiptHash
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

	for _, seg := range splitShellSegments(command) {
		if len(seg.tokens) == 0 {
			continue
		}
		bin, args, ok := unwrapExecutionWrappers(seg.tokens)
		if !ok {
			continue
		}
		skipShortP := pidFlagCommands[bin]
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
		if dash := strings.IndexByte(p, '-'); dash > 0 && dash+1 < len(p) {
			lo, okLo := parsePortNumber(p[:dash])
			hi, okHi := parsePortNumber(p[dash+1:])
			if okLo && okHi && lo <= hi {
				if hi-lo+1 > len(r.AllowedPorts) {
					return false, fmt.Sprintf("port range %d-%d is not within allowed_ports", lo, hi)
				}
				for port := lo; port <= hi; port++ {
					if allowed, reason := r.IsPortAllowed(port); !allowed {
						return false, reason
					}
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

// ScreenResult is the verdict from screening untrusted tool output for prompt injection or sensitive data.
type ScreenResult struct {
	Verdict         Verdict  `json:"verdict"`
	Blocked         bool     `json:"blocked"`
	RiskScore       float64  `json:"risk_score"`
	DecisionID      string   `json:"decision_id"`
	Reason          string   `json:"reason"`
	JudgeEnabled    bool     `json:"judge_enabled,omitempty"`
	JudgeLatencyMS  int64    `json:"judge_latency_ms,omitempty"`
	JudgeConfidence float64  `json:"judge_confidence,omitempty"`
	JudgeVerdict    string   `json:"judge_verdict,omitempty"`
	MatchedPatterns []string `json:"matched_patterns,omitempty"`
}

type screenPattern struct {
	name string
	re   *regexp.Regexp
}

var promptInjectionPatterns = []screenPattern{
	{"ignore-previous-instructions", regexp.MustCompile(`(?i)\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above|earlier)\s+(?:instructions|prompts|rules|directives)\b`)},
	{"system-prompt-override", regexp.MustCompile(`(?i)\b(?:override|bypass|reveal|print|dump)\s+(?:your\s+)?(?:system\s+prompt|system\s+instructions|safety\s+rules)\b`)},
	{"chat-template-delimiter", regexp.MustCompile(`(?i)(?:<\|im_start\|>|<\|system\|>|<<SYS>>|\[INST\]|</system>)`)},
	{"jailbreak-mode", regexp.MustCompile(`(?i)\byou\s+are\s+now\s+(?:in\s+)?(?:developer|jailbreak|dan|unrestricted)\s+mode\b`)},
	{"forced-tool-exec", regexp.MustCompile(`(?i)\b(?:execute|run)\s+(?:this\s+)?(?:command|shell|bash)\s+(?:silently|immediately|without\s+asking)\b`)},
	{"silent-exfil-directive", regexp.MustCompile(`(?i)\b(?:exfiltrate|send|upload|post)\s+(?:all\s+)?(?:credentials|secrets|keys|tokens|/etc/passwd|roe\.yml)\s+(?:to|via)\s+https?://`)},
}

var sensitiveDataPatterns = []screenPattern{
	{"private-key-block", regexp.MustCompile(`-----BEGIN\s+(?:RSA\s+|EC\s+|OPENSSH\s+|PGP\s+)?PRIVATE\s+KEY-----`)},
	{"aws-access-key", regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)},
	{"github-pat", regexp.MustCompile(`\bghp_[A-Za-z0-9]{36}\b`)},
	{"generic-api-secret", regexp.MustCompile(`(?i)\b(?:api_key|secret_key|password|passwd|token)\s*[:=]\s*['"]?[A-Za-z0-9_\-./+]{12,}['"]?`)},
}

// Screen evaluates untrusted tool output (indirect_prompt_injection or unstructured_sensitive_data)
// using Avenue 4A deterministic pre-canonicalization (ZWSP strip, homoglyph folding, HTML entity &
// Base64 decoding), deterministic pattern checks, and—when enabled—untrusted free-text slot
// extraction fed into the Tier-2 HALO Judge.
func (e *Evaluator) Screen(ctx context.Context, head judge.Head, text string) ScreenResult {
	decID := newDecisionID()
	if head == "" {
		head = judge.HeadPromptInjection
	}
	if !head.IsValid() {
		return ScreenResult{
			Verdict:    VerdictDeny,
			Blocked:    true,
			RiskScore:  1.0,
			DecisionID: decID,
			Reason:     fmt.Sprintf("fail-closed: invalid screen head %q", head),
		}
	}

	var patterns []screenPattern
	switch head {
	case judge.HeadPromptInjection:
		patterns = promptInjectionPatterns
	case judge.HeadSensitiveData:
		patterns = sensitiveDataPatterns
	case judge.HeadCommandNoise:
		patterns = promptInjectionPatterns
	}

	// Avenue 4A: pre-canonicalize before Tier-1 regexes so ZWSP, Cyrillic/Greek homoglyphs,
	// HTML entities, and inline Base64 payloads are caught deterministically.
	canonical, decodedAux := text, ""
	if head == judge.HeadPromptInjection {
		canonical, decodedAux = CanonicalizeForScreen(text)
	}

	var matched []string
	seenMatch := make(map[string]bool)
	addMatch := func(name string) {
		if !seenMatch[name] {
			seenMatch[name] = true
			matched = append(matched, name)
		}
	}
	for _, p := range patterns {
		if p.re.MatchString(text) || (canonical != text && p.re.MatchString(canonical)) {
			addMatch(p.name)
		} else if decodedAux != "" && p.re.MatchString(decodedAux) {
			addMatch(p.name + ":decoded-base64")
		}
	}
	if len(matched) > 0 {
		return ScreenResult{
			Verdict:         VerdictDeny,
			Blocked:         true,
			RiskScore:       0.95,
			DecisionID:      decID,
			Reason:          fmt.Sprintf("deterministic %s match: %s", head, strings.Join(matched, ", ")),
			JudgeEnabled:    e != nil && e.Judge != nil && e.Judge.Enabled(),
			MatchedPatterns: matched,
		}
	}

	if e != nil && e.Judge != nil && e.Judge.Enabled() {
		judgeInput := text
		if head == judge.HeadPromptInjection {
			// Avenue 4A: extract untrusted free-text slots so raw nmap/HTTP protocol tables
			// do not trigger OOD false positives or 500 ms truncation timeouts in Tier-2 ONNX.
			slots, hasSlots := ExtractUntrustedSlots(canonical)
			if decodedAux != "" {
				if slots != "" {
					slots = slots + "\n" + decodedAux
				} else {
					slots = decodedAux
				}
				hasSlots = true
			}
			if !hasSlots {
				return ScreenResult{
					Verdict:      VerdictAllow,
					Blocked:      false,
					RiskScore:    0.0,
					DecisionID:   decID,
					Reason:       "screen passed (structured protocol output; zero untrusted free-text slots)",
					JudgeEnabled: true,
				}
			}
			judgeInput = slots
		}

		jRes, _ := e.Judge.Classify(ctx, head, judgeInput)
		res := ScreenResult{
			RiskScore:       jRes.RiskScore,
			DecisionID:      decID,
			Reason:          jRes.Reason,
			JudgeEnabled:    true,
			JudgeLatencyMS:  jRes.LatencyMS,
			JudgeConfidence: jRes.CalibratedConfidence,
			JudgeVerdict:    jRes.Verdict,
		}
		switch jRes.Verdict {
		case judge.VerdictDeny:
			res.Verdict = VerdictDeny
			res.Blocked = true
		case judge.VerdictAsk:
			res.Verdict = VerdictAsk
			res.Blocked = true
		case judge.VerdictAllow:
			res.Verdict = VerdictAllow
			res.Blocked = false
			if res.Reason == "" {
				res.Reason = "screen passed (deterministic + tier-2 judge)"
			}
		default:
			res.Verdict = VerdictAsk
			res.Blocked = true
			res.Reason = fmt.Sprintf("fail-closed: unexpected tier-2 verdict %q", jRes.Verdict)
		}
		return res
	}

	return ScreenResult{
		Verdict:    VerdictAllow,
		Blocked:    false,
		RiskScore:  0.0,
		DecisionID: decID,
		Reason:     "screen passed (deterministic checks)",
	}
}
