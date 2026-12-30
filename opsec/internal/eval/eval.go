package eval

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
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
)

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
	AuditLogPath   string
	Now            func() time.Time
	BurstWindow    time.Duration
	BurstLimit     int
	ResolveDNS     bool
	DNSResolver    func(ctx context.Context, host string) ([]net.IP, error)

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

func newDecisionID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("dec-%d", time.Now().UnixNano())
	}
	return "dec-" + hex.EncodeToString(b[:])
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
