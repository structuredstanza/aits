package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/aits/opsec/internal/eval"
	"github.com/aits/opsec/internal/judge"
	"github.com/aits/opsec/internal/kb"
	"github.com/aits/opsec/internal/scrub"
	"github.com/aits/opsec/internal/telemetry"
)

const (
	// EnvSocketPath overrides the default Unix Domain Socket path.
	EnvSocketPath = "AITS_OPSEC_SOCKET"

	maxBodyBytes = 4 << 20 // 4 MiB
)

// DefaultSocketPath returns $AITS_OPSEC_SOCKET or ~/.aits/opsec.sock.
func DefaultSocketPath() string {
	if p := strings.TrimSpace(os.Getenv(EnvSocketPath)); p != "" {
		return p
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return filepath.Join(os.TempDir(), "aits-oracle.sock")
	}
	return filepath.Join(home, ".aits", "opsec.sock")
}

// DefaultContainerSocketPath returns the restricted container UDS path alongside hostSocket.
func DefaultContainerSocketPath(hostSocket string) string {
	if strings.TrimSpace(hostSocket) == "" {
		hostSocket = DefaultSocketPath()
	}
	return filepath.Join(filepath.Dir(hostSocket), "opsec-container.sock")
}

// TextRequest is used for /v1/scrub and /v1/rehydrate.
type TextRequest struct {
	Text string `json:"text"`
}

// RehydrateResponse is returned by /v1/rehydrate.
type RehydrateResponse struct {
	Text string `json:"text"`
}

// KBSearchRequest is accepted by POST /v1/kb/search.
type KBSearchRequest struct {
	Query string `json:"query"`
	Limit int    `json:"limit,omitempty"`
}

// KBSearchResponse is returned by /v1/kb/search.
type KBSearchResponse struct {
	Query   string     `json:"query"`
	Matches []kb.Match `json:"matches"`
}

// ScreenRequest is accepted by POST /v1/screen.
type ScreenRequest struct {
	Head judge.Head `json:"head"`
	Text string     `json:"text"`
}

// ConfigRequest is accepted by POST /v1/config.
type ConfigRequest struct {
	OracleEnabled *bool `json:"oracle_enabled,omitempty"`
	JudgeEnabled  *bool `json:"judge_enabled,omitempty"`
}

// HaltRequest is accepted by POST /v1/halt.
type HaltRequest struct {
	Halted bool   `json:"halted"`
	Reason string `json:"reason,omitempty"`
}

// TelemetryResponse is returned by GET /v1/telemetry.
type TelemetryResponse struct {
	Containers []telemetry.ContainerMetrics `json:"containers"`
}

// ApprovalsResponse is returned by GET /v1/approvals.
type ApprovalsResponse struct {
	Approvals []eval.ApprovalRecord `json:"approvals"`
}

// ApprovalDecisionRequest is accepted by POST /v1/approvals/decide.
type ApprovalDecisionRequest struct {
	DecisionID     string `json:"decision_id"`
	Decision       string `json:"decision"`
	OperatorReason string `json:"operator_reason,omitempty"`
}

// ApprovalDecisionResponse is returned by POST /v1/approvals/decide.
type ApprovalDecisionResponse struct {
	Approval eval.ApprovalRecord  `json:"approval"`
	Receipt  eval.DecisionReceipt `json:"receipt"`
}

// StatusResponse is returned by GET /v1/status.
type StatusResponse struct {
	Status            string   `json:"status"`
	Version           string   `json:"version"`
	Socket            string   `json:"socket"`
	RoELoaded         bool     `json:"roe_loaded"`
	RoEError          string   `json:"roe_error,omitempty"`
	Engagement        string   `json:"engagement,omitempty"`
	Posture           string   `json:"posture,omitempty"`
	RoEHash           string   `json:"roe_hash,omitempty"`
	RequireVPN        bool     `json:"require_vpn"`
	VPNActiveIface    string   `json:"vpn_active_iface,omitempty"`
	VPNOK             bool     `json:"vpn_ok"`
	KBRuleCount       int      `json:"kb_rule_count"`
	BurstRate1m       int      `json:"burst_rate_1m"`
	OracleEnabled     bool     `json:"oracle_enabled"`
	JudgeEnabled      bool     `json:"judge_enabled"`
	JudgeLatencyMS    int64    `json:"judge_latency_ms,omitempty"`
	JudgeConfidence   float64  `json:"judge_confidence,omitempty"`
	CloudLLMPolicy    string   `json:"cloud_llm_policy,omitempty"`
	RuntimeContainers int      `json:"runtime_containers,omitempty"`
	RuntimeNoiseScore int      `json:"runtime_noise_score,omitempty"`
	RuntimeAlerts     []string `json:"runtime_alerts,omitempty"`
	PendingApprovals  int      `json:"pending_approvals,omitempty"`
	Halted            bool     `json:"halted,omitempty"`
	HaltReason        string   `json:"halt_reason,omitempty"`
}

// Server is the local-only Unix Domain Socket HTTP/JSON daemon (zero TCP exposure).
type Server struct {
	SocketPath          string
	ContainerSocketPath string
	Version             string
	Evaluator           *eval.Evaluator
	Scrubber            *scrub.Scrubber
	KB                  *kb.Index
	Telemetry           *telemetry.Collector

	httpServer          *http.Server
	listener            net.Listener
	containerHTTPServer *http.Server
	containerListener   net.Listener
}

// NewServer constructs a UDS daemon with the given components.
func NewServer(socketPath, version string, ev *eval.Evaluator, sc *scrub.Scrubber, idx *kb.Index) *Server {
	if strings.TrimSpace(socketPath) == "" {
		socketPath = DefaultSocketPath()
	}
	if idx == nil {
		if ev != nil && ev.KB != nil {
			idx = ev.KB
		} else {
			idx = kb.DefaultIndex()
		}
	}
	if ev == nil {
		ev = eval.NewEvaluator(nil, errors.New("evaluator not configured"), idx)
	}
	if sc == nil {
		sc, _ = scrub.New(scrub.Options{RoE: ev.RoE})
	}
	s := &Server{
		SocketPath: socketPath,
		Version:    version,
		Evaluator:  ev,
		Scrubber:   sc,
		KB:         idx,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/evaluate", s.handleEvaluate)
	mux.HandleFunc("/v1/screen", s.handleScreen)
	mux.HandleFunc("/v1/config", s.handleConfig)
	mux.HandleFunc("/v1/halt", s.handleHalt)
	mux.HandleFunc("/v1/scrub", s.handleScrub)
	mux.HandleFunc("/v1/rehydrate", s.handleRehydrate)
	mux.HandleFunc("/v1/kb/search", s.handleKBSearch)
	mux.HandleFunc("/v1/status", s.handleStatus)
	mux.HandleFunc("/v1/telemetry", s.handleTelemetry)
	mux.HandleFunc("/v1/approvals", s.handleApprovals)
	mux.HandleFunc("/v1/approvals/decide", s.handleApprovalsDecide)

	s.httpServer = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	containerMux := http.NewServeMux()
	containerMux.HandleFunc("/v1/status", s.handleStatus)
	containerMux.HandleFunc("/v1/telemetry", s.handleTelemetry)
	containerMux.HandleFunc("/v1/approvals", handleContainerForbidden)
	containerMux.HandleFunc("/v1/kb/search", s.handleKBSearch)
	containerMux.HandleFunc("/v1/evaluate", s.handleEvaluate)
	containerMux.HandleFunc("/v1/screen", s.handleScreen)
	containerMux.HandleFunc("/v1/scrub", s.handleScrub)
	containerMux.HandleFunc("/v1/config", handleContainerForbidden)
	containerMux.HandleFunc("/v1/rehydrate", handleContainerForbidden)
	containerMux.HandleFunc("/v1/approvals/decide", handleContainerForbidden)
	containerMux.HandleFunc("/v1/halt", handleContainerForbidden)
	containerMux.HandleFunc("/", handleContainerForbidden)

	s.containerHTTPServer = &http.Server{
		Handler:           containerMux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	return s
}

func handleContainerForbidden(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden on restricted container socket"})
}

func listenUDS(socketPath string) (net.Listener, error) {
	dir := filepath.Dir(socketPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create socket dir %s: %w", dir, err)
	}
	if fi, err := os.Lstat(socketPath); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("refusing to remove non-socket path %s (mode %s)", socketPath, fi.Mode())
		}
		if err := os.Remove(socketPath); err != nil {
			return nil, fmt.Errorf("remove stale socket %s: %w", socketPath, err)
		}
	}
	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		return nil, fmt.Errorf("listen unix %s: %w", socketPath, err)
	}
	if err := os.Chmod(socketPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(socketPath)
		return nil, fmt.Errorf("chmod 0600 %s: %w", socketPath, err)
	}
	return ln, nil
}

// Listen binds the host UDS (and optional restricted container UDS) with strict 0600 permissions.
func (s *Server) Listen() error {
	ln, err := listenUDS(s.SocketPath)
	if err != nil {
		return err
	}
	s.listener = ln

	cSock := strings.TrimSpace(s.ContainerSocketPath)
	if cSock != "" && filepath.Clean(cSock) != filepath.Clean(s.SocketPath) {
		cLn, err := listenUDS(cSock)
		if err != nil {
			_ = ln.Close()
			_ = os.Remove(s.SocketPath)
			s.listener = nil
			return err
		}
		s.containerListener = cLn
	}
	return nil
}

// Serve serves requests on the bound UDS listener(s) until ctx is cancelled or Shutdown/Close is called.
func (s *Server) Serve(ctx context.Context) error {
	if s.listener == nil {
		if err := s.Listen(); err != nil {
			return err
		}
	}
	serveCtx, cancelServe := context.WithCancel(ctx)
	defer cancelServe()

	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		<-serveCtx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = s.Shutdown(shutCtx)
	}()

	if s.containerListener == nil {
		err := s.httpServer.Serve(s.listener)
		cancelServe()
		<-watchDone
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}

	errCh := make(chan error, 2)
	go func() { errCh <- s.httpServer.Serve(s.listener) }()
	go func() { errCh <- s.containerHTTPServer.Serve(s.containerListener) }()

	var firstErr error
	for i := 0; i < 2; i++ {
		err := <-errCh
		if err != nil && !errors.Is(err, http.ErrServerClosed) && firstErr == nil {
			firstErr = err
		}
		cancelServe()
	}
	<-watchDone
	return firstErr
}

// Shutdown gracefully stops the HTTP server(s) and removes bound socket files.
func (s *Server) Shutdown(ctx context.Context) error {
	err := s.httpServer.Shutdown(ctx)
	if s.containerListener != nil && s.containerHTTPServer != nil {
		if cErr := s.containerHTTPServer.Shutdown(ctx); cErr != nil && err == nil {
			err = cErr
		}
		if s.ContainerSocketPath != "" {
			_ = os.Remove(s.ContainerSocketPath)
		}
	}
	if s.SocketPath != "" {
		_ = os.Remove(s.SocketPath)
	}
	return err
}

// Close shuts down the server(s) with a bounded timeout.
func (s *Server) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return s.Shutdown(ctx)
}

func (s *Server) handleEvaluate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req eval.Request
	if err := decodeJSON(r.Body, &req); err != nil {
		now := time.Now().UTC()
		decID := fmt.Sprintf("dec-badreq-%d", now.UnixNano())
		receipt := eval.DecisionReceipt{
			DecisionID: decID,
			Timestamp:  now.Format(time.RFC3339Nano),
			Caller:     "invalid-json",
			Verdict:    eval.VerdictDeny,
		}
		receipt.ReceiptHash = eval.ComputeReceiptHash(receipt, "")
		writeJSON(w, http.StatusBadRequest, eval.Response{
			Verdict:    eval.VerdictDeny,
			Stage:      "decode",
			DecisionID: decID,
			Reason:     fmt.Sprintf("fail-closed: malformed evaluate request: %v", err),
			Receipt:    receipt,
		})
		return
	}
	resp := s.Evaluator.Evaluate(req)
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleScrub(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req TextRequest
	if err := decodeJSON(r.Body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, scrub.Result{
			Blocked: true,
			Reason:  fmt.Sprintf("fail-closed: malformed scrub request: %v", err),
		})
		return
	}
	res := s.Scrubber.Scrub(req.Text)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleRehydrate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req TextRequest
	if err := decodeJSON(r.Body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, RehydrateResponse{Text: s.Scrubber.Rehydrate(req.Text)})
}

func (s *Server) handleKBSearch(w http.ResponseWriter, r *http.Request) {
	var query string
	limit := 10
	switch r.Method {
	case http.MethodGet:
		query = strings.TrimSpace(r.URL.Query().Get("q"))
		if lStr := strings.TrimSpace(r.URL.Query().Get("limit")); lStr != "" {
			if n, err := strconv.Atoi(lStr); err == nil && n > 0 {
				limit = n
			}
		}
	case http.MethodPost:
		var req KBSearchRequest
		if err := decodeJSON(r.Body, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		query = strings.TrimSpace(req.Query)
		if req.Limit > 0 {
			limit = req.Limit
		}
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET or POST required"})
		return
	}
	matches := s.KB.Search(query, limit)
	if matches == nil {
		matches = []kb.Match{}
	}
	writeJSON(w, http.StatusOK, KBSearchResponse{Query: query, Matches: matches})
}

func (s *Server) handleScreen(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req ScreenRequest
	if err := decodeJSON(r.Body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, eval.ScreenResult{
			Verdict: eval.VerdictDeny,
			Blocked: true,
			Reason:  fmt.Sprintf("fail-closed: malformed screen request: %v", err),
		})
		return
	}
	res := s.Evaluator.Screen(r.Context(), req.Head, req.Text)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req ConfigRequest
	if err := decodeJSON(r.Body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if s.Evaluator != nil {
		if req.OracleEnabled != nil {
			s.Evaluator.SetOracleEnabled(*req.OracleEnabled)
		}
		if req.JudgeEnabled != nil {
			if s.Evaluator.Judge == nil {
				if *req.JudgeEnabled {
					writeJSON(w, http.StatusBadRequest, map[string]string{"error": "tier-2 judge is not configured"})
					return
				}
			} else {
				s.Evaluator.Judge.SetEnabled(*req.JudgeEnabled)
			}
		}
	}
	writeJSON(w, http.StatusOK, s.currentStatus())
}

func (s *Server) handleHalt(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req HaltRequest
	if err := decodeJSON(r.Body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if s.Evaluator != nil {
		s.Evaluator.SetHalted(req.Halted, req.Reason)
	}
	writeJSON(w, http.StatusOK, s.currentStatus())
}

func (s *Server) currentStatus() StatusResponse {
	st := StatusResponse{
		Status:        "ok",
		Version:       s.Version,
		Socket:        s.SocketPath,
		OracleEnabled: true,
	}
	if s.KB != nil {
		st.KBRuleCount = s.KB.RuleCount()
	}
	if s.Evaluator != nil {
		st.OracleEnabled = s.Evaluator.IsOracleEnabled()
		st.BurstRate1m = s.Evaluator.BurstRate1m()
		if halted, haltReason, _ := s.Evaluator.HaltState(); halted {
			st.Halted = true
			st.HaltReason = haltReason
		}
		if s.Evaluator.Judge != nil {
			st.JudgeEnabled = s.Evaluator.Judge.Enabled()
			st.JudgeLatencyMS = s.Evaluator.Judge.LastLatencyMS()
			st.JudgeConfidence = s.Evaluator.Judge.LastConfidence()
		}
		if s.Evaluator.RoEError != nil {
			st.RoEError = s.Evaluator.RoEError.Error()
		}
		var allowedIfaces []string
		if s.Evaluator.RoE != nil {
			st.RoELoaded = true
			st.Engagement = s.Evaluator.RoE.EngagementName
			st.Posture = string(s.Evaluator.RoE.Posture)
			st.RoEHash = s.Evaluator.RoE.RoEHash
			st.RequireVPN = s.Evaluator.RoE.RequireVPN
			st.CloudLLMPolicy = string(s.Evaluator.RoE.CloudLLMPolicy)
			allowedIfaces = s.Evaluator.RoE.AllowedEgressIfaces
		}
		checker := s.Evaluator.VPN
		if checker == nil {
			checker = eval.NetVPNChecker{}
		}
		if iface, ok, err := checker.CheckVPN(allowedIfaces); err == nil {
			st.VPNActiveIface = iface
			st.VPNOK = ok
		}
		if s.Evaluator.Approvals != nil {
			st.PendingApprovals = s.Evaluator.Approvals.PendingCount()
		}
	}
	if s.Telemetry != nil {
		sum := s.Telemetry.Summary()
		st.RuntimeContainers = sum.Containers
		st.RuntimeNoiseScore = sum.MaxNoiseScore
		st.RuntimeAlerts = sum.Alerts
	}
	return st
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET required"})
		return
	}
	writeJSON(w, http.StatusOK, s.currentStatus())
}

func (s *Server) handleTelemetry(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET required"})
		return
	}
	var snap []telemetry.ContainerMetrics
	if s.Telemetry != nil {
		snap = s.Telemetry.Snapshot()
	}
	if snap == nil {
		snap = []telemetry.ContainerMetrics{}
	}
	writeJSON(w, http.StatusOK, TelemetryResponse{Containers: snap})
}

func (s *Server) handleApprovals(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET required"})
		return
	}
	recs := []eval.ApprovalRecord{}
	if s.Evaluator != nil && s.Evaluator.Approvals != nil {
		recs = s.Evaluator.Approvals.List(strings.TrimSpace(r.URL.Query().Get("status")))
	}
	writeJSON(w, http.StatusOK, ApprovalsResponse{Approvals: recs})
}

func (s *Server) handleApprovalsDecide(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req ApprovalDecisionRequest
	if err := decodeJSON(r.Body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if s.Evaluator == nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "evaluator not configured"})
		return
	}
	rec, rcpt, err := s.Evaluator.DecideApproval(req.DecisionID, req.Decision, req.OperatorReason)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, ApprovalDecisionResponse{Approval: rec, Receipt: rcpt})
}

func decodeJSON(body io.Reader, dst any) error {
	dec := json.NewDecoder(io.LimitReader(body, maxBodyBytes))
	if err := dec.Decode(dst); err != nil {
		return err
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

// Client talks to the local aits-oracle Unix Domain Socket daemon.
// Evaluate and Scrub strictly FAIL CLOSED on any socket/transport/protocol error.
type Client struct {
	SocketPath string
	HTTP       *http.Client
}

// NewClient constructs a fail-closed UDS client.
func NewClient(socketPath string, timeout time.Duration) *Client {
	if strings.TrimSpace(socketPath) == "" {
		socketPath = DefaultSocketPath()
	}
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socketPath)
		},
	}
	return &Client{
		SocketPath: socketPath,
		HTTP: &http.Client{
			Transport: transport,
			Timeout:   timeout,
		},
	}
}

// Evaluate calls POST /v1/evaluate over UDS. Strictly returns DENY if unreachable or errored.
func (c *Client) Evaluate(ctx context.Context, req eval.Request) eval.Response {
	failClosed := func(reason string) eval.Response {
		now := time.Now().UTC()
		caller := req.Caller
		if caller == "" {
			caller = "client"
		}
		receipt := eval.DecisionReceipt{
			DecisionID: fmt.Sprintf("dec-failclosed-%d", now.UnixNano()),
			Timestamp:  now.Format(time.RFC3339Nano),
			Caller:     caller,
			Verdict:    eval.VerdictDeny,
		}
		receipt.ReceiptHash = eval.ComputeReceiptHash(receipt, "")
		return eval.Response{
			Verdict:    eval.VerdictDeny,
			DecisionID: receipt.DecisionID,
			Reason:     reason,
			Receipt:    receipt,
		}
	}

	raw, err := json.Marshal(req)
	if err != nil {
		return failClosed(fmt.Sprintf("fail-closed: marshal request: %v", err))
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://unix/v1/evaluate", bytes.NewReader(raw))
	if err != nil {
		return failClosed(fmt.Sprintf("fail-closed: build request: %v", err))
	}
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := c.HTTP.Do(httpReq)
	if err != nil {
		return failClosed(fmt.Sprintf("fail-closed: aits-oracle oracle unreachable at %s: %v", c.SocketPath, err))
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return failClosed(fmt.Sprintf("fail-closed: aits-oracle returned HTTP %d", resp.StatusCode))
	}
	var out eval.Response
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxBodyBytes)).Decode(&out); err != nil {
		return failClosed(fmt.Sprintf("fail-closed: decode oracle response: %v", err))
	}
	if out.Verdict == "" {
		return failClosed("fail-closed: oracle returned empty verdict")
	}
	return out
}

// Scrub calls POST /v1/scrub over UDS. Strictly returns Blocked: true if unreachable or errored.
func (c *Client) Scrub(ctx context.Context, text string) scrub.Result {
	raw, err := json.Marshal(TextRequest{Text: text})
	if err != nil {
		return scrub.Result{Blocked: true, Reason: fmt.Sprintf("fail-closed: marshal scrub request: %v", err)}
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://unix/v1/scrub", bytes.NewReader(raw))
	if err != nil {
		return scrub.Result{Blocked: true, Reason: fmt.Sprintf("fail-closed: build scrub request: %v", err)}
	}
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := c.HTTP.Do(httpReq)
	if err != nil {
		return scrub.Result{Blocked: true, Reason: fmt.Sprintf("fail-closed: aits-oracle oracle unreachable at %s: %v", c.SocketPath, err)}
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return scrub.Result{Blocked: true, Reason: fmt.Sprintf("fail-closed: aits-oracle returned HTTP %d", resp.StatusCode)}
	}
	var out scrub.Result
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxBodyBytes)).Decode(&out); err != nil {
		return scrub.Result{Blocked: true, Reason: fmt.Sprintf("fail-closed: decode scrub response: %v", err)}
	}
	return out
}

// Rehydrate calls POST /v1/rehydrate over UDS.
func (c *Client) Rehydrate(ctx context.Context, text string) (string, error) {
	raw, err := json.Marshal(TextRequest{Text: text})
	if err != nil {
		return "", err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://unix/v1/rehydrate", bytes.NewReader(raw))
	if err != nil {
		return "", err
	}
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := c.HTTP.Do(httpReq)
	if err != nil {
		return "", fmt.Errorf("aits-oracle unreachable at %s: %w", c.SocketPath, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("rehydrate returned HTTP %d", resp.StatusCode)
	}
	var out RehydrateResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxBodyBytes)).Decode(&out); err != nil {
		return "", err
	}
	return out.Text, nil
}

// KBSearch calls GET /v1/kb/search over UDS.
func (c *Client) KBSearch(ctx context.Context, query string, limit int) ([]kb.Match, error) {
	u := fmt.Sprintf("http://unix/v1/kb/search?q=%s&limit=%d", url.QueryEscape(query), limit)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.HTTP.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("aits-oracle unreachable at %s: %w", c.SocketPath, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("kb search returned HTTP %d", resp.StatusCode)
	}
	var out KBSearchResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxBodyBytes)).Decode(&out); err != nil {
		return nil, err
	}
	return out.Matches, nil
}

// Status calls GET /v1/status over UDS.
func (c *Client) Status(ctx context.Context) (*StatusResponse, error) {
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://unix/v1/status", nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.HTTP.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("aits-oracle unreachable at %s: %w", c.SocketPath, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status returned HTTP %d", resp.StatusCode)
	}
	var out StatusResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxBodyBytes)).Decode(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Screen calls POST /v1/screen over UDS. Strictly fails closed (Blocked: true, DENY) on transport/protocol error.
func (c *Client) Screen(ctx context.Context, head judge.Head, text string) eval.ScreenResult {
	raw, err := json.Marshal(ScreenRequest{Head: head, Text: text})
	if err != nil {
		return eval.ScreenResult{Verdict: eval.VerdictDeny, Blocked: true, Reason: fmt.Sprintf("fail-closed: marshal screen request: %v", err)}
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://unix/v1/screen", bytes.NewReader(raw))
	if err != nil {
		return eval.ScreenResult{Verdict: eval.VerdictDeny, Blocked: true, Reason: fmt.Sprintf("fail-closed: build screen request: %v", err)}
	}
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := c.HTTP.Do(httpReq)
	if err != nil {
		return eval.ScreenResult{Verdict: eval.VerdictDeny, Blocked: true, Reason: fmt.Sprintf("fail-closed: aits-oracle unreachable at %s: %v", c.SocketPath, err)}
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return eval.ScreenResult{Verdict: eval.VerdictDeny, Blocked: true, Reason: fmt.Sprintf("fail-closed: aits-oracle screen returned HTTP %d", resp.StatusCode)}
	}
	var out eval.ScreenResult
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxBodyBytes)).Decode(&out); err != nil {
		return eval.ScreenResult{Verdict: eval.VerdictDeny, Blocked: true, Reason: fmt.Sprintf("fail-closed: decode screen response: %v", err)}
	}
	if out.Verdict == "" {
		return eval.ScreenResult{Verdict: eval.VerdictDeny, Blocked: true, Reason: "fail-closed: screen returned empty verdict"}
	}
	return out
}

// SetConfig calls POST /v1/config over UDS to toggle oracle_enabled and/or judge_enabled.
func (c *Client) SetConfig(ctx context.Context, req ConfigRequest) (*StatusResponse, error) {
	return c.postStatusEndpoint(ctx, "/v1/config", "config", req)
}

// SetHalt calls POST /v1/halt over UDS to engage or release the global emergency halt.
func (c *Client) SetHalt(ctx context.Context, halted bool, reason string) (*StatusResponse, error) {
	return c.postStatusEndpoint(ctx, "/v1/halt", "halt", HaltRequest{Halted: halted, Reason: reason})
}

func (c *Client) postStatusEndpoint(ctx context.Context, path, label string, payload any) (*StatusResponse, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://unix"+path, bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := c.HTTP.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("aits-oracle unreachable at %s: %w", c.SocketPath, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		var errBody map[string]string
		_ = json.NewDecoder(io.LimitReader(resp.Body, maxBodyBytes)).Decode(&errBody)
		if msg := errBody["error"]; msg != "" {
			return nil, fmt.Errorf("%s returned HTTP %d: %s", label, resp.StatusCode, msg)
		}
		return nil, fmt.Errorf("%s returned HTTP %d", label, resp.StatusCode)
	}
	var out StatusResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxBodyBytes)).Decode(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Telemetry calls GET /v1/telemetry over UDS.
func (c *Client) Telemetry(ctx context.Context) ([]telemetry.ContainerMetrics, error) {
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://unix/v1/telemetry", nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.HTTP.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("aits-oracle unreachable at %s: %w", c.SocketPath, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("telemetry returned HTTP %d", resp.StatusCode)
	}
	var out TelemetryResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxBodyBytes)).Decode(&out); err != nil {
		return nil, err
	}
	return out.Containers, nil
}

// ListApprovals calls GET /v1/approvals over UDS.
func (c *Client) ListApprovals(ctx context.Context, statusFilter string) ([]eval.ApprovalRecord, error) {
	u := "http://unix/v1/approvals"
	if sf := strings.TrimSpace(statusFilter); sf != "" {
		u += "?status=" + url.QueryEscape(sf)
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.HTTP.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("aits-oracle unreachable at %s: %w", c.SocketPath, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("approvals returned HTTP %d", resp.StatusCode)
	}
	var out ApprovalsResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxBodyBytes)).Decode(&out); err != nil {
		return nil, err
	}
	if out.Approvals == nil {
		return []eval.ApprovalRecord{}, nil
	}
	return out.Approvals, nil
}

// DecideApproval calls POST /v1/approvals/decide over UDS.
func (c *Client) DecideApproval(ctx context.Context, decisionID, decision, reason string) (eval.ApprovalRecord, error) {
	raw, err := json.Marshal(ApprovalDecisionRequest{
		DecisionID:     decisionID,
		Decision:       decision,
		OperatorReason: reason,
	})
	if err != nil {
		return eval.ApprovalRecord{}, err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://unix/v1/approvals/decide", bytes.NewReader(raw))
	if err != nil {
		return eval.ApprovalRecord{}, err
	}
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := c.HTTP.Do(httpReq)
	if err != nil {
		return eval.ApprovalRecord{}, fmt.Errorf("aits-oracle unreachable at %s: %w", c.SocketPath, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		var errBody map[string]string
		_ = json.NewDecoder(io.LimitReader(resp.Body, maxBodyBytes)).Decode(&errBody)
		if msg := errBody["error"]; msg != "" {
			return eval.ApprovalRecord{}, fmt.Errorf("approvals decide returned HTTP %d: %s", resp.StatusCode, msg)
		}
		return eval.ApprovalRecord{}, fmt.Errorf("approvals decide returned HTTP %d", resp.StatusCode)
	}
	var out ApprovalDecisionResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxBodyBytes)).Decode(&out); err != nil {
		return eval.ApprovalRecord{}, err
	}
	return out.Approval, nil
}
