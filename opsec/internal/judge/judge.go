package judge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

const (
	EnvSocketPath     = "AITS_OPSEC_JUDGE_SOCKET"
	DefaultSocketName = "opsec-judge.sock"
	DefaultTimeout    = 500 * time.Millisecond
	DefaultTauLow     = 0.3587
	DefaultTauHigh    = 0.6461
	MaxTextChars      = 6144 // ~1536 tokens; covered by sidecar sliding-window head+tail chunker
	maxResponseBytes  = 1 << 20

	VerdictAllow = "ALLOW"
	VerdictAsk   = "ASK"
	VerdictDeny  = "DENY"
)

// Head identifies the ONNX INT8 classification head on the Tier-2 judge sidecar.
type Head string

const (
	HeadCommandNoise    Head = "command_noise_tier"
	HeadPromptInjection Head = "indirect_prompt_injection"
	HeadSensitiveData   Head = "unstructured_sensitive_data"
)

// IsValid reports whether h is a supported classification head.
func (h Head) IsValid() bool {
	switch h {
	case HeadCommandNoise, HeadPromptInjection, HeadSensitiveData:
		return true
	default:
		return false
	}
}

// Config configures the UDS-only Tier-2 HALO Judge client.
type Config struct {
	Enabled    bool          `json:"enabled"`
	Required   bool          `json:"required"`
	SocketPath string        `json:"socket_path"`
	Timeout    time.Duration `json:"timeout"`
	TauLow     float64       `json:"tau_low"`
	TauHigh    float64       `json:"tau_high"`
}

// DefaultSocketPath returns $AITS_OPSEC_JUDGE_SOCKET or ~/.aits/opsec-judge.sock.
func DefaultSocketPath() string {
	if p := strings.TrimSpace(os.Getenv(EnvSocketPath)); p != "" {
		return p
	}
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return filepath.Join(os.TempDir(), DefaultSocketName)
	}
	return filepath.Join(home, ".aits", DefaultSocketName)
}

// DefaultConfig returns a Config with safe fail-closed HALO defaults.
func DefaultConfig() Config {
	return Config{
		Enabled:    false,
		Required:   false,
		SocketPath: DefaultSocketPath(),
		Timeout:    DefaultTimeout,
		TauLow:     DefaultTauLow,
		TauHigh:    DefaultTauHigh,
	}
}

// WithDefaults fills unset fields with HALO defaults and enforces TauLow < TauHigh.
func (c Config) WithDefaults() Config {
	if strings.TrimSpace(c.SocketPath) == "" {
		c.SocketPath = DefaultSocketPath()
	}
	if c.Timeout <= 0 {
		c.Timeout = DefaultTimeout
	}
	if c.TauLow <= 0 || c.TauLow >= 1 || math.IsNaN(c.TauLow) {
		c.TauLow = DefaultTauLow
	}
	if c.TauHigh <= 0 || c.TauHigh >= 1 || math.IsNaN(c.TauHigh) {
		c.TauHigh = DefaultTauHigh
	}
	if c.TauLow >= c.TauHigh {
		c.TauLow = DefaultTauLow
		c.TauHigh = DefaultTauHigh
	}
	return c
}

var tcpHostPortRe = regexp.MustCompile(`^(?:localhost|\[[^\]]+\]|(?:\d{1,3}\.){3}\d{1,3}|[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}):\d+$`)

// ValidateSocketPath enforces that the configured address is a local Unix Domain Socket path
// and rejects any TCP, HTTP, or other network URLs.
func ValidateSocketPath(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("judge socket path is empty")
	}
	lower := strings.ToLower(s)
	if strings.HasPrefix(lower, "unix://") {
		s = strings.TrimPrefix(s, s[:len("unix://")])
		if strings.TrimSpace(s) == "" {
			return "", errors.New("judge unix:// socket path is empty")
		}
		return s, nil
	}
	if strings.Contains(s, "://") {
		return "", fmt.Errorf("non-UDS address rejected: %q (only unix domain sockets are permitted)", raw)
	}
	if tcpHostPortRe.MatchString(s) {
		return "", fmt.Errorf("TCP host:port address rejected: %q (only unix domain sockets are permitted)", raw)
	}
	return s, nil
}

// Result is the HALO-gated classification verdict from the Tier-2 judge.
type Result struct {
	Allow                bool    `json:"allow"`
	RiskScore            float64 `json:"risk_score"`
	CalibratedConfidence float64 `json:"calibrated_confidence"`
	Verdict              string  `json:"verdict"`
	Model                string  `json:"model,omitempty"`
	LatencyMS            int64   `json:"latency_ms"`
	Reason               string  `json:"reason,omitempty"`
}

// HealthStatus is returned by GET /v1/health on the UDS judge sidecar.
type HealthStatus struct {
	Status      string   `json:"status"`
	Model       string   `json:"model,omitempty"`
	Ready       bool     `json:"ready"`
	Backend     string   `json:"backend,omitempty"`
	LoadedHeads []string `json:"loaded_heads,omitempty"`
}

type classifyRequest struct {
	Head Head   `json:"head"`
	Text string `json:"text"`
}

type classifyResponse struct {
	Allow                bool    `json:"allow"`
	RiskScore            float64 `json:"risk_score"`
	CalibratedConfidence float64 `json:"calibrated_confidence"`
	TauLow               float64 `json:"tau_low,omitempty"`
	TauHigh              float64 `json:"tau_high,omitempty"`
	Verdict              string  `json:"verdict,omitempty"`
	Model                string  `json:"model,omitempty"`
	LatencyMS            float64 `json:"latency_ms,omitempty"`
	Reason               string  `json:"reason,omitempty"`
}

// Client is a UDS-only HTTP/JSON client for the Tier-2 ONNX INT8 HALO Judge.
type Client struct {
	cfg            Config
	socketPath     string
	httpClient     *http.Client
	enabled        atomic.Bool
	lastLatencyMS  atomic.Int64
	lastConfidence atomic.Uint64 // float64 bits via math.Float64bits, or stored scaled
}

// NewClient constructs a UDS-only judge client, rejecting any non-UDS/TCP address.
func NewClient(cfg Config) (*Client, error) {
	cfg = cfg.WithDefaults()
	sockPath, err := ValidateSocketPath(cfg.SocketPath)
	if err != nil {
		return nil, err
	}
	cfg.SocketPath = sockPath

	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sockPath)
		},
		DisableKeepAlives: true,
	}

	c := &Client{
		cfg:        cfg,
		socketPath: sockPath,
		httpClient: &http.Client{
			Transport: transport,
			Timeout:   cfg.Timeout,
		},
	}
	c.enabled.Store(cfg.Enabled)
	return c, nil
}

// Enabled reports whether the Tier-2 judge is currently enabled.
func (c *Client) Enabled() bool {
	if c == nil {
		return false
	}
	return c.enabled.Load()
}

// SetEnabled toggles the Tier-2 judge at runtime.
func (c *Client) SetEnabled(v bool) {
	if c == nil {
		return
	}
	c.enabled.Store(v)
}

// Required reports whether Tier-2 judge failures fail-closed to DENY (true) or ASK (false).
func (c *Client) Required() bool {
	if c == nil {
		return false
	}
	return c.cfg.Required
}

// Config returns a copy of the client's configuration.
func (c *Client) Config() Config {
	if c == nil {
		return DefaultConfig()
	}
	cfg := c.cfg
	cfg.Enabled = c.enabled.Load()
	return cfg
}

// LastLatencyMS returns the most recent Tier-2 classification latency in milliseconds.
func (c *Client) LastLatencyMS() int64 {
	if c == nil {
		return 0
	}
	return c.lastLatencyMS.Load()
}

// LastConfidence returns the most recent Tier-2 calibrated confidence (0..1).
func (c *Client) LastConfidence() float64 {
	if c == nil {
		return 0
	}
	bits := c.lastConfidence.Load()
	if bits == 0 {
		return 0
	}
	return math.Float64frombits(bits)
}

// Classify sends text to the UDS judge sidecar and applies the calibrated HALO gate.
// On any transport, timeout, EOF, or protocol error, Classify fails closed:
// DENY if Required == true, or ASK with an explicit error reason if Required == false.
func (c *Client) Classify(ctx context.Context, head Head, text string) (Result, error) {
	if c == nil {
		return Result{
			Allow:   false,
			Verdict: VerdictAsk,
			Reason:  "fail-closed: judge client is nil",
		}, errors.New("judge client is nil")
	}

	failClosed := func(err error, latencyMS int64) (Result, error) {
		verdict := VerdictAsk
		if c.cfg.Required {
			verdict = VerdictDeny
		}
		return Result{
			Allow:     false,
			Verdict:   verdict,
			LatencyMS: latencyMS,
			Reason:    fmt.Sprintf("fail-closed: tier-2 judge error: %v", err),
		}, err
	}

	if !head.IsValid() {
		return failClosed(fmt.Errorf("invalid judge head %q", head), 0)
	}
	if _, err := ValidateSocketPath(c.socketPath); err != nil {
		return failClosed(err, 0)
	}

	truncated := truncateForJudge(text, MaxTextChars)
	payload, err := json.Marshal(classifyRequest{
		Head: head,
		Text: truncated,
	})
	if err != nil {
		return failClosed(fmt.Errorf("marshal request: %w", err), 0)
	}

	if ctx == nil {
		ctx = context.Background()
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.cfg.Timeout)
		defer cancel()
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://unix/v1/classify", bytes.NewReader(payload))
	if err != nil {
		return failClosed(fmt.Errorf("build request: %w", err), 0)
	}
	httpReq.Header.Set("Content-Type", "application/json")

	start := time.Now()
	resp, err := c.httpClient.Do(httpReq)
	elapsedMS := time.Since(start).Milliseconds()
	if err != nil {
		return failClosed(fmt.Errorf("uds request failed: %w", err), elapsedMS)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return failClosed(fmt.Errorf("judge returned HTTP %d", resp.StatusCode), elapsedMS)
	}

	var raw classifyResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseBytes)).Decode(&raw); err != nil {
		return failClosed(fmt.Errorf("malformed judge JSON: %w", err), elapsedMS)
	}

	latencyMS := int64(math.Round(raw.LatencyMS))
	if latencyMS <= 0 {
		latencyMS = elapsedMS
	}

	tauLow, tauHigh := c.cfg.TauLow, c.cfg.TauHigh
	if tauLow == DefaultTauLow && tauHigh == DefaultTauHigh &&
		raw.TauLow > 0 && raw.TauLow < 1 && raw.TauHigh > raw.TauLow && raw.TauHigh < 1 {
		tauLow, tauHigh = raw.TauLow, raw.TauHigh
	}
	res := applyHALOGate(raw, tauLow, tauHigh, latencyMS)
	c.lastLatencyMS.Store(res.LatencyMS)
	c.lastConfidence.Store(math.Float64bits(res.CalibratedConfidence))
	return res, nil
}

// Health queries GET http://unix/v1/health on the UDS judge sidecar.
func (c *Client) Health(ctx context.Context) (HealthStatus, error) {
	if c == nil {
		return HealthStatus{}, errors.New("judge client is nil")
	}
	if _, err := ValidateSocketPath(c.socketPath); err != nil {
		return HealthStatus{}, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.cfg.Timeout)
		defer cancel()
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://unix/v1/health", nil)
	if err != nil {
		return HealthStatus{}, err
	}
	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return HealthStatus{}, fmt.Errorf("judge health unreachable at %s: %w", c.socketPath, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return HealthStatus{}, fmt.Errorf("judge health returned HTTP %d", resp.StatusCode)
	}
	var st HealthStatus
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseBytes)).Decode(&st); err != nil {
		return HealthStatus{}, fmt.Errorf("malformed judge health JSON: %w", err)
	}
	return st, nil
}

func applyHALOGate(raw classifyResponse, tauLow, tauHigh float64, latencyMS int64) Result {
	res := Result{
		Allow:                raw.Allow,
		RiskScore:            raw.RiskScore,
		CalibratedConfidence: raw.CalibratedConfidence,
		Model:                raw.Model,
		LatencyMS:            latencyMS,
		Reason:               raw.Reason,
	}

	switch {
	case raw.RiskScore >= tauHigh:
		res.Verdict = VerdictDeny
		res.Allow = false
		if strings.TrimSpace(res.Reason) == "" {
			res.Reason = fmt.Sprintf("tier-2 HALO gate: risk_score %.4f >= tau_high %.4f", raw.RiskScore, tauHigh)
		}
	case raw.RiskScore < tauLow && raw.Allow && raw.CalibratedConfidence >= (1.0-tauLow):
		res.Verdict = VerdictAllow
		res.Allow = true
		if strings.TrimSpace(res.Reason) == "" {
			res.Reason = fmt.Sprintf("tier-2 HALO gate: risk_score %.4f < tau_low %.4f (conf %.4f)", raw.RiskScore, tauLow, raw.CalibratedConfidence)
		}
	default:
		// Gray zone (tau_low <= risk_score < tau_high) or low calibrated confidence -> ASK
		res.Verdict = VerdictAsk
		res.Allow = false
		if strings.TrimSpace(res.Reason) == "" {
			res.Reason = fmt.Sprintf("tier-2 HALO gate gray zone: risk_score %.4f, conf %.4f (tau_low=%.4f, tau_high=%.4f)",
				raw.RiskScore, raw.CalibratedConfidence, tauLow, tauHigh)
		}
	}
	return res
}

func truncateForJudge(text string, maxBytes int) string {
	if len(text) <= maxBytes {
		return text
	}
	// Back off to a valid UTF-8 rune boundary.
	n := maxBytes
	for n > 0 && !utf8.RuneStart(text[n]) {
		n--
	}
	return text[:n]
}
