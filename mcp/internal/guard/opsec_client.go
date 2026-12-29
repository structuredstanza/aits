package guard

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	// VerdictAllow permits execution.
	VerdictAllow = "ALLOW"
	// VerdictAsk requires operator approval (blocked for AI/MCP agents).
	VerdictAsk = "ASK"
	// VerdictDeny blocks execution.
	VerdictDeny = "DENY"

	defaultOpsecTimeout = 5 * time.Second
	maxOpsecBodyBytes   = 4 << 20 // 4 MiB
)

var tcpHostPortRe = regexp.MustCompile(`^(?:localhost|\[[^\]]+\]|(?:\d{1,3}\.){3}\d{1,3}|[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}):\d+$`)

// EvalRequest is the pre-flight evaluation payload sent to POST /v1/evaluate.
type EvalRequest struct {
	Caller      string   `json:"caller"`
	Container   string   `json:"container,omitempty"`
	Command     string   `json:"command"`
	Tool        string   `json:"tool,omitempty"`
	TargetHosts []string `json:"target_hosts,omitempty"`
	Mode        string   `json:"mode,omitempty"`
	AgentID     string   `json:"agent_id,omitempty"`
	TaintIDs    []string `json:"taint_ids,omitempty"`
	ApprovalID  string   `json:"approval_id,omitempty"`
}

// EvalResponse is the policy decision returned by POST /v1/evaluate.
type EvalResponse struct {
	Verdict           string   `json:"verdict"`
	DecisionID        string   `json:"decision_id"`
	RoEHash           string   `json:"roe_hash,omitempty"`
	ContextHash       string   `json:"context_hash,omitempty"`
	NoiseScore        int      `json:"noise_score"`
	Posture           string   `json:"posture,omitempty"`
	MitreIDs          []string `json:"mitre_ids,omitempty"`
	SaferAlternatives []string `json:"safer_alternatives,omitempty"`
	Reason            string   `json:"reason"`
	AgentID           string   `json:"agent_id,omitempty"`
	Tainted           bool     `json:"tainted,omitempty"`
	TaintIDs          []string `json:"taint_ids,omitempty"`
	ApprovalConsumed  string   `json:"approval_consumed,omitempty"`
}

// ScrubResponse is returned by POST /v1/scrub.
type ScrubResponse struct {
	Blocked         bool   `json:"blocked"`
	Reason          string `json:"reason,omitempty"`
	Scrubbed        string `json:"scrubbed"`
	RedactionsCount int    `json:"redactions_count"`
	PseudonymsCount int    `json:"pseudonyms_count"`
}

// ScreenRequest is sent to POST /v1/screen.
type ScreenRequest struct {
	Head string `json:"head"`
	Text string `json:"text"`
}

// ScreenResponse is returned by POST /v1/screen.
type ScreenResponse struct {
	Verdict              string  `json:"verdict"`
	Blocked              bool    `json:"blocked"`
	Allow                bool    `json:"allow"`
	RiskScore            float64 `json:"risk_score"`
	CalibratedConfidence float64 `json:"calibrated_confidence"`
	DecisionID           string  `json:"decision_id,omitempty"`
	Reason               string  `json:"reason,omitempty"`
}

// OpsecClient communicates with aits-oracle strictly over a local Unix Domain Socket.
// Every method is fail-closed: unreachable sockets, timeouts, non-200 responses, or
// malformed JSON return a blocking verdict alongside an error.
type OpsecClient struct {
	socketPath string
	httpClient *http.Client
}

// NewOpsecClient constructs a UDS-only client for aits-oracle.
func NewOpsecClient(socketPath string, timeout time.Duration) (*OpsecClient, error) {
	resolved, err := validateUnixSocketPath(socketPath)
	if err != nil {
		return nil, err
	}
	if timeout <= 0 {
		timeout = defaultOpsecTimeout
	}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", resolved)
		},
	}
	return &OpsecClient{
		socketPath: resolved,
		httpClient: &http.Client{
			Transport: transport,
			Timeout:   timeout,
		},
	}, nil
}

// SocketPath returns the resolved Unix Domain Socket path.
func (c *OpsecClient) SocketPath() string {
	if c == nil {
		return ""
	}
	return c.socketPath
}

func validateUnixSocketPath(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("opsec socket path is empty")
	}
	lower := strings.ToLower(s)
	if strings.HasPrefix(lower, "unix://") {
		s = strings.TrimSpace(s[len("unix://"):])
		if s == "" {
			return "", errors.New("opsec unix:// socket path is empty")
		}
	} else if strings.Contains(s, "://") {
		return "", fmt.Errorf("non-UDS address rejected: %q (only unix domain sockets are permitted)", raw)
	}
	if tcpHostPortRe.MatchString(s) {
		return "", fmt.Errorf("TCP host:port address rejected: %q (only unix domain sockets are permitted)", raw)
	}
	if strings.HasPrefix(s, "~/") {
		home, err := os.UserHomeDir()
		if err != nil || strings.TrimSpace(home) == "" {
			return "", fmt.Errorf("cannot expand home directory in %q", raw)
		}
		s = filepath.Join(home, s[2:])
	}
	return s, nil
}

// Evaluate calls POST http://unix/v1/evaluate over UDS.
// Fail-closed: any error returns VerdictDeny.
func (c *OpsecClient) Evaluate(ctx context.Context, req EvalRequest) (EvalResponse, error) {
	if c == nil || c.httpClient == nil {
		err := errors.New("opsec client is not configured")
		return EvalResponse{Verdict: VerdictDeny, Reason: err.Error()}, err
	}
	if strings.TrimSpace(req.Caller) == "" {
		req.Caller = "aits-mcp"
	}
	if strings.TrimSpace(req.Mode) == "" {
		req.Mode = "strict"
	}
	var out EvalResponse
	if err := c.postJSON(ctx, "/v1/evaluate", req, &out); err != nil {
		return EvalResponse{Verdict: VerdictDeny, Reason: err.Error()}, err
	}
	out.Verdict = strings.ToUpper(strings.TrimSpace(out.Verdict))
	if out.Verdict == "" {
		err := errors.New("oracle returned empty verdict")
		return EvalResponse{Verdict: VerdictDeny, Reason: err.Error()}, err
	}
	return out, nil
}

// Scrub calls POST http://unix/v1/scrub over UDS.
// Fail-closed: any error returns Blocked: true.
func (c *OpsecClient) Scrub(ctx context.Context, text string) (ScrubResponse, error) {
	if c == nil || c.httpClient == nil {
		err := errors.New("opsec client is not configured")
		return ScrubResponse{Blocked: true, Reason: err.Error()}, err
	}
	req := struct {
		Text string `json:"text"`
	}{Text: text}
	var out ScrubResponse
	if err := c.postJSON(ctx, "/v1/scrub", req, &out); err != nil {
		return ScrubResponse{Blocked: true, Reason: err.Error()}, err
	}
	return out, nil
}

// Screen calls POST http://unix/v1/screen over UDS.
// Fail-closed: any connection error, non-200 status, or parse error returns VerdictDeny / Blocked: true.
func (c *OpsecClient) Screen(ctx context.Context, head, text string) (ScreenResponse, error) {
	if c == nil || c.httpClient == nil {
		err := errors.New("opsec client is not configured")
		return ScreenResponse{Verdict: VerdictDeny, Blocked: true, Reason: err.Error()}, err
	}
	req := ScreenRequest{Head: head, Text: text}
	var out ScreenResponse
	if err := c.postJSON(ctx, "/v1/screen", req, &out); err != nil {
		return ScreenResponse{Verdict: VerdictDeny, Blocked: true, Reason: err.Error()}, err
	}
	out.Verdict = strings.ToUpper(strings.TrimSpace(out.Verdict))
	if out.Verdict == "" {
		err := errors.New("oracle returned empty screen verdict")
		return ScreenResponse{Verdict: VerdictDeny, Blocked: true, Reason: err.Error()}, err
	}
	return out, nil
}

func (c *OpsecClient) postJSON(ctx context.Context, path string, reqBody any, dst any) error {
	raw, err := json.Marshal(reqBody)
	if err != nil {
		return fmt.Errorf("marshal %s request: %w", path, err)
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://unix"+path, bytes.NewReader(raw))
	if err != nil {
		return fmt.Errorf("build %s request: %w", path, err)
	}
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return fmt.Errorf("oracle unreachable at %s: %w", c.socketPath, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("oracle %s returned HTTP %d", path, resp.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxOpsecBodyBytes)).Decode(dst); err != nil {
		return fmt.Errorf("decode oracle %s response: %w", path, err)
	}
	return nil
}
