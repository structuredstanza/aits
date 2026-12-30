package protocol

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

type clientSessionCtxKey struct{}

// WithClientSession attaches an HTTP caller/session taint scope key to ctx.
func WithClientSession(ctx context.Context, sessionKey string) context.Context {
	if sessionKey == "" {
		return ctx
	}
	return context.WithValue(ctx, clientSessionCtxKey{}, sessionKey)
}

// ClientSessionFromContext returns the HTTP caller/session taint scope key if present.
func ClientSessionFromContext(ctx context.Context) (string, bool) {
	if ctx == nil {
		return "", false
	}
	v, ok := ctx.Value(clientSessionCtxKey{}).(string)
	return v, ok && v != ""
}

const maxIssuedSessions = 256

type sessionRegistry struct {
	mu       sync.Mutex
	sessions map[string]struct{}
	order    []string
}

func newSessionRegistry() *sessionRegistry {
	return &sessionRegistry{
		sessions: make(map[string]struct{}),
	}
}

func (r *sessionRegistry) issue() (string, error) {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	sid := "aits-sess-" + hex.EncodeToString(buf[:])

	r.mu.Lock()
	defer r.mu.Unlock()
	for len(r.sessions) >= maxIssuedSessions && len(r.order) > 0 {
		victim := r.order[0]
		r.order = r.order[1:]
		delete(r.sessions, victim)
	}
	r.sessions[sid] = struct{}{}
	r.order = append(r.order, sid)
	return sid, nil
}

func (r *sessionRegistry) touch(sid string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.sessions[sid]; !ok {
		return false
	}
	for i, id := range r.order {
		if id == sid {
			copy(r.order[i:], r.order[i+1:])
			r.order[len(r.order)-1] = sid
			break
		}
	}
	return true
}

func (r *sessionRegistry) revoke(sid string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.sessions[sid]; !ok {
		return false
	}
	delete(r.sessions, sid)
	for i, id := range r.order {
		if id == sid {
			r.order = append(r.order[:i], r.order[i+1:]...)
			break
		}
	}
	return true
}

func httpFallbackSessionKey(r *http.Request) string {
	if auth := strings.TrimSpace(r.Header.Get("Authorization")); auth != "" {
		sum := sha256.Sum256([]byte(auth))
		return "http-auth:" + hex.EncodeToString(sum[:8])
	}
	return "http-default"
}

// HTTPConfig configures the Streamable HTTP MCP transport.
type HTTPConfig struct {
	Listen            string
	AuthToken         string
	AllowNonLocalhost bool
	MaxBodyBytes      int64
}

// ValidateHTTPConfig enforces localhost-only binding unless explicitly allowed with an auth token.
func ValidateHTTPConfig(cfg HTTPConfig) error {
	if cfg.Listen == "" {
		return errors.New("listen address is required")
	}
	host, _, err := net.SplitHostPort(cfg.Listen)
	if err != nil {
		return fmt.Errorf("invalid listen address %q: %w", cfg.Listen, err)
	}
	if !isLocalhost(host) {
		if !cfg.AllowNonLocalhost {
			return fmt.Errorf("refusing to bind Streamable HTTP on non-localhost address %q without --allow-non-localhost", cfg.Listen)
		}
		if cfg.AuthToken == "" {
			return errors.New("non-localhost Streamable HTTP requires a non-empty --auth-token")
		}
	}
	return nil
}

func isLocalhost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func requestHostname(hostHeader string) string {
	if h, _, err := net.SplitHostPort(hostHeader); err == nil {
		return h
	}
	return strings.Trim(hostHeader, "[]")
}

// NewHTTPHandler constructs an http.Handler implementing MCP Streamable HTTP with bearer auth.
func NewHTTPHandler(cfg HTTPConfig, d *Dispatcher) http.Handler {
	maxBody := cfg.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = 10 << 20 // 10 MiB
	}
	tokenBytes := []byte(cfg.AuthToken)
	listenHost, _, _ := net.SplitHostPort(cfg.Listen)
	localhostOnly := isLocalhost(listenHost)
	issuedSessions := newSessionRegistry()

	mux := http.NewServeMux()
	mcpHandler := func(w http.ResponseWriter, r *http.Request) {
		if origin := r.Header.Get("Origin"); origin != "" {
			u, err := url.Parse(origin)
			if err != nil || u.Hostname() == "" || (!cfg.AllowNonLocalhost && !isLocalhost(u.Hostname())) {
				http.Error(w, `{"error":"forbidden origin"}`, http.StatusForbidden)
				return
			}
		}
		if localhostOnly && !isLocalhost(requestHostname(r.Host)) {
			http.Error(w, `{"error":"forbidden host"}`, http.StatusForbidden)
			return
		}
		if len(tokenBytes) > 0 && !checkBearerAuth(r.Header.Get("Authorization"), tokenBytes) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="aits-mcp"`)
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}

		switch r.Method {
		case http.MethodPost:
			mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if err != nil || mediaType != "application/json" {
				http.Error(w, `{"error":"unsupported media type"}`, http.StatusUnsupportedMediaType)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, maxBody)
			body, err := io.ReadAll(r.Body)
			if err != nil {
				status := http.StatusBadRequest
				var maxErr *http.MaxBytesError
				if errors.As(err, &maxErr) {
					status = http.StatusRequestEntityTooLarge
				}
				writeJSON(w, status, &Response{
					JSONRPC: JSONRPCVersion,
					ID:      json.RawMessage("null"),
					Error:   &RPCError{Code: CodeParseError, Message: fmt.Sprintf("read body: %v", err)},
				})
				return
			}
			var peek struct {
				Method string `json:"method"`
			}
			_ = json.Unmarshal(body, &peek)

			ctx := r.Context()
			isInit := peek.Method == "initialize"
			if !isInit {
				if sessID := strings.TrimSpace(r.Header.Get("Mcp-Session-Id")); sessID != "" {
					if !issuedSessions.touch(sessID) {
						http.Error(w, `{"error":"unknown or expired Mcp-Session-Id"}`, http.StatusNotFound)
						return
					}
					ctx = WithClientSession(ctx, "http-sess:"+sessID)
				} else {
					ctx = WithClientSession(ctx, httpFallbackSessionKey(r))
				}
			}

			resp := d.HandleRaw(ctx, body)
			if resp == nil {
				// JSON-RPC notification acknowledged per Streamable HTTP spec.
				w.WriteHeader(http.StatusAccepted)
				return
			}
			if isInit && resp.Error == nil {
				sid, err := issuedSessions.issue()
				if err != nil {
					http.Error(w, `{"error":"failed to issue session"}`, http.StatusInternalServerError)
					return
				}
				w.Header().Set("Mcp-Session-Id", sid)
			}
			writeJSON(w, http.StatusOK, resp)
		case http.MethodDelete:
			sessID := strings.TrimSpace(r.Header.Get("Mcp-Session-Id"))
			if sessID == "" || !issuedSessions.revoke(sessID) {
				http.Error(w, `{"error":"unknown or expired Mcp-Session-Id"}`, http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			w.Header().Set("Allow", "POST, DELETE")
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		}
	}

	mux.HandleFunc("/mcp", mcpHandler)
	mux.HandleFunc("/", mcpHandler)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})

	return mux
}

// ServeHTTP starts the Streamable HTTP server and shuts it down cleanly when ctx is cancelled.
func ServeHTTP(ctx context.Context, cfg HTTPConfig, d *Dispatcher) error {
	if err := ValidateHTTPConfig(cfg); err != nil {
		return err
	}
	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           NewHTTPHandler(cfg, d),
		ReadHeaderTimeout: 10 * time.Second,
	}

	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return fmt.Errorf("listen %s: %w", cfg.Listen, err)
	}

	errCh := make(chan error, 1)
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		return nil
	case err := <-errCh:
		return err
	}
}

func checkBearerAuth(header string, expected []byte) bool {
	const prefix = "Bearer "
	if !strings.HasPrefix(header, prefix) {
		return false
	}
	provided := []byte(strings.TrimPrefix(header, prefix))
	return subtle.ConstantTimeCompare(provided, expected) == 1
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
