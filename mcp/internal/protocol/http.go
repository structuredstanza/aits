package protocol

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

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
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// NewHTTPHandler constructs an http.Handler implementing MCP Streamable HTTP with bearer auth.
func NewHTTPHandler(cfg HTTPConfig, d *Dispatcher) http.Handler {
	maxBody := cfg.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = 10 << 20 // 10 MiB
	}
	tokenBytes := []byte(cfg.AuthToken)

	mux := http.NewServeMux()
	mcpHandler := func(w http.ResponseWriter, r *http.Request) {
		if len(tokenBytes) > 0 && !checkBearerAuth(r.Header.Get("Authorization"), tokenBytes) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="aits-mcp"`)
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}

		switch r.Method {
		case http.MethodPost:
			r.Body = http.MaxBytesReader(w, r.Body, maxBody)
			body, err := io.ReadAll(r.Body)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, &Response{
					JSONRPC: JSONRPCVersion,
					ID:      json.RawMessage("null"),
					Error:   &RPCError{Code: CodeParseError, Message: fmt.Sprintf("read body: %v", err)},
				})
				return
			}
			resp := d.HandleRaw(r.Context(), body)
			if resp == nil {
				// JSON-RPC notification acknowledged per Streamable HTTP spec.
				w.WriteHeader(http.StatusAccepted)
				return
			}
			writeJSON(w, http.StatusOK, resp)
		case http.MethodDelete:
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
