package protocol

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func newTestDispatcher() *Dispatcher {
	d := NewDispatcher("aits-mcp", "0.1.0", "Use sandboxed AITS containers.")
	d.RegisterTool(Tool{
		Name:        "echo",
		Description: "Echo input",
		InputSchema: map[string]any{"type": "object"},
	}, func(ctx context.Context, args json.RawMessage) (ToolCallResult, error) {
		var p struct {
			Msg string `json:"msg"`
		}
		_ = json.Unmarshal(args, &p)
		return TextResult("echo:" + p.Msg), nil
	})
	d.RegisterResource(Resource{
		URI:      "aits://test",
		Name:     "Test Resource",
		MimeType: "text/plain",
	}, func(ctx context.Context, uri string) ([]ResourceContents, error) {
		return []ResourceContents{{URI: uri, MimeType: "text/plain", Text: "hello-resource"}}, nil
	})
	d.RegisterPrompt(Prompt{
		Name:        "recon",
		Description: "Recon prompt",
		Arguments:   []PromptArgument{{Name: "target", Required: true}},
	}, func(ctx context.Context, args map[string]string) (*PromptGetResult, error) {
		return &PromptGetResult{
			Description: "Recon prompt",
			Messages: []PromptMessage{{
				Role:    "user",
				Content: ContentBlock{Type: "text", Text: "Scan " + args["target"]},
			}},
		}, nil
	})
	return d
}

func TestStdioTransportAllMethods(t *testing.T) {
	d := newTestDispatcher()
	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","clientInfo":{"name":"test","version":"1"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"echo","arguments":{"msg":"hi"}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"resources/list"}`,
		`{"jsonrpc":"2.0","id":6,"method":"resources/read","params":{"uri":"aits://test"}}`,
		`{"jsonrpc":"2.0","id":7,"method":"prompts/list"}`,
		`{"jsonrpc":"2.0","id":8,"method":"prompts/get","params":{"name":"recon","arguments":{"target":"10.0.0.1"}}}`,
		`{"jsonrpc":"2.0","id":9,"method":"unknown/method"}`,
		`{not-valid-json`,
	}, "\n") + "\n"

	var out bytes.Buffer
	if err := ServeStdio(context.Background(), strings.NewReader(input), &out, d); err != nil {
		t.Fatalf("ServeStdio failed: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	// 11 input lines, 1 is a notification => 10 responses
	if len(lines) != 10 {
		t.Fatalf("expected 10 responses, got %d:\n%s", len(lines), out.String())
	}

	byID := make(map[string]Response)
	var parseErrFound bool
	for _, line := range lines {
		var r Response
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatalf("invalid json response %q: %v", line, err)
		}
		if r.Error != nil && r.Error.Code == CodeParseError {
			parseErrFound = true
			continue
		}
		byID[string(r.ID)] = r
	}
	if !parseErrFound {
		t.Fatalf("expected parse error response for malformed JSON")
	}

	if byID["1"].Error != nil {
		t.Fatalf("initialize error: %+v", byID["1"].Error)
	}
	if byID["2"].Error != nil {
		t.Fatalf("ping error: %+v", byID["2"].Error)
	}
	if byID["9"].Error == nil || byID["9"].Error.Code != CodeMethodNotFound {
		t.Fatalf("expected method not found for id 9, got %+v", byID["9"])
	}

	// Verify tools/call result
	resBytes, _ := json.Marshal(byID["4"].Result)
	var tc ToolCallResult
	_ = json.Unmarshal(resBytes, &tc)
	if len(tc.Content) != 1 || tc.Content[0].Text != "echo:hi" {
		t.Fatalf("unexpected tools/call result: %+v", tc)
	}

	// Verify resources/read
	resBytes, _ = json.Marshal(byID["6"].Result)
	var rr ResourcesReadResult
	_ = json.Unmarshal(resBytes, &rr)
	if len(rr.Contents) != 1 || rr.Contents[0].Text != "hello-resource" {
		t.Fatalf("unexpected resources/read result: %+v", rr)
	}

	// Verify prompts/get
	resBytes, _ = json.Marshal(byID["8"].Result)
	var pg PromptGetResult
	_ = json.Unmarshal(resBytes, &pg)
	if len(pg.Messages) != 1 || pg.Messages[0].Content.Text != "Scan 10.0.0.1" {
		t.Fatalf("unexpected prompts/get result: %+v", pg)
	}
}

func TestStdioCancelUnblocksBlockingReader(t *testing.T) {
	d := newTestDispatcher()
	pr, pw := io.Pipe()
	defer pr.Close()
	defer pw.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var out bytes.Buffer
	errCh := make(chan error, 1)
	go func() {
		errCh <- ServeStdio(ctx, pr, &out, d)
	}()

	time.Sleep(15 * time.Millisecond)
	start := time.Now()
	cancel()

	select {
	case err := <-errCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
		if elapsed := time.Since(start); elapsed >= 200*time.Millisecond {
			t.Fatalf("ServeStdio took too long to return after cancel: %v", elapsed)
		}
	case <-time.After(200 * time.Millisecond):
		t.Fatal("ServeStdio blocked past 200ms after context cancellation")
	}
}

func TestHTTPTransportAuthAndLocalhostGuard(t *testing.T) {
	if err := ValidateHTTPConfig(HTTPConfig{Listen: "0.0.0.0:8787"}); err == nil {
		t.Fatal("expected error binding 0.0.0.0 without --allow-non-localhost")
	}
	if err := ValidateHTTPConfig(HTTPConfig{Listen: "0.0.0.0:8787", AllowNonLocalhost: true}); err == nil {
		t.Fatal("expected error binding 0.0.0.0 without auth token")
	}
	if err := ValidateHTTPConfig(HTTPConfig{Listen: "0.0.0.0:8787", AllowNonLocalhost: true, AuthToken: "secret"}); err != nil {
		t.Fatalf("expected valid config with allow-non-localhost + token, got %v", err)
	}
	if err := ValidateHTTPConfig(HTTPConfig{Listen: "127.0.0.1:8787"}); err != nil {
		t.Fatalf("expected valid localhost config, got %v", err)
	}

	d := newTestDispatcher()
	h := NewHTTPHandler(HTTPConfig{Listen: "127.0.0.1:8787", AuthToken: "top-secret-token"}, d)

	// Missing token -> 401
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8787/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rec.Code)
	}

	// Wrong token -> 401
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8787/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer wrong-token")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 with wrong token, got %d", rec.Code)
	}

	// Correct token -> 200
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8787/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer top-secret-token")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with valid token, got %d: %s", rec.Code, rec.Body.String())
	}

	// Notification with valid token -> 202 Accepted
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8787/mcp", strings.NewReader(`{"jsonrpc":"2.0","method":"notifications/initialized"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer top-secret-token")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 for notification, got %d", rec.Code)
	}

	// GET /mcp -> 405
	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8787/mcp", nil)
	req.Header.Set("Authorization", "Bearer top-secret-token")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for GET, got %d", rec.Code)
	}
}

func TestHTTPTransportCSRFHostContentTypeAndMaxBody(t *testing.T) {
	d := newTestDispatcher()
	h := NewHTTPHandler(HTTPConfig{
		Listen:       "127.0.0.1:8787",
		MaxBodyBytes: 64,
	}, d)

	pingBody := `{"jsonrpc":"2.0","id":1,"method":"ping"}`

	// Evil Origin -> 403
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8787/mcp", strings.NewReader(pingBody))
	req.Header.Set("Origin", "https://evil.example")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for evil Origin, got %d", rec.Code)
	}

	// Evil Host (DNS rebinding) -> 403
	req = httptest.NewRequest(http.MethodPost, "http://rebind.attacker.example:8787/mcp", strings.NewReader(pingBody))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for evil Host, got %d", rec.Code)
	}

	// text/plain POST -> 415
	req = httptest.NewRequest(http.MethodPost, "http://localhost:8787/mcp", strings.NewReader(pingBody))
	req.Header.Set("Content-Type", "text/plain")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415 for text/plain POST, got %d", rec.Code)
	}

	// Valid loopback Origin + Host + application/json; charset=utf-8 -> 200
	req = httptest.NewRequest(http.MethodPost, "http://localhost:8787/mcp", strings.NewReader(pingBody))
	req.Header.Set("Origin", "http://127.0.0.1:3000")
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid application/json POST, got %d: %s", rec.Code, rec.Body.String())
	}

	// Body exceeding MaxBodyBytes -> 413
	bigBody := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"msg":"` + strings.Repeat("A", 128) + `"}}}`
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8787/mcp", strings.NewReader(bigBody))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized body, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestMalformedRequestsWithoutIDReturnInvalidRequest(t *testing.T) {
	d := newTestDispatcher()
	for _, payload := range []string{
		`{}`,
		`{"jsonrpc":"1.0","method":"ping"}`,
		`{"jsonrpc":"2.0"}`,
	} {
		resp := d.HandleRaw(context.Background(), []byte(payload))
		if resp == nil || resp.Error == nil || resp.Error.Code != CodeInvalidRequest {
			t.Fatalf("payload %s: expected -32600 Invalid Request, got %+v", payload, resp)
		}
		if string(resp.ID) != "null" {
			t.Fatalf("payload %s: expected id null, got %s", payload, string(resp.ID))
		}
	}
}

func TestHTTPAllowNonLocalhostOrigin(t *testing.T) {
	d := newTestDispatcher()
	h := NewHTTPHandler(HTTPConfig{
		Listen:            "0.0.0.0:8787",
		AuthToken:         "tok",
		AllowNonLocalhost: true,
	}, d)

	pingBody := `{"jsonrpc":"2.0","id":1,"method":"ping"}`
	req := httptest.NewRequest(http.MethodPost, "http://10.0.0.5:8787/mcp", strings.NewReader(pingBody))
	req.Header.Set("Origin", "https://studio.remote.example")
	req.Header.Set("Authorization", "Bearer tok")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 when AllowNonLocalhost=true with valid Origin, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestHTTPServerIssuedSessionLifecycle(t *testing.T) {
	d := NewDispatcher("aits-mcp", "0.1.0", "test")
	var gotSessions []string
	d.RegisterTool(Tool{
		Name:        "whoami",
		Description: "Capture ClientSessionFromContext",
		InputSchema: map[string]any{"type": "object"},
	}, func(ctx context.Context, args json.RawMessage) (ToolCallResult, error) {
		sess, _ := ClientSessionFromContext(ctx)
		gotSessions = append(gotSessions, sess)
		return TextResult(sess), nil
	})

	h := NewHTTPHandler(HTTPConfig{Listen: "127.0.0.1:8787"}, d)
	post := func(body, sessID, auth string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8787/mcp", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if sessID != "" {
			req.Header.Set("Mcp-Session-Id", sessID)
		}
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1. initialize returns a server-minted Mcp-Session-Id header.
	initRec := post(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`, "", "")
	if initRec.Code != http.StatusOK {
		t.Fatalf("initialize failed: %d %s", initRec.Code, initRec.Body.String())
	}
	sid := initRec.Header().Get("Mcp-Session-Id")
	if !strings.HasPrefix(sid, "aits-sess-") || len(sid) != len("aits-sess-")+32 {
		t.Fatalf("expected server-issued aits-sess-<32 hex> Mcp-Session-Id, got %q", sid)
	}

	// 2. Subsequent tools/call with that Mcp-Session-Id succeeds and receives "http-sess:<sid>".
	callBody := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"whoami","arguments":{}}}`
	callRec := post(callBody, sid, "")
	if callRec.Code != http.StatusOK {
		t.Fatalf("tools/call with valid Mcp-Session-Id failed: %d %s", callRec.Code, callRec.Body.String())
	}
	if len(gotSessions) != 1 || gotSessions[0] != "http-sess:"+sid {
		t.Fatalf("expected ClientSessionFromContext %q, got %v", "http-sess:"+sid, gotSessions)
	}

	// 3. Forged/unissued Mcp-Session-Id returns HTTP 404.
	forgedRec := post(callBody, "forged-session-id", "")
	if forgedRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for forged Mcp-Session-Id, got %d: %s", forgedRec.Code, forgedRec.Body.String())
	}

	// 4. DELETE revokes the session so subsequent calls with that ID return 404.
	delReq := httptest.NewRequest(http.MethodDelete, "http://127.0.0.1:8787/mcp", nil)
	delReq.Header.Set("Mcp-Session-Id", sid)
	delRec := httptest.NewRecorder()
	h.ServeHTTP(delRec, delReq)
	if delRec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 for DELETE of valid session, got %d: %s", delRec.Code, delRec.Body.String())
	}
	afterDelRec := post(callBody, sid, "")
	if afterDelRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after DELETE revocation, got %d: %s", afterDelRec.Code, afterDelRec.Body.String())
	}
	// DELETE of unknown session also returns 404.
	delUnknown := httptest.NewRequest(http.MethodDelete, "http://127.0.0.1:8787/mcp", nil)
	delUnknown.Header.Set("Mcp-Session-Id", sid)
	delUnknownRec := httptest.NewRecorder()
	h.ServeHTTP(delUnknownRec, delUnknown)
	if delUnknownRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for DELETE of revoked session, got %d", delUnknownRec.Code)
	}

	// 5. Requests without Mcp-Session-Id still work via auth/default fallback.
	authRec := post(callBody, "", "Bearer caller-secret")
	if authRec.Code != http.StatusOK {
		t.Fatalf("expected 200 with Authorization fallback, got %d: %s", authRec.Code, authRec.Body.String())
	}
	defRec := post(callBody, "", "")
	if defRec.Code != http.StatusOK {
		t.Fatalf("expected 200 with default fallback, got %d: %s", defRec.Code, defRec.Body.String())
	}
	if len(gotSessions) != 3 || !strings.HasPrefix(gotSessions[1], "http-auth:") || gotSessions[2] != "http-default" {
		t.Fatalf("unexpected fallback sessions: %v", gotSessions)
	}
}

func TestHTTPInitializeValidationLRUEvictionAndConcurrency(t *testing.T) {
	d := newTestDispatcher()
	h := NewHTTPHandler(HTTPConfig{Listen: "127.0.0.1:8787"}, d)

	post := func(body, sessID string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8787/mcp", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if sessID != "" {
			req.Header.Set("Mcp-Session-Id", sessID)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	validInit := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`
	pingBody := `{"jsonrpc":"2.0","id":2,"method":"ping"}`

	// 1. Mint session 0 via valid initialize.
	s0Rec := post(validInit, "")
	if s0Rec.Code != http.StatusOK {
		t.Fatalf("valid initialize failed: %d", s0Rec.Code)
	}
	s0 := s0Rec.Header().Get("Mcp-Session-Id")
	if s0 == "" {
		t.Fatal("expected Mcp-Session-Id for valid initialize")
	}

	// 2. Flood malformed initialize payloads; none may mint a session or evict s0.
	malformedInits := []string{
		`{"method":"initialize"}`,
		`{"jsonrpc":"1.0","id":1,"method":"initialize"}`,
		`{"jsonrpc":"2.0","method":"initialize"}`,
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":"bad-params"}`,
	}
	for i := 0; i < maxIssuedSessions+50; i++ {
		rec := post(malformedInits[i%len(malformedInits)], "")
		if got := rec.Header().Get("Mcp-Session-Id"); got != "" {
			t.Fatalf("malformed initialize must not mint Mcp-Session-Id, got %q", got)
		}
	}
	if check := post(pingBody, s0); check.Code != http.StatusOK {
		t.Fatalf("expected s0 to survive malformed initialize flood, got %d", check.Code)
	}

	// 3. Fill remaining 255 slots so registry has 256 sessions (s0, s1..s255).
	sids := make([]string, maxIssuedSessions)
	sids[0] = s0
	for i := 1; i < maxIssuedSessions; i++ {
		r := post(validInit, "")
		sid := r.Header().Get("Mcp-Session-Id")
		if sid == "" {
			t.Fatalf("initialize %d did not mint session", i)
		}
		sids[i] = sid
	}

	// Touch s0 so s1 becomes the LRU victim.
	if check := post(pingBody, sids[0]); check.Code != http.StatusOK {
		t.Fatalf("touch s0 failed: %d", check.Code)
	}

	// Mint 257th session -> s1 should be evicted, while s0 and s256 remain valid.
	rNew := post(validInit, "")
	sNew := rNew.Header().Get("Mcp-Session-Id")
	if sNew == "" {
		t.Fatal("expected new session on 257th valid initialize")
	}
	if evictCheck := post(pingBody, sids[1]); evictCheck.Code != http.StatusNotFound {
		t.Fatalf("expected LRU session s1 to be evicted (404), got %d", evictCheck.Code)
	}
	if keepCheck := post(pingBody, sids[0]); keepCheck.Code != http.StatusOK {
		t.Fatalf("expected MRU-touched s0 to remain valid (200), got %d", keepCheck.Code)
	}
	if newCheck := post(pingBody, sNew); newCheck.Code != http.StatusOK {
		t.Fatalf("expected newly minted session to work (200), got %d", newCheck.Code)
	}

	// 4. Concurrent HTTP session initialize/use/DELETE stress under -race.
	var wg sync.WaitGroup
	errCh := make(chan error, 32)
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			ir := post(validInit, "")
			sid := ir.Header().Get("Mcp-Session-Id")
			if ir.Code != http.StatusOK || sid == "" {
				errCh <- fmt.Errorf("goroutine %d init failed: code=%d sid=%q", id, ir.Code, sid)
				return
			}
			pr := post(pingBody, sid)
			if pr.Code != http.StatusOK {
				errCh <- fmt.Errorf("goroutine %d ping failed: code=%d", id, pr.Code)
				return
			}
			delReq := httptest.NewRequest(http.MethodDelete, "http://127.0.0.1:8787/mcp", nil)
			delReq.Header.Set("Mcp-Session-Id", sid)
			delRec := httptest.NewRecorder()
			h.ServeHTTP(delRec, delReq)
			if delRec.Code != http.StatusNoContent {
				errCh <- fmt.Errorf("goroutine %d delete failed: code=%d", id, delRec.Code)
				return
			}
		}(g)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
}
