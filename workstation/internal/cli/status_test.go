package cli

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aits/tui"
	"github.com/aits/workstation/internal/config"
	"github.com/aits/workstation/internal/container"
	"github.com/aits/workstation/internal/runtime"
)

func TestFetchUIStatus_OracleUDSAndTrace(t *testing.T) {
	tmp := t.TempDir()
	sockPath := filepath.Join(tmp, "opsec.sock")
	sentinelDir := filepath.Join(tmp, "sentinel")
	logDir := filepath.Join(sentinelDir, "ad-corp")
	if err := os.MkdirAll(logDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(logDir, "logs.json"), []byte(`{"event_id":"e1"}`+"\n"), 0o640); err != nil {
		t.Fatal(err)
	}

	auditPath := filepath.Join(tmp, "opsec-audit.jsonl")
	if err := os.WriteFile(auditPath, []byte(`{"noise_score":25,"threshold":40}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AITS_OPSEC_AUDIT_LOG", auditPath)

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer ln.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/status", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(oracleWireStatus{
			Status:         "ok",
			RoELoaded:      true,
			Engagement:     "acme-2026",
			Posture:        "stealth",
			VPNActiveIface: "tun0",
			VPNOK:          true,
			BurstRate1m:    3,
			OracleEnabled:  true,
			JudgeEnabled:   true,
			JudgeLatencyMS: 14,
		})
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	cfg := &config.Config{
		Paths: config.PathsConfig{
			BaseDir:  tmp,
			Sentinel: sentinelDir,
		},
	}
	list := []runtime.ContainerInfo{
		{
			Name:  "aits-ad-corp",
			State: "running",
			Labels: map[string]string{
				container.LabelLog: "true",
			},
		},
	}

	st := FetchUIStatus(context.Background(), cfg, list)
	if !st.Oracle.Reachable || !st.Oracle.OracleEnabled {
		t.Fatalf("expected reachable & enabled oracle, got %+v", st.Oracle)
	}
	if st.Oracle.Posture != "stealth" || st.Oracle.NoiseThreshold != 40 || st.Oracle.NoiseScore != 25 {
		t.Errorf("unexpected oracle posture/noise: %+v", st.Oracle)
	}
	if !st.Oracle.JudgeEnabled || st.Oracle.JudgeLatencyMS != 14 {
		t.Errorf("unexpected judge status: %+v", st.Oracle)
	}
	if !st.Trace.Active || st.Trace.RecordingContainers != 1 || st.Trace.TraceLogFiles != 1 {
		t.Errorf("unexpected trace status: %+v", st.Trace)
	}

	offset := 0
	lines := buildUILinesWithStatus(list, st, 0, &offset, true, "", 120, 24, tui.PlainTheme())
	joined := strings.Join(lines, "\n")
	for _, want := range []string{"ORACLE:ON", "[stealth]", "25/40", "T2:ON(14ms)", "vpn:tun0", "● REC (1)", "trace:1", "ctr:1/1", "Oracle"} {
		if !strings.Contains(joined, want) {
			t.Errorf("UI output missing %q:\n%s", want, joined)
		}
	}
}

func TestFetchUIStatus_OfflineRoEFallback(t *testing.T) {
	tmp := t.TempDir()
	roePath := filepath.Join(tmp, "roe.yml")
	if err := os.WriteFile(roePath, []byte("engagement_name: lab-alpha\nposture: standard\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AITS_ROE_FILE", roePath)
	t.Setenv("AITS_OPSEC_SOCKET", filepath.Join(tmp, "missing.sock"))
	t.Setenv("AITS_OPSEC_AUDIT_LOG", filepath.Join(tmp, "missing-audit.jsonl"))

	cfg := &config.Config{
		Paths: config.PathsConfig{
			BaseDir:  tmp,
			Sentinel: filepath.Join(tmp, "sentinel"),
		},
	}
	st := FetchUIStatus(context.Background(), cfg, nil)
	if st.Oracle.Reachable {
		t.Fatalf("expected unreachable oracle")
	}
	if st.Oracle.Posture != "standard" || st.Oracle.NoiseThreshold != 75 || st.Oracle.Engagement != "lab-alpha" {
		t.Errorf("unexpected RoE fallback: %+v", st.Oracle)
	}
	if st.Trace.Active {
		t.Errorf("expected idle trace status")
	}

	strip := formatStatusStrip(st, nil, 120, tui.PlainTheme())
	for _, want := range []string{"ORACLE:OFFLINE", "[roe:standard]", "○ IDLE", "ctr:0/0"} {
		if !strings.Contains(strip, want) {
			t.Errorf("status strip missing %q: %q", want, strip)
		}
	}
}

func TestFetchUIStatus_RuntimeAlertsAndPendingApprovals(t *testing.T) {
	tmp := t.TempDir()
	sockPath := filepath.Join(tmp, "opsec.sock")
	t.Setenv("AITS_OPSEC_AUDIT_LOG", filepath.Join(tmp, "missing-audit.jsonl"))

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer ln.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/status", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(oracleWireStatus{
			Status:            "ok",
			RoELoaded:         true,
			Posture:           "stealth",
			OracleEnabled:     true,
			RuntimeContainers: 2,
			RuntimeNoiseScore: 55,
			RuntimeAlerts:     []string{"burst-scan", "port-sweep"},
			PendingApprovals:  3,
		})
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	cfg := &config.Config{Paths: config.PathsConfig{BaseDir: tmp, Sentinel: filepath.Join(tmp, "sentinel")}}
	st := FetchUIStatus(context.Background(), cfg, nil)
	if st.Oracle.RuntimeContainers != 2 || st.Oracle.RuntimeNoiseScore != 55 || len(st.Oracle.RuntimeAlerts) != 2 || st.Oracle.PendingApprovals != 3 {
		t.Fatalf("unexpected runtime oracle telemetry: %+v", st.Oracle)
	}

	strip := formatStatusStrip(st, nil, 140, tui.PlainTheme())
	for _, want := range []string{"ORACLE:ON", "55/40", "RT:2!", "ASK:3"} {
		if !strings.Contains(strip, want) {
			t.Errorf("status strip missing %q: %q", want, strip)
		}
	}
}

func TestFetchUIStatus_NDJSONAndQuotedRoEHash(t *testing.T) {
	tmp := t.TempDir()
	sentinelDir := filepath.Join(tmp, "sentinel")
	logDir := filepath.Join(sentinelDir, "web-box")
	if err := os.MkdirAll(logDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(logDir, "logs.ndjson"), []byte(`{"event_id":"e1"}`+"\n"), 0o640); err != nil {
		t.Fatal(err)
	}

	roePath := filepath.Join(tmp, "roe.yml")
	if err := os.WriteFile(roePath, []byte("engagement_name: \"ACME #1\" # trailing comment\nposture: \"stealth\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AITS_ROE_FILE", roePath)
	t.Setenv("AITS_OPSEC_SOCKET", filepath.Join(tmp, "missing.sock"))
	t.Setenv("AITS_OPSEC_AUDIT_LOG", filepath.Join(tmp, "missing-audit.jsonl"))

	cfg := &config.Config{
		Paths: config.PathsConfig{
			BaseDir:  tmp,
			Sentinel: sentinelDir,
		},
	}
	st := FetchUIStatus(context.Background(), cfg, nil)
	if !st.Trace.Active || st.Trace.TraceLogFiles != 1 {
		t.Errorf("expected Trace.Active=true and TraceLogFiles=1 for logs.ndjson, got %+v", st.Trace)
	}
	if st.Oracle.Engagement != "ACME #1" || st.Oracle.Posture != "stealth" {
		t.Errorf("expected quoted # preserved in engagement_name, got %+v", st.Oracle)
	}
}
