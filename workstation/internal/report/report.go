package report

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/aits/workstation/internal/closeout"
)

// Options configures engagement report and SOC deconfliction generation.
type Options struct {
	Engagement    string
	Format        string // md, csv, html, all (default: all)
	OutDir        string
	BaseDir       string
	WorkspacesDir string
	SentinelDir   string
	AuditLogPath  string
}

// MitreStat summarizes frequency of a MITRE ATT&CK technique in OPSEC audit logs.
type MitreStat struct {
	ID    string
	Count int
}

// VerdictStat summarizes frequency of an OPSEC Oracle verdict.
type VerdictStat struct {
	Verdict string
	Count   int
}

// MaskedCred is a report-safe credential view that never exposes plaintext passwords or NT hashes.
type MaskedCred struct {
	ID         string
	Domain     string
	Username   string
	SecretMask string
	Service    string
	Notes      string
}

// HostEntry mirrors a discovered host from .aits-history.json.
type HostEntry struct {
	ID       string `json:"id"`
	IP       string `json:"ip"`
	Hostname string `json:"hostname,omitempty"`
	Role     string `json:"role,omitempty"`
	OS       string `json:"os,omitempty"`
	Notes    string `json:"notes,omitempty"`
}

// Summary holds parsed telemetry and generated output paths.
type Summary struct {
	Engagement     string
	GeneratedUTC   string
	TimelineStart  string
	TimelineEnd    string
	TotalEvents    int
	HashChained    int
	ChainValid     bool
	ChainErrors    []string
	Hosts          []HostEntry
	Creds          []MaskedCred
	MitreStats     []MitreStat
	VerdictStats   []VerdictStat
	OracleDecisions int
	WrittenFiles   []string
}

type historyStore struct {
	Creds []struct {
		ID       string `json:"id"`
		Username string `json:"username"`
		Password string `json:"password,omitempty"`
		NTHash   string `json:"nt_hash,omitempty"`
		Domain   string `json:"domain,omitempty"`
		Service  string `json:"service,omitempty"`
		Notes    string `json:"notes,omitempty"`
	} `json:"creds"`
	Hosts []HostEntry `json:"hosts"`
}

type sentinelEvent struct {
	EventID           string            `json:"event_id"`
	TimestampStart    string            `json:"timestamp_start"`
	TimestampEnd      string            `json:"timestamp_end"`
	DurationMS        int64             `json:"duration_ms"`
	ContainerName     string            `json:"container_name"`
	ImageTag          string            `json:"image_tag"`
	OperatorHostUser  string            `json:"operator_host_user"`
	ShellType         string            `json:"shell_type"`
	SessionID         string            `json:"session_id"`
	PID               int               `json:"pid"`
	CWD               string            `json:"cwd"`
	RawCommand        string            `json:"raw_command"`
	ResolvedCommand   string            `json:"resolved_command"`
	ReferencedEnvVars map[string]string `json:"referenced_env_vars,omitempty"`
	ExitCode          int               `json:"exit_code"`
	ArtifactID        string            `json:"artifact_id,omitempty"`
	OpsecDecisionID   string            `json:"opsec_decision_id,omitempty"`
	OpsecNoiseScore   int               `json:"opsec_noise_score,omitempty"`
	OpsecContextHash  string            `json:"opsec_context_hash,omitempty"`
	AgentID           string            `json:"agent_id,omitempty"`
	PrevEventHash     string            `json:"prev_event_hash,omitempty"`
	EventHash         string            `json:"event_hash,omitempty"`
}

type auditEntry struct {
	DecisionID string   `json:"decision_id"`
	Timestamp  string   `json:"timestamp"`
	Verdict    string   `json:"verdict"`
	NoiseScore int      `json:"noise_score"`
	MitreIDs   []string `json:"mitre_ids,omitempty"`
	Container  string   `json:"container,omitempty"`
	Engagement string   `json:"engagement,omitempty"`
}

func validateEngagement(eng string) error {
	if eng == "" {
		return errors.New("engagement name is required")
	}
	if eng == "." || eng == ".." || strings.Contains(eng, "..") || strings.ContainsAny(eng, `/\`) || strings.ContainsRune(eng, '\x00') {
		return fmt.Errorf("invalid engagement name %q: path traversal not allowed", eng)
	}
	return nil
}

// Generate reads engagement history, sentinel trace events, and OPSEC audit logs
// to produce SOC deconfliction CSV and Markdown/HTML engagement reports.
func Generate(opts Options) (*Summary, error) {
	eng := strings.TrimSpace(opts.Engagement)
	if err := validateEngagement(eng); err != nil {
		return nil, err
	}
	format := strings.ToLower(strings.TrimSpace(opts.Format))
	if format == "" {
		format = "all"
	}
	switch format {
	case "md", "csv", "html", "all":
	default:
		return nil, fmt.Errorf("invalid format %q (expected md, csv, html, or all)", opts.Format)
	}

	wsDir := opts.WorkspacesDir
	if wsDir == "" && opts.BaseDir != "" {
		wsDir = filepath.Join(opts.BaseDir, "workspaces")
	}
	sentDir := opts.SentinelDir
	if sentDir == "" && opts.BaseDir != "" {
		sentDir = filepath.Join(opts.BaseDir, "sentinel")
	}
	auditPath := opts.AuditLogPath
	if auditPath == "" && opts.BaseDir != "" {
		auditPath = filepath.Join(opts.BaseDir, "opsec-audit.ndjson")
	}

	outDir := strings.TrimSpace(opts.OutDir)
	if outDir == "" {
		if wsDir != "" {
			outDir = filepath.Join(wsDir, eng, "reports")
		} else if opts.BaseDir != "" {
			outDir = filepath.Join(opts.BaseDir, "reports", eng)
		} else {
			outDir = "."
		}
	}
	if err := os.MkdirAll(outDir, 0o750); err != nil {
		return nil, fmt.Errorf("create output directory %s: %w", outDir, err)
	}

	histPath := ""
	if wsDir != "" {
		histPath = filepath.Join(wsDir, eng, ".aits-history.json")
	}
	hosts, creds, rawSecrets, err := loadHistory(histPath)
	if err != nil {
		return nil, err
	}

	sentLogPath := findSentinelLog(sentDir, eng)
	events, chainValid, hashChained, chainErrs, err := loadSentinelEvents(sentLogPath)
	if err != nil {
		return nil, err
	}

	audits, err := loadAuditEntries(auditPath, eng)
	if err != nil {
		return nil, err
	}

	decisionMap := make(map[string]auditEntry, len(audits))
	mitreCounts := map[string]int{}
	verdictCounts := map[string]int{}
	var minTS, maxTS time.Time
	recordTS := func(raw string) {
		t, ok := parseTimestamp(raw)
		if !ok {
			return
		}
		if minTS.IsZero() || t.Before(minTS) {
			minTS = t
		}
		if maxTS.IsZero() || t.After(maxTS) {
			maxTS = t
		}
	}

	for _, a := range audits {
		if a.DecisionID != "" {
			decisionMap[a.DecisionID] = a
		}
		v := strings.TrimSpace(a.Verdict)
		if v == "" {
			v = "unknown"
		}
		verdictCounts[v]++
		for _, m := range a.MitreIDs {
			m = strings.TrimSpace(m)
			if m != "" {
				mitreCounts[m]++
			}
		}
		recordTS(a.Timestamp)
	}

	for _, ev := range events {
		if ev.TimestampStart != "" {
			recordTS(ev.TimestampStart)
		} else {
			recordTS(ev.TimestampEnd)
		}
	}

	mitreStats := make([]MitreStat, 0, len(mitreCounts))
	for id, c := range mitreCounts {
		mitreStats = append(mitreStats, MitreStat{ID: id, Count: c})
	}
	sort.Slice(mitreStats, func(i, j int) bool {
		if mitreStats[i].Count != mitreStats[j].Count {
			return mitreStats[i].Count > mitreStats[j].Count
		}
		return mitreStats[i].ID < mitreStats[j].ID
	})

	verdictStats := make([]VerdictStat, 0, len(verdictCounts))
	for v, c := range verdictCounts {
		verdictStats = append(verdictStats, VerdictStat{Verdict: v, Count: c})
	}
	sort.Slice(verdictStats, func(i, j int) bool {
		if verdictStats[i].Count != verdictStats[j].Count {
			return verdictStats[i].Count > verdictStats[j].Count
		}
		return verdictStats[i].Verdict < verdictStats[j].Verdict
	})

	tlStart, tlEnd := "N/A", "N/A"
	if !minTS.IsZero() {
		tlStart = minTS.UTC().Format(time.RFC3339)
		tlEnd = maxTS.UTC().Format(time.RFC3339)
	}

	sum := &Summary{
		Engagement:      eng,
		GeneratedUTC:    time.Now().UTC().Format(time.RFC3339),
		TimelineStart:   tlStart,
		TimelineEnd:     tlEnd,
		TotalEvents:     len(events),
		HashChained:     hashChained,
		ChainValid:      chainValid,
		ChainErrors:     chainErrs,
		Hosts:           hosts,
		Creds:           creds,
		MitreStats:      mitreStats,
		VerdictStats:    verdictStats,
		OracleDecisions: len(audits),
	}

	if format == "csv" || format == "all" {
		p := filepath.Join(outDir, "soc-deconfliction.csv")
		if err := writeCSV(p, events, decisionMap, rawSecrets); err != nil {
			return nil, err
		}
		sum.WrittenFiles = append(sum.WrittenFiles, p)
	}
	if format == "md" || format == "all" {
		p := filepath.Join(outDir, "engagement-report.md")
		if err := writeMarkdown(p, sum); err != nil {
			return nil, err
		}
		sum.WrittenFiles = append(sum.WrittenFiles, p)
	}
	if format == "html" || format == "all" {
		p := filepath.Join(outDir, "engagement-report.html")
		if err := writeHTML(p, sum); err != nil {
			return nil, err
		}
		sum.WrittenFiles = append(sum.WrittenFiles, p)
	}

	return sum, nil
}

func loadHistory(path string) ([]HostEntry, []MaskedCred, []string, error) {
	if path == "" {
		return nil, nil, nil, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil, nil, nil
		}
		return nil, nil, nil, fmt.Errorf("read history %s: %w", path, err)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, nil, nil, nil
	}
	var st historyStore
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, nil, nil, fmt.Errorf("parse history %s: %w", path, err)
	}
	creds := make([]MaskedCred, 0, len(st.Creds))
	var secrets []string
	seenSecret := map[string]bool{}
	addSecret := func(s string) {
		if len(s) >= 4 && !seenSecret[s] {
			seenSecret[s] = true
			secrets = append(secrets, s)
		}
	}
	for _, c := range st.Creds {
		mask := "[NONE]"
		switch {
		case c.Password != "" && c.NTHash != "":
			mask = "password+nt_hash:[MASKED]"
		case c.Password != "":
			mask = "password:[MASKED]"
		case c.NTHash != "":
			mask = "nt_hash:[MASKED]"
		}
		addSecret(c.Password)
		addSecret(c.NTHash)
		creds = append(creds, MaskedCred{
			ID:         c.ID,
			Domain:     c.Domain,
			Username:   c.Username,
			SecretMask: mask,
			Service:    c.Service,
			Notes:      c.Notes,
		})
	}
	// Redact longer secrets first so partial prefixes don't leave fragments behind.
	sort.Slice(secrets, func(i, j int) bool { return len(secrets[i]) > len(secrets[j]) })
	return st.Hosts, creds, secrets, nil
}

func findSentinelLog(sentDir, eng string) string {
	if sentDir == "" {
		return ""
	}
	for _, name := range []string{"logs.json", "logs.ndjson"} {
		p := filepath.Join(sentDir, eng, name)
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return p
		}
	}
	return ""
}

func loadSentinelEvents(logPath string) (events []sentinelEvent, valid bool, chained int, errs []string, err error) {
	valid = true
	if logPath == "" {
		return nil, true, 0, nil, nil
	}
	f, openErr := os.Open(logPath)
	if openErr != nil {
		if os.IsNotExist(openErr) {
			return nil, true, 0, nil, nil
		}
		return nil, false, 0, nil, fmt.Errorf("open sentinel log %s: %w", logPath, openErr)
	}
	defer f.Close()

	reader := bufio.NewReaderSize(f, 64*1024)
	seenIDs := map[string]int{}
	var prevHash string
	var seenChained bool
	lineNum := 0

	for {
		rawLine, readErr := reader.ReadBytes('\n')
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return nil, false, 0, nil, fmt.Errorf("read sentinel log %s: %w", logPath, readErr)
		}
		if len(rawLine) == 0 && errors.Is(readErr, io.EOF) {
			break
		}
		lineNum++
		line := bytes.TrimSpace(rawLine)
		if len(line) == 0 {
			if errors.Is(readErr, io.EOF) {
				break
			}
			continue
		}
		if err := checkNoDuplicateJSONKeysCI(line); err != nil {
			valid = false
			errs = append(errs, fmt.Sprintf("line %d: %v", lineNum, err))
			if errors.Is(readErr, io.EOF) {
				break
			}
			continue
		}

		var ev sentinelEvent
		dec := json.NewDecoder(bytes.NewReader(line))
		dec.DisallowUnknownFields()
		if uErr := dec.Decode(&ev); uErr != nil {
			valid = false
			errs = append(errs, fmt.Sprintf("line %d: invalid JSON: %v", lineNum, uErr))
			if errors.Is(readErr, io.EOF) {
				break
			}
			continue
		}
		if _, tErr := dec.Token(); !errors.Is(tErr, io.EOF) {
			valid = false
			errs = append(errs, fmt.Sprintf("line %d: trailing JSON data", lineNum))
			if errors.Is(readErr, io.EOF) {
				break
			}
			continue
		}
		events = append(events, ev)

		if ev.EventID == "" {
			valid = false
			errs = append(errs, fmt.Sprintf("line %d: missing event_id", lineNum))
		} else if first, dup := seenIDs[ev.EventID]; dup {
			valid = false
			errs = append(errs, fmt.Sprintf("line %d: duplicate event_id %q (first line %d)", lineNum, ev.EventID, first))
		} else {
			seenIDs[ev.EventID] = lineNum
		}

		if ev.EventHash != "" {
			chained++
			if !seenChained && len(events) > 1 {
				valid = false
				errs = append(errs, fmt.Sprintf("line %d: unchained events precede hash-chained log", lineNum))
			} else if ev.PrevEventHash != prevHash {
				valid = false
				errs = append(errs, fmt.Sprintf("line %d: hash chain break", lineNum))
			}
			if expected, hErr := computeEventHash(ev); hErr != nil || expected != ev.EventHash {
				valid = false
				errs = append(errs, fmt.Sprintf("line %d: event_hash mismatch", lineNum))
			}
			seenChained = true
			prevHash = ev.EventHash
		} else {
			if seenChained {
				valid = false
				errs = append(errs, fmt.Sprintf("line %d: missing event_hash in hash-chained log", lineNum))
			} else if ev.PrevEventHash != "" {
				valid = false
				errs = append(errs, fmt.Sprintf("line %d: prev_event_hash set without event_hash", lineNum))
			}
			prevHash = ""
		}

		if errors.Is(readErr, io.EOF) {
			break
		}
	}
	if len(events) > 0 && chained == 0 {
		valid = false
		errs = append(errs, fmt.Sprintf("log contains %d unchained event(s) and no hash chain", len(events)))
	}
	return events, valid, chained, errs, nil
}

func checkNoDuplicateJSONKeysCI(line []byte) error {
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.UseNumber()
	if err := checkJSONValueCI(dec); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return fmt.Errorf("unexpected trailing JSON data")
	}
	return nil
}

func checkJSONValueCI(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch d {
	case '{':
		seen := make(map[string]struct{})
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := kt.(string)
			if !ok {
				return fmt.Errorf("expected object key, got %T", kt)
			}
			lk := strings.ToLower(key)
			if _, dup := seen[lk]; dup {
				return fmt.Errorf("duplicate JSON key %q", key)
			}
			seen[lk] = struct{}{}
			if err := checkJSONValueCI(dec); err != nil {
				return err
			}
		}
		if end, err := dec.Token(); err != nil || end != json.Delim('}') {
			return fmt.Errorf("expected '}'")
		}
	case '[':
		for dec.More() {
			if err := checkJSONValueCI(dec); err != nil {
				return err
			}
		}
		if end, err := dec.Token(); err != nil || end != json.Delim(']') {
			return fmt.Errorf("expected ']'")
		}
	}
	return nil
}

func computeEventHash(ev sentinelEvent) (string, error) {
	ev.EventHash = ""
	raw, err := json.Marshal(&ev)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func loadAuditEntries(auditPath, engagement string) ([]auditEntry, error) {
	var out []auditEntry
	if err := closeout.ScanAuditLog(auditPath, engagement, func(line []byte) error {
		var a auditEntry
		if err := json.Unmarshal(line, &a); err != nil {
			return nil
		}
		out = append(out, a)
		return nil
	}); err != nil {
		return nil, err
	}
	return out, nil
}

func parseTimestamp(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, false
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t.UTC(), true
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC(), true
	}
	return time.Time{}, false
}

// SanitizeCSVCell protects spreadsheet parsers from CSV formula injection by
// prefixing leading '=', '+', '-', '@', '\t', '\r', '\n', or whitespace-prefixed
// formula triggers with a single quote.
func SanitizeCSVCell(s string) string {
	if s == "" {
		return ""
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r', '\n':
		return "'" + s
	}
	trimmed := strings.TrimLeft(s, " \t\r\n")
	if trimmed != "" {
		switch trimmed[0] {
		case '=', '+', '-', '@':
			return "'" + s
		}
	}
	return s
}

var (
	rePEMKeyBlock  = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	rePEMKeyHeader = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`)
	reAuthHeader   = regexp.MustCompile(`(?i)(Authorization:\s*(?:Bearer|Basic|Token)\s+)(\S+)`)
	reSecretFlag   = regexp.MustCompile(`(?i)((?:^|\s)--?(?:pass(?:word)?|passwd|nt-?hash|hashes|lmhash|nthash|token|secret|api[-_]?key|access[-_]?key|auth[-_]?token)(?:=|\s+))('[^']*'|"[^"]*"|\S+)`)
	reUserPassFlag = regexp.MustCompile(`((?:^|\s)(?:-u|--user|--proxy-user)(?:=|\s+))('[^']*?:[^']+'|"[^"]*?:[^"]+"|[^\s'":]*:[^\s'"]+)`)
	reSlashSecret  = regexp.MustCompile(`(?i)((?:^|\s)/(?:p|pass|password|pth):)('[^']*'|"[^"]*"|\S+)`)
	reEnvSecret    = regexp.MustCompile(`(?i)(\b[A-Z0-9_]*(?:PASSWORD|PASSWD|PASS|NT_HASH|NTHASH|SECRET|TOKEN|API_KEY|APIKEY)=)('[^']*'|"[^"]*"|\S+)`)
	reShortPass    = regexp.MustCompile(`((?:^|\s)-p\s+)('[^']*'|"[^"]*"|\S+)`)
	rePortSpec     = regexp.MustCompile(`^[0-9,:-]+$`)
	reShortHash    = regexp.MustCompile(`((?:^|\s)-H\s+)('?(?:[0-9a-fA-F]{16,32}:)?[0-9a-fA-F]{32}'?)`)
	reLMNTHash     = regexp.MustCompile(`\b[0-9a-fA-F]{32}:[0-9a-fA-F]{32}\b`)
	reUserPassAt   = regexp.MustCompile(`((?:^|[\s/])(?:[A-Za-z0-9_.-]+\\)?[A-Za-z0-9_.-]+:)([^@\s/'"]+)@`)
	reKnownToken   = regexp.MustCompile(`\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|A(?:KIA|SIA|IDA|ROA)[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|sk-(?:ant|or|proj)-[A-Za-z0-9_-]{16,}|sk-[A-Za-z0-9_-]{20,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})`)
)

// redactCommandSecrets scrubs inline passwords, NT/LM hashes, bearer tokens, and known
// engagement credentials from command lines before writing SOC deconfliction CSVs.
func redactCommandSecrets(cmd string, knownSecrets []string) string {
	if cmd == "" {
		return ""
	}
	out := cmd
	for _, s := range knownSecrets {
		if s != "" {
			out = strings.ReplaceAll(out, s, "[REDACTED]")
		}
	}
	out = rePEMKeyBlock.ReplaceAllString(out, "[REDACTED]")
	out = rePEMKeyHeader.ReplaceAllString(out, "[REDACTED]")
	out = reAuthHeader.ReplaceAllString(out, "${1}[REDACTED]")
	out = reSecretFlag.ReplaceAllString(out, "${1}[REDACTED]")
	out = reUserPassFlag.ReplaceAllString(out, "${1}[REDACTED]")
	out = reSlashSecret.ReplaceAllString(out, "${1}[REDACTED]")
	out = reEnvSecret.ReplaceAllString(out, "${1}[REDACTED]")
	out = reShortPass.ReplaceAllStringFunc(out, func(m string) string {
		sub := reShortPass.FindStringSubmatch(m)
		if len(sub) != 3 {
			return m
		}
		val := strings.Trim(sub[2], `'"`)
		// Preserve port specs like `nmap -p 445` or `nmap -p 80,443` and flag-only `-p -`.
		if val == "" || strings.HasPrefix(val, "-") || rePortSpec.MatchString(val) {
			return m
		}
		return sub[1] + "[REDACTED]"
	})
	out = reShortHash.ReplaceAllString(out, "${1}[REDACTED]")
	out = reLMNTHash.ReplaceAllString(out, "[REDACTED]")
	out = reUserPassAt.ReplaceAllString(out, "${1}[REDACTED]@")
	out = reKnownToken.ReplaceAllString(out, "[REDACTED]")
	return out
}

func writeCSV(path string, events []sentinelEvent, decisions map[string]auditEntry, knownSecrets []string) (err error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("create csv %s: %w", path, err)
	}
	defer func() {
		if cErr := f.Close(); cErr != nil && err == nil {
			err = fmt.Errorf("close csv %s: %w", path, cErr)
		}
	}()

	w := csv.NewWriter(f)
	if err := w.Write([]string{
		"timestamp_utc", "container", "agent_id", "shell",
		"exit_code", "noise_score", "verdict", "command", "artifact_id", "event_hash",
	}); err != nil {
		return err
	}

	for _, ev := range events {
		ts := ev.TimestampStart
		if ts == "" {
			ts = ev.TimestampEnd
		}
		if parsed, ok := parseTimestamp(ts); ok {
			ts = parsed.UTC().Format(time.RFC3339)
		}
		cmd := ev.ResolvedCommand
		if cmd == "" {
			cmd = ev.RawCommand
		}
		cmd = redactCommandSecrets(cmd, knownSecrets)
		verdict := ""
		noise := ev.OpsecNoiseScore
		if dec, ok := decisions[ev.OpsecDecisionID]; ok {
			verdict = dec.Verdict
			if noise == 0 {
				noise = dec.NoiseScore
			}
		}
		row := []string{
			SanitizeCSVCell(ts),
			SanitizeCSVCell(ev.ContainerName),
			SanitizeCSVCell(ev.AgentID),
			SanitizeCSVCell(ev.ShellType),
			strconv.Itoa(ev.ExitCode),
			strconv.Itoa(noise),
			SanitizeCSVCell(verdict),
			SanitizeCSVCell(cmd),
			SanitizeCSVCell(ev.ArtifactID),
			SanitizeCSVCell(ev.EventHash),
		}
		if err := w.Write(row); err != nil {
			return err
		}
	}
	w.Flush()
	return w.Error()
}

func mdCell(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.ReplaceAll(s, "|", `\|`)
}

func writeMarkdown(path string, sum *Summary) error {
	var b strings.Builder
	fmt.Fprintf(&b, "# AITS Engagement Report: %s\n\n", sum.Engagement)
	fmt.Fprintf(&b, "## Executive Summary\n\n")
	fmt.Fprintf(&b, "- **Engagement:** %s\n", sum.Engagement)
	fmt.Fprintf(&b, "- **Generated (UTC):** %s\n", sum.GeneratedUTC)
	fmt.Fprintf(&b, "- **Timeline Window:** %s to %s\n", sum.TimelineStart, sum.TimelineEnd)
	fmt.Fprintf(&b, "- **Sentinel Events:** %d (%d hash-chained)\n", sum.TotalEvents, sum.HashChained)
	fmt.Fprintf(&b, "- **Discovered Hosts:** %d\n", len(sum.Hosts))
	fmt.Fprintf(&b, "- **Captured Credentials:** %d (masked)\n", len(sum.Creds))
	fmt.Fprintf(&b, "- **OPSEC Oracle Decisions:** %d\n\n", sum.OracleDecisions)

	b.WriteString("## Discovered Hosts\n\n")
	if len(sum.Hosts) == 0 {
		b.WriteString("_No hosts recorded._\n\n")
	} else {
		b.WriteString("| ID | IP | Hostname | Role | OS | Notes |\n")
		b.WriteString("| --- | --- | --- | --- | --- | --- |\n")
		for _, h := range sum.Hosts {
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s |\n",
				mdCell(h.ID), mdCell(h.IP), mdCell(h.Hostname), mdCell(h.Role), mdCell(h.OS), mdCell(h.Notes))
		}
		b.WriteByte('\n')
	}

	b.WriteString("## Credentials Inventory (Masked)\n\n")
	if len(sum.Creds) == 0 {
		b.WriteString("_No credentials recorded._\n\n")
	} else {
		b.WriteString("| ID | Domain | Username | Secret | Service | Notes |\n")
		b.WriteString("| --- | --- | --- | --- | --- | --- |\n")
		for _, c := range sum.Creds {
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s |\n",
				mdCell(c.ID), mdCell(c.Domain), mdCell(c.Username), mdCell(c.SecretMask), mdCell(c.Service), mdCell(c.Notes))
		}
		b.WriteByte('\n')
	}

	b.WriteString("## MITRE ATT&CK Technique Frequency\n\n")
	if len(sum.MitreStats) == 0 {
		b.WriteString("_No MITRE ATT&CK techniques recorded._\n\n")
	} else {
		b.WriteString("| Technique ID | Count |\n| --- | --- |\n")
		for _, m := range sum.MitreStats {
			fmt.Fprintf(&b, "| %s | %d |\n", mdCell(m.ID), m.Count)
		}
		b.WriteByte('\n')
	}

	b.WriteString("## Oracle Verdict Breakdown\n\n")
	if len(sum.VerdictStats) == 0 {
		b.WriteString("_No Oracle verdicts recorded._\n\n")
	} else {
		b.WriteString("| Verdict | Count |\n| --- | --- |\n")
		for _, v := range sum.VerdictStats {
			fmt.Fprintf(&b, "| %s | %d |\n", mdCell(v.Verdict), v.Count)
		}
		b.WriteByte('\n')
	}

	b.WriteString("## Trace Hash-Chain Summary\n\n")
	fmt.Fprintf(&b, "- **Total Events:** %d\n", sum.TotalEvents)
	fmt.Fprintf(&b, "- **Hash-Chained Events:** %d\n", sum.HashChained)
	fmt.Fprintf(&b, "- **Chain Integrity Valid:** %t\n", sum.ChainValid)
	for _, e := range sum.ChainErrors {
		fmt.Fprintf(&b, "- Error: %s\n", e)
	}

	return os.WriteFile(path, []byte(b.String()), 0o600)
}

var htmlReportTmpl = template.Must(template.New("report").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>AITS Engagement Report - {{.Engagement}}</title>
<style>
  body { background: #0c0e12; color: #e2e6ec; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; margin: 2rem auto; max-width: 1040px; padding: 0 1rem; line-height: 1.5; }
  h1, h2 { color: #a9b8c6; border-bottom: 1px solid #262b33; padding-bottom: 0.35rem; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 0.75rem; margin: 1rem 0 1.5rem; }
  .card { background: #141820; border: 1px solid #262b33; border-radius: 6px; padding: 0.75rem 1rem; }
  .label { color: #7e8a97; font-size: 0.8rem; text-transform: uppercase; }
  .val { color: #f0f4f8; font-size: 1.05rem; margin-top: 0.2rem; }
  table { width: 100%; border-collapse: collapse; margin: 0.75rem 0 1.5rem; background: #141820; }
  th, td { border: 1px solid #262b33; padding: 0.45rem 0.65rem; text-align: left; font-size: 0.9rem; }
  th { background: #1a202b; color: #a9b8c6; }
  .ok { color: #9ec5a8; }
  .bad { color: #d48a8a; }
  .muted { color: #7e8a97; font-style: italic; }
</style>
</head>
<body>
  <h1>AITS Engagement Report: {{.Engagement}}</h1>
  <p class="muted">Generated UTC: {{.GeneratedUTC}} | Window: {{.TimelineStart}} to {{.TimelineEnd}}</p>
  <div class="grid">
    <div class="card"><div class="label">Sentinel Events</div><div class="val">{{.TotalEvents}} ({{.HashChained}} chained)</div></div>
    <div class="card"><div class="label">Discovered Hosts</div><div class="val">{{len .Hosts}}</div></div>
    <div class="card"><div class="label">Credentials (Masked)</div><div class="val">{{len .Creds}}</div></div>
    <div class="card"><div class="label">Oracle Decisions</div><div class="val">{{.OracleDecisions}}</div></div>
  </div>

  <h2>Discovered Hosts</h2>
  {{if .Hosts}}
  <table>
    <thead><tr><th>ID</th><th>IP</th><th>Hostname</th><th>Role</th><th>OS</th><th>Notes</th></tr></thead>
    <tbody>
      {{range .Hosts}}<tr><td>{{.ID}}</td><td>{{.IP}}</td><td>{{.Hostname}}</td><td>{{.Role}}</td><td>{{.OS}}</td><td>{{.Notes}}</td></tr>{{end}}
    </tbody>
  </table>
  {{else}}<p class="muted">No hosts recorded.</p>{{end}}

  <h2>Credentials Inventory (Masked)</h2>
  {{if .Creds}}
  <table>
    <thead><tr><th>ID</th><th>Domain</th><th>Username</th><th>Secret</th><th>Service</th><th>Notes</th></tr></thead>
    <tbody>
      {{range .Creds}}<tr><td>{{.ID}}</td><td>{{.Domain}}</td><td>{{.Username}}</td><td>{{.SecretMask}}</td><td>{{.Service}}</td><td>{{.Notes}}</td></tr>{{end}}
    </tbody>
  </table>
  {{else}}<p class="muted">No credentials recorded.</p>{{end}}

  <h2>MITRE ATT&amp;CK Technique Frequency</h2>
  {{if .MitreStats}}
  <table>
    <thead><tr><th>Technique ID</th><th>Count</th></tr></thead>
    <tbody>
      {{range .MitreStats}}<tr><td>{{.ID}}</td><td>{{.Count}}</td></tr>{{end}}
    </tbody>
  </table>
  {{else}}<p class="muted">No MITRE ATT&amp;CK techniques recorded.</p>{{end}}

  <h2>Oracle Verdict Breakdown</h2>
  {{if .VerdictStats}}
  <table>
    <thead><tr><th>Verdict</th><th>Count</th></tr></thead>
    <tbody>
      {{range .VerdictStats}}<tr><td>{{.Verdict}}</td><td>{{.Count}}</td></tr>{{end}}
    </tbody>
  </table>
  {{else}}<p class="muted">No Oracle verdicts recorded.</p>{{end}}

  <h2>Trace Hash-Chain Integrity</h2>
  <p>Status: {{if .ChainValid}}<span class="ok">VALID</span>{{else}}<span class="bad">INVALID</span>{{end}} ({{.HashChained}} / {{.TotalEvents}} hash-chained)</p>
  {{if .ChainErrors}}<ul>{{range .ChainErrors}}<li class="bad">{{.}}</li>{{end}}</ul>{{end}}
</body>
</html>
`))

func writeHTML(path string, sum *Summary) (err error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("create html %s: %w", path, err)
	}
	defer func() {
		if cErr := f.Close(); cErr != nil && err == nil {
			err = fmt.Errorf("close html %s: %w", path, cErr)
		}
	}()
	return htmlReportTmpl.Execute(f, sum)
}
