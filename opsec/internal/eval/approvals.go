package eval

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// ApprovalStatus tracks the lifecycle of a human-in-the-loop approval request.
type ApprovalStatus string

const (
	ApprovalPending  ApprovalStatus = "pending"
	ApprovalApproved ApprovalStatus = "approved"
	ApprovalDenied   ApprovalStatus = "denied"
	ApprovalConsumed ApprovalStatus = "consumed"
	ApprovalExpired  ApprovalStatus = "expired"

	DefaultApprovalTTL = 5 * time.Minute
	maxApprovalRecords = 256
)

// ApprovalRecord represents a capability-bound, single-use human approval entry.
type ApprovalRecord struct {
	DecisionID     string         `json:"decision_id"`
	Caller         string         `json:"caller"`
	AgentID        string         `json:"agent_id,omitempty"`
	Container      string         `json:"container,omitempty"`
	Command        string         `json:"command"`
	Tool           string         `json:"tool,omitempty"`
	BindingHash    string         `json:"binding_hash"`
	TaintIDs       []string       `json:"taint_ids,omitempty"`
	Reason         string         `json:"reason"`
	Status         ApprovalStatus `json:"status"`
	OperatorReason string         `json:"operator_reason,omitempty"`
	CreatedAt      string         `json:"created_at"`
	ExpiresAt      string         `json:"expires_at"`
	DecidedAt      string         `json:"decided_at,omitempty"`
}

// ComputeApprovalBindingHash computes the time-bucket-free SHA-256 binding hash
// over normalized (command, tool, agent_id, container, roe_hash, sorted taint_ids)
// so approvals stay bound for up to 5m and cannot be replayed across taint contexts.
func ComputeApprovalBindingHash(command, tool, agentID, container, roeHash string, taintIDs ...string) string {
	normCmd := strings.Join(strings.Fields(strings.TrimSpace(command)), " ")
	normTool := strings.ToLower(strings.TrimSpace(tool))
	normAgent := strings.TrimSpace(agentID)
	canonical := fmt.Sprintf("%s|%s|%s|%s|%s", normCmd, normTool, normAgent, strings.TrimSpace(container), strings.TrimSpace(roeHash))
	if len(taintIDs) > 0 {
		normTaints := make([]string, 0, len(taintIDs))
		for _, tid := range taintIDs {
			if t := strings.TrimSpace(tid); t != "" {
				normTaints = append(normTaints, t)
			}
		}
		if len(normTaints) > 0 {
			sort.Strings(normTaints)
			dedup := normTaints[:0]
			for _, t := range normTaints {
				if len(dedup) == 0 || dedup[len(dedup)-1] != t {
					dedup = append(dedup, t)
				}
			}
			canonical += "|" + strings.Join(dedup, ",")
		}
	}
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:])
}

// ApprovalQueue is a thread-safe approval store bounded to 256 records with optional 0600 disk persistence.
type ApprovalQueue struct {
	Now         func() time.Time
	mu          sync.Mutex
	records     []ApprovalRecord
	persistPath string
}

// NewApprovalQueue constructs an ApprovalQueue with optional clock injection.
func NewApprovalQueue(now func() time.Time) *ApprovalQueue {
	if now == nil {
		now = time.Now
	}
	return &ApprovalQueue{Now: now}
}

// NewPersistentApprovalQueue constructs an ApprovalQueue backed by an atomic 0600 JSON file.
// An empty path behaves identically to NewApprovalQueue.
func NewPersistentApprovalQueue(path string, now func() time.Time) (*ApprovalQueue, error) {
	q := NewApprovalQueue(now)
	p := strings.TrimSpace(path)
	if p == "" {
		return q, nil
	}
	q.persistPath = p
	raw, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return q, nil
		}
		return nil, fmt.Errorf("read approvals %s: %w", p, err)
	}
	if err := json.Unmarshal(raw, &q.records); err != nil {
		return nil, fmt.Errorf("parse approvals %s: %w", p, err)
	}
	q.expireLocked(q.nowUTC())
	return q, nil
}

func (q *ApprovalQueue) saveLocked() error {
	if q.persistPath == "" {
		return nil
	}
	dir := filepath.Dir(q.persistPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("mkdir approvals dir %s: %w", dir, err)
	}
	recs := q.records
	if recs == nil {
		recs = []ApprovalRecord{}
	}
	payload, err := json.MarshalIndent(recs, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal approvals: %w", err)
	}
	payload = append(payload, '\n')

	tmp, err := os.CreateTemp(dir, ".opsec-approvals-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp approvals: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}
	if err := tmp.Chmod(0o600); err != nil {
		cleanup()
		return err
	}
	if _, err := tmp.Write(payload); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, q.persistPath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

func (q *ApprovalQueue) nowUTC() time.Time {
	if q != nil && q.Now != nil {
		return q.Now().UTC()
	}
	return time.Now().UTC()
}

func parseApprovalTime(ts string) (time.Time, bool) {
	ts = strings.TrimSpace(ts)
	if ts == "" {
		return time.Time{}, false
	}
	if t, err := time.Parse(time.RFC3339Nano, ts); err == nil {
		return t, true
	}
	if t, err := time.Parse(time.RFC3339, ts); err == nil {
		return t, true
	}
	return time.Time{}, false
}

func isRecordExpired(rec ApprovalRecord, now time.Time) bool {
	exp, ok := parseApprovalTime(rec.ExpiresAt)
	return ok && !now.Before(exp)
}

func (q *ApprovalQueue) expireLocked(now time.Time) {
	for i := range q.records {
		if (q.records[i].Status == ApprovalPending || q.records[i].Status == ApprovalApproved) && isRecordExpired(q.records[i], now) {
			q.records[i].Status = ApprovalExpired
		}
	}
}

// Enqueue inserts or updates an approval record, pruning oldest-resolved entries beyond 256.
func (q *ApprovalQueue) Enqueue(rec ApprovalRecord) {
	if q == nil || strings.TrimSpace(rec.DecisionID) == "" {
		return
	}
	q.mu.Lock()
	defer q.mu.Unlock()

	now := q.nowUTC()
	q.expireLocked(now)
	if rec.CreatedAt == "" {
		rec.CreatedAt = now.Format(time.RFC3339Nano)
	}
	if rec.ExpiresAt == "" {
		rec.ExpiresAt = now.Add(DefaultApprovalTTL).Format(time.RFC3339Nano)
	}
	if rec.Status == "" {
		rec.Status = ApprovalPending
	}
	rec.TaintIDs = append([]string(nil), rec.TaintIDs...)

	for i := range q.records {
		if q.records[i].DecisionID == rec.DecisionID {
			q.records[i] = rec
			_ = q.saveLocked()
			return
		}
	}
	q.records = append(q.records, rec)
	for len(q.records) > maxApprovalRecords {
		dropIdx := -1
		// Evict terminal records (expired/denied/consumed) first, then oldest pending, before unexpired approved ones.
		for i, r := range q.records {
			if r.Status == ApprovalExpired || r.Status == ApprovalDenied || r.Status == ApprovalConsumed {
				dropIdx = i
				break
			}
		}
		if dropIdx < 0 {
			for i, r := range q.records {
				if r.Status == ApprovalPending {
					dropIdx = i
					break
				}
			}
		}
		if dropIdx < 0 {
			dropIdx = 0
		}
		q.records = append(q.records[:dropIdx], q.records[dropIdx+1:]...)
	}
	_ = q.saveLocked()
}

// Decide records an operator "approve" or "deny" verdict on a pending, unexpired record.
func (q *ApprovalQueue) Decide(decisionID, decision, operatorReason string) (ApprovalRecord, error) {
	if q == nil {
		return ApprovalRecord{}, errors.New("approval queue unavailable")
	}
	act := strings.ToLower(strings.TrimSpace(decision))
	if act != "approve" && act != "deny" {
		return ApprovalRecord{}, fmt.Errorf("invalid decision %q (must be approve or deny)", decision)
	}

	q.mu.Lock()
	defer q.mu.Unlock()

	now := q.nowUTC()
	q.expireLocked(now)
	for i := range q.records {
		if q.records[i].DecisionID != decisionID {
			continue
		}
		r := &q.records[i]
		if r.Status == ApprovalExpired || isRecordExpired(*r, now) {
			if r.Status != ApprovalExpired {
				r.Status = ApprovalExpired
				_ = q.saveLocked()
			}
			return ApprovalRecord{}, fmt.Errorf("approval %s is expired", decisionID)
		}
		if r.Status == ApprovalConsumed {
			return ApprovalRecord{}, fmt.Errorf("approval %s was already consumed", decisionID)
		}
		if r.Status != ApprovalPending {
			return ApprovalRecord{}, fmt.Errorf("approval %s is already %s", decisionID, r.Status)
		}
		prev := *r
		if act == "approve" {
			r.Status = ApprovalApproved
		} else {
			r.Status = ApprovalDenied
		}
		r.OperatorReason = strings.TrimSpace(operatorReason)
		r.DecidedAt = now.Format(time.RFC3339Nano)
		if err := q.saveLocked(); err != nil {
			*r = prev
			return ApprovalRecord{}, err
		}
		return *r, nil
	}
	return ApprovalRecord{}, fmt.Errorf("unknown decision_id %q", decisionID)
}

// ConsumeApproved atomically consumes a single-use approved record matching approvalID and bindingHash.
func (q *ApprovalQueue) ConsumeApproved(approvalID, bindingHash string) (ApprovalRecord, bool) {
	id := strings.TrimSpace(approvalID)
	bh := strings.TrimSpace(bindingHash)
	if q == nil || id == "" || bh == "" {
		return ApprovalRecord{}, false
	}

	q.mu.Lock()
	defer q.mu.Unlock()

	now := q.nowUTC()
	q.expireLocked(now)
	for i := range q.records {
		if q.records[i].DecisionID != id {
			continue
		}
		r := &q.records[i]
		if r.Status != ApprovalApproved || r.BindingHash != bh {
			return ApprovalRecord{}, false
		}
		if isRecordExpired(*r, now) {
			r.Status = ApprovalExpired
			_ = q.saveLocked()
			return ApprovalRecord{}, false
		}
		prevStatus := r.Status
		r.Status = ApprovalConsumed
		if err := q.saveLocked(); err != nil {
			r.Status = prevStatus
			return ApprovalRecord{}, false
		}
		return *r, true
	}
	return ApprovalRecord{}, false
}

// List returns records newest-first, auto-marking expired pending items.
func (q *ApprovalQueue) List(statusFilter string) []ApprovalRecord {
	if q == nil {
		return []ApprovalRecord{}
	}
	filter := strings.ToLower(strings.TrimSpace(statusFilter))

	q.mu.Lock()
	defer q.mu.Unlock()

	q.expireLocked(q.nowUTC())
	out := make([]ApprovalRecord, 0, len(q.records))
	for i := len(q.records) - 1; i >= 0; i-- {
		r := q.records[i]
		if filter != "" && filter != "all" && string(r.Status) != filter {
			continue
		}
		out = append(out, r)
	}
	return out
}

// PendingCount returns the number of unexpired pending approval requests.
func (q *ApprovalQueue) PendingCount() int {
	if q == nil {
		return 0
	}
	q.mu.Lock()
	defer q.mu.Unlock()

	q.expireLocked(q.nowUTC())
	n := 0
	for _, r := range q.records {
		if r.Status == ApprovalPending {
			n++
		}
	}
	return n
}

var elevatedTools = map[string]bool{
	"workspace_write": true, "run_workflow": true, "start_container": true,
	"stop_container": true, "start_background_command": true,
}

var mutatingCommands = map[string]bool{
	"tee": true, "rm": true, "mv": true, "cp": true, "chmod": true, "chown": true,
	"scp": true, "rsync": true, "ssh": true, "sudo": true, "su": true,
	"nc": true, "ncat": true, "socat": true, "eval": true,
	"dd": true, "ln": true, "truncate": true, "unlink": true, "crontab": true,
}

var inlineExecBins = map[string]bool{
	"python": true, "python2": true, "python3": true, "perl": true, "ruby": true,
	"node": true, "nodejs": true, "bash": true, "sh": true, "dash": true, "zsh": true, "pwsh": true, "powershell": true,
}

// IsStateChangingOrElevated deterministically checks whether a command/tool/noise combination
// mutates state or exercises elevated/network capabilities (CaMeL capability policy).
func IsStateChangingOrElevated(command, tool string, maxNoise int) bool {
	if maxNoise >= 45 || elevatedTools[strings.ToLower(strings.TrimSpace(tool))] {
		return true
	}
	return isCommandStateChanging(command, 0)
}

func isCommandStateChanging(command string, depth int) bool {
	if depth > 8 {
		return true // fail-closed on deeply nested substitutions
	}
	if hasUnquotedRedirection(command) {
		return true
	}
	for _, sub := range extractCommandSubstitutions(command) {
		if isCommandStateChanging(sub, depth+1) {
			return true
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
		if (seg.piped || seg.hereInput || seg.procSub) && inlineExecBins[bin] {
			return true
		}
		if mutatingCommands[bin] {
			return true
		}
		if (bin == "curl" || bin == "wget") && hasUploadExecFlag(bin, args) {
			return true
		}
		if inlineExecBins[bin] && hasInlineExecFlag(bin, args) {
			return true
		}
		if bin == "find" && hasFindMutatingFlag(args) {
			return true
		}
		if bin == "sed" && hasSedInPlaceFlag(args) {
			return true
		}
	}
	return false
}

// unwrapExecutionWrappers strips leading env assignments and execution wrappers
// (env, timeout, nohup, nice, command, xargs, stdbuf, setsid) to reveal the actual binary and args.
func unwrapExecutionWrappers(tokens []string) (string, []string, bool) {
	idx := 0
	for steps := 0; steps < 16 && idx < len(tokens); steps++ {
		for idx < len(tokens) && isEnvAssignment(tokens[idx]) {
			idx++
		}
		if idx >= len(tokens) {
			return "", nil, false
		}
		bin := strings.ToLower(path.Base(tokens[idx]))
		next := idx + 1
		switch bin {
		case "env":
			for next < len(tokens) {
				a := tokens[next]
				if a == "--" {
					next++
					break
				}
				if a == "-S" || a == "--split-string" {
					if next+1 < len(tokens) {
						sub := strings.Fields(tokens[next+1])
						if len(sub) > 0 {
							rest := append(sub, tokens[next+2:]...)
							return unwrapExecutionWrappers(rest)
						}
					}
					next += 2
					continue
				}
				if strings.HasPrefix(a, "--split-string=") {
					sub := strings.Fields(strings.TrimPrefix(a, "--split-string="))
					if len(sub) > 0 {
						rest := append(sub, tokens[next+1:]...)
						return unwrapExecutionWrappers(rest)
					}
					next++
					continue
				}
				if a == "-u" || a == "-C" || a == "--unset" || a == "--chdir" {
					next += 2
					continue
				}
				if strings.HasPrefix(a, "-") || isEnvAssignment(a) {
					next++
					continue
				}
				break
			}
			idx = next
		case "timeout":
			for next < len(tokens) {
				a := tokens[next]
				if a == "--" {
					next++
					if next < len(tokens) {
						next++ // skip positional DURATION after --
					}
					break
				}
				if a == "-k" || a == "-s" || a == "--kill-after" || a == "--signal" {
					next += 2
					continue
				}
				if strings.HasPrefix(a, "-") {
					next++
					continue
				}
				// Skip the positional DURATION argument.
				next++
				break
			}
			idx = next
		case "nohup", "setsid":
			for next < len(tokens) {
				a := tokens[next]
				if a == "--" {
					next++
					break
				}
				if strings.HasPrefix(a, "-") {
					next++
					continue
				}
				break
			}
			idx = next
		case "exec":
			for next < len(tokens) {
				a := tokens[next]
				if a == "--" {
					next++
					break
				}
				if a == "-a" {
					next += 2
					continue
				}
				if strings.HasPrefix(a, "-") {
					next++
					continue
				}
				break
			}
			idx = next
		case "time":
			for next < len(tokens) {
				a := tokens[next]
				if a == "--" {
					next++
					break
				}
				if a == "-o" || a == "--output" || strings.HasPrefix(a, "--output=") {
					return "tee", nil, true // writes timing output file
				}
				if a == "-f" || a == "--format" {
					next += 2
					continue
				}
				if strings.HasPrefix(a, "-") {
					next++
					continue
				}
				break
			}
			idx = next
		case "strace", "ltrace":
			for next < len(tokens) {
				a := tokens[next]
				if a == "--" {
					next++
					break
				}
				if a == "-o" || a == "--output" || strings.HasPrefix(a, "--output=") ||
					a == "-p" || a == "--attach" || strings.HasPrefix(a, "--attach=") {
					return "tee", nil, true // file write or live-process ptrace attach
				}
				if a == "-e" || a == "-s" || a == "-u" || a == "-E" || a == "-P" || a == "-S" ||
					a == "-a" || a == "-b" || a == "-O" || a == "-I" || a == "-X" || a == "-l" ||
					a == "-F" || a == "-A" || a == "-n" || a == "-x" ||
					a == "--trace" || a == "--env" || a == "--string-limit" || a == "--user" {
					next += 2
					continue
				}
				if strings.HasPrefix(a, "-") {
					next++
					continue
				}
				break
			}
			idx = next
		case "ionice":
			for next < len(tokens) {
				a := tokens[next]
				if a == "--" {
					next++
					break
				}
				if a == "-c" || a == "-n" || a == "-p" || a == "-P" || a == "-u" ||
					a == "--class" || a == "--classdata" {
					next += 2
					continue
				}
				if strings.HasPrefix(a, "-") {
					next++
					continue
				}
				break
			}
			idx = next
		case "chrt":
			for next < len(tokens) {
				a := tokens[next]
				if a == "--" {
					next++
					break
				}
				if a == "-T" || a == "-P" || a == "-D" || a == "--sched-runtime" || a == "--sched-period" || a == "--sched-deadline" {
					next += 2
					continue
				}
				if strings.HasPrefix(a, "-") {
					next++
					continue
				}
				// Skip positional numeric priority before wrapped command.
				if isAllDigits(a) {
					next++
				}
				break
			}
			idx = next
		case "taskset":
			sawCPUList := false
			for next < len(tokens) {
				a := tokens[next]
				if a == "--" {
					next++
					break
				}
				if a == "-c" || a == "--cpu-list" {
					sawCPUList = true
					next += 2
					continue
				}
				if strings.HasPrefix(a, "-c") || strings.HasPrefix(a, "--cpu-list=") {
					sawCPUList = true
					next++
					continue
				}
				if strings.HasPrefix(a, "-") {
					next++
					continue
				}
				if !sawCPUList {
					next++ // skip positional bitmask before wrapped command
				}
				break
			}
			idx = next
		case "nice":
			for next < len(tokens) {
				a := tokens[next]
				if a == "--" {
					next++
					break
				}
				if a == "-n" || a == "--adjustment" {
					next += 2
					continue
				}
				if strings.HasPrefix(a, "-") {
					next++
					continue
				}
				break
			}
			idx = next
		case "command":
			for next < len(tokens) {
				a := tokens[next]
				if a == "--" {
					next++
					break
				}
				if a == "-v" || a == "-V" {
					return bin, tokens[idx+1:], true
				}
				if strings.HasPrefix(a, "-") {
					next++
					continue
				}
				break
			}
			idx = next
		case "stdbuf":
			for next < len(tokens) {
				a := tokens[next]
				if a == "--" {
					next++
					break
				}
				if a == "-i" || a == "-o" || a == "-e" || a == "--input" || a == "--output" || a == "--error" {
					next += 2
					continue
				}
				if strings.HasPrefix(a, "-") {
					next++
					continue
				}
				break
			}
			idx = next
		case "xargs":
			for next < len(tokens) {
				a := tokens[next]
				if a == "--" {
					next++
					break
				}
				if a == "-I" || a == "-L" || a == "-n" || a == "-P" || a == "-s" || a == "-d" || a == "-a" || a == "-E" || a == "-e" || a == "-R" ||
					a == "--max-args" || a == "--max-procs" || a == "--max-lines" || a == "--max-chars" || a == "--delimiter" || a == "--arg-file" || a == "--eof" {
					next += 2
					continue
				}
				if strings.HasPrefix(a, "-") {
					next++
					continue
				}
				break
			}
			if next >= len(tokens) {
				return "echo", nil, true
			}
			idx = next
		default:
			return bin, tokens[idx+1:], true
		}
	}
	if idx >= len(tokens) {
		return "", nil, false
	}
	return strings.ToLower(path.Base(tokens[idx])), tokens[idx+1:], true
}

func extractCommandSubstitutions(s string) []string {
	var subs []string
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (quote == 0 || quote == '"') && c == '\\' && i+1 < len(s) {
			i++
			continue
		}
		if c == '\'' || c == '"' {
			if quote == 0 {
				quote = c
			} else if quote == c {
				quote = 0
			}
			continue
		}
		if quote == '\'' {
			continue
		}
		if (c == '$' || (quote == 0 && (c == '<' || c == '>'))) && i+1 < len(s) && s[i+1] == '(' {
			start := i + 2
			depth := 1
			var innerQuote byte
			j := start
			for ; j < len(s) && depth > 0; j++ {
				ch := s[j]
				if (innerQuote == 0 || innerQuote == '"') && ch == '\\' && j+1 < len(s) {
					j++
					continue
				}
				if ch == '\'' || ch == '"' {
					if innerQuote == 0 {
						innerQuote = ch
					} else if innerQuote == ch {
						innerQuote = 0
					}
					continue
				}
				if innerQuote == 0 {
					if ch == '(' {
						depth++
					} else if ch == ')' {
						depth--
						if depth == 0 {
							break
						}
					}
				}
			}
			subs = append(subs, s[start:j])
			i = j
			continue
		}
		if c == '`' {
			start := i + 1
			j := start
			for ; j < len(s); j++ {
				if s[j] == '\\' && j+1 < len(s) {
					j++
					continue
				}
				if s[j] == '`' {
					break
				}
			}
			subs = append(subs, s[start:j])
			i = j
			continue
		}
	}
	return subs
}

type shellSegment struct {
	tokens    []string
	piped     bool
	hereInput bool
	procSub   bool
}

func hasUnquotedRedirection(s string) bool {
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (quote == 0 || quote == '"') && c == '\\' && i+1 < len(s) {
			i++
			continue
		}
		if c == '\'' || c == '"' {
			if quote == 0 {
				quote = c
			} else if quote == c {
				quote = 0
			}
			continue
		}
		if quote == 0 && c == '>' {
			return true
		}
	}
	return false
}

func splitShellSegments(s string) []shellSegment {
	var segs []shellSegment
	var cur []string
	var buf strings.Builder
	var quote byte
	pipedNext := false
	curHereInput := false
	curProcSub := false
	flushTok := func() {
		if buf.Len() > 0 {
			cur = append(cur, buf.String())
			buf.Reset()
		}
	}
	flushSeg := func(nextPiped bool) {
		flushTok()
		if len(cur) > 0 {
			segs = append(segs, shellSegment{
				tokens:    cur,
				piped:     pipedNext,
				hereInput: curHereInput,
				procSub:   curProcSub,
			})
			cur = nil
		}
		pipedNext = nextPiped
		curHereInput = false
		curProcSub = false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote == 0 && c == '\\' && i+1 < len(s) {
			buf.WriteByte(s[i+1])
			i++
			continue
		}
		if quote == '"' && c == '\\' && i+1 < len(s) {
			next := s[i+1]
			if next == '"' || next == '\\' || next == '$' || next == '`' {
				buf.WriteByte(next)
				i++
				continue
			}
		}
		if c == '\'' || c == '"' {
			if quote == 0 {
				quote = c
			} else if quote == c {
				quote = 0
			} else {
				buf.WriteByte(c)
			}
			continue
		}
		if quote == 0 {
			if c == '|' {
				if i+1 < len(s) && s[i+1] == '|' {
					i++
					flushSeg(false)
				} else {
					flushSeg(true)
				}
				continue
			}
			if c == '&' && i+1 < len(s) && s[i+1] == '&' {
				i++
				flushSeg(false)
				continue
			}
			if c == '<' && i+1 < len(s) && s[i+1] == '<' {
				flushTok()
				curHereInput = true
				if i+2 < len(s) && s[i+2] == '<' {
					i += 2
				} else {
					i++
				}
				continue
			}
			if (c == '<' || c == '>') && i+1 < len(s) && s[i+1] == '(' {
				flushTok()
				curProcSub = true
				buf.WriteByte(c)
				continue
			}
			if c == ';' || c == '&' || c == '\n' {
				flushSeg(false)
				continue
			}
			if c == ' ' || c == '\t' || c == '\r' {
				flushTok()
				continue
			}
		}
		buf.WriteByte(c)
	}
	flushSeg(false)
	return segs
}

func isEnvAssignment(tok string) bool {
	eq := strings.IndexByte(tok, '=')
	return eq > 0 && !strings.HasPrefix(tok, "-")
}

func hasUploadExecFlag(bin string, args []string) bool {
	wgetWritesStdout := false
	wgetSpiderOrInfo := false

	for i := 0; i < len(args); i++ {
		raw := args[i]
		a := strings.ToLower(raw)
		switch {
		case a == "-x" || a == "--request" || a == "--method":
			if i+1 < len(args) {
				m := strings.ToUpper(args[i+1])
				if m != "GET" && m != "HEAD" && m != "OPTIONS" {
					return true
				}
			} else {
				return true
			}
		case strings.HasPrefix(a, "-x") && len(a) > 2 && bin == "curl" && raw[1] == 'X':
			m := strings.ToUpper(raw[2:])
			if m != "GET" && m != "HEAD" && m != "OPTIONS" {
				return true
			}
		case strings.HasPrefix(a, "--request="):
			m := strings.ToUpper(strings.TrimPrefix(a, "--request="))
			if m != "GET" && m != "HEAD" && m != "OPTIONS" {
				return true
			}
		case strings.HasPrefix(a, "--method="):
			m := strings.ToUpper(strings.TrimPrefix(a, "--method="))
			if m != "GET" && m != "HEAD" && m != "OPTIONS" {
				return true
			}
		case a == "-d" || (strings.HasPrefix(a, "-d") && len(a) > 2 && !strings.HasPrefix(a, "--")),
			a == "--data" || strings.HasPrefix(a, "--data=") || strings.HasPrefix(a, "--data-"),
			a == "--json" || strings.HasPrefix(a, "--json="),
			raw == "-F" || (strings.HasPrefix(raw, "-F") && len(raw) > 2),
			a == "--form" || strings.HasPrefix(a, "--form=") || a == "--form-string" || strings.HasPrefix(a, "--form-string="),
			raw == "-T" || (strings.HasPrefix(raw, "-T") && len(raw) > 2),
			a == "--upload-file" || strings.HasPrefix(a, "--upload-file="),
			a == "--post-data" || strings.HasPrefix(a, "--post-data=") ||
				a == "--post-file" || strings.HasPrefix(a, "--post-file=") ||
				a == "--body-data" || strings.HasPrefix(a, "--body-data=") ||
				a == "--body-file" || strings.HasPrefix(a, "--body-file="):
			return true
		}
		if bin == "curl" {
			switch {
			case raw == "-o" || a == "--output":
				if i+1 >= len(args) || args[i+1] != "-" {
					return true
				}
			case strings.HasPrefix(a, "--output=") && a != "--output=-":
				return true
			case raw == "-O" || a == "--remote-name" || a == "--remote-name-all":
				return true
			case len(raw) > 1 && raw[0] == '-' && raw[1] != '-':
				// Walk bundled short flags (e.g. -sSX, -sSd, -sSF, -sSo, -sSO, -sST) stopping at other arg-taking flags.
				for j := 1; j < len(raw); j++ {
					ch := raw[j]
					switch ch {
					case 'd', 'F', 'O', 'T':
						return true
					case 'X':
						rest := raw[j+1:]
						if rest == "" && i+1 < len(args) {
							rest = args[i+1]
						}
						m := strings.ToUpper(rest)
						if m == "" || (m != "GET" && m != "HEAD" && m != "OPTIONS") {
							return true
						}
						j = len(raw)
					case 'o':
						rest := raw[j+1:]
						if rest == "-" || (rest == "" && i+1 < len(args) && args[i+1] == "-") {
							j = len(raw)
						} else {
							return true
						}
					case 'H', 'A', 'b', 'c', 'D', 'e', 'E', 'K', 'm', 'r', 'u', 'U', 'w', 'x', 'y', 'Y', 'z':
						// Rest of token is an attached argument to this non-mutating short flag.
						j = len(raw)
					}
				}
			}
		}
		if bin == "wget" {
			switch {
			case a == "--spider" || a == "-h" || a == "--help" || raw == "-V" || a == "--version":
				wgetSpiderOrInfo = true
			case raw == "-O" || a == "--output-document":
				if i+1 < len(args) && args[i+1] == "-" {
					wgetWritesStdout = true
					i++
				} else {
					return true
				}
			case a == "--output-document=-":
				wgetWritesStdout = true
			case strings.HasPrefix(a, "--output-document="):
				return true
			case len(raw) > 1 && raw[0] == '-' && raw[1] != '-':
				if oIdx := strings.IndexByte(raw[1:], 'O'); oIdx >= 0 {
					rest := raw[oIdx+2:]
					if rest == "-" {
						wgetWritesStdout = true
						continue
					}
					if rest == "" && i+1 < len(args) && args[i+1] == "-" {
						wgetWritesStdout = true
						i++
						continue
					}
					return true
				}
			}
		}
	}
	if bin == "wget" && !wgetWritesStdout && !wgetSpiderOrInfo {
		return true
	}
	return false
}

func hasSedInPlaceFlag(args []string) bool {
	for _, raw := range args {
		if raw == "--" {
			break
		}
		a := strings.ToLower(raw)
		if raw == "-i" || strings.HasPrefix(raw, "-i") || a == "--in-place" || strings.HasPrefix(a, "--in-place=") {
			return true
		}
		if len(raw) > 2 && raw[0] == '-' && raw[1] != '-' && !strings.HasPrefix(raw, "-e") && !strings.HasPrefix(raw, "-f") && strings.ContainsRune(raw[1:], 'i') {
			return true
		}
	}
	return false
}

func hasInlineExecFlag(bin string, args []string) bool {
	for _, raw := range args {
		if raw == "--" {
			break
		}
		a := strings.ToLower(raw)
		if a == "-c" || a == "-e" || a == "-lc" || a == "-enc" || a == "-encodedcommand" || a == "-command" || a == "--command" {
			return true
		}
		if (bin == "python" || bin == "python2" || bin == "python3") &&
			len(raw) > 1 && raw[0] == '-' && raw[1] != '-' &&
			!strings.HasPrefix(raw, "-W") && !strings.HasPrefix(raw, "-X") &&
			(strings.ContainsRune(raw[1:], 'm') || strings.ContainsRune(raw[1:], 'c')) {
			return true
		}
		if (bin == "sh" || bin == "bash" || bin == "dash" || bin == "zsh") &&
			len(a) > 1 && a[0] == '-' && a[1] != '-' && strings.ContainsRune(a[1:], 'c') {
			return true
		}
	}
	return false
}

func hasFindMutatingFlag(args []string) bool {
	for _, raw := range args {
		switch strings.ToLower(raw) {
		case "-delete", "-exec", "-execdir", "-ok", "-okdir":
			return true
		}
	}
	return false
}
