package eval

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path"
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
// over normalized (command, container, roe_hash) so approvals stay bound for up to 5m.
func ComputeApprovalBindingHash(command, container, roeHash string) string {
	normCmd := strings.Join(strings.Fields(strings.TrimSpace(command)), " ")
	canonical := fmt.Sprintf("%s|%s|%s", normCmd, strings.TrimSpace(container), strings.TrimSpace(roeHash))
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:])
}

// ApprovalQueue is a thread-safe in-memory approval store bounded to 256 records.
// shortcut: in-memory approval queue with 5m TTL clears on daemon restart (fail-closed); upgrade to 0600 disk persistence if multi-hour async approvals are needed.
type ApprovalQueue struct {
	Now     func() time.Time
	mu      sync.Mutex
	records []ApprovalRecord
}

// NewApprovalQueue constructs an ApprovalQueue with optional clock injection.
func NewApprovalQueue(now func() time.Time) *ApprovalQueue {
	if now == nil {
		now = time.Now
	}
	return &ApprovalQueue{Now: now}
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
		if q.records[i].Status == ApprovalPending && isRecordExpired(q.records[i], now) {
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
			return
		}
	}
	q.records = append(q.records, rec)
	for len(q.records) > maxApprovalRecords {
		dropIdx := 0
		for i, r := range q.records {
			if r.Status != ApprovalPending {
				dropIdx = i
				break
			}
		}
		q.records = append(q.records[:dropIdx], q.records[dropIdx+1:]...)
	}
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
			r.Status = ApprovalExpired
			return ApprovalRecord{}, fmt.Errorf("approval %s is expired", decisionID)
		}
		if r.Status == ApprovalConsumed {
			return ApprovalRecord{}, fmt.Errorf("approval %s was already consumed", decisionID)
		}
		if r.Status != ApprovalPending {
			return ApprovalRecord{}, fmt.Errorf("approval %s is already %s", decisionID, r.Status)
		}
		if act == "approve" {
			r.Status = ApprovalApproved
		} else {
			r.Status = ApprovalDenied
		}
		r.OperatorReason = strings.TrimSpace(operatorReason)
		r.DecidedAt = now.Format(time.RFC3339Nano)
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
			return ApprovalRecord{}, false
		}
		r.Status = ApprovalConsumed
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
	"nc": true, "ncat": true, "socat": true,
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
	if hasUnquotedRedirection(command) {
		return true
	}
	for _, seg := range splitShellSegments(command) {
		if len(seg.tokens) == 0 {
			continue
		}
		idx := 0
		for idx < len(seg.tokens) && isEnvAssignment(seg.tokens[idx]) {
			idx++
		}
		if idx >= len(seg.tokens) {
			continue
		}
		bin := strings.ToLower(path.Base(seg.tokens[idx]))
		args := seg.tokens[idx+1:]
		if seg.piped && (bin == "sh" || bin == "bash" || bin == "dash" || bin == "zsh" || bin == "pwsh") {
			return true
		}
		if mutatingCommands[bin] {
			return true
		}
		if (bin == "curl" || bin == "wget") && hasUploadExecFlag(args) {
			return true
		}
		if inlineExecBins[bin] && hasInlineExecFlag(bin, args) {
			return true
		}
		if bin == "find" && hasFindMutatingFlag(args) {
			return true
		}
	}
	return false
}

type shellSegment struct {
	tokens []string
	piped  bool
}

func hasUnquotedRedirection(s string) bool {
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote == 0 && c == '\\' && i+1 < len(s) {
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
	flushTok := func() {
		if buf.Len() > 0 {
			cur = append(cur, buf.String())
			buf.Reset()
		}
	}
	flushSeg := func(nextPiped bool) {
		flushTok()
		if len(cur) > 0 {
			segs = append(segs, shellSegment{tokens: cur, piped: pipedNext})
			cur = nil
		}
		pipedNext = nextPiped
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote == 0 && c == '\\' && i+1 < len(s) {
			buf.WriteByte(s[i+1])
			i++
			continue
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

func hasUploadExecFlag(args []string) bool {
	for i := 0; i < len(args); i++ {
		a := strings.ToLower(args[i])
		switch {
		case a == "-x" || a == "--request" || a == "--method":
			if i+1 < len(args) {
				m := strings.ToUpper(args[i+1])
				if m == "POST" || m == "PUT" || m == "DELETE" {
					return true
				}
			}
		case strings.HasPrefix(a, "-x") && (a == "-xpost" || a == "-xput" || a == "-xdelete"):
			return true
		case a == "--request=post" || a == "--request=put" || a == "--request=delete" ||
			a == "--method=post" || a == "--method=put" || a == "--method=delete":
			return true
		case a == "-d" || strings.HasPrefix(a, "-d") && len(a) > 2 && !strings.HasPrefix(a, "--"),
			a == "--data" || strings.HasPrefix(a, "--data=") || strings.HasPrefix(a, "--data-"),
			a == "-f" || a == "--form" || strings.HasPrefix(a, "--form="),
			a == "--upload-file" || strings.HasPrefix(a, "--upload-file="),
			a == "-t" || a == "--post-data" || strings.HasPrefix(a, "--post-data=") ||
			a == "--post-file" || strings.HasPrefix(a, "--post-file="):
			return true
		}
	}
	return false
}

func hasInlineExecFlag(bin string, args []string) bool {
	for _, raw := range args {
		a := strings.ToLower(raw)
		if a == "-c" || a == "-e" || a == "-lc" || a == "-enc" || a == "-encodedcommand" || a == "-command" || a == "--command" {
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
