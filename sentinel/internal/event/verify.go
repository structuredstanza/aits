package event

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
)

// VerifyChainOptions configures optional verification behavior.
type VerifyChainOptions struct {
	AllowUnchained bool
}

// VerifyResult summarizes the integrity check of an NDJSON audit log.
type VerifyResult struct {
	TotalEvents int      `json:"total_events"`
	HashChained int      `json:"hash_chained"`
	Valid       bool     `json:"valid"`
	Errors      []string `json:"errors,omitempty"`
}

// VerifyChain validates that every non-empty line in logPath parses strictly as
// an Event, has a unique non-empty event_id, and maintains an unbroken SHA-256
// hash chain (rejecting hash-stripped or unchained-prefix logs).
func VerifyChain(logPath string) (*VerifyResult, error) {
	return VerifyChainWithOptions(logPath, VerifyChainOptions{})
}

// ChainState tracks incremental NDJSON hash-chain verification state across lines.
type ChainState struct {
	Valid       bool
	TotalEvents int
	HashChained int
	PrevHash    string
	SeenChained bool
	SeenIDs     map[string]int
	Errors      []string
	LineNum     int
}

// NewChainState constructs a fresh ChainState ready for incremental verification.
func NewChainState() *ChainState {
	return &ChainState{
		Valid:   true,
		SeenIDs: make(map[string]int),
	}
}

// FeedLine validates a single NDJSON line (trimmed or untrimmed) and updates cs.
func (cs *ChainState) FeedLine(rawLine []byte) {
	if cs.SeenIDs == nil {
		cs.SeenIDs = make(map[string]int)
	}
	cs.LineNum++
	line := bytes.TrimSpace(rawLine)
	if len(line) == 0 {
		return
	}

	if err := checkNoDuplicateJSONKeys(line); err != nil {
		cs.Valid = false
		cs.Errors = append(cs.Errors, fmt.Sprintf("line %d: %v", cs.LineNum, err))
		return
	}

	var ev Event
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&ev); err != nil {
		cs.Valid = false
		cs.Errors = append(cs.Errors, fmt.Sprintf("line %d: invalid JSON: %v", cs.LineNum, err))
		return
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		cs.Valid = false
		cs.Errors = append(cs.Errors, fmt.Sprintf("line %d: trailing JSON data", cs.LineNum))
		return
	}

	cs.TotalEvents++

	if ev.EventID == "" {
		cs.Valid = false
		cs.Errors = append(cs.Errors, fmt.Sprintf("line %d: missing event_id", cs.LineNum))
	} else if firstLine, dup := cs.SeenIDs[ev.EventID]; dup {
		cs.Valid = false
		cs.Errors = append(cs.Errors, fmt.Sprintf("line %d: duplicate event_id %q (first seen on line %d)", cs.LineNum, ev.EventID, firstLine))
	} else {
		cs.SeenIDs[ev.EventID] = cs.LineNum
	}

	if ev.EventHash != "" {
		cs.HashChained++
		if !cs.SeenChained && cs.TotalEvents > 1 {
			cs.Valid = false
			cs.Errors = append(cs.Errors, fmt.Sprintf("line %d: unchained prefix precedes hash-chained event", cs.LineNum))
		} else if ev.PrevEventHash != cs.PrevHash {
			cs.Valid = false
			cs.Errors = append(cs.Errors, fmt.Sprintf("line %d: hash chain break (prev_event_hash=%q, expected=%q)", cs.LineNum, ev.PrevEventHash, cs.PrevHash))
		}

		expected, err := ComputeHash(&ev)
		if err != nil {
			cs.Valid = false
			cs.Errors = append(cs.Errors, fmt.Sprintf("line %d: compute hash failed: %v", cs.LineNum, err))
		} else if ev.EventHash != expected {
			cs.Valid = false
			cs.Errors = append(cs.Errors, fmt.Sprintf("line %d: tampered event_hash (got=%q, expected=%q)", cs.LineNum, ev.EventHash, expected))
		}

		cs.SeenChained = true
		cs.PrevHash = ev.EventHash
	} else {
		if cs.SeenChained {
			cs.Valid = false
			cs.Errors = append(cs.Errors, fmt.Sprintf("line %d: missing event_hash in hash-chained log", cs.LineNum))
		} else if ev.PrevEventHash != "" {
			cs.Valid = false
			cs.Errors = append(cs.Errors, fmt.Sprintf("line %d: prev_event_hash set without event_hash", cs.LineNum))
		}
		cs.PrevHash = ""
	}
}

// Result returns a VerifyResult snapshot from the current ChainState.
func (cs *ChainState) Result(opts VerifyChainOptions) *VerifyResult {
	res := &VerifyResult{
		TotalEvents: cs.TotalEvents,
		HashChained: cs.HashChained,
		Valid:       cs.Valid,
		Errors:      append([]string(nil), cs.Errors...),
	}
	if !opts.AllowUnchained && res.TotalEvents > 0 && res.HashChained == 0 {
		res.Valid = false
		res.Errors = append(res.Errors, fmt.Sprintf("log contains %d unchained event(s) and no hash chain", res.TotalEvents))
	}
	return res
}

// VerifyChainWithOptions validates logPath with configurable unchained handling.
func VerifyChainWithOptions(logPath string, opts VerifyChainOptions) (*VerifyResult, error) {
	f, err := os.Open(logPath)
	if err != nil {
		return nil, fmt.Errorf("open log file: %w", err)
	}
	defer f.Close()

	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_SH); err != nil {
		return nil, fmt.Errorf("flock log file: %w", err)
	}
	defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)

	cs := NewChainState()
	reader := bufio.NewReaderSize(f, 64*1024)

	for {
		rawLine, readErr := reader.ReadBytes('\n')
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return nil, fmt.Errorf("read log file: %w", readErr)
		}
		if len(rawLine) == 0 && errors.Is(readErr, io.EOF) {
			break
		}
		cs.FeedLine(rawLine)
		if errors.Is(readErr, io.EOF) {
			break
		}
	}

	return cs.Result(opts), nil
}

func checkNoDuplicateJSONKeys(line []byte) error {
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.UseNumber()
	if err := checkJSONValue(dec); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return fmt.Errorf("unexpected trailing JSON data")
	}
	return nil
}

func checkJSONValue(dec *json.Decoder) error {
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
			normKey := strings.ToLower(key)
			if _, dup := seen[normKey]; dup {
				return fmt.Errorf("duplicate JSON key %q", key)
			}
			seen[normKey] = struct{}{}
			if err := checkJSONValue(dec); err != nil {
				return err
			}
		}
		if end, err := dec.Token(); err != nil || end != json.Delim('}') {
			return fmt.Errorf("expected '}'")
		}
	case '[':
		for dec.More() {
			if err := checkJSONValue(dec); err != nil {
				return err
			}
		}
		if end, err := dec.Token(); err != nil || end != json.Delim(']') {
			return fmt.Errorf("expected ']'")
		}
	}
	return nil
}
