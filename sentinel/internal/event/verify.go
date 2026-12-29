package event

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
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

	res := &VerifyResult{Valid: true}
	seenIDs := make(map[string]int)
	var prevHash string
	var seenChained bool

	reader := bufio.NewReaderSize(f, 64*1024)

	lineNum := 0
	for {
		rawLine, readErr := reader.ReadBytes('\n')
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return nil, fmt.Errorf("read log file: %w", readErr)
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

		if err := checkNoDuplicateJSONKeys(line); err != nil {
			res.Valid = false
			res.Errors = append(res.Errors, fmt.Sprintf("line %d: %v", lineNum, err))
			if errors.Is(readErr, io.EOF) {
				break
			}
			continue
		}

		var ev Event
		dec := json.NewDecoder(bytes.NewReader(line))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&ev); err != nil {
			res.Valid = false
			res.Errors = append(res.Errors, fmt.Sprintf("line %d: invalid JSON: %v", lineNum, err))
			if errors.Is(readErr, io.EOF) {
				break
			}
			continue
		}
		if _, err := dec.Token(); !errors.Is(err, io.EOF) {
			res.Valid = false
			res.Errors = append(res.Errors, fmt.Sprintf("line %d: trailing JSON data", lineNum))
			if errors.Is(readErr, io.EOF) {
				break
			}
			continue
		}

		res.TotalEvents++

		if ev.EventID == "" {
			res.Valid = false
			res.Errors = append(res.Errors, fmt.Sprintf("line %d: missing event_id", lineNum))
		} else if firstLine, dup := seenIDs[ev.EventID]; dup {
			res.Valid = false
			res.Errors = append(res.Errors, fmt.Sprintf("line %d: duplicate event_id %q (first seen on line %d)", lineNum, ev.EventID, firstLine))
		} else {
			seenIDs[ev.EventID] = lineNum
		}

		if ev.EventHash != "" {
			res.HashChained++
			if !seenChained && res.TotalEvents > 1 {
				res.Valid = false
				res.Errors = append(res.Errors, fmt.Sprintf("line %d: unchained prefix precedes hash-chained event", lineNum))
			} else if ev.PrevEventHash != prevHash {
				res.Valid = false
				res.Errors = append(res.Errors, fmt.Sprintf("line %d: hash chain break (prev_event_hash=%q, expected=%q)", lineNum, ev.PrevEventHash, prevHash))
			}

			expected, err := ComputeHash(&ev)
			if err != nil {
				res.Valid = false
				res.Errors = append(res.Errors, fmt.Sprintf("line %d: compute hash failed: %v", lineNum, err))
			} else if ev.EventHash != expected {
				res.Valid = false
				res.Errors = append(res.Errors, fmt.Sprintf("line %d: tampered event_hash (got=%q, expected=%q)", lineNum, ev.EventHash, expected))
			}

			seenChained = true
			prevHash = ev.EventHash
		} else {
			if seenChained {
				res.Valid = false
				res.Errors = append(res.Errors, fmt.Sprintf("line %d: missing event_hash in hash-chained log", lineNum))
			} else if ev.PrevEventHash != "" {
				res.Valid = false
				res.Errors = append(res.Errors, fmt.Sprintf("line %d: prev_event_hash set without event_hash", lineNum))
			}
			prevHash = ""
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
	}

	if !opts.AllowUnchained && res.TotalEvents > 0 && res.HashChained == 0 {
		res.Valid = false
		res.Errors = append(res.Errors, fmt.Sprintf("log contains %d unchained event(s) and no hash chain", res.TotalEvents))
	}

	return res, nil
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
			if _, dup := seen[key]; dup {
				return fmt.Errorf("duplicate JSON key %q", key)
			}
			seen[key] = struct{}{}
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
