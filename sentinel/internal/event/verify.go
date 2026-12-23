package event

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

// VerifyResult summarizes the integrity check of an NDJSON audit log.
type VerifyResult struct {
	TotalEvents int      `json:"total_events"`
	HashChained int      `json:"hash_chained"`
	Valid       bool     `json:"valid"`
	Errors      []string `json:"errors,omitempty"`
}

// VerifyChain validates that every non-empty line in logPath parses cleanly as
// an Event, has a unique non-empty event_id, and maintains an unbroken SHA-256
// hash chain when hash-chaining is present.
func VerifyChain(logPath string) (*VerifyResult, error) {
	f, err := os.Open(logPath)
	if err != nil {
		return nil, fmt.Errorf("open log file: %w", err)
	}
	defer f.Close()

	res := &VerifyResult{Valid: true}
	seenIDs := make(map[string]int)
	var prevHash string
	var seenChained bool

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)

	lineNum := 0
	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}

		var ev Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			res.Valid = false
			res.Errors = append(res.Errors, fmt.Sprintf("line %d: invalid JSON: %v", lineNum, err))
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
				// Earlier events were unchained; if prev_event_hash is non-empty, chain is broken.
				if ev.PrevEventHash != "" {
					res.Valid = false
					res.Errors = append(res.Errors, fmt.Sprintf("line %d: prev_event_hash %q does not match prior unchained event", lineNum, ev.PrevEventHash))
				}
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
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan log file: %w", err)
	}

	return res, nil
}
