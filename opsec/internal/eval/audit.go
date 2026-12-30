package eval

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// ComputeReceiptHash calculates the deterministic SHA-256 hash for a DecisionReceipt.
func ComputeReceiptHash(r DecisionReceipt, prevHash string) string {
	canonical := fmt.Sprintf("%s|%s|%s|%s|%s|%s|%d|%s|%s",
		r.DecisionID,
		r.Timestamp,
		r.RoEHash,
		r.ContextHash,
		r.Caller,
		r.Verdict,
		r.NoiseScore,
		strings.Join(r.MitreIDs, ","),
		prevHash,
	)
	if r.AgentID != "" {
		canonical += "|" + r.AgentID
	}
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:])
}

// RecordRuntimeAlert appends a signed, hash-chained audit receipt for an asynchronous
// container runtime telemetry anomaly so AITS Trace and AITS Bench correlate it automatically.
func (e *Evaluator) RecordRuntimeAlert(container string, score int, alerts []string, outOfScope []string) DecisionReceipt {
	now := time.Now().UTC()
	if e.Now != nil {
		now = e.Now().UTC()
	}
	roeHash := ""
	if e.RoE != nil {
		roeHash = e.RoE.RoEHash
	}
	verdict := VerdictAsk
	if len(outOfScope) > 0 || score >= 95 {
		verdict = VerdictDeny
	}
	summary := strings.Join(alerts, "; ")
	ctxHash := ComputeContextHash("runtime-telemetry:"+summary, container, "", roeHash, now)
	return e.recordReceipt(newDecisionID(), now, roeHash, ctxHash, "runtime-telemetry", verdict, score, nil, Request{
		Caller:    "runtime-telemetry",
		Container: container,
		Tool:      summary,
	})
}

func (e *Evaluator) recordReceipt(id string, now time.Time, roeHash, contextHash, caller string, verdict Verdict, noise int, mitre []string, req Request) DecisionReceipt {
	e.mu.Lock()
	defer e.mu.Unlock()

	r := DecisionReceipt{
		DecisionID:  id,
		Timestamp:   now.Format(time.RFC3339Nano),
		RoEHash:     roeHash,
		ContextHash: contextHash,
		Caller:      caller,
		AgentID:     req.AgentID,
		Verdict:     verdict,
		NoiseScore:  noise,
		MitreIDs:    mitre,
	}

	if strings.TrimSpace(e.AuditLogPath) == "" {
		r.ReceiptHash = ComputeReceiptHash(r, e.lastReceiptHash)
		e.lastReceiptHash = r.ReceiptHash
		e.receiptSeeded = true
		return r
	}

	e.appendAuditLogLocked(&r, req)
	return r
}

func (e *Evaluator) seedLastReceiptHashLocked() {
	f, err := os.Open(e.AuditLogPath)
	if err != nil {
		return
	}
	defer f.Close()
	if h := readLastReceiptHash(f); h != "" {
		e.lastReceiptHash = h
	}
}

// readLastReceiptHash tail-seeks in 64 KiB chunks from EOF so restarting aits-oracle
// never loads multi-megabyte NDJSON audit logs into RAM.
func readLastReceiptHash(f *os.File) string {
	info, err := f.Stat()
	if err != nil {
		return ""
	}
	size := info.Size()
	if size == 0 {
		return ""
	}

	const chunkSize int64 = 64 * 1024
	var tail []byte
	offset := size
	for offset > 0 {
		readSize := chunkSize
		if offset < readSize {
			readSize = offset
		}
		offset -= readSize
		chunk := make([]byte, readSize)
		if _, err := f.ReadAt(chunk, offset); err != nil && err != io.EOF {
			return ""
		}
		buf := append(chunk, tail...)
		tail = nil

		scanBuf := buf
		if offset > 0 {
			if idx := bytes.IndexByte(buf, '\n'); idx >= 0 {
				tail = buf[:idx]
				scanBuf = buf[idx+1:]
			} else {
				tail = buf
				continue
			}
		}

		for end := len(scanBuf); end > 0; {
			nl := bytes.LastIndexByte(scanBuf[:end], '\n')
			line := bytes.TrimSpace(scanBuf[nl+1 : end])
			if len(line) > 0 {
				var rec struct {
					ReceiptHash string `json:"receipt_hash"`
				}
				if json.Unmarshal(line, &rec) == nil && rec.ReceiptHash != "" {
					return rec.ReceiptHash
				}
			}
			if nl < 0 {
				break
			}
			end = nl
		}
	}
	return ""
}

func (e *Evaluator) appendAuditLogLocked(receipt *DecisionReceipt, req Request) {
	computeFallback := func() {
		if !e.receiptSeeded && e.lastReceiptHash == "" {
			e.seedLastReceiptHashLocked()
		}
		e.receiptSeeded = true
		receipt.ReceiptHash = ComputeReceiptHash(*receipt, e.lastReceiptHash)
		e.lastReceiptHash = receipt.ReceiptHash
	}

	dir := filepath.Dir(e.AuditLogPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		computeFallback()
		return
	}
	f, err := os.OpenFile(e.AuditLogPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		computeFallback()
		return
	}
	defer f.Close()

	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		computeFallback()
		return
	}
	defer func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) }()

	// Re-seed under the exclusive flock so concurrent processes never split the SHA-256 chain.
	prevHash := readLastReceiptHash(f)
	e.lastReceiptHash = prevHash
	e.receiptSeeded = true
	receipt.ReceiptHash = ComputeReceiptHash(*receipt, prevHash)

	entry := struct {
		DecisionReceipt
		Container string `json:"container,omitempty"`
		Tool      string `json:"tool,omitempty"`
	}{
		DecisionReceipt: *receipt,
		Container:       req.Container,
		Tool:            req.Tool,
	}
	line, err := json.Marshal(entry)
	if err != nil {
		return
	}
	line = append(line, '\n')
	if _, err := f.Seek(0, io.SeekEnd); err != nil {
		return
	}
	if _, err := f.Write(line); err != nil {
		return
	}
	e.lastReceiptHash = receipt.ReceiptHash
}
