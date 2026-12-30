package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/aits/mcp/internal/guard"
	"github.com/aits/mcp/internal/protocol"
)

func (s *Server) preFlightOpsec(ctx context.Context, tool, container, command, agentID, approvalID string) (decisionID string, approvalConsumed string, err error) {
	if s.opsec == nil {
		return "", "", nil
	}
	normAgent := guard.NormalizeAgentID(agentID)
	taintIDs := s.taintIDsFor(ctx, normAgent)
	resp, err := s.opsec.Evaluate(ctx, guard.EvalRequest{
		Caller:     "aits-mcp",
		Container:  container,
		Command:    command,
		Tool:       tool,
		Mode:       "strict",
		AgentID:    normAgent,
		TaintIDs:   taintIDs,
		ApprovalID: approvalID,
	})
	if err != nil {
		msg := fmt.Sprintf("OPSEC DENY (fail-closed): oracle unreachable: %v", err)
		s.audit.Log(guard.AuditEvent{
			Tool:          tool,
			Container:     container,
			Command:       s.redactAuditCommand(command),
			Blocked:       true,
			BlockedReason: msg,
		})
		return "", "", fmt.Errorf("%s", structuredErrorString(map[string]any{
			"error":   "opsec_unreachable",
			"verdict": guard.VerdictDeny,
			"reason":  err.Error(),
			"message": msg,
		}, msg))
	}
	switch resp.Verdict {
	case guard.VerdictAllow:
		return resp.DecisionID, resp.ApprovalConsumed, nil
	case guard.VerdictAsk:
		msg := fmt.Sprintf("OPSEC ASK BLOCKED (AI/MCP): operator approval required [decision_id=%s] reason=%s", resp.DecisionID, resp.Reason)
		hint := fmt.Sprintf("Have operator run: aits-oracle approvals approve %s, then retry with approval_id=%s", resp.DecisionID, resp.DecisionID)
		s.audit.Log(guard.AuditEvent{
			Tool:          tool,
			Container:     container,
			Command:       s.redactAuditCommand(command),
			Blocked:       true,
			BlockedReason: msg,
		})
		errObj := map[string]any{
			"error":       "opsec_ask_blocked",
			"verdict":     guard.VerdictAsk,
			"decision_id": resp.DecisionID,
			"noise_score": resp.NoiseScore,
			"reason":      resp.Reason,
			"hint":        hint,
			"message":     msg,
		}
		if len(resp.MitreIDs) > 0 {
			errObj["mitre_ids"] = resp.MitreIDs
		}
		if len(resp.SaferAlternatives) > 0 {
			errObj["safer_alternatives"] = resp.SaferAlternatives
		}
		return "", "", fmt.Errorf("%s", structuredErrorString(errObj, msg))
	default:
		details := []string{
			fmt.Sprintf("decision_id=%s", resp.DecisionID),
			fmt.Sprintf("noise_score=%d", resp.NoiseScore),
		}
		if len(resp.MitreIDs) > 0 {
			details = append(details, "mitre_ids="+strings.Join(resp.MitreIDs, ","))
		}
		if len(resp.SaferAlternatives) > 0 {
			details = append(details, "safer_alternatives="+strings.Join(resp.SaferAlternatives, "; "))
		}
		msg := fmt.Sprintf("OPSEC DENY: %s [%s]", resp.Reason, strings.Join(details, " "))
		s.audit.Log(guard.AuditEvent{
			Tool:          tool,
			Container:     container,
			Command:       s.redactAuditCommand(command),
			Blocked:       true,
			BlockedReason: msg,
		})
		errObj := map[string]any{
			"error":       "opsec_deny",
			"verdict":     guard.VerdictDeny,
			"decision_id": resp.DecisionID,
			"noise_score": resp.NoiseScore,
			"reason":      resp.Reason,
			"message":     msg,
		}
		if len(resp.MitreIDs) > 0 {
			errObj["mitre_ids"] = resp.MitreIDs
		}
		if len(resp.SaferAlternatives) > 0 {
			errObj["safer_alternatives"] = resp.SaferAlternatives
		}
		return "", "", fmt.Errorf("%s", structuredErrorString(errObj, msg))
	}
}

type stringSlot struct {
	get func() string
	set func(string)
}

var untrustedMetadataKeys = map[string]bool{
	"container":    true,
	"job_id":       true,
	"path":         true,
	"raw_log_path": true,
	"state":        true,
	"status":       true,
	"exit_code":    true,
	"verdict":      true,
	"taint_id":     true,
}

func collectStringSlots(val any, out *[]stringSlot) {
	switch cur := val.(type) {
	case map[string]any:
		keys := make([]string, 0, len(cur))
		for k := range cur {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if untrustedMetadataKeys[k] {
				continue
			}
			kCopy := k
			if s, ok := cur[kCopy].(string); ok {
				if s != "" {
					*out = append(*out, stringSlot{
						get: func() string { v, _ := cur[kCopy].(string); return v },
						set: func(nv string) { cur[kCopy] = nv },
					})
				}
				continue
			}
			collectStringSlots(cur[kCopy], out)
		}
	case map[string]string:
		keys := make([]string, 0, len(cur))
		for k := range cur {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if untrustedMetadataKeys[k] || cur[k] == "" {
				continue
			}
			kCopy := k
			*out = append(*out, stringSlot{
				get: func() string { return cur[kCopy] },
				set: func(nv string) { cur[kCopy] = nv },
			})
		}
	case []any:
		for i := range cur {
			idx := i
			if s, ok := cur[idx].(string); ok {
				if s != "" {
					*out = append(*out, stringSlot{
						get: func() string { v, _ := cur[idx].(string); return v },
						set: func(nv string) { cur[idx] = nv },
					})
				}
				continue
			}
			collectStringSlots(cur[idx], out)
		}
	case []string:
		for i := range cur {
			if cur[i] == "" {
				continue
			}
			idx := i
			*out = append(*out, stringSlot{
				get: func() string { return cur[idx] },
				set: func(nv string) { cur[idx] = nv },
			})
		}
	}
}

func (s *Server) scrubAndScreenText(ctx context.Context, agentID, container, tool, text string) (cleaned string, blockedJSON string, err error) {
	normAgent := guard.NormalizeAgentID(agentID)
	cleaned = s.redactor.Redact(text)
	if s.opsec != nil {
		if cleaned != "" {
			scrubResp, sErr := s.opsec.Scrub(ctx, cleaned)
			if sErr != nil || scrubResp.Blocked {
				reason := scrubResp.Reason
				if sErr != nil {
					reason = sErr.Error()
				}
				msg := fmt.Sprintf("[AITS ORACLE BLOCKED] Output blocked by OPSEC scrubber (fail-closed): %s", reason)
				s.audit.Log(guard.AuditEvent{
					Tool:          tool,
					Container:     container,
					Blocked:       true,
					BlockedReason: msg,
				})
				errJSON := structuredErrorString(map[string]any{
					"error":   "opsec_scrub_blocked",
					"reason":  reason,
					"message": msg,
				}, msg)
				return "", errJSON, fmt.Errorf("%s", errJSON)
			}
			cleaned = scrubResp.Scrubbed
		}
		screenResp, scErr := s.opsec.Screen(ctx, "indirect_prompt_injection", cleaned)
		if scErr != nil {
			rec := s.recordTaint(ctx, normAgent, container, tool, cleaned, "quarantined")
			msg := fmt.Sprintf("[AITS ORACLE QUARANTINE] Indirect prompt injection screening failed (fail-closed) [taint_id=%s screen_status=quarantined]: %v", rec.TaintID, scErr)
			s.audit.Log(guard.AuditEvent{
				Tool:          tool,
				Container:     container,
				Blocked:       true,
				BlockedReason: msg,
			})
			errJSON := structuredErrorString(map[string]any{
				"error":         "opsec_quarantine",
				"taint_id":      rec.TaintID,
				"screen_status": "quarantined",
				"reason":        scErr.Error(),
				"message":       msg,
			}, msg)
			return "", errJSON, fmt.Errorf("%s", errJSON)
		}
		if screenResp.Blocked || screenResp.Verdict != guard.VerdictAllow {
			rec := s.recordTaint(ctx, normAgent, container, tool, cleaned, "quarantined")
			msg := fmt.Sprintf("[AITS ORACLE QUARANTINE] Indirect prompt injection detected in target output [decision_id=%s] reason=%s [taint_id=%s screen_status=quarantined]", screenResp.DecisionID, screenResp.Reason, rec.TaintID)
			s.audit.Log(guard.AuditEvent{
				Tool:          tool,
				Container:     container,
				Blocked:       true,
				BlockedReason: msg,
			})
			errObj := map[string]any{
				"error":         "opsec_quarantine",
				"taint_id":      rec.TaintID,
				"screen_status": "quarantined",
				"reason":        screenResp.Reason,
				"message":       msg,
			}
			if screenResp.DecisionID != "" {
				errObj["decision_id"] = screenResp.DecisionID
			}
			errJSON := structuredErrorString(errObj, msg)
			return "", errJSON, fmt.Errorf("%s", errJSON)
		}
	}
	s.recordTaint(ctx, normAgent, container, tool, cleaned, "clean")
	return cleaned, "", nil
}

func (s *Server) postUntrustedErrorResult(ctx context.Context, agentID, container, tool, rawErr string, auditEv guard.AuditEvent) (protocol.ToolCallResult, error) {
	cleaned, blockedJSON, err := s.scrubAndScreenText(ctx, agentID, container, tool, rawErr)
	if err != nil {
		return protocol.ErrorResult(blockedJSON), nil
	}
	auditEv.Error = cleaned
	s.audit.Log(auditEv)
	return protocol.ErrorResult(cleaned), nil
}

func joinSlots(slots []stringSlot, sep string) string {
	parts := make([]string, len(slots))
	for i, sl := range slots {
		parts[i] = sl.get()
	}
	return strings.Join(parts, sep)
}

func toUntrustedMap(v any) (map[string]any, error) {
	if m, ok := v.(map[string]any); ok && m != nil {
		return m, nil
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil || obj == nil {
		return nil, fmt.Errorf("encode untrusted result: %w", err)
	}
	return obj, nil
}

func (s *Server) postUntrustedJSONResult(ctx context.Context, agentID, container, tool string, v any) (protocol.ToolCallResult, error) {
	normAgent := guard.NormalizeAgentID(agentID)

	obj, err := toUntrustedMap(v)
	if err != nil {
		return protocol.ToolCallResult{}, err
	}

	var slots []stringSlot
	collectStringSlots(obj, &slots)
	for _, sl := range slots {
		sl.set(s.redactor.Redact(sl.get()))
	}

	if s.opsec != nil {
		// Scrub raw unescaped string fields so /v1/scrub never corrupts the outer JSON envelope.
		if len(slots) > 0 {
			sep := "\n===AITS_FIELD_SEP_" + shortRandHex() + shortRandHex() + "===\n"
			scrubResp, err := s.opsec.Scrub(ctx, joinSlots(slots, sep))
			if err != nil || scrubResp.Blocked {
				reason := scrubResp.Reason
				if err != nil {
					reason = err.Error()
				}
				msg := fmt.Sprintf("[AITS ORACLE BLOCKED] Output blocked by OPSEC scrubber (fail-closed): %s", reason)
				s.audit.Log(guard.AuditEvent{
					Tool:          tool,
					Container:     container,
					Blocked:       true,
					BlockedReason: msg,
				})
				return protocol.ErrorResult(structuredErrorString(map[string]any{
					"error":   "opsec_scrub_blocked",
					"reason":  reason,
					"message": msg,
				}, msg)), nil
			}
			parts := strings.Split(scrubResp.Scrubbed, sep)
			if len(parts) == len(slots) {
				for i, sl := range slots {
					sl.set(parts[i])
				}
			} else {
				for _, sl := range slots {
					resp, fErr := s.opsec.Scrub(ctx, sl.get())
					if fErr != nil || resp.Blocked {
						reason := resp.Reason
						if fErr != nil {
							reason = fErr.Error()
						}
						msg := fmt.Sprintf("[AITS ORACLE BLOCKED] Output blocked by OPSEC scrubber (fail-closed): %s", reason)
						s.audit.Log(guard.AuditEvent{
							Tool:          tool,
							Container:     container,
							Blocked:       true,
							BlockedReason: msg,
						})
						return protocol.ErrorResult(structuredErrorString(map[string]any{
							"error":   "opsec_scrub_blocked",
							"reason":  reason,
							"message": msg,
						}, msg)), nil
					}
					sl.set(resp.Scrubbed)
				}
			}
		}

		// Screen raw unescaped field text BEFORE JSON marshaling so <system>/<|im_start|>/newlines are intact.
		rawText := joinSlots(slots, "\n")
		screenResp, err := s.opsec.Screen(ctx, "indirect_prompt_injection", rawText)
		if err != nil {
			rec := s.recordTaint(ctx, normAgent, container, tool, rawText, "quarantined")
			msg := fmt.Sprintf("[AITS ORACLE QUARANTINE] Indirect prompt injection screening failed (fail-closed) [taint_id=%s screen_status=quarantined]: %v", rec.TaintID, err)
			s.audit.Log(guard.AuditEvent{
				Tool:          tool,
				Container:     container,
				Blocked:       true,
				BlockedReason: msg,
			})
			errObj := map[string]any{
				"error":         "opsec_quarantine",
				"taint_id":      rec.TaintID,
				"screen_status": "quarantined",
				"reason":        err.Error(),
				"message":       msg,
			}
			if off, ok := obj["next_offset"]; ok {
				errObj["next_offset"] = off
			}
			if off, ok := obj["stderr_offset"]; ok {
				errObj["stderr_offset"] = off
			}
			return protocol.ErrorResult(structuredErrorString(errObj, msg)), nil
		}
		if screenResp.Blocked || screenResp.Verdict != guard.VerdictAllow {
			rec := s.recordTaint(ctx, normAgent, container, tool, rawText, "quarantined")
			msg := fmt.Sprintf("[AITS ORACLE QUARANTINE] Indirect prompt injection detected in target output [decision_id=%s] reason=%s [taint_id=%s screen_status=quarantined]", screenResp.DecisionID, screenResp.Reason, rec.TaintID)
			s.audit.Log(guard.AuditEvent{
				Tool:          tool,
				Container:     container,
				Blocked:       true,
				BlockedReason: msg,
			})
			errObj := map[string]any{
				"error":         "opsec_quarantine",
				"taint_id":      rec.TaintID,
				"screen_status": "quarantined",
				"reason":        screenResp.Reason,
				"message":       msg,
			}
			if screenResp.DecisionID != "" {
				errObj["decision_id"] = screenResp.DecisionID
			}
			if off, ok := obj["next_offset"]; ok {
				errObj["next_offset"] = off
			}
			if off, ok := obj["stderr_offset"]; ok {
				errObj["stderr_offset"] = off
			}
			return protocol.ErrorResult(structuredErrorString(errObj, msg)), nil
		}
	}

	rawText := joinSlots(slots, "\n")
	rec := s.recordTaint(ctx, normAgent, container, tool, rawText, "clean")
	obj["taint_id"] = rec.TaintID
	obj["screen_status"] = rec.ScreenStatus
	text, err := marshalJSONNoEscape(obj)
	if err != nil {
		return protocol.ToolCallResult{}, err
	}
	return protocol.TextResult(text), nil
}
