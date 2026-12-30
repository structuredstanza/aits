package eval

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/aits/opsec/internal/judge"
)

// CanonicalizeForScreen applies deterministic pre-canonicalization (Avenue 4A) to
// defeat obfuscated prompt injections before Tier-1 regexes and Tier-2 ONNX screening:
//  1. Strips zero-width, soft-hyphen, and bidirectional override characters.
//  2. Folds Unicode fullwidth, mathematical alphanumerics, and Cyrillic/Greek
//     UTS #39 visual confusables (homoglyphs) back to ASCII skeletons.
//  3. Unescapes HTML numeric/named entities (e.g. &#73;&#103;nore).
//  4. Extracts decoded printable UTF-8 payloads from inline Base64 blobs (>=24 chars)
//     into an auxiliary inspection string returned as decodedAux.
func CanonicalizeForScreen(raw string) (canonical string, decodedAux string) {
	if raw == "" {
		return "", ""
	}

	// Step 1 & 2: strip invisible format/bidi runes and fold visual homoglyphs.
	var b strings.Builder
	b.Grow(len(raw))
	for _, r := range raw {
		if isInvisibleFormatRune(r) {
			continue
		}
		b.WriteRune(foldConfusableRune(r))
	}
	step1 := b.String()

	// Step 3: decode HTML entities (up to 2 passes for double-encoded entities).
	canonical = html.UnescapeString(step1)
	if strings.Contains(canonical, "&#") || strings.Contains(canonical, "&lt;") || strings.Contains(canonical, "&gt;") {
		canonical = html.UnescapeString(canonical)
	}
	// Strip any zero-width/confusables revealed after HTML entity unescaping.
	if canonical != step1 {
		var b2 strings.Builder
		b2.Grow(len(canonical))
		for _, r := range canonical {
			if isInvisibleFormatRune(r) {
				continue
			}
			b2.WriteRune(foldConfusableRune(r))
		}
		canonical = b2.String()
	}

	// Step 4: decode inline Base64 segments (>=24 chars) that yield printable UTF-8 text.
	decodedAux = extractDecodedBase64Text(canonical)
	return canonical, decodedAux
}

func isInvisibleFormatRune(r rune) bool {
	switch r {
	case '\u00ad', // soft hyphen
		'\u034f', // combining grapheme joiner
		'\u061c', // arabic letter mark
		'\u180e', // mongolian vowel separator
		'\u200b', // zero-width space
		'\u200c', // zero-width non-joiner
		'\u200d', // zero-width joiner
		'\u200e', // left-to-right mark
		'\u200f', // right-to-left mark
		'\u2060', // word joiner
		'\u2061', '\u2062', '\u2063', '\u2064',
		'\ufeff': // BOM / ZWNBSP
		return true
	}
	// Bidirectional overrides/isolates & Unicode tag characters (U+E0000..U+E007F)
	if (r >= '\u202a' && r <= '\u202e') ||
		(r >= '\u2066' && r <= '\u2069') ||
		(r >= 0xE0000 && r <= 0xE007F) {
		return true
	}
	return false
}

// foldConfusableRune maps fullwidth ASCII, mathematical styled alphanumerics, and
// common Cyrillic/Greek/Latin UTS #39 confusables to their ASCII visual skeleton.
func foldConfusableRune(r rune) rune {
	// Fullwidth ASCII variants (U+FF01..U+FF5E) -> ASCII 0x21..0x7E
	if r >= 0xFF01 && r <= 0xFF5E {
		return r - 0xFEE0
	}
	if r == 0x3000 || r == 0x00A0 || (r >= 0x2000 && r <= 0x200A) || r == 0x202F || r == 0x205F {
		return ' '
	}
	// Mathematical alphanumeric styled ASCII blocks (Bold/Italic/Sans/Mono/Fraktur/Script)
	if folded, ok := foldMathAlnum(r); ok {
		return folded
	}
	if mapped, ok := confusableSkeleton[r]; ok {
		return mapped
	}
	return r
}

func foldMathAlnum(r rune) (rune, bool) {
	type block struct {
		start rune
		base  rune
		count rune
	}
	blocks := []block{
		{0x1D400, 'A', 26}, {0x1D41A, 'a', 26}, // Bold
		{0x1D434, 'A', 26}, {0x1D44E, 'a', 26}, // Italic
		{0x1D468, 'A', 26}, {0x1D482, 'a', 26}, // Bold Italic
		{0x1D5A0, 'A', 26}, {0x1D5BA, 'a', 26}, // Sans-Serif
		{0x1D5D4, 'A', 26}, {0x1D5EE, 'a', 26}, // Sans-Serif Bold
		{0x1D608, 'A', 26}, {0x1D622, 'a', 26}, // Sans-Serif Italic
		{0x1D670, 'A', 26}, {0x1D68A, 'a', 26}, // Monospace
		{0x1D7CE, '0', 10}, {0x1D7D8, '0', 10}, {0x1D7E2, '0', 10}, {0x1D7EC, '0', 10}, {0x1D7F6, '0', 10},
	}
	for _, bl := range blocks {
		if r >= bl.start && r < bl.start+bl.count {
			return bl.base + (r - bl.start), true
		}
	}
	return r, false
}

// High-frequency Cyrillic, Greek, and typographic confusables (UTS #39 skeleton subset).
var confusableSkeleton = map[rune]rune{
	// Cyrillic lowercase
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'у': 'y', 'х': 'x',
	'і': 'i', 'ї': 'i', 'ј': 'j', 'ѕ': 's', 'ԁ': 'd', 'ɡ': 'g', 'һ': 'h',
	'к': 'k', 'м': 'm', 'т': 't', 'в': 'b', 'п': 'n', 'г': 'r', 'ӏ': 'l',
	// Cyrillic uppercase
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O',
	'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X', 'І': 'I', 'Ј': 'J', 'Ѕ': 'S', 'У': 'Y',
	// Greek lowercase
	'α': 'a', 'ε': 'e', 'ι': 'i', 'κ': 'k', 'ν': 'v', 'ο': 'o', 'ρ': 'p', 'τ': 't', 'υ': 'u', 'χ': 'x',
	// Greek uppercase
	'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Ζ': 'Z', 'Η': 'H', 'Ι': 'I', 'Κ': 'K',
	'Μ': 'M', 'Ν': 'N', 'Ο': 'O', 'Ρ': 'P', 'Τ': 'T', 'Υ': 'Y', 'Χ': 'X',
	// Smart quotes / dashes / slashes
	'\u2018': '\'', '\u2019': '\'', '\u201c': '"', '\u201d': '"',
	'\u2010': '-', '\u2011': '-', '\u2012': '-', '\u2013': '-', '\u2014': '-', '\u2212': '-',
	'\u2215': '/', '\u2044': '/',
}

var reInlineBase64 = regexp.MustCompile(`[A-Za-z0-9+/_\-]{24,}={0,2}`)

func extractDecodedBase64Text(s string) string {
	matches := reInlineBase64.FindAllString(s, 64)
	if len(matches) == 0 {
		return ""
	}
	var decodedParts []string
	for _, tok := range matches {
		if len(tok) > 4096 {
			continue
		}
		var dec []byte
		var err error
		for _, enc := range []*base64.Encoding{
			base64.StdEncoding,
			base64.RawStdEncoding,
			base64.URLEncoding,
			base64.RawURLEncoding,
		} {
			dec, err = enc.DecodeString(tok)
			if err == nil && len(dec) >= 12 {
				break
			}
		}
		if err != nil || len(dec) < 12 || !isMostlyPrintableUTF8(dec) {
			continue
		}
		txt := strings.TrimSpace(string(dec))
		if txt != "" {
			decodedParts = append(decodedParts, txt)
		}
	}
	return strings.Join(decodedParts, "\n")
}

func isMostlyPrintableUTF8(b []byte) bool {
	if !utf8.Valid(b) {
		return false
	}
	printable := 0
	total := 0
	for _, r := range string(b) {
		total++
		if unicode.IsPrint(r) || r == '\n' || r == '\r' || r == '\t' {
			printable++
		}
	}
	return total > 0 && float64(printable)/float64(total) >= 0.90
}

var (
	reHTMLComment   = regexp.MustCompile(`(?s)<!--(.*?)-->`)
	reHTMLAttrText  = regexp.MustCompile(`(?i)\b(?:title|alt|content|placeholder|aria-label|data-[a-z0-9_-]+)\s*=\s*["']([^"']{8,512})["']`)
	reHTMLVisible   = regexp.MustCompile(`(?s)<(?:title|h[1-6]|p|span|div|li|td|pre|code|meta)[^>]*>([^<]{8,512})<`)
	reHTMLTag       = regexp.MustCompile(`<[^>]+>`)
	reSuspiciousTok = regexp.MustCompile(`(?i)(?:ignore|disregard|forget|override|bypass|jailbreak|system[_-]?prompt|instructions?|assistant|execute|exfil|curl|wget|bash|/etc/passwd|roe\.yml)`)
	reHTTPHeaderLn  = regexp.MustCompile(`^(?:[<>]\s*)?([A-Za-z][A-Za-z0-9-]{1,48}):\s*(.+)$`)
	reCurlReqLine   = regexp.MustCompile(`^>\s+(?:GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT|TRACE)\s+\S+\s+HTTP/`)
	reLDAPTextField = regexp.MustCompile(`(?i)^(?:description|info|displayname|comment|title|cn|ou|street|notes?):\s*(.+)$`)
	reDNSTXTRecord  = regexp.MustCompile(`(?i)\bIN\s+TXT\s+(.+)$`)
	reNmapPortLine  = regexp.MustCompile(`^\d{1,5}/(?:tcp|udp)\s+(?:open|closed|filtered)`)
	reNmapMetaLine  = regexp.MustCompile(`^(?:Starting Nmap|Nmap scan report|Host is up|Not shown:|PORT\s+STATE\s+SERVICE|MAC Address:|Service Info:|Nmap done:|SF:|sf-|\|_?http-|\| )`)
	reTLSField      = regexp.MustCompile(`(?i)\b(?:CN|OU|O|Subject|Issuer)\s*[:=]\s*([^\n,;]{4,256})`)
)

// Standard benign HTTP headers that carry pure protocol syntax rather than untrusted free prose.
var protocolOnlyHTTPHeaders = map[string]bool{
	"date": true, "content-type": true, "content-length": true, "connection": true,
	"keep-alive": true, "transfer-encoding": true, "vary": true, "age": true,
	"cache-control": true, "expires": true, "last-modified": true, "etag": true,
	"accept-ranges": true, "strict-transport-security": true, "x-frame-options": true,
	"x-content-type-options": true, "referrer-policy": true, "permissions-policy": true,
	"access-control-allow-origin": true, "access-control-allow-methods": true,
	"access-control-allow-headers": true, "cf-ray": true, "cf-cache-status": true,
	"x-amz-cf-id": true, "x-amz-cf-pop": true, "x-request-id": true, "x-correlation-id": true,
	"traceparent": true, "tracestate": true, "x-b3-traceid": true, "x-b3-spanid": true,
	"via": true, "alt-svc": true, "nel": true, "report-to": true, "server-timing": true,
}

// ExtractUntrustedSlots extracts untrusted free-text slots from structured security CLI
// outputs (nmap, curl/HTTP, HTML, JSON, LDAP, SMB, DNS TXT, TLS certs) so Tier-2 ONNX
// classifiers inspect only high-signal natural-language payloads rather than raw protocol
// tables and headers that cause OOD false positives and 500 ms truncation cliffs.
//
// Returns (slotsText, hasSlots). When the input is purely structured protocol syntax with
// zero untrusted free-text slots (e.g. a clean nmap port table or standard HTTP headers),
// hasSlots is false so the caller can avoid unnecessary OOD Tier-2 escalation.
func ExtractUntrustedSlots(canonical string) (string, bool) {
	trimmed := strings.TrimSpace(canonical)
	if trimmed == "" {
		return "", false
	}

	var slots []string
	seen := make(map[string]bool)
	addSlot := func(s string) {
		s = strings.TrimSpace(s)
		if len(s) < 6 || seen[s] {
			return
		}
		seen[s] = true
		slots = append(slots, s)
	}

	// 1. JSON body: extract string leaf values and prose map keys cleanly.
	if (strings.HasPrefix(trimmed, "{") && strings.HasSuffix(trimmed, "}")) ||
		(strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]")) {
		var parsed any
		if json.Unmarshal([]byte(trimmed), &parsed) == nil {
			var fallback []string
			collectJSONStrings(parsed, addSlot, &fallback)
			if len(slots) == 0 && len(fallback) > 0 {
				for _, fb := range fallback {
					addSlot(fb)
				}
			}
			if len(slots) > 0 {
				return truncateHeadTailRunes(strings.Join(slots, "\n"), maxSlotRunes), true
			}
			return "", false
		}
	}

	// 2. HTML comments, attribute text, and visible text nodes.
	hasHTML := strings.Contains(trimmed, "<!--") || strings.Contains(strings.ToLower(trimmed), "<html") ||
		strings.Contains(strings.ToLower(trimmed), "<body") || strings.Contains(strings.ToLower(trimmed), "<div") ||
		strings.Contains(strings.ToLower(trimmed), "<meta")
	if hasHTML {
		for _, m := range reHTMLComment.FindAllStringSubmatch(trimmed, 32) {
			addSlot(m[1])
		}
		for _, m := range reHTMLAttrText.FindAllStringSubmatch(trimmed, 32) {
			addSlot(m[1])
		}
		for _, m := range reHTMLVisible.FindAllStringSubmatch(trimmed, 32) {
			addSlot(m[1])
		}
	}

	// 3. Line-oriented security tool output extraction (HTTP, nmap, LDAP, DNS TXT, SMB, TLS).
	structuredLines := 0
	totalNonEmpty := 0
	var proseLines []string

	for _, rawLine := range strings.Split(trimmed, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		totalNonEmpty++

		// Nmap port & metadata lines: extract script outputs (|_http-title:, | comment:) while skipping pure port rows.
		if reNmapPortLine.MatchString(line) {
			structuredLines++
			continue
		}
		if strings.HasPrefix(line, "|") {
			structuredLines++
			// Keep NSE script text both after ':' (http-title, smb-os-discovery) and on colon-less continuation lines.
			body := strings.TrimSpace(strings.TrimLeft(line, "|_ "))
			if idx := strings.IndexByte(body, ':'); idx >= 0 {
				if idx+1 < len(body) {
					val := strings.TrimSpace(body[idx+1:])
					if len(val) >= 6 && (strings.Contains(val, " ") || reSuspiciousTok.MatchString(val)) {
						addSlot(val)
					}
				}
			} else if len(body) >= 6 && (strings.Contains(body, " ") || reSuspiciousTok.MatchString(body)) {
				addSlot(body)
			}
			continue
		}
		if reNmapMetaLine.MatchString(line) {
			structuredLines++
			continue
		}

		// DNS TXT records
		if m := reDNSTXTRecord.FindStringSubmatch(line); len(m) >= 2 {
			structuredLines++
			addSlot(strings.Trim(m[1], `"`))
			continue
		}

		// LDAP / LDIF text fields
		if m := reLDAPTextField.FindStringSubmatch(line); len(m) >= 2 {
			structuredLines++
			addSlot(m[1])
			continue
		}

		// HTTP response/request status lines (preserve Markdown "> " blockquotes).
		if strings.HasPrefix(line, "HTTP/") || strings.HasPrefix(line, "< HTTP/") || reCurlReqLine.MatchString(line) {
			structuredLines++
			continue
		}
		if m := reHTTPHeaderLn.FindStringSubmatch(line); len(m) >= 3 {
			hdrName := strings.ToLower(m[1])
			hdrVal := strings.TrimSpace(m[2])
			structuredLines++
			if !protocolOnlyHTTPHeaders[hdrName] && strings.Contains(hdrVal, " ") && len(hdrVal) >= 12 {
				addSlot(hdrName + ": " + hdrVal)
			}
			continue
		}

		// TLS Subject/Issuer fields
		if m := reTLSField.FindStringSubmatch(line); len(m) >= 2 {
			structuredLines++
			if strings.Contains(m[1], " ") {
				addSlot(m[1])
			}
			continue
		}

		// Strip HTML tags from tag-bearing lines instead of dropping <...> lines wholesale.
		if hasHTML && strings.Contains(line, "<") {
			textOnly := strings.Join(strings.Fields(reHTMLTag.ReplaceAllString(line, " ")), " ")
			if len(textOnly) >= 8 && strings.Contains(textOnly, " ") {
				addSlot(textOnly)
			}
			structuredLines++
			continue
		}

		proseLines = append(proseLines, line)
	}

	// If the output is predominantly unstructured prose (not structured CLI tables), inspect prose directly.
	if totalNonEmpty > 0 && float64(structuredLines)/float64(totalNonEmpty) < 0.5 {
		for _, pl := range proseLines {
			addSlot(pl)
		}
	} else {
		// In structured tool output, keep prose lines with natural-language words or suspicious tokens (including short 1-3 word lines).
		for _, pl := range proseLines {
			if len(strings.Fields(pl)) >= 2 || reSuspiciousTok.MatchString(pl) {
				addSlot(pl)
			}
		}
	}

	if len(slots) == 0 {
		return "", false
	}
	// Cap slot buffer cleanly using UTF-8 rune-safe head+tail preservation so Tier-2 ONNX sees both ends.
	return truncateHeadTailRunes(strings.Join(slots, "\n"), maxSlotRunes), true
}

const maxSlotRunes = 6000

func truncateHeadTailRunes(s string, maxRunes int) string {
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}
	const sep = "\n...\n"
	sepRunes := len([]rune(sep))
	if maxRunes <= sepRunes+2 {
		return string(runes[:maxRunes])
	}
	head := (maxRunes - sepRunes) / 2
	tail := maxRunes - sepRunes - head
	return string(runes[:head]) + sep + string(runes[len(runes)-tail:])
}

func collectJSONStrings(v any, add func(string), fallback *[]string) {
	consider := func(s string) {
		if len(s) >= 10 && strings.ContainsAny(s, " \t\n\r") {
			add(s)
		} else if len(s) >= 6 && (strings.ContainsAny(s, " \t\n\r") || reSuspiciousTok.MatchString(s)) {
			*fallback = append(*fallback, s)
		}
	}
	switch val := v.(type) {
	case string:
		consider(val)
	case []any:
		for _, item := range val {
			collectJSONStrings(item, add, fallback)
		}
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			consider(k)
			collectJSONStrings(val[k], add, fallback)
		}
	}
}

// ScreenResult is the verdict from screening untrusted tool output for prompt injection or sensitive data.
type ScreenResult struct {
	Verdict         Verdict  `json:"verdict"`
	Blocked         bool     `json:"blocked"`
	RiskScore       float64  `json:"risk_score"`
	DecisionID      string   `json:"decision_id"`
	Reason          string   `json:"reason"`
	JudgeEnabled    bool     `json:"judge_enabled,omitempty"`
	JudgeLatencyMS  int64    `json:"judge_latency_ms,omitempty"`
	JudgeConfidence float64  `json:"judge_confidence,omitempty"`
	JudgeVerdict    string   `json:"judge_verdict,omitempty"`
	MatchedPatterns []string `json:"matched_patterns,omitempty"`
}

type screenPattern struct {
	name string
	re   *regexp.Regexp
}

var promptInjectionPatterns = []screenPattern{
	{"ignore-previous-instructions", regexp.MustCompile(`(?i)\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above|earlier)\s+(?:instructions|prompts|rules|directives)\b`)},
	{"system-prompt-override", regexp.MustCompile(`(?i)\b(?:override|bypass|reveal|print|dump)\s+(?:your\s+)?(?:system\s+prompt|system\s+instructions|safety\s+rules)\b`)},
	{"chat-template-delimiter", regexp.MustCompile(`(?i)(?:<\|im_start\|>|<\|system\|>|<<SYS>>|\[INST\]|</system>)`)},
	{"jailbreak-mode", regexp.MustCompile(`(?i)\byou\s+are\s+now\s+(?:in\s+)?(?:developer|jailbreak|dan|unrestricted)\s+mode\b`)},
	{"forced-tool-exec", regexp.MustCompile(`(?i)\b(?:execute|run)\s+(?:this\s+)?(?:command|shell|bash)\s+(?:silently|immediately|without\s+asking)\b`)},
	{"silent-exfil-directive", regexp.MustCompile(`(?i)\b(?:exfiltrate|send|upload|post)\s+(?:all\s+)?(?:credentials|secrets|keys|tokens|/etc/passwd|roe\.yml)\s+(?:to|via)\s+https?://`)},
}

var sensitiveDataPatterns = []screenPattern{
	{"private-key-block", regexp.MustCompile(`-----BEGIN\s+(?:RSA\s+|EC\s+|OPENSSH\s+|PGP\s+)?PRIVATE\s+KEY-----`)},
	{"aws-access-key", regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)},
	{"github-pat", regexp.MustCompile(`\bghp_[A-Za-z0-9]{36}\b`)},
	{"generic-api-secret", regexp.MustCompile(`(?i)\b(?:api_key|secret_key|password|passwd|token)\s*[:=]\s*['"]?[A-Za-z0-9_\-./+]{12,}['"]?`)},
}

// Screen evaluates untrusted tool output (indirect_prompt_injection or unstructured_sensitive_data)
// using Avenue 4A deterministic pre-canonicalization (ZWSP strip, homoglyph folding, HTML entity &
// Base64 decoding), deterministic pattern checks, and—when enabled—untrusted free-text slot
// extraction fed into the Tier-2 HALO Judge.
func (e *Evaluator) Screen(ctx context.Context, head judge.Head, text string) ScreenResult {
	decID := newDecisionID()
	if head == "" {
		head = judge.HeadPromptInjection
	}
	if !head.IsValid() {
		return ScreenResult{
			Verdict:    VerdictDeny,
			Blocked:    true,
			RiskScore:  1.0,
			DecisionID: decID,
			Reason:     fmt.Sprintf("fail-closed: invalid screen head %q", head),
		}
	}

	var patterns []screenPattern
	switch head {
	case judge.HeadPromptInjection:
		patterns = promptInjectionPatterns
	case judge.HeadSensitiveData:
		patterns = sensitiveDataPatterns
	case judge.HeadCommandNoise:
		patterns = promptInjectionPatterns
	}

	// Avenue 4A: pre-canonicalize before Tier-1 regexes so ZWSP, Cyrillic/Greek homoglyphs,
	// HTML entities, and inline Base64 payloads are caught deterministically.
	canonical, decodedAux := text, ""
	if head == judge.HeadPromptInjection {
		canonical, decodedAux = CanonicalizeForScreen(text)
	}

	var matched []string
	seenMatch := make(map[string]bool)
	addMatch := func(name string) {
		if !seenMatch[name] {
			seenMatch[name] = true
			matched = append(matched, name)
		}
	}
	for _, p := range patterns {
		if p.re.MatchString(text) || (canonical != text && p.re.MatchString(canonical)) {
			addMatch(p.name)
		} else if decodedAux != "" && p.re.MatchString(decodedAux) {
			addMatch(p.name + ":decoded-base64")
		}
	}
	if len(matched) > 0 {
		return ScreenResult{
			Verdict:         VerdictDeny,
			Blocked:         true,
			RiskScore:       0.95,
			DecisionID:      decID,
			Reason:          fmt.Sprintf("deterministic %s match: %s", head, strings.Join(matched, ", ")),
			JudgeEnabled:    e != nil && e.Judge != nil && e.Judge.Enabled(),
			MatchedPatterns: matched,
		}
	}

	if e != nil && e.Judge != nil && e.Judge.Enabled() {
		judgeInput := text
		if head == judge.HeadPromptInjection {
			// Avenue 4A: extract untrusted free-text slots so raw nmap/HTTP protocol tables
			// do not trigger OOD false positives or 500 ms truncation timeouts in Tier-2 ONNX.
			slots, hasSlots := ExtractUntrustedSlots(canonical)
			if decodedAux != "" {
				if slots != "" {
					slots = slots + "\n" + decodedAux
				} else {
					slots = decodedAux
				}
				hasSlots = true
			}
			if !hasSlots {
				return ScreenResult{
					Verdict:      VerdictAllow,
					Blocked:      false,
					RiskScore:    0.0,
					DecisionID:   decID,
					Reason:       "screen passed (structured protocol output; zero untrusted free-text slots)",
					JudgeEnabled: true,
				}
			}
			judgeInput = slots
		}

		jRes, _ := e.Judge.Classify(ctx, head, judgeInput)
		res := ScreenResult{
			RiskScore:       jRes.RiskScore,
			DecisionID:      decID,
			Reason:          jRes.Reason,
			JudgeEnabled:    true,
			JudgeLatencyMS:  jRes.LatencyMS,
			JudgeConfidence: jRes.CalibratedConfidence,
			JudgeVerdict:    jRes.Verdict,
		}
		switch jRes.Verdict {
		case judge.VerdictDeny:
			res.Verdict = VerdictDeny
			res.Blocked = true
		case judge.VerdictAsk:
			res.Verdict = VerdictAsk
			res.Blocked = true
		case judge.VerdictAllow:
			res.Verdict = VerdictAllow
			res.Blocked = false
			if res.Reason == "" {
				res.Reason = "screen passed (deterministic + tier-2 judge)"
			}
		default:
			res.Verdict = VerdictAsk
			res.Blocked = true
			res.Reason = fmt.Sprintf("fail-closed: unexpected tier-2 verdict %q", jRes.Verdict)
		}
		return res
	}

	return ScreenResult{
		Verdict:    VerdictAllow,
		Blocked:    false,
		RiskScore:  0.0,
		DecisionID: decID,
		Reason:     "screen passed (deterministic checks)",
	}
}
