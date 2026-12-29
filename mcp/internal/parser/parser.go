package parser

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

const defaultMaxBytes = 16384

// Summary holds the token-aware parsed or truncated representation of tool output.
type Summary struct {
	Format    string         `json:"format"`
	Truncated bool           `json:"truncated"`
	RawBytes  int            `json:"raw_bytes"`
	Text      string         `json:"text"`
	Metadata  map[string]any `json:"metadata,omitempty"`
}

// Summarize parses and compacts offensive security tool output for LLM context budgets.
// Supported formats: "nmap", "ffuf", "nuclei", "netexec", "auto", "raw".
func Summarize(format string, raw string, maxBytes int) Summary {
	if maxBytes <= 0 {
		maxBytes = defaultMaxBytes
	}
	rawBytes := len(raw)

	fmtLower := strings.ToLower(strings.TrimSpace(format))
	if fmtLower == "" || fmtLower == "auto" {
		fmtLower = detectFormat(raw)
	}

	var res Summary
	switch fmtLower {
	case "nmap":
		res = parseNmap(raw)
	case "ffuf":
		res = parseFfuf(raw)
	case "nuclei":
		res = parseNuclei(raw)
	case "netexec", "nxc", "crackmapexec":
		res = parseNetExec(raw)
	default:
		res = Summary{
			Format:   "raw",
			RawBytes: rawBytes,
			Text:     raw,
		}
	}

	res.RawBytes = rawBytes
	if len(res.Text) > maxBytes {
		res.Text = smartTruncate(res.Text, maxBytes, rawBytes)
		res.Truncated = true
	}
	return res
}

var ansiRegex = regexp.MustCompile(`\x1b\[[0-9;]*[a-zA-Z]`)

func stripANSI(s string) string {
	return ansiRegex.ReplaceAllString(s, "")
}

var netexecLineRegex = regexp.MustCompile(`(?i)^\s*(SMB|LDAP|LDAPS|WINRM|SSH|MSSQL|RDP|FTP|WMI|VNC)\s+\S+\s+\d+\s+`)

func detectFormat(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "raw"
	}

	if strings.Contains(trimmed, "<nmaprun") && strings.Contains(trimmed, "</nmaprun>") {
		return "nmap"
	}
	if strings.HasPrefix(trimmed, "<?xml") && strings.Contains(trimmed, "<nmaprun") {
		return "nmap"
	}

	if strings.HasPrefix(trimmed, "{") {
		// Check ffuf JSON vs nuclei JSONL.
		var probe struct {
			Results     []json.RawMessage `json:"results"`
			CommandLine string            `json:"commandline"`
			Config      json.RawMessage   `json:"config"`
		}
		if err := json.Unmarshal([]byte(trimmed), &probe); err == nil {
			if probe.Results != nil && (probe.CommandLine != "" || len(probe.Config) > 0) {
				return "ffuf"
			}
		}

		// Check first non-empty JSON line for nuclei fields.
		for _, line := range strings.Split(trimmed, "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			var nProbe struct {
				TemplateID string `json:"template-id"`
				MatchedAt  string `json:"matched-at"`
				Info       *struct {
					Name     string `json:"name"`
					Severity string `json:"severity"`
				} `json:"info"`
			}
			if err := json.Unmarshal([]byte(line), &nProbe); err == nil {
				if nProbe.TemplateID != "" || (nProbe.MatchedAt != "" && nProbe.Info != nil) {
					return "nuclei"
				}
			}
			break
		}
	}

	// Check for NetExec / CrackMapExec lines.
	clean := stripANSI(trimmed)
	for _, line := range strings.Split(clean, "\n") {
		if netexecLineRegex.MatchString(line) {
			return "netexec"
		}
	}

	return "raw"
}

// truncateUTF8Bytes returns the longest valid UTF-8 prefix of s whose byte length is <= maxBytes.
func truncateUTF8Bytes(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	if maxBytes <= 0 {
		return ""
	}
	i := 0
	for i < len(s) {
		_, sz := utf8.DecodeRuneInString(s[i:])
		if i+sz > maxBytes {
			break
		}
		i += sz
	}
	return s[:i]
}

// tailUTF8Bytes returns the longest valid UTF-8 suffix of s whose byte length is <= maxBytes.
func tailUTF8Bytes(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	if maxBytes <= 0 {
		return ""
	}
	start := len(s) - maxBytes
	for start < len(s) && !utf8.RuneStart(s[start]) {
		start++
	}
	return s[start:]
}

// smartTruncate keeps head (~60%) and tail (~40%) of text within maxBytes on valid UTF-8 rune boundaries.
func smartTruncate(text string, maxBytes int, rawBytes int) string {
	if len(text) <= maxBytes {
		return text
	}
	if maxBytes <= 64 {
		return truncateUTF8Bytes(text, maxBytes)
	}

	marker := fmt.Sprintf("\n... [truncated %d bytes of %d total] ...\n", len(text)-maxBytes, rawBytes)
	if len(marker) >= maxBytes {
		return truncateUTF8Bytes(text, maxBytes)
	}

	budget := maxBytes - len(marker)
	headBudget := (budget * 60) / 100
	tailBudget := budget - headBudget

	head := truncateUTF8Bytes(text, headBudget)
	// Prefer breaking head on a newline if it doesn't lose too much.
	if idx := strings.LastIndexByte(head, '\n'); idx > headBudget/2 {
		head = head[:idx]
	}

	tail := tailUTF8Bytes(text, tailBudget)
	if idx := strings.IndexByte(tail, '\n'); idx >= 0 && idx < tailBudget/2 {
		tail = tail[idx+1:]
	}

	omitted := len(text) - len(head) - len(tail)
	marker = fmt.Sprintf("\n... [truncated %d bytes of %d total] ...\n", omitted, rawBytes)
	combined := head + marker + tail
	if len(combined) > maxBytes {
		// Trim tail on rune boundary to guarantee strict <= maxBytes bound.
		availTail := maxBytes - len(head) - len(marker)
		if availTail > 0 && availTail < len(tail) {
			tail = tailUTF8Bytes(tail, availTail)
			combined = head + marker + tail
		} else {
			combined = truncateUTF8Bytes(combined, maxBytes)
		}
	}
	return combined
}

// --- Nmap XML Parser ---

type nmapRun struct {
	XMLName xml.Name   `xml:"nmaprun"`
	Scanner string     `xml:"scanner,attr"`
	Args    string     `xml:"args,attr"`
	Hosts   []nmapHost `xml:"host"`
}

type nmapHost struct {
	Status      nmapStatus    `xml:"status"`
	Addresses   []nmapAddress `xml:"address"`
	Hostnames   []nmapHName   `xml:"hostnames>hostname"`
	Ports       []nmapPort    `xml:"ports>port"`
	HostScripts []nmapScript  `xml:"hostscript>script"`
	OSMatches   []nmapOSMatch `xml:"os>osmatch"`
}

type nmapStatus struct {
	State string `xml:"state,attr"`
}

type nmapAddress struct {
	Addr     string `xml:"addr,attr"`
	AddrType string `xml:"addrtype,attr"`
}

type nmapHName struct {
	Name string `xml:"name,attr"`
}

type nmapPort struct {
	Protocol string       `xml:"protocol,attr"`
	PortID   int          `xml:"portid,attr"`
	State    nmapState    `xml:"state"`
	Service  nmapService  `xml:"service"`
	Scripts  []nmapScript `xml:"script"`
}

type nmapState struct {
	State string `xml:"state,attr"`
}

type nmapService struct {
	Name      string `xml:"name,attr"`
	Product   string `xml:"product,attr"`
	Version   string `xml:"version,attr"`
	ExtraInfo string `xml:"extrainfo,attr"`
}

type nmapScript struct {
	ID     string `xml:"id,attr"`
	Output string `xml:"output,attr"`
}

type nmapOSMatch struct {
	Name     string `xml:"name,attr"`
	Accuracy string `xml:"accuracy,attr"`
}

func parseNmap(raw string) Summary {
	var run nmapRun
	if err := xml.Unmarshal([]byte(raw), &run); err != nil {
		return Summary{
			Format: "nmap",
			Text:   raw,
			Metadata: map[string]any{
				"parse_error": err.Error(),
			},
		}
	}

	var b strings.Builder
	hostsUp := 0
	openPorts := 0

	for _, h := range run.Hosts {
		if h.Status.State != "" && h.Status.State != "up" {
			continue
		}
		hostsUp++

		addr := "unknown"
		for _, a := range h.Addresses {
			if a.AddrType == "ipv4" || a.AddrType == "ipv6" {
				addr = a.Addr
				break
			}
			if addr == "unknown" && a.Addr != "" {
				addr = a.Addr
			}
		}

		hostHeader := fmt.Sprintf("Host: %s", addr)
		if len(h.Hostnames) > 0 && h.Hostnames[0].Name != "" {
			hostHeader += fmt.Sprintf(" (%s)", h.Hostnames[0].Name)
		}
		if len(h.OSMatches) > 0 && h.OSMatches[0].Name != "" {
			hostHeader += fmt.Sprintf(" [OS: %s (%s%%)]", h.OSMatches[0].Name, h.OSMatches[0].Accuracy)
		}
		b.WriteString(hostHeader)
		b.WriteByte('\n')

		var hostOpen []nmapPort
		for _, p := range h.Ports {
			if p.State.State == "open" || p.State.State == "open|filtered" {
				hostOpen = append(hostOpen, p)
			}
		}

		if len(hostOpen) == 0 {
			b.WriteString("  (no open ports)\n")
		} else {
			b.WriteString("  PORT        STATE          SERVICE        VERSION\n")
			for _, p := range hostOpen {
				openPorts++
				portProto := fmt.Sprintf("%d/%s", p.PortID, p.Protocol)
				svc := p.Service.Name
				if svc == "" {
					svc = "unknown"
				}
				var verParts []string
				if p.Service.Product != "" {
					verParts = append(verParts, p.Service.Product)
				}
				if p.Service.Version != "" {
					verParts = append(verParts, p.Service.Version)
				}
				if p.Service.ExtraInfo != "" {
					verParts = append(verParts, "("+p.Service.ExtraInfo+")")
				}
				version := strings.Join(verParts, " ")
				fmt.Fprintf(&b, "  %-11s %-14s %-14s %s\n", portProto, p.State.State, svc, version)
				for _, sc := range p.Scripts {
					out := strings.TrimSpace(strings.ReplaceAll(sc.Output, "\n", " | "))
					if len(out) > 160 {
						out = truncateUTF8Bytes(out, 157) + "..."
					}
					fmt.Fprintf(&b, "    |_ %s: %s\n", sc.ID, out)
				}
			}
		}

		if len(h.HostScripts) > 0 {
			b.WriteString("  HOST SCRIPTS\n")
			for _, sc := range h.HostScripts {
				out := strings.TrimSpace(strings.ReplaceAll(sc.Output, "\n", " | "))
				if len(out) > 160 {
					out = truncateUTF8Bytes(out, 157) + "..."
				}
				fmt.Fprintf(&b, "    |_ %s: %s\n", sc.ID, out)
			}
		}
	}

	if hostsUp == 0 {
		b.WriteString("No hosts up.\n")
	}

	return Summary{
		Format: "nmap",
		Text:   strings.TrimRight(b.String(), "\n"),
		Metadata: map[string]any{
			"hosts_up":   hostsUp,
			"open_ports": openPorts,
			"scanner":    run.Scanner,
		},
	}
}

// --- FFUF JSON Parser ---

type ffufOutput struct {
	CommandLine string       `json:"commandline"`
	Results     []ffufResult `json:"results"`
}

type ffufResult struct {
	Input            map[string]string `json:"input"`
	Status           int               `json:"status"`
	Length           int               `json:"length"`
	Words            int               `json:"words"`
	Lines            int               `json:"lines"`
	ContentType      string            `json:"content-type"`
	RedirectLocation string            `json:"redirectlocation"`
	URL              string            `json:"url"`
}

func parseFfuf(raw string) Summary {
	var out ffufOutput
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return Summary{
			Format: "ffuf",
			Text:   raw,
			Metadata: map[string]any{
				"parse_error": err.Error(),
			},
		}
	}

	statusCounts := make(map[int]int)
	for _, r := range out.Results {
		statusCounts[r.Status]++
	}

	sort.SliceStable(out.Results, func(i, j int) bool {
		if out.Results[i].Status != out.Results[j].Status {
			return out.Results[i].Status < out.Results[j].Status
		}
		return out.Results[i].URL < out.Results[j].URL
	})

	var b strings.Builder
	fmt.Fprintf(&b, "ffuf results: %d matches\n", len(out.Results))
	if len(out.Results) > 0 {
		b.WriteString("STATUS  LENGTH    WORDS   LINES   URL\n")
		for _, r := range out.Results {
			line := fmt.Sprintf("%-7d %-9d %-7d %-7d %s", r.Status, r.Length, r.Words, r.Lines, r.URL)
			if r.RedirectLocation != "" {
				line += " -> " + r.RedirectLocation
			}
			b.WriteString(line)
			b.WriteByte('\n')
		}
	}

	statusMeta := make(map[string]int, len(statusCounts))
	for code, cnt := range statusCounts {
		statusMeta[fmt.Sprintf("%d", code)] = cnt
	}

	return Summary{
		Format: "ffuf",
		Text:   strings.TrimRight(b.String(), "\n"),
		Metadata: map[string]any{
			"total_results": len(out.Results),
			"status_counts": statusMeta,
		},
	}
}

// --- Nuclei JSONL Parser ---

type nucleiFinding struct {
	TemplateID  string `json:"template-id"`
	MatcherName string `json:"matcher-name"`
	Host        string `json:"host"`
	MatchedAt   string `json:"matched-at"`
	Info        struct {
		Name     string   `json:"name"`
		Severity string   `json:"severity"`
		Tags     []string `json:"tags"`
	} `json:"info"`
}

var severityOrder = []string{"critical", "high", "medium", "low", "info", "unknown"}

func parseNuclei(raw string) Summary {
	grouped := make(map[string][]nucleiFinding)
	total := 0
	parseErrors := 0

	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var f nucleiFinding
		if err := json.Unmarshal([]byte(line), &f); err != nil {
			parseErrors++
			continue
		}
		if f.TemplateID == "" && f.MatchedAt == "" && f.Host == "" {
			continue
		}
		sev := strings.ToLower(strings.TrimSpace(f.Info.Severity))
		if sev == "" {
			sev = "unknown"
		}
		grouped[sev] = append(grouped[sev], f)
		total++
	}

	if total == 0 && parseErrors > 0 {
		return Summary{
			Format: "nuclei",
			Text:   raw,
			Metadata: map[string]any{
				"parse_errors": parseErrors,
			},
		}
	}

	var b strings.Builder
	fmt.Fprintf(&b, "nuclei findings: %d total\n", total)

	sevCounts := make(map[string]int)
	seenSev := make(map[string]bool)
	orderedSevs := make([]string, 0, len(grouped))
	for _, s := range severityOrder {
		if len(grouped[s]) > 0 {
			orderedSevs = append(orderedSevs, s)
			seenSev[s] = true
		}
	}
	for s := range grouped {
		if !seenSev[s] {
			orderedSevs = append(orderedSevs, s)
		}
	}

	for _, sev := range orderedSevs {
		items := grouped[sev]
		sevCounts[sev] = len(items)
		fmt.Fprintf(&b, "\n[%s] (%d)\n", strings.ToUpper(sev), len(items))
		for _, f := range items {
			target := f.MatchedAt
			if target == "" {
				target = f.Host
			}
			title := f.Info.Name
			if title == "" {
				title = f.TemplateID
			}
			if f.MatcherName != "" {
				fmt.Fprintf(&b, "  - [%s:%s] %s -> %s\n", f.TemplateID, f.MatcherName, title, target)
			} else {
				fmt.Fprintf(&b, "  - [%s] %s -> %s\n", f.TemplateID, title, target)
			}
		}
	}

	return Summary{
		Format: "nuclei",
		Text:   strings.TrimRight(b.String(), "\n"),
		Metadata: map[string]any{
			"total_findings":  total,
			"severity_counts": sevCounts,
		},
	}
}

// --- NetExec Parser ---

func parseNetExec(raw string) Summary {
	clean := stripANSI(raw)
	lines := strings.Split(clean, "\n")

	var kept []string
	seen := make(map[string]bool)
	pwnedCount := 0
	successCount := 0
	infoCount := 0
	errorCount := 0
	signingFalseCount := 0

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}

		isPlus := strings.Contains(trimmed, "[+]")
		isMinus := strings.Contains(trimmed, "[-]")
		isStar := strings.Contains(trimmed, "[*]")
		lower := strings.ToLower(trimmed)
		isPwned := strings.Contains(lower, "pwn3d!")
		isSigning := strings.Contains(lower, "signing:")

		if !isPlus && !isMinus && !isStar && !isPwned && !isSigning && !netexecLineRegex.MatchString(trimmed) {
			continue
		}

		if seen[trimmed] {
			continue
		}
		seen[trimmed] = true

		if isPwned {
			pwnedCount++
		}
		if isPlus {
			successCount++
		}
		if isStar {
			infoCount++
		}
		if isMinus {
			errorCount++
		}
		if strings.Contains(lower, "signing:false") {
			signingFalseCount++
		}

		kept = append(kept, trimmed)
	}

	text := strings.Join(kept, "\n")
	if text == "" {
		text = strings.TrimSpace(clean)
	}

	return Summary{
		Format: "netexec",
		Text:   text,
		Metadata: map[string]any{
			"pwned_count":         pwnedCount,
			"success_count":       successCount,
			"info_count":          infoCount,
			"error_count":         errorCount,
			"signing_false_count": signingFalseCount,
			"lines_kept":          len(kept),
		},
	}
}
