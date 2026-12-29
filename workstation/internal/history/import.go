package history

import (
	"encoding/xml"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var ansiEscapeRe = regexp.MustCompile("\x1b\\[[0-9;?]*[ -/]*[@-~]|\x1b\\][^\x07\x1b]*(?:\x07|\x1b\\\\)")

type nmapRun struct {
	XMLName xml.Name   `xml:"nmaprun"`
	Hosts   []nmapHost `xml:"host"`
}

type nmapHost struct {
	Status    nmapStatus     `xml:"status"`
	Addresses []nmapAddress  `xml:"address"`
	Hostnames []nmapHostname `xml:"hostnames>hostname"`
	Ports     []nmapPort     `xml:"ports>port"`
	OSMatches []nmapOSMatch  `xml:"os>osmatch"`
}

type nmapStatus struct {
	State string `xml:"state,attr"`
}

type nmapAddress struct {
	Addr     string `xml:"addr,attr"`
	AddrType string `xml:"addrtype,attr"`
}

type nmapHostname struct {
	Name string `xml:"name,attr"`
	Type string `xml:"type,attr"`
}

type nmapPort struct {
	Protocol string      `xml:"protocol,attr"`
	PortID   string      `xml:"portid,attr"`
	State    nmapState   `xml:"state"`
	Service  nmapService `xml:"service"`
}

type nmapState struct {
	State string `xml:"state,attr"`
}

type nmapService struct {
	Name string `xml:"name,attr"`
}

type nmapOSMatch struct {
	Name     string `xml:"name,attr"`
	Accuracy string `xml:"accuracy,attr"`
}

// ParseNmapXML parses Nmap XML (-oX) output into normalized Host records.
func ParseNmapXML(data []byte) ([]Host, error) {
	if len(strings.TrimSpace(string(data))) == 0 {
		return nil, errors.New("empty nmap XML input")
	}
	var run nmapRun
	if err := xml.Unmarshal(data, &run); err != nil {
		return nil, fmt.Errorf("parse nmap XML: %w", err)
	}

	hosts := make([]Host, 0, len(run.Hosts))
	for _, nh := range run.Hosts {
		if !strings.EqualFold(strings.TrimSpace(nh.Status.State), "up") {
			continue
		}
		ip := pickNmapAddress(nh.Addresses)
		if ip == "" {
			continue
		}
		var hostname string
		for _, hn := range nh.Hostnames {
			if name := strings.TrimSpace(hn.Name); name != "" {
				hostname = name
				break
			}
		}
		var osName string
		bestAcc := -1
		for _, om := range nh.OSMatches {
			name := strings.TrimSpace(om.Name)
			if name == "" {
				continue
			}
			acc, _ := strconv.Atoi(strings.TrimSpace(om.Accuracy))
			if osName == "" || acc > bestAcc {
				osName = name
				bestAcc = acc
			}
		}

		var tags []string
		var openPorts []string
		for _, p := range nh.Ports {
			if !strings.EqualFold(strings.TrimSpace(p.State.State), "open") {
				continue
			}
			portID := strings.TrimSpace(p.PortID)
			if portID == "" {
				continue
			}
			proto := strings.TrimSpace(p.Protocol)
			if proto == "" {
				proto = "tcp"
			}
			openPorts = append(openPorts, portID)
			tags = appendUniqueTag(tags, formatPortTag(portID, proto, p.Service.Name))
		}

		hosts = append(hosts, Host{
			IP:       ip,
			Hostname: hostname,
			OS:       osName,
			Role:     inferHostRole(openPorts),
			Tags:     tags,
		})
	}
	return hosts, nil
}

func pickNmapAddress(addrs []nmapAddress) string {
	var v6 string
	for _, a := range addrs {
		addr := strings.TrimSpace(a.Addr)
		if addr == "" {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(a.AddrType)) {
		case "ipv4":
			return addr
		case "ipv6":
			if v6 == "" {
				v6 = addr
			}
		}
	}
	return v6
}

// ParseGnmap parses Nmap grepable (-oG) output into normalized Host records.
func ParseGnmap(data []byte) ([]Host, error) {
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	type gnmapEntry struct {
		host      Host
		openPorts []string
		status    string
	}
	var order []string
	byIP := make(map[string]*gnmapEntry)

	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || !strings.HasPrefix(line, "Host:") {
			continue
		}
		ip, hostname, rest, ok := parseGnmapHostPrefix(line)
		if !ok {
			continue
		}
		entry, exists := byIP[ip]
		if !exists {
			entry = &gnmapEntry{host: Host{IP: ip}}
			byIP[ip] = entry
			order = append(order, ip)
		}
		if entry.host.Hostname == "" && hostname != "" {
			entry.host.Hostname = hostname
		}

		for _, field := range strings.Split(rest, "\t") {
			field = strings.TrimSpace(field)
			switch {
			case strings.HasPrefix(field, "Status:"):
				entry.status = strings.TrimSpace(strings.TrimPrefix(field, "Status:"))
			case strings.HasPrefix(field, "Ports:"):
				portSpec := strings.TrimSpace(strings.TrimPrefix(field, "Ports:"))
				for _, item := range strings.Split(portSpec, ",") {
					parts := strings.Split(strings.TrimSpace(item), "/")
					if len(parts) < 3 {
						continue
					}
					portID := strings.TrimSpace(parts[0])
					state := strings.TrimSpace(parts[1])
					proto := strings.TrimSpace(parts[2])
					if portID == "" || !strings.EqualFold(state, "open") {
						continue
					}
					if proto == "" {
						proto = "tcp"
					}
					svc := ""
					if len(parts) >= 5 {
						svc = strings.TrimSpace(parts[4])
					}
					entry.openPorts = append(entry.openPorts, portID)
					entry.host.Tags = appendUniqueTag(entry.host.Tags, formatPortTag(portID, proto, svc))
				}
			case strings.HasPrefix(field, "OS:"):
				if osVal := strings.TrimSpace(strings.TrimPrefix(field, "OS:")); osVal != "" && entry.host.OS == "" {
					entry.host.OS = osVal
				}
			}
		}
	}

	hosts := make([]Host, 0, len(order))
	for _, ip := range order {
		entry := byIP[ip]
		if strings.EqualFold(entry.status, "Down") && len(entry.host.Tags) == 0 {
			continue
		}
		entry.host.Role = inferHostRole(entry.openPorts)
		hosts = append(hosts, entry.host)
	}
	return hosts, nil
}

func parseGnmapHostPrefix(line string) (ip, hostname, rest string, ok bool) {
	s := strings.TrimSpace(strings.TrimPrefix(line, "Host:"))
	sp := strings.IndexAny(s, " \t")
	if sp < 0 {
		return "", "", "", false
	}
	ip = strings.TrimSpace(s[:sp])
	if net.ParseIP(ip) == nil {
		return "", "", "", false
	}
	rem := strings.TrimSpace(s[sp:])
	if strings.HasPrefix(rem, "(") {
		if closeIdx := strings.Index(rem, ")"); closeIdx >= 0 {
			hostname = strings.TrimSpace(rem[1:closeIdx])
			rem = strings.TrimSpace(rem[closeIdx+1:])
		}
	}
	return ip, hostname, rem, true
}

// ParseNetExec strips ANSI escapes and parses NetExec / CrackMapExec output
// into normalized Host and Cred slices.
func ParseNetExec(data []byte) ([]Host, []Cred, error) {
	clean := ansiEscapeRe.ReplaceAllString(string(data), "")
	clean = strings.ReplaceAll(clean, "\r\n", "\n")
	lines := strings.Split(clean, "\n")

	type nxcHost struct {
		host      Host
		openPorts []string
	}
	var hostOrder []string
	byIP := make(map[string]*nxcHost)
	var creds []Cred

	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}

		proto, ip, port, hostname, marker, msg, hasPrefix := parseNetExecLine(line)
		if hasPrefix {
			entry, exists := byIP[ip]
			if !exists {
				entry = &nxcHost{host: Host{IP: ip}}
				byIP[ip] = entry
				hostOrder = append(hostOrder, ip)
			}
			if entry.host.Hostname == "" && hostname != "" {
				entry.host.Hostname = hostname
			}
			entry.openPorts = append(entry.openPorts, port)
			entry.host.Tags = appendUniqueTag(entry.host.Tags, formatPortTag(port, "tcp", proto))

			if marker == "[*]" {
				if osStr, metaName := parseNetExecBanner(msg); osStr != "" && entry.host.OS == "" {
					entry.host.OS = osStr
					if entry.host.Hostname == "" && metaName != "" {
						entry.host.Hostname = metaName
					}
				}
			} else if marker == "[+]" {
				if c, ok := parseNetExecCred(msg, proto); ok {
					creds = append(creds, c)
				}
			}
			continue
		}

		if strings.HasPrefix(line, "[+]") {
			if c, ok := parseNetExecCred(strings.TrimSpace(strings.TrimPrefix(line, "[+]")), ""); ok {
				creds = append(creds, c)
			}
		}
	}

	hosts := make([]Host, 0, len(hostOrder))
	for _, ip := range hostOrder {
		entry := byIP[ip]
		entry.host.Role = inferHostRole(entry.openPorts)
		hosts = append(hosts, entry.host)
	}
	return hosts, creds, nil
}

func parseNetExecLine(line string) (proto, ip, port, hostname, marker, msg string, ok bool) {
	fields := strings.Fields(line)
	if len(fields) < 5 {
		return
	}
	if net.ParseIP(fields[1]) == nil {
		return
	}
	pNum, err := strconv.Atoi(fields[2])
	if err != nil || pNum < 1 || pNum > 65535 {
		return
	}

	// Find marker token ([*], [+], [-], [!]) starting at index 4 (or index 3 if hostname omitted).
	markerIdx := -1
	for i := 3; i < len(fields) && i <= 5; i++ {
		if fields[i] == "[*]" || fields[i] == "[+]" || fields[i] == "[-]" || fields[i] == "[!]" {
			markerIdx = i
			break
		}
	}
	if markerIdx < 0 {
		return
	}

	proto = strings.ToLower(fields[0])
	ip = fields[1]
	port = fields[2]
	if markerIdx >= 4 {
		hn := fields[3]
		if !strings.EqualFold(hn, "none") && hn != "." {
			hostname = hn
		}
	}
	marker = fields[markerIdx]

	// Preserve original spacing in msg after marker.
	if pos := strings.Index(line, marker); pos >= 0 {
		msg = strings.TrimSpace(line[pos+len(marker):])
	}
	ok = true
	return
}

func parseNetExecBanner(msg string) (osName, metaName string) {
	idx := strings.Index(msg, "(")
	if idx < 0 {
		return "", ""
	}
	meta := msg[idx:]
	lowerMeta := strings.ToLower(meta)
	if !strings.Contains(lowerMeta, "(name:") && !strings.Contains(lowerMeta, "(domain:") {
		return "", ""
	}
	osName = strings.TrimSpace(msg[:idx])
	if start := strings.Index(lowerMeta, "(name:"); start >= 0 {
		rest := meta[start+len("(name:"):]
		if end := strings.Index(rest, ")"); end >= 0 {
			metaName = strings.TrimSpace(rest[:end])
		}
	}
	return osName, metaName
}

var nonCredNetExecMetaKeys = map[string]bool{
	"share":    true,
	"domain":   true,
	"url":      true,
	"host":     true,
	"os":       true,
	"dns":      true,
	"signing":  true,
	"smbv1":    true,
	"status":   true,
	"info":     true,
	"target":   true,
	"version":  true,
	"port":     true,
	"computer": true,
	"dc":       true,
}

func parseNetExecCred(msg, service string) (Cred, bool) {
	s := strings.TrimSpace(msg)
	if s == "" {
		return Cred{}, false
	}

	var notes string
	for _, suffix := range []string{"(Pwn3d!)", "(pwn3d!)"} {
		if idx := strings.LastIndex(s, suffix); idx >= 0 {
			notes = "Pwn3d!"
			s = strings.TrimSpace(s[:idx] + s[idx+len(suffix):])
			break
		}
	}

	colon := strings.Index(s, ":")
	if colon <= 0 {
		return Cred{}, false
	}
	principal := strings.TrimSpace(s[:colon])
	secret := strings.TrimSpace(s[colon+1:])
	if principal == "" || secret == "" || strings.ContainsAny(principal, " \t") {
		return Cred{}, false
	}
	if !strings.Contains(principal, `\`) {
		low := strings.ToLower(principal)
		if nonCredNetExecMetaKeys[low] || ((low == "http" || low == "https") && strings.HasPrefix(secret, "//")) {
			return Cred{}, false
		}
	}

	domain := ""
	username := principal
	if slash := strings.Index(principal, `\`); slash >= 0 {
		domain = strings.TrimSpace(principal[:slash])
		username = strings.TrimSpace(principal[slash+1:])
	}
	if username == "" {
		return Cred{}, false
	}

	c := Cred{
		Username: username,
		Domain:   domain,
		Service:  service,
		Notes:    notes,
	}
	if nt, isHash := parseNTHash(secret); isHash {
		c.NTHash = nt
	} else {
		c.Password = secret
	}
	return c, true
}

func parseNTHash(secret string) (string, bool) {
	s := strings.TrimSpace(secret)
	if len(s) == 32 && isHexString(s) {
		return strings.ToLower(s), true
	}
	parts := strings.Split(s, ":")
	if len(parts) != 2 {
		return "", false
	}
	lm, nt := strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
	if !isHexString(nt) || len(nt) != 32 {
		return "", false
	}
	if lm == "" || (isHexString(lm) && (len(lm) == 16 || len(lm) == 32)) {
		return strings.ToLower(nt), true
	}
	return "", false
}

func isHexString(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func formatPortTag(port, proto, service string) string {
	svc := strings.TrimSpace(service)
	if svc == "" {
		return fmt.Sprintf("%s/%s", port, proto)
	}
	return fmt.Sprintf("%s/%s:%s", port, proto, svc)
}

func appendUniqueTag(tags []string, tag string) []string {
	if tag == "" {
		return tags
	}
	for _, existing := range tags {
		if existing == tag {
			return tags
		}
	}
	return append(tags, tag)
}

func inferHostRole(openPorts []string) string {
	if len(openPorts) == 0 {
		return ""
	}
	has88 := false
	has389 := false
	webOnly := true
	for _, p := range openPorts {
		switch p {
		case "88":
			has88 = true
			webOnly = false
		case "389":
			has389 = true
			webOnly = false
		case "80", "443", "8080", "8443":
		default:
			webOnly = false
		}
	}
	if has88 && has389 {
		return "dc"
	}
	if webOnly {
		return "web"
	}
	return ""
}

// ImportHosts merges hosts by IP, preserving existing ID/notes, merging new
// open-port tags, and filling empty hostname, OS, or role fields.
func (s *Store) ImportHosts(hosts []Host) (added int, updated int, err error) {
	if len(hosts) == 0 {
		return 0, 0, nil
	}
	var nAdded, nUpdated int
	err = s.withLock(true, func() error {
		data, err := s.loadUnlocked()
		if err != nil {
			return err
		}
		byIP := make(map[string]int, len(data.Hosts))
		for i, existing := range data.Hosts {
			byIP[existing.IP] = i
		}
		now := time.Now().UTC()
		changed := false

		for _, h := range hosts {
			h.IP = strings.TrimSpace(h.IP)
			if h.Validate() != nil {
				continue
			}
			if idx, ok := byIP[h.IP]; ok {
				ex := data.Hosts[idx]
				hostChanged := false
				if ex.Hostname == "" && h.Hostname != "" {
					ex.Hostname = h.Hostname
					hostChanged = true
				}
				if ex.OS == "" && h.OS != "" {
					ex.OS = h.OS
					hostChanged = true
				}
				if ex.Role == "" && h.Role != "" {
					ex.Role = h.Role
					hostChanged = true
				}
				prevLen := len(ex.Tags)
				for _, tag := range h.Tags {
					ex.Tags = appendUniqueTag(ex.Tags, strings.TrimSpace(tag))
				}
				if len(ex.Tags) != prevLen {
					hostChanged = true
				}
				if hostChanged {
					data.Hosts[idx] = ex
					nUpdated++
					changed = true
				}
				continue
			}

			var dedupTags []string
			for _, tag := range h.Tags {
				dedupTags = appendUniqueTag(dedupTags, strings.TrimSpace(tag))
			}
			h.Tags = dedupTags
			h.ID = fmt.Sprintf("h%d", data.NextHostID)
			data.NextHostID++
			if h.CreatedAt.IsZero() {
				h.CreatedAt = now
			}
			byIP[h.IP] = len(data.Hosts)
			data.Hosts = append(data.Hosts, h)
			nAdded++
			changed = true
		}

		if changed {
			return s.saveUnlocked(data)
		}
		return nil
	})
	if err != nil {
		return 0, 0, err
	}
	return nAdded, nUpdated, nil
}

// ImportCreds inserts new credentials deduplicated by
// (strings.ToLower(domain), strings.ToLower(username), password, ntHash).
func (s *Store) ImportCreds(creds []Cred) (added int, err error) {
	if len(creds) == 0 {
		return 0, nil
	}
	var nAdded int
	err = s.withLock(true, func() error {
		data, err := s.loadUnlocked()
		if err != nil {
			return err
		}
		type credKey struct {
			domain   string
			username string
			password string
			ntHash   string
		}
		makeKey := func(c Cred) credKey {
			return credKey{
				domain:   strings.ToLower(c.Domain),
				username: strings.ToLower(c.Username),
				password: c.Password,
				ntHash:   c.NTHash,
			}
		}
		seen := make(map[credKey]struct{}, len(data.Creds))
		for _, existing := range data.Creds {
			seen[makeKey(existing)] = struct{}{}
		}

		now := time.Now().UTC()
		for _, c := range creds {
			c.Username = strings.TrimSpace(c.Username)
			if c.Validate() != nil {
				continue
			}
			k := makeKey(c)
			if _, exists := seen[k]; exists {
				continue
			}
			seen[k] = struct{}{}
			c.ID = fmt.Sprintf("c%d", data.NextCredID)
			data.NextCredID++
			if c.CreatedAt.IsZero() {
				c.CreatedAt = now
			}
			data.Creds = append(data.Creds, c)
			nAdded++
		}

		if nAdded > 0 {
			return s.saveUnlocked(data)
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return nAdded, nil
}
