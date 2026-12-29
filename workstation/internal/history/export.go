package history

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// CredEnvVars lists the shell environment variables managed for credentials.
var CredEnvVars = []string{
	"USER",
	"PASSWORD",
	"NT_HASH",
	"DOMAIN",
	"AITS_CRED_ID",
}

// HostEnvVars lists the shell environment variables managed for hosts.
var HostEnvVars = []string{
	"IP",
	"TARGET",
	"HOSTNAME",
	"DC_IP",
	"ROLE",
	"AITS_HOST_ID",
}

// PivotEnvVars lists the shell environment variables managed for pivots and Kerberos.
var PivotEnvVars = []string{
	"AITS_PIVOT",
	"AITS_PIVOT_KIND",
	"AITS_SOCKS_ADDR",
	"AITS_PIVOT_IFACE",
	"AITS_PIVOT_TARGET",
	"PROXYCHAINS_CONF_FILE",
	"KRB5CCNAME",
}

// ShellQuote wraps s in POSIX/zsh-safe single quotes so no command substitution,
// parameter expansion, globbing, or metacharacter injection can occur when eval'd.
// NUL bytes are stripped because POSIX shell variables cannot hold them.
func ShellQuote(s string) string {
	s = strings.ReplaceAll(s, "\x00", "")
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// FishQuote wraps s in Fish-safe single quotes, escaping backslashes and single
// quotes (in Fish, \ escapes \ and ' inside single-quoted strings).
func FishQuote(s string) string {
	s = strings.ReplaceAll(s, "\x00", "")
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `'`, `\'`)
	return "'" + s + "'"
}

// FormatCredEnv returns POSIX/zsh-safe export statements for a credential.
func FormatCredEnv(c Credential) string {
	return formatCredEnvWith(c, false)
}

// FormatCredEnvFish returns Fish-safe `set -gx` statements for a credential.
func FormatCredEnvFish(c Credential) string {
	return formatCredEnvWith(c, true)
}

func formatCredEnvWith(c Credential, fish bool) string {
	var b strings.Builder
	writeVar := func(k, v string) {
		if fish {
			fmt.Fprintf(&b, "set -gx %s %s\n", k, FishQuote(v))
		} else {
			fmt.Fprintf(&b, "export %s=%s\n", k, ShellQuote(v))
		}
	}
	writeVar("USER", c.Username)
	writeVar("PASSWORD", c.Password)
	writeVar("NT_HASH", c.NTHash)
	writeVar("DOMAIN", c.Domain)
	writeVar("AITS_CRED_ID", c.ID)
	return b.String()
}

// FormatHostEnv returns POSIX/zsh-safe export statements for a host.
// DC_IP is exported when the host role is "dc" (case-insensitive).
func FormatHostEnv(h Host) string {
	return formatHostEnvWith(h, false)
}

// FormatHostEnvFish returns Fish-safe `set -gx` statements for a host.
func FormatHostEnvFish(h Host) string {
	return formatHostEnvWith(h, true)
}

func formatHostEnvWith(h Host, fish bool) string {
	target := h.IP
	if target == "" {
		target = h.Hostname
	}
	var b strings.Builder
	writeVar := func(k, v string) {
		if fish {
			fmt.Fprintf(&b, "set -gx %s %s\n", k, FishQuote(v))
		} else {
			fmt.Fprintf(&b, "export %s=%s\n", k, ShellQuote(v))
		}
	}
	writeVar("IP", h.IP)
	writeVar("TARGET", target)
	writeVar("HOSTNAME", h.Hostname)
	if isDCRole(h.Role) {
		writeVar("DC_IP", h.IP)
	}
	writeVar("ROLE", h.Role)
	writeVar("AITS_HOST_ID", h.ID)
	return b.String()
}

func isDCRole(role string) bool {
	for _, part := range strings.Split(role, ",") {
		if strings.EqualFold(strings.TrimSpace(part), "dc") {
			return true
		}
	}
	return false
}

// ExportPivotShell returns POSIX/zsh-safe export statements for a pivot and optional
// proxychains config path and KRB5CCNAME.
func ExportPivotShell(p Pivot, proxychainsPath string) string {
	return exportPivotShellWith(p, proxychainsPath, false)
}

// ExportPivotShellFish returns Fish-safe `set -gx` statements for a pivot.
func ExportPivotShellFish(p Pivot, proxychainsPath string) string {
	return exportPivotShellWith(p, proxychainsPath, true)
}

func exportPivotShellWith(p Pivot, proxychainsPath string, fish bool) string {
	var b strings.Builder
	writeVar := func(k, v string) {
		if fish {
			fmt.Fprintf(&b, "set -gx %s %s\n", k, FishQuote(v))
		} else {
			fmt.Fprintf(&b, "export %s=%s\n", k, ShellQuote(v))
		}
	}
	writeVar("AITS_PIVOT", p.Name)
	writeVar("AITS_PIVOT_KIND", p.Kind)
	writeVar("AITS_SOCKS_ADDR", p.ListenAddr)
	writeVar("AITS_PIVOT_IFACE", p.Interface)
	writeVar("AITS_PIVOT_TARGET", p.TargetCIDR)
	if proxychainsPath != "" {
		writeVar("PROXYCHAINS_CONF_FILE", proxychainsPath)
	}
	if p.Krb5CCName != "" {
		writeVar("KRB5CCNAME", p.Krb5CCName)
	}
	return b.String()
}

// ExportProxychainsConf renders a proxychains4.conf containing socks5/socks4/http
// proxy pivots with valid ListenAddr host:port entries.
func ExportProxychainsConf(pivots []Pivot) string {
	var b strings.Builder
	b.WriteString("strict_chain\n")
	b.WriteString("proxy_dns\n")
	b.WriteString("tcp_read_time_out 15000\n")
	b.WriteString("tcp_connect_time_out 8000\n\n")
	b.WriteString("[ProxyList]\n")
	for _, p := range pivots {
		kind := strings.ToLower(strings.TrimSpace(p.Kind))
		if kind != "socks5" && kind != "socks4" && kind != "http" {
			continue
		}
		host, port, ok := parseProxyListenAddr(p.ListenAddr)
		if !ok {
			continue
		}
		fmt.Fprintf(&b, "%s %s %s\n", kind, host, port)
	}
	return b.String()
}

func parseProxyListenAddr(addr string) (host, port string, ok bool) {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return "", "", false
	}
	h, p, err := net.SplitHostPort(addr)
	if err != nil {
		return "", "", false
	}
	h = sanitizeHostsToken(h)
	if h == "" {
		h = "127.0.0.1"
	}
	pn, err := strconv.Atoi(p)
	if err != nil || pn < 1 || pn > 65535 {
		return "", "", false
	}
	return h, strconv.Itoa(pn), true
}

// UnsetShell is an alias for FormatUnset for POSIX/zsh-safe unset statements.
func UnsetShell(scope string) (string, error) {
	return FormatUnset(scope)
}

// FormatUnset returns POSIX/zsh-safe unset statements for the given scope
// ("creds", "hosts", "pivots", or "" / "all" for all).
func FormatUnset(scope string) (string, error) {
	return formatUnsetWith(scope, false)
}

// FormatUnsetFish returns Fish-safe `set -e` statements for the given scope.
func FormatUnsetFish(scope string) (string, error) {
	return formatUnsetWith(scope, true)
}

func formatUnsetWith(scope string, fish bool) (string, error) {
	prefix := "unset "
	if fish {
		prefix = "set -e "
	}
	switch strings.ToLower(strings.TrimSpace(scope)) {
	case "creds", "cred":
		return prefix + strings.Join(CredEnvVars, " ") + "\n", nil
	case "hosts", "host":
		return prefix + strings.Join(HostEnvVars, " ") + "\n", nil
	case "pivots", "pivot":
		return prefix + strings.Join(PivotEnvVars, " ") + "\n", nil
	case "", "all":
		all := make([]string, 0, len(CredEnvVars)+len(HostEnvVars)+len(PivotEnvVars))
		all = append(all, CredEnvVars...)
		all = append(all, HostEnvVars...)
		all = append(all, PivotEnvVars...)
		return prefix + strings.Join(all, " ") + "\n", nil
	default:
		return "", fmt.Errorf("unknown unset scope %q (expected creds, hosts, pivots, or all)", scope)
	}
}

// ExportCredsJSON marshals credentials as indented JSON.
func ExportCredsJSON(creds []Credential) ([]byte, error) {
	if creds == nil {
		creds = []Credential{}
	}
	b, err := json.MarshalIndent(creds, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// ExportHostsJSON marshals hosts as indented JSON.
func ExportHostsJSON(hosts []Host) ([]byte, error) {
	if hosts == nil {
		hosts = []Host{}
	}
	b, err := json.MarshalIndent(hosts, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// ExportPivotsJSON marshals pivots as indented JSON.
func ExportPivotsJSON(pivots []Pivot) ([]byte, error) {
	if pivots == nil {
		pivots = []Pivot{}
	}
	b, err := json.MarshalIndent(pivots, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// ExportCredsCSV renders credentials as RFC 4180 CSV.
func ExportCredsCSV(creds []Credential) (string, error) {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	if err := w.Write([]string{"id", "username", "password", "nt_hash", "domain", "service", "notes", "created_at"}); err != nil {
		return "", err
	}
	for _, c := range creds {
		row := []string{
			c.ID,
			c.Username,
			c.Password,
			c.NTHash,
			c.Domain,
			c.Service,
			c.Notes,
			formatTime(c.CreatedAt),
		}
		if err := w.Write(row); err != nil {
			return "", err
		}
	}
	w.Flush()
	return buf.String(), w.Error()
}

// ExportHostsCSV renders hosts as RFC 4180 CSV.
func ExportHostsCSV(hosts []Host) (string, error) {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	if err := w.Write([]string{"id", "ip", "hostname", "role", "os", "tags", "notes", "created_at"}); err != nil {
		return "", err
	}
	for _, h := range hosts {
		row := []string{
			h.ID,
			h.IP,
			h.Hostname,
			h.Role,
			h.OS,
			strings.Join(h.Tags, ","),
			h.Notes,
			formatTime(h.CreatedAt),
		}
		if err := w.Write(row); err != nil {
			return "", err
		}
	}
	w.Flush()
	return buf.String(), w.Error()
}

// ExportEtcHosts renders hosts in /etc/hosts format: "<ip>\t<hostname>".
// Entries missing either an IP or hostname are skipped. Newlines/tabs in fields
// are sanitized to prevent line injection.
func ExportEtcHosts(hosts []Host) string {
	var b strings.Builder
	for _, h := range hosts {
		ip := sanitizeHostsToken(h.IP)
		hostname := sanitizeHostsToken(h.Hostname)
		if ip == "" || hostname == "" {
			continue
		}
		role := sanitizeHostsComment(h.Role)
		if role != "" {
			fmt.Fprintf(&b, "%s\t%s # %s\n", ip, hostname, role)
		} else {
			fmt.Fprintf(&b, "%s\t%s\n", ip, hostname)
		}
	}
	return b.String()
}

func sanitizeHostsToken(s string) string {
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return ""
	}
	return fields[0]
}

func sanitizeHostsComment(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.TrimSpace(s)
}

func formatTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}
