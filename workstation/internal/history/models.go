package history

import (
	"errors"
	"strings"
	"time"
)

// Common errors returned by Store operations.
var (
	ErrNotFound = errors.New("record not found")
	ErrInvalid  = errors.New("invalid record")
)

// Cred is an alias for Credential for concise caller signatures.
type Cred = Credential

// Credential represents a captured or engagement-scoped credential.
type Credential struct {
	ID        string    `json:"id"`
	Username  string    `json:"username"`
	Password  string    `json:"password,omitempty"`
	NTHash    string    `json:"nt_hash,omitempty"`
	Domain    string    `json:"domain,omitempty"`
	Service   string    `json:"service,omitempty"`
	Notes     string    `json:"notes,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// Validate checks that the credential has the minimum required fields.
func (c Credential) Validate() error {
	if strings.TrimSpace(c.Username) == "" {
		return errors.New("credential username is required")
	}
	return nil
}

// Host represents a target host discovered or tracked during an engagement.
type Host struct {
	ID        string    `json:"id"`
	IP        string    `json:"ip"`
	Hostname  string    `json:"hostname,omitempty"`
	Role      string    `json:"role,omitempty"`
	OS        string    `json:"os,omitempty"`
	Tags      []string  `json:"tags,omitempty"`
	Notes     string    `json:"notes,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// Validate checks that the host has the minimum required fields.
func (h Host) Validate() error {
	if strings.TrimSpace(h.IP) == "" {
		return errors.New("host IP is required")
	}
	return nil
}

// Pivot represents a network pivot, proxy tunnel, or Kerberos ccache context.
type Pivot struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	Kind       string    `json:"kind"` // socks5 | socks4 | http | ligolo | ssh
	ListenAddr string    `json:"listen_addr,omitempty"`
	TargetCIDR string    `json:"target_cidr,omitempty"`
	Interface  string    `json:"interface,omitempty"`
	Krb5CCName string    `json:"krb5_ccname,omitempty"`
	Notes      string    `json:"notes,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
}

// Validate checks that the pivot has a valid name and kind.
func (p Pivot) Validate() error {
	if strings.TrimSpace(p.Name) == "" {
		return errors.New("pivot name is required")
	}
	switch strings.ToLower(strings.TrimSpace(p.Kind)) {
	case "socks5", "socks4", "http", "ligolo", "ssh":
		return nil
	default:
		return errors.New("pivot kind must be one of: socks5, socks4, http, ligolo, ssh")
	}
}

// Database is an alias for StoreData.
type Database = StoreData

// StoreData is the on-disk JSON representation of the history database.
type StoreData struct {
	Version     int          `json:"version"`
	NextCredID  int          `json:"next_cred_id"`
	NextHostID  int          `json:"next_host_id"`
	NextPivotID int          `json:"next_pivot_id,omitempty"`
	Creds       []Credential `json:"creds"`
	Hosts       []Host       `json:"hosts"`
	Pivots      []Pivot      `json:"pivots,omitempty"`
}
