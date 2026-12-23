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

// StoreData is the on-disk JSON representation of the history database.
type StoreData struct {
	Version    int          `json:"version"`
	NextCredID int          `json:"next_cred_id"`
	NextHostID int          `json:"next_host_id"`
	Creds      []Credential `json:"creds"`
	Hosts      []Host       `json:"hosts"`
}
