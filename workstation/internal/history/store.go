package history

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	// EnvHistoryFile overrides the default history store path.
	EnvHistoryFile = "AITS_HISTORY_FILE"

	defaultWorkspaceDir = "/workspace"
	defaultFileName     = ".aits-history.json"
	storeVersion        = 1
	fileMode            = 0o600
	dirMode             = 0o700
)

// DefaultStorePath resolves the default history store path:
//  1. $AITS_HISTORY_FILE if set
//  2. /workspace/.aits-history.json if /workspace exists and is a directory
//  3. ./.aits-history.json otherwise
func DefaultStorePath() string {
	return resolveDefaultStorePath(os.Getenv, os.Stat)
}

func resolveDefaultStorePath(getenv func(string) string, stat func(string) (os.FileInfo, error)) string {
	if p := strings.TrimSpace(getenv(EnvHistoryFile)); p != "" {
		return p
	}
	if fi, err := stat(defaultWorkspaceDir); err == nil && fi.IsDir() {
		return filepath.Join(defaultWorkspaceDir, defaultFileName)
	}
	return filepath.Join(".", defaultFileName)
}

// Store manages atomic, file-locked persistence of credentials and hosts.
type Store struct {
	path string
	mu   sync.Mutex
}

// NewStore creates a Store backed by path. If path is empty, DefaultStorePath() is used.
func NewStore(path string) *Store {
	if strings.TrimSpace(path) == "" {
		path = DefaultStorePath()
	}
	return &Store{path: path}
}

// Path returns the filesystem path of the store.
func (s *Store) Path() string {
	return s.path
}

// Update runs fn against the loaded StoreData under an exclusive flock and atomically persists changes.
func (s *Store) Update(fn func(*StoreData) error) error {
	return s.withLock(true, func() error {
		data, err := s.loadUnlocked()
		if err != nil {
			return err
		}
		if err := fn(data); err != nil {
			return err
		}
		return s.saveUnlocked(data)
	})
}

// ReadRaw returns the raw on-disk JSON bytes under a shared flock.
func (s *Store) ReadRaw() ([]byte, error) {
	var raw []byte
	err := s.withLock(false, func() error {
		var rErr error
		raw, rErr = os.ReadFile(s.path)
		return rErr
	})
	return raw, err
}

// withLock acquires both an in-process mutex and an OS-level advisory flock
// on a sidecar lockfile so atomic rename replacement never races with locking.
func (s *Store) withLock(exclusive bool, fn func() error) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, dirMode); err != nil {
		return fmt.Errorf("create store directory: %w", err)
	}

	lockPath := s.path + ".lock"
	lockFile, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, fileMode)
	if err != nil {
		return fmt.Errorf("open lock file: %w", err)
	}
	defer lockFile.Close()

	lockType := syscall.LOCK_SH
	if exclusive {
		lockType = syscall.LOCK_EX
	}
	for {
		err = syscall.Flock(int(lockFile.Fd()), lockType)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			return fmt.Errorf("flock %s: %w", lockPath, err)
		}
		break
	}
	defer func() {
		_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
	}()

	return fn()
}

func (s *Store) loadUnlocked() (*StoreData, error) {
	raw, err := os.ReadFile(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &StoreData{
				Version:     storeVersion,
				NextCredID:  1,
				NextHostID:  1,
				NextPivotID: 1,
				Creds:       []Credential{},
				Hosts:       []Host{},
				Pivots:      []Pivot{},
			}, nil
		}
		return nil, fmt.Errorf("read store: %w", err)
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return &StoreData{
			Version:     storeVersion,
			NextCredID:  1,
			NextHostID:  1,
			NextPivotID: 1,
			Creds:       []Credential{},
			Hosts:       []Host{},
			Pivots:      []Pivot{},
		}, nil
	}

	var data StoreData
	if err := json.Unmarshal(raw, &data); err != nil {
		return nil, fmt.Errorf("decode store JSON: %w", err)
	}
	if data.Version == 0 {
		data.Version = storeVersion
	}
	if data.Creds == nil {
		data.Creds = []Credential{}
	}
	if data.Hosts == nil {
		data.Hosts = []Host{}
	}
	if data.Pivots == nil {
		data.Pivots = []Pivot{}
	}
	if data.NextCredID < 1 {
		data.NextCredID = nextIDFromCreds(data.Creds)
	}
	if data.NextHostID < 1 {
		data.NextHostID = nextIDFromHosts(data.Hosts)
	}
	if data.NextPivotID < 1 {
		data.NextPivotID = nextIDFromPivots(data.Pivots)
	}
	return &data, nil
}

func (s *Store) saveUnlocked(data *StoreData) error {
	data.Version = storeVersion
	encoded, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return fmt.Errorf("encode store JSON: %w", err)
	}
	encoded = append(encoded, '\n')

	dir := filepath.Dir(s.path)
	tmp, err := os.CreateTemp(dir, ".aits-history-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(fileMode); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if _, err := tmp.Write(encoded); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Rename(tmpPath, s.path); err != nil {
		return fmt.Errorf("atomic rename store: %w", err)
	}
	cleanup = false
	return nil
}

func nextIDFromCreds(creds []Credential) int {
	maxID := 0
	for _, c := range creds {
		if n := parseNumericSuffix(c.ID, "c"); n > maxID {
			maxID = n
		}
	}
	return maxID + 1
}

func nextIDFromHosts(hosts []Host) int {
	maxID := 0
	for _, h := range hosts {
		if n := parseNumericSuffix(h.ID, "h"); n > maxID {
			maxID = n
		}
	}
	return maxID + 1
}

func nextIDFromPivots(pivots []Pivot) int {
	maxID := 0
	for _, p := range pivots {
		if n := parseNumericSuffix(p.ID, "p"); n > maxID {
			maxID = n
		}
	}
	return maxID + 1
}

func parseNumericSuffix(id, prefix string) int {
	trimmed := strings.TrimPrefix(id, prefix)
	n, err := strconv.Atoi(trimmed)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

// AddCred validates and persists a new credential.
func (s *Store) AddCred(c Credential) (Credential, error) {
	if err := c.Validate(); err != nil {
		return Credential{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	var created Credential
	err := s.withLock(true, func() error {
		data, err := s.loadUnlocked()
		if err != nil {
			return err
		}
		if strings.TrimSpace(c.ID) == "" {
			c.ID = fmt.Sprintf("c%d", data.NextCredID)
			data.NextCredID++
		} else {
			for _, existing := range data.Creds {
				if existing.ID == c.ID {
					return fmt.Errorf("%w: duplicate credential ID %q", ErrInvalid, c.ID)
				}
			}
			if n := parseNumericSuffix(c.ID, "c"); n >= data.NextCredID {
				data.NextCredID = n + 1
			}
		}
		if c.CreatedAt.IsZero() {
			c.CreatedAt = time.Now().UTC()
		}
		data.Creds = append(data.Creds, c)
		if err := s.saveUnlocked(data); err != nil {
			return err
		}
		created = c
		return nil
	})
	return created, err
}

// ListCreds returns all credentials matching the optional case-insensitive filter.
func (s *Store) ListCreds(filter string) ([]Credential, error) {
	var out []Credential
	err := s.withLock(false, func() error {
		data, err := s.loadUnlocked()
		if err != nil {
			return err
		}
		q := strings.ToLower(strings.TrimSpace(filter))
		out = make([]Credential, 0, len(data.Creds))
		for _, c := range data.Creds {
			if q == "" || matchesCred(c, q) {
				out = append(out, c)
			}
		}
		return nil
	})
	return out, err
}

func matchesCred(c Credential, q string) bool {
	fields := []string{c.ID, c.Username, c.Domain, c.Service, c.Notes}
	for _, f := range fields {
		if strings.Contains(strings.ToLower(f), q) {
			return true
		}
	}
	return false
}

// GetCred retrieves a credential by ID.
func (s *Store) GetCred(id string) (Credential, error) {
	var found Credential
	err := s.withLock(false, func() error {
		data, err := s.loadUnlocked()
		if err != nil {
			return err
		}
		for _, c := range data.Creds {
			if c.ID == id {
				found = c
				return nil
			}
		}
		return fmt.Errorf("%w: credential %q", ErrNotFound, id)
	})
	return found, err
}

// UpdateCred replaces an existing credential matching c.ID.
func (s *Store) UpdateCred(c Credential) (Credential, error) {
	if strings.TrimSpace(c.ID) == "" {
		return Credential{}, fmt.Errorf("%w: credential ID is required", ErrInvalid)
	}
	if err := c.Validate(); err != nil {
		return Credential{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	var updated Credential
	err := s.withLock(true, func() error {
		data, err := s.loadUnlocked()
		if err != nil {
			return err
		}
		for i, existing := range data.Creds {
			if existing.ID == c.ID {
				if c.CreatedAt.IsZero() {
					c.CreatedAt = existing.CreatedAt
				}
				data.Creds[i] = c
				if err := s.saveUnlocked(data); err != nil {
					return err
				}
				updated = c
				return nil
			}
		}
		return fmt.Errorf("%w: credential %q", ErrNotFound, c.ID)
	})
	return updated, err
}

// DeleteCred removes a credential by ID.
func (s *Store) DeleteCred(id string) error {
	return s.withLock(true, func() error {
		data, err := s.loadUnlocked()
		if err != nil {
			return err
		}
		for i, existing := range data.Creds {
			if existing.ID == id {
				data.Creds = append(data.Creds[:i], data.Creds[i+1:]...)
				return s.saveUnlocked(data)
			}
		}
		return fmt.Errorf("%w: credential %q", ErrNotFound, id)
	})
}

// AddHost validates and persists a new host.
func (s *Store) AddHost(h Host) (Host, error) {
	if err := h.Validate(); err != nil {
		return Host{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	var created Host
	err := s.withLock(true, func() error {
		data, err := s.loadUnlocked()
		if err != nil {
			return err
		}
		if strings.TrimSpace(h.ID) == "" {
			h.ID = fmt.Sprintf("h%d", data.NextHostID)
			data.NextHostID++
		} else {
			for _, existing := range data.Hosts {
				if existing.ID == h.ID {
					return fmt.Errorf("%w: duplicate host ID %q", ErrInvalid, h.ID)
				}
			}
			if n := parseNumericSuffix(h.ID, "h"); n >= data.NextHostID {
				data.NextHostID = n + 1
			}
		}
		if h.CreatedAt.IsZero() {
			h.CreatedAt = time.Now().UTC()
		}
		data.Hosts = append(data.Hosts, h)
		if err := s.saveUnlocked(data); err != nil {
			return err
		}
		created = h
		return nil
	})
	return created, err
}

// ListHosts returns all hosts matching the optional case-insensitive filter.
func (s *Store) ListHosts(filter string) ([]Host, error) {
	var out []Host
	err := s.withLock(false, func() error {
		data, err := s.loadUnlocked()
		if err != nil {
			return err
		}
		q := strings.ToLower(strings.TrimSpace(filter))
		out = make([]Host, 0, len(data.Hosts))
		for _, h := range data.Hosts {
			if q == "" || matchesHost(h, q) {
				out = append(out, h)
			}
		}
		return nil
	})
	return out, err
}

func matchesHost(h Host, q string) bool {
	fields := []string{h.ID, h.IP, h.Hostname, h.Role, h.OS, h.Notes}
	for _, f := range fields {
		if strings.Contains(strings.ToLower(f), q) {
			return true
		}
	}
	for _, t := range h.Tags {
		if strings.Contains(strings.ToLower(t), q) {
			return true
		}
	}
	return false
}

// GetHost retrieves a host by ID.
func (s *Store) GetHost(id string) (Host, error) {
	var found Host
	err := s.withLock(false, func() error {
		data, err := s.loadUnlocked()
		if err != nil {
			return err
		}
		for _, h := range data.Hosts {
			if h.ID == id {
				found = h
				return nil
			}
		}
		return fmt.Errorf("%w: host %q", ErrNotFound, id)
	})
	return found, err
}

// UpdateHost replaces an existing host matching h.ID.
func (s *Store) UpdateHost(h Host) (Host, error) {
	if strings.TrimSpace(h.ID) == "" {
		return Host{}, fmt.Errorf("%w: host ID is required", ErrInvalid)
	}
	if err := h.Validate(); err != nil {
		return Host{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	var updated Host
	err := s.withLock(true, func() error {
		data, err := s.loadUnlocked()
		if err != nil {
			return err
		}
		for i, existing := range data.Hosts {
			if existing.ID == h.ID {
				if h.CreatedAt.IsZero() {
					h.CreatedAt = existing.CreatedAt
				}
				data.Hosts[i] = h
				if err := s.saveUnlocked(data); err != nil {
					return err
				}
				updated = h
				return nil
			}
		}
		return fmt.Errorf("%w: host %q", ErrNotFound, h.ID)
	})
	return updated, err
}

// DeleteHost removes a host by ID.
func (s *Store) DeleteHost(id string) error {
	return s.withLock(true, func() error {
		data, err := s.loadUnlocked()
		if err != nil {
			return err
		}
		for i, existing := range data.Hosts {
			if existing.ID == id {
				data.Hosts = append(data.Hosts[:i], data.Hosts[i+1:]...)
				return s.saveUnlocked(data)
			}
		}
		return fmt.Errorf("%w: host %q", ErrNotFound, id)
	})
}

// AddPivot validates and persists a new pivot.
func (s *Store) AddPivot(p Pivot) (Pivot, error) {
	if err := p.Validate(); err != nil {
		return Pivot{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	p.Kind = strings.ToLower(strings.TrimSpace(p.Kind))
	p.Name = strings.TrimSpace(p.Name)
	var created Pivot
	err := s.withLock(true, func() error {
		data, err := s.loadUnlocked()
		if err != nil {
			return err
		}
		if strings.TrimSpace(p.ID) == "" {
			p.ID = fmt.Sprintf("p%d", data.NextPivotID)
			data.NextPivotID++
		} else {
			for _, existing := range data.Pivots {
				if existing.ID == p.ID {
					return fmt.Errorf("%w: duplicate pivot ID %q", ErrInvalid, p.ID)
				}
			}
			if n := parseNumericSuffix(p.ID, "p"); n >= data.NextPivotID {
				data.NextPivotID = n + 1
			}
		}
		if p.CreatedAt.IsZero() {
			p.CreatedAt = time.Now().UTC()
		}
		data.Pivots = append(data.Pivots, p)
		if err := s.saveUnlocked(data); err != nil {
			return err
		}
		created = p
		return nil
	})
	return created, err
}

// ListPivots returns all pivots matching the optional case-insensitive filter.
func (s *Store) ListPivots(filter string) ([]Pivot, error) {
	var out []Pivot
	err := s.withLock(false, func() error {
		data, err := s.loadUnlocked()
		if err != nil {
			return err
		}
		q := strings.ToLower(strings.TrimSpace(filter))
		out = make([]Pivot, 0, len(data.Pivots))
		for _, p := range data.Pivots {
			if q == "" || matchesPivot(p, q) {
				out = append(out, p)
			}
		}
		return nil
	})
	return out, err
}

func matchesPivot(p Pivot, q string) bool {
	fields := []string{p.ID, p.Name, p.Kind, p.ListenAddr, p.TargetCIDR, p.Interface, p.Krb5CCName, p.Notes}
	for _, f := range fields {
		if strings.Contains(strings.ToLower(f), q) {
			return true
		}
	}
	return false
}

// FindPivot retrieves a pivot by ID or case-insensitive name.
func (s *Store) FindPivot(idOrName string) (Pivot, error) {
	var found Pivot
	err := s.withLock(false, func() error {
		data, err := s.loadUnlocked()
		if err != nil {
			return err
		}
		if idx := findPivotIndex(data.Pivots, idOrName); idx >= 0 {
			found = data.Pivots[idx]
			return nil
		}
		return fmt.Errorf("%w: pivot %q", ErrNotFound, idOrName)
	})
	return found, err
}

// UpdatePivot replaces an existing pivot matching p.ID.
func (s *Store) UpdatePivot(p Pivot) (Pivot, error) {
	if strings.TrimSpace(p.ID) == "" {
		return Pivot{}, fmt.Errorf("%w: pivot ID is required", ErrInvalid)
	}
	if err := p.Validate(); err != nil {
		return Pivot{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	p.Kind = strings.ToLower(strings.TrimSpace(p.Kind))
	p.Name = strings.TrimSpace(p.Name)
	var updated Pivot
	err := s.withLock(true, func() error {
		data, err := s.loadUnlocked()
		if err != nil {
			return err
		}
		for i, existing := range data.Pivots {
			if existing.ID == p.ID {
				if p.CreatedAt.IsZero() {
					p.CreatedAt = existing.CreatedAt
				}
				data.Pivots[i] = p
				if err := s.saveUnlocked(data); err != nil {
					return err
				}
				updated = p
				return nil
			}
		}
		return fmt.Errorf("%w: pivot %q", ErrNotFound, p.ID)
	})
	return updated, err
}

// RemovePivot removes a pivot by ID or case-insensitive name.
func (s *Store) RemovePivot(idOrName string) error {
	return s.withLock(true, func() error {
		data, err := s.loadUnlocked()
		if err != nil {
			return err
		}
		idx := findPivotIndex(data.Pivots, idOrName)
		if idx < 0 {
			return fmt.Errorf("%w: pivot %q", ErrNotFound, idOrName)
		}
		data.Pivots = append(data.Pivots[:idx], data.Pivots[idx+1:]...)
		return s.saveUnlocked(data)
	})
}

func findPivotIndex(pivots []Pivot, idOrName string) int {
	q := strings.TrimSpace(idOrName)
	for i, p := range pivots {
		if p.ID == q {
			return i
		}
	}
	for i, p := range pivots {
		if strings.EqualFold(p.Name, q) {
			return i
		}
	}
	return -1
}
