package sync

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/aits/workstation/internal/closeout"
)

// Options configures encrypted Git-backed team sync for an engagement.
type Options struct {
	Engagement    string
	BaseDir       string
	WorkspacesDir string
	Remote        string
	KeyFile       string
}

// InitResult describes an initialized sync repository and key file.
type InitResult struct {
	RepoDir   string
	KeyFile   string
	Remote    string
	KeyExists bool
}

// PushResult summarizes an encrypted sync push.
type PushResult struct {
	EncryptedPath string
	Committed     bool
	Pushed        bool
}

// PullResult summarizes an encrypted sync pull and union merge.
type PullResult struct {
	HistoryPath string
	Pulled      bool
	AddedHosts  int
	AddedCreds  int
	TotalHosts  int
	TotalCreds  int
}

type historyCred struct {
	ID        string    `json:"id"`
	Username  string    `json:"username"`
	Password  string    `json:"password,omitempty"`
	NTHash    string    `json:"nt_hash,omitempty"`
	Domain    string    `json:"domain,omitempty"`
	Service   string    `json:"service,omitempty"`
	Notes     string    `json:"notes,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

type historyHost struct {
	ID        string    `json:"id"`
	IP        string    `json:"ip"`
	Hostname  string    `json:"hostname,omitempty"`
	Role      string    `json:"role,omitempty"`
	OS        string    `json:"os,omitempty"`
	Notes     string    `json:"notes,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

type historyStore struct {
	Version    int           `json:"version"`
	NextCredID int           `json:"next_cred_id"`
	NextHostID int           `json:"next_host_id"`
	Creds      []historyCred `json:"creds"`
	Hosts      []historyHost `json:"hosts"`
}

func resolvePaths(opts Options) (repoDir, keyFile, histFile string, err error) {
	eng := strings.TrimSpace(opts.Engagement)
	if eng == "" {
		return "", "", "", errors.New("engagement name is required")
	}
	if opts.BaseDir == "" {
		return "", "", "", errors.New("base directory is required")
	}
	repoDir = filepath.Join(opts.BaseDir, "sync", eng)
	keyFile = strings.TrimSpace(opts.KeyFile)
	if keyFile == "" {
		keyFile = filepath.Join(opts.BaseDir, "sync-keys", eng+".key")
	}
	wsDir := opts.WorkspacesDir
	if wsDir == "" {
		wsDir = filepath.Join(opts.BaseDir, "workspaces")
	}
	histFile = filepath.Join(wsDir, eng, ".aits-history.json")
	return repoDir, keyFile, histFile, nil
}

// Init initializes ~/.aits/sync/<name>, writes a strict .gitignore blocking plaintext JSON/keys,
// generates a 0600 32-byte hex key at ~/.aits/sync-keys/<name>.key if missing, and configures remote.
func Init(opts Options) (*InitResult, error) {
	repoDir, keyFile, _, err := resolvePaths(opts)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(keyFile), 0o700); err != nil {
		return nil, fmt.Errorf("create key dir: %w", err)
	}

	keyExisted := false
	if _, statErr := os.Stat(keyFile); statErr == nil {
		keyExisted = true
		if _, err := readKey(keyFile); err != nil {
			return nil, err
		}
	} else if os.IsNotExist(statErr) {
		var raw [32]byte
		if _, err := rand.Read(raw[:]); err != nil {
			return nil, fmt.Errorf("generate sync key: %w", err)
		}
		hexKey := hex.EncodeToString(raw[:]) + "\n"
		if err := os.WriteFile(keyFile, []byte(hexKey), 0o600); err != nil {
			return nil, fmt.Errorf("write sync key %s: %w", keyFile, err)
		}
	} else {
		return nil, statErr
	}

	if err := os.MkdirAll(repoDir, 0o700); err != nil {
		return nil, fmt.Errorf("create sync repo dir: %w", err)
	}
	if _, err := os.Stat(filepath.Join(repoDir, ".git")); os.IsNotExist(err) {
		if _, err := runGit(repoDir, "init"); err != nil {
			return nil, err
		}
	}
	// Ensure repo-local git identity exists so automated sync commits work on fresh hosts.
	if _, err := runGit(repoDir, "config", "--get", "user.name"); err != nil {
		_, _ = runGit(repoDir, "config", "user.name", "aits-sync")
	}
	if _, err := runGit(repoDir, "config", "--get", "user.email"); err != nil {
		_, _ = runGit(repoDir, "config", "user.email", "aits-sync@localhost")
	}

	ignorePath := filepath.Join(repoDir, ".gitignore")
	if err := os.WriteFile(ignorePath, []byte("*.json\n*.key\n"), 0o600); err != nil {
		return nil, fmt.Errorf("write .gitignore: %w", err)
	}

	if remote := strings.TrimSpace(opts.Remote); remote != "" {
		if _, err := runGit(repoDir, "remote", "get-url", "origin"); err == nil {
			if _, err := runGit(repoDir, "remote", "set-url", "origin", remote); err != nil {
				return nil, err
			}
		} else {
			if _, err := runGit(repoDir, "remote", "add", "origin", remote); err != nil {
				return nil, err
			}
		}
	}

	remoteURL, _ := runGit(repoDir, "remote", "get-url", "origin")
	return &InitResult{
		RepoDir:   repoDir,
		KeyFile:   keyFile,
		Remote:    strings.TrimSpace(remoteURL),
		KeyExists: keyExisted,
	}, nil
}

// Push encrypts ~/.aits/workspaces/<name>/.aits-history.json into ~/.aits/sync/<name>/history.enc,
// commits it, and pushes if an origin remote is configured.
func Push(opts Options) (*PushResult, error) {
	repoDir, keyFile, histFile, err := resolvePaths(opts)
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(filepath.Join(repoDir, ".git")); err != nil {
		return nil, fmt.Errorf("sync repo not initialized at %s (run `aits sync init %s`)", repoDir, opts.Engagement)
	}
	key, err := readKey(keyFile)
	if err != nil {
		return nil, err
	}
	plain, err := os.ReadFile(histFile)
	if err != nil {
		return nil, fmt.Errorf("read local history %s: %w", histFile, err)
	}
	enc, err := closeout.EncryptBytes(plain, key)
	if err != nil {
		return nil, fmt.Errorf("encrypt history: %w", err)
	}

	encPath := filepath.Join(repoDir, "history.enc")
	if err := os.WriteFile(encPath, enc, 0o600); err != nil {
		return nil, fmt.Errorf("write %s: %w", encPath, err)
	}

	if _, err := runGit(repoDir, "add", "history.enc", ".gitignore"); err != nil {
		return nil, err
	}
	statusOut, err := runGit(repoDir, "status", "--porcelain")
	if err != nil {
		return nil, err
	}
	committed := false
	if strings.TrimSpace(statusOut) != "" {
		msg := fmt.Sprintf("sync: %s", time.Now().UTC().Format(time.RFC3339))
		if _, err := runGit(repoDir, "commit", "-m", msg); err != nil {
			return nil, err
		}
		committed = true
	}

	pushed := false
	if _, err := runGit(repoDir, "remote", "get-url", "origin"); err == nil {
		if _, err := runGit(repoDir, "push", "-u", "origin", "HEAD"); err != nil {
			return nil, err
		}
		pushed = true
	}

	return &PushResult{
		EncryptedPath: encPath,
		Committed:     committed,
		Pushed:        pushed,
	}, nil
}

// Pull pulls (when origin remote is configured), decrypts history.enc, and performs
// a deterministic union merge into ~/.aits/workspaces/<name>/.aits-history.json.
func Pull(opts Options) (*PullResult, error) {
	repoDir, keyFile, histFile, err := resolvePaths(opts)
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(filepath.Join(repoDir, ".git")); err != nil {
		return nil, fmt.Errorf("sync repo not initialized at %s (run `aits sync init %s`)", repoDir, opts.Engagement)
	}
	key, err := readKey(keyFile)
	if err != nil {
		return nil, err
	}

	pulled := false
	if _, err := runGit(repoDir, "remote", "get-url", "origin"); err == nil {
		if err := pullOrigin(repoDir); err != nil {
			return nil, err
		}
		pulled = true
	}

	encPath := filepath.Join(repoDir, "history.enc")
	encBytes, err := os.ReadFile(encPath)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", encPath, err)
	}
	plainRemote, err := closeout.DecryptBytes(encBytes, key)
	if err != nil {
		return nil, fmt.Errorf("decrypt %s: %w", encPath, err)
	}
	var remote historyStore
	if err := json.Unmarshal(plainRemote, &remote); err != nil {
		return nil, fmt.Errorf("parse remote history: %w", err)
	}

	local := historyStore{Version: 1, NextCredID: 1, NextHostID: 1}
	if rawLocal, err := os.ReadFile(histFile); err == nil && len(bytes.TrimSpace(rawLocal)) > 0 {
		if err := json.Unmarshal(rawLocal, &local); err != nil {
			return nil, fmt.Errorf("parse local history %s: %w", histFile, err)
		}
	} else if err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("read local history %s: %w", histFile, err)
	}

	merged, addedHosts, addedCreds := unionMerge(local, remote)

	if err := os.MkdirAll(filepath.Dir(histFile), 0o750); err != nil {
		return nil, fmt.Errorf("create workspace dir: %w", err)
	}
	outBytes, err := json.MarshalIndent(merged, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal merged history: %w", err)
	}
	outBytes = append(outBytes, '\n')
	tmpFile := histFile + ".tmp"
	if err := os.WriteFile(tmpFile, outBytes, 0o600); err != nil {
		return nil, fmt.Errorf("write temp history: %w", err)
	}
	if err := os.Rename(tmpFile, histFile); err != nil {
		_ = os.Remove(tmpFile)
		return nil, fmt.Errorf("replace history %s: %w", histFile, err)
	}

	return &PullResult{
		HistoryPath: histFile,
		Pulled:      pulled,
		AddedHosts:  addedHosts,
		AddedCreds:  addedCreds,
		TotalHosts:  len(merged.Hosts),
		TotalCreds:  len(merged.Creds),
	}, nil
}

func unionMerge(local, remote historyStore) (historyStore, int, int) {
	if local.Version == 0 {
		local.Version = 1
	}
	if local.NextHostID < 1 {
		local.NextHostID = 1
	}
	if local.NextCredID < 1 {
		local.NextCredID = 1
	}
	if remote.NextHostID > local.NextHostID {
		local.NextHostID = remote.NextHostID
	}
	if remote.NextCredID > local.NextCredID {
		local.NextCredID = remote.NextCredID
	}

	hostByIP := make(map[string]int, len(local.Hosts))
	usedHostIDs := make(map[string]bool, len(local.Hosts))
	for i, h := range local.Hosts {
		ip := strings.TrimSpace(h.IP)
		if ip != "" {
			hostByIP[ip] = i
		}
		if h.ID != "" {
			usedHostIDs[h.ID] = true
			if n := parseNumericIDSuffix(h.ID, "H-"); n >= local.NextHostID {
				local.NextHostID = n + 1
			}
		}
	}

	addedHosts := 0
	for _, rh := range remote.Hosts {
		ip := strings.TrimSpace(rh.IP)
		if ip != "" {
			if idx, ok := hostByIP[ip]; ok {
				if local.Hosts[idx].Hostname == "" {
					local.Hosts[idx].Hostname = rh.Hostname
				}
				if local.Hosts[idx].Role == "" {
					local.Hosts[idx].Role = rh.Role
				}
				if local.Hosts[idx].OS == "" {
					local.Hosts[idx].OS = rh.OS
				}
				if local.Hosts[idx].Notes == "" {
					local.Hosts[idx].Notes = rh.Notes
				}
				continue
			}
		}
		if rh.ID == "" || usedHostIDs[rh.ID] {
			for {
				cand := fmt.Sprintf("H-%d", local.NextHostID)
				local.NextHostID++
				if !usedHostIDs[cand] {
					rh.ID = cand
					break
				}
			}
		}
		usedHostIDs[rh.ID] = true
		if ip != "" {
			hostByIP[ip] = len(local.Hosts)
		}
		local.Hosts = append(local.Hosts, rh)
		addedHosts++
	}

	credKey := func(c historyCred) string {
		return strings.ToLower(strings.TrimSpace(c.Domain)) + "\x00" +
			strings.ToLower(strings.TrimSpace(c.Username)) + "\x00" +
			c.Password + "\x00" + c.NTHash
	}

	credByKey := make(map[string]int, len(local.Creds))
	usedCredIDs := make(map[string]bool, len(local.Creds))
	for i, c := range local.Creds {
		credByKey[credKey(c)] = i
		if c.ID != "" {
			usedCredIDs[c.ID] = true
			if n := parseNumericIDSuffix(c.ID, "C-"); n >= local.NextCredID {
				local.NextCredID = n + 1
			}
		}
	}

	addedCreds := 0
	for _, rc := range remote.Creds {
		k := credKey(rc)
		if idx, ok := credByKey[k]; ok {
			if local.Creds[idx].Service == "" {
				local.Creds[idx].Service = rc.Service
			}
			if local.Creds[idx].Notes == "" {
				local.Creds[idx].Notes = rc.Notes
			}
			continue
		}
		if rc.ID == "" || usedCredIDs[rc.ID] {
			for {
				cand := fmt.Sprintf("C-%d", local.NextCredID)
				local.NextCredID++
				if !usedCredIDs[cand] {
					rc.ID = cand
					break
				}
			}
		}
		usedCredIDs[rc.ID] = true
		credByKey[k] = len(local.Creds)
		local.Creds = append(local.Creds, rc)
		addedCreds++
	}

	return local, addedHosts, addedCreds
}

func parseNumericIDSuffix(id, prefix string) int {
	if !strings.HasPrefix(id, prefix) {
		return 0
	}
	n, err := strconv.Atoi(strings.TrimPrefix(id, prefix))
	if err != nil || n < 0 {
		return 0
	}
	return n
}

func readKey(path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read sync key %s: %w", path, err)
	}
	trimmed := strings.TrimSpace(string(raw))
	decoded, err := hex.DecodeString(trimmed)
	if err != nil || len(decoded) != 32 {
		return nil, fmt.Errorf("invalid sync key %s: expected 32-byte hex key", path)
	}
	return decoded, nil
}

func pullOrigin(repoDir string) error {
	if _, err := runGit(repoDir, "fetch", "origin"); err != nil {
		return err
	}
	branch, _ := runGit(repoDir, "rev-parse", "--abbrev-ref", "HEAD")
	branch = strings.TrimSpace(branch)

	remoteBranch := ""
	if branch != "" && branch != "HEAD" {
		if _, err := runGit(repoDir, "rev-parse", "--verify", "refs/remotes/origin/"+branch); err == nil {
			remoteBranch = "origin/" + branch
		}
	}
	if remoteBranch == "" {
		refsOut, err := runGit(repoDir, "for-each-ref", "--format=%(refname)", "refs/remotes/origin")
		if err == nil {
			for _, line := range strings.Split(refsOut, "\n") {
				ref := strings.TrimSpace(line)
				short := strings.TrimPrefix(ref, "refs/remotes/origin/")
				if short != "" && short != "HEAD" {
					remoteBranch = "origin/" + short
					break
				}
			}
		}
	}
	if remoteBranch == "" {
		return nil // Empty remote repository (no commits pushed yet).
	}

	if _, err := runGit(repoDir, "rev-parse", "--verify", "HEAD"); err != nil {
		short := strings.TrimPrefix(remoteBranch, "origin/")
		_, err := runGit(repoDir, "checkout", "-f", "-B", short, remoteBranch)
		return err
	}
	if _, err := runGit(repoDir, "merge", "--ff-only", remoteBranch); err != nil {
		return err
	}
	return nil
}

func runGit(dir string, args ...string) (string, error) {
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = strings.TrimSpace(stdout.String())
		}
		if msg != "" {
			return "", fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, msg)
		}
		return "", fmt.Errorf("git %s: %w", strings.Join(args, " "), err)
	}
	return stdout.String(), nil
}
