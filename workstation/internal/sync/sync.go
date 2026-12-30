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
	"github.com/aits/workstation/internal/history"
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
	AddedPivots int
	TotalHosts  int
	TotalCreds  int
	TotalPivots int
}

func validateEngagement(eng string) error {
	if eng == "" {
		return errors.New("engagement name is required")
	}
	if eng == "." || eng == ".." || strings.Contains(eng, "..") || strings.ContainsAny(eng, `/\`) || strings.ContainsRune(eng, '\x00') {
		return fmt.Errorf("invalid engagement name %q: path traversal not allowed", eng)
	}
	return nil
}

func resolvePaths(opts Options) (repoDir, keyFile, histFile string, err error) {
	eng := strings.TrimSpace(opts.Engagement)
	if err := validateEngagement(eng); err != nil {
		return "", "", "", err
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
		if _, err := runGit(repoDir, "init", "-b", "main"); err != nil {
			if _, initErr := runGit(repoDir, "init"); initErr != nil {
				return nil, initErr
			}
			if _, symErr := runGit(repoDir, "symbolic-ref", "HEAD", "refs/heads/main"); symErr != nil {
				return nil, symErr
			}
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
			if _, err := runGit(repoDir, "remote", "set-url", "origin", "--", remote); err != nil {
				return nil, err
			}
		} else {
			if _, err := runGit(repoDir, "remote", "add", "origin", "--", remote); err != nil {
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
	store := history.NewStore(histFile)
	plain, err := store.ReadRaw()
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
// If local and remote branches diverged, Pull resolves the divergence automatically by
// decrypting origin/<branch>:history.enc, union-merging with local history, resetting to
// origin/<branch>, and committing the merged ciphertext so a subsequent Push always converges.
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
	diverged := false
	remoteBranch := ""
	if _, err := runGit(repoDir, "remote", "get-url", "origin"); err == nil {
		var pullErr error
		remoteBranch, diverged, pullErr = pullOrigin(repoDir)
		if pullErr != nil {
			return nil, pullErr
		}
		pulled = true
	}

	encPath := filepath.Join(repoDir, "history.enc")
	var encBytes []byte
	if diverged {
		encBytes, err = runGitBytes(repoDir, "show", remoteBranch+":history.enc")
		if err != nil {
			return nil, fmt.Errorf("read remote %s:history.enc: %w", remoteBranch, err)
		}
	} else {
		encBytes, err = os.ReadFile(encPath)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", encPath, err)
		}
	}

	plainRemote, err := closeout.DecryptBytes(encBytes, key)
	if err != nil {
		return nil, fmt.Errorf("decrypt remote history: %w", err)
	}
	var remote history.StoreData
	if err := json.Unmarshal(plainRemote, &remote); err != nil {
		return nil, fmt.Errorf("parse remote history: %w", err)
	}

	store := history.NewStore(histFile)
	var addedHosts, addedCreds, addedPivots int
	var totalHosts, totalCreds, totalPivots int
	if err := store.Update(func(local *history.StoreData) error {
		var merged history.StoreData
		merged, addedHosts, addedCreds, addedPivots = unionMerge(*local, remote)
		*local = merged
		totalHosts = len(merged.Hosts)
		totalCreds = len(merged.Creds)
		totalPivots = len(merged.Pivots)
		return nil
	}); err != nil {
		return nil, fmt.Errorf("merge local history %s: %w", histFile, err)
	}

	if diverged {
		if _, err := runGit(repoDir, "reset", "--hard", remoteBranch); err != nil {
			return nil, err
		}
		mergedPlain, err := store.ReadRaw()
		if err != nil {
			return nil, fmt.Errorf("read merged history %s: %w", histFile, err)
		}
		mergedEnc, err := closeout.EncryptBytes(mergedPlain, key)
		if err != nil {
			return nil, fmt.Errorf("encrypt merged history: %w", err)
		}
		if err := os.WriteFile(encPath, mergedEnc, 0o600); err != nil {
			return nil, fmt.Errorf("write %s: %w", encPath, err)
		}
		ignorePath := filepath.Join(repoDir, ".gitignore")
		if err := os.WriteFile(ignorePath, []byte("*.json\n*.key\n"), 0o600); err != nil {
			return nil, fmt.Errorf("write .gitignore: %w", err)
		}
		if _, err := runGit(repoDir, "add", "history.enc", ".gitignore"); err != nil {
			return nil, err
		}
		statusOut, err := runGit(repoDir, "status", "--porcelain")
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(statusOut) != "" {
			msg := fmt.Sprintf("sync: merge %s", time.Now().UTC().Format(time.RFC3339))
			if _, err := runGit(repoDir, "commit", "-m", msg); err != nil {
				return nil, err
			}
		}
	}

	return &PullResult{
		HistoryPath: histFile,
		Pulled:      pulled,
		AddedHosts:  addedHosts,
		AddedCreds:  addedCreds,
		AddedPivots: addedPivots,
		TotalHosts:  totalHosts,
		TotalCreds:  totalCreds,
		TotalPivots: totalPivots,
	}, nil
}

func unionMerge(local, remote history.StoreData) (history.StoreData, int, int, int) {
	if local.Version == 0 {
		local.Version = 1
	}
	if local.Creds == nil {
		local.Creds = []history.Credential{}
	}
	if local.Hosts == nil {
		local.Hosts = []history.Host{}
	}
	if local.Pivots == nil {
		local.Pivots = []history.Pivot{}
	}
	if local.NextHostID < 1 {
		local.NextHostID = 1
	}
	if local.NextCredID < 1 {
		local.NextCredID = 1
	}
	if local.NextPivotID < 1 {
		local.NextPivotID = 1
	}
	if remote.NextHostID > local.NextHostID {
		local.NextHostID = remote.NextHostID
	}
	if remote.NextCredID > local.NextCredID {
		local.NextCredID = remote.NextCredID
	}
	if remote.NextPivotID > local.NextPivotID {
		local.NextPivotID = remote.NextPivotID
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
			if n := parseNumericIDSuffix(h.ID, "h", "H-"); n >= local.NextHostID {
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
				for _, tag := range rh.Tags {
					local.Hosts[idx].Tags = appendUniqueTag(local.Hosts[idx].Tags, strings.TrimSpace(tag))
				}
				continue
			}
		}
		if rh.ID == "" || usedHostIDs[rh.ID] {
			for {
				cand := fmt.Sprintf("h%d", local.NextHostID)
				local.NextHostID++
				if !usedHostIDs[cand] {
					rh.ID = cand
					break
				}
			}
		} else if n := parseNumericIDSuffix(rh.ID, "h", "H-"); n >= local.NextHostID {
			local.NextHostID = n + 1
		}
		usedHostIDs[rh.ID] = true
		if ip != "" {
			hostByIP[ip] = len(local.Hosts)
		}
		local.Hosts = append(local.Hosts, rh)
		addedHosts++
	}

	credKey := func(c history.Credential) string {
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
			if n := parseNumericIDSuffix(c.ID, "c", "C-"); n >= local.NextCredID {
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
				cand := fmt.Sprintf("c%d", local.NextCredID)
				local.NextCredID++
				if !usedCredIDs[cand] {
					rc.ID = cand
					break
				}
			}
		} else if n := parseNumericIDSuffix(rc.ID, "c", "C-"); n >= local.NextCredID {
			local.NextCredID = n + 1
		}
		usedCredIDs[rc.ID] = true
		credByKey[k] = len(local.Creds)
		local.Creds = append(local.Creds, rc)
		addedCreds++
	}

	pivotKey := func(p history.Pivot) string {
		name := strings.ToLower(strings.TrimSpace(p.Name))
		if name != "" {
			return "name:" + name
		}
		return "kind:" + strings.ToLower(strings.TrimSpace(p.Kind)) + "\x00" +
			strings.TrimSpace(p.ListenAddr) + "\x00" + strings.TrimSpace(p.Interface)
	}

	pivotByKey := make(map[string]int, len(local.Pivots))
	usedPivotIDs := make(map[string]bool, len(local.Pivots))
	for i, p := range local.Pivots {
		pivotByKey[pivotKey(p)] = i
		if p.ID != "" {
			usedPivotIDs[p.ID] = true
			if n := parseNumericIDSuffix(p.ID, "p", "P-"); n >= local.NextPivotID {
				local.NextPivotID = n + 1
			}
		}
	}

	addedPivots := 0
	for _, rp := range remote.Pivots {
		k := pivotKey(rp)
		if idx, ok := pivotByKey[k]; ok {
			if local.Pivots[idx].ListenAddr == "" {
				local.Pivots[idx].ListenAddr = rp.ListenAddr
			}
			if local.Pivots[idx].TargetCIDR == "" {
				local.Pivots[idx].TargetCIDR = rp.TargetCIDR
			}
			if local.Pivots[idx].Interface == "" {
				local.Pivots[idx].Interface = rp.Interface
			}
			if local.Pivots[idx].Krb5CCName == "" {
				local.Pivots[idx].Krb5CCName = rp.Krb5CCName
			}
			if local.Pivots[idx].Notes == "" {
				local.Pivots[idx].Notes = rp.Notes
			}
			continue
		}
		if rp.ID == "" || usedPivotIDs[rp.ID] {
			for {
				cand := fmt.Sprintf("p%d", local.NextPivotID)
				local.NextPivotID++
				if !usedPivotIDs[cand] {
					rp.ID = cand
					break
				}
			}
		} else if n := parseNumericIDSuffix(rp.ID, "p", "P-"); n >= local.NextPivotID {
			local.NextPivotID = n + 1
		}
		usedPivotIDs[rp.ID] = true
		pivotByKey[k] = len(local.Pivots)
		local.Pivots = append(local.Pivots, rp)
		addedPivots++
	}

	return local, addedHosts, addedCreds, addedPivots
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

func parseNumericIDSuffix(id string, prefixes ...string) int {
	for _, prefix := range prefixes {
		if !strings.HasPrefix(id, prefix) {
			continue
		}
		n, err := strconv.Atoi(strings.TrimPrefix(id, prefix))
		if err == nil && n >= 0 {
			return n
		}
	}
	return 0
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

func pullOrigin(repoDir string) (remoteBranch string, diverged bool, err error) {
	if _, err := runGit(repoDir, "fetch", "origin"); err != nil {
		return "", false, err
	}
	branch, _ := runGit(repoDir, "rev-parse", "--abbrev-ref", "HEAD")
	branch = strings.TrimSpace(branch)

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
		return "", false, nil // Empty remote repository (no commits pushed yet).
	}

	if _, err := runGit(repoDir, "rev-parse", "--verify", "HEAD"); err != nil {
		short := strings.TrimPrefix(remoteBranch, "origin/")
		_, err := runGit(repoDir, "checkout", "-f", "-B", short, remoteBranch)
		return remoteBranch, false, err
	}
	if _, err := runGit(repoDir, "merge", "--ff-only", remoteBranch); err != nil {
		// Local HEAD diverged from remoteBranch; caller resolves via ciphertext union merge.
		return remoteBranch, true, nil
	}
	return remoteBranch, false, nil
}

func runGit(dir string, args ...string) (string, error) {
	out, err := runGitBytes(dir, args...)
	if err != nil {
		return "", err
	}
	return string(out), nil
}

func runGitBytes(dir string, args ...string) ([]byte, error) {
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
			return nil, fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, msg)
		}
		return nil, fmt.Errorf("git %s: %w", strings.Join(args, " "), err)
	}
	return stdout.Bytes(), nil
}
