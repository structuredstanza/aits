package closeout

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	magicHeader      = "AITSENC1"
	saltSize         = 16
	kdfIterations    = 100000
	maxSecureWipeLen = 16 << 20 // 16 MiB
)

// ArchiveOptions configures engagement evidence bundling and optional encryption.
type ArchiveOptions struct {
	Engagement    string
	BaseDir       string
	WorkspacesDir string
	SentinelDir   string
	AuditLogPath  string
	OutputPath    string
	Passphrase    string
	Force         bool
	TraceBin      string
}

// ManifestFile records the relative path, byte size, and SHA-256 of an archived item.
type ManifestFile struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// Manifest captures archive provenance, integrity hashes, and trace chain verification state.
type Manifest struct {
	Engagement    string         `json:"engagement"`
	CreatedAtUTC  string         `json:"created_at_utc"`
	TraceVerified string         `json:"trace_verified"`
	TraceError    string         `json:"trace_error,omitempty"`
	Files         []ManifestFile `json:"files"`
}

// ArchiveResult summarizes the written closeout archive.
type ArchiveResult struct {
	ArchivePath string
	Encrypted   bool
	Manifest    Manifest
}

func deriveKey(passphrase, salt []byte) [32]byte {
	h := sha256.New()
	h.Write(salt)
	h.Write(passphrase)
	sum := h.Sum(nil)
	for i := 1; i < kdfIterations; i++ {
		h.Reset()
		h.Write(sum)
		h.Write(salt)
		sum = h.Sum(sum[:0])
	}
	var key [32]byte
	copy(key[:], sum)
	return key
}

// EncryptBytes encrypts plaintext using AES-256-GCM with a random 16-byte salt
// and iterated SHA-256 key derivation, returning an AITSENC1 envelope.
func EncryptBytes(plaintext, passphrase []byte) ([]byte, error) {
	if len(passphrase) == 0 {
		return nil, errors.New("passphrase is required")
	}
	salt := make([]byte, saltSize)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("generate salt: %w", err)
	}
	key := deriveKey(passphrase, salt)
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, fmt.Errorf("init cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("init gcm: %w", err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}

	headerLen := len(magicHeader) + saltSize + len(nonce)
	out := make([]byte, headerLen, headerLen+len(plaintext)+gcm.Overhead())
	copy(out, magicHeader)
	copy(out[len(magicHeader):], salt)
	copy(out[len(magicHeader)+saltSize:], nonce)
	return gcm.Seal(out, nonce, plaintext, []byte(magicHeader)), nil
}

// DecryptBytes decrypts an AITSENC1 envelope produced by EncryptBytes.
func DecryptBytes(ciphertext, passphrase []byte) ([]byte, error) {
	if len(passphrase) == 0 {
		return nil, errors.New("passphrase is required")
	}
	if len(ciphertext) < len(magicHeader)+saltSize || string(ciphertext[:len(magicHeader)]) != magicHeader {
		return nil, errors.New("invalid encrypted archive header")
	}
	salt := ciphertext[len(magicHeader) : len(magicHeader)+saltSize]
	key := deriveKey(passphrase, salt)
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, fmt.Errorf("init cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("init gcm: %w", err)
	}
	nonceStart := len(magicHeader) + saltSize
	nonceEnd := nonceStart + gcm.NonceSize()
	if len(ciphertext) < nonceEnd+gcm.Overhead() {
		return nil, errors.New("truncated encrypted payload")
	}
	nonce := ciphertext[nonceStart:nonceEnd]
	plaintext, err := gcm.Open(nil, nonce, ciphertext[nonceEnd:], []byte(magicHeader))
	if err != nil {
		return nil, errors.New("decryption failed (wrong passphrase or corrupted data)")
	}
	return plaintext, nil
}

// SecureRemoveFile overwrites small sensitive files (<= 16 MiB) with zeros before removing them.
func SecureRemoveFile(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if fi.IsDir() {
		return fmt.Errorf("%s is a directory", path)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return os.Remove(path)
	}
	if fi.Size() > maxSecureWipeLen {
		return fmt.Errorf("%s exceeds %d byte secure-remove limit", path, maxSecureWipeLen)
	}
	if fi.Size() > 0 {
		f, err := os.OpenFile(path, os.O_WRONLY, 0)
		if err != nil {
			return fmt.Errorf("open for wipe %s: %w", path, err)
		}
		var zeroBuf [32 * 1024]byte
		rem := fi.Size()
		for rem > 0 {
			n := int64(len(zeroBuf))
			if rem < n {
				n = rem
			}
			written, wErr := f.Write(zeroBuf[:n])
			if wErr != nil {
				_ = f.Close()
				return fmt.Errorf("wipe %s: %w", path, wErr)
			}
			rem -= int64(written)
		}
		_ = f.Sync()
		if err := f.Close(); err != nil {
			return fmt.Errorf("close wiped %s: %w", path, err)
		}
	}
	return os.Remove(path)
}

// Archive bundles the engagement workspace, sentinel trace logs, filtered OPSEC audit lines,
// and manifest.json into a .tar.gz (or encrypted .tar.gz.enc when Passphrase is set).
func Archive(opts ArchiveOptions) (*ArchiveResult, error) {
	eng := strings.TrimSpace(opts.Engagement)
	if eng == "" {
		return nil, errors.New("engagement name is required")
	}
	wsDir := opts.WorkspacesDir
	if wsDir == "" && opts.BaseDir != "" {
		wsDir = filepath.Join(opts.BaseDir, "workspaces")
	}
	sentDir := opts.SentinelDir
	if sentDir == "" && opts.BaseDir != "" {
		sentDir = filepath.Join(opts.BaseDir, "sentinel")
	}
	auditPath := opts.AuditLogPath
	if auditPath == "" && opts.BaseDir != "" {
		auditPath = filepath.Join(opts.BaseDir, "opsec-audit.ndjson")
	}

	engWS := ""
	if wsDir != "" {
		engWS = filepath.Join(wsDir, eng)
	}
	engSent := ""
	if sentDir != "" {
		engSent = filepath.Join(sentDir, eng)
	}

	traceStatus, traceErrMsg, err := verifySentinelTrace(engSent, opts.TraceBin, opts.Force)
	if err != nil {
		return nil, err
	}

	type archiveEntry struct {
		tarPath string
		data    []byte
		mode    int64
		modTime time.Time
	}
	var entries []archiveEntry
	now := time.Now().UTC()

	collectDir := func(root, prefix string) error {
		if root == "" {
			return nil
		}
		info, err := os.Stat(root)
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		if !info.IsDir() {
			return nil
		}
		return filepath.WalkDir(root, func(p string, d os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() || d.Type()&os.ModeSymlink != 0 {
				return nil
			}
			rel, err := filepath.Rel(root, p)
			if err != nil {
				return err
			}
			data, err := os.ReadFile(p)
			if err != nil {
				return fmt.Errorf("read %s: %w", p, err)
			}
			fi, err := d.Info()
			if err != nil {
				return err
			}
			entries = append(entries, archiveEntry{
				tarPath: filepath.ToSlash(filepath.Join(prefix, rel)),
				data:    data,
				mode:    int64(fi.Mode().Perm()),
				modTime: fi.ModTime().UTC(),
			})
			return nil
		})
	}

	if err := collectDir(engWS, "workspace"); err != nil {
		return nil, err
	}
	if err := collectDir(engSent, "sentinel"); err != nil {
		return nil, err
	}

	if auditPath != "" {
		filteredAudit, err := filterAuditLog(auditPath, eng)
		if err != nil {
			return nil, err
		}
		if len(filteredAudit) > 0 {
			entries = append(entries, archiveEntry{
				tarPath: "opsec-audit.ndjson",
				data:    filteredAudit,
				mode:    0o600,
				modTime: now,
			})
		}
	}

	if len(entries) == 0 && !opts.Force {
		return nil, fmt.Errorf("no workspace, sentinel, or audit data found for engagement %q", eng)
	}

	sort.Slice(entries, func(i, j int) bool {
		return entries[i].tarPath < entries[j].tarPath
	})

	manifest := Manifest{
		Engagement:    eng,
		CreatedAtUTC:  now.Format(time.RFC3339),
		TraceVerified: traceStatus,
		TraceError:    traceErrMsg,
		Files:         make([]ManifestFile, 0, len(entries)),
	}
	for _, e := range entries {
		sum := sha256.Sum256(e.data)
		manifest.Files = append(manifest.Files, ManifestFile{
			Path:   e.tarPath,
			Size:   int64(len(e.data)),
			SHA256: hex.EncodeToString(sum[:]),
		})
	}

	manifestJSON, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal manifest: %w", err)
	}
	manifestJSON = append(manifestJSON, '\n')

	var tarBuf bytes.Buffer
	gw := gzip.NewWriter(&tarBuf)
	tw := tar.NewWriter(gw)

	writeTarEntry := func(name string, data []byte, mode int64, modTime time.Time) error {
		if mode == 0 {
			mode = 0o600
		}
		hdr := &tar.Header{
			Name:    name,
			Mode:    mode,
			Size:    int64(len(data)),
			ModTime: modTime,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		_, err := tw.Write(data)
		return err
	}

	for _, e := range entries {
		if err := writeTarEntry(e.tarPath, e.data, e.mode, e.modTime); err != nil {
			return nil, fmt.Errorf("write tar entry %s: %w", e.tarPath, err)
		}
	}
	if err := writeTarEntry("manifest.json", manifestJSON, 0o644, now); err != nil {
		return nil, fmt.Errorf("write manifest.json: %w", err)
	}
	if err := tw.Close(); err != nil {
		return nil, fmt.Errorf("close tar: %w", err)
	}
	if err := gw.Close(); err != nil {
		return nil, fmt.Errorf("close gzip: %w", err)
	}

	outPath := strings.TrimSpace(opts.OutputPath)
	if outPath == "" {
		base := opts.BaseDir
		if base == "" {
			base = "."
		}
		outPath = filepath.Join(base, "archives", fmt.Sprintf("%s-%s.tar.gz", eng, now.Format("20060102T150405Z")))
	}

	payload := tarBuf.Bytes()
	encrypted := false
	if opts.Passphrase != "" {
		enc, err := EncryptBytes(payload, []byte(opts.Passphrase))
		if err != nil {
			return nil, fmt.Errorf("encrypt archive: %w", err)
		}
		payload = enc
		encrypted = true
		if !strings.HasSuffix(outPath, ".enc") {
			outPath += ".enc"
		}
	}

	if err := os.MkdirAll(filepath.Dir(outPath), 0o750); err != nil {
		return nil, fmt.Errorf("create archive dir: %w", err)
	}
	if err := os.WriteFile(outPath, payload, 0o600); err != nil {
		return nil, fmt.Errorf("write archive %s: %w", outPath, err)
	}

	return &ArchiveResult{
		ArchivePath: outPath,
		Encrypted:   encrypted,
		Manifest:    manifest,
	}, nil
}

func verifySentinelTrace(sentEngDir, traceBin string, force bool) (status, errMsg string, err error) {
	if sentEngDir == "" {
		return "not_applicable", "", nil
	}
	logPath := ""
	for _, cand := range []string{"logs.json", "logs.ndjson"} {
		p := filepath.Join(sentEngDir, cand)
		if fi, statErr := os.Stat(p); statErr == nil && !fi.IsDir() {
			logPath = p
			break
		}
	}
	if logPath == "" {
		return "not_applicable", "", nil
	}
	bin := strings.TrimSpace(traceBin)
	if bin == "" {
		bin, _ = exec.LookPath("aits-trace")
	}
	if bin == "" {
		return "unverified", "", nil
	}

	cmd := exec.Command(bin, "verify", "--log-file", logPath)
	out, runErr := cmd.CombinedOutput()
	if runErr != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = runErr.Error()
		}
		if !force {
			return "failed", msg, fmt.Errorf("sentinel trace verification failed for %s (%s); pass --force to archive anyway", logPath, msg)
		}
		return "failed_forced", msg, nil
	}
	return "verified", "", nil
}

func filterAuditLog(auditPath, engagement string) ([]byte, error) {
	f, err := os.Open(auditPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("open audit log %s: %w", auditPath, err)
	}
	defer f.Close()

	var out bytes.Buffer
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4<<20)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var meta struct {
			Container  string `json:"container"`
			Engagement string `json:"engagement"`
		}
		if err := json.Unmarshal(line, &meta); err != nil {
			continue
		}
		if matchesEngagement(meta.Container, meta.Engagement, engagement) {
			out.Write(line)
			out.WriteByte('\n')
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("scan audit log %s: %w", auditPath, err)
	}
	return out.Bytes(), nil
}

func matchesEngagement(containerName, engField, engagement string) bool {
	if strings.EqualFold(strings.TrimSpace(engField), engagement) {
		return true
	}
	c := strings.TrimSpace(containerName)
	return strings.EqualFold(c, engagement) || strings.EqualFold(c, "aits-"+engagement)
}
