package closeout

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
)

const (
	magicHeaderV1   = "AITSENC1"
	magicHeaderV2   = "AITSENC2"
	saltSize        = 16
	kdfIterationsV1 = 100000
	kdfIterationsV2 = 600000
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

func validateEngagement(eng string) error {
	if eng == "" {
		return errors.New("engagement name is required")
	}
	if eng == "." || eng == ".." || strings.Contains(eng, "..") || strings.ContainsAny(eng, `/\`) || strings.ContainsRune(eng, '\x00') {
		return fmt.Errorf("invalid engagement name %q: path traversal not allowed", eng)
	}
	return nil
}

func deriveKeyV1(passphrase, salt []byte) [32]byte {
	h := sha256.New()
	h.Write(salt)
	h.Write(passphrase)
	sum := h.Sum(nil)
	for i := 1; i < kdfIterationsV1; i++ {
		h.Reset()
		h.Write(sum)
		h.Write(salt)
		sum = h.Sum(sum[:0])
	}
	var key [32]byte
	copy(key[:], sum)
	return key
}

func deriveKeyV2(passphrase, salt []byte) ([]byte, error) {
	return pbkdf2.Key(sha256.New, string(passphrase), salt, kdfIterationsV2, 32)
}

// EncryptBytes encrypts plaintext using AES-256-GCM with a random 16-byte salt
// and PBKDF2-HMAC-SHA256 (600,000 rounds), returning an AITSENC2 envelope.
func EncryptBytes(plaintext, passphrase []byte) ([]byte, error) {
	if len(passphrase) == 0 {
		return nil, errors.New("passphrase is required")
	}
	salt := make([]byte, saltSize)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("generate salt: %w", err)
	}
	key, err := deriveKeyV2(passphrase, salt)
	if err != nil {
		return nil, fmt.Errorf("derive key: %w", err)
	}
	block, err := aes.NewCipher(key)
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

	headerLen := len(magicHeaderV2) + saltSize + len(nonce)
	out := make([]byte, headerLen, headerLen+len(plaintext)+gcm.Overhead())
	copy(out, magicHeaderV2)
	copy(out[len(magicHeaderV2):], salt)
	copy(out[len(magicHeaderV2)+saltSize:], nonce)
	return gcm.Seal(out, nonce, plaintext, []byte(magicHeaderV2)), nil
}

// DecryptBytes decrypts an AITSENC2 (PBKDF2-HMAC-SHA256) or legacy AITSENC1 envelope.
func DecryptBytes(ciphertext, passphrase []byte) ([]byte, error) {
	if len(passphrase) == 0 {
		return nil, errors.New("passphrase is required")
	}
	var magic string
	switch {
	case len(ciphertext) >= len(magicHeaderV2)+saltSize && string(ciphertext[:len(magicHeaderV2)]) == magicHeaderV2:
		magic = magicHeaderV2
	case len(ciphertext) >= len(magicHeaderV1)+saltSize && string(ciphertext[:len(magicHeaderV1)]) == magicHeaderV1:
		magic = magicHeaderV1
	default:
		return nil, errors.New("invalid encrypted archive header")
	}

	salt := ciphertext[len(magic) : len(magic)+saltSize]
	var key []byte
	if magic == magicHeaderV2 {
		var err error
		key, err = deriveKeyV2(passphrase, salt)
		if err != nil {
			return nil, fmt.Errorf("derive key: %w", err)
		}
	} else {
		k1 := deriveKeyV1(passphrase, salt)
		key = k1[:]
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("init cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("init gcm: %w", err)
	}
	nonceStart := len(magic) + saltSize
	nonceEnd := nonceStart + gcm.NonceSize()
	if len(ciphertext) < nonceEnd+gcm.Overhead() {
		return nil, errors.New("truncated encrypted payload")
	}
	nonce := ciphertext[nonceStart:nonceEnd]
	plaintext, err := gcm.Open(nil, nonce, ciphertext[nonceEnd:], []byte(magic))
	if err != nil {
		return nil, errors.New("decryption failed (wrong passphrase or corrupted data)")
	}
	return plaintext, nil
}

// SecureRemoveFile overwrites regular files with zeros in 64 KiB chunks before removing them.
func SecureRemoveFile(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if fi.IsDir() {
		return fmt.Errorf("%s is a directory", path)
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return os.Remove(path)
	}
	if fi.Size() > 0 {
		f, err := os.OpenFile(path, os.O_WRONLY|syscall.O_NOFOLLOW, 0)
		if err != nil {
			return fmt.Errorf("open for wipe %s: %w", path, err)
		}
		fStat, sErr := f.Stat()
		if sErr != nil {
			_ = f.Close()
			return fmt.Errorf("stat opened %s: %w", path, sErr)
		}
		if !fStat.Mode().IsRegular() || !os.SameFile(fi, fStat) {
			_ = f.Close()
			return fmt.Errorf("refusing to wipe %s: file changed during open", path)
		}
		var zeroBuf [64 * 1024]byte
		rem := fStat.Size()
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
		if err := f.Sync(); err != nil {
			_ = f.Close()
			return fmt.Errorf("sync wiped %s: %w", path, err)
		}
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
	if err := validateEngagement(eng); err != nil {
		return nil, err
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

	type archiveSource struct {
		tarPath  string
		hostPath string
		data     []byte
		mode     int64
		modTime  time.Time
	}
	var sources []archiveSource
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
			// Skip directories, symlinks, FIFOs, sockets, and device nodes so archiving never hangs or fails.
			if !d.Type().IsRegular() {
				return nil
			}
			rel, err := filepath.Rel(root, p)
			if err != nil {
				return err
			}
			fi, err := d.Info()
			if err != nil {
				return err
			}
			sources = append(sources, archiveSource{
				tarPath:  filepath.ToSlash(filepath.Join(prefix, rel)),
				hostPath: p,
				mode:     int64(fi.Mode().Perm()),
				modTime:  fi.ModTime().UTC(),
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
			sources = append(sources, archiveSource{
				tarPath: "opsec-audit.ndjson",
				data:    filteredAudit,
				mode:    0o600,
				modTime: now,
			})
		}
	}

	if len(sources) == 0 && !opts.Force {
		return nil, fmt.Errorf("no workspace, sentinel, or audit data found for engagement %q", eng)
	}

	sort.Slice(sources, func(i, j int) bool {
		return sources[i].tarPath < sources[j].tarPath
	})

	outPath := strings.TrimSpace(opts.OutputPath)
	if outPath == "" {
		base := opts.BaseDir
		if base == "" {
			base = "."
		}
		outPath = filepath.Join(base, "archives", fmt.Sprintf("%s-%s.tar.gz", eng, now.Format("20060102T150405Z")))
	}
	encrypted := opts.Passphrase != ""
	if encrypted && !strings.HasSuffix(outPath, ".enc") {
		outPath += ".enc"
	}

	if err := os.MkdirAll(filepath.Dir(outPath), 0o750); err != nil {
		return nil, fmt.Errorf("create archive dir: %w", err)
	}

	tmpFile, err := os.CreateTemp(filepath.Dir(outPath), ".aits-archive-*.tmp")
	if err != nil {
		return nil, fmt.Errorf("create temp archive: %w", err)
	}
	tmpPath := tmpFile.Name()
	keepTmp := false
	defer func() {
		if !keepTmp {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmpFile.Chmod(0o600); err != nil {
		_ = tmpFile.Close()
		return nil, fmt.Errorf("chmod temp archive: %w", err)
	}

	manifest := Manifest{
		Engagement:    eng,
		CreatedAtUTC:  now.Format(time.RFC3339),
		TraceVerified: traceStatus,
		TraceError:    traceErrMsg,
		Files:         make([]ManifestFile, 0, len(sources)),
	}

	gw := gzip.NewWriter(tmpFile)
	tw := tar.NewWriter(gw)

	writeBytesEntry := func(name string, data []byte, mode int64, modTime time.Time) (string, error) {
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
			return "", err
		}
		if _, err := tw.Write(data); err != nil {
			return "", err
		}
		sum := sha256.Sum256(data)
		return hex.EncodeToString(sum[:]), nil
	}

	const maxBufferedFileSize = 32 << 20
	for _, s := range sources {
		if s.hostPath != "" {
			f, err := os.Open(s.hostPath)
			if err != nil {
				if os.IsNotExist(err) {
					continue
				}
				_ = tw.Close()
				_ = gw.Close()
				_ = tmpFile.Close()
				return nil, fmt.Errorf("open %s: %w", s.hostPath, err)
			}
			fi, err := f.Stat()
			if err != nil {
				_ = f.Close()
				_ = tw.Close()
				_ = gw.Close()
				_ = tmpFile.Close()
				return nil, fmt.Errorf("stat %s: %w", s.hostPath, err)
			}
			if !fi.Mode().IsRegular() {
				_ = f.Close()
				continue
			}
			mode := int64(fi.Mode().Perm())
			if mode == 0 {
				mode = 0o600
			}
			modTime := fi.ModTime().UTC()
			if fi.Size() <= maxBufferedFileSize {
				data, readErr := io.ReadAll(f)
				_ = f.Close()
				if readErr != nil {
					_ = tw.Close()
					_ = gw.Close()
					_ = tmpFile.Close()
					return nil, fmt.Errorf("read %s: %w", s.hostPath, readErr)
				}
				hashHex, err := writeBytesEntry(s.tarPath, data, mode, modTime)
				if err != nil {
					_ = tw.Close()
					_ = gw.Close()
					_ = tmpFile.Close()
					return nil, fmt.Errorf("write tar entry %s: %w", s.tarPath, err)
				}
				manifest.Files = append(manifest.Files, ManifestFile{
					Path:   s.tarPath,
					Size:   int64(len(data)),
					SHA256: hashHex,
				})
				continue
			}
			hdr := &tar.Header{
				Name:    s.tarPath,
				Mode:    mode,
				Size:    fi.Size(),
				ModTime: modTime,
			}
			if err := tw.WriteHeader(hdr); err != nil {
				_ = f.Close()
				_ = tw.Close()
				_ = gw.Close()
				_ = tmpFile.Close()
				return nil, fmt.Errorf("write tar header %s: %w", s.tarPath, err)
			}
			h := sha256.New()
			mw := io.MultiWriter(tw, h)
			written, copyErr := io.CopyN(mw, f, fi.Size())
			_ = f.Close()
			if copyErr != nil {
				if errors.Is(copyErr, io.EOF) && written < fi.Size() {
					// File shrank during read; zero-pad remaining header bytes so the tar archive stays valid.
					var zeroBuf [32 * 1024]byte
					rem := fi.Size() - written
					for rem > 0 {
						n := int64(len(zeroBuf))
						if rem < n {
							n = rem
						}
						if _, wErr := mw.Write(zeroBuf[:n]); wErr != nil {
							_ = tw.Close()
							_ = gw.Close()
							_ = tmpFile.Close()
							return nil, fmt.Errorf("pad tar entry %s: %w", s.tarPath, wErr)
						}
						written += n
						rem -= n
					}
				} else {
					_ = tw.Close()
					_ = gw.Close()
					_ = tmpFile.Close()
					return nil, fmt.Errorf("stream tar entry %s: %w", s.tarPath, copyErr)
				}
			}
			manifest.Files = append(manifest.Files, ManifestFile{
				Path:   s.tarPath,
				Size:   written,
				SHA256: hex.EncodeToString(h.Sum(nil)),
			})
		} else {
			hashHex, err := writeBytesEntry(s.tarPath, s.data, s.mode, s.modTime)
			if err != nil {
				_ = tw.Close()
				_ = gw.Close()
				_ = tmpFile.Close()
				return nil, fmt.Errorf("write tar entry %s: %w", s.tarPath, err)
			}
			manifest.Files = append(manifest.Files, ManifestFile{
				Path:   s.tarPath,
				Size:   int64(len(s.data)),
				SHA256: hashHex,
			})
		}
	}

	manifestJSON, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		_ = tw.Close()
		_ = gw.Close()
		_ = tmpFile.Close()
		return nil, fmt.Errorf("marshal manifest: %w", err)
	}
	manifestJSON = append(manifestJSON, '\n')
	if _, err := writeBytesEntry("manifest.json", manifestJSON, 0o644, now); err != nil {
		_ = tw.Close()
		_ = gw.Close()
		_ = tmpFile.Close()
		return nil, fmt.Errorf("write manifest.json: %w", err)
	}
	if err := tw.Close(); err != nil {
		_ = gw.Close()
		_ = tmpFile.Close()
		return nil, fmt.Errorf("close tar: %w", err)
	}
	if err := gw.Close(); err != nil {
		_ = tmpFile.Close()
		return nil, fmt.Errorf("close gzip: %w", err)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return nil, fmt.Errorf("sync temp archive: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return nil, fmt.Errorf("close temp archive: %w", err)
	}

	if encrypted {
		tarGzBytes, err := os.ReadFile(tmpPath)
		if err != nil {
			return nil, fmt.Errorf("read temp archive for encryption: %w", err)
		}
		enc, err := EncryptBytes(tarGzBytes, []byte(opts.Passphrase))
		if err != nil {
			return nil, fmt.Errorf("encrypt archive: %w", err)
		}
		encTmp, err := os.CreateTemp(filepath.Dir(outPath), ".aits-closeout-*.tmp")
		if err != nil {
			return nil, fmt.Errorf("create temp encrypted archive: %w", err)
		}
		encTmpPath := encTmp.Name()
		keepEncTmp := false
		defer func() {
			if !keepEncTmp {
				_ = os.Remove(encTmpPath)
			}
		}()
		if err := encTmp.Chmod(0o600); err != nil {
			_ = encTmp.Close()
			return nil, fmt.Errorf("chmod temp encrypted archive: %w", err)
		}
		if _, err := encTmp.Write(enc); err != nil {
			_ = encTmp.Close()
			return nil, fmt.Errorf("write temp encrypted archive: %w", err)
		}
		if err := encTmp.Sync(); err != nil {
			_ = encTmp.Close()
			return nil, fmt.Errorf("sync temp encrypted archive: %w", err)
		}
		if err := encTmp.Close(); err != nil {
			return nil, fmt.Errorf("close temp encrypted archive: %w", err)
		}
		if err := os.Rename(encTmpPath, outPath); err != nil {
			return nil, fmt.Errorf("finalize archive %s: %w", outPath, err)
		}
		keepEncTmp = true
	} else {
		if err := os.Rename(tmpPath, outPath); err != nil {
			return nil, fmt.Errorf("finalize archive %s: %w", outPath, err)
		}
		keepTmp = true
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
	var out bytes.Buffer
	if err := ScanAuditLog(auditPath, engagement, func(line []byte) error {
		out.Write(line)
		out.WriteByte('\n')
		return nil
	}); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// ScanAuditLog streams an opsec-audit.ndjson file and invokes fn for each valid
// JSON line belonging to engagement.
func ScanAuditLog(auditPath, engagement string, fn func(line []byte) error) error {
	if auditPath == "" {
		return nil
	}
	f, err := os.Open(auditPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("open audit log %s: %w", auditPath, err)
	}
	defer f.Close()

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
		if MatchesEngagement(meta.Container, meta.Engagement, engagement) {
			if err := fn(line); err != nil {
				return err
			}
		}
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("scan audit log %s: %w", auditPath, err)
	}
	return nil
}

// MatchesEngagement reports whether an audit record's container or engagement
// metadata belongs to the named engagement.
func MatchesEngagement(containerName, engField, engagement string) bool {
	if strings.EqualFold(strings.TrimSpace(engField), engagement) {
		return true
	}
	c := strings.TrimSpace(containerName)
	return strings.EqualFold(c, engagement) || strings.EqualFold(c, "aits-"+engagement)
}
