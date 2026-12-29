package event

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

const (
	// DirPerm is the default least-privilege directory mode (rwxr-x---).
	DirPerm os.FileMode = 0o750
	// FilePerm is the default least-privilege log file mode (rw-r-----).
	FilePerm os.FileMode = 0o640
)

// InitDir creates a AITS Trace directory (and its artifacts/ subdirectory) with
// 0750 permissions and optional group ownership when groupGID >= 0.
func InitDir(dir string, groupGID int) error {
	if dir == "" {
		return fmt.Errorf("directory path is required")
	}
	dirs := []string{dir, filepath.Join(dir, "artifacts")}
	for _, d := range dirs {
		if err := os.MkdirAll(d, DirPerm); err != nil {
			return fmt.Errorf("create directory %s: %w", d, err)
		}
		if err := os.Chmod(d, DirPerm); err != nil {
			return fmt.Errorf("chmod directory %s: %w", d, err)
		}
		if groupGID >= 0 {
			if err := os.Chown(d, -1, groupGID); err != nil {
				return fmt.Errorf("chown directory %s to gid %d: %w", d, groupGID, err)
			}
		}
	}
	return nil
}

// Append writes a single atomic newline-terminated JSON event to logPath under
// an exclusive flock. When hashChain is true, it reads the previous line's
// event_hash under the lock, sets PrevEventHash, and computes EventHash.
// An optional groupGID (>= 0) may be passed to chown newly created files/dirs when permitted.
func Append(logPath string, ev *Event, hashChain bool, groupGID ...int) error {
	if logPath == "" {
		return fmt.Errorf("log path is required")
	}
	if ev == nil {
		return fmt.Errorf("event is nil")
	}
	if ev.EventID == "" {
		id, err := NewUUID()
		if err != nil {
			return err
		}
		ev.EventID = id
	}

	gid := -1
	if len(groupGID) > 0 {
		gid = groupGID[0]
	}

	parentDir := filepath.Dir(logPath)
	if err := os.MkdirAll(parentDir, DirPerm); err != nil {
		return fmt.Errorf("create log dir: %w", err)
	}
	if gid >= 0 {
		_ = os.Chown(parentDir, -1, gid)
	}

	// Detect if file already exists to apply permissions/group on creation.
	_, statErr := os.Stat(logPath)
	isNew := os.IsNotExist(statErr)

	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_RDWR, FilePerm)
	if err != nil {
		return fmt.Errorf("open log file: %w", err)
	}
	defer f.Close()

	if isNew {
		_ = f.Chmod(FilePerm)
		if gid >= 0 {
			_ = f.Chown(-1, gid)
		}
	}

	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return fmt.Errorf("flock log file: %w", err)
	}
	defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)

	if hashChain {
		prevHash, err := readLastEventHash(f)
		if err != nil {
			return fmt.Errorf("read previous event hash: %w", err)
		}
		ev.PrevEventHash = prevHash
		hash, err := ComputeHash(ev)
		if err != nil {
			return err
		}
		ev.EventHash = hash
	}

	raw, err := json.Marshal(ev)
	if err != nil {
		return fmt.Errorf("marshal event: %w", err)
	}
	raw = append(raw, '\n')

	if _, err := f.Seek(0, io.SeekEnd); err != nil {
		return fmt.Errorf("seek log file end: %w", err)
	}
	if _, err := f.Write(raw); err != nil {
		return fmt.Errorf("write event: %w", err)
	}
	return nil
}

// readLastEventHash scans backwards from the end of f in O(L) chunks, skipping
// blank/whitespace lines and recovering past corrupt trailing lines so Append
// is never permanently wedged.
func readLastEventHash(f *os.File) (string, error) {
	info, err := f.Stat()
	if err != nil {
		return "", err
	}
	size := info.Size()
	if size == 0 {
		return "", nil
	}

	const chunkSize int64 = 64 * 1024
	var pendingRev [][]byte
	offset := size
	for offset > 0 {
		readSize := chunkSize
		if offset < readSize {
			readSize = offset
		}
		offset -= readSize
		chunk := make([]byte, readSize)
		if _, err := f.ReadAt(chunk, offset); err != nil && err != io.EOF {
			return "", err
		}

		end := len(chunk)
		for end > 0 {
			nl := bytes.LastIndexByte(chunk[:end], '\n')
			if nl < 0 {
				pendingRev = append(pendingRev, chunk[:end])
				end = 0
				break
			}
			line := assembleReversed(chunk[nl+1:end], pendingRev)
			pendingRev = nil
			end = nl
			trimmed := bytes.TrimSpace(line)
			if len(trimmed) == 0 {
				continue
			}
			hash, parseErr := parseEventHash(trimmed)
			if parseErr == nil {
				return hash, nil
			}
			fmt.Fprintf(os.Stderr, "aits-trace: warning: skipping corrupt trailing log line while reading hash chain: %v\n", parseErr)
		}
	}

	if len(pendingRev) > 0 {
		trimmed := bytes.TrimSpace(assembleReversed(nil, pendingRev))
		if len(trimmed) > 0 {
			hash, parseErr := parseEventHash(trimmed)
			if parseErr == nil {
				return hash, nil
			}
			fmt.Fprintf(os.Stderr, "aits-trace: warning: skipping corrupt trailing log line while reading hash chain: %v\n", parseErr)
		}
	}
	return "", nil
}

func assembleReversed(head []byte, revChunks [][]byte) []byte {
	if len(revChunks) == 0 {
		return head
	}
	total := len(head)
	for _, c := range revChunks {
		total += len(c)
	}
	out := make([]byte, 0, total)
	out = append(out, head...)
	for i := len(revChunks) - 1; i >= 0; i-- {
		out = append(out, revChunks[i]...)
	}
	return out
}

func parseEventHash(line []byte) (string, error) {
	var partial struct {
		EventHash string `json:"event_hash"`
	}
	if err := json.Unmarshal(line, &partial); err != nil {
		return "", fmt.Errorf("parse last log line: %w", err)
	}
	return partial.EventHash, nil
}
