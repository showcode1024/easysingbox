// Package fsutil provides shared atomic file writes, symlink checks, bounded
// canonical JSON helpers, advisory file locking, and cross-platform file stats.
package fsutil

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// LockBusy indicates another process or goroutine holds an advisory file lock.
type LockBusy struct {
	Msg string
}

func (e *LockBusy) Error() string {
	if e != nil && e.Msg != "" {
		return e.Msg
	}
	return "another operation holds the local lock"
}

// RejectSymlink returns an error if path exists and is a symbolic link.
func RejectSymlink(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s must not be a symlink", path)
	}
	return nil
}

// EnsurePrivateDir ensures the parent directory of path exists (mode 0700 when
// newly created), is a directory, and is not a symlink. It does not chmod an
// existing parent (which may be /etc/sing-box or /root).
func EnsurePrivateDir(path string) (string, error) {
	parent := filepath.Dir(path)
	if fi, err := os.Lstat(parent); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("data directory must not be a symlink: %s", parent)
		}
		if !fi.IsDir() {
			return "", fmt.Errorf("data directory path is not a directory: %s", parent)
		}
	} else if errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(parent, 0o700); err != nil {
			return "", err
		}
	} else {
		return "", err
	}
	if fi, err := os.Lstat(parent); err != nil {
		return "", err
	} else if fi.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("data directory must not be a symlink: %s", parent)
	}
	return parent, nil
}

// AtomicWrite writes data to path atomically via a sibling temp file, rejecting
// symlinks, setting mode/optional gid, fsyncing the file, renaming, and syncing
// the parent directory on Unix.
func AtomicWrite(path string, data []byte, mode os.FileMode, gid int) error {
	parent := filepath.Dir(path)
	if fi, err := os.Lstat(parent); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("directory must not be a symlink: %s", parent)
		}
		if !fi.IsDir() {
			return fmt.Errorf("parent path is not a directory: %s", parent)
		}
	} else if errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(parent, 0o700); err != nil {
			return err
		}
	} else {
		return err
	}
	if err := RejectSymlink(path); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(parent, ".singbox-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err = tmp.Write(data); err == nil && gid >= 0 {
		err = tmp.Chown(0, gid)
	}
	if err == nil {
		err = tmp.Chmod(mode)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return SyncDir(parent)
}

// CanonicalJSON serializes value as compact UTF-8 JSON with recursively sorted
// keys and HTML escaping disabled, matching Python's canonical() helper.
func CanonicalJSON(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var normalized any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&normalized); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(normalized); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// AtomicJSON writes value as canonical UTF-8 JSON with trailing newline atomically.
func AtomicJSON(path string, value any, mode os.FileMode) error {
	if _, err := EnsurePrivateDir(path); err != nil {
		return err
	}
	raw, err := CanonicalJSON(value)
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return AtomicWrite(path, raw, mode, -1)
}

// DecodeObjectStrict decodes a single JSON object from data using json.Number
// and rejects trailing non-whitespace tokens.
func DecodeObjectStrict(data []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var parsed any
	if err := dec.Decode(&parsed); err != nil {
		return nil, err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, errors.New("unexpected trailing JSON data")
	}
	m, ok := parsed.(map[string]any)
	if !ok {
		return nil, errors.New("expected a JSON object")
	}
	return m, nil
}

// ReadJSONMap reads a bounded JSON object (<= limit bytes) from path strictly.
func ReadJSONMap(path string, limit int64) (map[string]any, error) {
	if err := RejectSymlink(path); err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errors.New("local JSON file is too large")
	}
	return DecodeObjectStrict(data)
}

// TruncateRunes truncates s to at most limit Unicode code points.
func TruncateRunes(s string, limit int) string {
	if limit <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) > limit {
		return string(r[:limit])
	}
	return s
}

// FoldText collapses runs of whitespace and bounds the string to limit runes.
func FoldText(s string, limit int) string {
	return TruncateRunes(strings.Join(strings.Fields(s), " "), limit)
}
