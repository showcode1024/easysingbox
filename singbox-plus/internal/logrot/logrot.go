package logrot

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultName is the default active log filename.
	DefaultName = "sing-box.log"
	// DefaultMaxBytes is the default rotation threshold (4 MiB).
	DefaultMaxBytes int64 = 4 << 20
	// DefaultKeep is the default number of rotated files to retain.
	DefaultKeep = 2
	// MaxLineBytes caps a single unbroken line to bound memory usage (64 KiB).
	MaxLineBytes = 64 * 1024
)

// Options configures log rotation and child process wrapping.
type Options struct {
	Dir      string
	Name     string
	MaxBytes int64
	Keep     int
	Now      func() time.Time
}

// ParseSize parses a positive byte size with an optional K/KiB/M/MiB/G/GiB suffix.
func ParseSize(raw string) (int64, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, errors.New("size cannot be empty")
	}

	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	if i == 0 {
		return 0, fmt.Errorf("invalid size %q", raw)
	}

	numPart := s[:i]
	unitPart := strings.ToLower(strings.TrimSpace(s[i:]))

	var mult int64
	switch unitPart {
	case "", "b":
		mult = 1
	case "k", "kb", "kib":
		mult = 1 << 10
	case "m", "mb", "mib":
		mult = 1 << 20
	case "g", "gb", "gib":
		mult = 1 << 30
	default:
		return 0, fmt.Errorf("unsupported size unit %q", s[i:])
	}

	n, err := strconv.ParseInt(numPart, 10, 64)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("invalid size %q", raw)
	}
	if n > math.MaxInt64/mult {
		return 0, fmt.Errorf("size %q overflows int64", raw)
	}
	return n * mult, nil
}

// Writer writes lines to an active log file and rotates it atomically when size >= MaxBytes.
type Writer struct {
	dir      string
	name     string
	base     string
	ext      string
	maxBytes int64
	keep     int
	now      func() time.Time

	file    *os.File
	size    int64
	lastTS  string
	lastSeq int
}

// NewWriter initializes the log directory, rotates an already oversized active file,
// and opens the active log file for appending.
func NewWriter(opts Options) (*Writer, error) {
	if strings.TrimSpace(opts.Dir) == "" {
		return nil, errors.New("log directory is required")
	}
	name := opts.Name
	if name == "" {
		name = DefaultName
	}
	if name == "." || name == ".." || filepath.Base(name) != name || strings.ContainsAny(name, `/\`) {
		return nil, fmt.Errorf("invalid log filename %q", name)
	}
	maxBytes := opts.MaxBytes
	if maxBytes == 0 {
		maxBytes = DefaultMaxBytes
	}
	if maxBytes < 0 {
		return nil, errors.New("max size must be positive")
	}
	if opts.Keep < 0 {
		return nil, errors.New("keep count cannot be negative")
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	ext := filepath.Ext(name)
	base := strings.TrimSuffix(name, ext)
	if base == "" {
		base = name
		ext = ""
	}

	if err := os.MkdirAll(opts.Dir, 0o755); err != nil {
		return nil, fmt.Errorf("create log dir: %w", err)
	}

	w := &Writer{
		dir:      opts.Dir,
		name:     name,
		base:     base,
		ext:      ext,
		maxBytes: maxBytes,
		keep:     opts.Keep,
		now:      nowFn,
	}

	activePath := w.activePath()
	if fi, err := os.Stat(activePath); err == nil {
		if fi.IsDir() {
			return nil, fmt.Errorf("log path %q is a directory", activePath)
		}
		if fi.Size() >= w.maxBytes {
			if err := w.renameActive(); err != nil {
				return nil, err
			}
			if err := w.prune(); err != nil {
				return nil, err
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("stat active log: %w", err)
	}

	if err := w.openActive(); err != nil {
		return nil, err
	}
	return w, nil
}

func (w *Writer) activePath() string {
	return filepath.Join(w.dir, w.name)
}

func (w *Writer) openActive() error {
	f, err := os.OpenFile(w.activePath(), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return fmt.Errorf("open active log: %w", err)
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return fmt.Errorf("stat opened log: %w", err)
	}
	w.file = f
	w.size = fi.Size()
	return nil
}

func (w *Writer) nextRotatedPath() (string, error) {
	ts := w.now().UTC().Format("20060102-150405")
	seq := 1
	if ts == w.lastTS {
		seq = w.lastSeq + 1
	}

	prefix := w.base + "." + ts + "-"
	entries, err := os.ReadDir(w.dir)
	if err != nil {
		return "", fmt.Errorf("read log dir: %w", err)
	}
	for _, entry := range entries {
		ename := entry.Name()
		if !strings.HasPrefix(ename, prefix) || !strings.HasSuffix(ename, w.ext) {
			continue
		}
		numStr := strings.TrimSuffix(strings.TrimPrefix(ename, prefix), w.ext)
		if n, convErr := strconv.Atoi(numStr); convErr == nil && n >= seq {
			seq = n + 1
		}
	}

	for {
		candidateName := fmt.Sprintf("%s.%s-%04d%s", w.base, ts, seq, w.ext)
		candidatePath := filepath.Join(w.dir, candidateName)
		_, err := os.Lstat(candidatePath)
		if errors.Is(err, os.ErrNotExist) {
			w.lastTS = ts
			w.lastSeq = seq
			return candidatePath, nil
		}
		if err != nil {
			return "", fmt.Errorf("stat rotated log candidate %s: %w", candidateName, err)
		}
		seq++
	}
}

func (w *Writer) renameActive() error {
	target, err := w.nextRotatedPath()
	if err != nil {
		return err
	}
	if err := os.Rename(w.activePath(), target); err != nil {
		return fmt.Errorf("rotate log: %w", err)
	}
	return nil
}

func (w *Writer) rotate() error {
	if w.file != nil {
		if err := w.file.Sync(); err != nil {
			_ = w.file.Close()
			w.file = nil
			return fmt.Errorf("sync active log: %w", err)
		}
		if err := w.file.Close(); err != nil {
			w.file = nil
			return fmt.Errorf("close active log: %w", err)
		}
		w.file = nil
	}
	if err := w.renameActive(); err != nil {
		return err
	}
	if err := w.prune(); err != nil {
		return err
	}
	return w.openActive()
}

// RotatedFiles lists immutable segments in writer order, oldest first.
func RotatedFiles(active string) ([]string, error) {
	dir, name := filepath.Split(active)
	if dir == "" {
		dir = "."
	}
	ext := filepath.Ext(name)
	base := strings.TrimSuffix(name, ext)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read log dir: %w", err)
	}

	pat := regexp.MustCompile(`^` + regexp.QuoteMeta(base) + `\.(\d{8}-\d{6})-(\d+)` + regexp.QuoteMeta(ext) + `$`)
	type rotatedEntry struct {
		name string
		ts   string
		seq  int
	}
	var rotated []rotatedEntry
	for _, entry := range entries {
		if !entry.Type().IsRegular() {
			continue
		}
		ename := entry.Name()
		if ename == name {
			continue
		}
		m := pat.FindStringSubmatch(ename)
		if m == nil {
			continue
		}
		seq, convErr := strconv.Atoi(m[2])
		if convErr != nil {
			continue
		}
		rotated = append(rotated, rotatedEntry{name: ename, ts: m[1], seq: seq})
	}
	sort.Slice(rotated, func(i, j int) bool {
		if rotated[i].ts != rotated[j].ts {
			return rotated[i].ts < rotated[j].ts
		}
		return rotated[i].seq < rotated[j].seq
	})
	paths := make([]string, len(rotated))
	for i, item := range rotated {
		paths[i] = filepath.Join(dir, item.name)
	}
	return paths, nil
}

func (w *Writer) prune() error {
	paths, err := RotatedFiles(w.activePath())
	if err != nil || len(paths) <= w.keep {
		return err
	}
	toDelete := paths[:len(paths)-w.keep]
	for _, item := range toDelete {
		if err := os.Remove(item); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove rotated log %s: %w", item, err)
		}
	}
	return nil
}

func (w *Writer) writeBytes(p []byte) error {
	if len(p) == 0 {
		return nil
	}
	n, err := w.file.Write(p)
	w.size += int64(n)
	return err
}

// WriteLine writes a line (or final partial line) and rotates after any newline-terminated line
// that brings the active file size to or above MaxBytes.
func (w *Writer) WriteLine(line []byte) error {
	if len(line) == 0 {
		return nil
	}
	if err := w.writeBytes(line); err != nil {
		return err
	}
	if line[len(line)-1] == '\n' && w.size >= w.maxBytes {
		return w.rotate()
	}
	return nil
}

// CopyLines copies all lines from r into w, capping any unbroken line at MaxLineBytes (64 KiB)
// by flushing it with a trailing newline so memory stays bounded.
func (w *Writer) CopyLines(r io.Reader) error {
	br := bufio.NewReaderSize(r, MaxLineBytes)
	var retry time.Time
	var dropped int
	for {
		line, err := br.ReadSlice('\n')
		if len(line) > 0 {
			if line[len(line)-1] != '\n' {
				owned := make([]byte, len(line)+1)
				copy(owned, line)
				owned[len(line)] = '\n'
				line = owned
			}
			if !retry.IsZero() && time.Now().Before(retry) {
				dropped++
			} else {
				var writeErr error
				if w.file == nil {
					writeErr = w.openActive()
				}
				if writeErr == nil {
					writeErr = w.WriteLine(line)
				}
				if writeErr != nil {
					if w.file != nil {
						_ = w.file.Close()
						w.file = nil
					}
					dropped++
					fmt.Fprintf(os.Stderr, "wrap: log write failed, retrying: %v\n", writeErr)
					retry = time.Now().Add(time.Second)
				} else if dropped > 0 {
					fmt.Fprintf(os.Stderr, "wrap: log resumed after %d lost lines\n", dropped)
					dropped = 0
					retry = time.Time{}
				}
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil && !errors.Is(err, bufio.ErrBufferFull) {
			return err
		}
	}
}

func (w *Writer) Close() error {
	if w.file == nil {
		return nil
	}
	f := w.file
	w.file = nil
	syncErr := f.Sync()
	closeErr := f.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

// Run spawns args[0] with args[1:], merges its stdout and stderr into a rotating log file,
// forwards termination signals, drains all output on exit, and returns the child's exit code.
func Run(opts Options, args []string) (int, error) {
	if len(args) == 0 {
		return 2, errors.New("command is required")
	}

	w, err := NewWriter(opts)
	if err != nil {
		return 1, err
	}

	pr, pw, err := os.Pipe()
	if err != nil {
		_ = w.Close()
		return 1, fmt.Errorf("create pipe: %w", err)
	}

	// Register signal forwarding as soon as Start succeeds, and wait for the child
	// independently so a grandchild holding stdout/stderr cannot deadlock wrap.
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = pw
	cmd.Stderr = pw

	if err := cmd.Start(); err != nil {
		_ = pw.Close()
		_ = pr.Close()
		_ = w.Close()
		return 1, fmt.Errorf("start command: %w", err)
	}
	stopSignals := forwardSignals(cmd.Process)
	// Close parent's write end so pr receives EOF once child exits.
	_ = pw.Close()

	waitDone := make(chan error, 1)
	go func() {
		waitDone <- cmd.Wait()
	}()
	copyDone := make(chan error, 1)
	go func() {
		copyDone <- w.CopyLines(pr)
	}()

	var waitErr error
	var copyErr error
	select {
	case copyErr = <-copyDone:
		waitErr = <-waitDone
	case waitErr = <-waitDone:
		// Give a short grace period for remaining buffered output before closing
		// the pipe so leaked grandchild descriptors cannot hang wrap forever.
		select {
		case copyErr = <-copyDone:
		case <-time.After(500 * time.Millisecond):
			_ = pr.Close()
			copyErr = <-copyDone
		}
	}
	if copyErr != nil {
		fmt.Fprintf(os.Stderr, "wrap: log write failed, draining remaining output: %v\n", copyErr)
		_, _ = io.Copy(io.Discard, pr)
	}
	_ = pr.Close()
	stopSignals()

	if closeErr := w.Close(); closeErr != nil {
		fmt.Fprintf(os.Stderr, "wrap: close log failed: %v\n", closeErr)
	}
	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			return exitCodeFromError(exitErr), nil
		}
		return 1, waitErr
	}
	return 0, nil
}
