//go:build unix

package fsutil

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// AcquireFileLock acquires an exclusive advisory flock on path, waiting up to timeout.
func AcquireFileLock(ctx context.Context, path string, timeout time.Duration) (func(), error) {
	if _, err := EnsurePrivateDir(path); err != nil {
		return nil, err
	}
	if err := RejectSymlink(path); err != nil {
		return nil, err
	}
	fd, err := syscall.Open(path, syscall.O_CLOEXEC|syscall.O_RDWR|syscall.O_CREAT|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	_ = syscall.Fchmod(fd, 0o600)

	deadline := time.Now().Add(timeout)
	for {
		err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return func() {
				_ = syscall.Flock(fd, syscall.LOCK_UN)
				_ = syscall.Close(fd)
			}, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EAGAIN) {
			_ = syscall.Close(fd)
			return nil, err
		}
		if time.Now().After(deadline) {
			_ = syscall.Close(fd)
			return nil, &LockBusy{Msg: "another operation holds the local lock"}
		}
		select {
		case <-ctx.Done():
			_ = syscall.Close(fd)
			return nil, ctx.Err()
		case <-time.After(25 * time.Millisecond):
		}
	}
}

// InheritedLock reports whether the parent process already holds the exclusive
// lock for path on FD 9 (matching install-singbox.sh's CONFIG_LOCK_FD=9).
func InheritedLock(path string) bool {
	if os.Getenv("CONFIG_LOCK_FD") != "9" {
		return false
	}
	envPath := os.Getenv("CONFIG_LOCK_PATH")
	if envPath == "" || filepath.Clean(envPath) != filepath.Clean(path) {
		return false
	}
	fi, err := os.Stat("/proc/self/fd/9")
	if err != nil {
		return false
	}
	target, err := os.Stat(path)
	if err != nil || !os.SameFile(fi, target) {
		return false
	}
	// Verify FD 9 was opened writable and is not locked by another OFD.
	// Using a fresh open avoids silently acquiring a lock on an unlocked FD 9.
	probeFD, err := syscall.Open(path, syscall.O_CLOEXEC|syscall.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return false
	}
	probeErr := syscall.Flock(probeFD, syscall.LOCK_EX|syscall.LOCK_NB)
	if probeErr == nil {
		// Nobody holds the lock yet — caller must acquire it normally.
		_ = syscall.Flock(probeFD, syscall.LOCK_UN)
		_ = syscall.Close(probeFD)
		return false
	}
	_ = syscall.Close(probeFD)
	if !errors.Is(probeErr, syscall.EWOULDBLOCK) && !errors.Is(probeErr, syscall.EAGAIN) {
		return false
	}
	syscall.CloseOnExec(9)
	return syscall.Flock(9, syscall.LOCK_EX|syscall.LOCK_NB) == nil
}
