//go:build windows

package agent

import (
	"context"
	"time"

	"github.com/showcode1024/singbox-auto/singbox-plus/internal/fsutil"
)

// AcquireFileLock acquires an exclusive Windows file lock on path, waiting up to timeout.
func AcquireFileLock(ctx context.Context, path string, timeout time.Duration) (func(), error) {
	return fsutil.AcquireFileLock(ctx, path, timeout)
}

func inheritedLock(path string) bool { return false }
