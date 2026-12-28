//go:build unix

package fsutil

import (
	"os"
	"syscall"
)

// FileStat captures stable identity and modification metadata for a file.
type FileStat struct {
	Dev     uint64
	Ino     uint64
	Size    int64
	MtimeNS int64
	IsReg   bool
}

// StatPath stats path and returns its FileStat.
func StatPath(path string) (FileStat, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return FileStat{}, err
	}
	return StatFromInfo(fi), nil
}

// StatFile stats an open file handle and returns its FileStat.
func StatFile(f *os.File) (FileStat, error) {
	fi, err := f.Stat()
	if err != nil {
		return FileStat{}, err
	}
	return StatFromInfo(fi), nil
}

// StatFromInfo builds a FileStat from an os.FileInfo.
func StatFromInfo(fi os.FileInfo) FileStat {
	st := FileStat{
		Size:    fi.Size(),
		MtimeNS: fi.ModTime().UnixNano(),
		IsReg:   fi.Mode().IsRegular(),
	}
	if sys, ok := fi.Sys().(*syscall.Stat_t); ok && sys != nil {
		st.Dev = uint64(sys.Dev)
		st.Ino = uint64(sys.Ino)
	}
	return st
}

// SyncDir fsyncs a directory so renames inside it survive crashes.
func SyncDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}
