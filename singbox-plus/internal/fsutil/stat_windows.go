//go:build windows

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

// StatPath stats path and returns its FileStat (using NTFS volume/file index).
func StatPath(path string) (FileStat, error) {
	f, err := os.Open(path)
	if err != nil {
		return FileStat{}, err
	}
	defer f.Close()
	return StatFile(f)
}

// StatFile stats an open file handle and returns its FileStat.
func StatFile(f *os.File) (FileStat, error) {
	fi, err := f.Stat()
	if err != nil {
		return FileStat{}, err
	}
	st := FileStat{
		Size:    fi.Size(),
		MtimeNS: fi.ModTime().UnixNano(),
		IsReg:   fi.Mode().IsRegular(),
	}
	var info syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(syscall.Handle(f.Fd()), &info); err == nil {
		st.Dev = uint64(info.VolumeSerialNumber)
		st.Ino = (uint64(info.FileIndexHigh) << 32) | uint64(info.FileIndexLow)
	}
	return st, nil
}

// StatFromInfo builds a FileStat from an os.FileInfo.
func StatFromInfo(fi os.FileInfo) FileStat {
	return FileStat{
		Size:    fi.Size(),
		MtimeNS: fi.ModTime().UnixNano(),
		IsReg:   fi.Mode().IsRegular(),
	}
}

// SyncDir is a no-op on Windows where directory handles do not support fsync.
func SyncDir(string) error { return nil }
