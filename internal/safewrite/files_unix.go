//go:build !windows

package safewrite

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// LockFile acquires an exclusive advisory lock on f.
func LockFile(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
}

// TryLockFile attempts to acquire an exclusive non-blocking advisory lock on f.
// It returns (false, nil) when another process already holds the lock.
func TryLockFile(f *os.File) (bool, error) {
	err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
		return false, nil
	}
	return false, err
}

// Preserve copies Unix ownership and file mode from info onto f.
func Preserve(f *os.File, info os.FileInfo, _ string) error {
	st := info.Sys().(*syscall.Stat_t)
	if err := f.Chown(int(st.Uid), int(st.Gid)); err != nil {
		return err
	}
	return f.Chmod(info.Mode())
}

// PrivateDir creates dir (if missing), verifies it is a real directory owned by the
// current effective UID, and enforces 0700 permissions.
func PrivateDir(dir string) error {
	if err := os.Mkdir(dir, 0700); err != nil && !os.IsExist(err) {
		return err
	}
	st, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !st.IsDir() || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return fmt.Errorf("unsafe private directory %s", dir)
	}
	return os.Chmod(dir, 0700)
}

// PrivateFile enforces 0600 permissions on an existing file path.
func PrivateFile(path string) error {
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return fmt.Errorf("unsafe private file %s", path)
	}
	return os.Chmod(path, 0600)
}

// PrivateFileHandle enforces 0600 permissions on an open file descriptor.
func PrivateFileHandle(f *os.File) error {
	return f.Chmod(0600)
}

// SyncDir flushes directory metadata for path.
func SyncDir(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

// ReplaceFile atomically renames temp onto dest within the same directory.
func ReplaceFile(temp, dest string, _ bool) error {
	return os.Rename(temp, dest)
}

// Permissions returns a stable string fingerprint of path's Unix ownership and mode.
func Permissions(path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	st := info.Sys().(*syscall.Stat_t)
	return fmt.Sprintf("%d:%d:%o", st.Uid, st.Gid, info.Mode()), nil
}
