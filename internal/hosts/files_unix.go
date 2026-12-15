//go:build !windows

package hosts

import (
	"fmt"
	"os"
	"syscall"
)

func lockFile(f *os.File) error { return syscall.Flock(int(f.Fd()), syscall.LOCK_EX) }
func preserve(f *os.File, info os.FileInfo, _ string) error {
	st := info.Sys().(*syscall.Stat_t)
	if e := f.Chown(int(st.Uid), int(st.Gid)); e != nil {
		return e
	}
	return f.Chmod(info.Mode())
}
func protectNewFile(f *os.File) error {
	return f.Chmod(0600)
}
func privateDir(dir string) error {
	if e := os.Mkdir(dir, 0700); e != nil && !os.IsExist(e) {
		return e
	}
	st, e := os.Lstat(dir)
	if e != nil {
		return e
	}
	if !st.IsDir() || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return fmt.Errorf("unsafe state directory %s", dir)
	}
	return os.Chmod(dir, 0700)
}
func syncDir(path string) error {
	f, e := os.Open(path)
	if e != nil {
		return e
	}
	defer f.Close()
	return f.Sync()
}
func replaceFile(temp, dest string, exists bool) error { return os.Rename(temp, dest) }

func permissions(path string) (string, error) {
	info, e := os.Stat(path)
	if e != nil {
		return "", e
	}
	st := info.Sys().(*syscall.Stat_t)
	return fmt.Sprintf("%d:%d:%o", st.Uid, st.Gid, info.Mode()), nil
}
