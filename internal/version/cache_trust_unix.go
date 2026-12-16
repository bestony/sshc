//go:build !windows

package version

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

func verifyCacheFileTrust(f *os.File, info os.FileInfo, path string) error {
	if !info.Mode().IsRegular() {
		return fmt.Errorf("update cache %q is not a regular file", path)
	}
	euid := uint32(os.Geteuid())
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		if st.Uid != euid {
			return fmt.Errorf("update cache %q is not owned by current user", path)
		}
	}
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("update cache %q has overly broad write permissions", path)
	}
	dirInfo, err := os.Stat(filepath.Dir(path))
	if err != nil {
		return err
	}
	if st, ok := dirInfo.Sys().(*syscall.Stat_t); ok {
		if st.Uid != euid {
			return fmt.Errorf("update cache directory for %q is not owned by current user", path)
		}
	}
	if dirInfo.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("update cache directory for %q has overly broad write permissions", path)
	}
	return nil
}
