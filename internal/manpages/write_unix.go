//go:build !windows

package manpages

import "os"

func setManFileMode(f *os.File) error {
	return f.Chmod(0o644)
}

func replaceManFile(tmpPath, dstPath string) error {
	return os.Rename(tmpPath, dstPath)
}
