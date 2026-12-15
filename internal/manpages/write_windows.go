//go:build windows

package manpages

import (
	"os"

	"golang.org/x/sys/windows"
)

func setManFileMode(*os.File) error { return nil }

func replaceManFile(tmpPath, dstPath string) error {
	from, err := windows.UTF16PtrFromString(tmpPath)
	if err != nil {
		return err
	}
	to, err := windows.UTF16PtrFromString(dstPath)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(from, to, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH)
}
