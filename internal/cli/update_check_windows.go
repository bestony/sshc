//go:build windows

package cli

import (
	"os/exec"
	"syscall"
)

const (
	winCreateNewProcessGroup = 0x00000200
	winCreateNoWindow        = 0x08000000
)

// spawnDetachedUpdateCheck launches `<exe> __update-check` detached from the parent console
// with no console window and stdio redirected to NUL so the parent exits immediately.
func spawnDetachedUpdateCheck(exe string, args []string) error {
	cmd := exec.Command(exe, args...)
	cmd.Stdin = nil
	cmd.Stdout = nil
	cmd.Stderr = nil
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: winCreateNewProcessGroup | winCreateNoWindow,
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	if cmd.Process != nil {
		_ = cmd.Process.Release()
	}
	return nil
}
