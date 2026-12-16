//go:build !windows

package cli

import (
	"os/exec"
	"syscall"
)

// spawnDetachedUpdateCheck launches `<exe> __update-check` in a detached session with stdio
// redirected to /dev/null so the parent command exits immediately without waiting or leaking pipes.
func spawnDetachedUpdateCheck(exe string, args []string) error {
	cmd := exec.Command(exe, args...)
	cmd.Stdin = nil
	cmd.Stdout = nil
	cmd.Stderr = nil
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	if cmd.Process != nil {
		_ = cmd.Process.Release()
	}
	return nil
}
