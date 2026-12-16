//go:build !windows

package hostexec

import (
	"os"
	"os/exec"
	"syscall"
	"time"
)

type processTreeGuard struct{}

func configureProcessTree(cmd *exec.Cmd) *processTreeGuard {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = 200 * time.Millisecond
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); err != nil && err != syscall.ESRCH {
			return cmd.Process.Kill()
		}
		return nil
	}
	return &processTreeGuard{}
}

func (*processTreeGuard) afterStart(_ *exec.Cmd) func() {
	return func() {}
}

func processExitCode(state *os.ProcessState) (int, bool) {
	if state == nil {
		return 0, false
	}
	if status, ok := state.Sys().(syscall.WaitStatus); ok && status.Signaled() {
		return 128 + int(status.Signal()), true
	}
	return state.ExitCode(), true
}
