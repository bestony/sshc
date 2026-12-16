//go:build !windows

package connect

import (
	"os/exec"
	"syscall"
)

func configureDetachedTerminalCmd(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setsid: true,
	}
}
