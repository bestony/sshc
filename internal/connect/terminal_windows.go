//go:build windows

package connect

import (
	"os/exec"

	"golang.org/x/sys/windows"
)

func configureDetachedTerminalCmd(cmd *exec.Cmd) {
	cmd.SysProcAttr = &windows.SysProcAttr{
		CreationFlags: windows.CREATE_NEW_PROCESS_GROUP,
	}
}
