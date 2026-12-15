package connect

import (
	"os/exec"
	"syscall"
)

func setCmdLine(c *exec.Cmd, command string) {
	c.SysProcAttr = &syscall.SysProcAttr{CmdLine: "cmd.exe /d /c " + command}
}
