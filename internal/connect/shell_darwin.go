package connect

import (
	"golang.org/x/sys/unix"
	"os"
)

func parentShell() string {
	info, err := unix.SysctlKinfoProc("kern.proc.pid", os.Getppid())
	if err != nil {
		return ""
	}
	switch name := unix.ByteSliceToString(info.Proc.P_comm[:]); name {
	case "bash", "sh", "dash", "zsh", "ksh", "pwsh":
		return name
	}
	return ""
}
