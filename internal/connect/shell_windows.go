package connect

import (
	"golang.org/x/sys/windows"
	"os"
	"strings"
	"unsafe"
)

func parentShell() string {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(snap)
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	for err = windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		if e.ProcessID == uint32(os.Getppid()) {
			switch s := strings.TrimSuffix(strings.ToLower(windows.UTF16ToString(e.ExeFile[:])), ".exe"); s {
			case "cmd", "pwsh", "powershell", "bash", "sh", "zsh":
				return s
			}
			break
		}
	}
	return ""
}
