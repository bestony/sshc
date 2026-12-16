//go:build windows

package askpass

import (
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

func inspectParentOS() ParentInfo {
	ppid := os.Getppid()
	info := ParentInfo{PID: ppid}
	if ppid <= 0 {
		return info
	}

	type procNode struct {
		ppid uint32
		name string
	}
	procs := make(map[uint32]procNode)
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err == nil {
		defer windows.CloseHandle(snap)
		var entry windows.ProcessEntry32
		entry.Size = uint32(unsafe.Sizeof(entry))
		for err = windows.Process32First(snap, &entry); err == nil; err = windows.Process32Next(snap, &entry) {
			procs[entry.ProcessID] = procNode{
				ppid: entry.ParentProcessID,
				name: windows.UTF16ToString(entry.ExeFile[:]),
			}
		}
	}

	if parent, ok := procs[uint32(ppid)]; ok {
		info.Name = parent.name
		info.PPID = int(parent.ppid)
		cur := parent.ppid
		for depth := 0; depth < 4 && cur != 0; depth++ {
			anc, exists := procs[cur]
			if !exists {
				break
			}
			info.Ancestors = append(info.Ancestors, anc.name)
			if anc.ppid == cur || anc.ppid == 0 {
				break
			}
			cur = anc.ppid
		}
	}

	if h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(ppid)); err == nil {
		defer windows.CloseHandle(h)
		var creation, exitTime, kernel, user windows.Filetime
		if err := windows.GetProcessTimes(h, &creation, &exitTime, &kernel, &user); err == nil {
			info.StartID = fmt.Sprintf("%d:%d", creation.HighDateTime, creation.LowDateTime)
		}
	}
	return info
}
