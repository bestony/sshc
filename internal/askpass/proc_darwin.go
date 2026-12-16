//go:build darwin

package askpass

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

func inspectParentOS() ParentInfo {
	ppid := os.Getppid()
	info := ParentInfo{PID: ppid}
	if ppid <= 0 {
		return info
	}
	if kp, err := unix.SysctlKinfoProc("kern.proc.pid", ppid); err == nil && kp != nil {
		info.Name = unix.ByteSliceToString(kp.Proc.P_comm[:])
		info.PPID = int(kp.Eproc.Ppid)
		info.StartID = fmt.Sprintf("%d.%d", kp.Proc.P_starttime.Sec, kp.Proc.P_starttime.Usec)
	}
	if raw, err := unix.SysctlRaw("kern.procargs2", ppid); err == nil && len(raw) >= 4 {
		info.Argv = parseDarwinProcArgs2(raw)
	}
	cur := info.PPID
	for depth := 0; depth < 4 && cur > 1; depth++ {
		kp, err := unix.SysctlKinfoProc("kern.proc.pid", cur)
		if err != nil || kp == nil {
			break
		}
		info.Ancestors = append(info.Ancestors, unix.ByteSliceToString(kp.Proc.P_comm[:]))
		next := int(kp.Eproc.Ppid)
		if next == cur || next <= 1 {
			break
		}
		cur = next
	}
	return info
}

func parseDarwinProcArgs2(raw []byte) []string {
	if len(raw) < 4 {
		return nil
	}
	argc := int(binary.LittleEndian.Uint32(raw[:4]))
	if argc <= 0 || argc > 1024 {
		return nil
	}
	rest := raw[4:]
	// Skip exec_path followed by one or more NUL bytes.
	idx := bytes.IndexByte(rest, 0)
	if idx < 0 {
		return nil
	}
	rest = rest[idx:]
	for len(rest) > 0 && rest[0] == 0 {
		rest = rest[1:]
	}
	argv := make([]string, 0, argc)
	for len(argv) < argc && len(rest) > 0 {
		end := bytes.IndexByte(rest, 0)
		if end < 0 {
			argv = append(argv, string(rest))
			break
		}
		argv = append(argv, string(rest[:end]))
		rest = rest[end+1:]
	}
	return argv
}
