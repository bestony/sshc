//go:build linux

package askpass

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func inspectParentOS() ParentInfo {
	ppid := os.Getppid()
	info := ParentInfo{PID: ppid}
	if ppid <= 0 {
		return info
	}
	name, gppid, startID, ok := readLinuxProcStat(ppid)
	if ok {
		info.Name = name
		info.PPID = gppid
		info.StartID = startID
	} else if b, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(ppid), "comm")); err == nil {
		info.Name = strings.TrimSpace(string(b))
	}
	if raw, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(ppid), "cmdline")); err == nil && len(raw) > 0 {
		info.Argv = parseNullSeparatedArgv(raw)
	}

	cur := info.PPID
	for depth := 0; depth < 4 && cur > 1; depth++ {
		ancName, nextPPID, _, ok := readLinuxProcStat(cur)
		if !ok {
			break
		}
		info.Ancestors = append(info.Ancestors, ancName)
		if nextPPID == cur || nextPPID <= 1 {
			break
		}
		cur = nextPPID
	}
	return info
}

func readLinuxProcStat(pid int) (comm string, ppid int, startTime string, ok bool) {
	b, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat"))
	if err != nil {
		return "", 0, "", false
	}
	return parseLinuxProcStat(string(b))
}

func parseLinuxProcStat(stat string) (comm string, ppid int, startTime string, ok bool) {
	openIdx := strings.IndexByte(stat, '(')
	closeIdx := strings.LastIndexByte(stat, ')')
	if openIdx < 0 || closeIdx <= openIdx || closeIdx+2 >= len(stat) {
		return "", 0, "", false
	}
	comm = stat[openIdx+1 : closeIdx]
	fields := strings.Fields(stat[closeIdx+1:])
	// After ")": fields[0]=state (field 3), fields[1]=ppid (field 4), fields[19]=starttime (field 22).
	if len(fields) < 20 {
		return comm, 0, "", false
	}
	p, err := strconv.Atoi(fields[1])
	if err != nil {
		return comm, 0, "", false
	}
	return comm, p, fields[19], true
}

func parseNullSeparatedArgv(raw []byte) []string {
	parts := bytes.Split(raw, []byte{0})
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if len(p) == 0 {
			continue
		}
		out = append(out, string(p))
	}
	return out
}
