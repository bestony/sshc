//go:build windows

package hostexec

import (
	"os"
	"os/exec"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

type processTreeGuard struct {
	mu  sync.Mutex
	job windows.Handle
}

func configureProcessTree(cmd *exec.Cmd) *processTreeGuard {
	g := &processTreeGuard{}
	cmd.WaitDelay = 200 * time.Millisecond
	cmd.Cancel = func() error {
		g.closeJob()
		if cmd.Process != nil {
			return cmd.Process.Kill()
		}
		return nil
	}
	return g
}

func (g *processTreeGuard) afterStart(cmd *exec.Cmd) func() {
	if cmd == nil || cmd.Process == nil {
		return func() {}
	}
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return func() {}
	}
	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{
		BasicLimitInformation: windows.JOBOBJECT_BASIC_LIMIT_INFORMATION{
			LimitFlags: windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
		},
	}
	if _, err := windows.SetInformationJobObject(
		job,
		windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)),
		uint32(unsafe.Sizeof(info)),
	); err != nil {
		_ = windows.CloseHandle(job)
		return func() {}
	}
	proc, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid))
	if err != nil {
		_ = windows.CloseHandle(job)
		return func() {}
	}
	defer func() { _ = windows.CloseHandle(proc) }()
	if err := windows.AssignProcessToJobObject(job, proc); err != nil {
		_ = windows.CloseHandle(job)
		return func() {}
	}
	g.mu.Lock()
	g.job = job
	g.mu.Unlock()
	return g.closeJob
}

func (g *processTreeGuard) closeJob() {
	g.mu.Lock()
	job := g.job
	g.job = 0
	g.mu.Unlock()
	if job != 0 {
		_ = windows.CloseHandle(job)
	}
}

func processExitCode(state *os.ProcessState) (int, bool) {
	if state == nil {
		return 0, false
	}
	return state.ExitCode(), true
}
