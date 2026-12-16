//go:build windows

package sshagent

import (
	"errors"
	"io/fs"
	"os"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

var procWaitNamedPipeW = windows.NewLazySystemDLL("kernel32.dll").NewProc("WaitNamedPipeW")

func waitNamedPipe(name *uint16, timeoutMS uint32) {
	_, _, _ = procWaitNamedPipeW.Call(uintptr(unsafe.Pointer(name)), uintptr(timeoutMS))
}

func defaultPlatformOS() string { return "windows" }

func probeEndpointOS(path string, timeout time.Duration) ProbeOutcome {
	if path == "" {
		return ProbeOutcome{Status: StatusUnavailable}
	}
	pathPtr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return ProbeOutcome{Status: StatusUnavailable, ErrMsg: err.Error()}
	}
	// Try briefly waiting for the named pipe if busy, then open read/write.
	ms := uint32(timeout / time.Millisecond)
	if ms == 0 {
		ms = 500
	}
	waitNamedPipe(pathPtr, ms)

	h, err := windows.CreateFile(
		pathPtr,
		windows.GENERIC_READ|windows.GENERIC_WRITE,
		0,
		nil,
		windows.OPEN_EXISTING,
		0,
		0,
	)
	if err != nil {
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, fs.ErrPermission) {
			return ProbeOutcome{Status: StatusPermissionDenied, ErrMsg: err.Error()}
		}
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, os.ErrNotExist) || errors.Is(err, windows.ERROR_PIPE_BUSY) {
			return ProbeOutcome{Status: StatusNotRunning}
		}
		return ProbeOutcome{Status: StatusNotRunning, ErrMsg: err.Error()}
	}
	f := os.NewFile(uintptr(h), path)
	defer f.Close()

	type res struct {
		ids []AgentIdentity
		err error
	}
	ch := make(chan res, 1)
	go func() {
		ids, qerr := QueryIdentities(f)
		ch <- res{ids: ids, err: qerr}
	}()
	select {
	case r := <-ch:
		if r.err != nil {
			return ProbeOutcome{Status: StatusUnavailable, ErrMsg: r.err.Error(), EndpointExists: true}
		}
		n := len(r.ids)
		return ProbeOutcome{Status: StatusRunning, Keys: &n, Identities: r.ids, EndpointExists: true}
	case <-time.After(timeout):
		_ = f.Close()
		return ProbeOutcome{Status: StatusUnavailable, ErrMsg: "agent probe timeout", EndpointExists: true}
	}
}

func windowsSSHAgentServiceRunningOS() (bool, error) {
	m, err := mgr.Connect()
	if err != nil {
		return false, err
	}
	defer m.Disconnect()
	s, err := m.OpenService("ssh-agent")
	if err != nil {
		return false, nil
	}
	defer s.Close()
	st, err := s.Query()
	if err != nil {
		return false, err
	}
	return st.State == svc.Running, nil
}
