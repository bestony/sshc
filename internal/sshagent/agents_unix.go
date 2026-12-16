//go:build !windows

package sshagent

import (
	"errors"
	"io/fs"
	"net"
	"os"
	"syscall"
	"time"
)

func probeEndpointOS(path string, timeout time.Duration) ProbeOutcome {
	if path == "" {
		return ProbeOutcome{Status: StatusUnavailable}
	}
	if _, err := os.Stat(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ProbeOutcome{Status: StatusNotRunning}
		}
		if errors.Is(err, fs.ErrPermission) || errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) {
			return ProbeOutcome{Status: StatusPermissionDenied, ErrMsg: err.Error()}
		}
		return ProbeOutcome{Status: StatusUnavailable, ErrMsg: err.Error()}
	}

	conn, err := net.DialTimeout("unix", path, timeout)
	if err != nil {
		if errors.Is(err, fs.ErrPermission) || errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) {
			return ProbeOutcome{Status: StatusPermissionDenied, ErrMsg: err.Error(), EndpointExists: true}
		}
		if errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ENOENT) {
			return ProbeOutcome{Status: StatusNotRunning, EndpointExists: !errors.Is(err, syscall.ENOENT)}
		}
		return ProbeOutcome{Status: StatusNotRunning, ErrMsg: err.Error(), EndpointExists: true}
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	ids, err := QueryIdentities(conn)
	if err != nil {
		return ProbeOutcome{Status: StatusUnavailable, ErrMsg: err.Error(), EndpointExists: true}
	}
	n := len(ids)
	return ProbeOutcome{Status: StatusRunning, Keys: &n, Identities: ids, EndpointExists: true}
}

func windowsSSHAgentServiceRunningOS() (bool, error) {
	return false, nil
}
