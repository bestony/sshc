// Package sshagent provides decoupled SSH agent discovery (system agent and 1Password
// SSH Agent across macOS, Linux, and Windows) and lossless IdentityAgent configuration.
package sshagent

import (
	"errors"
	"fmt"
	"io/fs"
	"time"

	"github.com/bestony/sshc/internal/hosts"
)

const (
	AgentSystem    = "system"
	Agent1Password = "1password"

	StatusRunning          = "running"
	StatusNotRunning       = "not_running"
	StatusUnavailable      = "unavailable"
	StatusPermissionDenied = "permission_denied"

	MacOS1PasswordRelPath   = "Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock"
	MacOS1PasswordConfigVal = `"~/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock"`
	Linux1PasswordConfigVal = "~/.1password/agent.sock"
	WindowsOpenSSHPipe      = `\\.\pipe\openssh-ssh-agent`

	DefaultProbeTimeout = time.Second
)

// Error represents a structured error from sshagent operations.
type Error struct {
	Code   string
	Detail string
	Err    error
}

func (e *Error) Error() string {
	if e.Detail != "" {
		return e.Code + ": " + e.Detail
	}
	if e.Err != nil {
		return e.Code + ": " + e.Err.Error()
	}
	return e.Code
}

func (e *Error) Unwrap() error { return e.Err }

// Warning represents a non-fatal diagnostic emitted by agent ls or agent use.
type Warning struct {
	Code   string
	Detail string
}

// AgentInfo describes a discovered SSH agent endpoint and its probe result.
type AgentInfo struct {
	Name        string  `json:"name"`
	Path        *string `json:"path"`
	DisplayPath string  `json:"-"`
	ConfigValue string  `json:"config_value"`
	Status      string  `json:"status"`
	Keys        *int    `json:"keys"`
	SharedPipe  bool    `json:"shared_pipe"`
	Error       *string `json:"error"`
}

// ListResult holds all discovered agents and platform warnings.
type ListResult struct {
	Agents   []AgentInfo `json:"agents"`
	Warnings []Warning   `json:"-"`
}

// ProbeOutcome captures the result of querying a single agent endpoint.
type ProbeOutcome struct {
	Status string
	Keys   *int
	ErrMsg string
}

func mapHostErr(err error) *Error {
	if err == nil {
		return nil
	}
	var ae *Error
	if errors.As(err, &ae) {
		return ae
	}
	var he *hosts.Error
	if errors.As(err, &he) {
		switch he.Code {
		case "host_not_found":
			return &Error{Code: "host_not_found", Detail: he.Detail, Err: err}
		case "ambiguous_host":
			return &Error{Code: "host_conflict", Detail: he.Detail, Err: err}
		case "multi_alias_block":
			return &Error{Code: "multi_alias_block", Detail: he.Detail, Err: err}
		case "concurrent_modification":
			return &Error{Code: "file_changed", Detail: he.Detail, Err: err}
		case "invalid_usage":
			return &Error{Code: "usage_error", Detail: he.Detail, Err: err}
		case "invalid_value":
			return &Error{Code: "invalid_value", Detail: he.Detail, Err: err}
		case "parse_error":
			return &Error{Code: "parse_error", Detail: he.Detail, Err: err}
		case "read_failed", "write_failed":
			if errors.Is(err, fs.ErrPermission) {
				return &Error{Code: "permission_denied", Detail: he.Detail, Err: err}
			}
			return &Error{Code: "io_error", Detail: he.Detail, Err: err}
		default:
			return &Error{Code: he.Code, Detail: he.Detail, Err: err}
		}
	}
	if errors.Is(err, fs.ErrPermission) {
		return &Error{Code: "permission_denied", Detail: err.Error(), Err: err}
	}
	return &Error{Code: "io_error", Detail: fmt.Sprintf("%v", err), Err: err}
}
