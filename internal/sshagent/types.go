// Package sshagent provides decoupled SSH agent discovery (system agent and 1Password
// SSH Agent across macOS, Linux, and Windows) and lossless IdentityAgent configuration.
package sshagent

import (
	"errors"
	"fmt"
	"time"

	"github.com/bestony/sshc/internal/hosts"
)

const (
	AgentSystem    = "system"
	Agent1Password = "1password"

	StatusRunning    = "running"
	StatusNotRunning = "not_running"
	StatusUnavailable = "unavailable"
	// StatusPermissionDenied is an AgentInfo.Status value for agent ls (not a CLI error.code).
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
	Name             string          `json:"name"`
	Path             *string         `json:"path"`
	DisplayPath      string          `json:"-"`
	ConfigValue      string          `json:"config_value"`
	Status           string          `json:"status"`
	Keys             *int            `json:"keys"`
	SharedPipe       bool            `json:"shared_pipe"`
	Error            *string         `json:"error"`
	LoadedIdentities []AgentIdentity `json:"-"`
	EndpointExists   bool            `json:"-"`
}

// ListResult holds all discovered agents and platform warnings.
type ListResult struct {
	Agents   []AgentInfo `json:"agents"`
	Warnings []Warning   `json:"-"`
}

// ProbeOutcome captures the result of querying a single agent endpoint.
type ProbeOutcome struct {
	Status         string
	Keys           *int
	ErrMsg         string
	Identities     []AgentIdentity
	EndpointExists bool
}

func mapHostErr(err error, defaultCode string) *Error {
	if err == nil {
		return nil
	}
	var ae *Error
	if errors.As(err, &ae) {
		return ae
	}
	var he *hosts.Error
	if errors.As(err, &he) {
		return &Error{Code: he.Code, Detail: he.Detail, Err: err}
	}
	if defaultCode == "" {
		defaultCode = "write_failed"
	}
	return &Error{Code: defaultCode, Detail: fmt.Sprintf("%v", err), Err: err}
}
