package sshagent

import (
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ListOptions configures cross-platform discovery and test hooks for agent ls.
type ListOptions struct {
	TargetOS           string
	Getenv             func(string) string
	UserHomeDir        func() (string, error)
	Timeout            time.Duration
	ProbeEndpoint      func(path string, timeout time.Duration) ProbeOutcome
	WinSSHAgentRunning func() (bool, error)
}

// ConfigValueFor returns the canonical OpenSSH IdentityAgent directive value for the
// given agent name ("system" or "1password") on targetOS ("darwin", "linux", "windows").
func ConfigValueFor(agentName, targetOS string) (string, error) {
	name := strings.ToLower(strings.TrimSpace(agentName))
	if targetOS == "" {
		targetOS = defaultPlatformOS()
	}
	switch name {
	case AgentSystem:
		return "SSH_AUTH_SOCK", nil
	case Agent1Password:
		switch targetOS {
		case "darwin":
			return MacOS1PasswordConfigVal, nil
		case "windows":
			return WindowsOpenSSHPipe, nil
		default:
			return Linux1PasswordConfigVal, nil
		}
	default:
		return "", &Error{Code: "invalid_value", Detail: agentName}
	}
}

// List discovers system and 1Password SSH agents for the active platform in strictly
// read-only mode (never creates directories or modifies configuration files).
func List(opts ListOptions) (*ListResult, error) {
	targetOS := opts.TargetOS
	if targetOS == "" {
		targetOS = defaultPlatformOS()
	}
	getenv := opts.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	homeFn := opts.UserHomeDir
	if homeFn == nil {
		homeFn = os.UserHomeDir
	}
	home, _ := homeFn()

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultProbeTimeout
	}
	probe := opts.ProbeEndpoint
	if probe == nil {
		probe = probeEndpointOS
	}

	if targetOS == "windows" {
		return listWindows(getenv, timeout, probe, opts.WinSSHAgentRunning), nil
	}

	return listUnix(targetOS, home, getenv, timeout, probe), nil
}

func strPtrOrNil(s string) *string {
	if s == "" {
		return nil
	}
	cp := s
	return &cp
}

func listUnix(targetOS, home string, getenv func(string) string, timeout time.Duration, probe func(string, time.Duration) ProbeOutcome) *ListResult {
	var agents []AgentInfo

	// 1. System agent via $SSH_AUTH_SOCK.
	sysSock := strings.TrimSpace(getenv("SSH_AUTH_SOCK"))
	sysInfo := AgentInfo{
		Name:        AgentSystem,
		Path:        strPtrOrNil(sysSock),
		DisplayPath: "$SSH_AUTH_SOCK",
		ConfigValue: "SSH_AUTH_SOCK",
		Status:      StatusUnavailable,
	}
	if sysSock != "" {
		out := probe(sysSock, timeout)
		sysInfo.Status = out.Status
		sysInfo.Keys = out.Keys
		sysInfo.Error = strPtrOrNil(out.ErrMsg)
		sysInfo.LoadedIdentities = out.Identities
		sysInfo.EndpointExists = out.EndpointExists
	}
	agents = append(agents, sysInfo)

	// 2. 1Password SSH Agent.
	var opPath, opDisplay, opConfig string
	if targetOS == "darwin" {
		if home != "" {
			opPath = filepath.Join(home, filepath.FromSlash(MacOS1PasswordRelPath))
		}
		opDisplay = "~/" + MacOS1PasswordRelPath
		opConfig = MacOS1PasswordConfigVal
	} else {
		if home != "" {
			opPath = filepath.Join(home, ".1password", "agent.sock")
		}
		opDisplay = Linux1PasswordConfigVal
		opConfig = Linux1PasswordConfigVal
	}
	opInfo := AgentInfo{
		Name:        Agent1Password,
		Path:        strPtrOrNil(opPath),
		DisplayPath: opDisplay,
		ConfigValue: opConfig,
		Status:      StatusNotRunning,
	}
	if opPath != "" {
		out := probe(opPath, timeout)
		opInfo.Status = out.Status
		opInfo.Keys = out.Keys
		opInfo.Error = strPtrOrNil(out.ErrMsg)
		opInfo.LoadedIdentities = out.Identities
		opInfo.EndpointExists = out.EndpointExists
	}
	agents = append(agents, opInfo)

	return &ListResult{Agents: agents}
}

func listWindows(
	getenv func(string) string,
	timeout time.Duration,
	probe func(string, time.Duration) ProbeOutcome,
	winSvcFn func() (bool, error),
) *ListResult {
	if winSvcFn == nil {
		winSvcFn = windowsSSHAgentServiceRunningOS
	}
	svcRunning, _ := winSvcFn()
	pipeOutcome := probe(WindowsOpenSSHPipe, timeout)

	pipePath := WindowsOpenSSHPipe
	sysInfo := AgentInfo{
		Name:        AgentSystem,
		Path:        &pipePath,
		DisplayPath: WindowsOpenSSHPipe,
		ConfigValue: "SSH_AUTH_SOCK",
		Status:      StatusNotRunning,
		SharedPipe:  true,
	}
	opInfo := AgentInfo{
		Name:        Agent1Password,
		Path:        &pipePath,
		DisplayPath: WindowsOpenSSHPipe,
		ConfigValue: WindowsOpenSSHPipe,
		Status:      StatusNotRunning,
		SharedPipe:  true,
	}

	// If an explicit custom SSH_AUTH_SOCK is set (e.g. MSYS2/Git Bash/custom pipe) and differs from default pipe, probe it for system.
	if envSock := strings.TrimSpace(getenv("SSH_AUTH_SOCK")); envSock != "" && !strings.EqualFold(envSock, WindowsOpenSSHPipe) {
		sysInfo.Path = &envSock
		sysInfo.DisplayPath = "$SSH_AUTH_SOCK"
		sysInfo.SharedPipe = false
		envOut := probe(envSock, timeout)
		sysInfo.Status = envOut.Status
		sysInfo.Keys = envOut.Keys
		sysInfo.Error = strPtrOrNil(envOut.ErrMsg)
		sysInfo.LoadedIdentities = envOut.Identities
		sysInfo.EndpointExists = envOut.EndpointExists
	} else if svcRunning {
		// Windows built-in OpenSSH Authentication Agent service owns the shared named pipe.
		sysInfo.Status = pipeOutcome.Status
		sysInfo.Keys = pipeOutcome.Keys
		sysInfo.Error = strPtrOrNil(pipeOutcome.ErrMsg)
		sysInfo.LoadedIdentities = pipeOutcome.Identities
		sysInfo.EndpointExists = pipeOutcome.EndpointExists
	}

	// When Windows ssh-agent service is NOT running, an active named pipe belongs to 1Password (or compatible provider).
	if !svcRunning {
		opInfo.Status = pipeOutcome.Status
		opInfo.Keys = pipeOutcome.Keys
		opInfo.Error = strPtrOrNil(pipeOutcome.ErrMsg)
		opInfo.LoadedIdentities = pipeOutcome.Identities
		opInfo.EndpointExists = pipeOutcome.EndpointExists
	}

	warns := []Warning{{
		Code:   "windows_shared_pipe",
		Detail: WindowsOpenSSHPipe,
	}}
	return &ListResult{
		Agents:   []AgentInfo{sysInfo, opInfo},
		Warnings: warns,
	}
}
