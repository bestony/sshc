package askpass

import (
	"os"
	"path/filepath"
	"strings"
)

// ParentInfo describes the direct parent process and its immediate ancestors.
type ParentInfo struct {
	PID       int
	PPID      int
	Name      string
	StartID   string
	Argv      []string
	Ancestors []string // up to 4 ancestor process names starting from grandparent
}

// ProcessInspector inspects the current process's parent and ancestor chain.
type ProcessInspector interface {
	InspectParent() ParentInfo
}

// ProcessInspectorFunc adapts a function to ProcessInspector.
type ProcessInspectorFunc func() ParentInfo

func (f ProcessInspectorFunc) InspectParent() ParentInfo { return f() }

// DefaultInspector returns the platform-native ProcessInspector.
func DefaultInspector() ProcessInspector {
	return ProcessInspectorFunc(inspectParentOS)
}

// NormalizeProcName normalizes a process executable/comm name across platforms.
func NormalizeProcName(name string) string {
	n := strings.TrimSpace(name)
	if idx := strings.LastIndexAny(n, `/\`); idx >= 0 {
		n = n[idx+1:]
	}
	n = strings.TrimPrefix(n, "-")
	n = strings.ToLower(n)
	n = strings.TrimSuffix(n, ".exe")
	return n
}

// IsOpenSSHClient reports whether the parent process is an OpenSSH client executable
// that invokes SSH_ASKPASS.
func (p ParentInfo) IsOpenSSHClient() bool {
	switch NormalizeProcName(p.Name) {
	case "ssh", "ssh-add", "ssh-keygen", "scp", "sftp":
		return true
	default:
		return false
	}
}

// IsJumpHost reports whether the parent process is a jump-host sub-connection spawned via
// OpenSSH ProxyJump or ProxyCommand ssh -W.
func (p ParentInfo) IsJumpHost() bool {
	if NormalizeProcName(p.Name) != "ssh" {
		return false
	}
	if hasSSHStdioForwardFlag(p.Argv) {
		return true
	}
	for _, anc := range p.Ancestors {
		if NormalizeProcName(anc) == "ssh" {
			return true
		}
	}
	return false
}

// hasSSHStdioForwardFlag reports whether an ssh invocation's argv contains OpenSSH's
// -W stdio-forwarding flag (used by ProxyJump and ProxyCommand ssh -W) before the destination host.
func hasSSHStdioForwardFlag(argv []string) bool {
	if len(argv) < 2 {
		return false
	}
	const optsWithArg = "BbcDEeFIiJLlmOoPpQRSWw"
	for i := 1; i < len(argv); i++ {
		arg := argv[i]
		if arg == "--" {
			return false
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			// Reached destination argument; subsequent args belong to the remote command.
			return false
		}
		flags := arg[1:]
		for j := 0; j < len(flags); j++ {
			ch := flags[j]
			if ch == 'W' {
				return true
			}
			if strings.IndexByte(optsWithArg, ch) >= 0 {
				// Option consumes the remainder of this token, or the next argv element if empty.
				if j == len(flags)-1 {
					i++
				}
				break
			}
		}
	}
	return false
}

// MatchesCurrentExecutable reports whether envAskpass points to the current sshc binary.
func MatchesCurrentExecutable(envAskpass, currentExe string) bool {
	envAskpass = strings.TrimSpace(envAskpass)
	if envAskpass == "" {
		return false
	}
	// Resolve both paths if possible.
	a := cleanResolvedPath(envAskpass)
	b := cleanResolvedPath(currentExe)
	if a != "" && b != "" {
		if strings.EqualFold(a, b) && (filepath.VolumeName(a) != "" || a == b) {
			return true
		}
		if a == b {
			return true
		}
	}
	// Fallback: compare base executable name (handles symlinks or PATH lookups like SSH_ASKPASS=sshc).
	baseA := NormalizeProcName(envAskpass)
	baseB := NormalizeProcName(currentExe)
	if baseB == "" {
		baseB = "sshc"
	}
	return baseA != "" && (baseA == baseB || baseA == "sshc")
}

func cleanResolvedPath(p string) string {
	if p == "" {
		return ""
	}
	if resolved, err := filepath.EvalSymlinks(p); err == nil && resolved != "" {
		p = resolved
	}
	if abs, err := filepath.Abs(p); err == nil && abs != "" {
		p = abs
	}
	return filepath.Clean(p)
}

func currentPID() int { return os.Getppid() }
