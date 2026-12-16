package askpass

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// ParseShell validates an exact lowercase --shell flag value.
func ParseShell(raw string) (Shell, error) {
	switch Shell(raw) {
	case ShellBash, ShellZsh, ShellFish, ShellPowerShell:
		return Shell(raw), nil
	default:
		return "", &Error{Code: "invalid_value", Detail: raw}
	}
}

// DetectShell selects the target shell when --shell is omitted:
// 1. Parent process name (bash, zsh, fish, pwsh, powershell)
// 2. SHELL environment variable basename
// 3. Platform default (powershell on Windows, bash on Unix)
func DetectShell(parentName string, getenv func(string) string, targetOS string) Shell {
	if sh, ok := shellFromName(parentName); ok {
		return sh
	}
	if getenv == nil {
		getenv = os.Getenv
	}
	if envShell := strings.TrimSpace(getenv("SHELL")); envShell != "" {
		base := baseNameAnyOS(envShell)
		if sh, ok := shellFromName(base); ok {
			return sh
		}
	}
	if targetOS == "" {
		targetOS = runtime.GOOS
	}
	if targetOS == "windows" {
		return ShellPowerShell
	}
	return ShellBash
}

func shellFromName(name string) (Shell, bool) {
	n := strings.TrimSpace(name)
	n = strings.TrimPrefix(n, "-") // login shells such as -zsh or -bash
	n = strings.ToLower(n)
	n = strings.TrimSuffix(n, ".exe")
	switch n {
	case "bash":
		return ShellBash, true
	case "zsh":
		return ShellZsh, true
	case "fish":
		return ShellFish, true
	case "pwsh", "powershell":
		return ShellPowerShell, true
	default:
		return "", false
	}
}

func baseNameAnyOS(p string) string {
	p = strings.TrimRight(p, `/\`)
	if idx := strings.LastIndexAny(p, `/\`); idx >= 0 {
		return p[idx+1:]
	}
	return p
}

// ResolveExecutable resolves the canonical absolute path to the current sshc binary.
func ResolveExecutable(exeFn func() (string, error)) (string, error) {
	if exeFn == nil {
		exeFn = os.Executable
	}
	exe, err := exeFn()
	if err != nil {
		return "", err
	}
	if exe == "" {
		return "", fmt.Errorf("empty executable path")
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil && resolved != "" {
		exe = resolved
	}
	if abs, err := filepath.Abs(exe); err == nil && abs != "" {
		exe = abs
	}
	return exe, nil
}

// QuoteShellValue escapes value as a single-quoted literal for shell.
func QuoteShellValue(shell Shell, value string) string {
	switch shell {
	case ShellBash, ShellZsh:
		return "'" + strings.ReplaceAll(value, "'", `'\''`) + "'"
	case ShellFish:
		escaped := strings.ReplaceAll(value, `\`, `\\`)
		escaped = strings.ReplaceAll(escaped, "'", `\'`)
		return "'" + escaped + "'"
	case ShellPowerShell:
		return "'" + strings.ReplaceAll(value, "'", "''") + "'"
	default:
		return "'" + strings.ReplaceAll(value, "'", `'\''`) + "'"
	}
}

// RenderInit constructs the two-line shell environment setup pointing SSH_ASKPASS
// directly to executable and setting SSH_ASKPASS_REQUIRE=force.
func RenderInit(shell Shell, executable string) (InitResult, error) {
	sh, err := ParseShell(string(shell))
	if err != nil {
		return InitResult{}, err
	}
	if strings.TrimSpace(executable) == "" {
		return InitResult{}, &Error{Code: "invalid_value", Detail: "executable"}
	}
	var line1, line2 string
	switch sh {
	case ShellBash, ShellZsh:
		line1 = fmt.Sprintf("export %s=%s", EnvAskpass, QuoteShellValue(sh, executable))
		line2 = fmt.Sprintf("export %s=%s", EnvAskpassRequire, QuoteShellValue(sh, RequireValue))
	case ShellFish:
		line1 = fmt.Sprintf("set -gx %s %s", EnvAskpass, QuoteShellValue(sh, executable))
		line2 = fmt.Sprintf("set -gx %s %s", EnvAskpassRequire, QuoteShellValue(sh, RequireValue))
	case ShellPowerShell:
		line1 = fmt.Sprintf("$env:%s = %s", EnvAskpass, QuoteShellValue(sh, executable))
		line2 = fmt.Sprintf("$env:%s = %s", EnvAskpassRequire, QuoteShellValue(sh, RequireValue))
	}
	lines := []string{line1, line2}
	return InitResult{
		Shell:      sh,
		Executable: executable,
		Env: map[string]string{
			EnvAskpass:        executable,
			EnvAskpassRequire: RequireValue,
		},
		Lines:  lines,
		Script: line1 + "\n" + line2 + "\n",
	}, nil
}
