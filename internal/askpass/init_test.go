package askpass

import (
	"errors"
	"os/exec"
	"runtime"
	"strings"
	"testing"

	"github.com/bestony/sshc/internal/hosts"
)

func TestParseShell(t *testing.T) {
	t.Parallel()
	for _, valid := range []Shell{ShellBash, ShellZsh, ShellFish, ShellPowerShell} {
		got, err := ParseShell(string(valid))
		if err != nil || got != valid {
			t.Fatalf("ParseShell(%q) = (%q, %v), want (%q, nil)", valid, got, err, valid)
		}
	}
	for _, invalid := range []string{"", "Bash", "ZSH", "cmd", "sh", "tcsh", "pwsh", " bash"} {
		_, err := ParseShell(invalid)
		var ae *Error
		if !errors.As(err, &ae) || ae.Code != "invalid_value" {
			t.Fatalf("ParseShell(%q) err = %v, want invalid_value", invalid, err)
		}
	}
}

func TestDetectShell(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		parent   string
		envShell string
		targetOS string
		want     Shell
	}{
		{"parent_zsh", "zsh", "/bin/bash", "darwin", ShellZsh},
		{"parent_login_bash", "-bash", "/usr/bin/fish", "linux", ShellBash},
		{"parent_fish", "fish", "/bin/bash", "linux", ShellFish},
		{"parent_pwsh_exe", "pwsh.exe", "", "windows", ShellPowerShell},
		{"parent_powershell", "PowerShell.EXE", "", "windows", ShellPowerShell},
		{"env_shell_fish", "go", "/usr/local/bin/fish", "linux", ShellFish},
		{"env_shell_zsh", "", "/bin/zsh", "darwin", ShellZsh},
		{"env_shell_pwsh_win", "", `C:\Program Files\PowerShell\7\pwsh.exe`, "windows", ShellPowerShell},
		{"fallback_unix", "unknown", "/bin/sh", "linux", ShellBash},
		{"fallback_darwin", "", "", "darwin", ShellBash},
		{"fallback_windows", "cmd.exe", "", "windows", ShellPowerShell},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := DetectShell(tc.parent, func(k string) string {
				if k == "SHELL" {
					return tc.envShell
				}
				return ""
			}, tc.targetOS)
			if got != tc.want {
				t.Fatalf("DetectShell(%q, SHELL=%q, %q) = %q, want %q", tc.parent, tc.envShell, tc.targetOS, got, tc.want)
			}
		})
	}
}

func TestRenderInitAllShellsAndQuoting(t *testing.T) {
	t.Parallel()
	specialUnix := `/opt/my tools/it's\bin/sshc`
	specialWin := `C:\Program Files\Bob's Tools\sshc.exe`

	cases := []struct {
		shell Shell
		exe   string
		want1 string
		want2 string
	}{
		{
			ShellBash,
			specialUnix,
			`export SSH_ASKPASS='/opt/my tools/it'\''s\bin/sshc'`,
			`export SSH_ASKPASS_REQUIRE='force'`,
		},
		{
			ShellZsh,
			specialUnix,
			`export SSH_ASKPASS='/opt/my tools/it'\''s\bin/sshc'`,
			`export SSH_ASKPASS_REQUIRE='force'`,
		},
		{
			ShellFish,
			specialUnix,
			`set -gx SSH_ASKPASS '/opt/my tools/it\'s\\bin/sshc'`,
			`set -gx SSH_ASKPASS_REQUIRE 'force'`,
		},
		{
			ShellPowerShell,
			specialWin,
			`$env:SSH_ASKPASS = 'C:\Program Files\Bob''s Tools\sshc.exe'`,
			`$env:SSH_ASKPASS_REQUIRE = 'force'`,
		},
	}

	for _, tc := range cases {
		t.Run(string(tc.shell), func(t *testing.T) {
			t.Parallel()
			res, err := RenderInit(tc.shell, tc.exe)
			if err != nil {
				t.Fatalf("RenderInit(%q) error = %v", tc.shell, err)
			}
			if res.Shell != tc.shell || res.Executable != tc.exe {
				t.Fatalf("unexpected meta: %+v", res)
			}
			if len(res.Lines) != 2 || res.Lines[0] != tc.want1 || res.Lines[1] != tc.want2 {
				t.Fatalf("lines = %#v, want [%q, %q]", res.Lines, tc.want1, tc.want2)
			}
			if res.Script != tc.want1+"\n"+tc.want2+"\n" {
				t.Fatalf("script = %q", res.Script)
			}
			if res.Env[EnvAskpass] != tc.exe || res.Env[EnvAskpassRequire] != RequireValue {
				t.Fatalf("env = %#v", res.Env)
			}
		})
	}
}

func TestRenderInitEvalRealShells(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell eval check runs on Unix")
	}
	exe := `/tmp/dir with spaces/it's\sshc`

	for _, pair := range []struct {
		shell Shell
		bin   string
		cmd   string
	}{
		{ShellBash, "bash", `eval "$SCRIPT"; printf '%s|%s' "$SSH_ASKPASS" "$SSH_ASKPASS_REQUIRE"`},
		{ShellZsh, "zsh", `eval "$SCRIPT"; printf '%s|%s' "$SSH_ASKPASS" "$SSH_ASKPASS_REQUIRE"`},
		{ShellFish, "fish", `eval $SCRIPT; printf '%s|%s' "$SSH_ASKPASS" "$SSH_ASKPASS_REQUIRE"`},
	} {
		if _, err := exec.LookPath(pair.bin); err != nil {
			continue
		}
		res, err := RenderInit(pair.shell, exe)
		if err != nil {
			t.Fatalf("RenderInit(%s): %v", pair.shell, err)
		}
		cmd := exec.Command(pair.bin, "-c", pair.cmd)
		cmd.Env = append(cmd.Environ(), "SCRIPT="+res.Script)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s eval failed: %v (%s)", pair.bin, err, string(out))
		}
		want := exe + "|" + RequireValue
		if string(out) != want {
			t.Fatalf("%s eval got %q, want %q", pair.bin, string(out), want)
		}
	}
}

func TestIsOpenSSHTooOld(t *testing.T) {
	t.Parallel()
	cases := []struct {
		ver  hosts.OpenSSHVersion
		want bool
	}{
		{hosts.OpenSSHVersion{Major: 7, Minor: 9}, true},
		{hosts.OpenSSHVersion{Major: 8, Minor: 1}, true},
		{hosts.OpenSSHVersion{Major: 8, Minor: 3}, true},
		{hosts.OpenSSHVersion{Major: 8, Minor: 4}, false},
		{hosts.OpenSSHVersion{Major: 9, Minor: 6}, false},
	}
	for _, tc := range cases {
		if got := IsOpenSSHTooOld(tc.ver); got != tc.want {
			t.Fatalf("IsOpenSSHTooOld(%s) = %v, want %v", tc.ver, got, tc.want)
		}
	}
	if len(SupportedShells()) != 4 || strings.Join(SupportedShells(), ",") != "bash,zsh,fish,powershell" {
		t.Fatalf("SupportedShells() = %v", SupportedShells())
	}
}
