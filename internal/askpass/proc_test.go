package askpass

import (
	"testing"
)

func TestParentInfoJumpHostAndClientDetection(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name       string
		info       ParentInfo
		wantClient bool
		wantJump   bool
	}{
		{
			name:       "direct_ssh_target",
			info:       ParentInfo{Name: "ssh", Argv: []string{"ssh", "target"}, Ancestors: []string{"bash"}},
			wantClient: true,
			wantJump:   false,
		},
		{
			name:       "scp_spawns_ssh_target",
			info:       ParentInfo{Name: "ssh", Argv: []string{"ssh", "-x", "-oForwardAgent=no", "--", "target", "scp -t /tmp"}, Ancestors: []string{"scp", "bash"}},
			wantClient: true,
			wantJump:   false,
		},
		{
			name:       "ssh_inside_remote_sshd_session_not_jump",
			info:       ParentInfo{Name: "ssh", Argv: []string{"ssh", "target"}, Ancestors: []string{"bash", "sshd"}},
			wantClient: true,
			wantJump:   false,
		},
		{
			name:       "proxyjump_inner_ssh_with_W_and_ssh_grandparent",
			info:       ParentInfo{Name: "ssh", Argv: []string{"ssh", "-l", "jump", "-p", "2222", "-W", "[127.0.0.1]:2223", "bastion"}, Ancestors: []string{"ssh", "bash"}},
			wantClient: true,
			wantJump:   true,
		},
		{
			name:       "proxyjump_windows_no_argv_but_ssh_exe_ancestor",
			info:       ParentInfo{Name: "ssh.exe", Ancestors: []string{"ssh.exe", "pwsh.exe"}},
			wantClient: true,
			wantJump:   true,
		},
		{
			name:       "proxycommand_sh_spawning_ssh_W",
			info:       ParentInfo{Name: "ssh", Argv: []string{"ssh", "-qW", "10.0.0.2:22", "bastion"}, Ancestors: []string{"sh", "ssh"}},
			wantClient: true,
			wantJump:   true,
		},
		{
			name:       "remote_command_with_dash_W_not_jump",
			info:       ParentInfo{Name: "ssh", Argv: []string{"ssh", "-p", "2222", "target", "echo", "-W", "foo"}, Ancestors: []string{"sshc"}},
			wantClient: true,
			wantJump:   false,
		},
		{
			name:       "option_value_with_dash_W_not_jump",
			info:       ParentInfo{Name: "ssh", Argv: []string{"ssh", "-o", "SetEnv=FOO=-W", "target"}, Ancestors: []string{"bash"}},
			wantClient: true,
			wantJump:   false,
		},
		{
			name:       "ssh_keygen_client",
			info:       ParentInfo{Name: "ssh-keygen", Argv: []string{"ssh-keygen", "-y", "-f", "id"}, Ancestors: []string{"bash"}},
			wantClient: true,
			wantJump:   false,
		},
		{
			name:       "interactive_shell_not_ssh_client",
			info:       ParentInfo{Name: "bash", Ancestors: []string{"tmux"}},
			wantClient: false,
			wantJump:   false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := tc.info.IsOpenSSHClient(); got != tc.wantClient {
				t.Fatalf("IsOpenSSHClient() = %v, want %v", got, tc.wantClient)
			}
			if got := tc.info.IsJumpHost(); got != tc.wantJump {
				t.Fatalf("IsJumpHost() = %v, want %v", got, tc.wantJump)
			}
		})
	}
}

func TestDefaultInspectorInspectParent(t *testing.T) {
	info := DefaultInspector().InspectParent()
	if info.PID <= 0 {
		t.Fatalf("expected positive parent PID, got %+v", info)
	}
	if info.Name == "" {
		t.Fatalf("expected non-empty parent Name on current OS, got %+v", info)
	}
	if info.StartID == "" {
		t.Fatalf("expected non-empty StartID on current OS, got %+v", info)
	}
}

func TestMatchesCurrentExecutable(t *testing.T) {
	t.Parallel()
	if !MatchesCurrentExecutable("/usr/local/bin/sshc", "/usr/local/bin/sshc") {
		t.Fatal("exact path should match")
	}
	if !MatchesCurrentExecutable("sshc", "/opt/bin/sshc") {
		t.Fatal("bare sshc should match")
	}
	if !MatchesCurrentExecutable(`C:\Tools\SSHC.EXE`, `c:\tools\sshc.exe`) {
		t.Fatal("windows case-insensitive path should match")
	}
	if MatchesCurrentExecutable("/usr/bin/ssh-askpass", "/usr/local/bin/sshc") {
		t.Fatal("different askpass binary should not match")
	}
	if MatchesCurrentExecutable("", "/usr/local/bin/sshc") {
		t.Fatal("empty env should not match")
	}
}
