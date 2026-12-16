//go:build windows

package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bestony/sshc/internal/connect"
	"golang.org/x/sys/windows"
)

func TestCodeAndConnectWindowWindowsACLPreservationAndDeniedConfig(t *testing.T) {
	home := isolateCleanEnv(t)
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(sshDir, "config")
	orig := "\xef\xbb\xbfHost web-1\r\n    HostName 10.0.1.10\r\n"
	if err := os.WriteFile(cfgPath, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}
	beforeACL := configPermissions(t, cfgPath)

	okRC := runConfig{
		lookPath: func(bin string) (string, error) {
			switch bin {
			case "code", "code.cmd", "code.exe":
				return `C:\Program Files\Microsoft VS Code\bin\code.cmd`, nil
			case "wt.exe", "wt":
				return `C:\WindowsApps\wt.exe`, nil
			default:
				return "", exec.ErrNotFound
			}
		},
		launchCode:     func(connect.CodePlan) error { return nil },
		launchTerminal: func(connect.TerminalPlan) error { return nil },
	}

	// Both `sshc code` and `sshc connect --new-window` must be strictly read-only,
	// preserving Windows DACL SDDL, BOM, and CRLF bytes.
	if out, diag, code := runCLIWithRC([]string{"code", "web-1", "--json"}, okRC); code != 0 || diag != "" || !strings.Contains(out, `"command":"code"`) {
		t.Fatalf("code windows: code=%d out=%q diag=%q", code, out, diag)
	}
	if gotACL := configPermissions(t, cfgPath); gotACL != beforeACL {
		t.Fatalf("code altered Windows ACL:\nbefore: %s\nafter:  %s", beforeACL, gotACL)
	}
	if out, diag, code := runCLIWithRC([]string{"connect", "web-1", "--new-window"}, okRC); code != 0 || out != "" || diag != "" {
		t.Fatalf("connect --new-window windows: code=%d out=%q diag=%q", code, out, diag)
	}
	if gotACL := configPermissions(t, cfgPath); gotACL != beforeACL {
		t.Fatalf("connect --new-window altered Windows ACL:\nbefore: %s\nafter:  %s", beforeACL, gotACL)
	}
	if gotBytes, _ := os.ReadFile(cfgPath); string(gotBytes) != orig {
		t.Fatalf("Windows read-only mismatch:\ngot:  %q\nwant: %q", string(gotBytes), orig)
	}

	// Denied read DACL: both commands return read_failed (exit 1) without altering ACL.
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sid := "*" + user.User.Sid.String()
	if b, err := exec.Command("icacls", cfgPath, "/deny", sid+":(RD)").CombinedOutput(); err != nil {
		t.Fatalf("%s %v", b, err)
	}
	defer func() {
		if b, err := exec.Command("icacls", cfgPath, "/remove:d", sid).CombinedOutput(); err != nil {
			t.Errorf("restore ACL: %s %v", b, err)
		}
	}()
	deniedACL := configPermissions(t, cfgPath)

	out, diag, code := runCLIWithRC([]string{"--config", cfgPath, "code", "web-1", "--json"}, okRC)
	if code != 1 || diag != "" || !strings.Contains(out, "read_failed") || configPermissions(t, cfgPath) != deniedACL {
		t.Fatalf("code denied ACL: code=%d out=%q diag=%q", code, out, diag)
	}
	out, diag, code = runCLIWithRC([]string{"--config", cfgPath, "connect", "web-1", "--new-window"}, okRC)
	if code != 1 || out != "" || diag == "" || configPermissions(t, cfgPath) != deniedACL {
		t.Fatalf("connect --new-window denied ACL: code=%d out=%q diag=%q", code, out, diag)
	}
}
