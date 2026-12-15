//go:build windows

package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestKnockWindowsACLPreservationAndDeniedConfig(t *testing.T) {
	home := isolateCleanEnv(t)
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(sshDir, "config")
	orig := "\xef\xbb\xbfHost web-1\r\n    HostName 10.0.1.11\r\n"
	if err := os.WriteFile(cfgPath, []byte(orig), 0600); err != nil {
		t.Fatal(err)
	}
	beforeACL := configPermissions(t, cfgPath)
	lookPath := func(string) (string, error) { return `C:\bin\sshc.exe`, nil }

	// knock set and knock unset must preserve the Windows DACL SDDL.
	if out, diag, code := runKnockCLI(runConfig{lookPath: lookPath}, "knock", "set", "web-1", "tcp:7000", "udp:8000", "--json"); code != 0 || diag != "" {
		t.Fatalf("knock set windows: code=%d out=%q diag=%q", code, out, diag)
	}
	if gotACL := configPermissions(t, cfgPath); gotACL != beforeACL {
		t.Fatalf("knock set altered Windows ACL:\nbefore: %s\nafter:  %s", beforeACL, gotACL)
	}
	if out, diag, code := runKnockCLI(runConfig{lookPath: lookPath}, "knock", "unset", "web-1", "--json"); code != 0 || diag != "" {
		t.Fatalf("knock unset windows: code=%d out=%q diag=%q", code, out, diag)
	}
	if gotACL := configPermissions(t, cfgPath); gotACL != beforeACL {
		t.Fatalf("knock unset altered Windows ACL:\nbefore: %s\nafter:  %s", beforeACL, gotACL)
	}
	if gotBytes, _ := os.ReadFile(cfgPath); string(gotBytes) != orig {
		t.Fatalf("round-trip mismatch on Windows:\ngot:  %q\nwant: %q", string(gotBytes), orig)
	}

	// Denied read DACL: knock returns permission_denied (6) and proxy exits 1 with empty stdout; ACL unchanged.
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

	out, diag, code := invoke("--config", cfgPath, "knock", "web-1", "--json")
	if code != 6 || diag != "" || !strings.Contains(out, "permission_denied") || configPermissions(t, cfgPath) != deniedACL {
		t.Fatalf("knock denied ACL: code=%d out=%q diag=%q", code, out, diag)
	}
	out, diag, code = invoke("--config", cfgPath, "proxy", "web-1", "127.0.0.1", "22")
	if code != 1 || out != "" || diag == "" || configPermissions(t, cfgPath) != deniedACL {
		t.Fatalf("proxy denied ACL: code=%d out=%q diag=%q", code, out, diag)
	}
}
