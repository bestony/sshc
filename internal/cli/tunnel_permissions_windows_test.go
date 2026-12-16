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

func TestTunnelWindowsACLPreservationAndDeniedConfig(t *testing.T) {
	home := isolateCleanEnv(t)
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(sshDir, "config")
	orig := "\xef\xbb\xbfHost prod-db\r\n    HostName 10.0.1.10\r\n"
	if err := os.WriteFile(cfgPath, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}
	beforeACL := configPermissions(t, cfgPath)

	// tunnel add and tunnel rm must preserve Windows DACL SDDL and round-trip bytes.
	if out, diag, code := invoke("tunnel", "add", "prod-db", "db", "-L", "5432:localhost:5432", "--json"); code != 0 || diag != "" {
		t.Fatalf("tunnel add windows: code=%d out=%q diag=%q", code, out, diag)
	}
	if gotACL := configPermissions(t, cfgPath); gotACL != beforeACL {
		t.Fatalf("tunnel add altered Windows ACL:\nbefore: %s\nafter:  %s", beforeACL, gotACL)
	}
	if out, diag, code := invoke("tunnel", "rm", "prod-db", "db", "--json"); code != 0 || diag != "" {
		t.Fatalf("tunnel rm windows: code=%d out=%q diag=%q", code, out, diag)
	}
	if gotACL := configPermissions(t, cfgPath); gotACL != beforeACL {
		t.Fatalf("tunnel rm altered Windows ACL:\nbefore: %s\nafter:  %s", beforeACL, gotACL)
	}
	if gotBytes, _ := os.ReadFile(cfgPath); string(gotBytes) != orig {
		t.Fatalf("Windows round-trip mismatch:\ngot:  %q\nwant: %q", string(gotBytes), orig)
	}

	// Denied read DACL: tunnel ls and tunnel <alias> <name> return read_failed (1) without altering ACL.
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

	out, diag, code := invoke("--config", cfgPath, "tunnel", "ls", "--json")
	if code != 1 || diag != "" || !strings.Contains(out, "read_failed") || configPermissions(t, cfgPath) != deniedACL {
		t.Fatalf("tunnel ls denied ACL: code=%d out=%q diag=%q", code, out, diag)
	}
	out, diag, code = invoke("--config", cfgPath, "tunnel", "prod-db", "db")
	if code != 1 || out != "" || diag == "" || configPermissions(t, cfgPath) != deniedACL {
		t.Fatalf("tunnel start denied ACL: code=%d out=%q diag=%q", code, out, diag)
	}
}
