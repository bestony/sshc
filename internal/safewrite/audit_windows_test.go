//go:build windows

package safewrite

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuditSSHPermissionsWindowsACL(t *testing.T) {
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	if err := PrivateDir(sshDir); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(sshDir, "config")
	if err := os.WriteFile(cfg, []byte("Host demo\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := PrivateFile(cfg); err != nil {
		t.Fatal(err)
	}

	// Protected current-user-only ACL -> zero warnings.
	if issues := AuditSSHPermissions(cfg, sshDir, home); len(issues) != 0 {
		t.Fatalf("private Windows ACL must not warn: %+v", issues)
	}

	// Grant read-only to Everyone (*S-1-1-0) -> not writable, still zero warnings.
	if out, err := exec.Command("icacls", cfg, "/grant", "*S-1-1-0:(R)").CombinedOutput(); err != nil {
		t.Fatalf("icacls grant R: %v %s", err, out)
	}
	if issues := AuditSSHPermissions(cfg, sshDir, home); len(issues) != 0 {
		t.Fatalf("Everyone read-only ACL must not warn: %+v", issues)
	}

	// Grant write to Everyone (*S-1-1-0) -> warns with icacls fix command, ACL untouched.
	if out, err := exec.Command("icacls", cfg, "/grant", "*S-1-1-0:(W)").CombinedOutput(); err != nil {
		t.Fatalf("icacls grant W: %v %s", err, out)
	}
	beforeACL, err := Permissions(cfg)
	if err != nil {
		t.Fatal(err)
	}
	issues := AuditSSHPermissions(cfg, sshDir, home)
	if len(issues) != 1 || issues[0].Kind != PermKindFile || !strings.Contains(issues[0].FixCmd, "icacls") {
		t.Fatalf("Everyone write ACL expected 1 icacls issue, got %+v", issues)
	}
	afterACL, err := Permissions(cfg)
	if err != nil || afterACL != beforeACL {
		t.Fatalf("audit altered Windows ACL: before=%q after=%q err=%v", beforeACL, afterACL, err)
	}

	// Deny Everyone write -> effective write removed, zero warnings.
	if out, err := exec.Command("icacls", cfg, "/deny", "*S-1-1-0:(W)").CombinedOutput(); err != nil {
		t.Fatalf("icacls deny W: %v %s", err, out)
	}
	if issues := AuditSSHPermissions(cfg, sshDir, home); len(issues) != 0 {
		t.Fatalf("denied Everyone write ACL must not warn: %+v", issues)
	}
	_ = PrivateFile(cfg)

	// Grant Users (*S-1-5-32-545) write on .ssh dir -> warns with directory icacls command.
	if out, err := exec.Command("icacls", sshDir, "/grant", "*S-1-5-32-545:(W)").CombinedOutput(); err != nil {
		t.Fatalf("icacls dir grant W: %v %s", err, out)
	}
	t.Cleanup(func() { _ = PrivateDir(sshDir) })
	issues = AuditSSHPermissions(cfg, sshDir, home)
	if len(issues) != 1 || issues[0].Kind != PermKindDir || !strings.Contains(issues[0].FixCmd, "icacls") || !strings.Contains(issues[0].FixCmd, "(OI)(CI)(F)") {
		t.Fatalf("Users write on .ssh expected dir icacls issue, got %+v", issues)
	}
	_ = PrivateDir(sshDir)

	// AuditSSHPaths checks included child config files and deduplicates duplicate entries.
	confD := filepath.Join(sshDir, "config.d")
	if err := PrivateDir(confD); err != nil {
		t.Fatal(err)
	}
	inc := filepath.Join(confD, "work")
	if err := os.WriteFile(inc, []byte("Host work\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := PrivateFile(inc); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("icacls", inc, "/grant", "*S-1-1-0:(W)").CombinedOutput(); err != nil {
		t.Fatalf("icacls inc grant W: %v %s", err, out)
	}
	t.Cleanup(func() { _ = PrivateFile(inc) })
	multiIssues := AuditSSHPaths(sshDir, []string{cfg, inc, inc}, home)
	if len(multiIssues) != 1 || multiIssues[0].Kind != PermKindFile || !strings.Contains(multiIssues[0].FixCmd, "icacls") {
		t.Fatalf("AuditSSHPaths expected 1 deduplicated included-file issue, got %+v", multiIssues)
	}
}
