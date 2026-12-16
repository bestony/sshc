//go:build windows

package connect

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestLoadCheckedWindowsACLDenied(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "denied-config")
	if err := os.WriteFile(cfg, []byte("\ufeffHost win-secret\r\n  HostName 10.0.0.9\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sid := "*" + user.User.Sid.String()
	if out, err := exec.Command("icacls", cfg, "/deny", sid+":(RD)").CombinedOutput(); err != nil {
		t.Fatalf("icacls deny failed: %s %v", out, err)
	}
	defer func() {
		if out, err := exec.Command("icacls", cfg, "/remove:d", sid).CombinedOutput(); err != nil {
			t.Errorf("icacls restore failed: %s %v", out, err)
		}
	}()

	_, err = LoadChecked(cfg)
	var f *Failure
	if !errors.As(err, &f) || f.Code != "read_failed" {
		t.Fatalf("Windows ACL denied got %v, want read_failed", err)
	}
}
