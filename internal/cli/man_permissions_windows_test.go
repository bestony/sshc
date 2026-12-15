//go:build windows

package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestManWindowsACLDeniedTargetAndReadOnlySSHConfig(t *testing.T) {
	home := isolateCleanEnv(t)

	// Prepare a readonly Windows ACL ~/.ssh/config with UTF-8 BOM + CRLF.
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(sshDir, "config")
	orig := []byte("\xef\xbb\xbfHost win-demo\r\n    HostName 10.0.0.5\r\n")
	if err := os.WriteFile(cfgPath, orig, 0o600); err != nil {
		t.Fatal(err)
	}
	beforeACL := configPermissions(t, cfgPath)

	// Create a target directory and deny write access via Windows DACL.
	deniedDir := filepath.Join(home, "denied-man")
	if err := os.MkdirAll(deniedDir, 0o755); err != nil {
		t.Fatal(err)
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sid := "*" + user.User.Sid.String()
	if out, err := exec.Command("icacls", deniedDir, "/deny", sid+":(OI)(CI)(W,AD,WD)").CombinedOutput(); err != nil {
		t.Fatalf("icacls deny: %s %v", string(out), err)
	}
	defer func() {
		if out, err := exec.Command("icacls", deniedDir, "/remove:d", sid).CombinedOutput(); err != nil {
			t.Errorf("icacls restore: %s %v", string(out), err)
		}
	}()

	jOut, jDiag, jCode := invoke("man", "--dir", deniedDir, "--json")
	if jCode != 1 || jDiag != "" {
		t.Fatalf("denied ACL man --dir: code=%d out=%q diag=%q", jCode, jOut, jDiag)
	}
	var payload struct {
		Schema string `json:"schema"`
		Error  struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal([]byte(jOut), &payload); err != nil || payload.Schema != "sshc/v1" || payload.Error.Code != "write_failed" {
		t.Fatalf("denied ACL payload = %q err=%v", jOut, err)
	}

	// Verify ~/.ssh/config bytes and Windows ACL remained untouched.
	got, err := os.ReadFile(cfgPath)
	if err != nil || !bytes.Equal(got, orig) {
		t.Fatalf("SSH config bytes changed: err=%v", err)
	}
	if afterACL := configPermissions(t, cfgPath); afterACL != beforeACL {
		t.Fatalf("SSH config ACL changed:\nbefore: %s\nafter:  %s", beforeACL, afterACL)
	}
}
