//go:build windows

package cli

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bestony/sshc/internal/sshkey"
	"github.com/bestony/sshc/internal/terminal"
	"golang.org/x/sys/windows"
)

func TestKeyRevokeWindowsACLReadOnlyAndDeniedHandling(t *testing.T) {
	home := isolateCleanEnv(t)
	cleanColorEnv(t)
	stateDir := filepath.Join(home, "state")
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}

	cfgPath := filepath.Join(sshDir, "config")
	pubPath := filepath.Join(sshDir, "id_win.pub")
	origCfg := []byte("\xef\xbb\xbfHost win-box\r\n    HostName 10.0.0.1\r\n    IdentityFile ~\\.ssh\\id_win\r\n")
	origPub := []byte("\xef\xbb\xbf" + strings.TrimSuffix(synthRevokeEd25519Pub(88, "win@test"), "\n") + "\r\n")
	if err := os.WriteFile(cfgPath, origCfg, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pubPath, origPub, 0o600); err != nil {
		t.Fatal(err)
	}

	nonTTY := terminal.NewProber(func(int) bool { return false }, func(uintptr) bool { return false }, nil, nil)
	okHook := keyHooks{
		runRevokeSession: func(context.Context, []string, sshkey.RevokeTarget, bool) sshkey.RevokeSessionResult {
			return sshkey.RevokeSessionResult{ReadyReached: true, AlreadyAbsent: true}
		},
	}

	beforeCfgACL := configPermissions(t, cfgPath)
	beforePubACL := configPermissions(t, pubPath)

	// 1. Dry-run and execution preserve CRLF, BOM, and Windows ACLs without creating sshc state/config dirs.
	for _, args := range [][]string{
		{"--json", "key", "revoke", "win-box", "--dry-run"},
		{"--json", "key", "revoke", "win-box", "--yes"},
	} {
		out, diag, code := runKeyCLI(args, home, stateDir, nil, nil, nonTTY, okHook)
		if code != 0 || diag != "" || !strings.Contains(out, `"ok":true`) {
			t.Fatalf("%v failed: code=%d out=%q diag=%q", args, code, out, diag)
		}
	}
	if configPermissions(t, cfgPath) != beforeCfgACL || configPermissions(t, pubPath) != beforePubACL {
		t.Fatalf("key revoke altered Windows ACL")
	}
	if got, _ := os.ReadFile(cfgPath); !bytes.Equal(got, origCfg) {
		t.Fatalf("config bytes changed")
	}
	if got, _ := os.ReadFile(pubPath); !bytes.Equal(got, origPub) {
		t.Fatalf("pub bytes changed")
	}

	// 2. Windows ssh_not_found includes Optional Features hint (exit 127).
	out, diag, code := runKeyCLI([]string{"--json", "--lang", "en", "key", "revoke", "win-box", "--yes"}, home, stateDir, nil, nil, nonTTY, keyHooks{
		lookPath: func(string) (string, error) { return "", exec.ErrNotFound },
	})
	if code != 127 || diag != "" || !strings.Contains(out, `"code":"ssh_not_found"`) || !strings.Contains(out, "Optional features") {
		t.Fatalf("windows ssh_not_found: code=%d out=%q diag=%q", code, out, diag)
	}

	// 3. Deny read on .pub via Windows ACL -> read_failed (exit 1), ACL & bytes preserved.
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sid := "*" + user.User.Sid.String()
	if b, err := exec.Command("icacls", pubPath, "/deny", sid+":(RD)").CombinedOutput(); err != nil {
		t.Fatalf("deny pub ACL: %s %v", b, err)
	}
	defer func() {
		if b, err := exec.Command("icacls", pubPath, "/remove:d", sid).CombinedOutput(); err != nil {
			t.Errorf("restore pub ACL: %s %v", b, err)
		}
	}()
	deniedPubACL := configPermissions(t, pubPath)

	out, diag, code = runKeyCLI([]string{"--json", "key", "revoke", "win-box", "--key", pubPath, "--yes"}, home, stateDir, nil, nil, nonTTY, okHook)
	if code != 1 || diag != "" || !strings.Contains(out, `"code":"read_failed"`) || configPermissions(t, pubPath) != deniedPubACL {
		t.Fatalf("windows denied pub: code=%d out=%q diag=%q", code, out, diag)
	}

	for _, mustNotExist := range []string{
		filepath.Join(home, ".config", "sshc"),
		stateDir,
	} {
		if _, err := os.Stat(mustNotExist); !os.IsNotExist(err) {
			t.Fatalf("must not create %q", mustNotExist)
		}
	}
}
