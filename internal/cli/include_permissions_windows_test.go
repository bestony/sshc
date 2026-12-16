//go:build windows

package cli

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/bestony/sshc/internal/safewrite"
	"golang.org/x/sys/windows"
)

func TestIncludeAddWindowsACLPreservationAndDeniedHandling(t *testing.T) {
	home := isolateCleanEnv(t)
	cleanColorEnv(t)
	t.Setenv("SSHC_CONFIG", "")
	t.Setenv("SSHC_LANG", "en")
	stateDir := filepath.Join(home, "state")
	t.Setenv("XDG_STATE_HOME", stateDir)

	sshDir := filepath.Join(home, ".ssh")
	confDir := filepath.Join(sshDir, "config.d")
	if err := os.MkdirAll(confDir, 0o700); err != nil {
		t.Fatal(err)
	}
	okFile := filepath.Join(confDir, "work.conf")
	deniedFile := filepath.Join(sshDir, "denied.conf")
	cfgPath := filepath.Join(sshDir, "config")

	origCfg := []byte("\xef\xbb\xbf# Win header\r\nHost win-main\r\n    HostName 10.0.0.1\r\n")
	if err := os.WriteFile(cfgPath, origCfg, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(okFile, []byte("Host win-work\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(deniedFile, []byte("Host win-denied\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sid := "*" + user.User.Sid.String()

	// 1. Successful commit preserves Windows ACL, BOM, CRLF, and stores backup under XDG_STATE_HOME (never AppData).
	beforeACL := configPermissions(t, cfgPath)
	out, diag, code := invoke("include", "add", `config.d\*`, "--json")
	if code != 0 || diag != "" {
		t.Fatalf("windows include add: code=%d diag=%q out=%q", code, diag, out)
	}
	env := parseIncludeEnvelope(t, out)
	if !env.OK || env.Data == nil || !env.Data.Changed || env.Data.Backup == nil {
		t.Fatalf("windows include add envelope: %+v", env)
	}
	wantBackupDir, err := safewrite.Canonical(filepath.Join(stateDir, "sshc", "backups"))
	if err != nil {
		t.Fatalf("Canonical backup dir: %v", err)
	}
	if !safewrite.Under(wantBackupDir, *env.Data.Backup) {
		t.Fatalf("windows backup %q outside XDG_STATE_HOME %q", *env.Data.Backup, wantBackupDir)
	}
	if configPermissions(t, cfgPath) != beforeACL {
		t.Fatalf("windows ACL changed after include add")
	}
	wantCfg := []byte("\xef\xbb\xbf# Win header\r\nInclude config.d\\*\r\nHost win-main\r\n    HostName 10.0.0.1\r\n")
	if got, _ := os.ReadFile(cfgPath); !bytes.Equal(got, wantCfg) {
		t.Fatalf("windows config mismatch: got=%q want=%q", got, wantCfg)
	}

	// 2. Deny read on newly matched file -> read_failed (exit 1), root config unchanged.
	if b, err := exec.Command("icacls", deniedFile, "/deny", sid+":(RD)").CombinedOutput(); err != nil {
		t.Fatalf("deny sub ACL: %s %v", b, err)
	}
	defer func() {
		if b, err := exec.Command("icacls", deniedFile, "/remove:d", sid).CombinedOutput(); err != nil {
			t.Errorf("restore sub ACL: %s %v", b, err)
		}
	}()
	dOut, dDiag, dCode := invoke("include", "add", "denied.conf", "--json")
	if dCode != 1 || dDiag != "" {
		t.Fatalf("windows denied match: code=%d diag=%q out=%q", dCode, dDiag, dOut)
	}
	dEnv := parseIncludeEnvelope(t, dOut)
	if dEnv.OK || dEnv.Error == nil || dEnv.Error.Code != "read_failed" {
		t.Fatalf("expected read_failed on denied match, got %+v", dEnv)
	}
	if got, _ := os.ReadFile(cfgPath); !bytes.Equal(got, wantCfg) {
		t.Fatalf("root config modified despite denied match")
	}

	// 3. Deny read on root config -> read_failed (exit 1), ACL preserved.
	if b, err := exec.Command("icacls", cfgPath, "/deny", sid+":(RD)").CombinedOutput(); err != nil {
		t.Fatalf("deny root ACL: %s %v", b, err)
	}
	defer func() {
		if b, err := exec.Command("icacls", cfgPath, "/remove:d", sid).CombinedOutput(); err != nil {
			t.Errorf("restore root ACL: %s %v", b, err)
		}
	}()
	deniedRootACL := configPermissions(t, cfgPath)
	rOut, rDiag, rCode := invoke("include", "add", "other.conf", "--json")
	if rCode != 1 || rDiag != "" {
		t.Fatalf("windows denied root: code=%d diag=%q out=%q", rCode, rDiag, rOut)
	}
	rEnv := parseIncludeEnvelope(t, rOut)
	if rEnv.OK || rEnv.Error == nil || rEnv.Error.Code != "read_failed" || configPermissions(t, cfgPath) != deniedRootACL {
		t.Fatalf("expected read_failed & intact ACL on denied root, got %+v", rEnv)
	}
}
