//go:build windows

package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/bestony/sshc/internal/safewrite"
	"github.com/bestony/sshc/internal/schema"
	"golang.org/x/sys/windows"
)

func TestBackupRestoreWindowsACLsAppDataAndBackslashFilter(t *testing.T) {
	home, state, sshDir, cfgPath := setupBackupCLIEnv(t)
	appData := filepath.Join(home, "AppData", "Roaming")
	localAppData := filepath.Join(home, "AppData", "Local")
	t.Setenv("APPDATA", appData)
	t.Setenv("LOCALAPPDATA", localAppData)

	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	orig := "\xef\xbb\xbfHost win-box\r\n    HostName 10.0.0.10\r\n    Port 22\r\n"
	if err := os.WriteFile(cfgPath, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}
	beforeSDDL, err := safewrite.Permissions(cfgPath)
	if err != nil {
		t.Fatal(err)
	}

	if out, diag, code := invoke("set", "win-box", "Port", "2222"); code != 0 || diag != "" {
		t.Fatalf("set failed: code=%d out=%q diag=%q", code, out, diag)
	}

	// Filter with Windows backslash tilde syntax and uppercase path.
	lsOut, lsDiag, lsCode := invoke("backup", "ls", `~\.ssh\CONFIG`, "--json")
	if lsCode != 0 || lsDiag != "" {
		t.Fatalf("backup ls windows filter: code=%d diag=%q out=%q", lsCode, lsDiag, lsOut)
	}
	var lsEnv schema.Envelope[schema.BackupListData]
	if err := json.Unmarshal([]byte(lsOut), &lsEnv); err != nil || !lsEnv.OK || lsEnv.Data == nil || len(lsEnv.Data.Backups) != 1 {
		t.Fatalf("unexpected windows backup ls: %q err=%v", lsOut, err)
	}

	// Restore preserves BOM, CRLF, and Windows ACL.
	resOut, resDiag, resCode := invoke("backup", "restore", "1", "--yes", "--json")
	if resCode != 0 || resDiag != "" {
		t.Fatalf("backup restore windows: code=%d diag=%q out=%q", resCode, resDiag, resOut)
	}
	var resEnv schema.Envelope[schema.BackupRestoreData]
	if err := json.Unmarshal([]byte(resOut), &resEnv); err != nil || !resEnv.OK || resEnv.Data == nil || !resEnv.Data.Changed || resEnv.Data.Backup == nil {
		t.Fatalf("unexpected windows restore envelope: %q err=%v", resOut, err)
	}
	got, err := os.ReadFile(cfgPath)
	if err != nil || !bytes.Equal(got, []byte(orig)) {
		t.Fatalf("Windows BOM/CRLF mismatch: got=%q err=%v", string(got), err)
	}
	afterSDDL, err := safewrite.Permissions(cfgPath)
	if err != nil || afterSDDL != beforeSDDL {
		t.Fatalf("Windows ACL changed: before=%q after=%q err=%v", beforeSDDL, afterSDDL, err)
	}

	// Verify backup file itself has protected DACL and lives under $XDG_STATE_HOME/sshc/backups (never APPDATA/LOCALAPPDATA).
	wantBackupDir, err := safewrite.Canonical(filepath.Join(state, "sshc", "backups"))
	if err != nil {
		t.Fatal(err)
	}
	if !safewrite.Under(wantBackupDir, *resEnv.Data.Backup) {
		t.Fatalf("backup %q not under %q", *resEnv.Data.Backup, wantBackupDir)
	}
	if safewrite.Under(appData, *resEnv.Data.Backup) || safewrite.Under(localAppData, *resEnv.Data.Backup) {
		t.Fatalf("backup unexpectedly under test APPDATA/LOCALAPPDATA: %q", *resEnv.Data.Backup)
	}
	sd, err := windows.GetNamedSecurityInfo(*resEnv.Data.Backup, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("GetNamedSecurityInfo(%q): %v", *resEnv.Data.Backup, err)
	}
	ctrl, _, err := sd.Control()
	if err != nil || ctrl&windows.SE_DACL_PROTECTED == 0 {
		t.Fatalf("expected protected DACL on backup file %q, err=%v", *resEnv.Data.Backup, err)
	}
}
