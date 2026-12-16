//go:build windows

package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bestony/sshc/internal/safewrite"
	"github.com/bestony/sshc/internal/schema"
	"golang.org/x/sys/windows"
)

func TestImportJSONWindowsACLsBOMCRLFAndDeniedInput(t *testing.T) {
	home := isolateCleanEnv(t)
	t.Setenv("SSHC_CONFIG", "")
	cleanColorEnv(t)
	stateDir := filepath.Join(home, "state")
	appData := filepath.Join(home, "AppData", "Roaming")
	localAppData := filepath.Join(home, "AppData", "Local")
	icaclsPath, err := exec.LookPath("icacls")
	if err != nil {
		t.Fatalf("LookPath(icacls): %v", err)
	}
	t.Setenv("XDG_STATE_HOME", stateDir)
	t.Setenv("APPDATA", appData)
	t.Setenv("LOCALAPPDATA", localAppData)
	t.Setenv("PATH", "")
	t.Setenv("SSHC_LANG", "en")

	// 1. Empty HOME import creates ~/.ssh and ~/.ssh/config with protected current-user DACL,
	//    and stores backup under XDG_STATE_HOME/sshc/backups (never APPDATA/LOCALAPPDATA).
	inputFile := filepath.Join(home, "win-hosts.json")
	bomJSON := append([]byte{0xEF, 0xBB, 0xBF}, []byte(`[{"alias":"win-1","hostname":"10.0.1.1","user":"admin","port":2222,"meta":{"tags":["win"],"group":"ops"}}]`)...)
	if err := os.WriteFile(inputFile, bomJSON, 0o600); err != nil {
		t.Fatal(err)
	}

	out, diag, code := invoke("import", "json", `~\win-hosts.json`, "--json")
	if code != 0 || diag != "" {
		t.Fatalf("windows empty-home import failed: code=%d diag=%q out=%q", code, diag, out)
	}
	var env schema.Envelope[schema.ImportJSONData]
	if err := json.Unmarshal([]byte(out), &env); err != nil || !env.OK || env.Data == nil || !env.Data.Changed || env.Data.Backup == nil {
		t.Fatalf("unexpected windows import envelope: %q err=%v", out, err)
	}
	wantBackupDir, err := safewrite.Canonical(filepath.Join(stateDir, "sshc", "backups"))
	if err != nil {
		t.Fatal(err)
	}
	if !safewrite.Under(wantBackupDir, *env.Data.Backup) {
		t.Fatalf("backup %q not under %q", *env.Data.Backup, wantBackupDir)
	}
	if safewrite.Under(appData, *env.Data.Backup) || safewrite.Under(localAppData, *env.Data.Backup) {
		t.Fatalf("backup unexpectedly placed under APPDATA/LOCALAPPDATA: %q", *env.Data.Backup)
	}

	cfgPath := filepath.Join(home, ".ssh", "config")
	for _, p := range []string{filepath.Join(home, ".ssh"), cfgPath, *env.Data.Backup} {
		sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			t.Fatalf("GetNamedSecurityInfo(%q): %v", p, err)
		}
		ctrl, _, err := sd.Control()
		if err != nil || ctrl&windows.SE_DACL_PROTECTED == 0 {
			t.Fatalf("expected protected DACL on %q, err=%v", p, err)
		}
	}

	// 2. Overwrite existing BOM + CRLF config preserves exact Windows ACL and line endings.
	origCRLF := []byte("\xef\xbb\xbf# Win header\r\nHost win-1\r\n    HostName 10.0.1.1\r\n")
	if err := os.WriteFile(cfgPath, origCRLF, 0o600); err != nil {
		t.Fatal(err)
	}
	beforeSDDL, err := safewrite.Permissions(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	owOut, owDiag, owCode := invoke("import", "json", `~\win-hosts.json`, "--overwrite", "--json")
	if owCode != 0 || owDiag != "" {
		t.Fatalf("windows overwrite import: code=%d diag=%q out=%q", owCode, owDiag, owOut)
	}
	gotCfg, _ := os.ReadFile(cfgPath)
	if !bytes.HasPrefix(gotCfg, []byte{0xEF, 0xBB, 0xBF}) || !bytes.Contains(gotCfg, []byte("# Win header\r\n# sshc: tags=win group=ops\r\nHost win-1\r\n")) {
		t.Fatalf("windows BOM/CRLF mismatch:\n%q", string(gotCfg))
	}
	afterSDDL, err := safewrite.Permissions(cfgPath)
	if err != nil || afterSDDL != beforeSDDL {
		t.Fatalf("Windows ACL changed on overwrite: before=%q after=%q err=%v", beforeSDDL, afterSDDL, err)
	}

	// 3. Deny read on input JSON file via icacls -> read_failed (1) with zero config mutation.
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sid := "*" + user.User.Sid.String()
	if b, err := exec.Command(icaclsPath, inputFile, "/deny", sid+":(RD)").CombinedOutput(); err != nil {
		t.Fatalf("deny input ACL: %s %v", b, err)
	}
	defer func() {
		if b, err := exec.Command(icaclsPath, inputFile, "/remove:d", sid).CombinedOutput(); err != nil {
			t.Errorf("restore input ACL: %s %v", b, err)
		}
	}()
	dOut, dDiag, dCode := invoke("import", "json", inputFile, "--json")
	if dCode != 1 || dDiag != "" || !strings.Contains(dOut, `"code":"read_failed"`) {
		t.Fatalf("windows denied input import: code=%d diag=%q out=%q", dCode, dDiag, dOut)
	}
}
