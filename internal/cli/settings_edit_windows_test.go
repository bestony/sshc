//go:build windows

package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/bestony/sshc/internal/safewrite"
	"golang.org/x/sys/windows"
)

func TestSettingsEditWindowsDACLAndACLPreservation(t *testing.T) {
	home := isolateCleanEnv(t)
	t.Setenv("APPDATA", filepath.Join(home, "AppData", "Roaming"))

	decoy := filepath.Join(home, "AppData", "Roaming", "sshc", "config.toml")
	if err := os.MkdirAll(filepath.Dir(decoy), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(decoy, []byte("color = \"always\"\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	out, diag, code := invoke("settings", "set", "color", "never", "--json")
	if code != 0 || diag != "" {
		t.Fatalf("windows settings set: code=%d out=%q diag=%q", code, out, diag)
	}
	env1 := decodeSettingsEditJSON(t, out, "settings set")
	if !env1.OK || !env1.Data.Changed || env1.Data.Backup != nil {
		t.Fatalf("windows first set envelope = %+v", env1)
	}

	cfgPath := filepath.Join(home, ".config", "sshc", "config.toml")
	const parts = windows.OWNER_SECURITY_INFORMATION | windows.GROUP_SECURITY_INFORMATION | windows.DACL_SECURITY_INFORMATION
	for _, p := range []string{filepath.Dir(cfgPath), cfgPath} {
		sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, parts)
		if err != nil {
			t.Fatalf("GetNamedSecurityInfo(%q): %v", p, err)
		}
		control, _, err := sd.Control()
		if err != nil || control&windows.SE_DACL_PROTECTED == 0 {
			t.Fatalf("expected protected DACL on %q, err=%v SDDL=%s", p, err, sd.String())
		}
	}

	// Preserve CRLF + BOM + ACL on subsequent edit and create backup under XDG_STATE_HOME/sshc/backups/settings.
	orig := []byte("\xef\xbb\xbfcolor = \"never\"\r\n")
	if err := os.WriteFile(cfgPath, orig, 0o600); err != nil {
		t.Fatal(err)
	}
	beforeSDDL, err := safewrite.Permissions(cfgPath)
	if err != nil {
		t.Fatal(err)
	}

	out2, diag2, code2 := invoke("settings", "set", "compat", "1", "--json")
	if code2 != 0 || diag2 != "" {
		t.Fatalf("windows second set: code=%d out=%q diag=%q", code2, out2, diag2)
	}
	env2 := decodeSettingsEditJSON(t, out2, "settings set")
	if !env2.OK || !env2.Data.Changed || env2.Data.Backup == nil {
		t.Fatalf("windows second set envelope = %+v", env2)
	}
	afterSDDL, err := safewrite.Permissions(cfgPath)
	if err != nil || afterSDDL != beforeSDDL {
		t.Fatalf("Windows ACL changed: before=%q after=%q err=%v", beforeSDDL, afterSDDL, err)
	}
	got, err := os.ReadFile(cfgPath)
	if err != nil || !bytes.Equal(got, []byte("\xef\xbb\xbfcolor = \"never\"\r\ncompat = 1\r\n")) {
		t.Fatalf("Windows BOM/CRLF mismatch: got=%q err=%v", string(got), err)
	}
	if decoyGot, err := os.ReadFile(decoy); err != nil || string(decoyGot) != "color = \"always\"\r\n" {
		t.Fatalf("Windows AppData decoy altered: got=%q err=%v", string(decoyGot), err)
	}
}
