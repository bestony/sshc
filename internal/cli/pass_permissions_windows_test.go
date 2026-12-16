//go:build windows

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bestony/sshc/internal/safewrite"
	"github.com/bestony/sshc/internal/secrets"
	"github.com/bestony/sshc/internal/ui"
	"golang.org/x/sys/windows"
)

func TestPassSetWindowsACLsForSSHConfigAndAgeFiles(t *testing.T) {
	home := t.TempDir()
	stateDir := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	if err := safewrite.EnsurePrivateDir(sshDir); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(sshDir, "config")
	if err := os.WriteFile(cfgPath, []byte("Host win-nas\r\n  HostName 10.0.0.50\r\n  User admin\r\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := safewrite.PrivateFile(cfgPath); err != nil {
		t.Fatal(err)
	}
	beforeCfgACL, err := safewrite.Permissions(cfgPath)
	if err != nil {
		t.Fatal(err)
	}

	prober, _ := newQueuedPasswordProber(true, false, "win-secret", "win-master", "win-master")
	out, _, code := runPassIsolated([]string{"pass", "set", "win-nas", "--json"}, home, map[string]string{
		"SSHC_LANG":         "en",
		"SSHC_SECRET_STORE": "file",
		"XDG_STATE_HOME":    stateDir,
	}, func(rc *runConfig) {
		rc.stdin = fakeTTYFile(5)
		rc.streamOpts = ui.StreamOptions{Prober: prober, GOOS: "windows"}
		rc.passHooks.cache = secrets.NoopCache{}
	})
	if code != 0 {
		t.Fatalf("windows pass set failed: code=%d out=%q", code, out)
	}

	afterCfgACL, err := safewrite.Permissions(cfgPath)
	if err != nil || afterCfgACL != beforeCfgACL {
		t.Fatalf("ssh_config ACL changed: before=%q after=%q err=%v", beforeCfgACL, afterCfgACL, err)
	}

	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sid := u.User.Sid.String()
	const parts = windows.OWNER_SECURITY_INFORMATION | windows.GROUP_SECURITY_INFORMATION | windows.DACL_SECURITY_INFORMATION
	for _, p := range []string{
		filepath.Join(home, ".config", "sshc"),
		filepath.Join(home, ".config", "sshc", "identity.age"),
		filepath.Join(home, ".config", "sshc", "secrets.age"),
	} {
		sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, parts)
		if err != nil {
			t.Fatalf("GetNamedSecurityInfo(%s): %v", p, err)
		}
		control, _, err := sd.Control()
		sddl := sd.String()
		if err != nil || control&windows.SE_DACL_PROTECTED == 0 || !strings.Contains(sddl, sid) {
			t.Fatalf("expected protected current-user DACL on %s, got %q err=%v", p, sddl, err)
		}
	}
}
