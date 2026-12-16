//go:build windows

package secrets

import (
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestFileStoreEnforcesWindowsProtectedCurrentUserDACL(t *testing.T) {
	home := t.TempDir()
	store, err := Resolve(ResolveOptions{
		Mode:        ModeFile,
		Getenv:      func(string) string { return "" },
		UserHomeDir: func() (string, error) { return home, nil },
		Prompter:    PrompterFunc(func(bool) ([]byte, error) { return []byte("win-master-pw"), nil }),
		Cache:       NoopCache{},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Set("admin@10.0.0.5:22", []byte("win-secret")); err != nil {
		t.Fatalf("Set: %v", err)
	}

	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sid := u.User.Sid.String()

	const parts = windows.OWNER_SECURITY_INFORMATION | windows.GROUP_SECURITY_INFORMATION | windows.DACL_SECURITY_INFORMATION
	cfgDir := filepath.Join(home, ".config", "sshc")
	for _, p := range []string{
		cfgDir,
		filepath.Join(cfgDir, "identity.age"),
		filepath.Join(cfgDir, "secrets.age"),
	} {
		sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, parts)
		if err != nil {
			t.Fatalf("GetNamedSecurityInfo(%s): %v", p, err)
		}
		control, _, err := sd.Control()
		sddl := sd.String()
		if err != nil || control&windows.SE_DACL_PROTECTED == 0 || !strings.Contains(sddl, sid) {
			t.Fatalf("expected protected current-user DACL for %s, got SDDL %q err=%v", p, sddl, err)
		}
	}
}
