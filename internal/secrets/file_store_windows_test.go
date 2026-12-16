//go:build windows

package secrets

import (
	"path/filepath"
	"testing"
	"unsafe"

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
		if err != nil || control&windows.SE_DACL_PROTECTED == 0 {
			t.Fatalf("expected protected DACL for %s, got SDDL %q err=%v", p, sd.String(), err)
		}
		dacl, _, err := sd.DACL()
		if err != nil || dacl == nil || dacl.AceCount == 0 {
			t.Fatalf("expected non-empty DACL for %s, got SDDL %q err=%v", p, sd.String(), err)
		}
		for i := uint32(0); i < uint32(dacl.AceCount); i++ {
			var ace *windows.ACCESS_ALLOWED_ACE
			if err := windows.GetAce(dacl, i, &ace); err != nil || ace == nil {
				t.Fatalf("GetAce(%s, %d): %v", p, i, err)
			}
			aceSID := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
			if !aceSID.Equals(u.User.Sid) {
				t.Fatalf("unexpected non-current-user ACE SID %s for %s (SDDL=%q)", aceSID.String(), p, sd.String())
			}
		}
	}
}
