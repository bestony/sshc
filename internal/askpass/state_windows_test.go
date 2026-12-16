//go:build windows

package askpass

import (
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestStateStoreWindowsPrivateACL(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state", "sshc", "askpass")
	store := StateStore{TTL: MarkerTTL}
	key := SessionKey("win-acl-session", ParentInfo{PID: 42, StartID: "1:2"})

	claimed, err := store.Claim(dir, key)
	if err != nil || !claimed {
		t.Fatalf("Claim = (%v, %v), want (true, nil)", claimed, err)
	}

	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatalf("GetTokenUser: %v", err)
	}
	userSID := u.User.Sid.String()

	for _, target := range []string{dir, filepath.Join(dir, MarkerFilename(key))} {
		sd, err := windows.GetNamedSecurityInfo(target, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			t.Fatalf("GetNamedSecurityInfo(%s): %v", target, err)
		}
		sddl := sd.String()
		if !strings.Contains(sddl, "D:P") {
			t.Fatalf("expected protected DACL on %s, got SDDL %q", target, sddl)
		}
		if !strings.Contains(sddl, userSID) {
			t.Fatalf("expected current user SID %s in DACL on %s, got SDDL %q", userSID, target, sddl)
		}
		if strings.Contains(sddl, "WD") || strings.Contains(sddl, "BU") {
			t.Fatalf("unexpected broad principal in DACL on %s: %q", target, sddl)
		}
	}
}
