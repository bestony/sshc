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

	cases := []struct {
		target   string
		wantSDDL string
	}{
		{dir, "D:P(A;OICI;FA;;;" + userSID + ")"},
		{filepath.Join(dir, MarkerFilename(key)), "D:P(A;;FA;;;" + userSID + ")"},
	}
	for _, tc := range cases {
		wantSD, err := windows.SecurityDescriptorFromString(tc.wantSDDL)
		if err != nil {
			t.Fatalf("SecurityDescriptorFromString(%q): %v", tc.wantSDDL, err)
		}
		sd, err := windows.GetNamedSecurityInfo(tc.target, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			t.Fatalf("GetNamedSecurityInfo(%s): %v", tc.target, err)
		}
		control, _, err := sd.Control()
		if err != nil {
			t.Fatalf("Control(%s): %v", tc.target, err)
		}
		if control&windows.SE_DACL_PROTECTED == 0 {
			t.Fatalf("expected SE_DACL_PROTECTED on %s, got SDDL %q", tc.target, sd.String())
		}
		got := sd.String()
		want := wantSD.String()
		gotIdx := strings.IndexByte(got, '(')
		wantIdx := strings.IndexByte(want, '(')
		if gotIdx < 0 || wantIdx < 0 || !strings.HasPrefix(got, "D:P") {
			t.Fatalf("unexpected DACL SDDL format on %s: got %q, want prefix D:P with ACEs %q", tc.target, got, want)
		}
		if got[gotIdx:] != want[wantIdx:] {
			t.Fatalf("DACL ACE mismatch on %s: got %q, want ACEs %q (full got=%q want=%q)", tc.target, got[gotIdx:], want[wantIdx:], got, want)
		}
		if strings.Contains(got, ";;;WD)") || strings.Contains(got, ";;;BU)") {
			t.Fatalf("unexpected broad principal in DACL on %s: %q", tc.target, got)
		}
	}
}
