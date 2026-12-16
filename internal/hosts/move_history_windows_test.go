//go:build windows

package hosts

import (
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestMoveWindowsACLsPreservedAndNewTargetProtected(t *testing.T) {
	srcContent := "Include config.d/*\r\n# sshc: tags=prod\r\nHost web-1\r\n    HostName 10.0.1.10\r\nHost keep\r\n    Port 22\r\n"
	c := fixture(t, map[string]string{"config": srcContent})
	sshDir := filepath.Dir(c.Tree.RootPath)
	newTarget := filepath.Join(sshDir, "config.d", "work")

	srcSDBefore, err := permissions(c.Tree.RootPath)
	if err != nil {
		t.Fatal(err)
	}

	p, err := c.PlanMove(MoveRequest{Alias: "web-1", TargetFile: newTarget})
	if err != nil || p.Capture() != nil {
		t.Fatalf("plan/capture: %v", err)
	}
	if _, err := p.Commit(); err != nil {
		t.Fatalf("commit failed: %v", err)
	}

	// Source ACL must be unchanged.
	srcSDAfter, err := permissions(c.Tree.RootPath)
	if err != nil || srcSDAfter != srcSDBefore {
		t.Fatalf("source ACL changed: got %q want %q (err=%v)", srcSDAfter, srcSDBefore, err)
	}

	// New target file and its parent directory must have protected current-user-only DACL.
	for _, path := range []string{filepath.Dir(newTarget), newTarget} {
		sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			t.Fatalf("GetNamedSecurityInfo(%s): %v", path, err)
		}
		ctrl, _, err := sd.Control()
		if err != nil {
			t.Fatal(err)
		}
		if ctrl&windows.SE_DACL_PROTECTED == 0 {
			t.Fatalf("expected protected DACL on %s, got SDDL %s", path, sd.String())
		}
	}
}
