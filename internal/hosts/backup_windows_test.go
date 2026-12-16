//go:build windows

package hosts

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestBackupWindowsCaseInsensitivePruningAndACLs(t *testing.T) {
	orig := "\xef\xbb\xbfHost win\r\n    Port 22\r\n"
	c := fixture(t, map[string]string{"config": orig})
	sshDir := filepath.Dir(c.Tree.RootPath)
	curHome := filepath.Dir(sshDir)
	opts := BackupOptions{
		Getenv:      func(k string) string { return os.Getenv(k) },
		UserHomeDir: func() (string, error) { return curHome, nil },
		Verify:      VerifyOptions{Disabled: true},
	}

	sdBefore, err := permissions(c.Tree.RootPath)
	if err != nil {
		t.Fatal(err)
	}

	// Perform 12 edits to verify Windows case-insensitive canonical key prunes to 10.
	var lastBackup string
	for i := 0; i < 12; i++ {
		p, err := reload(t).Plan(Request{Command: "set", Alias: "win", Settings: []Setting{{Key: "Port", Value: strconv.Itoa(2200 + i)}}})
		if err != nil || p.Capture() != nil {
			t.Fatalf("edit %d: %v", i, err)
		}
		p.Verify = VerifyOptions{Disabled: true}
		lastBackup, err = p.Commit()
		if err != nil {
			t.Fatal(err)
		}
	}

	// Backup record itself must have protected current-user-only DACL.
	sdBackup, err := windows.GetNamedSecurityInfo(lastBackup, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("GetNamedSecurityInfo(%s): %v", lastBackup, err)
	}
	ctrl, _, err := sdBackup.Control()
	if err != nil || ctrl&windows.SE_DACL_PROTECTED == 0 {
		t.Fatalf("expected protected DACL on backup record %s, err=%v", lastBackup, err)
	}

	// Filter using different casing and backslash tilde syntax.
	upperPath := strings.ToUpper(c.Tree.RootPath)
	for _, query := range []string{upperPath, `~\.ssh\CONFIG`} {
		res, err := ListBackups(query, opts)
		if err != nil {
			t.Fatalf("ListBackups(%q): %v", query, err)
		}
		if len(res.Backups) != 10 {
			t.Fatalf("ListBackups(%q): got %d backups, want 10", query, len(res.Backups))
		}
	}

	// Restore existing file preserves ACL.
	oldestID := "3"
	rp, err := PlanRestoreBackup(oldestID, opts)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rp.Commit(); err != nil {
		t.Fatal(err)
	}
	sdAfter, err := permissions(c.Tree.RootPath)
	if err != nil || sdAfter != sdBefore {
		t.Fatalf("ACL changed on restore: got %q want %q (%v)", sdAfter, sdBefore, err)
	}

	// Delete file and restore -> recreated file must have protected DACL.
	// Note: the previous restore created backup #13 and pruned #3, so #4 is now the oldest surviving backup.
	if err := os.Remove(c.Tree.RootPath); err != nil {
		t.Fatal(err)
	}
	rp2, err := PlanRestoreBackup("4", opts)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rp2.Commit(); err != nil {
		t.Fatal(err)
	}
	sdRecreated, err := windows.GetNamedSecurityInfo(c.Tree.RootPath, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	ctrl2, _, err := sdRecreated.Control()
	if err != nil || ctrl2&windows.SE_DACL_PROTECTED == 0 {
		t.Fatalf("expected protected DACL on recreated file, err=%v", err)
	}
}
