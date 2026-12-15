//go:build windows

package safewrite

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestPrivateDirFileAndPreserveACLWindows(t *testing.T) {
	dir := filepath.Join(t.TempDir(), ".ssh")
	if err := EnsurePrivateDir(dir); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "id_test")
	if err := os.WriteFile(keyPath, []byte("synthetic-key"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := PrivateFile(keyPath); err != nil {
		t.Fatal(err)
	}
	before, err := Permissions(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	sd, err := windows.GetNamedSecurityInfo(keyPath, windows.SE_FILE_OBJECT, descriptorParts)
	if err != nil {
		t.Fatal(err)
	}
	control, _, err := sd.Control()
	if err != nil {
		t.Fatal(err)
	}
	if control&windows.SE_DACL_PROTECTED == 0 {
		t.Fatalf("expected protected DACL on private file, got SDDL=%s", before)
	}

	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	temp, err := Stage(dir, []byte("updated-key"), info, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := ReplaceFile(temp, keyPath, true); err != nil {
		t.Fatal(err)
	}
	after, err := Permissions(keyPath)
	if err != nil || after != before {
		t.Fatalf("ACL changed: before=%q after=%q err=%v", before, after, err)
	}
}
