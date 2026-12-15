package hosts

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	sc "github.com/bestony/sshc/internal/sshconfig"
	"golang.org/x/sys/windows"
)

func TestCommitAndUndoPreserveExplicitDACL(t *testing.T) {
	c := fixture(t, map[string]string{"config": "\ufeff# sshc: tags=prod group=work\r\nHost host\r\n Port 22\n# eof"})
	u, e := windows.GetCurrentProcessToken().GetTokenUser()
	if e != nil {
		t.Fatal(e)
	}
	sd, e := windows.SecurityDescriptorFromString("D:P(A;;FA;;;" + u.User.Sid.String() + ")")
	if e != nil {
		t.Fatal(e)
	}
	acl, _, e := sd.DACL()
	if e != nil {
		t.Fatal(e)
	}
	path := c.Tree.RootPath
	if e = windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil); e != nil {
		t.Fatal(e)
	}
	before, e := permissions(path)
	if e != nil {
		t.Fatal(e)
	}
	edit := prepared(t, reload(t), "set", "2222")
	if _, e = edit.Commit(); e != nil {
		t.Fatal(e)
	}
	after, e := permissions(path)
	if e != nil || before != after {
		t.Fatal(before, after, e)
	}
	undo, e := reload(t).UndoPlan()
	if e != nil {
		t.Fatal(e)
	}
	if e = undo.Capture(); e != nil {
		t.Fatal(e)
	}
	if _, e = undo.Commit(); e != nil {
		t.Fatal(e)
	}
	restored, e := permissions(path)
	if e != nil || restored != before {
		t.Fatal(before, restored, e)
	}
}

func TestCreateFirstConfigSetsProtectedDACL(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))

	tree, err := sc.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	plan, err := Index(tree).Plan(Request{
		Command:  "add",
		Alias:    "winfirst",
		Settings: []Setting{{Key: "HostName", Value: "10.0.0.2"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := plan.Capture(); err != nil {
		t.Fatal(err)
	}
	if _, err := plan.Commit(); err != nil {
		t.Fatal(err)
	}

	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sid := u.User.Sid.String()
	wantDirSD, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;" + sid + ")")
	if err != nil {
		t.Fatal(err)
	}
	wantFileSD, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;" + sid + ")")
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(home, ".ssh", "config")
	for _, tc := range []struct {
		target  string
		wantACE string
	}{
		{filepath.Join(home, ".ssh"), strings.TrimPrefix(wantDirSD.String(), "D:P")},
		{cfgPath, strings.TrimPrefix(wantFileSD.String(), "D:P")},
	} {
		perm, err := permissions(tc.target)
		if err != nil {
			t.Fatal(err)
		}
		_, dacl, ok := strings.Cut(perm, "D:")
		idx := strings.IndexByte(dacl, '(')
		if !ok || idx < 0 || !strings.Contains(dacl[:idx], "P") || dacl[idx:] != tc.wantACE {
			t.Fatalf("expected protected user DACL %q on %s, got %q", tc.wantACE, tc.target, perm)
		}
	}

	undo, err := reload(t).UndoPlan()
	if err != nil {
		t.Fatal(err)
	}
	if err := undo.Capture(); err != nil {
		t.Fatal(err)
	}
	if _, err := undo.Commit(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(cfgPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected config removed after undo, err=%v", err)
	}
}
