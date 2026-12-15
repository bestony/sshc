package hosts

import (
	"golang.org/x/sys/windows"
	"testing"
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
