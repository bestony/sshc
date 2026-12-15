package cli

import (
	"golang.org/x/sys/windows"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func configPermissions(t *testing.T, path string) string {
	t.Helper()
	descriptor, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	return descriptor.String()
}

func TestDeniedConnectionConfig(t *testing.T) {
	home := isolateCleanEnv(t)
	p := filepath.Join(home, "cfg")
	if e := os.WriteFile(p, []byte("Host db\r\n"), 0600); e != nil {
		t.Fatal(e)
	}
	user, e := windows.GetCurrentProcessToken().GetTokenUser()
	if e != nil {
		t.Fatal(e)
	}
	sid := "*" + user.User.Sid.String()
	if b, e := exec.Command("icacls", p, "/deny", sid+":(RD)").CombinedOutput(); e != nil {
		t.Fatalf("%s %v", b, e)
	}
	defer func() {
		if b, e := exec.Command("icacls", p, "/remove:d", sid).CombinedOutput(); e != nil {
			t.Errorf("restore: %s %v", b, e)
		}
	}()
	before := configPermissions(t, p)
	out, diag, status := invoke("--config", p, "cmd", "db", "--json")
	if status != 6 || diag != "" || !strings.Contains(out, "permission_denied") || before != configPermissions(t, p) {
		t.Fatal(status, out, diag)
	}
}
