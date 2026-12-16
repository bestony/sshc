//go:build windows

package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bestony/sshc/internal/safewrite"
	"golang.org/x/sys/windows"
)

func TestExecWindowsACLReadOnlyAndDeniedHandling(t *testing.T) {
	home := isolateCleanEnv(t)
	cleanColorEnv(t)

	sshDir := filepath.Join(home, ".ssh")
	confDir := filepath.Join(sshDir, "config.d")
	if err := os.MkdirAll(confDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := safewrite.PrivateDir(sshDir); err != nil {
		t.Fatal(err)
	}

	cfgPath := filepath.Join(sshDir, "config")
	subPath := filepath.Join(confDir, "01-sub")
	origCfg := []byte("\xef\xbb\xbfInclude config.d\\*\r\n# sshc: tags=prod group=win\r\nHost win-main\r\n    HostName 10.0.0.1\r\n")
	origSub := []byte("# sshc: tags=db\r\nHost win-sub\r\n    HostName 10.0.0.2\r\n")
	if err := os.WriteFile(cfgPath, origCfg, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(subPath, origSub, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := safewrite.PrivateFile(cfgPath); err != nil {
		t.Fatal(err)
	}
	if err := safewrite.PrivateFile(subPath); err != nil {
		t.Fatal(err)
	}

	// 1. Grant Everyone write -> icacls warning on stderr, stdout JSON & ACL unchanged.
	if out, err := exec.Command("icacls", cfgPath, "/grant", "*S-1-1-0:(W)").CombinedOutput(); err != nil {
		t.Fatalf("icacls grant W: %v %s", err, out)
	}
	t.Cleanup(func() { _ = safewrite.PrivateFile(cfgPath) })
	beforeOpenACL := configPermissions(t, cfgPath)

	var outBuf, errBuf bytes.Buffer
	rc := makeExecHelperRC(t, home, "all_ok", nil, nil, strings.NewReader(""))
	code := runWithConfig([]string{"exec", "win-main", "--json", "--", "hostname"}, &outBuf, &errBuf, rc)
	if code != 0 || !json.Valid(outBuf.Bytes()) || !strings.Contains(errBuf.String(), "icacls") {
		t.Fatalf("windows open ACL exec --json: code=%d out=%q err=%q", code, outBuf.String(), errBuf.String())
	}
	if configPermissions(t, cfgPath) != beforeOpenACL {
		t.Fatalf("exec modified Windows ACL")
	}
	if err := safewrite.PrivateFile(cfgPath); err != nil {
		t.Fatal(err)
	}

	// 2. Deny read on included file -> read_failed (1) without modifying ACL or bytes.
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sid := "*" + user.User.Sid.String()
	if b, err := exec.Command("icacls", subPath, "/deny", sid+":(RD)").CombinedOutput(); err != nil {
		t.Fatalf("deny sub ACL: %s %v", b, err)
	}
	defer func() {
		if b, err := exec.Command("icacls", subPath, "/remove:d", sid).CombinedOutput(); err != nil {
			t.Errorf("restore sub ACL: %s %v", b, err)
		}
	}()
	beforeSubACL := configPermissions(t, subPath)

	outBuf.Reset()
	errBuf.Reset()
	rc = makeExecHelperRC(t, home, "all_ok", nil, nil, strings.NewReader(""))
	code = runWithConfig([]string{"exec", "win-main", "--json", "--", "hostname"}, &outBuf, &errBuf, rc)
	if code != 1 || errBuf.Len() != 0 || !strings.Contains(outBuf.String(), `"code":"read_failed"`) {
		t.Fatalf("windows denied sub exec --json: code=%d out=%q err=%q", code, outBuf.String(), errBuf.String())
	}
	if configPermissions(t, subPath) != beforeSubACL {
		t.Fatalf("exec modified denied sub Windows ACL")
	}
	if got, _ := os.ReadFile(cfgPath); !bytes.Equal(got, origCfg) {
		t.Fatalf("exec modified root config bytes")
	}
	for _, mustNotExist := range []string{
		filepath.Join(home, ".config", "sshc"),
		filepath.Join(home, ".local", "state", "sshc"),
	} {
		if _, err := os.Stat(mustNotExist); !os.IsNotExist(err) {
			t.Fatalf("exec must not create %q", mustNotExist)
		}
	}
}
