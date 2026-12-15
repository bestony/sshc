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

	"golang.org/x/sys/windows"
)

func TestFilesWindowsACLReadOnlyAndDeniedHandling(t *testing.T) {
	home := isolateCleanEnv(t)
	cleanColorEnv(t)
	sshDir := filepath.Join(home, ".ssh")
	confDir := filepath.Join(sshDir, "config.d")
	if err := os.MkdirAll(confDir, 0o700); err != nil {
		t.Fatal(err)
	}

	cfgPath := filepath.Join(sshDir, "config")
	okSub := filepath.Join(confDir, "01-ok")
	deniedSub := filepath.Join(confDir, "02-denied")
	origCfg := []byte("\xef\xbb\xbfInclude config.d\\*\r\nHost win-main\r\n")
	origOk := []byte("Host win-sub\r\n")
	origDenied := []byte("Host win-secret\r\n")
	if err := os.WriteFile(cfgPath, origCfg, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(okSub, origOk, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(deniedSub, origDenied, 0o600); err != nil {
		t.Fatal(err)
	}

	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sid := "*" + user.User.Sid.String()

	// 1. Deny read on sub-file: sshc files exits 0, shows 01-ok and marks 02-denied with permission denied; ACL & bytes unchanged.
	if b, err := exec.Command("icacls", deniedSub, "/deny", sid+":(RD)").CombinedOutput(); err != nil {
		t.Fatalf("deny sub ACL: %s %v", b, err)
	}
	defer func() {
		if b, err := exec.Command("icacls", deniedSub, "/remove:d", sid).CombinedOutput(); err != nil {
			t.Errorf("restore sub ACL: %s %v", b, err)
		}
	}()
	beforeCfgACL := configPermissions(t, cfgPath)
	beforeSubACL := configPermissions(t, deniedSub)

	t.Setenv("SSHC_LANG", "en")
	out, diag, code := invoke("files")
	if code != 0 || diag != "" || !strings.Contains(out, "01-ok") || !strings.Contains(out, "02-denied") || !strings.Contains(out, "permission denied") {
		t.Fatalf("windows denied sub text: code=%d diag=%q out=\n%s", code, diag, out)
	}
	jsonOut, jsonDiag, jsonCode := invoke("files", "--json")
	if jsonCode != 0 || jsonDiag != "" {
		t.Fatalf("windows denied sub json: code=%d diag=%q out=%q", jsonCode, jsonDiag, jsonOut)
	}
	var env filesJSONEnvelope
	if err := json.Unmarshal([]byte(jsonOut), &env); err != nil || !env.OK || env.Data == nil || len(env.Data.Root.Includes) != 1 || len(env.Data.Root.Includes[0].Files) != 2 {
		t.Fatalf("windows denied sub json envelope: %v %s", err, jsonOut)
	}
	if deniedNode := env.Data.Root.Includes[0].Files[1]; deniedNode.Status != "error" || deniedNode.ErrorCode == nil || *deniedNode.ErrorCode != "file_permission_denied" {
		t.Fatalf("unexpected denied sub node: %+v", deniedNode)
	}
	if configPermissions(t, cfgPath) != beforeCfgACL || configPermissions(t, deniedSub) != beforeSubACL {
		t.Fatalf("sshc files altered Windows ACL")
	}
	if got, _ := os.ReadFile(cfgPath); !bytes.Equal(got, origCfg) {
		t.Fatalf("root config bytes changed")
	}

	// 2. Deny read on root config: sshc files returns read_failed (exit 1); ACL unchanged; zero dirs created.
	if b, err := exec.Command("icacls", cfgPath, "/deny", sid+":(RD)").CombinedOutput(); err != nil {
		t.Fatalf("deny root ACL: %s %v", b, err)
	}
	defer func() {
		if b, err := exec.Command("icacls", cfgPath, "/remove:d", sid).CombinedOutput(); err != nil {
			t.Errorf("restore root ACL: %s %v", b, err)
		}
	}()
	deniedRootACL := configPermissions(t, cfgPath)

	out, diag, code = invoke("files", "--json")
	if code != 1 || diag != "" || !strings.Contains(out, `"code":"read_failed"`) || configPermissions(t, cfgPath) != deniedRootACL {
		t.Fatalf("windows denied root: code=%d out=%q diag=%q", code, out, diag)
	}
	for _, mustNotExist := range []string{
		filepath.Join(home, ".config", "sshc"),
		filepath.Join(home, ".local", "state", "sshc"),
	} {
		if _, err := os.Stat(mustNotExist); !os.IsNotExist(err) {
			t.Fatalf("must not create %q", mustNotExist)
		}
	}
}
