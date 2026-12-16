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

func TestExportWindowsACLReadOnlyAndDeniedHandling(t *testing.T) {
	home := isolateCleanEnv(t)
	cleanColorEnv(t)
	t.Setenv("SSHC_LANG", "en")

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

	// 1. Baseline export succeeds with expanded Windows paths and BOM/CRLF untouched.
	baseOut, baseDiag, baseCode := invoke("export")
	if baseCode != 0 || strings.TrimSpace(baseDiag) != "Exported 2 hosts" {
		t.Fatalf("windows baseline export: code=%d diag=%q out=%q", baseCode, baseDiag, baseOut)
	}
	env := decodeExportEnvelope(t, baseOut)
	if len(env.Data.Hosts) != 2 || !filepath.IsAbs(env.Data.Hosts[0].Source.File) || len(env.Data.Hosts[0].Source.IncludeChain) != 1 {
		t.Fatalf("windows export host records mismatch: %+v", env.Data.Hosts)
	}

	// 2. Grant Everyone write on config -> icacls warning on stderr, stdout JSON & ACL unchanged.
	if out, err := exec.Command("icacls", cfgPath, "/grant", "*S-1-1-0:(W)").CombinedOutput(); err != nil {
		t.Fatalf("icacls grant W: %v %s", err, out)
	}
	t.Cleanup(func() { _ = safewrite.PrivateFile(cfgPath) })
	beforeOpenACL := configPermissions(t, cfgPath)

	openOut, openDiag, openCode := invoke("export", "--json")
	if openCode != 0 || openOut != baseOut || !json.Valid([]byte(openOut)) || !strings.Contains(openDiag, "icacls") || strings.Contains(openDiag, "Exported") {
		t.Fatalf("windows Everyone write export --json: code=%d diag=%q out=%q", openCode, openDiag, openOut)
	}
	if configPermissions(t, cfgPath) != beforeOpenACL {
		t.Fatalf("export modified Windows ACL")
	}
	if err := safewrite.PrivateFile(cfgPath); err != nil {
		t.Fatal(err)
	}

	// 3. Deny read on included file -> read_failed (1) in both default and --json modes; ACL & bytes unchanged.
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

	dOut, dDiag, dCode := invoke("export")
	if dCode != 1 || dOut != "" || strings.TrimSpace(dDiag) == "" {
		t.Fatalf("windows denied sub default export: code=%d out=%q diag=%q", dCode, dOut, dDiag)
	}
	jOut, jDiag, jCode := invoke("export", "--json")
	if jCode != 1 || jDiag != "" || !strings.Contains(jOut, `"code":"read_failed"`) {
		t.Fatalf("windows denied sub json export: code=%d out=%q diag=%q", jCode, jOut, jDiag)
	}
	if configPermissions(t, subPath) != beforeSubACL {
		t.Fatalf("export modified denied sub Windows ACL")
	}
	if got, _ := os.ReadFile(cfgPath); !bytes.Equal(got, origCfg) {
		t.Fatalf("export modified root config bytes")
	}

	for _, mustNotExist := range []string{
		filepath.Join(home, ".config", "sshc"),
		filepath.Join(home, ".local", "state", "sshc"),
	} {
		if _, err := os.Stat(mustNotExist); !os.IsNotExist(err) {
			t.Fatalf("export must not create %q", mustNotExist)
		}
	}
}
