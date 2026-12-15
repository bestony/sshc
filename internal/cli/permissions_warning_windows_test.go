//go:build windows

package cli

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bestony/sshc/internal/safewrite"
)

func TestPermissionWarningsOnAnyCommandWindows(t *testing.T) {
	home := isolateCleanEnv(t)
	cleanColorEnv(t)
	sshDir := filepath.Join(home, ".ssh")
	if err := safewrite.PrivateDir(sshDir); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(sshDir, "config")
	if err := os.WriteFile(cfg, []byte("Host demo\r\n    HostName 10.0.0.1\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := safewrite.PrivateFile(cfg); err != nil {
		t.Fatal(err)
	}

	t.Setenv("SSHC_LANG", "en")
	baseOut, baseDiag, baseCode := invoke("ls", "--json")
	if baseCode != 0 || baseDiag != "" {
		t.Fatalf("private ACL baseline: code=%d out=%q diag=%q", baseCode, baseOut, baseDiag)
	}

	// Grant Everyone write on config -> stderr warns with icacls, stdout & exit code & ACL unchanged.
	if out, err := exec.Command("icacls", cfg, "/grant", "*S-1-1-0:(W)").CombinedOutput(); err != nil {
		t.Fatalf("icacls grant W: %v %s", err, out)
	}
	t.Cleanup(func() { _ = safewrite.PrivateFile(cfg) })
	beforeACL := configPermissions(t, cfg)

	out, diag, code := invoke("ls", "--json")
	if code != baseCode || out != baseOut || !json.Valid([]byte(out)) {
		t.Fatalf("Everyone write ls --json changed stdout/exit: code=%d out=%q", code, out)
	}
	if !strings.Contains(diag, "!") || !strings.Contains(diag, "icacls") {
		t.Fatalf("expected icacls warning on stderr, got %q", diag)
	}
	if configPermissions(t, cfg) != beforeACL {
		t.Fatalf("sshc modified Windows ACL")
	}

	// Chinese copy check.
	t.Setenv("SSHC_LANG", "zh-CN")
	_, diagZH, codeZH := invoke("ls")
	if codeZH != 0 || !strings.Contains(diagZH, "权限过宽") || !strings.Contains(diagZH, "icacls") {
		t.Fatalf("zh-CN Windows warning: code=%d diag=%q", codeZH, diagZH)
	}
}
