//go:build windows

package cli

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bestony/sshc/internal/safewrite"
)

func TestDoctorPermissionsAndReadOnlyWindows(t *testing.T) {
	home := isolateCleanEnv(t)
	cleanColorEnv(t)
	sshDir := filepath.Join(home, ".ssh")
	confD := filepath.Join(sshDir, "config.d")
	if err := safewrite.PrivateDir(sshDir); err != nil {
		t.Fatal(err)
	}
	if err := safewrite.PrivateDir(confD); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(sshDir, "config")
	inc := filepath.Join(confD, "work")
	cfgBytes := []byte("Include config.d/*\r\nHost win-ok\r\n    HostName 10.0.0.1\r\n")
	incBytes := []byte("Host win-work\r\n    HostName 10.0.0.2\r\n")
	if err := os.WriteFile(cfg, cfgBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(inc, incBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := safewrite.PrivateFile(cfg); err != nil {
		t.Fatal(err)
	}
	if err := safewrite.PrivateFile(inc); err != nil {
		t.Fatal(err)
	}

	rc := doctorBaseRunConfig(home)
	rc.auditPermissions = nil
	t.Setenv("SSHC_LANG", "en")
	cleanOut, cleanDiag, cleanCode := invokeDoctor(rc)
	if cleanCode != 0 || cleanDiag != "" || strings.TrimSpace(cleanOut) != "No problems found" {
		t.Fatalf("clean Windows doctor: code=%d diag=%q out=%q", cleanCode, cleanDiag, cleanOut)
	}

	// Grant Everyone write on included file -> doctor reports insecure_permissions with icacls hint, empty stderr, ACL & bytes untouched.
	if out, err := exec.Command("icacls", inc, "/grant", "*S-1-1-0:(W)").CombinedOutput(); err != nil {
		t.Fatalf("icacls grant W: %v %s", err, out)
	}
	t.Cleanup(func() { _ = safewrite.PrivateFile(inc) })
	beforeACL := configPermissions(t, inc)

	jOut, jDiag, jCode := invokeDoctor(rc, "--json")
	if jCode != 1 || jDiag != "" {
		t.Fatalf("Windows insecure ACL doctor --json: code=%d diag=%q out=%q", jCode, jDiag, jOut)
	}
	env := parseDoctorJSON(t, jOut)
	if !env.OK || env.Data == nil || len(env.Data.Findings) != 1 {
		t.Fatalf("expected 1 insecure_permissions finding, got %+v", env)
	}
	f := env.Data.Findings[0]
	if f.Severity != "error" || f.Code != "insecure_permissions" || f.Line != nil || !strings.Contains(f.Hint, "icacls") {
		t.Fatalf("unexpected Windows ACL finding: %+v", f)
	}

	// Verify ACL and CRLF bytes are completely unchanged.
	if configPermissions(t, inc) != beforeACL {
		t.Fatalf("doctor modified Windows ACL")
	}
	gotCfg, err := os.ReadFile(cfg)
	if err != nil || !bytes.Equal(gotCfg, cfgBytes) {
		t.Fatalf("doctor modified root config bytes on Windows")
	}
	gotInc, err := os.ReadFile(inc)
	if err != nil || !bytes.Equal(gotInc, incBytes) {
		t.Fatalf("doctor modified included config bytes on Windows")
	}
}
