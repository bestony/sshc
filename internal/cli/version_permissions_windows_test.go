//go:build windows

package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bestony/sshc/internal/safewrite"
	"github.com/bestony/sshc/internal/version"
)

func TestVersionCheckWindowsACLPreserved(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, `{"tag_name":"v1.2.0","html_url":"https://github.com/bestony/sshc/releases/tag/v1.2.0"}`)
	}))
	defer srv.Close()

	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	if err := safewrite.PrivateDir(sshDir); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(sshDir, "config")
	raw := []byte("\xef\xbb\xbfHost demo\r\n  HostName 10.0.0.1\r\n")
	if err := os.WriteFile(cfg, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := safewrite.PrivateFile(cfg); err != nil {
		t.Fatal(err)
	}

	ver := mustTestVer(t, "1.0.0")
	checkOpts := &version.CheckOptions{EndpointURL: srv.URL}
	env := map[string]string{
		"PATH":            home,
		"XDG_CONFIG_HOME": filepath.Join(home, "xdg-config"),
		"XDG_STATE_HOME":  filepath.Join(home, "xdg-state"),
		"SSHC_LANG":       "en",
	}

	var baseOut, baseDiag bytes.Buffer
	baseCode := runWithConfig([]string{"version", "--check", "--json"}, &baseOut, &baseDiag, runConfig{
		version:          ver,
		getenv:           mapEnv(env),
		userHomeDir:      func() (string, error) { return home, nil },
		versionCheckOpts: checkOpts,
	})
	if baseCode != 0 || baseDiag.Len() != 0 {
		t.Fatalf("baseline: code=%d out=%q diag=%q", baseCode, baseOut.String(), baseDiag.String())
	}

	// Grant Everyone write permission -> stderr warns with icacls, stdout/exit/bytes/ACL remain unchanged.
	if out, err := exec.Command("icacls", cfg, "/grant", "*S-1-1-0:(W)").CombinedOutput(); err != nil {
		t.Fatalf("icacls grant W: %v %s", err, out)
	}
	t.Cleanup(func() { _ = safewrite.PrivateFile(cfg) })
	beforeACL := configPermissions(t, cfg)

	var out, diag bytes.Buffer
	code := runWithConfig([]string{"version", "--check", "--json"}, &out, &diag, runConfig{
		version:          ver,
		getenv:           mapEnv(env),
		userHomeDir:      func() (string, error) { return home, nil },
		versionCheckOpts: checkOpts,
	})
	if code != 0 || out.String() != baseOut.String() || !json.Valid(out.Bytes()) {
		t.Fatalf("permissive ACL changed output/exit: code=%d out=%q", code, out.String())
	}
	if !strings.Contains(diag.String(), "!") || !strings.Contains(diag.String(), "icacls") {
		t.Fatalf("expected icacls warning on stderr, got %q", diag.String())
	}
	if configPermissions(t, cfg) != beforeACL {
		t.Fatalf("version --check modified Windows ACL")
	}
	got, err := os.ReadFile(cfg)
	if err != nil || !bytes.Equal(raw, got) {
		t.Fatalf("version --check modified ssh config bytes: err=%v", err)
	}
}
