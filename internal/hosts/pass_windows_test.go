//go:build windows

package hosts

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/bestony/sshc/internal/safewrite"
	sc "github.com/bestony/sshc/internal/sshconfig"
)

func TestPlanPassAuthPreservesWindowsACL(t *testing.T) {
	home := t.TempDir()
	stateDir := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	if err := safewrite.EnsurePrivateDir(sshDir); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(sshDir, "config")
	initial := "Host win-box\r\n  HostName 10.0.0.5\r\n  User admin\r\n"
	if err := os.WriteFile(cfgPath, []byte(initial), 0600); err != nil {
		t.Fatal(err)
	}
	if err := safewrite.PrivateFile(cfgPath); err != nil {
		t.Fatal(err)
	}
	beforeACL, err := safewrite.Permissions(cfgPath)
	if err != nil {
		t.Fatal(err)
	}

	tree, err := sc.LoadFile(cfgPath, sc.WithHomeDir(home))
	if err != nil {
		t.Fatal(err)
	}
	res, err := Index(tree).PlanPassAuth(PassAuthRequest{Command: "pass-set", Alias: "win-box"})
	if err != nil {
		t.Fatal(err)
	}
	res.Plan.getenv = func(k string) string {
		if k == "XDG_STATE_HOME" {
			return stateDir
		}
		return ""
	}
	res.Plan.userHomeDir = func() (string, error) { return home, nil }
	if err := res.Plan.Capture(); err != nil {
		t.Fatal(err)
	}
	if _, err := res.Plan.Commit(); err != nil {
		t.Fatal(err)
	}
	afterACL, err := safewrite.Permissions(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if afterACL != beforeACL {
		t.Fatalf("Windows ACL changed:\nbefore: %s\nafter:  %s", beforeACL, afterACL)
	}
}
