//go:build windows

package secrets

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/bestony/sshc/internal/safewrite"
	"golang.org/x/sys/windows"
)

func TestFileStoreEnforcesWindowsProtectedCurrentUserDACL(t *testing.T) {
	home := t.TempDir()
	store, err := Resolve(ResolveOptions{
		Mode:        ModeFile,
		Getenv:      func(string) string { return "" },
		UserHomeDir: func() (string, error) { return home, nil },
		Prompter:    PrompterFunc(func(bool) ([]byte, error) { return []byte("win-master-pw"), nil }),
		Cache:       NoopCache{},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Set("admin@10.0.0.5:22", []byte("win-secret")); err != nil {
		t.Fatalf("Set: %v", err)
	}

	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sid := u.User.Sid.String()

	cfgDir := filepath.Join(home, ".config", "sshc")
	for _, p := range []string{
		cfgDir,
		filepath.Join(cfgDir, "identity.age"),
		filepath.Join(cfgDir, "secrets.age"),
	} {
		sddl, err := safewrite.Permissions(p)
		if err != nil {
			t.Fatalf("Permissions(%s): %v", p, err)
		}
		if !strings.Contains(sddl, "D:P(") || !strings.Contains(sddl, sid) {
			t.Fatalf("expected protected current-user DACL for %s, got SDDL %q", p, sddl)
		}
	}
}
