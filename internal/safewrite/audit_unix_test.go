//go:build !windows

package safewrite

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuditSSHPermissionsUnix(t *testing.T) {
	t.Run("missing_paths_zero_issues_and_no_creation", func(t *testing.T) {
		home := t.TempDir()
		sshDir := filepath.Join(home, ".ssh")
		cfg := filepath.Join(sshDir, "config")
		issues := AuditSSHPermissions(cfg, sshDir, home)
		if len(issues) != 0 {
			t.Fatalf("expected 0 issues for missing paths, got %+v", issues)
		}
		if _, err := os.Stat(sshDir); !os.IsNotExist(err) {
			t.Fatalf("audit must not create .ssh: %v", err)
		}
	})

	t.Run("safe_modes_no_warning", func(t *testing.T) {
		home := t.TempDir()
		sshDir := filepath.Join(home, ".ssh")
		if err := os.Mkdir(sshDir, 0o700); err != nil {
			t.Fatal(err)
		}
		cfg := filepath.Join(sshDir, "config")
		if err := os.WriteFile(cfg, []byte("Host demo\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, mode := range []os.FileMode{0o600, 0o400, 0o644} {
			if err := os.Chmod(cfg, mode); err != nil {
				t.Fatal(err)
			}
			if issues := AuditSSHPermissions(cfg, sshDir, home); len(issues) != 0 {
				t.Fatalf("mode %04o unexpectedly warned: %+v", mode, issues)
			}
		}
		_ = os.Chmod(cfg, 0o600)
	})

	t.Run("group_or_other_writable_config_and_dir", func(t *testing.T) {
		home := t.TempDir()
		sshDir := filepath.Join(home, ".ssh")
		if err := os.Mkdir(sshDir, 0o700); err != nil {
			t.Fatal(err)
		}
		cfg := filepath.Join(sshDir, "config")
		if err := os.WriteFile(cfg, []byte("Host demo\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		for _, mode := range []os.FileMode{0o666, 0o660, 0o620, 0o602} {
			if err := os.Chmod(cfg, mode); err != nil {
				t.Fatal(err)
			}
			issues := AuditSSHPermissions(cfg, sshDir, home)
			if len(issues) != 1 || issues[0].Kind != PermKindFile || issues[0].Mode != mode || issues[0].FixCmd != "chmod 600 ~/.ssh/config" {
				t.Fatalf("file mode %04o: got %+v", mode, issues)
			}
			// Must NOT auto-fix mode.
			st, err := os.Stat(cfg)
			if err != nil || st.Mode().Perm() != mode {
				t.Fatalf("audit altered file mode: want %04o got %v (%v)", mode, st.Mode().Perm(), err)
			}
		}

		// Both dir (0777) and config (0666) overly permissive -> two issues.
		if err := os.Chmod(sshDir, 0o777); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(cfg, 0o666); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = os.Chmod(sshDir, 0o700)
			_ = os.Chmod(cfg, 0o600)
		})
		issues := AuditSSHPermissions(cfg, sshDir, home)
		if len(issues) != 2 {
			t.Fatalf("expected 2 issues, got %+v", issues)
		}
		if issues[0].Kind != PermKindDir || issues[0].FixCmd != "chmod 700 ~/.ssh" {
			t.Fatalf("unexpected dir issue: %+v", issues[0])
		}
		if issues[1].Kind != PermKindFile || issues[1].FixCmd != "chmod 600 ~/.ssh/config" {
			t.Fatalf("unexpected file issue: %+v", issues[1])
		}
	})

	t.Run("symlink_checks_target_not_link_mode", func(t *testing.T) {
		home := t.TempDir()
		sshDir := filepath.Join(home, ".ssh")
		if err := os.Mkdir(sshDir, 0o700); err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(home, "real config")
		if err := os.WriteFile(target, []byte("Host demo\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(sshDir, "config")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}

		// Target is 0600 -> zero issues even though symlink itself has 0777.
		if issues := AuditSSHPermissions(link, sshDir, home); len(issues) != 0 {
			t.Fatalf("symlink to 0600 target must not warn: %+v", issues)
		}

		// Target is 0666 -> warns and quotes path containing space.
		if err := os.Chmod(target, 0o666); err != nil {
			t.Fatal(err)
		}
		issues := AuditSSHPermissions(link, sshDir, home)
		if len(issues) != 1 || issues[0].Kind != PermKindFile || !strings.HasPrefix(issues[0].FixCmd, "chmod 600 '") || !strings.Contains(issues[0].FixCmd, "real config") {
			t.Fatalf("symlink to 0666 target: %+v", issues)
		}
	})
}
