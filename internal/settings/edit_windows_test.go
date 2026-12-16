//go:build windows

package settings

import (
	"path/filepath"
	"testing"

	"github.com/bestony/sshc/internal/safewrite"
	"golang.org/x/sys/windows"
)

func TestWindowsPrivateDACLAndACLPreservation(t *testing.T) {
	home := t.TempDir()
	env := envMap(nil)

	plan, err := PlanSet("color", "never", env, homeFunc(home), CLIOverrides{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := plan.Commit(); err != nil {
		t.Fatal(err)
	}

	const parts = windows.OWNER_SECURITY_INFORMATION | windows.GROUP_SECURITY_INFORMATION | windows.DACL_SECURITY_INFORMATION
	for _, p := range []string{filepath.Dir(plan.Snapshot.Path), plan.Snapshot.Path} {
		sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, parts)
		if err != nil {
			t.Fatalf("GetNamedSecurityInfo(%q): %v", p, err)
		}
		control, _, err := sd.Control()
		if err != nil {
			t.Fatal(err)
		}
		if control&windows.SE_DACL_PROTECTED == 0 {
			t.Fatalf("expected protected DACL on %q, got SDDL=%s", p, sd.String())
		}
	}

	beforeSDDL, err := safewrite.Permissions(plan.Snapshot.Path)
	if err != nil {
		t.Fatal(err)
	}

	plan2, err := PlanSet("deprecated", "error", env, homeFunc(home), CLIOverrides{})
	if err != nil {
		t.Fatal(err)
	}
	res2, err := plan2.Commit()
	if err != nil {
		t.Fatal(err)
	}
	if !res2.Changed || res2.Backup == "" {
		t.Fatalf("expected backup on modifying existing Windows config.toml: %+v", res2)
	}

	afterSDDL, err := safewrite.Permissions(plan.Snapshot.Path)
	if err != nil || afterSDDL != beforeSDDL {
		t.Fatalf("Windows ACL not preserved: before=%q after=%q err=%v", beforeSDDL, afterSDDL, err)
	}

	// Verify backup = 2 pruning on Windows while preserving ACL.
	pB, err := PlanSet("backup", "2", env, homeFunc(home), CLIOverrides{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pB.Commit(); err != nil {
		t.Fatal(err)
	}
	for _, m := range []string{"always", "auto", "never"} {
		p, err := PlanSet("color", m, env, homeFunc(home), CLIOverrides{})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := p.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	backupDir := filepath.Join(home, ".local", "state", "sshc", "backups", "settings")
	if got := countSettingsBackups(t, backupDir); got != 2 {
		t.Fatalf("Windows settings backups with backup=2 = %d, want 2", got)
	}

	// Verify output = "json" set & unset preserve Windows ACLs.
	pOut, err := PlanSet("output", "json", env, homeFunc(home), CLIOverrides{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pOut.Commit(); err != nil {
		t.Fatal(err)
	}
	afterOutSDDL, err := safewrite.Permissions(plan.Snapshot.Path)
	if err != nil || afterOutSDDL != beforeSDDL {
		t.Fatalf("Windows ACL not preserved after setting output: before=%q after=%q err=%v", beforeSDDL, afterOutSDDL, err)
	}
	uOut, err := PlanUnset("output", env, homeFunc(home), CLIOverrides{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := uOut.Commit(); err != nil {
		t.Fatal(err)
	}
	afterUnsetSDDL, err := safewrite.Permissions(plan.Snapshot.Path)
	if err != nil || afterUnsetSDDL != beforeSDDL {
		t.Fatalf("Windows ACL not preserved after unsetting output: before=%q after=%q err=%v", beforeSDDL, afterUnsetSDDL, err)
	}
}
