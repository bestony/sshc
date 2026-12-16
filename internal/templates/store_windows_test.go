//go:build windows

package templates

import (
	"path/filepath"
	"testing"

	"github.com/bestony/sshc/internal/safewrite"
	"golang.org/x/sys/windows"
)

func TestWindowsPrivateDACLAndACLPreservation(t *testing.T) {
	home := t.TempDir()
	env := envMap(nil)

	snap, err := Load(env, homeFunc(home))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := snap.PlanSave("win-tpl", []Option{{Key: "User", Value: "admin"}}, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := plan.Commit(); err != nil {
		t.Fatal(err)
	}

	const parts = windows.OWNER_SECURITY_INFORMATION | windows.GROUP_SECURITY_INFORMATION | windows.DACL_SECURITY_INFORMATION
	for _, p := range []string{filepath.Dir(snap.Path), snap.Path} {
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

	beforeSDDL, err := safewrite.Permissions(snap.Path)
	if err != nil {
		t.Fatal(err)
	}

	snap2, err := Load(env, homeFunc(home))
	if err != nil {
		t.Fatal(err)
	}
	plan2, err := snap2.PlanSave("win-tpl-2", []Option{{Key: "Port", Value: "2222"}}, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := plan2.Commit(); err != nil {
		t.Fatal(err)
	}

	afterSDDL, err := safewrite.Permissions(snap.Path)
	if err != nil || afterSDDL != beforeSDDL {
		t.Fatalf("Windows ACL not preserved: before=%q after=%q err=%v", beforeSDDL, afterSDDL, err)
	}

	// Built-in multiplex read-only access and protection on Windows must not alter ACL or bytes.
	if err := CheckPlatformSupport(BuiltinMultiplex, ""); err == nil {
		t.Fatalf("expected CheckPlatformSupport(multiplex, \"\") to fail on Windows")
	} else {
		assertCode(t, err, "unsupported_platform")
	}
	snap3, err := Load(env, homeFunc(home))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := snap3.Get(BuiltinMultiplex); err != nil {
		t.Fatalf("Get(multiplex) on Windows: %v", err)
	}
	_, err = snap3.PlanSave(BuiltinMultiplex, []Option{{Key: "User", Value: "x"}}, true)
	assertCode(t, err, "template_exists")
	_, err = snap3.PlanRemove(BuiltinMultiplex)
	assertCode(t, err, "template_readonly")
	afterCheckSDDL, err := safewrite.Permissions(snap.Path)
	if err != nil || afterCheckSDDL != beforeSDDL {
		t.Fatalf("Windows ACL changed after built-in checks: before=%q after=%q err=%v", beforeSDDL, afterCheckSDDL, err)
	}
}
