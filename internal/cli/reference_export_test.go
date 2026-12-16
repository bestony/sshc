package cli

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestExportReferenceCatalog(t *testing.T) {
	// Poison environment variables and PATH so any accidental env read, filesystem write,
	// or system ssh invocation would immediately surface.
	tmp := t.TempDir()
	fakeSSH := filepath.Join(tmp, ".ssh", "config")
	t.Setenv("HOME", tmp)
	t.Setenv("USERPROFILE", tmp)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "xdg-config"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "xdg-state"))
	t.Setenv("SSHC_CONFIG", fakeSSH)
	t.Setenv("SSHC_OUTPUT", "json")
	t.Setenv("SSHC_LANG", "zh-CN")
	t.Setenv("PATH", "")

	cat1 := ExportReferenceCatalog()
	cat2 := ExportReferenceCatalog()

	if !reflect.DeepEqual(cat1, cat2) {
		t.Fatalf("ExportReferenceCatalog is not deterministic across repeated invocations")
	}

	// Ensure zero filesystem side effects.
	for _, p := range []string{
		filepath.Join(tmp, ".ssh"),
		filepath.Join(tmp, ".config"),
		filepath.Join(tmp, ".local"),
		filepath.Join(tmp, "xdg-config"),
		filepath.Join(tmp, "xdg-state"),
	} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("expected ExportReferenceCatalog to leave %s untouched, got stat err=%v", p, err)
		}
	}

	if len(cat1.GlobalFlags) == 0 {
		t.Fatal("expected non-empty GlobalFlags")
	}
	for _, gf := range cat1.GlobalFlags {
		if gf.Name == "config" && gf.Default != "" {
			t.Fatalf("global --config default leaked caller env: %q", gf.Default)
		}
		if gf.Name == "output" && gf.Default != "text" {
			t.Fatalf("global --output default leaked caller env: %q", gf.Default)
		}
		if gf.DescEN == "" || gf.DescZH == "" {
			t.Fatalf("global flag --%s missing bilingual description: en=%q zh=%q", gf.Name, gf.DescEN, gf.DescZH)
		}
	}

	if len(cat1.Commands) == 0 {
		t.Fatal("expected non-empty Commands")
	}

	hidden := map[string]bool{
		"proxy":            true,
		"__askpass":        true,
		"__complete":       true,
		"__completeNoDesc": true,
	}

	var walk func(cmds []CommandDoc)
	walk = func(cmds []CommandDoc) {
		for _, c := range cmds {
			if hidden[c.Name] {
				t.Fatalf("hidden internal command leaked into catalog: %s", c.CommandPath)
			}
			if c.ShortEN == "" || c.ShortZH == "" {
				t.Fatalf("command %s missing bilingual summary: en=%q zh=%q", c.CommandPath, c.ShortEN, c.ShortZH)
			}
			for _, f := range c.LocalFlags {
				if f.DescEN == "" || f.DescZH == "" {
					t.Fatalf("command %s flag --%s missing bilingual description: en=%q zh=%q", c.CommandPath, f.Name, f.DescEN, f.DescZH)
				}
			}
			walk(c.Subcommands)
		}
	}
	walk(cat1.Commands)
}
