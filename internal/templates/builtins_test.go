package templates

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestBuiltinMultiplexDefinitionAndImmutability(t *testing.T) {
	if !IsBuiltin(BuiltinMultiplex) {
		t.Fatalf("IsBuiltin(%q) = false, want true", BuiltinMultiplex)
	}
	if IsBuiltin("prod-web") || IsBuiltin("Multiplex") || IsBuiltin("") {
		t.Fatalf("unexpected IsBuiltin match for non-builtin name")
	}

	tpl, ok := LookupBuiltin(BuiltinMultiplex)
	if !ok {
		t.Fatalf("LookupBuiltin(%q) = false, want true", BuiltinMultiplex)
	}
	wantOpts := []Option{
		{Key: "ControlMaster", Value: "auto"},
		{Key: "ControlPath", Value: "~/.ssh/cm-%C"},
		{Key: "ControlPersist", Value: "10m"},
	}
	if tpl.Name != BuiltinMultiplex || !tpl.Builtin || tpl.OptionCount != 3 || !reflect.DeepEqual(tpl.Options, wantOpts) {
		t.Fatalf("unexpected builtin multiplex template: %+v", tpl)
	}
	for _, opt := range tpl.Options {
		if _, err := ValidateOption(opt); err != nil {
			t.Fatalf("builtin option %+v failed ValidateOption: %v", opt, err)
		}
	}

	// Mutating returned slice must not alter registry definition.
	tpl.Options[0].Value = "no"
	tpl2, _ := LookupBuiltin(BuiltinMultiplex)
	if tpl2.Options[0].Value != "auto" {
		t.Fatalf("builtin registry mutated through returned slice: %+v", tpl2.Options)
	}

	all := Builtins()
	if len(all) != 1 || all[0].Name != BuiltinMultiplex || !all[0].Builtin {
		t.Fatalf("unexpected Builtins(): %+v", all)
	}
	all[0].Options[1].Value = "/tmp/mutated"
	tpl3, _ := LookupBuiltin(BuiltinMultiplex)
	if tpl3.Options[1].Value != "~/.ssh/cm-%C" {
		t.Fatalf("Builtins() returned non-defensive copy: %+v", tpl3.Options)
	}
}

func TestCheckPlatformSupport(t *testing.T) {
	for _, osName := range []string{"linux", "darwin", "freebsd"} {
		if err := CheckPlatformSupport(BuiltinMultiplex, osName); err != nil {
			t.Fatalf("CheckPlatformSupport(multiplex, %q) = %v, want nil", osName, err)
		}
	}
	for _, win := range []string{"windows", "WINDOWS", "Windows"} {
		assertCode(t, CheckPlatformSupport(BuiltinMultiplex, win), "unsupported_platform")
	}
	// User templates are allowed on all platforms including Windows.
	if err := CheckPlatformSupport("prod-web", "windows"); err != nil {
		t.Fatalf("CheckPlatformSupport(prod-web, windows) = %v, want nil", err)
	}
}

func TestBuiltinProtectionAndReadOnlyAccess(t *testing.T) {
	home := t.TempDir()
	env := envMap(nil)

	snap, err := Load(env, homeFunc(home))
	if err != nil {
		t.Fatal(err)
	}
	if snap.Existed {
		t.Fatalf("expected Existed=false")
	}
	list := snap.List()
	if len(list) != 1 || list[0].Name != BuiltinMultiplex || !list[0].Builtin || list[0].OptionCount != 3 {
		t.Fatalf("unexpected List() when templates.toml missing: %+v", list)
	}
	if names := snap.ListUserNames(); len(names) != 0 {
		t.Fatalf("expected empty ListUserNames, got %+v", names)
	}

	got, err := snap.Get(BuiltinMultiplex)
	if err != nil {
		t.Fatalf("Get(multiplex): %v", err)
	}
	if !got.Builtin || got.Name != BuiltinMultiplex || got.OptionCount != 3 {
		t.Fatalf("unexpected Get(multiplex): %+v", got)
	}

	// Saving over built-in name must fail with template_exists even with force=true.
	_, err = snap.PlanSave(BuiltinMultiplex, []Option{{Key: "User", Value: "root"}}, false)
	assertCode(t, err, "template_exists")
	_, err = snap.PlanSave(BuiltinMultiplex, []Option{{Key: "User", Value: "root"}}, true)
	assertCode(t, err, "template_exists")

	// Removing built-in name must fail with template_readonly.
	_, err = snap.PlanRemove(BuiltinMultiplex)
	assertCode(t, err, "template_readonly")

	// None of these read-only or rejected calls may create ~/.config.
	if _, statErr := os.Stat(filepath.Join(home, ".config")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("unexpectedly created ~/.config: %v", statErr)
	}
}
