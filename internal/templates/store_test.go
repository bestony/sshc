package templates

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func envMap(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func homeFunc(dir string) func() (string, error) {
	return func() (string, error) { return dir, nil }
}

func assertCode(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error %q, got nil", want)
	}
	var te *Error
	if !errors.As(err, &te) {
		t.Fatalf("expected *templates.Error %q, got %T (%v)", want, err, err)
	}
	if te.Code != want {
		t.Fatalf("error code = %q, want %q (detail=%q)", te.Code, want, te.Detail)
	}
}

func TestStorePathXDGAndIgnoresAppDataAndAppSupport(t *testing.T) {
	home := t.TempDir()
	for _, decoy := range []string{
		filepath.Join(home, "AppData", "Roaming", "sshc"),
		filepath.Join(home, "Library", "Application Support", "sshc"),
	} {
		if err := os.MkdirAll(decoy, 0700); err != nil {
			t.Fatal(err)
		}
		decoyTOML := "version = 1\n\n[templates.decoy]\noptions = [{ key = \"User\", value = \"decoy\" }]\n"
		if err := os.WriteFile(filepath.Join(decoy, "templates.toml"), []byte(decoyTOML), 0600); err != nil {
			t.Fatal(err)
		}
	}

	env := envMap(map[string]string{
		"APPDATA": filepath.Join(home, "AppData", "Roaming"),
	})
	path, err := StorePath(env, homeFunc(home))
	if err != nil {
		t.Fatalf("StorePath default: %v", err)
	}
	wantDefault := filepath.Join(home, ".config", "sshc", "templates.toml")
	if path != wantDefault {
		t.Fatalf("default path = %q, want %q", path, wantDefault)
	}

	snap, err := Load(env, homeFunc(home))
	if err != nil {
		t.Fatalf("Load default: %v", err)
	}
	if snap.Existed || len(snap.ListUserNames()) != 0 {
		t.Fatalf("unexpectedly loaded decoy templates: existed=%v users=%+v", snap.Existed, snap.ListUserNames())
	}
	if list := snap.List(); len(list) != 1 || list[0].Name != BuiltinMultiplex || !list[0].Builtin {
		t.Fatalf("expected only built-in multiplex in List(): %+v", list)
	}
	if _, err := os.Stat(filepath.Join(home, ".config")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("read-only Load created ~/.config: %v", err)
	}

	xdg := filepath.Join(home, "custom-xdg")
	xdgPath, err := StorePath(envMap(map[string]string{"XDG_CONFIG_HOME": xdg}), homeFunc(home))
	if err != nil {
		t.Fatalf("StorePath XDG: %v", err)
	}
	wantXDG := filepath.Join(xdg, "sshc", "templates.toml")
	if xdgPath != wantXDG {
		t.Fatalf("XDG path = %q, want %q", xdgPath, wantXDG)
	}
}

func TestValidateNameAndOption(t *testing.T) {
	for _, okName := range []string{"prod-web", "prod_web", "prod.web", "eu-west-1", "A.B_C-9", ".hidden", "_base"} {
		if err := ValidateName(okName); err != nil {
			t.Errorf("ValidateName(%q) failed: %v", okName, err)
		}
	}
	for _, badName := range []string{"", "-flag", "has space", "has\ttab", "a/b", `a\b`, "a*b", "a?b", "!neg", "a#b", "a=b", `a"b`, "a'b", "a\nb", "模板1", "prod@1", "prod:1", "prod+1"} {
		assertCode(t, ValidateName(badName), "invalid_value")
	}

	// Valid options (canonicalization, unknown directive, rest-of-line, quoted path).
	validCases := []struct {
		in   Option
		want Option
	}{
		{Option{"user", "deploy"}, Option{"User", "deploy"}},
		{Option{"IdentityFile", `"~/My Keys/id_ed25519"`}, Option{"IdentityFile", `"~/My Keys/id_ed25519"`}},
		{Option{"ProxyCommand", "ssh -W %h:%p bastion # keep"}, Option{"ProxyCommand", "ssh -W %h:%p bastion # keep"}},
		{Option{"UseKeychain", "yes"}, Option{"UseKeychain", "yes"}},
	}
	for _, tc := range validCases {
		got, err := ValidateOption(tc.in)
		if err != nil {
			t.Fatalf("ValidateOption(%+v): %v", tc.in, err)
		}
		if got != tc.want {
			t.Fatalf("ValidateOption(%+v) = %+v, want %+v", tc.in, got, tc.want)
		}
	}

	// Forbidden / dangerous options.
	badOpts := []Option{
		{"", "val"},
		{"User", ""},
		{"HostName", "10.0.0.1"},
		{"hostname", "10.0.0.1"},
		{"Host", "evil"},
		{"Match", "exec true"},
		{"Include", "/etc/passwd"},
		{"IgnoreUnknown", "*"},
		{"User", "root\nHost evil"},
		{"User", "root\r\nPort 22"},
		{"User", "root\x00"},
		{"User", "root # injected"},
		{"Bad Key", "val"},
		{"Bad=Key", "val"},
	}
	for _, opt := range badOpts {
		assertCode(t, func() error { _, err := ValidateOption(opt); return err }(), "read_failed")
	}
}

func TestSaveListShowOverwriteRemoveAndDryRun(t *testing.T) {
	home := t.TempDir()
	env := envMap(nil)

	snap, err := Load(env, homeFunc(home))
	if err != nil {
		t.Fatal(err)
	}
	opts := []Option{
		{Key: "User", Value: "deploy"},
		{Key: "Port", Value: "2222"},
		{Key: "IdentityFile", Value: "~/.ssh/prod_ed25519"},
		{Key: "IdentityFile", Value: "~/.ssh/fallback_rsa"},
		{Key: "ProxyJump", Value: "bastion"},
		{Key: "UseKeychain", Value: "yes"},
	}

	// Dry-run plan must produce diff without touching disk.
	plan, err := snap.PlanSave("prod.web", opts, false)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Overwritten {
		t.Fatalf("expected Overwritten=false")
	}
	if diff := plan.Diff(); !strings.Contains(diff, "@@") || !strings.Contains(diff, `[templates."prod.web"]`) {
		t.Fatalf("unexpected diff:\n%s", diff)
	}
	if _, err := os.Stat(filepath.Join(home, ".config")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("PlanSave/Diff must not create ~/.config: %v", err)
	}

	// Commit save.
	changed, err := plan.Commit()
	if err != nil || !changed {
		t.Fatalf("Commit save: changed=%v err=%v", changed, err)
	}
	if runtime.GOOS != "windows" {
		dirInfo, err := os.Stat(filepath.Dir(snap.Path))
		if err != nil || dirInfo.Mode().Perm() != 0700 {
			t.Fatalf("config dir mode = %v, err=%v (want 0700)", dirInfo.Mode().Perm(), err)
		}
		fileInfo, err := os.Stat(snap.Path)
		if err != nil || fileInfo.Mode().Perm() != 0600 {
			t.Fatalf("templates.toml mode = %v, err=%v (want 0600)", fileInfo.Mode().Perm(), err)
		}
	}

	// Reload and verify round-trip order & values.
	snap, err = Load(env, homeFunc(home))
	if err != nil {
		t.Fatal(err)
	}
	got, err := snap.Get("prod.web")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.Options, opts) || got.OptionCount != len(opts) {
		t.Fatalf("round-trip mismatch:\ngot  %+v\nwant %+v", got.Options, opts)
	}

	// Saving second template (sorted before prod.web) and testing duplicate rejection.
	p2, err := snap.PlanSave("bastion", []Option{{Key: "User", Value: "jump"}}, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p2.Commit(); err != nil {
		t.Fatal(err)
	}

	snap, err = Load(env, homeFunc(home))
	if err != nil {
		t.Fatal(err)
	}
	list := snap.List()
	if len(list) != 3 ||
		list[0].Name != "bastion" || list[0].Builtin ||
		list[1].Name != BuiltinMultiplex || !list[1].Builtin ||
		list[2].Name != "prod.web" || list[2].Builtin {
		t.Fatalf("unexpected sorted list: %+v", list)
	}
	if gotUsers := snap.ListUserNames(); !reflect.DeepEqual(gotUsers, []string{"bastion", "prod.web"}) {
		t.Fatalf("ListUserNames() = %+v, want [bastion prod.web]", gotUsers)
	}

	// Duplicate without --force must fail with template_exists.
	_, err = snap.PlanSave("prod.web", []Option{{Key: "User", Value: "ops"}}, false)
	assertCode(t, err, "template_exists")

	// Force overwrite replaces target while keeping other template intact.
	pOverwrite, err := snap.PlanSave("prod.web", []Option{{Key: "User", Value: "ops"}}, true)
	if err != nil {
		t.Fatal(err)
	}
	if !pOverwrite.Overwritten {
		t.Fatalf("expected Overwritten=true")
	}
	if _, err := pOverwrite.Commit(); err != nil {
		t.Fatal(err)
	}

	snap, err = Load(env, homeFunc(home))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := snap.Get("bastion"); err != nil {
		t.Fatalf("other template lost after overwrite: %v", err)
	}
	updated, err := snap.Get("prod.web")
	if err != nil || !reflect.DeepEqual(updated.Options, []Option{{Key: "User", Value: "ops"}}) {
		t.Fatalf("overwritten template mismatch: %+v err=%v", updated, err)
	}

	// Remove missing template fails with template_not_found.
	_, err = snap.PlanRemove("missing")
	assertCode(t, err, "template_not_found")

	// Remove both templates until empty; file remains valid empty templates.toml.
	for _, name := range []string{"prod.web", "bastion"} {
		rmPlan, err := snap.PlanRemove(name)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(rmPlan.Diff(), "-options = [") {
			t.Fatalf("expected deletion diff for %s:\n%s", name, rmPlan.Diff())
		}
		if _, err := rmPlan.Commit(); err != nil {
			t.Fatal(err)
		}
		snap, err = Load(env, homeFunc(home))
		if err != nil {
			t.Fatal(err)
		}
	}
	if !snap.Existed || len(snap.ListUserNames()) != 0 {
		t.Fatalf("expected valid empty templates.toml after removing last user template: existed=%v users=%+v", snap.Existed, snap.ListUserNames())
	}
	if list := snap.List(); len(list) != 1 || list[0].Name != BuiltinMultiplex || !list[0].Builtin {
		t.Fatalf("expected built-in multiplex after removing last user template: %+v", list)
	}
}

func TestBOMCRLFAndSymlinkAndPermissionsPreservation(t *testing.T) {
	home := t.TempDir()
	cfgDir := filepath.Join(home, ".config", "sshc")
	if err := os.MkdirAll(cfgDir, 0700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(home, "real-templates.toml")
	initial := "\xef\xbb\xbfversion = 1\r\n\r\n[templates.alpha]\r\noptions = [\r\n  { key = \"User\", value = \"alice\" },\r\n]\r\n"
	if err := os.WriteFile(target, []byte(initial), 0640); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(cfgDir, "templates.toml")
	linked := true
	if err := os.Symlink(target, linkPath); err != nil {
		// Windows without Developer Mode/elevated privileges may not permit symlinks.
		linked = false
		if err := os.WriteFile(linkPath, []byte(initial), 0640); err != nil {
			t.Fatal(err)
		}
		target = linkPath
	}

	snap, err := Load(envMap(nil), homeFunc(home))
	if err != nil {
		t.Fatalf("Load BOM+CRLF: %v", err)
	}
	plan, err := snap.PlanSave("beta", []Option{{Key: "Port", Value: "2222"}}, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := plan.Commit(); err != nil {
		t.Fatal(err)
	}

	gotBytes, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(gotBytes, utf8BOM) {
		t.Fatalf("UTF-8 BOM lost after write-back")
	}
	if !bytes.Contains(gotBytes, []byte("\r\n")) || bytes.Contains(bytes.ReplaceAll(gotBytes, []byte("\r\n"), nil), []byte("\n")) {
		t.Fatalf("CRLF line endings not preserved: %q", string(gotBytes))
	}
	if linked {
		linfo, err := os.Lstat(linkPath)
		if err != nil || linfo.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("symlink was overwritten instead of preserved: %v", err)
		}
	}
	if runtime.GOOS != "windows" {
		st, err := os.Stat(target)
		if err != nil || st.Mode().Perm() != 0640 {
			t.Fatalf("mode not preserved: got %o want 0640 (err=%v)", st.Mode().Perm(), err)
		}
	}
}

func TestConcurrentModificationDetection(t *testing.T) {
	home := t.TempDir()
	env := envMap(nil)

	// Case 1: file modified externally between Load and Commit.
	snap1, err := Load(env, homeFunc(home))
	if err != nil {
		t.Fatal(err)
	}
	p1, err := snap1.PlanSave("a", []Option{{Key: "User", Value: "alice"}}, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p1.Commit(); err != nil {
		t.Fatal(err)
	}

	snap2, err := Load(env, homeFunc(home))
	if err != nil {
		t.Fatal(err)
	}
	p2, err := snap2.PlanSave("b", []Option{{Key: "User", Value: "bob"}}, false)
	if err != nil {
		t.Fatal(err)
	}

	external := []byte("version = 1\n\n[templates.external]\noptions = [\n  { key = \"User\", value = \"ext\" },\n]\n")
	if err := os.WriteFile(snap2.Path, external, 0600); err != nil {
		t.Fatal(err)
	}
	_, err = p2.Commit()
	assertCode(t, err, "concurrent_modification")

	got, err := os.ReadFile(snap2.Path)
	if err != nil || !bytes.Equal(got, external) {
		t.Fatalf("external change was not preserved: %q err=%v", string(got), err)
	}

	// Case 2: file created externally when snapshot observed Existed=false.
	home2 := t.TempDir()
	snapMissing, err := Load(env, homeFunc(home2))
	if err != nil {
		t.Fatal(err)
	}
	pNew, err := snapMissing.PlanSave("first", []Option{{Key: "User", Value: "u1"}}, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(snapMissing.Path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(snapMissing.Path, external, 0600); err != nil {
		t.Fatal(err)
	}
	_, err = pNew.Commit()
	assertCode(t, err, "concurrent_modification")
}

func TestCorruptAndTamperedTemplatesRejected(t *testing.T) {
	cases := map[string]string{
		"bad_toml_syntax":        "version = 1\nbad = ???\n",
		"unclosed_table_header":  "version = 1\n[templates.broken\n",
		"missing_version":    "[templates.a]\noptions = []\n",
		"wrong_version":      "version = 2\n[templates.a]\noptions = []\n",
		"unknown_top_key":    "version = 1\nextra = true\n",
		"invalid_name":           "version = 1\n[templates.\"-bad\"]\noptions = []\n",
		"non_ascii_name":         "version = 1\n[templates.\"模板1\"]\noptions = []\n",
		"special_char_name":      "version = 1\n[templates.\"prod@1\"]\noptions = []\n",
		"reserved_builtin_name":  "version = 1\n[templates.multiplex]\noptions = [{ key = \"User\", value = \"ops\" }]\n",
		"injected_hostname":  "version = 1\n[templates.a]\noptions = [{ key = \"HostName\", value = \"1.2.3.4\" }]\n",
		"injected_host":      "version = 1\n[templates.a]\noptions = [{ key = \"Host\", value = \"*\" }]\n",
		"injected_include":   "version = 1\n[templates.a]\noptions = [{ key = \"Include\", value = \"/tmp/x\" }]\n",
		"injected_newline":   "version = 1\n[templates.a]\noptions = [{ key = \"User\", value = \"a\\nHost evil\" }]\n",
		"wrong_options_type": "version = 1\n[templates.a]\noptions = \"oops\"\n",
	}

	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			cfgDir := filepath.Join(home, ".config", "sshc")
			if err := os.MkdirAll(cfgDir, 0700); err != nil {
				t.Fatal(err)
			}
			p := filepath.Join(cfgDir, "templates.toml")
			if err := os.WriteFile(p, []byte(content), 0600); err != nil {
				t.Fatal(err)
			}
			_, err := Load(envMap(nil), homeFunc(home))
			assertCode(t, err, "read_failed")
			if name == "bad_toml_syntax" {
				var te *Error
				if !errors.As(err, &te) || !strings.Contains(te.Detail, p+":2:") {
					t.Fatalf("syntax error detail must include file and line number (%s:2:): got %q", p, te.Detail)
				}
			}
			// File must remain untouched.
			after, readErr := os.ReadFile(p)
			if readErr != nil || string(after) != content {
				t.Fatalf("corrupt file modified: %q err=%v", string(after), readErr)
			}
		})
	}

	t.Run("directory_as_file", func(t *testing.T) {
		home := t.TempDir()
		p := filepath.Join(home, ".config", "sshc", "templates.toml")
		if err := os.MkdirAll(p, 0700); err != nil {
			t.Fatal(err)
		}
		_, err := Load(envMap(nil), homeFunc(home))
		assertCode(t, err, "read_failed")
	})

	t.Run("dangling_symlink", func(t *testing.T) {
		home := t.TempDir()
		cfgDir := filepath.Join(home, ".config", "sshc")
		if err := os.MkdirAll(cfgDir, 0700); err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(cfgDir, "templates.toml")
		if err := os.Symlink(filepath.Join(home, "nonexistent.toml"), p); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		_, err := Load(envMap(nil), homeFunc(home))
		assertCode(t, err, "read_failed")
	})
}

func TestWriteFailedWhenConfigDirNotWritable(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("Unix non-root read-only directory test")
	}
	home := t.TempDir()
	dotCfg := filepath.Join(home, ".config")
	if err := os.MkdirAll(dotCfg, 0700); err != nil {
		t.Fatal(err)
	}
	snap, err := Load(envMap(nil), homeFunc(home))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := snap.PlanSave("prod", []Option{{Key: "User", Value: "deploy"}}, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dotCfg, 0500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dotCfg, 0700)

	_, err = plan.Commit()
	assertCode(t, err, "write_failed")
}
