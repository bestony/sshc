package settings

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"
)

func envMap(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func homeFunc(dir string) func() (string, error) {
	return func() (string, error) { return dir, nil }
}

func findItem(t *testing.T, res Result, key string) ResolvedItem {
	t.Helper()
	for _, it := range res.Items {
		if it.Key == key {
			return it
		}
	}
	t.Fatalf("item %q not found in %+v", key, res.Items)
	return ResolvedItem{}
}

func TestLoadMissingConfigUsesDefaultsWithoutCreatingDirs(t *testing.T) {
	home := t.TempDir()
	res := Load(envMap(nil), homeFunc(home))
	if res.ConfigExists {
		t.Fatalf("ConfigExists = true, want false")
	}
	if len(res.Warnings) != 0 || len(res.UnknownKeys) != 0 {
		t.Fatalf("unexpected warnings=%v unknown=%v", res.Warnings, res.UnknownKeys)
	}
	if res.Settings.Output != OutputText || res.Settings.OutputSource != SourceDefault ||
		res.Settings.Color != ColorAuto || res.Settings.Deprecated != PolicyWarn || res.Settings.Compat != 0 ||
		res.Settings.SecretStore != SecretStoreAuto ||
		res.Settings.Backup != DefaultBackupCount || res.Settings.SSH != DefaultSSHBinary ||
		res.Settings.SSHSource != SourceDefault || res.Settings.ConfirmRM != DefaultConfirmRM ||
		!res.Settings.VerifyWrite || res.Settings.AllowExec || res.Settings.Lang != LangAuto || res.Settings.UpdateCheck != DefaultUpdateCheck() {
		t.Fatalf("got %+v, want defaults text/auto/warn/0/auto/10/ssh/true/true/false/auto/%v", res.Settings, DefaultUpdateCheck())
	}
	wantKeys := []string{"color", "deprecated", "compat", "secret_store", "backup", "ssh", "confirm_rm", "verify_write", "allow_exec", "lang", "output", "update_check", "config"}
	if len(res.Items) != len(wantKeys) {
		t.Fatalf("items len = %d, want %d", len(res.Items), len(wantKeys))
	}
	for i, key := range wantKeys {
		it := res.Items[i]
		if it.Key != key || it.SourceType != SourceDefault || it.Source != "default" || it.Invalid {
			t.Fatalf("item[%d] = %+v, want key=%q default valid", i, it, key)
		}
	}
	entries, err := os.ReadDir(home)
	if err != nil || len(entries) != 0 {
		t.Fatalf("home modified: entries=%v err=%v", entries, err)
	}
}

func TestConfigPathIgnoresAppDataAndApplicationSupport(t *testing.T) {
	home := t.TempDir()
	appDataDir := filepath.Join(home, "AppData", "Roaming", "sshc")
	macAppSupportDir := filepath.Join(home, "Library", "Application Support", "sshc")
	for _, dir := range []string{appDataDir, macAppSupportDir} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "config.toml"), []byte("deprecated = \"error\"\ncompat = 1\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}

	env := envMap(map[string]string{
		"APPDATA": filepath.Join(home, "AppData", "Roaming"),
	})
	res := Load(env, homeFunc(home))
	if res.Settings.Deprecated != PolicyWarn || res.Settings.Compat != 0 || res.ConfigExists {
		t.Fatalf("unexpectedly read AppData/Application Support: %+v", res)
	}

	// XDG_CONFIG_HOME overrides ~/.config and resolves to absolute path.
	xdg := filepath.Join(home, "custom-xdg")
	xdgDir := filepath.Join(xdg, "sshc")
	if err := os.MkdirAll(xdgDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(xdgDir, "config.toml"), []byte("deprecated = \"silent\"\ncompat = 1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	res = Load(envMap(map[string]string{"XDG_CONFIG_HOME": xdg}), homeFunc(home))
	if !res.ConfigExists || !filepath.IsAbs(res.ConfigPath) {
		t.Fatalf("expected existing absolute ConfigPath, got exists=%v path=%q", res.ConfigExists, res.ConfigPath)
	}
	if res.Settings.Deprecated != PolicySilent || res.Settings.Compat != 1 {
		t.Fatalf("XDG config got %+v, want silent/1", res.Settings)
	}
	if it := findItem(t, res, "deprecated"); it.SourceType != SourceFile || it.Source != "config.toml" {
		t.Fatalf("deprecated item = %+v, want config.toml source", it)
	}
}

func TestResolveLayeredPrecedenceAndProvenance(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, ".config", "sshc")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "config.toml")
	raw := []byte("color = \"never\"\ndeprecated = \"error\"\ncompat = 1\n")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}

	// 1. config.toml layer only.
	res := Resolve(envMap(nil), homeFunc(home), CLIOverrides{})
	if len(res.Warnings) != 0 {
		t.Fatalf("unexpected warnings: %+v", res.Warnings)
	}
	if it := findItem(t, res, "color"); it.Value != ColorNever || it.SourceType != SourceFile || it.Source != "config.toml" {
		t.Fatalf("file color = %+v", it)
	}
	if it := findItem(t, res, "deprecated"); it.Value != PolicyError || it.SourceType != SourceFile || it.Source != "config.toml" {
		t.Fatalf("file deprecated = %+v", it)
	}
	if it := findItem(t, res, "compat"); it.Value != 1 || it.SourceType != SourceFile || it.Source != "config.toml" {
		t.Fatalf("file compat = %+v", it)
	}

	// 2. Env layer overrides file layer; FORCE_COLOR < CLICOLOR_FORCE < NO_COLOR; "0" force vars ignored.
	res = Resolve(envMap(map[string]string{
		"CLICOLOR_FORCE":  "0",
		"FORCE_COLOR":     "1",
		"SSHC_DEPRECATED": "silent",
		"SSHC_COMPAT":     "0",
	}), homeFunc(home), CLIOverrides{})
	if it := findItem(t, res, "color"); it.Value != ColorAlways || it.SourceType != SourceEnv || it.Source != "FORCE_COLOR" {
		t.Fatalf("FORCE_COLOR color = %+v", it)
	}
	if it := findItem(t, res, "deprecated"); it.Value != PolicySilent || it.SourceType != SourceEnv || it.Source != "SSHC_DEPRECATED" {
		t.Fatalf("SSHC_DEPRECATED = %+v", it)
	}
	if it := findItem(t, res, "compat"); it.Value != 0 || it.SourceType != SourceEnv || it.Source != "SSHC_COMPAT" {
		t.Fatalf("SSHC_COMPAT = %+v", it)
	}

	res = Resolve(envMap(map[string]string{
		"CLICOLOR_FORCE": "1",
		"FORCE_COLOR":    "1",
	}), homeFunc(home), CLIOverrides{})
	if it := findItem(t, res, "color"); it.Value != ColorAlways || it.SourceType != SourceEnv || it.Source != "CLICOLOR_FORCE" {
		t.Fatalf("CLICOLOR_FORCE color = %+v", it)
	}

	res = Resolve(envMap(map[string]string{
		"NO_COLOR":       "1",
		"CLICOLOR_FORCE": "1",
	}), homeFunc(home), CLIOverrides{})
	if it := findItem(t, res, "color"); it.Value != ColorNever || it.SourceType != SourceEnv || it.Source != "NO_COLOR" {
		t.Fatalf("NO_COLOR color = %+v", it)
	}

	// 3. CLI --color=always|never overrides NO_COLOR and config.toml.
	res = Resolve(envMap(map[string]string{"NO_COLOR": "1"}), homeFunc(home), CLIOverrides{Color: ColorAlways, ColorSet: true})
	if it := findItem(t, res, "color"); it.Value != ColorAlways || it.SourceType != SourceFlag || it.Source != "--color" {
		t.Fatalf("CLI --color=always = %+v", it)
	}
	// File-level Settings.Color stays untouched for ui.PolicyInput.
	if res.Settings.Color != ColorNever {
		t.Fatalf("Settings.Color = %q, want file value never", res.Settings.Color)
	}

	// 4. Explicit CLI --color=auto overrides config.toml when no color env is set,
	//    while NO_COLOR still takes precedence over --color=auto (matching internal/ui/theme.go).
	res = Resolve(envMap(nil), homeFunc(home), CLIOverrides{Color: ColorAuto, ColorSet: true})
	if it := findItem(t, res, "color"); it.Value != ColorAuto || it.SourceType != SourceFlag || it.Source != "--color" {
		t.Fatalf("CLI --color=auto = %+v", it)
	}
	res = Resolve(envMap(map[string]string{"NO_COLOR": "1"}), homeFunc(home), CLIOverrides{Color: ColorAuto, ColorSet: true})
	if it := findItem(t, res, "color"); it.Value != ColorNever || it.SourceType != SourceEnv || it.Source != "NO_COLOR" {
		t.Fatalf("NO_COLOR with --color=auto = %+v", it)
	}

	// 5. Empty env falls back to config.toml.
	res = Resolve(envMap(map[string]string{
		"NO_COLOR":        "",
		"CLICOLOR_FORCE":  "",
		"FORCE_COLOR":     "",
		"SSHC_DEPRECATED": "",
		"SSHC_COMPAT":     "",
	}), homeFunc(home), CLIOverrides{})
	if res.Settings.Color != ColorNever || res.Settings.Deprecated != PolicyError || res.Settings.Compat != 1 {
		t.Fatalf("empty env fallback = %+v", res.Settings)
	}
}

func TestLoadUnknownKeysWarnSortedAndLeaveFileUntouched(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, ".config", "sshc")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "config.toml")
	raw := []byte("deprecated = \"error\"\ncompat = 1\nDeprecated = \"bad\"\nCompat = 2\nfuture_key = \"hello\"\n[future_table]\nflag = true\n")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}

	res := Load(envMap(map[string]string{
		"SSHC_DEPRECATED": "silent",
		"SSHC_COMPAT":     "0",
	}), homeFunc(home))
	if res.Settings.Deprecated != PolicySilent || res.Settings.Compat != 0 {
		t.Fatalf("override got %+v, want silent/0", res.Settings)
	}
	wantUnknown := []string{"Compat", "Deprecated", "future_key", "future_table"}
	if !reflect.DeepEqual(res.UnknownKeys, wantUnknown) {
		t.Fatalf("UnknownKeys = %v, want %v", res.UnknownKeys, wantUnknown)
	}
	if len(res.Warnings) != len(wantUnknown) {
		t.Fatalf("Warnings len = %d, want %d: %+v", len(res.Warnings), len(wantUnknown), res.Warnings)
	}
	for i, k := range wantUnknown {
		w := res.Warnings[i]
		if w.Code != WarnUnknownKey || w.Key != k || w.Source != SourceFile {
			t.Fatalf("warning[%d] = %+v, want unknown_key %q", i, w, k)
		}
	}

	// Original file bytes untouched.
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(raw, after) {
		t.Fatalf("config.toml modified: err=%v", err)
	}
}

func TestLoadBOMCRLFSymlinkAndReadOnly(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, ".config", "sshc")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "config.toml")
	raw := []byte("\xef\xbb\xbf# comment\r\ndeprecated = \"silent\"\r\ncompat = 1\r\n")
	if err := os.WriteFile(path, raw, 0400); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}

	res := Load(envMap(nil), homeFunc(home))
	if len(res.Warnings) != 0 || res.Settings.Deprecated != PolicySilent || res.Settings.Compat != 1 {
		t.Fatalf("Load BOM+CRLF+RO: %+v", res)
	}

	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	gotBytes, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(raw, gotBytes) || before.Mode() != after.Mode() || !os.SameFile(before, after) {
		t.Fatalf("config.toml metadata or bytes changed: %v", err)
	}

	t.Run("symlink", func(t *testing.T) {
		target := filepath.Join(dir, "real.toml")
		if err := os.Chmod(path, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(path, target); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(target, 0400); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, path); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}

		res := Load(envMap(nil), homeFunc(home))
		if len(res.Warnings) != 0 || res.Settings.Deprecated != PolicySilent || res.Settings.Compat != 1 {
			t.Fatalf("symlink got %+v, want silent/1 with no warnings", res)
		}
		linkTarget, err := os.Readlink(path)
		if err != nil || linkTarget != target {
			t.Fatalf("symlink target changed: %q %v", linkTarget, err)
		}
		gotBytes, err := os.ReadFile(target)
		if err != nil || !bytes.Equal(raw, gotBytes) {
			t.Fatalf("symlink target bytes changed: %v", err)
		}
	})
}

func TestLoadInvalidConfigsAndEnvsWarnAndFallback(t *testing.T) {
	cases := []struct {
		name           string
		content        string
		env            map[string]string
		wantCode       WarningCode
		wantLine       int
		wantDeprecated DeprecatedPolicy
		wantCompat     int
		wantDepSrc     SourceType
		wantCompatSrc  SourceType
		wantInvalidKey string
	}{
		{
			name:           "syntax_error_line_2",
			content:        "color = \"always\"\ndeprecated = [unclosed\n",
			wantCode:       WarnConfigSyntax,
			wantLine:       2,
			wantDeprecated: PolicyWarn,
			wantCompat:     0,
			wantDepSrc:     SourceDefault,
			wantCompatSrc:  SourceDefault,
		},
		{
			name:           "syntax_error_env_still_applies",
			content:        "deprecated = [unclosed\n",
			env:            map[string]string{"SSHC_DEPRECATED": "silent", "SSHC_COMPAT": "1"},
			wantCode:       WarnConfigSyntax,
			wantLine:       1,
			wantDeprecated: PolicySilent,
			wantCompat:     1,
			wantDepSrc:     SourceEnv,
			wantCompatSrc:  SourceEnv,
		},
		{
			name:           "deprecated_wrong_type",
			content:        "deprecated = 123\ncompat = 1\n",
			wantCode:       WarnInvalidType,
			wantDeprecated: PolicyWarn,
			wantCompat:     1,
			wantDepSrc:     SourceDefault,
			wantCompatSrc:  SourceFile,
			wantInvalidKey: "deprecated",
		},
		{
			name:           "deprecated_table_type",
			content:        "[deprecated]\nmode = \"warn\"\n",
			wantCode:       WarnInvalidType,
			wantDeprecated: PolicyWarn,
			wantCompat:     0,
			wantDepSrc:     SourceDefault,
			wantCompatSrc:  SourceDefault,
			wantInvalidKey: "deprecated",
		},
		{
			name:           "deprecated_invalid_value",
			content:        "deprecated = \"ignore\"\n",
			wantCode:       WarnInvalidValue,
			wantDeprecated: PolicyWarn,
			wantCompat:     0,
			wantDepSrc:     SourceDefault,
			wantCompatSrc:  SourceDefault,
			wantInvalidKey: "deprecated",
		},
		{
			name:           "compat_string_type",
			content:        "compat = \"1\"\n",
			wantCode:       WarnInvalidType,
			wantDeprecated: PolicyWarn,
			wantCompat:     0,
			wantDepSrc:     SourceDefault,
			wantCompatSrc:  SourceDefault,
			wantInvalidKey: "compat",
		},
		{
			name:           "compat_float_type",
			content:        "compat = 1.0\n",
			wantCode:       WarnInvalidType,
			wantDeprecated: PolicyWarn,
			wantCompat:     0,
			wantDepSrc:     SourceDefault,
			wantCompatSrc:  SourceDefault,
			wantInvalidKey: "compat",
		},
		{
			name:           "compat_bool_type",
			content:        "compat = true\n",
			wantCode:       WarnInvalidType,
			wantDeprecated: PolicyWarn,
			wantCompat:     0,
			wantDepSrc:     SourceDefault,
			wantCompatSrc:  SourceDefault,
			wantInvalidKey: "compat",
		},
		{
			name:           "compat_invalid_value",
			content:        "compat = 2\n",
			wantCode:       WarnInvalidValue,
			wantDeprecated: PolicyWarn,
			wantCompat:     0,
			wantDepSrc:     SourceDefault,
			wantCompatSrc:  SourceDefault,
			wantInvalidKey: "compat",
		},
		{
			name:           "compat_negative_value",
			content:        "compat = -1\n",
			wantCode:       WarnInvalidValue,
			wantDeprecated: PolicyWarn,
			wantCompat:     0,
			wantDepSrc:     SourceDefault,
			wantCompatSrc:  SourceDefault,
			wantInvalidKey: "compat",
		},
		{
			name:           "bad_config_not_masked_by_valid_env",
			content:        "deprecated = \"bad\"\n",
			env:            map[string]string{"SSHC_DEPRECATED": "silent"},
			wantCode:       WarnInvalidValue,
			wantDeprecated: PolicySilent,
			wantCompat:     0,
			wantDepSrc:     SourceEnv,
			wantCompatSrc:  SourceDefault,
			wantInvalidKey: "deprecated",
		},
		{
			name:           "invalid_env_deprecated_falls_back_to_file",
			content:        "deprecated = \"error\"\n",
			env:            map[string]string{"SSHC_DEPRECATED": "ignore"},
			wantCode:       WarnInvalidEnv,
			wantDeprecated: PolicyError,
			wantCompat:     0,
			wantDepSrc:     SourceFile,
			wantCompatSrc:  SourceDefault,
			wantInvalidKey: "deprecated",
		},
		{
			name:           "invalid_env_deprecated_falls_back_to_default",
			env:            map[string]string{"SSHC_DEPRECATED": "ignore"},
			wantCode:       WarnInvalidEnv,
			wantDeprecated: PolicyWarn,
			wantCompat:     0,
			wantDepSrc:     SourceDefault,
			wantCompatSrc:  SourceDefault,
			wantInvalidKey: "deprecated",
		},
		{
			name:           "invalid_env_compat_falls_back_to_file",
			content:        "compat = 1\n",
			env:            map[string]string{"SSHC_COMPAT": "2"},
			wantCode:       WarnInvalidEnv,
			wantDeprecated: PolicyWarn,
			wantCompat:     1,
			wantDepSrc:     SourceDefault,
			wantCompatSrc:  SourceFile,
			wantInvalidKey: "compat",
		},
		{
			name:           "invalid_env_compat_v1_falls_back_to_default",
			env:            map[string]string{"SSHC_COMPAT": "v1"},
			wantCode:       WarnInvalidEnv,
			wantDeprecated: PolicyWarn,
			wantCompat:     0,
			wantDepSrc:     SourceDefault,
			wantCompatSrc:  SourceDefault,
			wantInvalidKey: "compat",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			if tc.content != "" {
				dir := filepath.Join(home, ".config", "sshc")
				if err := os.MkdirAll(dir, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, "config.toml"), []byte(tc.content), 0600); err != nil {
					t.Fatal(err)
				}
			}
			res := Load(envMap(tc.env), homeFunc(home))
			if len(res.Warnings) != 1 || res.Warnings[0].Code != tc.wantCode {
				t.Fatalf("warnings = %+v, want single %q", res.Warnings, tc.wantCode)
			}
			if tc.wantLine > 0 && res.Warnings[0].Line != tc.wantLine {
				t.Fatalf("syntax warning line = %d, want %d", res.Warnings[0].Line, tc.wantLine)
			}
			if res.Settings.Deprecated != tc.wantDeprecated || res.Settings.Compat != tc.wantCompat {
				t.Fatalf("settings = %+v, want deprecated=%q compat=%d", res.Settings, tc.wantDeprecated, tc.wantCompat)
			}
			depItem := findItem(t, res, "deprecated")
			compatItem := findItem(t, res, "compat")
			if depItem.SourceType != tc.wantDepSrc || compatItem.SourceType != tc.wantCompatSrc {
				t.Fatalf("sources dep=%v compat=%v, want dep=%v compat=%v", depItem.SourceType, compatItem.SourceType, tc.wantDepSrc, tc.wantCompatSrc)
			}
			if tc.wantInvalidKey != "" {
				if !findItem(t, res, tc.wantInvalidKey).Invalid {
					t.Fatalf("expected item %q to be marked Invalid", tc.wantInvalidKey)
				}
			}
		})
	}

	t.Run("broken_symlink", func(t *testing.T) {
		home := t.TempDir()
		dir := filepath.Join(home, ".config", "sshc")
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "config.toml")
		if err := os.Symlink(filepath.Join(dir, "missing.toml"), path); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		res := Load(envMap(nil), homeFunc(home))
		if !res.ConfigExists || len(res.Warnings) != 1 || res.Warnings[0].Code != WarnConfigRead {
			t.Fatalf("broken symlink res = %+v, want ConfigExists=true + config_read_error", res)
		}
		if res.Settings != Default() {
			t.Fatalf("broken symlink settings = %+v, want defaults", res.Settings)
		}
	})

	t.Run("config_is_directory", func(t *testing.T) {
		home := t.TempDir()
		path := filepath.Join(home, ".config", "sshc", "config.toml")
		if err := os.MkdirAll(path, 0700); err != nil {
			t.Fatal(err)
		}
		res := Load(envMap(nil), homeFunc(home))
		if !res.ConfigExists || len(res.Warnings) != 1 || res.Warnings[0].Code != WarnConfigRead {
			t.Fatalf("directory config res = %+v, want ConfigExists=true + config_read_error", res)
		}
		if res.Settings != Default() {
			t.Fatalf("directory config settings = %+v, want defaults", res.Settings)
		}
	})

	t.Run("unreadable_file", func(t *testing.T) {
		if runtime.GOOS == "windows" || os.Geteuid() == 0 {
			t.Skip("chmod 0000 read denial is not portable on Windows or root")
		}
		home := t.TempDir()
		dir := filepath.Join(home, ".config", "sshc")
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "config.toml")
		if err := os.WriteFile(path, []byte("deprecated = \"warn\"\n"), 0000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(path, 0600) })

		res := Load(envMap(nil), homeFunc(home))
		if !res.ConfigExists || len(res.Warnings) != 1 || res.Warnings[0].Code != WarnConfigRead {
			t.Fatalf("unreadable file res = %+v, want ConfigExists=true + config_read_error", res)
		}
		if res.Settings != Default() {
			t.Fatalf("unreadable file settings = %+v, want defaults", res.Settings)
		}
	})
}

func TestParseOutputMode(t *testing.T) {
	if m, ok := ParseOutputMode("text"); !ok || m != OutputText {
		t.Fatalf("ParseOutputMode(text) = %q, %v", m, ok)
	}
	if m, ok := ParseOutputMode("json"); !ok || m != OutputJSON {
		t.Fatalf("ParseOutputMode(json) = %q, %v", m, ok)
	}
	for _, bad := range []string{"", "xml", "JSON", "yaml"} {
		if m, ok := ParseOutputMode(bad); ok {
			t.Fatalf("ParseOutputMode(%q) unexpectedly succeeded: %q", bad, m)
		}
	}
}

func TestRegistryActiveKeysAndStrictValidation(t *testing.T) {
	keys := ActiveKeys()
	wantKeys := []string{"color", "deprecated", "compat", "secret_store", "backup", "ssh", "confirm_rm", "verify_write", "allow_exec", "lang", "output", "update_check", "config"}
	if !reflect.DeepEqual(keys, wantKeys) {
		t.Fatalf("ActiveKeys() = %v, want %v", keys, wantKeys)
	}

	// Returned descriptors and allowed slices must be isolated copies.
	descs := Descriptors()
	if len(descs) != len(wantKeys) {
		t.Fatalf("Descriptors() len = %d, want %d", len(descs), len(wantKeys))
	}
	descs[0].Allowed[0] = "mutated"
	colorDesc, ok := LookupDescriptor("color")
	if !ok || !reflect.DeepEqual(colorDesc.Allowed, []string{"auto", "always", "never"}) {
		t.Fatalf("LookupDescriptor(color) mutated or missing: ok=%v allowed=%v", ok, colorDesc.Allowed)
	}

	// Read-only Resolve items must match ActiveKeys() in identical order.
	res := Load(envMap(nil), homeFunc(t.TempDir()))
	gotResolveKeys := make([]string, len(res.Items))
	for i, it := range res.Items {
		gotResolveKeys[i] = it.Key
	}
	if !reflect.DeepEqual(gotResolveKeys, keys) {
		t.Fatalf("Resolve item keys = %v, want ActiveKeys() = %v", gotResolveKeys, keys)
	}

	// Unknown, unwired, and wrong-case keys must not match.
	for _, badKey := range []string{"", "Color", "DEPRECATED", "Compat", "Secret_Store", "Backup", "SSH", "Confirm_RM", "Verify_Write", "ALLOW_EXEC", "Lang", "LANG", "Output", "OUTPUT", "Update_Check", "UPDATE_CHECK", "Config", "CONFIG", "unknown"} {
		if _, ok := LookupDescriptor(badKey); ok {
			t.Fatalf("LookupDescriptor(%q) unexpectedly matched", badKey)
		}
	}

	// Strict CLI parsing and TOML formatting round-trip for every active key.
	validCases := []struct {
		key      string
		raw      string
		wantVal  any
		wantTOML string
	}{
		{"color", "auto", ColorAuto, `"auto"`},
		{"color", "always", ColorAlways, `"always"`},
		{"color", "never", ColorNever, `"never"`},
		{"deprecated", "warn", PolicyWarn, `"warn"`},
		{"deprecated", "silent", PolicySilent, `"silent"`},
		{"deprecated", "error", PolicyError, `"error"`},
		{"compat", "0", 0, "0"},
		{"compat", "1", 1, "1"},
		{"secret_store", "auto", SecretStoreAuto, `"auto"`},
		{"secret_store", "keyring", SecretStoreKeyring, `"keyring"`},
		{"secret_store", "file", SecretStoreFile, `"file"`},
		{"secret_store", "pass", SecretStorePass, `"pass"`},
		{"backup", "1", 1, "1"},
		{"backup", "10", 10, "10"},
		{"backup", "100", 100, "100"},
		{"ssh", "ssh", "ssh", `"ssh"`},
		{"ssh", "/opt/my tools/fake-ssh", "/opt/my tools/fake-ssh", `"/opt/my tools/fake-ssh"`},
		{"ssh", `C:\Program Files\OpenSSH\ssh.exe`, `C:\Program Files\OpenSSH\ssh.exe`, `"C:\\Program Files\\OpenSSH\\ssh.exe"`},
		{"ssh", "~/bin/fake-ssh", "~/bin/fake-ssh", `"~/bin/fake-ssh"`},
		{"confirm_rm", "true", true, "true"},
		{"confirm_rm", "false", false, "false"},
		{"verify_write", "true", true, "true"},
		{"verify_write", "false", false, "false"},
		{"allow_exec", "true", true, "true"},
		{"allow_exec", "false", false, "false"},
		{"lang", "auto", LangAuto, `"auto"`},
		{"lang", "AUTO", LangAuto, `"auto"`},
		{"lang", "en", LangEN, `"en"`},
		{"lang", "en_US", LangEN, `"en"`},
		{"lang", "zh-CN", LangZHCN, `"zh-CN"`},
		{"lang", "zh", LangZHCN, `"zh-CN"`},
		{"lang", "zh_CN", LangZHCN, `"zh-CN"`},
		{"lang", "zh-Hans", LangZHCN, `"zh-CN"`},
		{"lang", "zh_CN.UTF-8", LangZHCN, `"zh-CN"`},
		{"output", "text", OutputText, `"text"`},
		{"output", "json", OutputJSON, `"json"`},
		{"update_check", "true", true, "true"},
		{"update_check", "false", false, "false"},
		{"config", "~/work/ssh_config", "~/work/ssh_config", `"~/work/ssh_config"`},
		{"config", `~\work\ssh_config`, `~\work\ssh_config`, `"~\\work\\ssh_config"`},
		{"config", "./work_ssh", "./work_ssh", `"./work_ssh"`},
		{"config", "/opt/my ssh/config", "/opt/my ssh/config", `"/opt/my ssh/config"`},
	}
	for _, tc := range validCases {
		d, ok := LookupDescriptor(tc.key)
		if !ok {
			t.Fatalf("missing descriptor %q", tc.key)
		}
		got, ok := d.ParseCLI(tc.raw)
		if !ok || got != tc.wantVal {
			t.Fatalf("%s.ParseCLI(%q) = (%v, %v), want (%v, true)", tc.key, tc.raw, got, ok, tc.wantVal)
		}
		if formatted := d.FormatTOML(got); formatted != tc.wantTOML {
			t.Fatalf("%s.FormatTOML(%v) = %q, want %q", tc.key, got, formatted, tc.wantTOML)
		}
	}

	invalidCases := []struct {
		key string
		raw string
	}{
		{"color", ""},
		{"color", "red"},
		{"color", "NEVER"},
		{"color", " true"},
		{"deprecated", ""},
		{"deprecated", "ignore"},
		{"deprecated", "WARN"},
		{"compat", ""},
		{"compat", "2"},
		{"compat", "-1"},
		{"compat", "true"},
		{"compat", "+1"},
		{"compat", "01"},
		{"compat", "v1"},
		{"secret_store", ""},
		{"secret_store", "plaintext"},
		{"secret_store", "AUTO"},
		{"secret_store", "age"},
		{"backup", ""},
		{"backup", "0"},
		{"backup", "-1"},
		{"backup", "101"},
		{"backup", "abc"},
		{"backup", "3.5"},
		{"backup", "+3"},
		{"backup", "03"},
		{"backup", " 3"},
		{"ssh", ""},
		{"ssh", "   "},
		{"ssh", "\t"},
		{"ssh", "ssh\n-v"},
		{"ssh", "ssh\r-v"},
		{"ssh", "ssh\x00"},
		{"output", ""},
		{"output", "xml"},
		{"output", "JSON"},
		{"output", "Text"},
		{"output", " json "},
		{"confirm_rm", ""},
		{"confirm_rm", "yes"},
		{"confirm_rm", "no"},
		{"confirm_rm", "1"},
		{"confirm_rm", "0"},
		{"confirm_rm", "True"},
		{"confirm_rm", "FALSE"},
		{"verify_write", ""},
		{"verify_write", "yes"},
		{"verify_write", "no"},
		{"verify_write", "1"},
		{"verify_write", "0"},
		{"verify_write", "True"},
		{"verify_write", "FALSE"},
		{"verify_write", " true"},
		{"allow_exec", ""},
		{"allow_exec", "yes"},
		{"allow_exec", "1"},
		{"allow_exec", "0"},
		{"allow_exec", "True"},
		{"allow_exec", "False"},
		{"lang", ""},
		{"lang", "   "},
		{"lang", "fr"},
		{"lang", "ja"},
		{"lang", "zh-TW"},
		{"lang", "zh-Hant"},
		{"lang", "zh-CN "},
		{"lang", "en\n"},
		{"update_check", ""},
		{"update_check", "yes"},
		{"update_check", "no"},
		{"update_check", "1"},
		{"update_check", "0"},
		{"update_check", "True"},
		{"update_check", "FALSE"},
		{"update_check", " true"},
		{"config", ""},
		{"config", "   "},
		{"config", "\t"},
		{"config", "~/a\nb"},
		{"config", "~/a\rb"},
		{"config", "~/a\x00b"},
	}
	for _, tc := range invalidCases {
		d, ok := LookupDescriptor(tc.key)
		if !ok {
			t.Fatalf("missing descriptor %q", tc.key)
		}
		if got, ok := d.ParseCLI(tc.raw); ok {
			t.Fatalf("%s.ParseCLI(%q) unexpectedly succeeded: %v", tc.key, tc.raw, got)
		}
	}
}

func TestLoadBoolSettingsValidAndInvalidTypeFallback(t *testing.T) {
	t.Run("valid_bool_values", func(t *testing.T) {
		home := t.TempDir()
		dir := filepath.Join(home, ".config", "sshc")
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		raw := []byte("verify_write = false\nallow_exec = true\n")
		if err := os.WriteFile(filepath.Join(dir, "config.toml"), raw, 0600); err != nil {
			t.Fatal(err)
		}
		res := Load(envMap(nil), homeFunc(home))
		if len(res.Warnings) != 0 {
			t.Fatalf("unexpected warnings: %+v", res.Warnings)
		}
		if res.Settings.VerifyWrite != false || res.Settings.AllowExec != true {
			t.Fatalf("settings = %+v, want VerifyWrite=false AllowExec=true", res.Settings)
		}
		vw := findItem(t, res, "verify_write")
		if vw.Value != false || vw.Default != true || vw.SourceType != SourceFile || vw.Source != "config.toml" || vw.Invalid {
			t.Fatalf("verify_write item = %+v", vw)
		}
		ae := findItem(t, res, "allow_exec")
		if ae.Value != true || ae.Default != false || ae.SourceType != SourceFile || ae.Source != "config.toml" || ae.Invalid {
			t.Fatalf("allow_exec item = %+v", ae)
		}
	})

	cases := []struct {
		name            string
		content         string
		wantInvalidKey  string
		wantVerifyWrite bool
		wantAllowExec   bool
	}{
		{
			name:            "verify_write_string_type",
			content:         "verify_write = \"false\"\nallow_exec = true\n",
			wantInvalidKey:  "verify_write",
			wantVerifyWrite: true,
			wantAllowExec:   true,
		},
		{
			name:            "verify_write_int_type",
			content:         "verify_write = 0\n",
			wantInvalidKey:  "verify_write",
			wantVerifyWrite: true,
			wantAllowExec:   false,
		},
		{
			name:            "allow_exec_string_type",
			content:         "allow_exec = \"true\"\nverify_write = false\n",
			wantInvalidKey:  "allow_exec",
			wantVerifyWrite: false,
			wantAllowExec:   false,
		},
		{
			name:            "allow_exec_int_type",
			content:         "allow_exec = 1\n",
			wantInvalidKey:  "allow_exec",
			wantVerifyWrite: true,
			wantAllowExec:   false,
		},
		{
			name:            "allow_exec_table_type",
			content:         "[allow_exec]\nenabled = true\n",
			wantInvalidKey:  "allow_exec",
			wantVerifyWrite: true,
			wantAllowExec:   false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			dir := filepath.Join(home, ".config", "sshc")
			if err := os.MkdirAll(dir, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "config.toml"), []byte(tc.content), 0600); err != nil {
				t.Fatal(err)
			}
			res := Load(envMap(nil), homeFunc(home))
			if len(res.Warnings) != 1 || res.Warnings[0].Code != WarnInvalidType || res.Warnings[0].Key != tc.wantInvalidKey {
				t.Fatalf("warnings = %+v, want single invalid_type for %q", res.Warnings, tc.wantInvalidKey)
			}
			if res.Settings.VerifyWrite != tc.wantVerifyWrite || res.Settings.AllowExec != tc.wantAllowExec {
				t.Fatalf("settings = %+v, want VerifyWrite=%v AllowExec=%v", res.Settings, tc.wantVerifyWrite, tc.wantAllowExec)
			}
			badItem := findItem(t, res, tc.wantInvalidKey)
			if !badItem.Invalid || badItem.SourceType != SourceDefault || badItem.Value != badItem.Default {
				t.Fatalf("bad item = %+v, want Invalid=true default fallback", badItem)
			}
		})
	}
}

func TestSecretStorePrecedenceAndInvalidFallback(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, ".config", "sshc")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.toml"), []byte("secret_store = \"file\"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	// File layer wins over default.
	res := Load(envMap(nil), homeFunc(home))
	if res.Settings.SecretStore != SecretStoreFile || len(res.Warnings) != 0 {
		t.Fatalf("file layer = (%q, warnings=%v), want file/no warnings", res.Settings.SecretStore, res.Warnings)
	}
	if it := findItem(t, res, "secret_store"); it.SourceType != SourceFile || it.Source != "config.toml" || it.Invalid {
		t.Fatalf("file item = %+v", it)
	}

	// Valid SSHC_SECRET_STORE overrides config.toml.
	res = Load(envMap(map[string]string{"SSHC_SECRET_STORE": "pass"}), homeFunc(home))
	if res.Settings.SecretStore != SecretStorePass || len(res.Warnings) != 0 {
		t.Fatalf("env layer = (%q, warnings=%v), want pass/no warnings", res.Settings.SecretStore, res.Warnings)
	}
	if it := findItem(t, res, "secret_store"); it.SourceType != SourceEnv || it.Source != "SSHC_SECRET_STORE" || it.Invalid {
		t.Fatalf("env item = %+v", it)
	}

	// Invalid SSHC_SECRET_STORE warns and falls back to config.toml ("file").
	res = Load(envMap(map[string]string{"SSHC_SECRET_STORE": "plaintext"}), homeFunc(home))
	if res.Settings.SecretStore != SecretStoreFile || len(res.Warnings) != 1 || res.Warnings[0].Code != WarnInvalidEnv || res.Warnings[0].EnvVar != "SSHC_SECRET_STORE" {
		t.Fatalf("invalid env fallback = (%q, warnings=%+v)", res.Settings.SecretStore, res.Warnings)
	}
	if it := findItem(t, res, "secret_store"); !it.Invalid || it.SourceType != SourceFile || it.Value != SecretStoreFile {
		t.Fatalf("invalid env item = %+v", it)
	}

	// Invalid value in config.toml warns and falls back to default ("auto"), unless valid env overrides it.
	if err := os.WriteFile(filepath.Join(dir, "config.toml"), []byte("secret_store = \"plain\"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	res = Load(envMap(nil), homeFunc(home))
	if res.Settings.SecretStore != SecretStoreAuto || len(res.Warnings) != 1 || res.Warnings[0].Code != WarnInvalidValue {
		t.Fatalf("invalid file fallback = (%q, warnings=%+v)", res.Settings.SecretStore, res.Warnings)
	}
	res = Load(envMap(map[string]string{"SSHC_SECRET_STORE": "keyring"}), homeFunc(home))
	if res.Settings.SecretStore != SecretStoreKeyring || len(res.Warnings) != 1 {
		t.Fatalf("valid env over invalid file = (%q, warnings=%+v)", res.Settings.SecretStore, res.Warnings)
	}
	if it := findItem(t, res, "secret_store"); !it.Invalid || it.SourceType != SourceEnv || it.Source != "SSHC_SECRET_STORE" {
		t.Fatalf("valid env over invalid file item = %+v", it)
	}
}

func TestLoadBackupSSHConfirmRMValidAndInvalidFallback(t *testing.T) {
	t.Run("valid_values_from_config_toml", func(t *testing.T) {
		home := t.TempDir()
		dir := filepath.Join(home, ".config", "sshc")
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "config.toml")
		raw := []byte("backup = 3\nssh = \"/opt/custom ssh/bin/ssh\"\nconfirm_rm = false\n")
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		res := Load(envMap(nil), homeFunc(home))
		if len(res.Warnings) != 0 {
			t.Fatalf("unexpected warnings: %+v", res.Warnings)
		}
		if res.Settings.Backup != 3 || res.Settings.SSH != "/opt/custom ssh/bin/ssh" ||
			res.Settings.SSHSource != SourceFile || res.Settings.ConfirmRM != false {
			t.Fatalf("unexpected settings: %+v", res.Settings)
		}
		if it := findItem(t, res, "backup"); it.Value != 3 || it.SourceType != SourceFile || it.Source != "config.toml" {
			t.Fatalf("backup item = %+v", it)
		}
		if it := findItem(t, res, "ssh"); it.Value != "/opt/custom ssh/bin/ssh" || it.SourceType != SourceFile || it.Source != "config.toml" {
			t.Fatalf("ssh item = %+v", it)
		}
		if it := findItem(t, res, "confirm_rm"); it.Value != false || it.SourceType != SourceFile || it.Source != "config.toml" {
			t.Fatalf("confirm_rm item = %+v", it)
		}
	})

	t.Run("invalid_values_and_types_warn_and_fallback_to_defaults", func(t *testing.T) {
		cases := []struct {
			name     string
			tomlBody string
			key      string
			wantCode WarningCode
		}{
			{"backup_string", "backup = \"abc\"\n", "backup", WarnInvalidType},
			{"backup_zero", "backup = 0\n", "backup", WarnInvalidValue},
			{"backup_over_100", "backup = 101\n", "backup", WarnInvalidValue},
			{"backup_float", "backup = 3.5\n", "backup", WarnInvalidType},
			{"ssh_empty", "ssh = \"\"\n", "ssh", WarnInvalidValue},
			{"ssh_spaces", "ssh = \"   \"\n", "ssh", WarnInvalidValue},
			{"ssh_int", "ssh = 123\n", "ssh", WarnInvalidType},
			{"confirm_rm_string", "confirm_rm = \"false\"\n", "confirm_rm", WarnInvalidType},
			{"confirm_rm_int", "confirm_rm = 0\n", "confirm_rm", WarnInvalidType},
			{"update_check_string", "update_check = \"false\"\n", "update_check", WarnInvalidType},
			{"update_check_int", "update_check = 1\n", "update_check", WarnInvalidType},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				home := t.TempDir()
				dir := filepath.Join(home, ".config", "sshc")
				if err := os.MkdirAll(dir, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, "config.toml"), []byte(tc.tomlBody), 0600); err != nil {
					t.Fatal(err)
				}
				res := Load(envMap(nil), homeFunc(home))
				if res.Settings.Backup != DefaultBackupCount || res.Settings.SSH != DefaultSSHBinary ||
					res.Settings.SSHSource != SourceDefault || res.Settings.ConfirmRM != DefaultConfirmRM {
					t.Fatalf("expected default fallback, got %+v", res.Settings)
				}
				it := findItem(t, res, tc.key)
				if !it.Invalid || it.SourceType != SourceDefault {
					t.Fatalf("item %q = %+v, want Invalid=true SourceDefault", tc.key, it)
				}
				if len(res.Warnings) != 1 || res.Warnings[0].Code != tc.wantCode || res.Warnings[0].Key != tc.key {
					t.Fatalf("warnings = %+v, want 1 warning (%s, %s)", res.Warnings, tc.wantCode, tc.key)
				}
			})
		}
	})
}

func TestLangSettingPrecedenceAliasesAndInvalidFallback(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, ".config", "sshc")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "config.toml")

	// Alias forms in config.toml normalize cleanly to canonical zh-CN / en / auto without warnings.
	aliasCases := []struct {
		raw  string
		want LangMode
	}{
		{"zh", LangZHCN},
		{"zh_CN", LangZHCN},
		{"zh-cn", LangZHCN},
		{"zh_CN.UTF-8", LangZHCN},
		{"zh-SG", LangZHCN},
		{"zh-Hans", LangZHCN},
		{"zh-Hans-CN", LangZHCN},
		{"EN", LangEN},
		{"en_US", LangEN},
		{"en-US", LangEN},
		{"en_US.UTF-8", LangEN},
		{"AUTO", LangAuto},
	}
	for _, tc := range aliasCases {
		if err := os.WriteFile(cfgPath, []byte("lang = \""+tc.raw+"\"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		// System locale must NOT override config.toml.
		res := Resolve(envMap(map[string]string{
			"LC_ALL": "en_US.UTF-8",
			"LANG":   "en_US.UTF-8",
		}), homeFunc(home), CLIOverrides{})
		if len(res.Warnings) != 0 {
			t.Fatalf("alias %q warnings = %+v", tc.raw, res.Warnings)
		}
		if res.Settings.Lang != tc.want {
			t.Fatalf("alias %q Settings.Lang = %q, want %q", tc.raw, res.Settings.Lang, tc.want)
		}
		it := findItem(t, res, "lang")
		if it.Value != tc.want || it.Source != "config.toml" || it.SourceType != SourceFile || it.Invalid {
			t.Fatalf("alias %q item = %+v", tc.raw, it)
		}
	}

	// Precedence: --lang > SSHC_LANG > config.toml > default auto.
	if err := os.WriteFile(cfgPath, []byte("lang = \"zh-CN\"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	res := Resolve(envMap(map[string]string{"SSHC_LANG": "en_US"}), homeFunc(home), CLIOverrides{})
	if res.Settings.Lang != LangEN || len(res.Warnings) != 0 {
		t.Fatalf("SSHC_LANG override = (%q, %+v)", res.Settings.Lang, res.Warnings)
	}
	if it := findItem(t, res, "lang"); it.Value != LangEN || it.Source != "SSHC_LANG" || it.SourceType != SourceEnv || it.Invalid {
		t.Fatalf("SSHC_LANG item = %+v", it)
	}

	res = Resolve(envMap(map[string]string{"SSHC_LANG": "auto"}), homeFunc(home), CLIOverrides{})
	if res.Settings.Lang != LangAuto || len(res.Warnings) != 0 {
		t.Fatalf("SSHC_LANG=auto override = (%q, %+v)", res.Settings.Lang, res.Warnings)
	}
	if it := findItem(t, res, "lang"); it.Value != LangAuto || it.Source != "SSHC_LANG" || it.SourceType != SourceEnv {
		t.Fatalf("SSHC_LANG=auto item = %+v", it)
	}

	res = Resolve(envMap(map[string]string{"SSHC_LANG": "en"}), homeFunc(home), CLIOverrides{Lang: LangZHCN, LangSet: true})
	if res.Settings.Lang != LangZHCN || len(res.Warnings) != 0 {
		t.Fatalf("--lang override = (%q, %+v)", res.Settings.Lang, res.Warnings)
	}
	if it := findItem(t, res, "lang"); it.Value != LangZHCN || it.Source != "--lang" || it.SourceType != SourceFlag {
		t.Fatalf("--lang item = %+v", it)
	}

	// Invalid SSHC_LANG warns and falls back to valid config.toml.
	res = Resolve(envMap(map[string]string{"SSHC_LANG": "fr"}), homeFunc(home), CLIOverrides{})
	if res.Settings.Lang != LangZHCN || len(res.Warnings) != 1 || res.Warnings[0].Code != WarnInvalidEnv || res.Warnings[0].EnvVar != "SSHC_LANG" {
		t.Fatalf("invalid SSHC_LANG = (%q, %+v)", res.Settings.Lang, res.Warnings)
	}
	if it := findItem(t, res, "lang"); !it.Invalid || it.Value != LangZHCN || it.Source != "config.toml" || it.SourceType != SourceFile {
		t.Fatalf("invalid SSHC_LANG item = %+v", it)
	}

	// Invalid value and invalid type in config.toml warn and fall back to default auto.
	for _, tc := range []struct {
		body     string
		wantCode WarningCode
	}{
		{"lang = \"fr\"\n", WarnInvalidValue},
		{"lang = \"zh-TW\"\n", WarnInvalidValue},
		{"lang = \"\"\n", WarnInvalidValue},
		{"lang = 123\n", WarnInvalidType},
	} {
		if err := os.WriteFile(cfgPath, []byte(tc.body), 0600); err != nil {
			t.Fatal(err)
		}
		res = Load(envMap(nil), homeFunc(home))
		if res.Settings.Lang != LangAuto || len(res.Warnings) != 1 || res.Warnings[0].Code != tc.wantCode || res.Warnings[0].Key != "lang" {
			t.Fatalf("body %q: got (%q, %+v)", tc.body, res.Settings.Lang, res.Warnings)
		}
		if it := findItem(t, res, "lang"); !it.Invalid || it.Value != LangAuto || it.SourceType != SourceDefault {
			t.Fatalf("body %q item = %+v", tc.body, it)
		}
		// Valid SSHC_LANG overrides invalid file value while preserving invalid file warning.
		res = Load(envMap(map[string]string{"SSHC_LANG": "en"}), homeFunc(home))
		if res.Settings.Lang != LangEN || len(res.Warnings) != 1 {
			t.Fatalf("body %q + env: got (%q, %+v)", tc.body, res.Settings.Lang, res.Warnings)
		}
		if it := findItem(t, res, "lang"); !it.Invalid || it.Value != LangEN || it.Source != "SSHC_LANG" || it.SourceType != SourceEnv {
			t.Fatalf("body %q + env item = %+v", tc.body, it)
		}
	}

	// BOM + CRLF + read-only config.toml with lang preserves bytes verbatim.
	raw := []byte("\xef\xbb\xbf# header\r\nlang = \"zh_CN\"\r\n")
	if err := os.WriteFile(cfgPath, raw, 0400); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(cfgPath, 0600) })
	res = Load(envMap(nil), homeFunc(home))
	if res.Settings.Lang != LangZHCN || len(res.Warnings) != 0 {
		t.Fatalf("BOM+CRLF lang = (%q, %+v)", res.Settings.Lang, res.Warnings)
	}
	after, err := os.ReadFile(cfgPath)
	if err != nil || !bytes.Equal(after, raw) {
		t.Fatalf("BOM+CRLF file modified: err=%v", err)
	}
}

func TestOutputPrecedenceAndInvalidFallback(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, ".config", "sshc")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "config.toml")

	// 1. config.toml sets output = "json" (with UTF-8 BOM & CRLF), empty SSHC_OUTPUT passes through.
	rawBOMCRLF := append([]byte{0xEF, 0xBB, 0xBF}, []byte("output = \"json\"\r\n")...)
	if err := os.WriteFile(cfgPath, rawBOMCRLF, 0600); err != nil {
		t.Fatal(err)
	}
	res := Resolve(envMap(map[string]string{"SSHC_OUTPUT": ""}), homeFunc(home), CLIOverrides{})
	if len(res.Warnings) != 0 || res.Settings.Output != OutputJSON || res.Settings.OutputSource != SourceFile {
		t.Fatalf("file layer = (%q, %q, warnings=%+v), want json/file/no warnings", res.Settings.Output, res.Settings.OutputSource, res.Warnings)
	}
	if it := findItem(t, res, "output"); it.Value != OutputJSON || it.Default != OutputText || it.Source != "config.toml" || it.SourceType != SourceFile || it.Invalid {
		t.Fatalf("file item = %+v", it)
	}
	// Strictly read-only: bytes untouched.
	afterRead, err := os.ReadFile(cfgPath)
	if err != nil || !bytes.Equal(afterRead, rawBOMCRLF) {
		t.Fatalf("config.toml modified during Resolve: got=%q want=%q err=%v", afterRead, rawBOMCRLF, err)
	}

	// 2. SSHC_OUTPUT=text overrides config.toml output = "json".
	res = Resolve(envMap(map[string]string{"SSHC_OUTPUT": "text"}), homeFunc(home), CLIOverrides{})
	if len(res.Warnings) != 0 || res.Settings.Output != OutputText || res.Settings.OutputSource != SourceEnv {
		t.Fatalf("env override = (%q, %q, warnings=%+v)", res.Settings.Output, res.Settings.OutputSource, res.Warnings)
	}
	if it := findItem(t, res, "output"); it.Value != OutputText || it.Source != "SSHC_OUTPUT" || it.SourceType != SourceEnv || it.Invalid {
		t.Fatalf("env item = %+v", it)
	}

	// 3. CLI --json overrides SSHC_OUTPUT=text; CLI --output text overrides SSHC_OUTPUT=json.
	res = Resolve(envMap(map[string]string{"SSHC_OUTPUT": "text"}), homeFunc(home), CLIOverrides{
		Output:       OutputJSON,
		OutputSource: "--json",
		OutputSet:    true,
	})
	if res.Settings.Output != OutputJSON || res.Settings.OutputSource != SourceFlag {
		t.Fatalf("--json override = (%q, %q)", res.Settings.Output, res.Settings.OutputSource)
	}
	if it := findItem(t, res, "output"); it.Value != OutputJSON || it.Source != "--json" || it.SourceType != SourceFlag {
		t.Fatalf("--json item = %+v", it)
	}

	res = Resolve(envMap(map[string]string{"SSHC_OUTPUT": "json"}), homeFunc(home), CLIOverrides{
		Output:       OutputText,
		OutputSource: "--output",
		OutputSet:    true,
	})
	if res.Settings.Output != OutputText || res.Settings.OutputSource != SourceFlag {
		t.Fatalf("--output text override = (%q, %q)", res.Settings.Output, res.Settings.OutputSource)
	}
	if it := findItem(t, res, "output"); it.Value != OutputText || it.Source != "--output" || it.SourceType != SourceFlag {
		t.Fatalf("--output item = %+v", it)
	}

	// 4. Invalid config.toml output values & types warn and fall back to default text.
	invalidCases := []struct {
		name     string
		content  string
		wantCode WarningCode
	}{
		{"invalid_string", "output = \"xml\"\n", WarnInvalidValue},
		{"wrong_case", "output = \"JSON\"\n", WarnInvalidValue},
		{"whitespace", "output = \" text \"\n", WarnInvalidValue},
		{"empty_string", "output = \"\"\n", WarnInvalidValue},
		{"bool_type", "output = true\n", WarnInvalidType},
		{"int_type", "output = 1\n", WarnInvalidType},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(cfgPath, []byte(tc.content), 0600); err != nil {
				t.Fatal(err)
			}
			got := Load(envMap(nil), homeFunc(home))
			if got.Settings.Output != OutputText || got.Settings.OutputSource != SourceDefault {
				t.Fatalf("fallback = (%q, %q), want text/default", got.Settings.Output, got.Settings.OutputSource)
			}
			if len(got.Warnings) != 1 || got.Warnings[0].Code != tc.wantCode || got.Warnings[0].Key != "output" {
				t.Fatalf("warnings = %+v, want 1 warning (%s, output)", got.Warnings, tc.wantCode)
			}
			it := findItem(t, got, "output")
			if !it.Invalid || it.Value != OutputText || it.SourceType != SourceDefault {
				t.Fatalf("invalid item = %+v", it)
			}

			// Higher-layer valid env still overrides value & source while preserving file warning & Invalid=true.
			over := Resolve(envMap(map[string]string{"SSHC_OUTPUT": "json"}), homeFunc(home), CLIOverrides{})
			if over.Settings.Output != OutputJSON || over.Settings.OutputSource != SourceEnv || len(over.Warnings) != 1 {
				t.Fatalf("env over invalid file = (%q, %q, warnings=%+v)", over.Settings.Output, over.Settings.OutputSource, over.Warnings)
			}
			itOver := findItem(t, over, "output")
			if !itOver.Invalid || itOver.Value != OutputJSON || itOver.SourceType != SourceEnv || itOver.Source != "SSHC_OUTPUT" {
				t.Fatalf("env over invalid file item = %+v", itOver)
			}
		})
	}
}

func TestUpdateCheckResolutionPrecedenceAndCompileDefault(t *testing.T) {
	// Not parallel because compile-default subtest mutates package DefaultUpdateCheckBuild.
	origBuild := DefaultUpdateCheckBuild
	t.Cleanup(func() { DefaultUpdateCheckBuild = origBuild })

	t.Run("env_and_file_precedence", func(t *testing.T) {
		DefaultUpdateCheckBuild = "true"
		home := t.TempDir()
		cfgDir := filepath.Join(home, ".config", "sshc")
		if err := os.MkdirAll(cfgDir, 0700); err != nil {
			t.Fatal(err)
		}

		// File false overrides default true.
		if err := os.WriteFile(filepath.Join(cfgDir, "config.toml"), []byte("update_check = false\n"), 0600); err != nil {
			t.Fatal(err)
		}
		res := Load(envMap(nil), homeFunc(home))
		if res.Settings.UpdateCheck || len(res.Warnings) != 0 {
			t.Fatalf("file false: settings=%+v warnings=%+v", res.Settings, res.Warnings)
		}
		if it := findItem(t, res, "update_check"); it.Value != false || it.Default != true || it.Source != "config.toml" || it.SourceType != SourceFile {
			t.Fatalf("file false item = %+v", it)
		}

		// File true with non-disabling env values ("", "0", "false", "FALSE") keeps file true.
		if err := os.WriteFile(filepath.Join(cfgDir, "config.toml"), []byte("update_check = true\n"), 0600); err != nil {
			t.Fatal(err)
		}
		for _, envVal := range []string{"", "0", "false", "FALSE"} {
			res := Load(envMap(map[string]string{"SSHC_NO_UPDATE_CHECK": envVal}), homeFunc(home))
			if !res.Settings.UpdateCheck || len(res.Warnings) != 0 {
				t.Fatalf("SSHC_NO_UPDATE_CHECK=%q: settings=%+v warnings=%+v", envVal, res.Settings, res.Warnings)
			}
			if it := findItem(t, res, "update_check"); it.Source != "config.toml" || it.SourceType != SourceFile {
				t.Fatalf("SSHC_NO_UPDATE_CHECK=%q item = %+v", envVal, it)
			}
		}

		// Disabling env values ("1", "true") override file true.
		for _, envVal := range []string{"1", "true"} {
			res := Load(envMap(map[string]string{"SSHC_NO_UPDATE_CHECK": envVal}), homeFunc(home))
			if res.Settings.UpdateCheck || len(res.Warnings) != 0 {
				t.Fatalf("SSHC_NO_UPDATE_CHECK=%q: settings=%+v warnings=%+v", envVal, res.Settings, res.Warnings)
			}
			if it := findItem(t, res, "update_check"); it.Value != false || it.Source != "SSHC_NO_UPDATE_CHECK" || it.SourceType != SourceEnv {
				t.Fatalf("SSHC_NO_UPDATE_CHECK=%q item = %+v", envVal, it)
			}
		}

		// Invalid TOML value warns once and falls back to true, while SSHC_NO_UPDATE_CHECK=1 still overrides effective value to false.
		if err := os.WriteFile(filepath.Join(cfgDir, "config.toml"), []byte("update_check = \"nope\"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		res = Load(envMap(nil), homeFunc(home))
		if !res.Settings.UpdateCheck || len(res.Warnings) != 1 || res.Warnings[0].Key != "update_check" {
			t.Fatalf("invalid toml fallback: settings=%+v warnings=%+v", res.Settings, res.Warnings)
		}
		res = Load(envMap(map[string]string{"SSHC_NO_UPDATE_CHECK": "1"}), homeFunc(home))
		if res.Settings.UpdateCheck || len(res.Warnings) != 1 {
			t.Fatalf("invalid toml + env override: settings=%+v warnings=%+v", res.Settings, res.Warnings)
		}
		if it := findItem(t, res, "update_check"); !it.Invalid || it.Value != false || it.Source != "SSHC_NO_UPDATE_CHECK" || it.SourceType != SourceEnv {
			t.Fatalf("invalid toml + env item = %+v", it)
		}
	})

	t.Run("compile_default_false_and_overrides", func(t *testing.T) {
		DefaultUpdateCheckBuild = "false"
		if DefaultUpdateCheck() {
			t.Fatalf("DefaultUpdateCheck() = true, want false")
		}
		home := t.TempDir()
		res := Load(envMap(nil), homeFunc(home))
		if res.Settings.UpdateCheck {
			t.Fatalf("missing config with compile default false: got true")
		}
		if it := findItem(t, res, "update_check"); it.Value != false || it.Default != false || it.SourceType != SourceDefault {
			t.Fatalf("compile default false item = %+v", it)
		}
		if desc, ok := LookupDescriptor("update_check"); !ok || desc.DefaultValue != false {
			t.Fatalf("LookupDescriptor(update_check) = (%+v, %v), want DefaultValue=false", desc, ok)
		}

		// config.toml update_check = true re-enables it over compile-time default false.
		cfgDir := filepath.Join(home, ".config", "sshc")
		if err := os.MkdirAll(cfgDir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(cfgDir, "config.toml"), []byte("update_check = true\n"), 0600); err != nil {
			t.Fatal(err)
		}
		res = Load(envMap(nil), homeFunc(home))
		if !res.Settings.UpdateCheck {
			t.Fatalf("config.toml true should override compile default false")
		}
		if it := findItem(t, res, "update_check"); it.Value != true || it.Default != false || it.SourceType != SourceFile {
			t.Fatalf("file true over compile default false item = %+v", it)
		}

		// SSHC_NO_UPDATE_CHECK=1 still beats config.toml true.
		res = Load(envMap(map[string]string{"SSHC_NO_UPDATE_CHECK": "1"}), homeFunc(home))
		if res.Settings.UpdateCheck {
			t.Fatalf("env SSHC_NO_UPDATE_CHECK=1 should beat config.toml true")
		}
		if it := findItem(t, res, "update_check"); it.Value != false || it.Default != false || it.Source != "SSHC_NO_UPDATE_CHECK" || it.SourceType != SourceEnv {
			t.Fatalf("env override over compile default false item = %+v", it)
		}
	})
}

func TestUpdateCheckCompileDefault(t *testing.T) {
	// Validates whatever value was linked into DefaultUpdateCheckBuild (standard "true" or
	// -ldflags "-X github.com/bestony/sshc/internal/settings.DefaultUpdateCheckBuild=false").
	want := DefaultUpdateCheck()
	res := Load(envMap(nil), homeFunc(t.TempDir()))
	if res.Settings.UpdateCheck != want {
		t.Fatalf("Settings.UpdateCheck = %v, want %v (build=%q)", res.Settings.UpdateCheck, want, DefaultUpdateCheckBuild)
	}
	it := findItem(t, res, "update_check")
	if it.Value != want || it.Default != want || it.SourceType != SourceDefault {
		t.Fatalf("item = %+v, want value/default=%v default", it, want)
	}
}
