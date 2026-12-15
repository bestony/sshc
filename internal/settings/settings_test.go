package settings

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func envMap(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func homeFunc(dir string) func() (string, error) {
	return func() (string, error) { return dir, nil }
}

func TestLoadMissingConfigUsesDefaultsWithoutCreatingDirs(t *testing.T) {
	home := t.TempDir()
	cfg, err := Load(envMap(nil), homeFunc(home))
	if err != nil {
		t.Fatalf("Load missing config: %v", err)
	}
	if cfg.Deprecated != PolicyWarn || cfg.Compat != 0 {
		t.Fatalf("got %+v, want defaults warn/0", cfg)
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
	cfg, err := Load(env, homeFunc(home))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Deprecated != PolicyWarn || cfg.Compat != 0 {
		t.Fatalf("unexpectedly read AppData/Application Support: %+v", cfg)
	}

	// XDG_CONFIG_HOME overrides ~/.config.
	xdg := filepath.Join(home, "custom-xdg")
	xdgDir := filepath.Join(xdg, "sshc")
	if err := os.MkdirAll(xdgDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(xdgDir, "config.toml"), []byte("deprecated = \"silent\"\ncompat = 1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err = Load(envMap(map[string]string{"XDG_CONFIG_HOME": xdg}), homeFunc(home))
	if err != nil {
		t.Fatalf("Load XDG: %v", err)
	}
	if cfg.Deprecated != PolicySilent || cfg.Compat != 1 {
		t.Fatalf("XDG config got %+v, want silent/1", cfg)
	}
}

func TestLoadEnvOverridesAndUnknownKeys(t *testing.T) {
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

	// Non-empty env overrides config.toml.
	cfg, err := Load(envMap(map[string]string{
		"SSHC_DEPRECATED": "silent",
		"SSHC_COMPAT":     "0",
	}), homeFunc(home))
	if err != nil {
		t.Fatalf("Load override: %v", err)
	}
	if cfg.Deprecated != PolicySilent || cfg.Compat != 0 {
		t.Fatalf("override got %+v, want silent/0", cfg)
	}

	// Empty env falls back to config.toml.
	cfg, err = Load(envMap(map[string]string{
		"SSHC_DEPRECATED": "",
		"SSHC_COMPAT":     "",
	}), homeFunc(home))
	if err != nil {
		t.Fatalf("Load empty env: %v", err)
	}
	if cfg.Deprecated != PolicyError || cfg.Compat != 1 {
		t.Fatalf("empty env fallback got %+v, want error/1", cfg)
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

	cfg, err := Load(envMap(nil), homeFunc(home))
	if err != nil {
		t.Fatalf("Load BOM+CRLF+RO: %v", err)
	}
	if cfg.Deprecated != PolicySilent || cfg.Compat != 1 {
		t.Fatalf("got %+v, want silent/1", cfg)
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

		cfg, err := Load(envMap(nil), homeFunc(home))
		if err != nil {
			t.Fatalf("Load symlink: %v", err)
		}
		if cfg.Deprecated != PolicySilent || cfg.Compat != 1 {
			t.Fatalf("symlink got %+v, want silent/1", cfg)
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

func TestLoadInvalidConfigsAndEnvs(t *testing.T) {
	cases := []struct {
		name    string
		content string
		env     map[string]string
		reason  string
	}{
		{name: "syntax_error", content: "deprecated = [unclosed\n", reason: "syntax"},
		{name: "deprecated_wrong_type", content: "deprecated = 123\n", reason: "type"},
		{name: "deprecated_table_type", content: "[deprecated]\nmode = \"warn\"\n", reason: "type"},
		{name: "deprecated_invalid_value", content: "deprecated = \"ignore\"\n", reason: "value"},
		{name: "compat_string_type", content: "compat = \"1\"\n", reason: "type"},
		{name: "compat_float_type", content: "compat = 1.0\n", reason: "type"},
		{name: "compat_bool_type", content: "compat = true\n", reason: "type"},
		{name: "compat_invalid_value", content: "compat = 2\n", reason: "value"},
		{name: "compat_negative_value", content: "compat = -1\n", reason: "value"},
		{name: "bad_config_not_masked_by_env", content: "deprecated = \"bad\"\n", env: map[string]string{"SSHC_DEPRECATED": "silent"}, reason: "value"},
		{name: "invalid_env_deprecated", env: map[string]string{"SSHC_DEPRECATED": "ignore"}, reason: "value"},
		{name: "invalid_env_compat", env: map[string]string{"SSHC_COMPAT": "2"}, reason: "value"},
		{name: "invalid_env_compat_v1", env: map[string]string{"SSHC_COMPAT": "v1"}, reason: "value"},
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
			_, err := Load(envMap(tc.env), homeFunc(home))
			var cfgErr *InvalidConfigError
			if !errors.As(err, &cfgErr) {
				t.Fatalf("expected InvalidConfigError, got %v", err)
			}
			if cfgErr.Reason != tc.reason {
				t.Fatalf("reason = %q, want %q (err=%v)", cfgErr.Reason, tc.reason, err)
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
		_, err := Load(envMap(nil), homeFunc(home))
		var cfgErr *InvalidConfigError
		if !errors.As(err, &cfgErr) || cfgErr.Reason != "read" {
			t.Fatalf("broken symlink err = %v, want read InvalidConfigError", err)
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

		_, err := Load(envMap(nil), homeFunc(home))
		var cfgErr *InvalidConfigError
		if !errors.As(err, &cfgErr) || cfgErr.Reason != "read" {
			t.Fatalf("unreadable file err = %v, want read InvalidConfigError", err)
		}
	})
}
