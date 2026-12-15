package settings

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func mapEnv(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestLoadMissingCreatesNoDirectory(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	cfg, err := Load(mapEnv(map[string]string{}), func() (string, error) { return home, nil })
	if err != nil {
		t.Fatalf("Load missing: %v", err)
	}
	if cfg.Color != ColorAuto {
		t.Fatalf("default Color = %q, want %q", cfg.Color, ColorAuto)
	}
	entries, err := os.ReadDir(home)
	if err != nil || len(entries) != 0 {
		t.Fatalf("home dir modified: entries=%v err=%v", entries, err)
	}

	// Sanitized environment without XDG_CONFIG_HOME or HOME/USERPROFILE must also succeed with defaults.
	sanitizedCfg, err := Load(mapEnv(map[string]string{}), func() (string, error) {
		return "", errors.New("$HOME is not defined")
	})
	if err != nil {
		t.Fatalf("Load in sanitized env: %v", err)
	}
	if sanitizedCfg.Color != ColorAuto {
		t.Fatalf("sanitized default Color = %q, want %q", sanitizedCfg.Color, ColorAuto)
	}
}

func TestLoadCrossPlatformPathBOMCRLFSymlinkReadOnly(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	// Plant decoy configs in Windows AppData and macOS Application Support paths;
	// sshc must ignore both and only read ~/.config/sshc/config.toml (or XDG_CONFIG_HOME).
	for _, decoy := range []string{
		filepath.Join(home, "AppData", "Roaming", "sshc", "config.toml"),
		filepath.Join(home, "Library", "Application Support", "sshc", "config.toml"),
	} {
		if err := os.MkdirAll(filepath.Dir(decoy), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(decoy, []byte("color = \"never\"\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}

	xdgDir := filepath.Join(home, "custom-xdg")
	cfgDir := filepath.Join(xdgDir, "sshc")
	if err := os.MkdirAll(cfgDir, 0700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(cfgDir, "target.toml")
	raw := []byte("\xef\xbb\xbf# comment\r\ncolor = \"always\"\r\ndeprecated = \"warn\"\r\ncompat = 1\r\n[future]\r\ntheme = \"solarized\"\r\n")
	if err := os.WriteFile(target, raw, 0400); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(cfgDir, "config.toml")
	isSymlink := false
	if err := os.Symlink(target, cfgPath); err == nil {
		isSymlink = true
	} else {
		// Windows without symlink privilege: copy read-only file directly.
		if err := os.WriteFile(cfgPath, raw, 0400); err != nil {
			t.Fatal(err)
		}
	}
	beforeInfo, err := os.Stat(cfgPath)
	if err != nil {
		t.Fatal(err)
	}

	env := mapEnv(map[string]string{
		"XDG_CONFIG_HOME": xdgDir,
		"APPDATA":         filepath.Join(home, "AppData", "Roaming"),
	})
	cfg, err := Load(env, func() (string, error) { return home, nil })
	if err != nil {
		t.Fatalf("Load BOM/CRLF/symlink: %v", err)
	}
	if cfg.Color != ColorAlways {
		t.Fatalf("Color = %q, want %q", cfg.Color, ColorAlways)
	}

	// Ensure strict read-only behavior: bytes, mode, and symlink target remain identical.
	afterInfo, err := os.Stat(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	gotBytes, err := os.ReadFile(target)
	if err != nil || !bytes.Equal(gotBytes, raw) || beforeInfo.Mode() != afterInfo.Mode() {
		t.Fatalf("config modified on read: modeBefore=%v modeAfter=%v err=%v", beforeInfo.Mode(), afterInfo.Mode(), err)
	}
	if isSymlink {
		gotLink, err := os.Readlink(cfgPath)
		if err != nil || gotLink != target {
			t.Fatalf("symlink target changed: %q %v", gotLink, err)
		}
	}

	// Without XDG_CONFIG_HOME, decoys in AppData / Application Support must still be ignored.
	defaultCfg, err := Load(mapEnv(map[string]string{
		"APPDATA": filepath.Join(home, "AppData", "Roaming"),
	}), func() (string, error) { return home, nil })
	if err != nil {
		t.Fatalf("Load ignoring decoys: %v", err)
	}
	if defaultCfg.Color != ColorAuto {
		t.Fatalf("decoy config leaked! Color = %q, want %q", defaultCfg.Color, ColorAuto)
	}
}

func TestLoadInvalidColorAndBrokenConfig(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name       string
		content    string
		wantReason string
		wantKey    string
	}{
		{name: "invalid_value", content: "color = \"red\"\n", wantReason: "value", wantKey: "color"},
		{name: "invalid_type_bool", content: "color = true\n", wantReason: "type", wantKey: "color"},
		{name: "invalid_type_int", content: "color = 1\n", wantReason: "type", wantKey: "color"},
		{name: "invalid_syntax", content: "color = [unterminated\n", wantReason: "syntax", wantKey: ""},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			path := filepath.Join(dir, "sshc", "config.toml")
			if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(tc.content), 0600); err != nil {
				t.Fatal(err)
			}
			_, err := Load(mapEnv(map[string]string{"XDG_CONFIG_HOME": dir}), func() (string, error) { return dir, nil })
			var cfgErr *InvalidConfigError
			if !errors.As(err, &cfgErr) {
				t.Fatalf("expected InvalidConfigError, got %T %v", err, err)
			}
			if cfgErr.Reason != tc.wantReason || cfgErr.Key != tc.wantKey {
				t.Fatalf("got reason=%q key=%q, want reason=%q key=%q", cfgErr.Reason, cfgErr.Key, tc.wantReason, tc.wantKey)
			}
		})
	}

	t.Run("broken_symlink", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		cfgDir := filepath.Join(dir, "sshc")
		if err := os.MkdirAll(cfgDir, 0700); err != nil {
			t.Fatal(err)
		}
		broken := filepath.Join(cfgDir, "config.toml")
		if err := os.Symlink(filepath.Join(cfgDir, "missing.toml"), broken); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		_, err := Load(mapEnv(map[string]string{"XDG_CONFIG_HOME": dir}), func() (string, error) { return dir, nil })
		var cfgErr *InvalidConfigError
		if !errors.As(err, &cfgErr) || cfgErr.Reason != "read" {
			t.Fatalf("expected InvalidConfigError(read), got %T %v", err, err)
		}
	})

	t.Run("unreadable_file", func(t *testing.T) {
		t.Parallel()
		if runtime.GOOS == "windows" || os.Geteuid() == 0 {
			t.Skip("chmod 0000 permission check requires non-root unix")
		}
		dir := t.TempDir()
		path := filepath.Join(dir, "sshc", "config.toml")
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("color = \"auto\"\n"), 0000); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(path, 0600)
		_, err := Load(mapEnv(map[string]string{"XDG_CONFIG_HOME": dir}), func() (string, error) { return dir, nil })
		var cfgErr *InvalidConfigError
		if !errors.As(err, &cfgErr) || cfgErr.Reason != "read" {
			t.Fatalf("expected InvalidConfigError(read), got %T %v", err, err)
		}
	})
}
