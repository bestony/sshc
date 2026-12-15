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
	res := Load(mapEnv(map[string]string{}), func() (string, error) { return home, nil })
	if len(res.Warnings) != 0 || res.ConfigExists {
		t.Fatalf("Load missing: warnings=%v exists=%v", res.Warnings, res.ConfigExists)
	}
	if res.Settings.Color != ColorAuto {
		t.Fatalf("default Color = %q, want %q", res.Settings.Color, ColorAuto)
	}
	entries, err := os.ReadDir(home)
	if err != nil || len(entries) != 0 {
		t.Fatalf("home dir modified: entries=%v err=%v", entries, err)
	}

	// Sanitized environment without XDG_CONFIG_HOME or HOME/USERPROFILE must also succeed with defaults.
	sanitized := Load(mapEnv(map[string]string{}), func() (string, error) {
		return "", errors.New("$HOME is not defined")
	})
	if len(sanitized.Warnings) != 0 || sanitized.ConfigPath != "" || sanitized.ConfigExists {
		t.Fatalf("Load in sanitized env: %+v", sanitized)
	}
	if sanitized.Settings.Color != ColorAuto {
		t.Fatalf("sanitized default Color = %q, want %q", sanitized.Settings.Color, ColorAuto)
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
	res := Load(env, func() (string, error) { return home, nil })
	if res.Settings.Color != ColorAlways {
		t.Fatalf("Color = %q, want %q", res.Settings.Color, ColorAlways)
	}
	if len(res.UnknownKeys) != 1 || res.UnknownKeys[0] != "future" || len(res.Warnings) != 1 || res.Warnings[0].Code != WarnUnknownKey {
		t.Fatalf("expected single unknown_key warning for future, got unknown=%v warnings=%+v", res.UnknownKeys, res.Warnings)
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
	defaultRes := Load(mapEnv(map[string]string{
		"APPDATA": filepath.Join(home, "AppData", "Roaming"),
	}), func() (string, error) { return home, nil })
	if len(defaultRes.Warnings) != 0 || defaultRes.Settings.Color != ColorAuto {
		t.Fatalf("decoy config leaked! res = %+v", defaultRes)
	}
}

func TestLoadInvalidColorAndBrokenConfigWarnAndFallback(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		content  string
		wantCode WarningCode
		wantKey  string
		wantLine int
	}{
		{name: "invalid_value", content: "color = \"red\"\n", wantCode: WarnInvalidValue, wantKey: "color"},
		{name: "invalid_type_bool", content: "color = true\n", wantCode: WarnInvalidType, wantKey: "color"},
		{name: "invalid_type_int", content: "color = 1\n", wantCode: WarnInvalidType, wantKey: "color"},
		{name: "invalid_syntax", content: "color = [unterminated\n", wantCode: WarnConfigSyntax, wantKey: "", wantLine: 1},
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
			res := Load(mapEnv(map[string]string{"XDG_CONFIG_HOME": dir}), func() (string, error) { return dir, nil })
			if res.Settings.Color != ColorAuto {
				t.Fatalf("Color = %q, want fallback auto", res.Settings.Color)
			}
			if len(res.Warnings) != 1 || res.Warnings[0].Code != tc.wantCode || res.Warnings[0].Key != tc.wantKey {
				t.Fatalf("warnings = %+v, want single code=%q key=%q", res.Warnings, tc.wantCode, tc.wantKey)
			}
			if tc.wantLine > 0 && res.Warnings[0].Line != tc.wantLine {
				t.Fatalf("line = %d, want %d", res.Warnings[0].Line, tc.wantLine)
			}
			if tc.wantKey == "color" && !res.Items[0].Invalid {
				t.Fatalf("expected color item marked Invalid")
			}

			// Valid NO_COLOR still overrides invalid config.toml color while preserving warning and Invalid flag.
			if tc.wantKey == "color" {
				overridden := Resolve(mapEnv(map[string]string{"XDG_CONFIG_HOME": dir, "NO_COLOR": "1"}), func() (string, error) { return dir, nil }, CLIOverrides{})
				if overridden.Items[0].Value != ColorNever || overridden.Items[0].Source != "NO_COLOR" || !overridden.Items[0].Invalid || len(overridden.Warnings) != 1 {
					t.Fatalf("NO_COLOR override on invalid file color = %+v", overridden)
				}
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
		res := Load(mapEnv(map[string]string{"XDG_CONFIG_HOME": dir}), func() (string, error) { return dir, nil })
		if res.Settings.Color != ColorAuto || len(res.Warnings) != 1 || res.Warnings[0].Code != WarnConfigRead {
			t.Fatalf("broken symlink res = %+v, want auto + config_read_error", res)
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
		res := Load(mapEnv(map[string]string{"XDG_CONFIG_HOME": dir}), func() (string, error) { return dir, nil })
		if res.Settings.Color != ColorAuto || len(res.Warnings) != 1 || res.Warnings[0].Code != WarnConfigRead {
			t.Fatalf("unreadable file res = %+v, want auto + config_read_error", res)
		}
	})
}
