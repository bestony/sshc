package settings

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestResolveSSHConfigPath(t *testing.T) {
	home := t.TempDir()
	cfgDir := filepath.Join(t.TempDir(), "custom-cfg-dir")
	cwd := t.TempDir()
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(cwd); err != nil {
		t.Fatal(err)
	}
	cwd, err = os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	t.Run("tilde_expansion_forward_and_backslash", func(t *testing.T) {
		if got := ResolveSSHConfigPath("~", cfgDir, home); got != home {
			t.Fatalf("Resolve(~) = %q, want %q", got, home)
		}
		want := filepath.Join(home, "work", "ssh_config")
		if got := ResolveSSHConfigPath("~/work/ssh_config", cfgDir, home); got != want {
			t.Fatalf("Resolve(~/work/ssh_config) = %q, want %q", got, want)
		}
		if got := ResolveSSHConfigPath(`~\work\ssh_config`, cfgDir, home); got != want {
			t.Fatalf(`Resolve(~\work\ssh_config) = %q, want %q`, got, want)
		}
		// Tilde with empty homeDir preserves raw value without panicking.
		if got := ResolveSSHConfigPath("~/work/ssh_config", cfgDir, ""); got != "~/work/ssh_config" {
			t.Fatalf("Resolve with empty homeDir = %q, want raw", got)
		}
		// Windows home & drive/UNC paths resolve cleanly even on non-Windows test hosts.
		if got := ResolveSSHConfigPath(`~\work\ssh_config`, "", `C:\Users\Alice`); got != `C:\Users\Alice\work\ssh_config` {
			t.Fatalf("Resolve Windows tilde = %q", got)
		}
		if got := ResolveSSHConfigPath(`work/ssh_config`, `C:\Users\Alice\.config\sshc`, `C:\Users\Alice`); got != `C:\Users\Alice\.config\sshc\work\ssh_config` {
			t.Fatalf("Resolve Windows relative = %q", got)
		}
		if got := ResolveSSHConfigPath(`D:\team\ssh_config`, `C:\Users\Alice\.config\sshc`, `C:\Users\Alice`); got != `D:\team\ssh_config` {
			t.Fatalf("Resolve Windows absolute = %q", got)
		}
	})

	t.Run("relative_path_uses_config_toml_dir_vs_cwd", func(t *testing.T) {
		wantFromFile := filepath.Join(cfgDir, "work", "ssh_config")
		if got := ResolveSSHConfigPath("work/ssh_config", cfgDir, home); got != wantFromFile {
			t.Fatalf("config.toml relative = %q, want %q", got, wantFromFile)
		}
		wantParent := filepath.Join(filepath.Dir(cfgDir), "shared", "ssh_config")
		if got := ResolveSSHConfigPath("../shared/ssh_config", cfgDir, home); got != wantParent {
			t.Fatalf("config.toml ../ relative = %q, want %q", got, wantParent)
		}

		// Empty baseDir resolves relative to cwd (for --config and SSHC_CONFIG).
		wantFromCWD := filepath.Join(cwd, "work", "ssh_config")
		if got := ResolveSSHConfigPath("work/ssh_config", "", home); got != wantFromCWD {
			t.Fatalf("cwd relative = %q, want %q", got, wantFromCWD)
		}
	})

	t.Run("absolute_path_with_spaces_and_symlink_not_dereferenced", func(t *testing.T) {
		spaced := filepath.Join(home, "my work dir", "ssh config")
		if got := ResolveSSHConfigPath(spaced, cfgDir, home); got != spaced {
			t.Fatalf("spaced absolute = %q, want %q", got, spaced)
		}

		realTarget := filepath.Join(home, "real_ssh_config")
		if err := os.WriteFile(realTarget, []byte("Host demo\n  HostName 10.0.0.1\n"), 0600); err != nil {
			t.Fatal(err)
		}
		linkPath := filepath.Join(home, "link_ssh_config")
		if err := os.Symlink(realTarget, linkPath); err == nil {
			if got := ResolveSSHConfigPath(linkPath, cfgDir, home); got != linkPath {
				t.Fatalf("symlink path dereferenced: got %q, want %q", got, linkPath)
			}
		}
	})
}

func TestConfigSettingFourLayerPrecedenceAndInvalidFallback(t *testing.T) {
	home := t.TempDir()
	xdg := filepath.Join(t.TempDir(), "xdg")
	cfgDir := filepath.Join(xdg, "sshc")
	if err := os.MkdirAll(cfgDir, 0700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(cfgDir, "config.toml")
	cwd := t.TempDir()
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(cwd); err != nil {
		t.Fatal(err)
	}
	cwd, err = os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	baseEnv := map[string]string{"XDG_CONFIG_HOME": xdg}

	// 1. Default layer when config.toml does not exist.
	resDefault := Resolve(envMap(baseEnv), homeFunc(home), CLIOverrides{})
	cfgDefault := findItem(t, resDefault, "config")
	wantDefaultPath := filepath.Join(home, ".ssh", "config")
	if cfgDefault.Value != wantDefaultPath || cfgDefault.Default != DefaultSSHConfigDisplay ||
		cfgDefault.SourceType != SourceDefault || cfgDefault.Source != "default" {
		t.Fatalf("default config item = %+v, want path %q", cfgDefault, wantDefaultPath)
	}
	resolved := ResolveSSHConfig("", false, "", resDefault.Settings, home)
	if resolved.IsCustom() || resolved.Path != wantDefaultPath || resolved.SourceType != SourceDefault {
		t.Fatalf("ResolveSSHConfig default = %+v", resolved)
	}

	// 2. config.toml relative path resolves relative to config.toml's directory (not cwd).
	if err := os.WriteFile(cfgPath, []byte("config = \"./work/ssh_config\"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	resFile := Resolve(envMap(baseEnv), homeFunc(home), CLIOverrides{})
	wantFilePath := filepath.Join(cfgDir, "work", "ssh_config")
	if resFile.Settings.Config != wantFilePath || resFile.Settings.ConfigRaw != "./work/ssh_config" ||
		resFile.Settings.ConfigSource != SourceFile {
		t.Fatalf("file layer settings = %+v, want Config=%q", resFile.Settings, wantFilePath)
	}
	cfgFile := findItem(t, resFile, "config")
	if cfgFile.Value != wantFilePath || cfgFile.SourceType != SourceFile || cfgFile.Source != "config.toml" || cfgFile.Invalid {
		t.Fatalf("file config item = %+v", cfgFile)
	}
	resolvedFile := ResolveSSHConfig("", false, "", resFile.Settings, home)
	if !resolvedFile.IsCustom() || resolvedFile.Path != wantFilePath || resolvedFile.Source != "config.toml" || resolvedFile.SourceType != SourceFile {
		t.Fatalf("ResolveSSHConfig file = %+v", resolvedFile)
	}

	// 3. SSHC_CONFIG overrides config.toml and resolves relative to cwd.
	envWithCfg := map[string]string{"XDG_CONFIG_HOME": xdg, "SSHC_CONFIG": "env_rel/ssh_config"}
	resEnv := Resolve(envMap(envWithCfg), homeFunc(home), CLIOverrides{})
	wantEnvPath := filepath.Join(cwd, "env_rel", "ssh_config")
	cfgEnv := findItem(t, resEnv, "config")
	if cfgEnv.Value != wantEnvPath || cfgEnv.SourceType != SourceEnv || cfgEnv.Source != "SSHC_CONFIG" {
		t.Fatalf("env config item = %+v, want %q", cfgEnv, wantEnvPath)
	}
	resolvedEnv := ResolveSSHConfig("", false, "env_rel/ssh_config", resEnv.Settings, home)
	if !resolvedEnv.IsCustom() || resolvedEnv.Path != wantEnvPath || resolvedEnv.Source != "SSHC_CONFIG" || resolvedEnv.SourceType != SourceEnv {
		t.Fatalf("ResolveSSHConfig env = %+v", resolvedEnv)
	}

	// 4. --config overrides SSHC_CONFIG and config.toml, resolving relative to cwd.
	resFlag := Resolve(envMap(envWithCfg), homeFunc(home), CLIOverrides{Config: "flag_rel/ssh_config", ConfigSet: true})
	wantFlagPath := filepath.Join(cwd, "flag_rel", "ssh_config")
	cfgFlag := findItem(t, resFlag, "config")
	if cfgFlag.Value != wantFlagPath || cfgFlag.SourceType != SourceFlag || cfgFlag.Source != "--config" {
		t.Fatalf("flag config item = %+v, want %q", cfgFlag, wantFlagPath)
	}
	resolvedFlag := ResolveSSHConfig("flag_rel/ssh_config", true, "env_rel/ssh_config", resFlag.Settings, home)
	if !resolvedFlag.IsCustom() || resolvedFlag.Path != wantFlagPath || resolvedFlag.Source != "--config" || resolvedFlag.SourceType != SourceFlag {
		t.Fatalf("ResolveSSHConfig flag = %+v", resolvedFlag)
	}

	// 5. Missing home dir: XDG_CONFIG_HOME relative path still resolves cleanly; default falls back to display literal.
	noHome := func() (string, error) { return "", errors.New("no home") }
	resNoHome := Resolve(envMap(baseEnv), noHome, CLIOverrides{})
	if it := findItem(t, resNoHome, "config"); it.Value != wantFilePath || it.SourceType != SourceFile {
		t.Fatalf("no-home XDG relative config item = %+v, want %q", it, wantFilePath)
	}
	resNoHomeDefault := Resolve(envMap(nil), noHome, CLIOverrides{})
	if it := findItem(t, resNoHomeDefault, "config"); it.Value != DefaultSSHConfigDisplay || it.SourceType != SourceDefault {
		t.Fatalf("no-home default config item = %+v, want %q", it, DefaultSSHConfigDisplay)
	}
	resolvedNoHome := ResolveSSHConfig("", false, "", resNoHomeDefault.Settings, "")
	if resolvedNoHome.IsCustom() || resolvedNoHome.Path != "" || resolvedNoHome.SourceType != SourceDefault {
		t.Fatalf("ResolveSSHConfig no-home default = %+v", resolvedNoHome)
	}
}

func TestConfigSettingInvalidValuesWarnAndFallback(t *testing.T) {
	cases := []struct {
		name     string
		body     string
		wantCode WarningCode
	}{
		{"empty_string", "config = \"\"\n", WarnInvalidValue},
		{"whitespace_only", "config = \"   \"\n", WarnInvalidValue},
		{"newline_control", "config = \"~/a\\nb\"\n", WarnInvalidValue},
		{"nul_control", "config = \"~/a\\u0000b\"\n", WarnInvalidValue},
		{"integer_type", "config = 123\n", WarnInvalidType},
		{"bool_type", "config = true\n", WarnInvalidType},
		{"array_type", "config = [\"~/a\"]\n", WarnInvalidType},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			cfgDir := filepath.Join(home, ".config", "sshc")
			if err := os.MkdirAll(cfgDir, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(cfgDir, "config.toml"), []byte(tc.body), 0600); err != nil {
				t.Fatal(err)
			}

			res := Load(envMap(nil), homeFunc(home))
			if len(res.Warnings) != 1 || res.Warnings[0].Code != tc.wantCode || res.Warnings[0].Key != "config" {
				t.Fatalf("warnings = %+v, want single %s for config", res.Warnings, tc.wantCode)
			}
			if res.Settings.ConfigSource != SourceDefault || res.Settings.Config != "" {
				t.Fatalf("settings = %+v, want default fallback", res.Settings)
			}
			it := findItem(t, res, "config")
			wantDefault := filepath.Join(home, ".ssh", "config")
			if !it.Invalid || it.SourceType != SourceDefault || it.Value != wantDefault {
				t.Fatalf("config item = %+v, want Invalid=true default %q", it, wantDefault)
			}

			// Valid SSHC_CONFIG or --config still overrides the invalid config.toml entry while keeping the warning.
			envTarget := filepath.Join(home, "env_ssh")
			resEnv := Resolve(envMap(map[string]string{"SSHC_CONFIG": envTarget}), homeFunc(home), CLIOverrides{})
			itEnv := findItem(t, resEnv, "config")
			if !itEnv.Invalid || itEnv.SourceType != SourceEnv || itEnv.Source != "SSHC_CONFIG" || itEnv.Value != envTarget {
				t.Fatalf("config item with env override = %+v", itEnv)
			}
			flagTarget := filepath.Join(home, "flag_ssh")
			resFlag := Resolve(envMap(map[string]string{"SSHC_CONFIG": envTarget}), homeFunc(home), CLIOverrides{Config: flagTarget, ConfigSet: true})
			itFlag := findItem(t, resFlag, "config")
			if !itFlag.Invalid || itFlag.SourceType != SourceFlag || itFlag.Source != "--config" || itFlag.Value != flagTarget {
				t.Fatalf("config item with flag override = %+v", itFlag)
			}
		})
	}
}

func TestPlanSetUnsetConfigRawStorageLosslessAndOverrideDetection(t *testing.T) {
	home := t.TempDir()
	cfgDir := filepath.Join(home, ".config", "sshc")
	if err := os.MkdirAll(cfgDir, 0700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(cfgDir, "config.toml")
	initial := []byte("\xef\xbb\xbf# header comment\r\ncolor = \"auto\" # inline\r\n")
	if err := os.WriteFile(cfgPath, initial, 0600); err != nil {
		t.Fatal(err)
	}

	// Invalid values rejected with invalid_value before modifying disk.
	for _, bad := range []string{"", "   ", "\t", "~/a\nb", "~/a\x00b"} {
		_, err := PlanSet("config", bad, envMap(nil), homeFunc(home), CLIOverrides{})
		var se *Error
		if !errors.As(err, &se) || se.Code != "invalid_value" || se.Key != "config" {
			t.Fatalf("PlanSet(config, %q) err = %v, want invalid_value", bad, err)
		}
	}
	gotBefore, _ := os.ReadFile(cfgPath)
	if !bytes.Equal(gotBefore, initial) {
		t.Fatalf("invalid PlanSet modified disk")
	}

	// Non-existent target path is accepted and stored verbatim; dry-run has zero side effects.
	plan, err := PlanSet("config", "~/nonexistent/work_ssh", envMap(nil), homeFunc(home), CLIOverrides{})
	if err != nil {
		t.Fatalf("PlanSet err = %v", err)
	}
	if !plan.Changed || plan.Old != nil || plan.New != "~/nonexistent/work_ssh" || plan.Override != nil {
		t.Fatalf("plan = %+v", plan)
	}
	gotDry, _ := os.ReadFile(cfgPath)
	if !bytes.Equal(gotDry, initial) {
		t.Fatalf("PlanSet dry-run modified disk")
	}
	if _, err := plan.Commit(); err != nil {
		t.Fatalf("Commit err = %v", err)
	}
	wantAfter := []byte("\xef\xbb\xbf# header comment\r\ncolor = \"auto\" # inline\r\nconfig = \"~/nonexistent/work_ssh\"\r\n")
	gotAfter, err := os.ReadFile(cfgPath)
	if err != nil || !bytes.Equal(gotAfter, wantAfter) {
		t.Fatalf("after commit mismatch:\ngot:  %q\nwant: %q", string(gotAfter), string(wantAfter))
	}

	// Override detection for SSHC_CONFIG and --config on both set and unset.
	envTarget := filepath.Join(home, "env_override")
	pEnv, err := PlanSet("config", "./rel_ssh", envMap(map[string]string{"SSHC_CONFIG": envTarget}), homeFunc(home), CLIOverrides{})
	if err != nil {
		t.Fatal(err)
	}
	if pEnv.Override == nil || pEnv.Override.Source != "SSHC_CONFIG" || pEnv.Override.SourceType != SourceEnv || pEnv.Override.Value != envTarget {
		t.Fatalf("pEnv.Override = %+v, want SSHC_CONFIG=%q", pEnv.Override, envTarget)
	}

	flagTarget := filepath.Join(home, "flag_override")
	pFlag, err := PlanUnset("config", envMap(map[string]string{"SSHC_CONFIG": envTarget}), homeFunc(home), CLIOverrides{Config: flagTarget, ConfigSet: true})
	if err != nil {
		t.Fatal(err)
	}
	if pFlag.Override == nil || pFlag.Override.Source != "--config" || pFlag.Override.SourceType != SourceFlag || pFlag.Override.Value != flagTarget {
		t.Fatalf("pFlag.Override = %+v, want --config=%q", pFlag.Override, flagTarget)
	}
	if _, err := pFlag.Commit(); err != nil {
		t.Fatalf("Commit unset err = %v", err)
	}
	gotAfterUnset, _ := os.ReadFile(cfgPath)
	if !bytes.Equal(gotAfterUnset, initial) {
		t.Fatalf("after unset mismatch:\ngot:  %q\nwant: %q", string(gotAfterUnset), string(initial))
	}
}
