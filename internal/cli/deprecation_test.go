package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/bestony/sshc/internal/deprecation"
	"github.com/bestony/sshc/internal/schema"
	"github.com/bestony/sshc/internal/version"
)

func mustTestVer(t *testing.T, raw string) *version.SemVer {
	t.Helper()
	v, err := version.Parse(raw)
	if err != nil {
		t.Fatalf("Parse(%q): %v", raw, err)
	}
	return &v
}

func testLegacySpec(t *testing.T) deprecation.Spec {
	t.Helper()
	return deprecation.Spec{
		Flag:             "legacy-format",
		Replacement:      "--output",
		DeprecatedIn:     *mustTestVer(t, "1.2.0"),
		RemovedInMajor:   2,
		CompatUntilMajor: 2,
	}
}

func testLegacyBinding(t *testing.T, applied *[]string) deprecatedBinding {
	t.Helper()
	return deprecatedBinding{
		spec:      testLegacySpec(t),
		targetCmd: "version",
		isBool:    false,
		apply: func(opts *options, values []string) {
			if applied != nil {
				*applied = append(*applied, values...)
			}
			if len(values) > 0 && values[len(values)-1] == "json" {
				opts.output = "json"
			}
		},
	}
}

func writeConfigTOML(t *testing.T, home, content string) string {
	t.Helper()
	dir := filepath.Join(home, ".config", "sshc")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func runIsolated(args []string, home string, env map[string]string, ver *version.SemVer, bindings []deprecatedBinding, onAction func(string)) (string, string, int) {
	var out, diag bytes.Buffer
	code := runWithConfig(args, &out, &diag, runConfig{
		version:      ver,
		getenv:       func(k string) string { return env[k] },
		userHomeDir:  func() (string, error) { return home, nil },
		deprecations: bindings,
		onAction:     onAction,
	})
	return out.String(), diag.String(), code
}

func TestCLIConfigWarningsAndEnvFallback(t *testing.T) {
	cases := []struct {
		name    string
		content string
		env     map[string]string
		wantSub string
	}{
		{"toml_syntax", "deprecated = [bad\n", nil, "1"},
		{"compat_string_type", "compat = \"1\"\n", nil, "compat"},
		{"deprecated_bad_value", "deprecated = \"ignore\"\n", nil, "deprecated"},
		{"compat_bad_value", "compat = 2\n", nil, "compat"},
		{"env_bad_deprecated", "", map[string]string{"SSHC_DEPRECATED": "bad"}, "SSHC_DEPRECATED"},
		{"env_bad_compat", "", map[string]string{"SSHC_COMPAT": "2"}, "SSHC_COMPAT"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			if tc.content != "" {
				writeConfigTOML(t, home, tc.content)
			}
			for _, lang := range []string{"en", "zh-CN"} {
				env := map[string]string{"SSHC_LANG": lang}
				for k, v := range tc.env {
					env[k] = v
				}
				// Text mode: warns on stderr and executes normally with exit 0.
				out, diag, code := runIsolated([]string{"version"}, home, env, mustTestVer(t, "1.2.0"), nil, nil)
				if code != 0 || !strings.Contains(out, "sshc 1.2.0") || !strings.Contains(diag, tc.wantSub) || strings.Contains(diag, "\x1b") {
					t.Fatalf("text lang=%s: code=%d out=%q err=%q", lang, code, out, diag)
				}
				// Unified envelope JSON mode (version): warnings array carries structured config warning and stderr is empty.
				for _, jsonFlags := range [][]string{{"--json", "version"}, {"--json=TRUE", "version"}, {"--output", "json", "version"}} {
					out, diag, code = runIsolated(jsonFlags, home, env, mustTestVer(t, "1.2.0"), nil, nil)
					var envResp schema.Envelope[schema.VersionData]
					if code != 0 || diag != "" ||
						strings.Contains(out, "\x1b") || json.Unmarshal([]byte(out), &envResp) != nil ||
						envResp.Schema != "sshc/v1" || envResp.Command != "version" || !envResp.OK || envResp.Data == nil || envResp.Data.Version != "1.2.0" ||
						len(envResp.Warnings) != 1 || envResp.Warnings[0].Code == "" || !strings.Contains(envResp.Warnings[0].Message, tc.wantSub) {
						t.Fatalf("version json lang=%s flags=%v: code=%d out=%q err=%q", lang, jsonFlags, code, out, diag)
					}
				}
				// Unified envelope JSON mode (settings): warnings array carries warning and stderr is empty.
				out, diag, code = runIsolated([]string{"settings", "--json"}, home, env, mustTestVer(t, "1.2.0"), nil, nil)
				if code != 0 || diag != "" {
					t.Fatalf("settings json lang=%s: code=%d out=%q err=%q", lang, code, out, diag)
				}
				parsed := decodeSettingsJSON(t, out)
				if !parsed.OK || len(parsed.Warnings) != 1 || parsed.Warnings[0].Code == "" || !strings.Contains(parsed.Warnings[0].Message, tc.wantSub) {
					t.Fatalf("settings json lang=%s warnings=%v want %q", lang, parsed.Warnings, tc.wantSub)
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
		if err := os.Symlink(filepath.Join(dir, "missing.toml"), filepath.Join(dir, "config.toml")); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		out, diag, code := runIsolated([]string{"--json", "version"}, home, map[string]string{"SSHC_LANG": "en"}, mustTestVer(t, "1.2.0"), nil, nil)
		var envResp schema.Envelope[schema.VersionData]
		if code != 0 || diag != "" || json.Unmarshal([]byte(out), &envResp) != nil || envResp.Data == nil || envResp.Data.Version != "1.2.0" || envResp.Schema != "sshc/v1" || len(envResp.Warnings) != 1 {
			t.Fatalf("broken symlink CLI: code=%d out=%q err=%q", code, out, diag)
		}
	})

	t.Run("unreadable_file", func(t *testing.T) {
		if runtime.GOOS == "windows" || os.Geteuid() == 0 {
			t.Skip("chmod 0000 read denial is not portable on Windows or root")
		}
		home := t.TempDir()
		path := writeConfigTOML(t, home, "deprecated = \"warn\"\n")
		if err := os.Chmod(path, 0000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(path, 0600) })

		out, diag, code := runIsolated([]string{"--json", "version"}, home, map[string]string{"SSHC_LANG": "zh-CN"}, mustTestVer(t, "1.2.0"), nil, nil)
		var envResp schema.Envelope[schema.VersionData]
		if code != 0 || diag != "" || json.Unmarshal([]byte(out), &envResp) != nil || envResp.Data == nil || envResp.Data.Version != "1.2.0" || envResp.Schema != "sshc/v1" || len(envResp.Warnings) != 1 {
			t.Fatalf("unreadable file CLI: code=%d out=%q err=%q", code, out, diag)
		}
	})
}

func TestCLIConfigBOMCRLFAndAppDataIsolation(t *testing.T) {
	home := t.TempDir()
	// Put invalid TOML in Windows AppData and macOS Application Support to verify they are ignored.
	for _, decoy := range []string{
		filepath.Join(home, "AppData", "Roaming", "sshc"),
		filepath.Join(home, "Library", "Application Support", "sshc"),
	} {
		if err := os.MkdirAll(decoy, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(decoy, "config.toml"), []byte("broken = [toml\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}

	dir := filepath.Join(home, ".config", "sshc")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "config.toml")
	raw := []byte("\xef\xbb\xbfdeprecated = \"silent\"\r\ncompat = 1\r\nunknown_future = \"ok\"\r\n")
	if err := os.WriteFile(cfgPath, raw, 0400); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{
		"APPDATA":   filepath.Join(home, "AppData", "Roaming"),
		"SSHC_LANG": "en",
	}
	out, diag, code := runIsolated(
		[]string{"version", "--legacy-format", "json"},
		home, env, mustTestVer(t, "2.0.0"),
		[]deprecatedBinding{testLegacyBinding(t, nil)}, nil,
	)
	if code != 0 || diag != "" || !strings.Contains(out, "unknown_future") || !strings.Contains(out, `"version":"2.0.0"`) {
		t.Fatalf("BOM+CRLF+compat CLI: code=%d out=%q err=%q", code, out, diag)
	}
	after, err := os.ReadFile(cfgPath)
	if err != nil || !bytes.Equal(raw, after) {
		t.Fatalf("config.toml changed after CLI read: %v", err)
	}
}

func TestDeprecationWarnOnceInTextAndJSON(t *testing.T) {
	home := t.TempDir()
	for _, lang := range []string{"en", "zh-CN"} {
		// Repeat two distinct deprecated flags multiple times in one invocation with CLICOLOR_FORCE=1 and NO_COLOR=1.
		var applied []string
		secondSpec := deprecation.Spec{
			Flag:             "legacy-verbose",
			Replacement:      "--output text",
			DeprecatedIn:     *mustTestVer(t, "1.1.0"),
			RemovedInMajor:   2,
			CompatUntilMajor: 2,
		}
		secondBinding := deprecatedBinding{spec: secondSpec, targetCmd: "version", isBool: true}
		env := map[string]string{"SSHC_LANG": lang, "NO_COLOR": "1", "CLICOLOR_FORCE": "1"}
		out, diag, code := runIsolated(
			[]string{"version", "--legacy-format", "text", "--legacy-format", "text", "--legacy-verbose", "--legacy-verbose"},
			home, env, mustTestVer(t, "1.2.0"), []deprecatedBinding{testLegacyBinding(t, &applied), secondBinding}, nil,
		)
		if code != 0 || !strings.Contains(out, "sshc 1.2.0") {
			t.Fatalf("text lang=%s: code=%d out=%q err=%q", lang, code, out, diag)
		}
		warnLines := strings.Split(strings.TrimSpace(diag), "\n")
		if len(warnLines) != 2 || !strings.Contains(diag, "--legacy-format") || !strings.Contains(diag, "--legacy-verbose") || !strings.Contains(diag, "--output") || !strings.Contains(diag, "v2") || strings.Contains(diag, "\x1b") {
			t.Fatalf("text lang=%s: expected 2 deduplicated warnings without ANSI, got %q", lang, diag)
		}
		if len(applied) != 2 {
			t.Fatalf("expected legacy flag values applied, got %v", applied)
		}

		// JSON mode: warning still only on stderr; stdout is pure single JSON without warnings key.
		for _, jsonFlags := range [][]string{{"version", "--json", "--legacy-format", "json", "--legacy-format", "json"}, {"version", "--output", "json", "--legacy-format", "json"}} {
			out, diag, code := runIsolated(
				jsonFlags,
				home, env, mustTestVer(t, "1.2.0"), []deprecatedBinding{testLegacyBinding(t, nil)}, nil,
			)
			if code != 0 {
				t.Fatalf("json lang=%s args=%v: code=%d out=%q err=%q", lang, jsonFlags, code, out, diag)
			}
			warnLines := strings.Split(strings.TrimSpace(diag), "\n")
			if len(warnLines) != 1 || !strings.Contains(diag, "--legacy-format") || !strings.Contains(diag, "--output") || !strings.Contains(diag, "v2") {
				t.Fatalf("json lang=%s: expected 1 stderr warning, got %q", lang, diag)
			}
			var envResp schema.Envelope[schema.VersionData]
			if err := json.Unmarshal([]byte(out), &envResp); err != nil {
				t.Fatalf("json lang=%s: invalid stdout JSON %q: %v", lang, out, err)
			}
			if envResp.Schema != "sshc/v1" || envResp.Command != "version" || !envResp.OK || envResp.Data == nil || envResp.Data.Name != "sshc" || envResp.Data.Version != "1.2.0" || len(envResp.Warnings) != 0 {
				t.Fatalf("json lang=%s: unexpected payload %+v", lang, envResp)
			}
		}
	}
}

func TestDeprecationSilentViaConfigAndEnv(t *testing.T) {
	t.Run("via_config", func(t *testing.T) {
		home := t.TempDir()
		writeConfigTOML(t, home, "deprecated = \"silent\"\n")
		for _, args := range [][]string{
			{"version", "--legacy-format", "text"},
			{"version", "--json", "--legacy-format", "json"},
		} {
			out, diag, code := runIsolated(args, home, map[string]string{"SSHC_LANG": "en"}, mustTestVer(t, "1.2.0"), []deprecatedBinding{testLegacyBinding(t, nil)}, nil)
			if code != 0 || diag != "" || out == "" {
				t.Fatalf("%v: code=%d out=%q err=%q", args, code, out, diag)
			}
		}
	})

	t.Run("via_env_override", func(t *testing.T) {
		home := t.TempDir()
		writeConfigTOML(t, home, "deprecated = \"error\"\n")
		out, diag, code := runIsolated(
			[]string{"version", "--json", "--legacy-format", "json"},
			home,
			map[string]string{"SSHC_LANG": "en", "SSHC_DEPRECATED": "silent"},
			mustTestVer(t, "1.2.0"),
			[]deprecatedBinding{testLegacyBinding(t, nil)},
			nil,
		)
		if code != 0 || diag != "" || !strings.Contains(out, `"schema":"sshc/v1"`) {
			t.Fatalf("env silent override: code=%d out=%q err=%q", code, out, diag)
		}
	})
}

func TestDeprecationErrorAbortsBeforeAction(t *testing.T) {
	for _, source := range []string{"config", "env"} {
		t.Run(source, func(t *testing.T) {
			home := t.TempDir()
			baseEnv := map[string]string{}
			if source == "config" {
				writeConfigTOML(t, home, "deprecated = \"error\"\n")
			} else {
				baseEnv["SSHC_DEPRECATED"] = "error"
			}

			for _, lang := range []string{"en", "zh-CN"} {
				env := map[string]string{"SSHC_LANG": lang}
				for k, v := range baseEnv {
					env[k] = v
				}
				executed := false
				applied := []string(nil)

				// Text mode.
				out, diag, code := runIsolated(
					[]string{"version", "--legacy-format", "text"},
					home, env, mustTestVer(t, "1.2.0"),
					[]deprecatedBinding{testLegacyBinding(t, &applied)},
					func(string) { executed = true },
				)
				if code != 2 || executed || len(applied) != 0 || out != "" ||
					!strings.Contains(diag, "--legacy-format") || !strings.Contains(diag, "--output") {
					t.Fatalf("text lang=%s: code=%d executed=%v applied=%v out=%q err=%q", lang, code, executed, applied, out, diag)
				}

				// JSON mode.
				out, diag, code = runIsolated(
					[]string{"version", "--json", "--legacy-format", "json"},
					home, env, mustTestVer(t, "1.2.0"),
					[]deprecatedBinding{testLegacyBinding(t, &applied)},
					func(string) { executed = true },
				)
				var payload struct {
					Schema string `json:"schema"`
					Error  struct {
						Code    string `json:"code"`
						Message string `json:"message"`
					} `json:"error"`
				}
				if code != 2 || executed || len(applied) != 0 || diag != "" ||
					json.Unmarshal([]byte(out), &payload) != nil ||
					payload.Schema != "sshc/v1" || payload.Error.Code != "deprecated_option" ||
					!strings.Contains(payload.Error.Message, "--legacy-format") || !strings.Contains(payload.Error.Message, "--output") {
					t.Fatalf("json lang=%s: code=%d executed=%v out=%q err=%q", lang, code, executed, out, diag)
				}
			}
		})
	}
}

func TestMajorVersionRemovalAndCompatLayer(t *testing.T) {
	t.Run("v1_preconfigured_compat1_is_valid", func(t *testing.T) {
		home := t.TempDir()
		writeConfigTOML(t, home, "compat = 1\n")
		out, diag, code := runIsolated([]string{"version", "--json"}, home, map[string]string{"SSHC_LANG": "en"}, mustTestVer(t, "1.5.0"), []deprecatedBinding{testLegacyBinding(t, nil)}, nil)
		if code != 0 || diag != "" || !strings.Contains(out, `"version":"1.5.0"`) {
			t.Fatalf("v1 compat=1: code=%d out=%q err=%q", code, out, diag)
		}
	})

	t.Run("v2_default_removes_v1_deprecated_flag", func(t *testing.T) {
		home := t.TempDir()
		// Text mode.
		out, diag, code := runIsolated(
			[]string{"version", "--legacy-format", "text"},
			home, map[string]string{"SSHC_LANG": "en"}, mustTestVer(t, "2.0.0"),
			[]deprecatedBinding{testLegacyBinding(t, nil)}, nil,
		)
		if code != 2 || out != "" || !strings.Contains(diag, "--legacy-format") {
			t.Fatalf("v2 text: code=%d out=%q err=%q", code, out, diag)
		}
		// JSON mode.
		out, diag, code = runIsolated(
			[]string{"version", "--json", "--legacy-format", "json"},
			home, map[string]string{"SSHC_LANG": "en"}, mustTestVer(t, "2.0.0"),
			[]deprecatedBinding{testLegacyBinding(t, nil)}, nil,
		)
		var payload struct {
			Schema string `json:"schema"`
			Error  struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		if code != 2 || diag != "" || json.Unmarshal([]byte(out), &payload) != nil ||
			payload.Schema != "sshc/v1" || payload.Error.Code != "invalid_usage" {
			t.Fatalf("v2 json: code=%d out=%q err=%q", code, out, diag)
		}
	})

	t.Run("v2_compat1_restores_v1_flag_under_all_deprecated_policies", func(t *testing.T) {
		for _, source := range []string{"config", "env"} {
			for _, verStr := range []string{"2.0.0", "2.3.0"} {
				// warn
				home := t.TempDir()
				env := map[string]string{"SSHC_LANG": "zh-CN"}
				if source == "config" {
					writeConfigTOML(t, home, "compat = 1\n")
				} else {
					env["SSHC_COMPAT"] = "1"
				}
				out, diag, code := runIsolated(
					[]string{"version", "--legacy-format", "json", "--legacy-format", "json"},
					home, env, mustTestVer(t, verStr),
					[]deprecatedBinding{testLegacyBinding(t, nil)}, nil,
				)
				warnLines := strings.Split(strings.TrimSpace(diag), "\n")
				if code != 0 || len(warnLines) != 1 || !strings.Contains(diag, "compat=1") || !strings.Contains(diag, "--legacy-format") || !strings.Contains(out, `"schema":"sshc/v1"`) {
					t.Fatalf("source=%s ver=%s warn: code=%d out=%q err=%q", source, verStr, code, out, diag)
				}

				// silent
				envSilent := map[string]string{"SSHC_LANG": "en", "SSHC_DEPRECATED": "silent"}
				if source == "env" {
					envSilent["SSHC_COMPAT"] = "1"
				}
				out, diag, code = runIsolated(
					[]string{"version", "--legacy-format", "json"},
					home, envSilent, mustTestVer(t, verStr),
					[]deprecatedBinding{testLegacyBinding(t, nil)}, nil,
				)
				if code != 0 || diag != "" || !strings.Contains(out, `"version":"`+verStr+`"`) {
					t.Fatalf("source=%s ver=%s silent: code=%d out=%q err=%q", source, verStr, code, out, diag)
				}

				// error
				envErr := map[string]string{"SSHC_LANG": "en", "SSHC_DEPRECATED": "error"}
				if source == "env" {
					envErr["SSHC_COMPAT"] = "1"
				}
				executed := false
				out, diag, code = runIsolated(
					[]string{"version", "--json", "--legacy-format", "json"},
					home, envErr, mustTestVer(t, verStr),
					[]deprecatedBinding{testLegacyBinding(t, nil)},
					func(string) { executed = true },
				)
				var payload struct {
					Schema string `json:"schema"`
					Error  struct {
						Code    string `json:"code"`
						Message string `json:"message"`
					} `json:"error"`
				}
				if code != 2 || executed || diag != "" || json.Unmarshal([]byte(out), &payload) != nil ||
					payload.Schema != "sshc/v1" || payload.Error.Code != "deprecated_option" {
					t.Fatalf("source=%s ver=%s error: code=%d executed=%v out=%q err=%q", source, verStr, code, executed, out, diag)
				}
			}
		}
	})

	t.Run("v3_rejects_expired_v1_flag_even_with_compat1", func(t *testing.T) {
		home := t.TempDir()
		writeConfigTOML(t, home, "compat = 1\n")
		out, diag, code := runIsolated(
			[]string{"version", "--json", "--legacy-format", "json"},
			home, map[string]string{"SSHC_LANG": "en", "SSHC_COMPAT": "1"}, mustTestVer(t, "3.0.0"),
			[]deprecatedBinding{testLegacyBinding(t, nil)}, nil,
		)
		var payload struct {
			Schema string `json:"schema"`
			Error  struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		if code != 2 || diag != "" || json.Unmarshal([]byte(out), &payload) != nil ||
			payload.Schema != "sshc/v1" || payload.Error.Code != "invalid_usage" {
			t.Fatalf("v3 expired compat: code=%d out=%q err=%q", code, out, diag)
		}
	})
}

func TestDeprecatedFlagsHiddenFromHelp(t *testing.T) {
	home := t.TempDir()
	out, diag, code := runIsolated(
		[]string{"version", "--help", "--json"},
		home, map[string]string{"SSHC_LANG": "en"}, mustTestVer(t, "1.2.0"),
		[]deprecatedBinding{testLegacyBinding(t, nil)}, nil,
	)
	if code != 0 || diag != "" || strings.Contains(out, "legacy-format") {
		t.Fatalf("deprecated flag leaked into help JSON: code=%d out=%q err=%q", code, out, diag)
	}
}
