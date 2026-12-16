package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/bestony/sshc/internal/schema"
	"github.com/bestony/sshc/internal/settings"
	"github.com/bestony/sshc/internal/terminal"
	"github.com/bestony/sshc/internal/ui"
)

type settingsEnvelopeTest struct {
	Schema  string `json:"schema"`
	Command string `json:"command"`
	OK      bool   `json:"ok"`
	Data    *struct {
		ConfigFile   *string `json:"config_file"`
		ConfigExists bool    `json:"config_exists"`
		Items        []struct {
			Key        string `json:"key"`
			Value      any    `json:"value"`
			Default    any    `json:"default"`
			Source     string `json:"source"`
			SourceType string `json:"source_type"`
			Invalid    bool   `json:"invalid"`
		} `json:"items"`
		UnknownKeys []string `json:"unknown_keys"`
	} `json:"data"`
	Error    *schema.ErrorDetail `json:"error"`
	Warnings []WarningItem       `json:"warnings"`
}

func runSettingsIsolated(args []string, home string, env map[string]string, opts ...func(*runConfig)) (string, string, int) {
	var out, diag bytes.Buffer
	rc := runConfig{
		getenv:      mapEnv(env),
		userHomeDir: func() (string, error) { return home, nil },
	}
	for _, fn := range opts {
		fn(&rc)
	}
	code := runWithConfig(args, &out, &diag, rc)
	return out.String(), diag.String(), code
}

func decodeSettingsJSON(t *testing.T, raw string) settingsEnvelopeTest {
	t.Helper()
	if strings.Contains(raw, "\x1b") {
		t.Fatalf("JSON output contains ANSI escape sequences: %q", raw)
	}
	var env settingsEnvelopeTest
	if err := json.Unmarshal([]byte(raw), &env); err != nil {
		t.Fatalf("invalid JSON %q: %v", raw, err)
	}
	if env.Schema != "sshc/v1" || env.Command != "settings" {
		t.Fatalf("unexpected envelope header: schema=%q command=%q", env.Schema, env.Command)
	}
	return env
}

func TestSettingsLayeredPrecedenceTextAndJSON(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	cfgPath := writeConfigTOML(t, home, "color = \"never\"\ndeprecated = \"error\"\ncompat = 1\nsecret_store = \"file\"\nbackup = 5\nssh = \"/opt/custom/ssh\"\nconfirm_rm = false\nverify_write = false\nallow_exec = true\nlang = \"zh-CN\"\nupdate_check = true\nconfig = \"~/work/ssh_config\"\n")
	wantWorkCfg := filepath.Join(home, "work", "ssh_config")

	type expectItem struct {
		key        string
		val        any
		source     string
		sourceType string
		textSrcEN  string
	}
	fileMid := []expectItem{
		{"backup", float64(5), "config.toml", "file", "(config.toml)"},
		{"ssh", "/opt/custom/ssh", "config.toml", "file", "(config.toml)"},
		{"confirm_rm", false, "config.toml", "file", "(config.toml)"},
		{"verify_write", false, "config.toml", "file", "(config.toml)"},
		{"allow_exec", true, "config.toml", "file", "(config.toml)"},
	}
	fileUpdateCheck := expectItem{"update_check", true, "config.toml", "file", "(config.toml)"}
	fileWorkCfg := expectItem{"config", wantWorkCfg, "config.toml", "file", "(config.toml)"}
	withTail := func(langItem expectItem, head ...expectItem) []expectItem {
		out := append([]expectItem(nil), head...)
		out = append(out, fileMid...)
		out = append(out, langItem)
		defaultText := "(default)"
		if langItem.val == "zh-CN" {
			defaultText = "(默认值)"
		}
		out = append(out, expectItem{"output", "text", "default", "default", defaultText}, fileUpdateCheck, fileWorkCfg)
		return out
	}
	envENLang := expectItem{"lang", "en", "SSHC_LANG", "env", "(SSHC_LANG)"}
	fileZHLang := expectItem{"lang", "zh-CN", "config.toml", "file", "(config.toml)"}
	cases := []struct {
		name  string
		args  []string
		env   map[string]string
		items []expectItem
	}{
		{
			name: "file_layer_beats_system_locale",
			args: []string{"settings"},
			env:  map[string]string{"LC_ALL": "en_US.UTF-8", "LANG": "en_US.UTF-8"},
			items: withTail(
				fileZHLang,
				expectItem{"color", "never", "config.toml", "file", "(config.toml)"},
				expectItem{"deprecated", "error", "config.toml", "file", "(config.toml)"},
				expectItem{"compat", float64(1), "config.toml", "file", "(config.toml)"},
				expectItem{"secret_store", "file", "config.toml", "file", "(config.toml)"},
			),
		},
		{
			name: "env_force_color_and_deprecated_compat",
			args: []string{"settings"},
			env: map[string]string{
				"SSHC_LANG":         "en",
				"CLICOLOR_FORCE":    "0",
				"FORCE_COLOR":       "1",
				"SSHC_DEPRECATED":   "silent",
				"SSHC_COMPAT":       "0",
				"SSHC_SECRET_STORE": "pass",
			},
			items: withTail(
				envENLang,
				expectItem{"color", "always", "FORCE_COLOR", "env", "(FORCE_COLOR)"},
				expectItem{"deprecated", "silent", "SSHC_DEPRECATED", "env", "(SSHC_DEPRECATED)"},
				expectItem{"compat", float64(0), "SSHC_COMPAT", "env", "(SSHC_COMPAT)"},
				expectItem{"secret_store", "pass", "SSHC_SECRET_STORE", "env", "(SSHC_SECRET_STORE)"},
			),
		},
		{
			name: "env_clicolor_force_beats_force_color",
			args: []string{"settings"},
			env: map[string]string{
				"SSHC_LANG":      "en",
				"CLICOLOR_FORCE": "1",
				"FORCE_COLOR":    "1",
			},
			items: withTail(
				envENLang,
				expectItem{"color", "always", "CLICOLOR_FORCE", "env", "(CLICOLOR_FORCE)"},
				expectItem{"deprecated", "error", "config.toml", "file", "(config.toml)"},
				expectItem{"compat", float64(1), "config.toml", "file", "(config.toml)"},
				expectItem{"secret_store", "file", "config.toml", "file", "(config.toml)"},
			),
		},
		{
			name: "env_no_color_beats_clicolor_force",
			args: []string{"settings"},
			env: map[string]string{
				"SSHC_LANG":      "en",
				"NO_COLOR":       "1",
				"CLICOLOR_FORCE": "1",
			},
			items: withTail(
				envENLang,
				expectItem{"color", "never", "NO_COLOR", "env", "(NO_COLOR)"},
				expectItem{"deprecated", "error", "config.toml", "file", "(config.toml)"},
				expectItem{"compat", float64(1), "config.toml", "file", "(config.toml)"},
				expectItem{"secret_store", "file", "config.toml", "file", "(config.toml)"},
			),
		},
		{
			name: "cli_color_always_beats_no_color_and_file",
			args: []string{"settings", "--color=always"},
			env: map[string]string{
				"SSHC_LANG": "en",
				"NO_COLOR":  "1",
			},
			items: withTail(
				envENLang,
				expectItem{"color", "always", "--color", "flag", "(--color)"},
				expectItem{"deprecated", "error", "config.toml", "file", "(config.toml)"},
				expectItem{"compat", float64(1), "config.toml", "file", "(config.toml)"},
				expectItem{"secret_store", "file", "config.toml", "file", "(config.toml)"},
			),
		},
		{
			name: "cli_color_never_beats_clicolor_force",
			args: []string{"settings", "--color=never"},
			env: map[string]string{
				"SSHC_LANG":      "en",
				"CLICOLOR_FORCE": "1",
			},
			items: withTail(
				envENLang,
				expectItem{"color", "never", "--color", "flag", "(--color)"},
				expectItem{"deprecated", "error", "config.toml", "file", "(config.toml)"},
				expectItem{"compat", float64(1), "config.toml", "file", "(config.toml)"},
				expectItem{"secret_store", "file", "config.toml", "file", "(config.toml)"},
			),
		},
		{
			name: "cli_color_auto_overrides_file_when_no_env",
			args: []string{"settings", "--color=auto"},
			env:  map[string]string{"SSHC_LANG": "en"},
			items: withTail(
				envENLang,
				expectItem{"color", "auto", "--color", "flag", "(--color)"},
				expectItem{"deprecated", "error", "config.toml", "file", "(config.toml)"},
				expectItem{"compat", float64(1), "config.toml", "file", "(config.toml)"},
				expectItem{"secret_store", "file", "config.toml", "file", "(config.toml)"},
			),
		},
		{
			name: "no_color_beats_cli_color_auto",
			args: []string{"settings", "--color=auto"},
			env: map[string]string{
				"SSHC_LANG": "en",
				"NO_COLOR":  "1",
			},
			items: withTail(
				envENLang,
				expectItem{"color", "never", "NO_COLOR", "env", "(NO_COLOR)"},
				expectItem{"deprecated", "error", "config.toml", "file", "(config.toml)"},
				expectItem{"compat", float64(1), "config.toml", "file", "(config.toml)"},
				expectItem{"secret_store", "file", "config.toml", "file", "(config.toml)"},
			),
		},
		{
			name: "cli_lang_beats_sshc_lang_and_file",
			args: []string{"settings", "--lang", "en"},
			env: map[string]string{
				"SSHC_LANG": "zh-CN",
			},
			items: withTail(
				expectItem{"lang", "en", "--lang", "flag", "(--lang)"},
				expectItem{"color", "never", "config.toml", "file", "(config.toml)"},
				expectItem{"deprecated", "error", "config.toml", "file", "(config.toml)"},
				expectItem{"compat", float64(1), "config.toml", "file", "(config.toml)"},
				expectItem{"secret_store", "file", "config.toml", "file", "(config.toml)"},
			),
		},
		{
			name: "env_sshc_lang_auto_overrides_file",
			args: []string{"settings"},
			env: map[string]string{
				"SSHC_LANG": "auto",
				"LANG":      "en_US.UTF-8",
			},
			items: withTail(
				expectItem{"lang", "auto", "SSHC_LANG", "env", "(SSHC_LANG)"},
				expectItem{"color", "never", "config.toml", "file", "(config.toml)"},
				expectItem{"deprecated", "error", "config.toml", "file", "(config.toml)"},
				expectItem{"compat", float64(1), "config.toml", "file", "(config.toml)"},
				expectItem{"secret_store", "file", "config.toml", "file", "(config.toml)"},
			),
		},
		{
			name: "sshc_no_update_check_env_overrides_file",
			args: []string{"settings"},
			env: map[string]string{
				"SSHC_LANG":            "en",
				"SSHC_NO_UPDATE_CHECK": "1",
			},
			items: []expectItem{
				{"color", "never", "config.toml", "file", "(config.toml)"},
				{"deprecated", "error", "config.toml", "file", "(config.toml)"},
				{"compat", float64(1), "config.toml", "file", "(config.toml)"},
				{"secret_store", "file", "config.toml", "file", "(config.toml)"},
				{"backup", float64(5), "config.toml", "file", "(config.toml)"},
				{"ssh", "/opt/custom/ssh", "config.toml", "file", "(config.toml)"},
				{"confirm_rm", false, "config.toml", "file", "(config.toml)"},
				{"verify_write", false, "config.toml", "file", "(config.toml)"},
				{"allow_exec", true, "config.toml", "file", "(config.toml)"},
				envENLang,
				{"output", "text", "default", "default", "(default)"},
				{"update_check", false, "SSHC_NO_UPDATE_CHECK", "env", "(SSHC_NO_UPDATE_CHECK)"},
				fileWorkCfg,
			},
		},
		{
			name: "env_sshc_config_overrides_file",
			args: []string{"settings"},
			env: map[string]string{
				"SSHC_LANG":   "en",
				"SSHC_CONFIG": filepath.Join(home, "env_ssh"),
			},
			items: []expectItem{
				{"color", "never", "config.toml", "file", "(config.toml)"},
				{"deprecated", "error", "config.toml", "file", "(config.toml)"},
				{"compat", float64(1), "config.toml", "file", "(config.toml)"},
				{"secret_store", "file", "config.toml", "file", "(config.toml)"},
				{"backup", float64(5), "config.toml", "file", "(config.toml)"},
				{"ssh", "/opt/custom/ssh", "config.toml", "file", "(config.toml)"},
				{"confirm_rm", false, "config.toml", "file", "(config.toml)"},
				{"verify_write", false, "config.toml", "file", "(config.toml)"},
				{"allow_exec", true, "config.toml", "file", "(config.toml)"},
				{"lang", "en", "SSHC_LANG", "env", "(SSHC_LANG)"},
				{"output", "text", "default", "default", "(default)"},
				fileUpdateCheck,
				{"config", filepath.Join(home, "env_ssh"), "SSHC_CONFIG", "env", "(SSHC_CONFIG)"},
			},
		},
		{
			name: "cli_config_overrides_env_and_file",
			args: []string{"settings", "--config", filepath.Join(home, "flag_ssh")},
			env: map[string]string{
				"SSHC_LANG":   "en",
				"SSHC_CONFIG": filepath.Join(home, "env_ssh"),
			},
			items: []expectItem{
				{"color", "never", "config.toml", "file", "(config.toml)"},
				{"deprecated", "error", "config.toml", "file", "(config.toml)"},
				{"compat", float64(1), "config.toml", "file", "(config.toml)"},
				{"secret_store", "file", "config.toml", "file", "(config.toml)"},
				{"backup", float64(5), "config.toml", "file", "(config.toml)"},
				{"ssh", "/opt/custom/ssh", "config.toml", "file", "(config.toml)"},
				{"confirm_rm", false, "config.toml", "file", "(config.toml)"},
				{"verify_write", false, "config.toml", "file", "(config.toml)"},
				{"allow_exec", true, "config.toml", "file", "(config.toml)"},
				{"lang", "en", "SSHC_LANG", "env", "(SSHC_LANG)"},
				{"output", "text", "default", "default", "(default)"},
				fileUpdateCheck,
				{"config", filepath.Join(home, "flag_ssh"), "--config", "flag", "(--config)"},
			},
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			// Text mode.
			out, diag, code := runSettingsIsolated(tc.args, home, tc.env)
			if code != 0 || diag != "" {
				t.Fatalf("text: code=%d out=%q diag=%q", code, out, diag)
			}
			plain := ui.StripANSI(out)
			lines := strings.Split(strings.TrimSpace(plain), "\n")
			if len(lines) != 13 {
				t.Fatalf("expected 13 lines, got %d:\n%s", len(lines), plain)
			}
			for i, want := range tc.items {
				if !strings.HasPrefix(lines[i], want.key+" ") || !strings.Contains(lines[i], want.textSrcEN) {
					t.Fatalf("line[%d] = %q, want key=%q source=%q", i, lines[i], want.key, want.textSrcEN)
				}
			}
			// Text mode displays config abbreviated under ~/ while JSON uses expanded absolute path.
			if tc.name == "file_layer_beats_system_locale" && !strings.Contains(lines[12], "~/work/ssh_config") {
				t.Fatalf("expected ~/work/ssh_config in text config row, got %q", lines[12])
			}

			// Equivalent --json and --output json modes (identical except output's winning flag source).
			outJSON, diagJSON, codeJSON := runSettingsIsolated(append(append([]string(nil), tc.args...), "--json"), home, tc.env)
			outOutputJSON, diagOutputJSON, codeOutputJSON := runSettingsIsolated(append(append([]string(nil), tc.args...), "--output", "json"), home, tc.env)
			if codeJSON != 0 || diagJSON != "" || codeOutputJSON != 0 || diagOutputJSON != "" {
				t.Fatalf("json failed: json=(%d,%q,%q) output=(%d,%q,%q)", codeJSON, outJSON, diagJSON, codeOutputJSON, outOutputJSON, diagOutputJSON)
			}
			for _, jVariant := range []struct {
				raw        string
				wantOutSrc string
			}{
				{outJSON, "--json"},
				{outOutputJSON, "--output"},
			} {
				env := decodeSettingsJSON(t, jVariant.raw)
				if !env.OK || env.Error != nil || len(env.Warnings) != 0 || env.Data == nil {
					t.Fatalf("unexpected envelope (%s): %+v", jVariant.wantOutSrc, env)
				}
				if env.Data.ConfigFile == nil || *env.Data.ConfigFile != cfgPath || !env.Data.ConfigExists {
					t.Fatalf("config metadata (%s) = (%v, %v), want (%q, true)", jVariant.wantOutSrc, env.Data.ConfigFile, env.Data.ConfigExists, cfgPath)
				}
				if len(env.Data.UnknownKeys) != 0 || len(env.Data.Items) != 13 {
					t.Fatalf("unexpected data (%s) items=%+v unknown=%v", jVariant.wantOutSrc, env.Data.Items, env.Data.UnknownKeys)
				}
				for i, want := range tc.items {
					got := env.Data.Items[i]
					if want.key == "output" {
						if got.Key != "output" || got.Value != "json" || got.Default != "text" || got.Source != jVariant.wantOutSrc || got.SourceType != "flag" || got.Invalid {
							t.Fatalf("item[output] (%s) = %+v, want json/%s/flag", jVariant.wantOutSrc, got, jVariant.wantOutSrc)
						}
						continue
					}
					if got.Key != want.key || got.Value != want.val || got.Source != want.source || got.SourceType != want.sourceType || got.Invalid {
						t.Fatalf("item[%d] (%s) = %+v, want %+v", i, jVariant.wantOutSrc, got, want)
					}
					if got.Key == "config" && got.Default != "~/.ssh/config" {
						t.Fatalf("config item default = %v, want ~/.ssh/config", got.Default)
					}
				}
			}
		})
	}
}

func TestSettingsActiveKeysOnlyAndUsageErrors(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	out, diag, code := runSettingsIsolated([]string{"settings", "--json"}, home, map[string]string{"SSHC_LANG": "en"})
	if code != 0 || diag != "" {
		t.Fatalf("settings --json: code=%d out=%q diag=%q", code, out, diag)
	}
	env := decodeSettingsJSON(t, out)
	var keys []string
	for _, it := range env.Data.Items {
		keys = append(keys, it.Key)
	}
	if !reflect.DeepEqual(keys, []string{"color", "deprecated", "compat", "secret_store", "backup", "ssh", "confirm_rm", "verify_write", "allow_exec", "lang", "output", "update_check", "config"}) {
		t.Fatalf("active keys = %v, want [color deprecated compat secret_store backup ssh confirm_rm verify_write allow_exec lang output update_check config]", keys)
	}
	for _, excluded := range []string{`"unwired_future_key"`, `"config_path_unwired"`} {
		if strings.Contains(out, `"key":`+excluded) {
			t.Fatalf("unimplemented key %s leaked into output: %s", excluded, out)
		}
	}

	// Extra args, unimplemented subcommands, and unknown flags fail with exit 2 and never write files.
	badInvocations := [][]string{
		{"settings", "extra"},
		{"settings", "reset"},
		{"settings", "--bogus-flag"},
	}
	for _, lang := range []string{"en", "zh-CN"} {
		for _, args := range badInvocations {
			// Text mode.
			out, diag, code := runSettingsIsolated(args, home, map[string]string{"SSHC_LANG": lang})
			if code != 2 || out != "" || diag == "" {
				t.Fatalf("text lang=%s args=%v: code=%d out=%q diag=%q", lang, args, code, out, diag)
			}
			// JSON mode.
			jsonArgs := append(append([]string(nil), args...), "--json")
			out, diag, code = runSettingsIsolated(jsonArgs, home, map[string]string{"SSHC_LANG": lang, "CLICOLOR_FORCE": "1"})
			if code != 2 || diag != "" {
				t.Fatalf("json lang=%s args=%v: code=%d out=%q diag=%q", lang, args, code, out, diag)
			}
			errEnv := decodeSettingsJSON(t, out)
			if errEnv.OK || errEnv.Data != nil || errEnv.Error == nil || errEnv.Error.Code != "invalid_usage" || errEnv.Error.Message == "" || errEnv.Warnings == nil || len(errEnv.Warnings) != 0 {
				t.Fatalf("unexpected error envelope: %+v raw=%q", errEnv, out)
			}
		}
	}
	entries, err := os.ReadDir(home)
	if err != nil || len(entries) != 0 {
		t.Fatalf("usage errors created files in home: entries=%v err=%v", entries, err)
	}
}

func TestSettingsInvalidItemsAndUnknownKeysMarked(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	writeConfigTOML(t, home, "color = \"red\"\ndeprecated = \"silent\"\ncompat = \"1\"\nverify_write = \"false\"\nallow_exec = 1\noutput = \"xml\"\nupdate_check = \"false\"\nconfig = \"\"\nunknown_key = true\n[future]\nflag = 1\n")

	for _, lang := range []string{"en", "zh-CN"} {
		// Text mode: lists all 10 active items + sorted unknown keys, marks problems with !, emits warnings on stderr, exit 0.
		out, diag, code := runSettingsIsolated([]string{"settings"}, home, map[string]string{"SSHC_LANG": lang})
		if code != 0 {
			t.Fatalf("text lang=%s: code=%d out=%q diag=%q", lang, code, out, diag)
		}
		if strings.Contains(out, "\x1b") || strings.Contains(diag, "\x1b") {
			t.Fatalf("non-TTY output must not contain ANSI: out=%q diag=%q", out, diag)
		}
		lines := strings.Split(strings.TrimSpace(out), "\n")
		if len(lines) != 15 {
			t.Fatalf("lang=%s expected 15 rows (13 active + 2 unknown), got %d:\n%s", lang, len(lines), out)
		}
		defaultMarker := "(default)"
		if lang == "zh-CN" {
			defaultMarker = "(默认值)"
		}
		if !strings.HasPrefix(lines[0], "color ") || !strings.Contains(lines[0], "auto") || !strings.Contains(lines[0], defaultMarker) || !strings.Contains(lines[0], ui.SymbolWarning) {
			t.Fatalf("lang=%s color row = %q", lang, lines[0])
		}
		if !strings.HasPrefix(lines[1], "deprecated ") || !strings.Contains(lines[1], "silent") || !strings.Contains(lines[1], "(config.toml)") || strings.Contains(lines[1], ui.SymbolWarning) {
			t.Fatalf("lang=%s deprecated row = %q", lang, lines[1])
		}
		if !strings.HasPrefix(lines[2], "compat ") || !strings.Contains(lines[2], "0") || !strings.Contains(lines[2], defaultMarker) || !strings.Contains(lines[2], ui.SymbolWarning) {
			t.Fatalf("lang=%s compat row = %q", lang, lines[2])
		}
		if !strings.HasPrefix(lines[3], "secret_store ") || !strings.Contains(lines[3], "auto") || !strings.Contains(lines[3], defaultMarker) || strings.Contains(lines[3], ui.SymbolWarning) {
			t.Fatalf("lang=%s secret_store row = %q", lang, lines[3])
		}
		if !strings.HasPrefix(lines[4], "backup ") || !strings.Contains(lines[4], "10") || !strings.Contains(lines[4], defaultMarker) || strings.Contains(lines[4], ui.SymbolWarning) {
			t.Fatalf("lang=%s backup row = %q", lang, lines[4])
		}
		if !strings.HasPrefix(lines[5], "ssh ") || !strings.Contains(lines[5], defaultMarker) || strings.Contains(lines[5], ui.SymbolWarning) {
			t.Fatalf("lang=%s ssh row = %q", lang, lines[5])
		}
		if !strings.HasPrefix(lines[6], "confirm_rm ") || !strings.Contains(lines[6], "true") || !strings.Contains(lines[6], defaultMarker) || strings.Contains(lines[6], ui.SymbolWarning) {
			t.Fatalf("lang=%s confirm_rm row = %q", lang, lines[6])
		}
		if !strings.HasPrefix(lines[7], "verify_write ") || !strings.Contains(lines[7], "true") || !strings.Contains(lines[7], defaultMarker) || !strings.Contains(lines[7], ui.SymbolWarning) {
			t.Fatalf("lang=%s verify_write row = %q", lang, lines[7])
		}
		if !strings.HasPrefix(lines[8], "allow_exec ") || !strings.Contains(lines[8], "false") || !strings.Contains(lines[8], defaultMarker) || !strings.Contains(lines[8], ui.SymbolWarning) {
			t.Fatalf("lang=%s allow_exec row = %q", lang, lines[8])
		}
		if !strings.HasPrefix(lines[9], "lang ") || !strings.Contains(lines[9], lang) || !strings.Contains(lines[9], "(SSHC_LANG)") || strings.Contains(lines[9], ui.SymbolWarning) {
			t.Fatalf("lang=%s lang row = %q", lang, lines[9])
		}
		if !strings.HasPrefix(lines[10], "output ") || !strings.Contains(lines[10], "text") || !strings.Contains(lines[10], defaultMarker) || !strings.Contains(lines[10], ui.SymbolWarning) {
			t.Fatalf("lang=%s output row = %q", lang, lines[10])
		}
		if !strings.HasPrefix(lines[11], "update_check ") || !strings.Contains(lines[11], "true") || !strings.Contains(lines[11], defaultMarker) || !strings.Contains(lines[11], ui.SymbolWarning) {
			t.Fatalf("lang=%s update_check row = %q", lang, lines[11])
		}
		if !strings.HasPrefix(lines[12], "config ") || !strings.Contains(lines[12], "~/.ssh/config") || !strings.Contains(lines[12], defaultMarker) || !strings.Contains(lines[12], ui.SymbolWarning) {
			t.Fatalf("lang=%s config row = %q", lang, lines[12])
		}
		if !strings.HasPrefix(lines[13], "future ") || !strings.Contains(lines[13], "(config.toml)") || !strings.Contains(lines[13], ui.SymbolWarning) {
			t.Fatalf("lang=%s unknown row[0] = %q", lang, lines[13])
		}
		if !strings.HasPrefix(lines[14], "unknown_key ") || !strings.Contains(lines[14], "(config.toml)") || !strings.Contains(lines[14], ui.SymbolWarning) {
			t.Fatalf("lang=%s unknown row[1] = %q", lang, lines[14])
		}
		warnLines := strings.Split(strings.TrimSpace(diag), "\n")
		if len(warnLines) != 9 {
			t.Fatalf("lang=%s expected 9 stderr warning lines, got %d:\n%s", lang, len(warnLines), diag)
		}

		// JSON mode: warnings in top-level array, empty stderr, exit 0, colorless even with --color=always + CLICOLOR_FORCE=1.
		outJSON, diagJSON, codeJSON := runSettingsIsolated([]string{"settings", "--json", "--color=always"}, home, map[string]string{
			"SSHC_LANG":      lang,
			"CLICOLOR_FORCE": "1",
		})
		if codeJSON != 0 || diagJSON != "" {
			t.Fatalf("json lang=%s: code=%d out=%q diag=%q", lang, codeJSON, outJSON, diagJSON)
		}
		env := decodeSettingsJSON(t, outJSON)
		if !env.OK || len(env.Warnings) != 9 || !reflect.DeepEqual(env.Data.UnknownKeys, []string{"future", "unknown_key"}) {
			t.Fatalf("json lang=%s unexpected envelope: %+v", lang, env)
		}
		// --color=always wins as effective value, while Invalid remains true for invalid file entry.
		if env.Data.Items[0].Value != "always" || env.Data.Items[0].Source != "--color" || env.Data.Items[0].SourceType != "flag" || !env.Data.Items[0].Invalid {
			t.Fatalf("json lang=%s color item = %+v", lang, env.Data.Items[0])
		}
		if env.Data.Items[1].Value != "silent" || env.Data.Items[1].Invalid {
			t.Fatalf("json lang=%s deprecated item = %+v", lang, env.Data.Items[1])
		}
		if env.Data.Items[2].Value != float64(0) || env.Data.Items[2].SourceType != "default" || !env.Data.Items[2].Invalid {
			t.Fatalf("json lang=%s compat item = %+v", lang, env.Data.Items[2])
		}
		if env.Data.Items[3].Value != "auto" || env.Data.Items[3].SourceType != "default" || env.Data.Items[3].Invalid {
			t.Fatalf("json lang=%s secret_store item = %+v", lang, env.Data.Items[3])
		}
		if env.Data.Items[4].Value != float64(10) || env.Data.Items[4].SourceType != "default" || env.Data.Items[4].Invalid {
			t.Fatalf("json lang=%s backup item = %+v", lang, env.Data.Items[4])
		}
		if env.Data.Items[5].Value != "ssh" || env.Data.Items[5].SourceType != "default" || env.Data.Items[5].Invalid {
			t.Fatalf("json lang=%s ssh item = %+v", lang, env.Data.Items[5])
		}
		if env.Data.Items[6].Value != true || env.Data.Items[6].SourceType != "default" || env.Data.Items[6].Invalid {
			t.Fatalf("json lang=%s confirm_rm item = %+v", lang, env.Data.Items[6])
		}
		if env.Data.Items[7].Value != true || env.Data.Items[7].SourceType != "default" || !env.Data.Items[7].Invalid {
			t.Fatalf("json lang=%s verify_write item = %+v", lang, env.Data.Items[7])
		}
		if env.Data.Items[8].Value != false || env.Data.Items[8].SourceType != "default" || !env.Data.Items[8].Invalid {
			t.Fatalf("json lang=%s allow_exec item = %+v", lang, env.Data.Items[8])
		}
		if env.Data.Items[9].Value != lang || env.Data.Items[9].Source != "SSHC_LANG" || env.Data.Items[9].SourceType != "env" || env.Data.Items[9].Invalid {
			t.Fatalf("json lang=%s lang item = %+v", lang, env.Data.Items[9])
		}
		if env.Data.Items[10].Value != "json" || env.Data.Items[10].Source != "--json" || env.Data.Items[10].SourceType != "flag" || !env.Data.Items[10].Invalid {
			t.Fatalf("json lang=%s output item = %+v", lang, env.Data.Items[10])
		}
		if env.Data.Items[11].Value != true || env.Data.Items[11].SourceType != "default" || !env.Data.Items[11].Invalid {
			t.Fatalf("json lang=%s update_check item = %+v", lang, env.Data.Items[11])
		}
		if env.Data.Items[12].Value != filepath.Join(home, ".ssh", "config") || env.Data.Items[12].Default != "~/.ssh/config" || env.Data.Items[12].SourceType != "default" || !env.Data.Items[12].Invalid {
			t.Fatalf("json lang=%s config item = %+v", lang, env.Data.Items[12])
		}
	}

	// NO_COLOR overrides invalid config.toml color while keeping warning and invalid marker.
	outJSON, diagJSON, codeJSON := runSettingsIsolated([]string{"settings", "--json"}, home, map[string]string{
		"SSHC_LANG": "en",
		"NO_COLOR":  "1",
	})
	if codeJSON != 0 || diagJSON != "" {
		t.Fatalf("NO_COLOR override json: code=%d out=%q diag=%q", codeJSON, outJSON, diagJSON)
	}
	env := decodeSettingsJSON(t, outJSON)
	if env.Data.Items[0].Value != "never" || env.Data.Items[0].Source != "NO_COLOR" || env.Data.Items[0].SourceType != "env" || !env.Data.Items[0].Invalid {
		t.Fatalf("NO_COLOR override color item = %+v", env.Data.Items[0])
	}
}

func TestSettingsSyntaxErrorUnreadableAndInvalidEnv(t *testing.T) {
	t.Parallel()

	t.Run("toml_syntax_error_includes_line_and_falls_back", func(t *testing.T) {
		home := t.TempDir()
		writeConfigTOML(t, home, "color = \"always\"\ncompat = [unclosed\n")
		for _, lang := range []string{"en", "zh-CN"} {
			out, diag, code := runSettingsIsolated([]string{"settings"}, home, map[string]string{
				"SSHC_LANG":       lang,
				"SSHC_DEPRECATED": "silent",
			})
			if code != 0 || !strings.Contains(diag, "2") {
				t.Fatalf("syntax text lang=%s: code=%d out=%q diag=%q", lang, code, out, diag)
			}
			outJSON, diagJSON, codeJSON := runSettingsIsolated([]string{"settings", "--json"}, home, map[string]string{
				"SSHC_LANG":       lang,
				"SSHC_DEPRECATED": "silent",
			})
			if codeJSON != 0 || diagJSON != "" {
				t.Fatalf("syntax json lang=%s: code=%d out=%q diag=%q", lang, codeJSON, outJSON, diagJSON)
			}
			env := decodeSettingsJSON(t, outJSON)
			if !env.OK || !env.Data.ConfigExists || len(env.Warnings) != 1 || env.Warnings[0].Code == "" || !strings.Contains(env.Warnings[0].Message, "2") {
				t.Fatalf("syntax json lang=%s envelope = %+v", lang, env)
			}
			// Entire file falls back to defaults, while valid env override still applies.
			if env.Data.Items[0].Value != "auto" || env.Data.Items[0].SourceType != "default" {
				t.Fatalf("syntax color fallback = %+v", env.Data.Items[0])
			}
			if env.Data.Items[1].Value != "silent" || env.Data.Items[1].Source != "SSHC_DEPRECATED" {
				t.Fatalf("syntax env override = %+v", env.Data.Items[1])
			}
		}
	})

	t.Run("broken_symlink_warns_and_falls_back", func(t *testing.T) {
		home := t.TempDir()
		dir := filepath.Join(home, ".config", "sshc")
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(dir, "missing.toml"), filepath.Join(dir, "config.toml")); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		outJSON, diagJSON, codeJSON := runSettingsIsolated([]string{"settings", "--json"}, home, map[string]string{"SSHC_LANG": "en"})
		if codeJSON != 0 || diagJSON != "" {
			t.Fatalf("broken symlink json: code=%d out=%q diag=%q", codeJSON, outJSON, diagJSON)
		}
		env := decodeSettingsJSON(t, outJSON)
		if !env.OK || !env.Data.ConfigExists || len(env.Warnings) != 1 {
			t.Fatalf("broken symlink envelope = %+v", env)
		}
	})

	t.Run("unreadable_file_warns_and_falls_back", func(t *testing.T) {
		if runtime.GOOS == "windows" || os.Geteuid() == 0 {
			t.Skip("chmod 0000 read denial is not portable on Windows or root")
		}
		home := t.TempDir()
		path := writeConfigTOML(t, home, "color = \"never\"\n")
		if err := os.Chmod(path, 0000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(path, 0600) })

		outJSON, diagJSON, codeJSON := runSettingsIsolated([]string{"settings", "--json"}, home, map[string]string{"SSHC_LANG": "zh-CN"})
		if codeJSON != 0 || diagJSON != "" {
			t.Fatalf("unreadable json: code=%d out=%q diag=%q", codeJSON, outJSON, diagJSON)
		}
		env := decodeSettingsJSON(t, outJSON)
		if !env.OK || !env.Data.ConfigExists || len(env.Warnings) != 1 || env.Data.Items[0].Value != "auto" {
			t.Fatalf("unreadable envelope = %+v", env)
		}
	})

	t.Run("invalid_env_falls_back_to_valid_file_or_default", func(t *testing.T) {
		home := t.TempDir()
		writeConfigTOML(t, home, "deprecated = \"error\"\n")

		outJSON, diagJSON, codeJSON := runSettingsIsolated([]string{"settings", "--json"}, home, map[string]string{
			"SSHC_LANG":       "en",
			"SSHC_DEPRECATED": "bogus",
			"SSHC_COMPAT":     "2",
		})
		if codeJSON != 0 || diagJSON != "" {
			t.Fatalf("invalid env json: code=%d out=%q diag=%q", codeJSON, outJSON, diagJSON)
		}
		env := decodeSettingsJSON(t, outJSON)
		if !env.OK || len(env.Warnings) != 2 {
			t.Fatalf("invalid env warnings = %+v", env.Warnings)
		}
		// deprecated falls back to config.toml ("error"); compat falls back to default (0).
		if env.Data.Items[1].Value != "error" || env.Data.Items[1].SourceType != "file" || !env.Data.Items[1].Invalid {
			t.Fatalf("deprecated fallback = %+v", env.Data.Items[1])
		}
		if env.Data.Items[2].Value != float64(0) || env.Data.Items[2].SourceType != "default" || !env.Data.Items[2].Invalid {
			t.Fatalf("compat fallback = %+v", env.Data.Items[2])
		}
	})
}

func TestSettingsMissingConfigAndNoSSHReadOnly(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	env := map[string]string{
		"PATH":      home, // no system ssh
		"SSHC_LANG": "en",
	}
	out, diag, code := runSettingsIsolated([]string{"settings"}, home, env)
	if code != 0 || diag != "" {
		t.Fatalf("missing text: code=%d out=%q diag=%q", code, out, diag)
	}
	for _, want := range []string{"color", "auto", "deprecated", "warn", "compat", "0", "backup", "10", "ssh", "confirm_rm", "verify_write", "true", "allow_exec", "false", "lang", "output", "text", "update_check", "(default)"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing text output missing %q:\n%s", want, out)
		}
	}
	entries, err := os.ReadDir(home)
	if err != nil || len(entries) != 0 {
		t.Fatalf("missing config created files in home: entries=%v err=%v", entries, err)
	}

	// Sanitized environment without HOME/USERPROFILE or XDG_CONFIG_HOME: config_file is JSON null, exit 0.
	outJSON, diagJSON, codeJSON := runSettingsIsolated([]string{"settings", "--json"}, home, env, func(rc *runConfig) {
		rc.userHomeDir = func() (string, error) { return "", errors.New("$HOME is not defined") }
	})
	if codeJSON != 0 || diagJSON != "" {
		t.Fatalf("sanitized json: code=%d out=%q diag=%q", codeJSON, outJSON, diagJSON)
	}
	parsed := decodeSettingsJSON(t, outJSON)
	if !parsed.OK || parsed.Data.ConfigFile != nil || parsed.Data.ConfigExists || len(parsed.Warnings) != 0 {
		t.Fatalf("sanitized envelope = %+v", parsed)
	}
	if !strings.Contains(outJSON, `"config_file":null`) {
		t.Fatalf("expected explicit null config_file, got %s", outJSON)
	}
}

func TestSettingsCrossPlatformBOMCRLFSymlinkAndAppDataIsolation(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	for _, decoy := range []string{
		filepath.Join(home, "AppData", "Roaming", "sshc", "config.toml"),
		filepath.Join(home, "Library", "Application Support", "sshc", "config.toml"),
	} {
		if err := os.MkdirAll(filepath.Dir(decoy), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(decoy, []byte("color = \"never\"\ndeprecated = \"error\"\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}

	xdg := filepath.Join(home, "xdg-cfg")
	cfgDir := filepath.Join(xdg, "sshc")
	if err := os.MkdirAll(cfgDir, 0700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(cfgDir, "real.toml")
	raw := []byte("\xef\xbb\xbf# header\r\ncolor = \"always\"\r\ndeprecated = \"silent\"\r\ncompat = 1\r\n")
	if err := os.WriteFile(target, raw, 0400); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(cfgDir, "config.toml")
	isSymlink := false
	if err := os.Symlink(target, cfgPath); err == nil {
		isSymlink = true
	} else {
		if err := os.WriteFile(cfgPath, raw, 0400); err != nil {
			t.Fatal(err)
		}
	}
	beforeInfo, err := os.Stat(cfgPath)
	if err != nil {
		t.Fatal(err)
	}

	outJSON, diagJSON, codeJSON := runSettingsIsolated([]string{"settings", "--json"}, home, map[string]string{
		"XDG_CONFIG_HOME": xdg,
		"APPDATA":         filepath.Join(home, "AppData", "Roaming"),
		"SSHC_LANG":       "en",
	})
	if codeJSON != 0 || diagJSON != "" {
		t.Fatalf("BOM+CRLF+symlink json: code=%d out=%q diag=%q", codeJSON, outJSON, diagJSON)
	}
	env := decodeSettingsJSON(t, outJSON)
	if !env.OK || !env.Data.ConfigExists || len(env.Warnings) != 0 {
		t.Fatalf("unexpected envelope: %+v", env)
	}
	if env.Data.Items[0].Value != "always" || env.Data.Items[1].Value != "silent" || env.Data.Items[2].Value != float64(1) {
		t.Fatalf("unexpected parsed items: %+v", env.Data.Items)
	}

	afterInfo, err := os.Stat(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	gotBytes, err := os.ReadFile(target)
	if err != nil || !bytes.Equal(raw, gotBytes) || beforeInfo.Mode() != afterInfo.Mode() {
		t.Fatalf("file modified after read-only settings command")
	}
	if isSymlink {
		gotLink, err := os.Readlink(cfgPath)
		if err != nil || gotLink != target {
			t.Fatalf("symlink target modified: %q %v", gotLink, err)
		}
	}
}

func TestSettingsHelpBilingualAndColorDegradation(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	writeConfigTOML(t, home, "color = \"red\"\n")

	// Help in EN and ZH, text and JSON.
	cleanHome := t.TempDir()
	for _, tc := range []struct {
		lang    string
		wantSub string
	}{
		{"en", "Show effective sshc settings"},
		{"zh-CN", "查看当前生效的 sshc 设置"},
	} {
		out, diag, code := runSettingsIsolated([]string{"settings", "--help"}, cleanHome, map[string]string{"SSHC_LANG": tc.lang})
		if code != 0 || diag != "" || !strings.Contains(out, tc.wantSub) || !strings.Contains(out, "sshc settings") {
			t.Fatalf("help text lang=%s: code=%d out=%q diag=%q", tc.lang, code, out, diag)
		}
		outJSON, diagJSON, codeJSON := runSettingsIsolated([]string{"settings", "--help", "--json"}, cleanHome, map[string]string{"SSHC_LANG": tc.lang, "CLICOLOR_FORCE": "1"})
		if codeJSON != 0 || diagJSON != "" || strings.Contains(outJSON, "\x1b") {
			t.Fatalf("help json lang=%s: code=%d out=%q diag=%q", tc.lang, codeJSON, outJSON, diagJSON)
		}
		var payload schema.Envelope[schema.CommandHelpData]
		if err := json.Unmarshal([]byte(outJSON), &payload); err != nil || payload.Schema != "sshc/v1" || payload.Command != "help" || !payload.OK || payload.Data == nil || payload.Data.Name != "settings" {
			t.Fatalf("help json payload lang=%s: %q err=%v", tc.lang, outJSON, err)
		}
	}

	// Colored vs colorless text equivalence after stripping ANSI.
	var coloredOut, coloredErr bytes.Buffer
	ttyOut := &fakeTermWriter{fd: 701}
	ttyErr := &fakeTermWriter{fd: 702}
	prober := terminal.NewProber(func(fd int) bool { return fd == 701 || fd == 702 }, nil, nil, nil)

	codeColored := runWithConfig([]string{"settings", "--color=always"}, ttyOut, ttyErr, runConfig{
		getenv:      mapEnv(map[string]string{"SSHC_LANG": "zh-CN", "TERM": "xterm-256color"}),
		userHomeDir: func() (string, error) { return home, nil },
		streamOpts:  ui.StreamOptions{Prober: prober, GOOS: "linux"},
	})
	codePlain := runWithConfig([]string{"settings", "--color=never"}, &coloredOut, &coloredErr, runConfig{
		getenv:      mapEnv(map[string]string{"SSHC_LANG": "zh-CN", "TERM": "xterm-256color"}),
		userHomeDir: func() (string, error) { return home, nil },
		streamOpts:  ui.StreamOptions{Prober: prober, GOOS: "linux"},
	})
	if codeColored != 0 || codePlain != 0 {
		t.Fatalf("colored=%d plain=%d", codeColored, codePlain)
	}
	if !strings.Contains(ttyOut.String(), "\x1b[") || !strings.Contains(ttyErr.String(), "\x1b[") {
		t.Fatalf("expected ANSI styling in colored mode: out=%q err=%q", ttyOut.String(), ttyErr.String())
	}
	if strings.Contains(coloredOut.String(), "\x1b") || strings.Contains(coloredErr.String(), "\x1b") {
		t.Fatalf("unexpected ANSI in --color=never mode: out=%q err=%q", coloredOut.String(), coloredErr.String())
	}
	// StripANSI content must preserve warning symbol and full structure.
	if !strings.Contains(ui.StripANSI(ttyOut.String()), ui.SymbolWarning) || !strings.Contains(ui.StripANSI(ttyErr.String()), ui.SymbolWarning) {
		t.Fatalf("stripped ANSI output missing warning symbol: out=%q err=%q", ttyOut.String(), ttyErr.String())
	}
	// Also test NO_COLOR vs CLICOLOR_FORCE on non-color-flag invocation: colored and plain stripped text match exactly.
	var plainNoColorOut, plainNoColorErr bytes.Buffer
	ttyOut2 := &fakeTermWriter{fd: 701}
	ttyErr2 := &fakeTermWriter{fd: 702}
	runWithConfig([]string{"settings"}, ttyOut2, ttyErr2, runConfig{
		getenv:      mapEnv(map[string]string{"SSHC_LANG": "en", "TERM": "xterm", "CLICOLOR_FORCE": "1"}),
		userHomeDir: func() (string, error) { return home, nil },
		streamOpts:  ui.StreamOptions{Prober: prober, GOOS: "linux"},
	})
	runWithConfig([]string{"settings"}, &plainNoColorOut, &plainNoColorErr, runConfig{
		getenv:      mapEnv(map[string]string{"SSHC_LANG": "en", "TERM": "xterm", "CLICOLOR_FORCE": "1"}),
		userHomeDir: func() (string, error) { return home, nil },
		streamOpts:  ui.StreamOptions{GOOS: "linux"},
	})
	if !strings.Contains(ttyOut2.String(), "\x1b[") || strings.Contains(ui.StripANSI(ttyOut2.String()), "\x1b") {
		t.Fatalf("expected clean ANSI in ttyOut2: %q", ttyOut2.String())
	}
	if ui.StripANSI(ttyOut2.String()) != ui.StripANSI(plainNoColorOut.String()) {
		t.Fatalf("stripped colored vs redirected text mismatch:\ncolored:\n%s\nplain:\n%s", ui.StripANSI(ttyOut2.String()), ui.StripANSI(plainNoColorOut.String()))
	}
}

func TestConfigWarningsRoutingForLSJSON(t *testing.T) {
	home := isolateCleanEnv(t)
	writeConfigTOML(t, home, "color = \"red\"\nfuture_key = 1\n")

	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sshDir, "config"), []byte("Host web-1\n    HostName 10.0.0.1\n"), 0600); err != nil {
		t.Fatal(err)
	}

	// ls --json merges config.toml warnings into top-level structured warnings with empty stderr.
	out, diag, code := invoke("ls", "--json")
	if code != 0 || diag != "" {
		t.Fatalf("ls --json with config warnings: code=%d out=%q diag=%q", code, out, diag)
	}
	if strings.Contains(out, "\x1b") || strings.Contains(diag, "\x1b") {
		t.Fatalf("ls --json emitted ANSI: out=%q diag=%q", out, diag)
	}
	var payload struct {
		Schema  string `json:"schema"`
		Command string `json:"command"`
		OK      bool   `json:"ok"`
		Data    struct {
			Hosts []any `json:"hosts"`
		} `json:"data"`
		Warnings []WarningItem `json:"warnings"`
	}
	if err := json.Unmarshal([]byte(out), &payload); err != nil {
		t.Fatalf("ls --json invalid JSON %q: %v", out, err)
	}
	if payload.Schema != "sshc/v1" || payload.Command != "ls" || !payload.OK || len(payload.Data.Hosts) != 1 || len(payload.Warnings) != 2 {
		t.Fatalf("ls --json unexpected payload: %+v", payload)
	}
	if payload.Warnings[0].Code != "invalid_value" || !strings.Contains(payload.Warnings[0].Message, "color") ||
		payload.Warnings[1].Code != "unknown_key" || !strings.Contains(payload.Warnings[1].Message, "future_key") {
		t.Fatalf("ls --json unexpected warnings: %+v", payload.Warnings)
	}

	// Unified envelope JSON commands (including version --json) route config warnings into top-level warnings with empty stderr.
	vOut, vDiag, vCode := invoke("version", "--json")
	var vPayload schema.Envelope[schema.VersionData]
	if vCode != 0 || vDiag != "" || json.Unmarshal([]byte(vOut), &vPayload) != nil ||
		vPayload.Schema != "sshc/v1" || vPayload.Command != "version" || !vPayload.OK || vPayload.Data == nil || len(vPayload.Warnings) != 2 {
		t.Fatalf("version --json with config warnings: code=%d out=%q diag=%q", vCode, vOut, vDiag)
	}
	if vPayload.Warnings[0].Code != "invalid_value" || !strings.Contains(vPayload.Warnings[0].Message, "color") ||
		vPayload.Warnings[1].Code != "unknown_key" || !strings.Contains(vPayload.Warnings[1].Message, "future_key") {
		t.Fatalf("version --json unexpected warnings: %+v", vPayload.Warnings)
	}
}

func TestSettingsLangAliasesInvalidAndFallback(t *testing.T) {
	t.Parallel()

	home := t.TempDir()

	// 1. Without config.toml and without SSHC_LANG/--lang, lang shows auto (default) even under LANG=en_US.UTF-8.
	out, diag, code := runSettingsIsolated([]string{"settings", "--json"}, home, map[string]string{"LANG": "en_US.UTF-8"})
	if code != 0 || diag != "" {
		t.Fatalf("missing config json: code=%d out=%q diag=%q", code, out, diag)
	}
	env := decodeSettingsJSON(t, out)
	langItem := env.Data.Items[9]
	if langItem.Key != "lang" || langItem.Value != "auto" || langItem.Default != "auto" || langItem.Source != "default" || langItem.SourceType != "default" || langItem.Invalid {
		t.Fatalf("default lang item = %+v", langItem)
	}

	// 2. Alias forms in config.toml and SSHC_LANG normalize to canonical zh-CN / en / auto in settings text & JSON.
	for _, tc := range []struct {
		raw  string
		want string
	}{
		{"zh", "zh-CN"},
		{"zh_CN", "zh-CN"},
		{"zh-Hans", "zh-CN"},
		{"zh_CN.UTF-8", "zh-CN"},
		{"en_US", "en"},
		{"AUTO", "auto"},
	} {
		writeConfigTOML(t, home, "lang = \""+tc.raw+"\"\n")
		jOut, jDiag, jCode := runSettingsIsolated([]string{"settings", "--json"}, home, map[string]string{"LANG": "en_US.UTF-8"})
		if jCode != 0 || jDiag != "" {
			t.Fatalf("file alias %q json: code=%d out=%q diag=%q", tc.raw, jCode, jOut, jDiag)
		}
		e := decodeSettingsJSON(t, jOut)
		if len(e.Warnings) != 0 || e.Data.Items[9].Value != tc.want || e.Data.Items[9].Source != "config.toml" || e.Data.Items[9].SourceType != "file" || e.Data.Items[9].Invalid {
			t.Fatalf("file alias %q item=%+v warnings=%+v", tc.raw, e.Data.Items[9], e.Warnings)
		}

		// SSHC_LANG alias overrides config.toml and normalizes to canonical form.
		eOut, eDiag, eCode := runSettingsIsolated([]string{"settings", "--json"}, home, map[string]string{"SSHC_LANG": tc.raw})
		if eCode != 0 || eDiag != "" {
			t.Fatalf("env alias %q json: code=%d out=%q diag=%q", tc.raw, eCode, eOut, eDiag)
		}
		ee := decodeSettingsJSON(t, eOut)
		if len(ee.Warnings) != 0 || ee.Data.Items[9].Value != tc.want || ee.Data.Items[9].Source != "SSHC_LANG" || ee.Data.Items[9].SourceType != "env" {
			t.Fatalf("env alias %q item=%+v warnings=%+v", tc.raw, ee.Data.Items[9], ee.Warnings)
		}
	}

	// 3. Invalid lang = "fr" in config.toml warns in system locale language, marks !, and falls back to auto (default).
	writeConfigTOML(t, home, "lang = \"fr\"\n")
	tOutZH, tDiagZH, tCodeZH := runSettingsIsolated([]string{"settings"}, home, map[string]string{"LANG": "zh_CN.UTF-8"})
	if tCodeZH != 0 || !strings.Contains(tOutZH, "(默认值)") || !strings.Contains(tOutZH, ui.SymbolWarning) || !strings.Contains(tDiagZH, "取值无效") {
		t.Fatalf("lang=fr zh locale text: code=%d out=%q diag=%q", tCodeZH, tOutZH, tDiagZH)
	}
	tOutEN, tDiagEN, tCodeEN := runSettingsIsolated([]string{"settings"}, home, map[string]string{"LANG": "en_US.UTF-8"})
	if tCodeEN != 0 || !strings.Contains(tOutEN, "(default)") || !strings.Contains(tOutEN, ui.SymbolWarning) || !strings.Contains(tDiagEN, "Invalid value") {
		t.Fatalf("lang=fr en locale text: code=%d out=%q diag=%q", tCodeEN, tOutEN, tDiagEN)
	}

	// 4. Invalid SSHC_LANG=fr warns and falls back to valid config.toml value.
	writeConfigTOML(t, home, "lang = \"zh-CN\"\n")
	jOut, jDiag, jCode := runSettingsIsolated([]string{"settings", "--json"}, home, map[string]string{"SSHC_LANG": "fr", "LANG": "en_US.UTF-8"})
	if jCode != 0 || jDiag != "" {
		t.Fatalf("invalid SSHC_LANG json: code=%d out=%q diag=%q", jCode, jOut, jDiag)
	}
	invEnv := decodeSettingsJSON(t, jOut)
	if len(invEnv.Warnings) != 1 || invEnv.Warnings[0].Code != "invalid_env_value" || !strings.Contains(invEnv.Warnings[0].Message, "环境变量 SSHC_LANG") {
		t.Fatalf("invalid SSHC_LANG warnings = %+v (expected Chinese via config.toml fallback)", invEnv.Warnings)
	}
	if invEnv.Data.Items[9].Value != "zh-CN" || invEnv.Data.Items[9].Source != "config.toml" || invEnv.Data.Items[9].SourceType != "file" || !invEnv.Data.Items[9].Invalid {
		t.Fatalf("invalid SSHC_LANG item = %+v", invEnv.Data.Items[9])
	}
}

func TestSettingsUpdateCheckCompileDefaultAndLosslessEdit(t *testing.T) {
	origBuild := settings.DefaultUpdateCheckBuild
	t.Cleanup(func() { settings.DefaultUpdateCheckBuild = origBuild })

	// 1. Compile-time default=false is reflected in `sshc settings` and overridden by config.toml / env.
	settings.DefaultUpdateCheckBuild = "false"
	home := t.TempDir()
	out, diag, code := runSettingsIsolated([]string{"settings", "--json"}, home, map[string]string{"SSHC_LANG": "en"})
	if code != 0 || diag != "" {
		t.Fatalf("compile default false json: code=%d out=%q diag=%q", code, out, diag)
	}
	env := decodeSettingsJSON(t, out)
	item := env.Data.Items[11]
	if item.Key != "update_check" || item.Value != false || item.Default != false || item.SourceType != "default" {
		t.Fatalf("compile default false item = %+v", item)
	}

	// 2. Lossless BOM/CRLF round-trip & --dry-run zero side effects for update_check.
	bomCRLF := "\xef\xbb\xbf# header comment\r\n  update_check  =  true  # keep me\r\nunknown_keep = 1\r\n[future]\r\nflag = 2\r\n"
	cfgPath := writeConfigTOML(t, home, bomCRLF)

	dOut, dDiag, dCode := runSettingsIsolated([]string{"settings", "set", "update_check", "false", "--dry-run", "--json"}, home, map[string]string{"SSHC_LANG": "zh-CN"})
	if dCode != 0 || dDiag != "" {
		t.Fatalf("dry-run update_check: code=%d out=%q diag=%q", dCode, dOut, dDiag)
	}
	dEnv := decodeSettingsEditJSON(t, dOut, "settings set")
	if !dEnv.OK || dEnv.Data == nil || dEnv.Data.Changed || !dEnv.Data.DryRun || dEnv.Data.Backup != nil || dEnv.Data.Diff == nil || !strings.Contains(*dEnv.Data.Diff, "update_check") {
		t.Fatalf("dry-run envelope = %+v", dEnv)
	}
	if rawAfterDry, _ := os.ReadFile(cfgPath); string(rawAfterDry) != bomCRLF {
		t.Fatalf("dry-run modified config.toml: %q", string(rawAfterDry))
	}

	// Commit set false and verify exact byte-for-byte preservation of BOM, CRLF, whitespace, comments, unknown keys, and table.
	sOut, sDiag, sCode := runSettingsIsolated([]string{"settings", "set", "update_check", "false", "--json"}, home, map[string]string{"SSHC_LANG": "en"})
	if sCode != 0 || sDiag != "" {
		t.Fatalf("set update_check false: code=%d out=%q diag=%q", sCode, sOut, sDiag)
	}
	wantAfterSet := "\xef\xbb\xbf# header comment\r\n  update_check  =  false  # keep me\r\nunknown_keep = 1\r\n[future]\r\nflag = 2\r\n"
	if rawAfterSet, _ := os.ReadFile(cfgPath); string(rawAfterSet) != wantAfterSet {
		t.Fatalf("lossless set mismatch:\ngot:  %q\nwant: %q", string(rawAfterSet), wantAfterSet)
	}

	// Commit set back to true -> exact byte-for-byte round-trip to original.
	sOut2, sDiag2, sCode2 := runSettingsIsolated([]string{"settings", "set", "update_check", "true", "--json"}, home, map[string]string{"SSHC_LANG": "en"})
	if sCode2 != 0 || sDiag2 != "" {
		t.Fatalf("set update_check true: code=%d out=%q diag=%q", sCode2, sOut2, sDiag2)
	}
	if rawRoundTrip, _ := os.ReadFile(cfgPath); string(rawRoundTrip) != bomCRLF {
		t.Fatalf("round-trip mismatch:\ngot:  %q\nwant: %q", string(rawRoundTrip), bomCRLF)
	}

	// Unset restores compile-time default false and removes only the update_check line.
	uOut, uDiag, uCode := runSettingsIsolated([]string{"settings", "unset", "update_check"}, home, map[string]string{"SSHC_LANG": "en"})
	if uCode != 0 || uDiag != "" || !strings.Contains(uOut, "false") {
		t.Fatalf("unset update_check with compile default false: code=%d out=%q diag=%q", uCode, uOut, uDiag)
	}
	wantAfterUnset := "\xef\xbb\xbf# header comment\r\nunknown_keep = 1\r\n[future]\r\nflag = 2\r\n"
	if rawAfterUnset, _ := os.ReadFile(cfgPath); string(rawAfterUnset) != wantAfterUnset {
		t.Fatalf("lossless unset mismatch:\ngot:  %q\nwant: %q", string(rawAfterUnset), wantAfterUnset)
	}
}
