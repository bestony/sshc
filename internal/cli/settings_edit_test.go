package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/bestony/sshc/internal/safewrite"
	"github.com/bestony/sshc/internal/schema"
	"github.com/bestony/sshc/internal/settings"
	"github.com/bestony/sshc/internal/terminal"
	"github.com/bestony/sshc/internal/ui"
)

type settingsEditEnvelopeTest struct {
	Schema  string `json:"schema"`
	Command string `json:"command"`
	OK      bool   `json:"ok"`
	Data    *struct {
		Key     string  `json:"key"`
		Old     any     `json:"old"`
		New     any     `json:"new"`
		File    string  `json:"file"`
		Changed bool    `json:"changed"`
		DryRun  bool    `json:"dry_run"`
		Backup  *string `json:"backup"`
		Diff    *string `json:"diff"`
	} `json:"data"`
	Error    *schema.ErrorDetail `json:"error"`
	Warnings []WarningItem       `json:"warnings"`
}

func decodeSettingsEditJSON(t *testing.T, raw, wantCmd string) settingsEditEnvelopeTest {
	t.Helper()
	if strings.Contains(raw, "\x1b") {
		t.Fatalf("JSON output contains ANSI escape sequences: %q", raw)
	}
	var env settingsEditEnvelopeTest
	if err := json.Unmarshal([]byte(raw), &env); err != nil {
		t.Fatalf("invalid JSON %q: %v", raw, err)
	}
	if env.Schema != "sshc/v1" || env.Command != wantCmd {
		t.Fatalf("unexpected envelope header: schema=%q command=%q (want %q)", env.Schema, env.Command, wantCmd)
	}
	if env.Warnings == nil {
		t.Fatalf("warnings must be non-nil JSON array: %q", raw)
	}
	return env
}

func TestSettingsSetAndUnsetAllActiveKeysAndReadBack(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	// Use LANG=en_US.UTF-8 (no SSHC_LANG) so lang is not overridden by an env layer.
	env := map[string]string{"LANG": "en_US.UTF-8", "PATH": home}

	// Set all ten active keys.
	setSteps := []struct {
		key     string
		rawVal  string
		wantVal any
	}{
		{"color", "never", "never"},
		{"deprecated", "error", "error"},
		{"compat", "1", float64(1)},
		{"secret_store", "file", "file"},
		{"backup", "3", float64(3)},
		{"ssh", "/opt/my tools/ssh", "/opt/my tools/ssh"},
		{"confirm_rm", "false", false},
		{"verify_write", "false", false},
		{"allow_exec", "true", true},
		{"lang", "zh-CN", "zh-CN"},
		{"update_check", "false", false},
		{"config", "~/work/ssh_config", "~/work/ssh_config"},
	}
	for i, step := range setSteps {
		out, diag, code := runSettingsIsolated([]string{"settings", "set", step.key, step.rawVal, "--json"}, home, env)
		if code != 0 || diag != "" {
			t.Fatalf("set %s=%s: code=%d out=%q diag=%q", step.key, step.rawVal, code, out, diag)
		}
		parsed := decodeSettingsEditJSON(t, out, "settings set")
		if !parsed.OK || parsed.Error != nil || len(parsed.Warnings) != 0 || parsed.Data == nil {
			t.Fatalf("set %s envelope = %+v", step.key, parsed)
		}
		if parsed.Data.Key != step.key || parsed.Data.Old != nil || parsed.Data.New != step.wantVal || !parsed.Data.Changed || parsed.Data.DryRun {
			t.Fatalf("set %s data = %+v", step.key, parsed.Data)
		}
		if i == 0 && parsed.Data.Backup != nil {
			t.Fatalf("first create should have backup=null, got %v", *parsed.Data.Backup)
		}
		if i > 0 && (parsed.Data.Backup == nil || *parsed.Data.Backup == "") {
			t.Fatalf("modifying existing config should return backup path, got %+v", parsed.Data)
		}
	}

	// Verify `sshc settings set output json` (without --json so no flag override warning), then read back all eleven keys.
	// Note: lang was just set to "zh-CN" in config.toml above, so text output is in Simplified Chinese.
	outSetOut, diagSetOut, codeSetOut := runSettingsIsolated([]string{"settings", "set", "output", "json"}, home, env)
	if codeSetOut != 0 || diagSetOut != "" || !strings.Contains(outSetOut, "output") || !strings.Contains(outSetOut, "json") {
		t.Fatalf("set output=json: code=%d out=%q diag=%q", codeSetOut, outSetOut, diagSetOut)
	}

	// Because config.toml now sets output = "json", `sshc settings` without --json emits JSON showing all 11 keys from config.toml.
	out, diag, code := runSettingsIsolated([]string{"settings"}, home, env)
	if code != 0 || diag != "" {
		t.Fatalf("settings readback: code=%d out=%q diag=%q", code, out, diag)
	}
	readEnv := decodeSettingsJSON(t, out)
	if !readEnv.OK || len(readEnv.Warnings) != 0 || len(readEnv.Data.Items) != 13 {
		t.Fatalf("readback envelope = %+v", readEnv)
	}
	wantResolvedCfg := filepath.Join(home, "work", "ssh_config")
	if readEnv.Data.Items[0].Value != "never" || readEnv.Data.Items[0].Source != "config.toml" ||
		readEnv.Data.Items[1].Value != "error" || readEnv.Data.Items[1].Source != "config.toml" ||
		readEnv.Data.Items[2].Value != float64(1) || readEnv.Data.Items[2].Source != "config.toml" ||
		readEnv.Data.Items[3].Value != "file" || readEnv.Data.Items[3].Source != "config.toml" ||
		readEnv.Data.Items[4].Value != float64(3) || readEnv.Data.Items[4].Source != "config.toml" ||
		readEnv.Data.Items[5].Value != "/opt/my tools/ssh" || readEnv.Data.Items[5].Source != "config.toml" ||
		readEnv.Data.Items[6].Value != false || readEnv.Data.Items[6].Source != "config.toml" ||
		readEnv.Data.Items[7].Value != false || readEnv.Data.Items[7].Source != "config.toml" ||
		readEnv.Data.Items[8].Value != true || readEnv.Data.Items[8].Source != "config.toml" ||
		readEnv.Data.Items[9].Value != "zh-CN" || readEnv.Data.Items[9].Source != "config.toml" ||
		readEnv.Data.Items[10].Value != "json" || readEnv.Data.Items[10].Source != "config.toml" || readEnv.Data.Items[10].SourceType != "file" ||
		readEnv.Data.Items[11].Value != false || readEnv.Data.Items[11].Source != "config.toml" ||
		readEnv.Data.Items[12].Value != wantResolvedCfg || readEnv.Data.Items[12].Default != "~/.ssh/config" || readEnv.Data.Items[12].Source != "config.toml" {
		t.Fatalf("unexpected readback items: %+v", readEnv.Data.Items)
	}

	// `--output text` overrides config.toml output = "json" and displays source (--output).
	textOut, textDiag, textCode := runSettingsIsolated([]string{"settings", "--output", "text"}, home, env)
	if textCode != 0 || textDiag != "" || !strings.Contains(textOut, "output") || !strings.Contains(textOut, "(--output)") {
		t.Fatalf("settings --output text: code=%d out=%q diag=%q", textCode, textOut, textDiag)
	}

	// Unset output first (startup output=json produces JSON envelope without needing --json).
	outUnsetOut, diagUnsetOut, codeUnsetOut := runSettingsIsolated([]string{"settings", "unset", "output"}, home, env)
	if codeUnsetOut != 0 || diagUnsetOut != "" {
		t.Fatalf("unset output: code=%d out=%q diag=%q", codeUnsetOut, outUnsetOut, diagUnsetOut)
	}
	parsedUnsetOut := decodeSettingsEditJSON(t, outUnsetOut, "settings unset")
	if !parsedUnsetOut.OK || parsedUnsetOut.Data == nil || parsedUnsetOut.Data.Key != "output" || parsedUnsetOut.Data.Old != "json" || parsedUnsetOut.Data.New != nil || !parsedUnsetOut.Data.Changed || parsedUnsetOut.Data.Backup == nil || len(parsedUnsetOut.Warnings) != 0 {
		t.Fatalf("unset output envelope = %+v", parsedUnsetOut)
	}

	// Unset the other ten keys and verify defaults are restored.
	for _, step := range setSteps {
		out, diag, code := runSettingsIsolated([]string{"settings", "unset", step.key, "--json"}, home, env)
		if code != 0 || diag != "" {
			t.Fatalf("unset %s: code=%d out=%q diag=%q", step.key, code, out, diag)
		}
		parsed := decodeSettingsEditJSON(t, out, "settings unset")
		if !parsed.OK || parsed.Data == nil || parsed.Data.Key != step.key || parsed.Data.Old != step.wantVal || parsed.Data.New != nil || !parsed.Data.Changed || parsed.Data.Backup == nil || len(parsed.Warnings) != 0 {
			t.Fatalf("unset %s envelope = %+v", step.key, parsed)
		}
	}

	// Text readback confirms all 10 keys (including output) restored to defaults.
	postTextOut, postTextDiag, postTextCode := runSettingsIsolated([]string{"settings"}, home, env)
	if postTextCode != 0 || postTextDiag != "" || !strings.Contains(postTextOut, "output") || !strings.Contains(postTextOut, "(default)") {
		t.Fatalf("post-unset text readback: code=%d out=%q diag=%q", postTextCode, postTextOut, postTextDiag)
	}

	out, diag, code = runSettingsIsolated([]string{"settings", "--json"}, home, env)
	if code != 0 || diag != "" {
		t.Fatalf("post-unset readback: code=%d out=%q diag=%q", code, out, diag)
	}
	readEnv = decodeSettingsJSON(t, out)
	if readEnv.Data.Items[0].Value != "auto" || readEnv.Data.Items[0].SourceType != "default" ||
		readEnv.Data.Items[1].Value != "warn" || readEnv.Data.Items[1].SourceType != "default" ||
		readEnv.Data.Items[2].Value != float64(0) || readEnv.Data.Items[2].SourceType != "default" ||
		readEnv.Data.Items[3].Value != "auto" || readEnv.Data.Items[3].SourceType != "default" ||
		readEnv.Data.Items[4].Value != float64(10) || readEnv.Data.Items[4].SourceType != "default" ||
		readEnv.Data.Items[5].Value != "ssh" || readEnv.Data.Items[5].SourceType != "default" ||
		readEnv.Data.Items[6].Value != true || readEnv.Data.Items[6].SourceType != "default" ||
		readEnv.Data.Items[7].Value != true || readEnv.Data.Items[7].SourceType != "default" ||
		readEnv.Data.Items[8].Value != false || readEnv.Data.Items[8].SourceType != "default" ||
		readEnv.Data.Items[9].Value != "auto" || readEnv.Data.Items[9].SourceType != "default" ||
		readEnv.Data.Items[10].Value != "json" || readEnv.Data.Items[10].Source != "--json" || readEnv.Data.Items[10].SourceType != "flag" ||
		readEnv.Data.Items[11].Value != true || readEnv.Data.Items[11].SourceType != "default" ||
		readEnv.Data.Items[12].Value != filepath.Join(home, ".ssh", "config") || readEnv.Data.Items[12].SourceType != "default" {
		t.Fatalf("post-unset items not restored to defaults: %+v", readEnv.Data.Items)
	}
}

func TestSettingsEditRejectsUnknownKeysInvalidValuesAndUsage(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	orig := "color = \"auto\"\n"
	cfgPath := writeConfigTOML(t, home, orig)

	invalidValueCases := []struct {
		args      []string
		wantCmd   string
		wantInMsg string
	}{
		{[]string{"settings", "set", "unknown_setting", "1"}, "settings set", "color, deprecated, compat, secret_store, backup, ssh, confirm_rm, verify_write, allow_exec, lang, output, update_check, config"},
		{[]string{"settings", "set", "Color", "never"}, "settings set", "color, deprecated, compat, secret_store, backup, ssh, confirm_rm, verify_write, allow_exec, lang, output, update_check, config"},
		{[]string{"settings", "set", "Lang", "zh-CN"}, "settings set", "color, deprecated, compat, secret_store, backup, ssh, confirm_rm, verify_write, allow_exec, lang, output, update_check, config"},
		{[]string{"settings", "set", "Output", "json"}, "settings set", "color, deprecated, compat, secret_store, backup, ssh, confirm_rm, verify_write, allow_exec, lang, output, update_check, config"},
		{[]string{"settings", "set", "Update_Check", "false"}, "settings set", "color, deprecated, compat, secret_store, backup, ssh, confirm_rm, verify_write, allow_exec, lang, output, update_check, config"},
		{[]string{"settings", "set", "Config", "~/work/ssh_config"}, "settings set", "color, deprecated, compat, secret_store, backup, ssh, confirm_rm, verify_write, allow_exec, lang, output, update_check, config"},
		{[]string{"settings", "unset", "unknown_key"}, "settings unset", "color, deprecated, compat, secret_store, backup, ssh, confirm_rm, verify_write, allow_exec, lang, output, update_check, config"},
		{[]string{"settings", "set", "color", "red"}, "settings set", "auto, always, never"},
		{[]string{"settings", "set", "deprecated", "ignore"}, "settings set", "warn, silent, error"},
		{[]string{"settings", "set", "compat", "2"}, "settings set", "0, 1"},
		{[]string{"settings", "set", "compat", "true"}, "settings set", "0, 1"},
		{[]string{"settings", "set", "compat", ""}, "settings set", "0, 1"},
		{[]string{"settings", "set", "secret_store", "plaintext"}, "settings set", "auto, keyring, file, pass"},
		{[]string{"settings", "set", "secret_store", ""}, "settings set", "auto, keyring, file, pass"},
		{[]string{"settings", "set", "backup", "0"}, "settings set", "100"},
		{[]string{"settings", "set", "backup", "101"}, "settings set", "100"},
		{[]string{"settings", "set", "backup", "abc"}, "settings set", "100"},
		{[]string{"settings", "set", "backup", "03"}, "settings set", "100"},
		{[]string{"settings", "set", "ssh", ""}, "settings set", "ssh"},
		{[]string{"settings", "set", "ssh", "   "}, "settings set", "ssh"},
		{[]string{"settings", "set", "ssh", "a\nb"}, "settings set", "ssh"},
		{[]string{"settings", "set", "confirm_rm", "yes"}, "settings set", "true, false"},
		{[]string{"settings", "set", "confirm_rm", "0"}, "settings set", "true, false"},
		{[]string{"settings", "set", "confirm_rm", "TRUE"}, "settings set", "true, false"},
		{[]string{"settings", "set", "verify_write", "yes"}, "settings set", "true, false"},
		{[]string{"settings", "set", "verify_write", "1"}, "settings set", "true, false"},
		{[]string{"settings", "set", "verify_write", "True"}, "settings set", "true, false"},
		{[]string{"settings", "set", "verify_write", ""}, "settings set", "true, false"},
		{[]string{"settings", "set", "allow_exec", "no"}, "settings set", "true, false"},
		{[]string{"settings", "set", "allow_exec", "0"}, "settings set", "true, false"},
		{[]string{"settings", "set", "allow_exec", "FALSE"}, "settings set", "true, false"},
		{[]string{"settings", "set", "lang", "fr"}, "settings set", "auto, en, zh-CN"},
		{[]string{"settings", "set", "lang", "zh-TW"}, "settings set", "auto, en, zh-CN"},
		{[]string{"settings", "set", "lang", "ja"}, "settings set", "auto, en, zh-CN"},
		{[]string{"settings", "set", "lang", ""}, "settings set", "auto, en, zh-CN"},
		{[]string{"settings", "set", "lang", "   "}, "settings set", "auto, en, zh-CN"},
		{[]string{"settings", "set", "lang", "zh-CN "}, "settings set", "auto, en, zh-CN"},
		{[]string{"settings", "set", "output", "xml"}, "settings set", "text, json"},
		{[]string{"settings", "set", "output", "JSON"}, "settings set", "text, json"},
		{[]string{"settings", "set", "output", "Text"}, "settings set", "text, json"},
		{[]string{"settings", "set", "output", " json "}, "settings set", "text, json"},
		{[]string{"settings", "set", "output", ""}, "settings set", "text, json"},
		{[]string{"settings", "set", "update_check", "yes"}, "settings set", "true, false"},
		{[]string{"settings", "set", "update_check", "1"}, "settings set", "true, false"},
		{[]string{"settings", "set", "update_check", "False"}, "settings set", "true, false"},
		{[]string{"settings", "set", "update_check", ""}, "settings set", "true, false"},
		{[]string{"settings", "set", "config", ""}, "settings set", "config"},
		{[]string{"settings", "set", "config", "   "}, "settings set", "config"},
		{[]string{"settings", "set", "config", "~/a\nb"}, "settings set", "config"},
		{[]string{"settings", "set", "config", "~/a\x00b"}, "settings set", "config"},
	}

	for _, lang := range []string{"en", "zh-CN"} {
		for _, tc := range invalidValueCases {
			// Text mode.
			out, diag, code := runSettingsIsolated(tc.args, home, map[string]string{"SSHC_LANG": lang})
			if code != 2 || out != "" || diag == "" || !strings.Contains(diag, tc.wantInMsg) {
				t.Fatalf("text %s %v: code=%d out=%q diag=%q (want %q)", lang, tc.args, code, out, diag, tc.wantInMsg)
			}
			// JSON mode.
			jArgs := append(append([]string(nil), tc.args...), "--json")
			jOut, jDiag, jCode := runSettingsIsolated(jArgs, home, map[string]string{"SSHC_LANG": lang, "CLICOLOR_FORCE": "1"})
			if jCode != 2 || jDiag != "" {
				t.Fatalf("json %s %v: code=%d out=%q diag=%q", lang, jArgs, jCode, jOut, jDiag)
			}
			env := decodeSettingsEditJSON(t, jOut, tc.wantCmd)
			if env.OK || env.Data != nil || env.Error == nil || env.Error.Code != "invalid_value" || !strings.Contains(env.Error.Message, tc.wantInMsg) || len(env.Warnings) != 0 {
				t.Fatalf("json %s %v unexpected error envelope: %+v", lang, jArgs, env)
			}
		}
	}

	// Usage errors: missing/extra args and unknown flags.
	usageCases := []struct {
		args    []string
		wantCmd string
	}{
		{[]string{"settings", "set"}, "settings set"},
		{[]string{"settings", "set", "color"}, "settings set"},
		{[]string{"settings", "set", "color", "never", "extra"}, "settings set"},
		{[]string{"settings", "unset"}, "settings unset"},
		{[]string{"settings", "unset", "color", "extra"}, "settings unset"},
		{[]string{"settings", "set", "color", "never", "--bogus"}, "settings set"},
		{[]string{"settings", "unset", "color", "--bogus"}, "settings unset"},
		{[]string{"settings", "set", "color", "never", "--output", "xml"}, "settings set"},
		{[]string{"settings", "set", "output"}, "settings set"},
		{[]string{"settings", "set", "output", "json", "extra"}, "settings set"},
		{[]string{"settings", "unset", "output", "extra"}, "settings unset"},
		{[]string{"settings", "set", "output", "json", "--bogus"}, "settings set"},
	}
	for _, lang := range []string{"en", "zh-CN"} {
		for _, tc := range usageCases {
			out, diag, code := runSettingsIsolated(tc.args, home, map[string]string{"SSHC_LANG": lang})
			if code != 2 || out != "" || diag == "" {
				t.Fatalf("usage text %s %v: code=%d out=%q diag=%q", lang, tc.args, code, out, diag)
			}
			if !slices.Contains(tc.args, "--output") {
				jArgs := append(append([]string(nil), tc.args...), "--json")
				jOut, jDiag, jCode := runSettingsIsolated(jArgs, home, map[string]string{"SSHC_LANG": lang})
				if jCode != 2 || jDiag != "" {
					t.Fatalf("usage json %s %v: code=%d out=%q diag=%q", lang, jArgs, jCode, jOut, jDiag)
				}
				env := decodeSettingsEditJSON(t, jOut, tc.wantCmd)
				if env.OK || env.Data != nil || env.Error == nil || env.Error.Code != "invalid_usage" || len(env.Warnings) != 0 {
					t.Fatalf("usage json %s %v envelope = %+v", lang, jArgs, env)
				}
			}
		}
	}

	// File remained byte-for-byte unchanged and no backup directory was created.
	got, err := os.ReadFile(cfgPath)
	if err != nil || string(got) != orig {
		t.Fatalf("config.toml altered on error: got=%q err=%v", string(got), err)
	}
	if _, err := os.Stat(filepath.Join(home, ".local")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("error calls unexpectedly created ~/.local: %v", err)
	}
}

func TestSettingsEditLosslessRoundTripRepairAndInvalidConfig(t *testing.T) {
	t.Parallel()

	t.Run("lossless_replace_insert_before_table_unset_and_idempotent", func(t *testing.T) {
		home := t.TempDir()
		initial := "\xef\xbb\xbf# top comment\r\n\r\n  color  =  \"auto\"  # keep\r\nunknown_key = true\r\n\r\n# future\r\n[future]\r\nflag = 1\r\n"
		cfgPath := writeConfigTOML(t, home, initial)
		env := map[string]string{"SSHC_LANG": "en"}

		// 1. Replace color in place.
		if out, diag, code := runSettingsIsolated([]string{"settings", "set", "color", "never"}, home, env); code != 0 || diag != "" || !strings.Contains(out, ui.SymbolSuccess) {
			t.Fatalf("replace color: code=%d out=%q diag=%q", code, out, diag)
		}
		want1 := "\xef\xbb\xbf# top comment\r\n\r\n  color  =  \"never\"  # keep\r\nunknown_key = true\r\n\r\n# future\r\n[future]\r\nflag = 1\r\n"
		if b, _ := os.ReadFile(cfgPath); string(b) != want1 {
			t.Fatalf("after replace:\ngot:  %q\nwant: %q", string(b), want1)
		}

		// 2. Insert absent deprecated before first table.
		if out, diag, code := runSettingsIsolated([]string{"settings", "set", "deprecated", "error"}, home, env); code != 0 || diag != "" {
			t.Fatalf("insert deprecated: code=%d out=%q diag=%q", code, out, diag)
		}
		want2 := "\xef\xbb\xbf# top comment\r\n\r\n  color  =  \"never\"  # keep\r\nunknown_key = true\r\ndeprecated = \"error\"\r\n\r\n# future\r\n[future]\r\nflag = 1\r\n"
		if b, _ := os.ReadFile(cfgPath); string(b) != want2 {
			t.Fatalf("after insert:\ngot:  %q\nwant: %q", string(b), want2)
		}

		// 3. Idempotent re-set color never -> changed: false, backup: null, zero writes.
		infoBefore, err := os.Stat(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		jOut, jDiag, jCode := runSettingsIsolated([]string{"settings", "set", "color", "never", "--json"}, home, env)
		if jCode != 0 || jDiag != "" {
			t.Fatalf("idempotent set: code=%d out=%q diag=%q", jCode, jOut, jDiag)
		}
		parsed := decodeSettingsEditJSON(t, jOut, "settings set")
		if !parsed.OK || parsed.Data.Changed || parsed.Data.Backup != nil || parsed.Data.Old != "never" || parsed.Data.New != "never" {
			t.Fatalf("idempotent set envelope = %+v", parsed)
		}
		infoAfter, _ := os.Stat(cfgPath)
		if !os.SameFile(infoBefore, infoAfter) {
			t.Fatalf("idempotent set replaced file on disk")
		}

		// 4. Unset deprecated removes only that line.
		if out, diag, code := runSettingsIsolated([]string{"settings", "unset", "deprecated"}, home, env); code != 0 || diag != "" || !strings.Contains(out, "warn") {
			t.Fatalf("unset deprecated: code=%d out=%q diag=%q", code, out, diag)
		}
		if b, _ := os.ReadFile(cfgPath); string(b) != want1 {
			t.Fatalf("after unset:\ngot:  %q\nwant: %q", string(b), want1)
		}

		// 5. Idempotent re-unset deprecated -> changed: false, backup: null.
		jOut, jDiag, jCode = runSettingsIsolated([]string{"settings", "unset", "deprecated", "--json"}, home, env)
		if jCode != 0 || jDiag != "" {
			t.Fatalf("idempotent unset: code=%d out=%q diag=%q", jCode, jOut, jDiag)
		}
		parsed = decodeSettingsEditJSON(t, jOut, "settings unset")
		if !parsed.OK || parsed.Data.Changed || parsed.Data.Backup != nil || parsed.Data.Old != nil || parsed.Data.New != nil {
			t.Fatalf("idempotent unset envelope = %+v", parsed)
		}
	})

	t.Run("repair_invalid_single_key_in_valid_toml_without_stale_warnings", func(t *testing.T) {
		home := t.TempDir()
		cfgPath := writeConfigTOML(t, home, "color = \"red\" # typo\ncompat = \"1\"\nunknown_key = true\n")

		jOut, jDiag, jCode := runSettingsIsolated([]string{"settings", "set", "color", "never", "--json"}, home, map[string]string{"SSHC_LANG": "en"})
		if jCode != 0 || jDiag != "" {
			t.Fatalf("repair color: code=%d out=%q diag=%q", jCode, jOut, jDiag)
		}
		parsed := decodeSettingsEditJSON(t, jOut, "settings set")
		if !parsed.OK || !parsed.Data.Changed || parsed.Data.Old != "red" || parsed.Data.New != "never" || len(parsed.Warnings) != 0 {
			t.Fatalf("repair color envelope = %+v", parsed)
		}

		// Text mode repair of compat must emit empty stderr (no stale old-value warning).
		out, diag, code := runSettingsIsolated([]string{"settings", "set", "compat", "1"}, home, map[string]string{"SSHC_LANG": "zh-CN"})
		if code != 0 || diag != "" || !strings.Contains(out, "compat") {
			t.Fatalf("repair compat text: code=%d out=%q diag=%q", code, out, diag)
		}
		got, _ := os.ReadFile(cfgPath)
		want := "color = \"never\" # typo\ncompat = 1\nunknown_key = true\n"
		if string(got) != want {
			t.Fatalf("after repairs:\ngot:  %q\nwant: %q", string(got), want)
		}
	})

	t.Run("reject_syntax_error_and_table_or_dotted_conflict_with_exit_3", func(t *testing.T) {
		cases := []struct {
			name     string
			content  string
			wantLine string
		}{
			{"syntax_unclosed_array", "deprecated = \"warn\"\ncolor = [unclosed\n", "2"},
			{"syntax_duplicate_key", "color = \"auto\"\ncolor = \"never\"\n", "2"},
			{"table_conflict", "[color]\nmode = \"auto\"\n", ""},
			{"dotted_key_conflict", "color.mode = \"auto\"\n", ""},
		}
		for _, tc := range cases {
			home := t.TempDir()
			cfgPath := writeConfigTOML(t, home, tc.content)

			for _, lang := range []string{"en", "zh-CN"} {
				for _, cmdArgs := range [][]string{
					{"settings", "set", "color", "never"},
					{"settings", "set", "color", "never", "--dry-run"},
					{"settings", "unset", "color"},
				} {
					wantCmd := "settings " + cmdArgs[1]
					// Text mode: exit 3, stderr only, no contradictory "using defaults" warning.
					out, diag, code := runSettingsIsolated(cmdArgs, home, map[string]string{"SSHC_LANG": lang})
					if code != 3 || out != "" || diag == "" {
						t.Fatalf("%s text %s %v: code=%d out=%q diag=%q", tc.name, lang, cmdArgs, code, out, diag)
					}
					if strings.Contains(diag, "using defaults") || strings.Contains(diag, "已使用默认值") {
						t.Fatalf("%s text leaked contradictory fallback warning: %q", tc.name, diag)
					}
					if tc.wantLine != "" && !strings.Contains(diag, tc.wantLine) {
						t.Fatalf("%s text missing line %s: %q", tc.name, tc.wantLine, diag)
					}

					// JSON mode: exit 3, invalid_config, empty stderr, warnings == [].
					jArgs := append(append([]string(nil), cmdArgs...), "--json")
					jOut, jDiag, jCode := runSettingsIsolated(jArgs, home, map[string]string{"SSHC_LANG": lang})
					if jCode != 3 || jDiag != "" {
						t.Fatalf("%s json %s %v: code=%d out=%q diag=%q", tc.name, lang, jArgs, jCode, jOut, jDiag)
					}
					parsed := decodeSettingsEditJSON(t, jOut, wantCmd)
					if parsed.OK || parsed.Data != nil || parsed.Error == nil || parsed.Error.Code != "invalid_config" || len(parsed.Warnings) != 0 {
						t.Fatalf("%s json %s unexpected envelope: %+v", tc.name, lang, parsed)
					}
				}
			}

			// File byte-for-byte unchanged, no backups created.
			if b, _ := os.ReadFile(cfgPath); string(b) != tc.content {
				t.Fatalf("%s modified config.toml: %q", tc.name, string(b))
			}
			if _, err := os.Stat(filepath.Join(home, ".local")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("%s created backups directory", tc.name)
			}
		}
	})
}

func TestSettingsEditPrivateCreationBackupIsolationSymlinkAndUndoCoexistence(t *testing.T) {
	home := isolateCleanEnv(t)
	t.Setenv("PATH", home) // No system ssh.
	t.Setenv("APPDATA", filepath.Join(home, "AppData", "Roaming"))

	// Plant decoys in Windows AppData and macOS Application Support.
	for _, decoy := range []string{
		filepath.Join(home, "AppData", "Roaming", "sshc", "config.toml"),
		filepath.Join(home, "Library", "Application Support", "sshc", "config.toml"),
	} {
		if err := os.MkdirAll(filepath.Dir(decoy), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(decoy, []byte("color = \"always\"\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Add an SSH host so sshc undo has an active history entry in ~/.local/state/sshc/backups/.
	if out, diag, code := invoke("add", "demo", "--hostname", "10.0.0.1"); code != 0 || !strings.Contains(diag, "verify_skipped") {
		t.Fatalf("add demo: code=%d out=%q diag=%q", code, out, diag)
	}

	// 2. First-time settings set creates ~/.config/sshc (0700) & config.toml (0600), backup=null.
	jOut, jDiag, jCode := invoke("settings", "set", "color", "never", "--json")
	if jCode != 0 || jDiag != "" {
		t.Fatalf("first settings set: code=%d out=%q diag=%q", jCode, jOut, jDiag)
	}
	env1 := decodeSettingsEditJSON(t, jOut, "settings set")
	if !env1.OK || !env1.Data.Changed || env1.Data.Backup != nil {
		t.Fatalf("first settings set envelope = %+v", env1)
	}
	cfgPath := filepath.Join(home, ".config", "sshc", "config.toml")
	if runtime.GOOS != "windows" {
		if di, err := os.Stat(filepath.Dir(cfgPath)); err != nil || di.Mode().Perm() != 0700 {
			t.Fatalf("config dir mode = %v err=%v, want 0700", di.Mode().Perm(), err)
		}
		if fi, err := os.Stat(cfgPath); err != nil || fi.Mode().Perm() != 0600 {
			t.Fatalf("config file mode = %v err=%v, want 0600", fi.Mode().Perm(), err)
		}
	}

	// 3. Replace config.toml with symlink to BOM+CRLF target with custom mode 0640, then edit.
	target := filepath.Join(filepath.Dir(cfgPath), "real.toml")
	origBytes := []byte("\xef\xbb\xbfcolor = \"never\"\r\n")
	if err := os.WriteFile(target, origBytes, 0640); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(cfgPath); err != nil {
		t.Fatal(err)
	}
	isSymlink := os.Symlink(target, cfgPath) == nil
	if !isSymlink {
		if err := os.WriteFile(cfgPath, origBytes, 0640); err != nil {
			t.Fatal(err)
		}
		target = cfgPath
	}
	beforePerms, err := safewrite.Permissions(target)
	if err != nil {
		t.Fatal(err)
	}

	jOut2, jDiag2, jCode2 := invoke("settings", "set", "compat", "1", "--json")
	if jCode2 != 0 || jDiag2 != "" {
		t.Fatalf("second settings set: code=%d out=%q diag=%q", jCode2, jOut2, jDiag2)
	}
	env2 := decodeSettingsEditJSON(t, jOut2, "settings set")
	if !env2.OK || !env2.Data.Changed || env2.Data.Backup == nil {
		t.Fatalf("second settings set envelope = %+v", env2)
	}
	wantBackupDir, err := safewrite.Canonical(filepath.Join(home, ".local", "state", "sshc", "backups", "settings"))
	if err != nil {
		t.Fatal(err)
	}
	if !safewrite.Under(wantBackupDir, *env2.Data.Backup) {
		t.Fatalf("backup %q not under %q", *env2.Data.Backup, wantBackupDir)
	}
	if b, err := os.ReadFile(*env2.Data.Backup); err != nil || !bytes.Equal(b, origBytes) {
		t.Fatalf("backup bytes mismatch: err=%v got=%q", err, string(b))
	}
	if isSymlink {
		if link, err := os.Readlink(cfgPath); err != nil || link != target {
			t.Fatalf("symlink broken: link=%q err=%v", link, err)
		}
	}
	if afterPerms, err := safewrite.Permissions(target); err != nil || afterPerms != beforePerms {
		t.Fatalf("permissions changed: before=%q after=%q err=%v", beforePerms, afterPerms, err)
	}

	// 4. Verify `sshc undo` still cleanly undoes only the SSH config host edit and leaves config.toml intact!
	if out, diag, code := invoke("undo"); code != 0 || diag != "" {
		t.Fatalf("sshc undo after settings set failed: code=%d out=%q diag=%q", code, out, diag)
	}
	gotCfg, err := os.ReadFile(target)
	if err != nil || string(gotCfg) != "\xef\xbb\xbfcolor = \"never\"\r\ncompat = 1\r\n" {
		t.Fatalf("sshc undo unexpectedly altered config.toml: %q err=%v", string(gotCfg), err)
	}
}

func TestSettingsEditDryRunZeroSideEffects(t *testing.T) {
	t.Parallel()

	// 1. Missing config.toml: --dry-run creates nothing.
	missingHome := t.TempDir()
	for _, lang := range []string{"en", "zh-CN"} {
		out, diag, code := runSettingsIsolated([]string{"settings", "set", "color", "never", "--dry-run"}, missingHome, map[string]string{"SSHC_LANG": lang})
		if code != 0 || diag != "" || !strings.Contains(out, `+color = "never"`) {
			t.Fatalf("dry-run missing text %s: code=%d out=%q diag=%q", lang, code, out, diag)
		}
		jOut, jDiag, jCode := runSettingsIsolated([]string{"settings", "set", "color", "never", "--dry-run", "--json"}, missingHome, map[string]string{"SSHC_LANG": lang})
		if jCode != 0 || jDiag != "" {
			t.Fatalf("dry-run missing json %s: code=%d out=%q diag=%q", lang, jCode, jOut, jDiag)
		}
		parsed := decodeSettingsEditJSON(t, jOut, "settings set")
		if !parsed.OK || parsed.Data.Changed || !parsed.Data.DryRun || parsed.Data.Backup != nil || parsed.Data.Diff == nil || !strings.Contains(*parsed.Data.Diff, `+color = "never"`) {
			t.Fatalf("dry-run missing json envelope = %+v", parsed)
		}
	}
	if entries, err := os.ReadDir(missingHome); err != nil || len(entries) != 0 {
		t.Fatalf("dry-run created files in missingHome: entries=%v err=%v", entries, err)
	}

	// 2. Existing file: set, unset, and no-op --dry-run leave file byte-for-byte untouched.
	home := t.TempDir()
	orig := "color = \"auto\"\n"
	cfgPath := writeConfigTOML(t, home, orig)

	for _, args := range [][]string{
		{"settings", "set", "color", "never", "--dry-run", "--json"},
		{"settings", "unset", "color", "--dry-run", "--json"},
		{"settings", "set", "color", "auto", "--dry-run", "--json"},
	} {
		jOut, jDiag, jCode := runSettingsIsolated(args, home, map[string]string{"SSHC_LANG": "en"})
		if jCode != 0 || jDiag != "" {
			t.Fatalf("dry-run %v: code=%d out=%q diag=%q", args, jCode, jOut, jDiag)
		}
		parsed := decodeSettingsEditJSON(t, jOut, "settings "+args[1])
		if !parsed.OK || parsed.Data.Changed || !parsed.Data.DryRun || parsed.Data.Backup != nil || parsed.Data.Diff == nil {
			t.Fatalf("dry-run %v envelope = %+v", args, parsed)
		}
	}
	if b, _ := os.ReadFile(cfgPath); string(b) != orig {
		t.Fatalf("dry-run altered config.toml: %q", string(b))
	}
	if _, err := os.Stat(filepath.Join(home, ".local")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("dry-run created ~/.local")
	}
}

func TestSettingsEditReadWriteAndConcurrentErrorMappings(t *testing.T) {
	t.Parallel()

	// 1. read_failed: missing home + no XDG_CONFIG_HOME.
	jOut, jDiag, jCode := runSettingsIsolated([]string{"settings", "set", "color", "never", "--json"}, "", map[string]string{"SSHC_LANG": "en"}, func(rc *runConfig) {
		rc.userHomeDir = func() (string, error) { return "", errors.New("$HOME not defined") }
	})
	if jCode != 1 || jDiag != "" {
		t.Fatalf("missing home json: code=%d out=%q diag=%q", jCode, jOut, jDiag)
	}
	if env := decodeSettingsEditJSON(t, jOut, "settings set"); env.OK || env.Error == nil || env.Error.Code != "read_failed" {
		t.Fatalf("missing home envelope = %+v", env)
	}

	// 2. read_failed: config.toml is a directory.
	dirHome := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dirHome, ".config", "sshc", "config.toml"), 0700); err != nil {
		t.Fatal(err)
	}
	jOut, jDiag, jCode = runSettingsIsolated([]string{"settings", "unset", "color", "--json"}, dirHome, map[string]string{"SSHC_LANG": "zh-CN"})
	if jCode != 1 || jDiag != "" {
		t.Fatalf("dir config json: code=%d out=%q diag=%q", jCode, jOut, jDiag)
	}
	if env := decodeSettingsEditJSON(t, jOut, "settings unset"); env.OK || env.Error == nil || env.Error.Code != "read_failed" {
		t.Fatalf("dir config envelope = %+v", env)
	}

	// 3. write_failed: XDG_STATE_HOME overlaps ~/.ssh.
	sshHome := t.TempDir()
	sshDir := filepath.Join(sshHome, ".ssh")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatal(err)
	}
	jOut, jDiag, jCode = runSettingsIsolated([]string{"settings", "set", "color", "never", "--json"}, sshHome, map[string]string{
		"SSHC_LANG":      "en",
		"XDG_STATE_HOME": sshDir,
	})
	if jCode != 1 || jDiag != "" {
		t.Fatalf("backup in ~/.ssh json: code=%d out=%q diag=%q", jCode, jOut, jDiag)
	}
	if env := decodeSettingsEditJSON(t, jOut, "settings set"); env.OK || env.Error == nil || env.Error.Code != "write_failed" {
		t.Fatalf("backup in ~/.ssh envelope = %+v", env)
	}

	// 4. write_failed: read-only config directory on Unix.
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		roHome := t.TempDir()
		cfgDir := filepath.Join(roHome, ".config", "sshc")
		if err := os.MkdirAll(cfgDir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(cfgDir, 0500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(cfgDir, 0700) })

		jOut, jDiag, jCode = runSettingsIsolated([]string{"settings", "set", "color", "never", "--json"}, roHome, map[string]string{"SSHC_LANG": "en"})
		if jCode != 1 || jDiag != "" {
			t.Fatalf("readonly dir json: code=%d out=%q diag=%q", jCode, jOut, jDiag)
		}
		if env := decodeSettingsEditJSON(t, jOut, "settings set"); env.OK || env.Error == nil || env.Error.Code != "write_failed" {
			t.Fatalf("readonly dir envelope = %+v", env)
		}
	}

	// 5. concurrent_modification mapping produces exit 1 and bilingual messages.
	for _, lang := range []string{"en", "zh-CN"} {
		ce := mapSettingsError(options{lang: lang}, "settings set", &settings.Error{
			Code: "concurrent_modification",
			Path: "/tmp/config.toml",
		})
		if ce.exitCode != 1 || ce.code != "concurrent_modification" || ce.message == "" {
			t.Fatalf("concurrent_modification %s mapping = %+v", lang, ce)
		}
	}
}

func TestSettingsEditHigherPriorityOverridesTextJSONAndDryRun(t *testing.T) {
	t.Parallel()

	envCfgPath := filepath.Join(t.TempDir(), "env_ssh")
	flagCfgPath := filepath.Join(t.TempDir(), "flag_ssh")
	cases := []struct {
		name       string
		args       []string
		env        map[string]string
		wantSource string
		wantVal    string
	}{
		{
			name:       "no_color_overrides_set_color_always",
			args:       []string{"settings", "set", "color", "always"},
			env:        map[string]string{"NO_COLOR": "1"},
			wantSource: "NO_COLOR",
			wantVal:    "never",
		},
		{
			name:       "cli_color_flag_overrides_set_color_never",
			args:       []string{"settings", "set", "color", "never", "--color=always"},
			env:        map[string]string{},
			wantSource: "--color",
			wantVal:    "always",
		},
		{
			name:       "clicolor_force_overrides_set_color_never",
			args:       []string{"settings", "set", "color", "never"},
			env:        map[string]string{"CLICOLOR_FORCE": "1"},
			wantSource: "CLICOLOR_FORCE",
			wantVal:    "always",
		},
		{
			name:       "force_color_overrides_set_color_never",
			args:       []string{"settings", "set", "color", "never"},
			env:        map[string]string{"FORCE_COLOR": "1"},
			wantSource: "FORCE_COLOR",
			wantVal:    "always",
		},
		{
			name:       "sshc_deprecated_overrides_set_deprecated_error",
			args:       []string{"settings", "set", "deprecated", "error"},
			env:        map[string]string{"SSHC_DEPRECATED": "silent"},
			wantSource: "SSHC_DEPRECATED",
			wantVal:    "silent",
		},
		{
			name:       "sshc_compat_overrides_set_compat_0",
			args:       []string{"settings", "set", "compat", "0"},
			env:        map[string]string{"SSHC_COMPAT": "1"},
			wantSource: "SSHC_COMPAT",
			wantVal:    "1",
		},
		{
			name:       "sshc_secret_store_overrides_set_secret_store_file",
			args:       []string{"settings", "set", "secret_store", "file"},
			env:        map[string]string{"SSHC_SECRET_STORE": "pass"},
			wantSource: "SSHC_SECRET_STORE",
			wantVal:    "pass",
		},
		{
			name:       "sshc_lang_overrides_set_lang_zh_cn",
			args:       []string{"settings", "set", "lang", "zh-CN"},
			env:        map[string]string{"SSHC_LANG": "en"},
			wantSource: "SSHC_LANG",
			wantVal:    "en",
		},
		{
			name:       "cli_lang_flag_overrides_set_lang_zh_cn",
			args:       []string{"settings", "set", "lang", "zh-CN", "--lang", "en"},
			env:        nil,
			wantSource: "--lang",
			wantVal:    "en",
		},
		{
			name:       "no_color_overrides_unset_color",
			args:       []string{"settings", "unset", "color"},
			env:        map[string]string{"NO_COLOR": "1"},
			wantSource: "NO_COLOR",
			wantVal:    "never",
		},
		{
			name:       "sshc_lang_overrides_unset_lang",
			args:       []string{"settings", "unset", "lang"},
			env:        map[string]string{"SSHC_LANG": "en"},
			wantSource: "SSHC_LANG",
			wantVal:    "en",
		},
		{
			name:       "sshc_no_update_check_overrides_set_update_check_true",
			args:       []string{"settings", "set", "update_check", "true"},
			env:        map[string]string{"SSHC_NO_UPDATE_CHECK": "1"},
			wantSource: "SSHC_NO_UPDATE_CHECK",
			wantVal:    "false",
		},
		{
			name:       "sshc_no_update_check_overrides_unset_update_check",
			args:       []string{"settings", "unset", "update_check"},
			env:        map[string]string{"SSHC_NO_UPDATE_CHECK": "1"},
			wantSource: "SSHC_NO_UPDATE_CHECK",
			wantVal:    "false",
		},
		{
			name:       "sshc_config_overrides_set_config",
			args:       []string{"settings", "set", "config", "~/work/ssh_config"},
			env:        map[string]string{"SSHC_CONFIG": envCfgPath},
			wantSource: "SSHC_CONFIG",
			wantVal:    envCfgPath,
		},
		{
			name:       "cli_config_flag_overrides_set_config",
			args:       []string{"settings", "set", "config", "~/work/ssh_config", "--config", flagCfgPath},
			env:        map[string]string{"SSHC_CONFIG": envCfgPath},
			wantSource: "--config",
			wantVal:    flagCfgPath,
		},
		{
			name:       "sshc_config_overrides_unset_config",
			args:       []string{"settings", "unset", "config"},
			env:        map[string]string{"SSHC_CONFIG": envCfgPath},
			wantSource: "SSHC_CONFIG",
			wantVal:    envCfgPath,
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			wantCmd := "settings " + tc.args[1]

			for _, lang := range []string{"en", "zh-CN"} {
				// Text commit: writes to config.toml and prints override notice on stderr.
				homeText := t.TempDir()
				if tc.args[1] == "unset" {
					writeConfigTOML(t, homeText, "color = \"always\"\nlang = \"zh-CN\"\nupdate_check = true\nconfig = \"~/work/ssh_config\"\n")
				}
				env := map[string]string{"SSHC_LANG": lang}
				for k, v := range tc.env {
					env[k] = v
				}
				out, diag, code := runSettingsIsolated(tc.args, homeText, env)
				if code != 0 || out == "" || !strings.Contains(diag, ui.SymbolWarning) || !strings.Contains(diag, tc.wantSource) || !strings.Contains(diag, tc.wantVal) {
					t.Fatalf("text %s: code=%d out=%q diag=%q", lang, code, out, diag)
				}

				// JSON commit + --dry-run: empty stderr, warnings contains setting_overridden.
				homeJSON := t.TempDir()
				if tc.args[1] == "unset" {
					writeConfigTOML(t, homeJSON, "color = \"always\"\nlang = \"zh-CN\"\nupdate_check = true\nconfig = \"~/work/ssh_config\"\n")
				}
				jArgs := append(append([]string(nil), tc.args...), "--json")
				jOut, jDiag, jCode := runSettingsIsolated(jArgs, homeJSON, env)
				if jCode != 0 || jDiag != "" {
					t.Fatalf("json %s: code=%d out=%q diag=%q", lang, jCode, jOut, jDiag)
				}
				parsed := decodeSettingsEditJSON(t, jOut, wantCmd)
				if !parsed.OK || !parsed.Data.Changed || len(parsed.Warnings) != 1 || parsed.Warnings[0].Code != "setting_overridden" || !strings.Contains(parsed.Warnings[0].Message, tc.wantSource) {
					t.Fatalf("json %s envelope = %+v", lang, parsed)
				}

				// --dry-run also reports override warning without writing.
				homeDry := t.TempDir()
				dryArgs := append(append([]string(nil), tc.args...), "--dry-run", "--json")
				dOut, dDiag, dCode := runSettingsIsolated(dryArgs, homeDry, env)
				if dCode != 0 || dDiag != "" {
					t.Fatalf("dry-run json %s: code=%d out=%q diag=%q", lang, dCode, dOut, dDiag)
				}
				dryParsed := decodeSettingsEditJSON(t, dOut, wantCmd)
				if !dryParsed.OK || dryParsed.Data.Changed || !dryParsed.Data.DryRun || len(dryParsed.Warnings) != 1 || dryParsed.Warnings[0].Code != "setting_overridden" {
					t.Fatalf("dry-run json %s envelope = %+v", lang, dryParsed)
				}
			}
		})
	}

	// Output key higher-priority overrides: SSHC_OUTPUT, --json, and --output text.
	t.Run("output_overrides_env_and_flags", func(t *testing.T) {
		t.Parallel()
		for _, lang := range []string{"en", "zh-CN"} {
			// 1. SSHC_OUTPUT=text overrides `settings set output json` (text mode -> stderr warning).
			home1 := t.TempDir()
			out, diag, code := runSettingsIsolated([]string{"settings", "set", "output", "json"}, home1, map[string]string{"SSHC_LANG": lang, "SSHC_OUTPUT": "text"})
			if code != 0 || out == "" || !strings.Contains(diag, ui.SymbolWarning) || !strings.Contains(diag, "SSHC_OUTPUT") || !strings.Contains(diag, "text") {
				t.Fatalf("SSHC_OUTPUT=text override (%s): code=%d out=%q diag=%q", lang, code, out, diag)
			}

			// 2. SSHC_OUTPUT=json overrides `settings set output text` (JSON mode -> warnings[] setting_overridden).
			home2 := t.TempDir()
			jOut, jDiag, jCode := runSettingsIsolated([]string{"settings", "set", "output", "text"}, home2, map[string]string{"SSHC_LANG": lang, "SSHC_OUTPUT": "json"})
			if jCode != 0 || jDiag != "" {
				t.Fatalf("SSHC_OUTPUT=json override (%s): code=%d out=%q diag=%q", lang, jCode, jOut, jDiag)
			}
			parsed2 := decodeSettingsEditJSON(t, jOut, "settings set")
			if !parsed2.OK || len(parsed2.Warnings) != 1 || parsed2.Warnings[0].Code != "setting_overridden" || !strings.Contains(parsed2.Warnings[0].Message, "SSHC_OUTPUT") {
				t.Fatalf("SSHC_OUTPUT=json override (%s) envelope = %+v", lang, parsed2)
			}

			// 3. --json overrides `settings set output text --json` (JSON mode -> warnings[] --json).
			home3 := t.TempDir()
			jOut3, jDiag3, jCode3 := runSettingsIsolated([]string{"settings", "set", "output", "text", "--json"}, home3, map[string]string{"SSHC_LANG": lang})
			if jCode3 != 0 || jDiag3 != "" {
				t.Fatalf("--json override (%s): code=%d out=%q diag=%q", lang, jCode3, jOut3, jDiag3)
			}
			parsed3 := decodeSettingsEditJSON(t, jOut3, "settings set")
			if !parsed3.OK || len(parsed3.Warnings) != 1 || parsed3.Warnings[0].Code != "setting_overridden" || !strings.Contains(parsed3.Warnings[0].Message, "--json") {
				t.Fatalf("--json override (%s) envelope = %+v", lang, parsed3)
			}

			// 4. --output text overrides `settings set output json --output text` and `settings unset output --output text` (text mode -> stderr warning).
			home4 := t.TempDir()
			out4, diag4, code4 := runSettingsIsolated([]string{"settings", "set", "output", "json", "--output", "text"}, home4, map[string]string{"SSHC_LANG": lang})
			if code4 != 0 || out4 == "" || !strings.Contains(diag4, ui.SymbolWarning) || !strings.Contains(diag4, "--output") {
				t.Fatalf("--output text override set (%s): code=%d out=%q diag=%q", lang, code4, out4, diag4)
			}
			out5, diag5, code5 := runSettingsIsolated([]string{"settings", "unset", "output", "--output", "text", "--dry-run"}, home4, map[string]string{"SSHC_LANG": lang})
			if code5 != 0 || out5 == "" || !strings.Contains(diag5, ui.SymbolWarning) || !strings.Contains(diag5, "--output") {
				t.Fatalf("--output text override unset dry-run (%s): code=%d out=%q diag=%q", lang, code5, out5, diag5)
			}
		}
	})
}

func TestSettingsEditJSONEnvelopeParityHelpAndColorDegradation(t *testing.T) {
	t.Parallel()

	// 1. --json, --output json, and SSHC_OUTPUT=json produce byte-identical ANSI-free envelopes.
	for _, mode := range []struct {
		name string
		args []string
		env  map[string]string
	}{
		{"flag_json", []string{"settings", "set", "color", "never", "--dry-run", "--json", "--color=always"}, map[string]string{"SSHC_LANG": "en", "CLICOLOR_FORCE": "1"}},
		{"flag_output_json", []string{"settings", "set", "color", "never", "--dry-run", "--output", "json", "--color=always"}, map[string]string{"SSHC_LANG": "en", "CLICOLOR_FORCE": "1"}},
		{"env_sshc_output", []string{"settings", "set", "color", "never", "--dry-run", "--color=always"}, map[string]string{"SSHC_LANG": "en", "SSHC_OUTPUT": "json", "CLICOLOR_FORCE": "1"}},
	} {
		home := t.TempDir()
		out, diag, code := runSettingsIsolated(mode.args, home, mode.env)
		if code != 0 || diag != "" || strings.Contains(out, "\x1b") {
			t.Fatalf("%s: code=%d out=%q diag=%q", mode.name, code, out, diag)
		}
		parsed := decodeSettingsEditJSON(t, out, "settings set")
		if !parsed.OK || parsed.Data.Key != "color" || parsed.Data.New != "never" || !parsed.Data.DryRun || parsed.Data.Changed || parsed.Data.Backup != nil || parsed.Data.Diff == nil {
			t.Fatalf("%s unexpected envelope: %+v", mode.name, parsed)
		}
	}

	// 2. Bilingual --help (text and JSON) for settings, settings set, settings unset.
	cleanHome := t.TempDir()
	helpChecks := []struct {
		args     []string
		wantName string
		wantEN   string
		wantZH   string
	}{
		{[]string{"settings", "--help"}, "settings", "set", "unset"},
		{[]string{"settings", "set", "--help"}, "set", "--dry-run", "--dry-run"},
		{[]string{"settings", "unset", "--help"}, "unset", "--dry-run", "--dry-run"},
	}
	for _, hc := range helpChecks {
		for _, lang := range []string{"en", "zh-CN"} {
			out, diag, code := runSettingsIsolated(hc.args, cleanHome, map[string]string{"SSHC_LANG": lang})
			wantSub := hc.wantEN
			if lang == "zh-CN" {
				wantSub = hc.wantZH
			}
			if code != 0 || diag != "" || !strings.Contains(out, wantSub) {
				t.Fatalf("help text %s %v: code=%d out=%q diag=%q", lang, hc.args, code, out, diag)
			}
			jArgs := append(append([]string(nil), hc.args...), "--json")
			jOut, jDiag, jCode := runSettingsIsolated(jArgs, cleanHome, map[string]string{"SSHC_LANG": lang, "CLICOLOR_FORCE": "1"})
			if jCode != 0 || jDiag != "" || strings.Contains(jOut, "\x1b") {
				t.Fatalf("help json %s %v: code=%d out=%q diag=%q", lang, jArgs, jCode, jOut, jDiag)
			}
			var payload schema.Envelope[schema.CommandHelpData]
			if err := json.Unmarshal([]byte(jOut), &payload); err != nil || payload.Schema != "sshc/v1" || payload.Command != "help" || !payload.OK || payload.Data == nil || payload.Data.Name != hc.wantName {
				t.Fatalf("help json %s %v payload = %q err=%v", lang, jArgs, jOut, err)
			}
		}
	}

	// 3. Colored TTY vs NO_COLOR/redirected text equivalence after StripANSI.
	ttyHome := t.TempDir()
	plainHome := t.TempDir()
	ttyOut := &fakeTermWriter{fd: 711}
	ttyErr := &fakeTermWriter{fd: 712}
	prober := terminal.NewProber(func(fd int) bool { return fd == 711 || fd == 712 }, nil, nil, nil)
	codeColored := runWithConfig([]string{"settings", "set", "deprecated", "error"}, ttyOut, ttyErr, runConfig{
		getenv:      mapEnv(map[string]string{"SSHC_LANG": "zh-CN", "TERM": "xterm-256color", "SSHC_DEPRECATED": "silent", "CLICOLOR_FORCE": "1"}),
		userHomeDir: func() (string, error) { return ttyHome, nil },
		streamOpts:  ui.StreamOptions{Prober: prober, GOOS: "linux"},
	})
	var plainOut, plainErr bytes.Buffer
	codePlain := runWithConfig([]string{"settings", "set", "deprecated", "error"}, &plainOut, &plainErr, runConfig{
		getenv:      mapEnv(map[string]string{"SSHC_LANG": "zh-CN", "TERM": "xterm-256color", "SSHC_DEPRECATED": "silent", "NO_COLOR": "1"}),
		userHomeDir: func() (string, error) { return plainHome, nil },
		streamOpts:  ui.StreamOptions{Prober: prober, GOOS: "linux"},
	})
	if codeColored != 0 || codePlain != 0 {
		t.Fatalf("color degradation codes: colored=%d plain=%d", codeColored, codePlain)
	}
	if !strings.Contains(ttyOut.String(), "\x1b[") || !strings.Contains(ttyErr.String(), "\x1b[") {
		t.Fatalf("expected ANSI on TTY with CLICOLOR_FORCE: out=%q err=%q", ttyOut.String(), ttyErr.String())
	}
	if strings.Contains(plainOut.String(), "\x1b") || strings.Contains(plainErr.String(), "\x1b") {
		t.Fatalf("unexpected ANSI under NO_COLOR=1: out=%q err=%q", plainOut.String(), plainErr.String())
	}
	if ui.StripANSI(ttyOut.String()) != plainOut.String() || ui.StripANSI(ttyErr.String()) != plainErr.String() {
		t.Fatalf("stripped colored text != plain text:\nout colored=%q plain=%q\nerr colored=%q plain=%q",
			ui.StripANSI(ttyOut.String()), plainOut.String(), ui.StripANSI(ttyErr.String()), plainErr.String())
	}
}

func TestSettingsSetLangAliasesIdempotencyDryRunAndSystemLocaleNoOverride(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	env := map[string]string{"LANG": "en_US.UTF-8"}

	// 1. --dry-run writes nothing to disk and previews canonical "zh-CN".
	dOut, dDiag, dCode := runSettingsIsolated([]string{"settings", "set", "lang", "zh-Hans", "--dry-run", "--json"}, home, env)
	if dCode != 0 || dDiag != "" {
		t.Fatalf("dry-run lang: code=%d out=%q diag=%q", dCode, dOut, dDiag)
	}
	dEnv := decodeSettingsEditJSON(t, dOut, "settings set")
	if !dEnv.OK || dEnv.Data.Changed || !dEnv.Data.DryRun || dEnv.Data.New != "zh-CN" || dEnv.Data.Backup != nil || dEnv.Data.Diff == nil || !strings.Contains(*dEnv.Data.Diff, `+lang = "zh-CN"`) || len(dEnv.Warnings) != 0 {
		t.Fatalf("unexpected dry-run envelope: %+v", dEnv)
	}
	if _, err := os.Stat(filepath.Join(home, ".config")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("--dry-run created ~/.config: %v", err)
	}

	// 2. Setting alias writes canonical "zh-CN" and makes subsequent `sshc ls` speak Chinese (no setting_overridden despite LANG=en_US.UTF-8).
	out, diag, code := runSettingsIsolated([]string{"settings", "set", "lang", "zh", "--json"}, home, env)
	if code != 0 || diag != "" {
		t.Fatalf("set lang zh: code=%d out=%q diag=%q", code, out, diag)
	}
	setEnv := decodeSettingsEditJSON(t, out, "settings set")
	if !setEnv.OK || !setEnv.Data.Changed || setEnv.Data.New != "zh-CN" || len(setEnv.Warnings) != 0 {
		t.Fatalf("set lang zh envelope = %+v", setEnv)
	}
	lsOut, lsDiag, lsCode := runSettingsIsolated([]string{"ls"}, home, env)
	if lsCode != 0 || lsDiag != "" || !strings.Contains(lsOut, "还没有 ~/.ssh/config") {
		t.Fatalf("sshc ls after settings set lang zh: code=%d out=%q diag=%q", lsCode, lsOut, lsDiag)
	}

	// 3. Hand-edited BOM+CRLF alias `lang = "zh_CN"` -> `settings set lang zh-CN` is idempotent (changed: false, bytes preserved).
	initial := "\xef\xbb\xbf# note\r\n  lang  =  \"zh_CN\"  # keep\r\n"
	cfgPath := writeConfigTOML(t, home, initial)
	iOut, iDiag, iCode := runSettingsIsolated([]string{"settings", "set", "lang", "zh-CN", "--json"}, home, env)
	if iCode != 0 || iDiag != "" {
		t.Fatalf("idempotent alias set: code=%d out=%q diag=%q", iCode, iOut, iDiag)
	}
	iEnv := decodeSettingsEditJSON(t, iOut, "settings set")
	if !iEnv.OK || iEnv.Data.Changed || iEnv.Data.Old != "zh-CN" || iEnv.Data.New != "zh-CN" || iEnv.Data.Backup != nil || len(iEnv.Warnings) != 0 {
		t.Fatalf("unexpected idempotent alias envelope: %+v", iEnv)
	}
	after, err := os.ReadFile(cfgPath)
	if err != nil || string(after) != initial {
		t.Fatalf("idempotent alias modified file: got=%q err=%v", string(after), err)
	}

	// 4. Updating to en_US writes canonical "en" while keeping BOM, CRLF, indentation, and trailing comment verbatim.
	eOut, eDiag, eCode := runSettingsIsolated([]string{"settings", "set", "lang", "en_US", "--json"}, home, env)
	if eCode != 0 || eDiag != "" {
		t.Fatalf("set lang en_US: code=%d out=%q diag=%q", eCode, eOut, eDiag)
	}
	eEnv := decodeSettingsEditJSON(t, eOut, "settings set")
	if !eEnv.OK || !eEnv.Data.Changed || eEnv.Data.Old != "zh-CN" || eEnv.Data.New != "en" || eEnv.Data.Backup == nil || len(eEnv.Warnings) != 0 {
		t.Fatalf("unexpected en_US envelope: %+v", eEnv)
	}
	after, err = os.ReadFile(cfgPath)
	wantAfter := "\xef\xbb\xbf# note\r\n  lang  =  \"en\"  # keep\r\n"
	if err != nil || string(after) != wantAfter {
		t.Fatalf("lossless en_US mismatch:\ngot:  %q\nwant: %q", string(after), wantAfter)
	}
}
