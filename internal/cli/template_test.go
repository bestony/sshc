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

	"github.com/bestony/sshc/internal/safewrite"
	"github.com/bestony/sshc/internal/schema"
	"github.com/bestony/sshc/internal/ui"
)

type templateEnvelope struct {
	Schema   string         `json:"schema"`
	Command  string         `json:"command"`
	OK       bool           `json:"ok"`
	Data     map[string]any `json:"data"`
	Error    *schema.ErrorDetail `json:"error"`
	Warnings []WarningItem       `json:"warnings"`
}

func invokeTemplateJSONOK(t *testing.T, wantCmd string, args ...string) templateEnvelope {
	t.Helper()
	out, diag, code := invoke(append(append([]string{}, args...), "--json")...)
	if code != 0 || diag != "" || strings.Contains(out, "\x1b") {
		t.Fatalf("%v: code=%d out=%q diag=%q", args, code, out, diag)
	}
	var env templateEnvelope
	if err := json.Unmarshal([]byte(out), &env); err != nil {
		t.Fatalf("%v: invalid json %q: %v", args, out, err)
	}
	if env.Schema != "sshc/v1" || env.Command != wantCmd || !env.OK || env.Error != nil || env.Warnings == nil {
		t.Fatalf("%v: unexpected envelope %+v", args, env)
	}
	return env
}

func insertJSONFlag(args, flag []string) []string {
	for i, a := range args {
		if a == "--" {
			out := make([]string, 0, len(args)+len(flag))
			out = append(out, args[:i]...)
			out = append(out, flag...)
			out = append(out, args[i:]...)
			return out
		}
	}
	out := make([]string, 0, len(args)+len(flag))
	out = append(out, args...)
	out = append(out, flag...)
	return out
}

func invokeTemplateJSONErr(t *testing.T, wantStatus int, wantCmd, wantCode string, args ...string) templateEnvelope {
	t.Helper()
	for _, flag := range [][]string{{"--json"}, {"--output", "json"}} {
		full := insertJSONFlag(args, flag)
		out, diag, code := invoke(full...)
		if code != wantStatus || diag != "" || strings.Contains(out, "\x1b") {
			t.Fatalf("%v: code=%d (want %d) out=%q diag=%q", full, code, wantStatus, out, diag)
		}
		var env templateEnvelope
		if err := json.Unmarshal([]byte(out), &env); err != nil {
			t.Fatalf("%v: invalid json %q: %v", full, out, err)
		}
		if env.Schema != "sshc/v1" || env.Command != wantCmd || env.OK || env.Data != nil || env.Error == nil || env.Error.Code != wantCode || env.Error.Message == "" || env.Warnings == nil {
			t.Fatalf("%v: unexpected error envelope %+v", full, env)
		}
		if flag[0] == "--json" {
			// Verify text mode shares the same exit code and emits only to stderr with error indicator.
			tOut, tDiag, tCode := invoke(args...)
			if tCode != wantStatus || tOut != "" || tDiag == "" || !strings.Contains(tDiag, ui.SymbolError) {
				t.Fatalf("text %v: code=%d (want %d) out=%q diag=%q", args, tCode, wantStatus, tOut, tDiag)
			}
		}
		if flag[0] == "--output" {
			return env
		}
	}
	return templateEnvelope{}
}

func writeSampleSSHConfigForTemplates(t *testing.T, home string) (rootPath, incPath, rootBytes, incBytes string) {
	t.Helper()
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatal(err)
	}
	rootPath = filepath.Join(sshDir, "config")
	incPath = filepath.Join(sshDir, "work.conf")

	incBytes = "\xef\xbb\xbf# include comment\r\n" +
		"# sshc: tags=prod,web group=work\r\n" +
		"Host web-1 web-2\r\n" +
		"    HostName 10.0.1.12\r\n" +
		"    User deploy\r\n" +
		"    Port 2222\r\n" +
		"    Port 2299\r\n" +
		"    ProxyJump bastion\r\n" +
		"    IdentityFile ~/.ssh/prod_ed25519\r\n" +
		"    IdentityFile ~/.ssh/fallback_rsa\r\n" +
		"    UseKeychain yes\r\n" +
		"    UseKeychain no\r\n" +
		"\r\n" +
		"Host bare\r\n" +
		"    HostName 10.0.9.9\r\n" +
		"\r\n" +
		"Host dup\r\n" +
		"    User a\r\n"

	rootBytes = "\xef\xbb\xbfInclude work.conf\r\n" +
		"Host dup\r\n" +
		"    User b\r\n" +
		"Host prod-*\r\n" +
		"    User wild\r\n" +
		"Match exec \"exit 1\"\r\n" +
		"    User dynamic\r\n" +
		"Host *\r\n" +
		"    ServerAliveInterval 30\r\n"

	if err := os.WriteFile(incPath, []byte(incBytes), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rootPath, []byte(rootBytes), 0600); err != nil {
		t.Fatal(err)
	}
	return rootPath, incPath, rootBytes, incBytes
}

func TestTemplateSaveListShowRemoveAndXDGContract(t *testing.T) {
	home := isolateCleanEnv(t)
	t.Setenv("SSHC_LANG", "en")
	t.Setenv("PATH", home) // No system ssh binary available.
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))

	// Plant decoys in Windows AppData and macOS Application Support.
	for _, decoy := range []string{
		filepath.Join(home, "AppData", "Roaming", "sshc"),
		filepath.Join(home, "Library", "Application Support", "sshc"),
	} {
		if err := os.MkdirAll(decoy, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(decoy, "templates.toml"), []byte("version = 1\n\n[templates.decoy]\noptions = [{ key = \"User\", value = \"decoy\" }]\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("APPDATA", filepath.Join(home, "AppData", "Roaming"))

	// Before any ssh_config or ~/.config/sshc exists: strictly read-only, lists built-in multiplex only, zero dir creation.
	lsEmpty := invokeTemplateJSONOK(t, "template ls", "template", "ls")
	emptyTpls := lsEmpty.Data["templates"].([]any)
	if lsEmpty.Data["exists"] != false || len(emptyTpls) != 1 || emptyTpls[0].(map[string]any)["name"] != "multiplex" || emptyTpls[0].(map[string]any)["builtin"] != true || emptyTpls[0].(map[string]any)["option_count"].(float64) != 3 {
		t.Fatalf("empty ls data: %+v", lsEmpty.Data)
	}
	wantDefaultFile := filepath.Join(home, ".config", "sshc", "templates.toml")
	if lsEmpty.Data["file"] != wantDefaultFile {
		t.Fatalf("file = %v, want %q", lsEmpty.Data["file"], wantDefaultFile)
	}
	out, diag, code := invoke("template", "ls")
	if code != 0 || diag != "" || !strings.Contains(out, "NAME") || !strings.Contains(out, "SOURCE") || !strings.Contains(out, "multiplex") || !strings.Contains(out, "built-in") {
		t.Fatalf("empty text ls: code=%d out=%q diag=%q", code, out, diag)
	}
	showMux := invokeTemplateJSONOK(t, "template show", "template", "show", "multiplex")
	if showMux.Data["name"] != "multiplex" || showMux.Data["builtin"] != true || showMux.Data["file"] != "" {
		t.Fatalf("show multiplex data: %+v", showMux.Data)
	}
	out, diag, code = invoke("template", "show", "multiplex")
	if code != 0 || diag != "" || !strings.Contains(out, "Template: multiplex (built-in)") || !strings.Contains(out, "ControlMaster") || !strings.Contains(out, "~/.ssh/cm-%C") || !strings.Contains(out, "10m") {
		t.Fatalf("text show multiplex: code=%d out=%q diag=%q", code, out, diag)
	}
	invokeTemplateJSONErr(t, 1, "template show", "template_not_found", "template", "show", "missing")
	invokeTemplateJSONErr(t, 1, "template rm", "template_not_found", "template", "rm", "missing")
	invokeTemplateJSONErr(t, 1, "template rm", "template_readonly", "template", "rm", "multiplex")
	invokeTemplateJSONErr(t, 1, "template rm", "template_readonly", "template", "rm", "multiplex", "--dry-run")
	if _, err := os.Stat(filepath.Join(home, ".config")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("read-only/missing commands created ~/.config: %v", err)
	}

	rootPath, incPath, rootBytes, incBytes := writeSampleSSHConfigForTemplates(t, home)

	// Dry-run save when ~/.config/sshc does not exist: unified diff, zero disk writes.
	beforeDry := homeFiles(t, home)
	dryEnv := invokeTemplateJSONOK(t, "template save", "template", "save", "prod-web", "--from", "web-2", "--dry-run")
	if dryEnv.Data["changed"] != false || dryEnv.Data["dry_run"] != true || dryEnv.Data["overwritten"] != false || !strings.Contains(dryEnv.Data["diff"].(string), "@@") {
		t.Fatalf("unexpected dry-run save data: %+v", dryEnv.Data)
	}
	out, diag, code = invoke("template", "save", "prod-web", "--from", "web-2", "--dry-run")
	if code != 0 || diag != "" || !strings.Contains(out, "@@") || !strings.Contains(out, "Dry run") {
		t.Fatalf("text dry-run save: code=%d out=%q diag=%q", code, out, diag)
	}
	if !reflect.DeepEqual(beforeDry, homeFiles(t, home)) {
		t.Fatalf("dry-run save modified filesystem")
	}

	// Real save from multi-alias host in Include file (text mode).
	out, diag, code = invoke("template", "save", "prod-web", "--from", "web-2")
	if code != 0 || diag != "" || !strings.Contains(out, "Saved template prod-web (User, Port, ProxyJump, IdentityFile, UseKeychain)") {
		t.Fatalf("text save: code=%d out=%q diag=%q", code, out, diag)
	}

	// Verify ssh_config & Include files byte-for-byte identical, and ~/.local/state/sshc untouched!
	if b, _ := os.ReadFile(rootPath); string(b) != rootBytes {
		t.Fatalf("root ssh_config modified by template save")
	}
	if b, _ := os.ReadFile(incPath); string(b) != incBytes {
		t.Fatalf("include ssh_config modified by template save")
	}
	if _, err := os.Stat(filepath.Join(home, "state")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("template save unexpectedly wrote to state/backups dir: %v", err)
	}

	// Duplicate save without --force fails with template_exists (1) without touching file.
	tplBeforeDup, _ := os.ReadFile(wantDefaultFile)
	invokeTemplateJSONErr(t, 1, "template save", "template_exists", "template", "save", "prod-web", "--from", "web-2")
	if tplAfterDup, _ := os.ReadFile(wantDefaultFile); !bytes.Equal(tplBeforeDup, tplAfterDup) {
		t.Fatalf("templates.toml changed on template_exists")
	}

	// Save a second template using --config pointing to a separate synthetic config + bare host (0 options).
	customCfg := filepath.Join(home, "custom_ssh_config")
	if err := os.WriteFile(customCfg, []byte("Host jump\n    HostName 1.2.3.4\n    User jumpuser\n    Port 2200\n"), 0600); err != nil {
		t.Fatal(err)
	}
	saveJump := invokeTemplateJSONOK(t, "template save", "template", "save", "bastion", "--from", "jump", "--config", customCfg)
	if saveJump.Data["from"] != "jump" || saveJump.Data["changed"] != true || saveJump.Data["overwritten"] != false || saveJump.Data["dry_run"] != false || saveJump.Data["diff"] != "" {
		t.Fatalf("unexpected saveJump data: %+v", saveJump.Data)
	}

	out, diag, code = invoke("template", "save", "bare", "--from", "bare")
	if code != 0 || diag != "" || !strings.Contains(out, "Saved template bare (0 options)") {
		t.Fatalf("bare save: code=%d out=%q diag=%q", code, out, diag)
	}

	// --force --dry-run overwrite preview (replacing prod-web with jump options).
	beforeForceDry := homeFiles(t, home)
	forceDry := invokeTemplateJSONOK(t, "template save", "template", "save", "prod-web", "--from", "jump", "--config", customCfg, "--force", "--dry-run")
	if forceDry.Data["overwritten"] != true || forceDry.Data["changed"] != false || forceDry.Data["dry_run"] != true || !strings.Contains(forceDry.Data["diff"].(string), "jumpuser") {
		t.Fatalf("unexpected force dry-run data: %+v", forceDry.Data)
	}
	if !reflect.DeepEqual(beforeForceDry, homeFiles(t, home)) {
		t.Fatalf("--force --dry-run modified disk")
	}

	// --force commit overwrites target while keeping bastion and bare intact.
	forceCommit := invokeTemplateJSONOK(t, "template save", "template", "save", "prod-web", "--from", "jump", "--config", customCfg, "--force")
	if forceCommit.Data["overwritten"] != true || forceCommit.Data["changed"] != true {
		t.Fatalf("unexpected force commit data: %+v", forceCommit.Data)
	}
	// Restore prod-web from web-2 with --force so show/ls verify multi-value IdentityFile & UseKeychain.
	invokeTemplateJSONOK(t, "template save", "template", "save", "prod-web", "--from", "web-2", "--force")

	// Remove ~/.ssh/config temporarily to verify ls/show do NOT require ssh_config.
	if err := os.Remove(rootPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(incPath); err != nil {
		t.Fatal(err)
	}

	// template ls: sorted ascending (bare, bastion, multiplex, prod-web).
	out, diag, code = invoke("template", "ls")
	if code != 0 || diag != "" || !strings.Contains(out, "NAME") || !strings.Contains(out, "OPTIONS") || !strings.Contains(out, "SOURCE") || !strings.Contains(out, "built-in") || !strings.Contains(out, "user") {
		t.Fatalf("text ls: code=%d out=%q diag=%q", code, out, diag)
	}
	if !(strings.Index(out, "bare") < strings.Index(out, "bastion") && strings.Index(out, "bastion") < strings.Index(out, "multiplex") && strings.Index(out, "multiplex") < strings.Index(out, "prod-web")) {
		t.Fatalf("ls not sorted ascending:\n%s", out)
	}
	lsJSON := invokeTemplateJSONOK(t, "template ls", "template", "ls")
	if lsJSON.Data["exists"] != true {
		t.Fatalf("expected exists=true: %+v", lsJSON.Data)
	}
	tpls := lsJSON.Data["templates"].([]any)
	if len(tpls) != 4 {
		t.Fatalf("expected 4 templates (3 user + 1 builtin), got %d: %+v", len(tpls), tpls)
	}
	if tpls[2].(map[string]any)["name"] != "multiplex" || tpls[2].(map[string]any)["builtin"] != true || tpls[2].(map[string]any)["option_count"].(float64) != 3 {
		t.Fatalf("unexpected multiplex entry: %+v", tpls[2])
	}
	if tpls[3].(map[string]any)["name"] != "prod-web" || tpls[3].(map[string]any)["builtin"] != false || tpls[3].(map[string]any)["option_count"].(float64) != 8 {
		t.Fatalf("unexpected prod-web entry: %+v", tpls[3])
	}

	// template show prod-web (text & JSON): preserves exact order & duplicate Port, IdentityFile, and UseKeychain lines.
	out, diag, code = invoke("template", "show", "prod-web")
	if code != 0 || diag != "" || !strings.Contains(out, "Template: prod-web") ||
		!strings.Contains(out, "2222") || !strings.Contains(out, "2299") ||
		!strings.Contains(out, "IdentityFile") || !strings.Contains(out, "~/.ssh/prod_ed25519") ||
		!strings.Contains(out, "~/.ssh/fallback_rsa") || !strings.Contains(out, "UseKeychain") ||
		strings.Contains(out, "HostName") || strings.Contains(out, "ServerAliveInterval") {
		t.Fatalf("unexpected show text:\n%s (diag=%q code=%d)", out, diag, code)
	}
	showJSON := invokeTemplateJSONOK(t, "template show", "template", "show", "prod-web")
	showOpts := showJSON.Data["options"].([]any)
	if len(showOpts) != 8 ||
		showOpts[0].(map[string]any)["key"] != "User" ||
		showOpts[1].(map[string]any)["value"] != "2222" ||
		showOpts[2].(map[string]any)["value"] != "2299" ||
		showOpts[6].(map[string]any)["key"] != "UseKeychain" ||
		showOpts[7].(map[string]any)["value"] != "no" {
		t.Fatalf("unexpected show options: %+v", showOpts)
	}

	// Restore ssh_config to verify template rm leaves ssh_config byte-for-byte identical.
	writeSampleSSHConfigForTemplates(t, home)

	// template rm --dry-run: unified diff, zero disk changes.
	beforeRmDry := homeFiles(t, home)
	rmDry := invokeTemplateJSONOK(t, "template rm", "template", "rm", "prod-web", "--dry-run")
	if rmDry.Data["changed"] != false || rmDry.Data["dry_run"] != true || !strings.Contains(rmDry.Data["diff"].(string), "-  { key = \"UseKeychain\"") {
		t.Fatalf("unexpected rm dry-run data: %+v", rmDry.Data)
	}
	out, diag, code = invoke("template", "rm", "prod-web", "--dry-run")
	if code != 0 || diag != "" || !strings.Contains(out, "Dry run") {
		t.Fatalf("text rm dry-run: code=%d out=%q diag=%q", code, out, diag)
	}
	if !reflect.DeepEqual(beforeRmDry, homeFiles(t, home)) {
		t.Fatalf("template rm --dry-run modified disk")
	}

	// Direct template rm (no confirmation prompt in text or JSON) and delete remaining until empty.
	out, diag, code = invoke("template", "rm", "prod-web")
	if code != 0 || diag != "" || !strings.Contains(out, "Removed template prod-web") {
		t.Fatalf("text rm: code=%d out=%q diag=%q", code, out, diag)
	}
	rmBastion := invokeTemplateJSONOK(t, "template rm", "template", "rm", "bastion")
	if rmBastion.Data["changed"] != true || rmBastion.Data["dry_run"] != false || rmBastion.Data["diff"] != "" {
		t.Fatalf("unexpected rm bastion data: %+v", rmBastion.Data)
	}
	invokeTemplateJSONOK(t, "template rm", "template", "rm", "bare")

	// After deleting last user template, ls still returns built-in multiplex with exit 0.
	lsAfter := invokeTemplateJSONOK(t, "template ls", "template", "ls")
	afterTpls := lsAfter.Data["templates"].([]any)
	if len(afterTpls) != 1 || afterTpls[0].(map[string]any)["name"] != "multiplex" || afterTpls[0].(map[string]any)["builtin"] != true {
		t.Fatalf("expected only built-in multiplex after deleting all user templates: %+v", lsAfter.Data)
	}
	// Verify ssh_config & Include byte-for-byte untouched and state dir never created.
	if b, _ := os.ReadFile(rootPath); string(b) != rootBytes {
		t.Fatalf("root ssh_config modified by template rm")
	}
	if b, _ := os.ReadFile(incPath); string(b) != incBytes {
		t.Fatalf("include ssh_config modified by template rm")
	}
	if _, err := os.Stat(filepath.Join(home, "state")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("template rm unexpectedly touched state dir: %v", err)
	}

	// XDG_CONFIG_HOME override path.
	xdg := filepath.Join(home, "my-xdg")
	t.Setenv("XDG_CONFIG_HOME", xdg)
	xdgSave := invokeTemplateJSONOK(t, "template save", "template", "save", "xdg-tpl", "--from", "web-2")
	wantXDG := filepath.Join(xdg, "sshc", "templates.toml")
	if xdgSave.Data["file"] != wantXDG {
		t.Fatalf("XDG save file = %v, want %q", xdgSave.Data["file"], wantXDG)
	}
	if _, err := os.Stat(wantXDG); err != nil {
		t.Fatalf("expected XDG templates.toml at %q: %v", wantXDG, err)
	}
}

func TestTemplateErrorsCorruptBilingualHelpAndColor(t *testing.T) {
	cleanColorEnv(t)
	home := isolateCleanEnv(t)
	writeSampleSSHConfigForTemplates(t, home)

	// Host lookup errors, syntax errors, invalid usage & invalid template names on save/ls/show/rm.
	before := homeFiles(t, home)
	invokeTemplateJSONErr(t, 1, "template save", "host_not_found", "template", "save", "t1", "--from", "missing")
	invokeTemplateJSONErr(t, 1, "template save", "host_not_found", "template", "save", "t1", "--from", "prod-1")
	invokeTemplateJSONErr(t, 1, "template save", "ambiguous_host", "template", "save", "t1", "--from", "dup")
	invokeTemplateJSONErr(t, 1, "template save", "read_failed", "template", "save", "t1", "--from", "web-2", "--config", filepath.Join(home, "nope"))
	invokeTemplateJSONErr(t, 2, "template save", "invalid_usage", "template", "save", "t1")
	invokeTemplateJSONErr(t, 2, "template save", "invalid_usage", "template", "save", "--from", "web-2")
	invokeTemplateJSONErr(t, 2, "template save", "invalid_usage", "template", "save", "t1", "extra", "--from", "web-2")
	invokeTemplateJSONErr(t, 2, "template save", "invalid_value", "template", "save", "", "--from", "web-2")
	invokeTemplateJSONErr(t, 2, "template save", "invalid_value", "template", "save", "bad/name", "--from", "web-2")
	invokeTemplateJSONErr(t, 2, "template save", "invalid_value", "template", "save", "模板1", "--from", "web-2")
	invokeTemplateJSONErr(t, 2, "template save", "invalid_value", "template", "save", "--from", "web-2", "--", "-bad")
	invokeTemplateJSONErr(t, 2, "template ls", "invalid_usage", "template", "ls", "extra")
	invokeTemplateJSONErr(t, 2, "template show", "invalid_usage", "template", "show")
	invokeTemplateJSONErr(t, 2, "template show", "invalid_usage", "template", "show", "a", "b")
	invokeTemplateJSONErr(t, 2, "template show", "invalid_usage", "template", "show", "-bad")
	invokeTemplateJSONErr(t, 2, "template show", "invalid_value", "template", "show", "")
	invokeTemplateJSONErr(t, 2, "template show", "invalid_value", "template", "show", "bad/name")
	invokeTemplateJSONErr(t, 2, "template show", "invalid_value", "template", "show", "模板1")
	invokeTemplateJSONErr(t, 2, "template show", "invalid_value", "template", "show", "--", "-bad")
	invokeTemplateJSONErr(t, 2, "template rm", "invalid_usage", "template", "rm")
	invokeTemplateJSONErr(t, 2, "template rm", "invalid_usage", "template", "rm", "a", "b")
	invokeTemplateJSONErr(t, 2, "template rm", "invalid_value", "template", "rm", "")
	invokeTemplateJSONErr(t, 2, "template rm", "invalid_value", "template", "rm", "模板1")
	invokeTemplateJSONErr(t, 2, "template rm", "invalid_value", "template", "rm", "--", "-bad")
	invokeTemplateJSONErr(t, 2, "template", "invalid_usage", "template", "unknown")
	invokeTemplateJSONErr(t, 2, "template save", "invalid_usage", "template", "save", "--unknown")
	invokeTemplateJSONErr(t, 2, "template ls", "invalid_usage", "template", "ls", "--bogus")
	invokeTemplateJSONErr(t, 2, "template rm", "invalid_usage", "template", "rm", "--bogus")
	// Verify bilingual invalid_value error text for template commands.
	if outEN, diagEN, codeEN := invoke("--lang", "en", "template", "show", "模板1"); codeEN != 2 || outEN != "" || !strings.Contains(diagEN, "Invalid template name") {
		t.Fatalf("EN invalid_value text: code=%d out=%q diag=%q", codeEN, outEN, diagEN)
	}
	if outZH, diagZH, codeZH := invoke("--lang", "zh-CN", "template", "show", "模板1"); codeZH != 2 || outZH != "" || !strings.Contains(diagZH, "模板名称无效") {
		t.Fatalf("ZH invalid_value text: code=%d out=%q diag=%q", codeZH, outZH, diagZH)
	}
	if !reflect.DeepEqual(before, homeFiles(t, home)) {
		t.Fatalf("error invocations modified filesystem")
	}

	// Source ssh_config syntax error returns read_failed (1) with file path and line number.
	badSSH := filepath.Join(home, "broken_ssh_config")
	if err := os.WriteFile(badSSH, []byte("Host web-2\n    User \"unterminated\n"), 0600); err != nil {
		t.Fatal(err)
	}
	synSSH := invokeTemplateJSONErr(t, 1, "template save", "read_failed", "template", "save", "ok", "--from", "web-2", "--config", badSSH)
	if !strings.Contains(synSSH.Error.Message, badSSH+":2:") {
		t.Fatalf("expected file:line in ssh_config syntax error message, got %q", synSSH.Error.Message)
	}
	_ = os.Remove(badSSH)

	// Corrupt/tampered templates.toml rejected across ls/show/save/rm with read_failed (1).
	cfgDir := filepath.Join(home, ".config", "sshc")
	if err := os.MkdirAll(cfgDir, 0700); err != nil {
		t.Fatal(err)
	}
	tplFile := filepath.Join(cfgDir, "templates.toml")
	for _, corrupt := range []string{
		"version = 1\nbad = ???\n",
		"version = 99\n",
		"version = 1\n[templates.\"模板1\"]\noptions = []\n",
		"version = 1\n[templates.evil]\noptions = [{ key = \"Host\", value = \"*\" }]\n",
		"version = 1\n[templates.evil]\noptions = [{ key = \"HostName\", value = \"1.2.3.4\" }]\n",
	} {
		if err := os.WriteFile(tplFile, []byte(corrupt), 0600); err != nil {
			t.Fatal(err)
		}
		lsErr := invokeTemplateJSONErr(t, 1, "template ls", "read_failed", "template", "ls")
		if strings.Contains(corrupt, "bad = ???") && !strings.Contains(lsErr.Error.Message, tplFile+":2:") {
			t.Fatalf("expected file:line in templates.toml syntax error message, got %q", lsErr.Error.Message)
		}
		invokeTemplateJSONErr(t, 1, "template show", "read_failed", "template", "show", "evil")
		invokeTemplateJSONErr(t, 1, "template save", "read_failed", "template", "save", "ok", "--from", "web-2")
		invokeTemplateJSONErr(t, 1, "template rm", "read_failed", "template", "rm", "evil")
		if got, _ := os.ReadFile(tplFile); string(got) != corrupt {
			t.Fatalf("corrupt templates.toml modified")
		}
	}
	_ = os.RemoveAll(filepath.Join(home, ".config"))

	// Bilingual help (EN & ZH), JSON help, and color degradation rules (zero file creation).
	t.Setenv("XDG_CONFIG_HOME", "")
	beforeHelp := homeFiles(t, home)
	for _, args := range [][]string{
		{"template"},
		{"template", "--help"},
		{"template", "save", "--help"},
		{"template", "ls", "--help"},
		{"template", "show", "--help"},
		{"template", "rm", "--help"},
	} {
		// English
		outEN, diagEN, codeEN := invoke(append(append([]string{}, args...), "--lang", "en", "--color=never")...)
		if codeEN != 0 || diagEN != "" || strings.Contains(outEN, "\x1b") || !strings.Contains(outEN, "Usage:") {
			t.Fatalf("EN help %v: code=%d out=%q diag=%q", args, codeEN, outEN, diagEN)
		}
		// Simplified Chinese + CLICOLOR_FORCE=1
		t.Setenv("CLICOLOR_FORCE", "1")
		outZH, diagZH, codeZH := invoke(append(append([]string{}, args...), "--lang", "zh-CN")...)
		if codeZH != 0 || diagZH != "" || !strings.Contains(outZH, "\x1b") || !strings.Contains(ui.StripANSI(outZH), "用法:") {
			t.Fatalf("ZH colored help %v: code=%d out=%q diag=%q", args, codeZH, outZH, diagZH)
		}
		// JSON help never emits ANSI even with --color=always
		outJSON, diagJSON, codeJSON := invoke(append(append([]string{}, args...), "--json", "--color=always")...)
		if codeJSON != 0 || diagJSON != "" || strings.Contains(outJSON, "\x1b") {
			t.Fatalf("JSON help %v: code=%d out=%q diag=%q", args, codeJSON, outJSON, diagJSON)
		}
		var hp schema.Envelope[schema.CommandHelpData]
		if err := json.Unmarshal([]byte(outJSON), &hp); err != nil || hp.Schema != "sshc/v1" || hp.Command != "help" || !hp.OK || hp.Data == nil {
			t.Fatalf("JSON help decode %v: %q err=%v", args, outJSON, err)
		}
		// NO_COLOR=1 suppresses color
		t.Setenv("NO_COLOR", "1")
		outNoColor, _, codeNC := invoke(append(append([]string{}, args...), "--lang", "zh-CN")...)
		if codeNC != 0 || strings.Contains(outNoColor, "\x1b") {
			t.Fatalf("NO_COLOR help %v: code=%d out=%q", args, codeNC, outNoColor)
		}
		t.Setenv("NO_COLOR", "")
		t.Setenv("CLICOLOR_FORCE", "")
	}
	if !reflect.DeepEqual(beforeHelp, homeFiles(t, home)) {
		t.Fatalf("help invocations modified filesystem")
	}

	// Chinese runtime messages for save/ls/show/rm + symlink/BOM/CRLF preservation.
	t.Setenv("SSHC_LANG", "zh-CN")
	out, diag, code := invoke("template", "save", "prod-web", "--from", "web-2")
	if code != 0 || diag != "" || !strings.Contains(out, "已保存模板 prod-web") {
		t.Fatalf("zh save: code=%d out=%q diag=%q", code, out, diag)
	}
	out, diag, code = invoke("template", "ls")
	if code != 0 || diag != "" || !strings.Contains(out, "名称") || !strings.Contains(out, "选项数") || !strings.Contains(out, "来源") || !strings.Contains(out, "内置") || !strings.Contains(out, "自定义") {
		t.Fatalf("zh ls: code=%d out=%q diag=%q", code, out, diag)
	}
	out, diag, code = invoke("template", "show", "prod-web")
	if code != 0 || diag != "" || !strings.Contains(out, "模板：") {
		t.Fatalf("zh show: code=%d out=%q diag=%q", code, out, diag)
	}
	out, diag, code = invoke("template", "show", "multiplex")
	if code != 0 || diag != "" || !strings.Contains(out, "模板： multiplex（内置）") || !strings.Contains(out, "ControlPath") {
		t.Fatalf("zh show multiplex: code=%d out=%q diag=%q", code, out, diag)
	}
	out, diag, code = invoke("template", "rm", "prod-web")
	if code != 0 || diag != "" || !strings.Contains(out, "已删除模板 prod-web") {
		t.Fatalf("zh rm: code=%d out=%q diag=%q", code, out, diag)
	}
	out, diag, code = invoke("template", "ls")
	if code != 0 || diag != "" || !strings.Contains(out, "multiplex") || !strings.Contains(out, "内置") || strings.Contains(out, "prod-web") {
		t.Fatalf("zh builtin-only ls: code=%d out=%q diag=%q", code, out, diag)
	}

	// Symlink + BOM + CRLF + permissions preservation via CLI template save/rm.
	if runtime.GOOS != "windows" {
		target := filepath.Join(home, "linked-templates.toml")
		initBytes := "\xef\xbb\xbfversion = 1\r\n"
		if err := os.WriteFile(target, []byte(initBytes), 0640); err != nil {
			t.Fatal(err)
		}
		linkPath := filepath.Join(home, ".config", "sshc", "templates.toml")
		_ = os.Remove(linkPath)
		if err := os.Symlink(target, linkPath); err != nil {
			t.Fatal(err)
		}
		invokeTemplateJSONOK(t, "template save", "template", "save", "sym-tpl", "--from", "web-2")
		invokeTemplateJSONOK(t, "template rm", "template", "rm", "sym-tpl")
		if linfo, err := os.Lstat(linkPath); err != nil || linfo.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("symlink broken after CLI save/rm: %v", err)
		}
		if st, err := os.Stat(target); err != nil || st.Mode().Perm() != 0640 {
			t.Fatalf("mode changed after CLI save/rm: %v %v", st.Mode().Perm(), err)
		}
		if got, _ := os.ReadFile(target); !bytes.HasPrefix(got, []byte{0xEF, 0xBB, 0xBF}) || !bytes.Contains(got, []byte("\r\n")) {
			t.Fatalf("BOM/CRLF not preserved via CLI: %q", string(got))
		}
	}
}

func TestAddWithTemplateAndLike(t *testing.T) {
	home := isolateCleanEnv(t)
	t.Setenv("SSHC_LANG", "en")
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))

	rootPath, incPath, rootBytes, incBytes := writeSampleSSHConfigForTemplates(t, home)

	// Make ~/.ssh/config a symlink on Unix to verify symlink + BOM + CRLF preservation on add.
	var symlinkTarget string
	if runtime.GOOS != "windows" {
		symlinkTarget = filepath.Join(home, "real_ssh_config")
		if err := os.Rename(rootPath, symlinkTarget); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(symlinkTarget, rootPath); err != nil {
			t.Fatal(err)
		}
	}

	// Step 1: Save template from web-2 (located in Include file with BOM/CRLF, multi-alias, 2 IdentityFiles, UseKeychain, # sshc: metadata).
	invokeTemplateJSONOK(t, "template save", "template", "save", "prod-web", "--from", "web-2")

	// Step 2: Dry-run add --template produces unified diff and zero disk writes.
	beforeDry := homeFiles(t, home)
	dryEnv, dryAdd := cliOKEnvelope(t, "add", "web-5", "--template", "prod-web", "--hostname", "10.0.1.15", "--dry-run")
	if dryEnv["command"] != "add" || dryAdd["alias"] != "web-5" || dryAdd["changed"] != false || dryAdd["backup"] != nil || !strings.Contains(dryAdd["diff"].(string), "+Host web-5") {
		t.Fatalf("unexpected dry-run add --template: %+v", dryEnv)
	}
	if !reflect.DeepEqual(beforeDry, homeFiles(t, home)) {
		t.Fatalf("add --template --dry-run modified disk")
	}

	// Step 3: Real add --template (text EN) applies template options verbatim + HostName, before Host *, with NO old metadata.
	// Fixture contains Match exec without allow_exec -> skips ssh -G and emits verify_skipped without executing Match exec.
	out, diag, code := invoke("add", "web-5", "--template", "prod-web", "--hostname", "10.0.1.15")
	if code != 0 || !strings.Contains(diag, "verify_skipped") || !strings.Contains(out, "Added Host web-5 from template prod-web") || !strings.Contains(out, "before Host *") {
		t.Fatalf("add --template text: code=%d out=%q diag=%q", code, out, diag)
	}
	cfgAfterWeb5, err := os.ReadFile(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	wantWeb5 := "Host web-5\r\n" +
		"    HostName 10.0.1.15\r\n" +
		"    User deploy\r\n" +
		"    Port 2222\r\n" +
		"    Port 2299\r\n" +
		"    ProxyJump bastion\r\n" +
		"    IdentityFile ~/.ssh/prod_ed25519\r\n" +
		"    IdentityFile ~/.ssh/fallback_rsa\r\n" +
		"    UseKeychain yes\r\n" +
		"    UseKeychain no\r\n"
	if !bytes.HasPrefix(cfgAfterWeb5, []byte{0xEF, 0xBB, 0xBF}) || !strings.Contains(string(cfgAfterWeb5), wantWeb5) {
		t.Fatalf("web-5 block mismatch:\n%q", string(cfgAfterWeb5))
	}
	if strings.Contains(string(cfgAfterWeb5), "# sshc: tags=prod") {
		t.Fatalf("template unexpectedly leaked source # sshc: metadata:\n%s", string(cfgAfterWeb5))
	}
	if strings.Index(string(cfgAfterWeb5), "Host web-5") > strings.Index(string(cfgAfterWeb5), "Host *") {
		t.Fatalf("web-5 was not inserted before Host *:\n%s", string(cfgAfterWeb5))
	}

	// Step 4: add --template with CLI overrides (unified JSON envelope + warnings) + tags/group/desc; CLI values win and replace IdentityFile list.
	add6Env, add6 := cliOKEnvelope(t, "add", "web-6", "--template", "prod-web", "--hostname", "10.0.1.16", "--user", "admin", "--port", "2200", "-o", "IdentityFile=~/.ssh/custom_ed25519", "--tag", "canary", "--group", "prod", "--desc", "canary node")
	if add6Env["command"] != "add" || add6["alias"] != "web-6" || add6["changed"] != true || add6["backup"] == nil {
		t.Fatalf("unexpected add web-6 JSON: %+v", add6Env)
	}
	if wList, ok := add6Env["warnings"].([]any); !ok || len(wList) != 1 || wList[0].(map[string]any)["code"] != "verify_skipped" {
		t.Fatalf("expected verify_skipped warning on Match exec config: %+v", add6Env["warnings"])
	}
	wantBackupDir, err := safewrite.Canonical(filepath.Join(home, "state", "sshc", "backups"))
	if err != nil {
		t.Fatal(err)
	}
	if !safewrite.Under(wantBackupDir, add6["backup"].(string)) {
		t.Fatalf("backup not under XDG_STATE_HOME/sshc/backups: %v (want under %q)", add6["backup"], wantBackupDir)
	}
	cfgAfterWeb6, _ := os.ReadFile(rootPath)
	wantWeb6 := "# sshc: tags=canary group=prod desc=\"canary node\"\r\n" +
		"Host web-6\r\n" +
		"    HostName 10.0.1.16\r\n" +
		"    User admin\r\n" +
		"    Port 2200\r\n" +
		"    ProxyJump bastion\r\n" +
		"    IdentityFile ~/.ssh/custom_ed25519\r\n" +
		"    UseKeychain yes\r\n" +
		"    UseKeychain no\r\n"
	if !strings.Contains(string(cfgAfterWeb6), wantWeb6) {
		t.Fatalf("web-6 overridden block mismatch:\n%q", string(cfgAfterWeb6))
	}

	// Step 5: add --like web-2 WITH --hostname & --user override (text ZH) and WITHOUT --hostname (text EN).
	// Default target file is web-2's owning Include file (work.conf); root config stays unchanged!
	rootBeforeLike, _ := os.ReadFile(rootPath)
	out, diag, code = invoke("--lang", "zh-CN", "add", "web-4", "--like", "web-2", "--hostname", "10.0.1.14", "--user", "ops")
	if code != 0 || !strings.Contains(diag, "verify_skipped") || !strings.Contains(out, "已将主机 web-4 添加到 ~/.ssh/work.conf") || !strings.Contains(out, "从 web-2 复制了 9 个选项") {
		t.Fatalf("add --like zh text: code=%d out=%q diag=%q", code, out, diag)
	}
	out, diag, code = invoke("add", "web-4b", "--like", "web-2")
	if code != 0 || !strings.Contains(out, "Added Host web-4b to ~/.ssh/work.conf") || !strings.Contains(out, "copied 9 options from web-2") {
		t.Fatalf("add --like without hostname en text: code=%d out=%q diag=%q", code, out, diag)
	}
	if !strings.Contains(diag, ui.SymbolWarning) || !strings.Contains(diag, "web-4b") || !strings.Contains(diag, "web-2") || !strings.Contains(diag, "10.0.1.12") {
		t.Fatalf("expected same_hostname warning on stderr: %q", diag)
	}
	incAfterLike, _ := os.ReadFile(incPath)
	wantWeb4 := "# sshc: tags=prod,web group=work\r\n" +
		"Host web-4\r\n" +
		"    HostName 10.0.1.14\r\n" +
		"    User ops\r\n" +
		"    Port 2222\r\n" +
		"    Port 2299\r\n" +
		"    ProxyJump bastion\r\n" +
		"    IdentityFile ~/.ssh/prod_ed25519\r\n" +
		"    IdentityFile ~/.ssh/fallback_rsa\r\n" +
		"    UseKeychain yes\r\n" +
		"    UseKeychain no\r\n"
	wantWeb4b := "# sshc: tags=prod,web group=work\r\n" +
		"Host web-4b\r\n" +
		"    HostName 10.0.1.12\r\n" +
		"    User deploy\r\n" +
		"    Port 2222\r\n" +
		"    Port 2299\r\n" +
		"    ProxyJump bastion\r\n" +
		"    IdentityFile ~/.ssh/prod_ed25519\r\n" +
		"    IdentityFile ~/.ssh/fallback_rsa\r\n" +
		"    UseKeychain yes\r\n" +
		"    UseKeychain no\r\n"
	if !bytes.HasPrefix(incAfterLike, []byte{0xEF, 0xBB, 0xBF}) || !strings.Contains(string(incAfterLike), wantWeb4) || !strings.Contains(string(incAfterLike), wantWeb4b) {
		t.Fatalf("add --like blocks in Include file mismatch:\n%q", string(incAfterLike))
	}
	if !strings.HasPrefix(string(incAfterLike), incBytes) {
		t.Fatalf("original bytes of source Include file were modified")
	}

	// Root config must remain byte-for-byte unchanged during add --like, and symlink preserved.
	if b, _ := os.ReadFile(rootPath); !bytes.Equal(b, rootBeforeLike) {
		t.Fatalf("root config modified by add --like defaulting to Include file")
	}
	if symlinkTarget != "" {
		if linfo, err := os.Lstat(rootPath); err != nil || linfo.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("root ssh_config symlink broken after add: %v", err)
		}
	}

	// Undo all 4 additions and verify both Include file and root ssh_config return byte-for-byte to original bytes!
	for range 4 {
		cliOK(t, "undo")
	}
	if restoredInc, _ := os.ReadFile(incPath); string(restoredInc) != incBytes {
		t.Fatalf("undo did not restore original Include file bytes:\ngot  %q\nwant %q", string(restoredInc), incBytes)
	}
	restored, _ := os.ReadFile(rootPath)
	if string(restored) != rootBytes {
		t.Fatalf("undo did not restore original ssh_config bytes:\ngot  %q\nwant %q", string(restored), rootBytes)
	}
}

func TestAddLikeOrderMetadataSymlinkAndSameHostNameWarnings(t *testing.T) {
	home := isolateCleanEnv(t)
	cleanColorEnv(t)
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("PATH", home) // No system ssh available.
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("APPDATA", filepath.Join(home, "AppData", "Roaming"))

	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatal(err)
	}
	rootPath := filepath.Join(sshDir, "config")
	incPath := filepath.Join(sshDir, "work.conf")

	incOrig := "\xef\xbb\xbf# include top\r\n" +
		"# sshc: tags=Prod,web group=\"work team\" desc=\"web-2 only\" auth=password knock=tcp:7000 knock-delay=200ms x-owner=ops\r\n" +
		"Host web-1 web-2\r\n" +
		"    User deploy\r\n" +
		"    HostName 10.0.1.12\r\n" +
		"    Port 2222\r\n" +
		"    Port 2299\r\n" +
		"    ProxyJump bastion\r\n" +
		"    IdentityFile ~/.ssh/prod_ed25519\r\n" +
		"    IdentityFile ~/.ssh/fallback_rsa\r\n" +
		"    UseKeychain yes\r\n" +
		"    UseKeychain no\r\n" +
		"\r\n" +
		"Host bare-1\r\n" +
		"    User guest\r\n" +
		"\r\n" +
		"# default block comment\r\n" +
		"Host *\r\n" +
		"    ControlMaster auto\r\n"

	rootOrig := "Include work.conf\n" +
		"Match exec \"exit 1\"\n" +
		"    User dynamic\n" +
		"Host *\n" +
		"    ServerAliveInterval 30\n"

	if err := os.WriteFile(rootPath, []byte(rootOrig), 0600); err != nil {
		t.Fatal(err)
	}
	var incReal string
	if runtime.GOOS != "windows" {
		linkedDir := filepath.Join(home, "linked")
		if err := os.MkdirAll(linkedDir, 0700); err != nil {
			t.Fatal(err)
		}
		incReal = filepath.Join(linkedDir, "real_work.conf")
		if err := os.WriteFile(incReal, []byte(incOrig), 0640); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(incReal, incPath); err != nil {
			t.Fatal(err)
		}
	} else {
		if err := os.WriteFile(incPath, []byte(incOrig), 0600); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Dry-run add --like with overrides: unified diff, zero disk writes, warnings: [].
	beforeDry := homeFiles(t, home)
	dryResEnv, dryRes := cliOKEnvelope(t, "add", "web-4", "--like", "web-2", "--hostname", "10.0.1.14", "--user", "ops",
		"-o", "IdentityFile=~/.ssh/new_key", "-o", "ForwardAgent=yes",
		"--tag", "prod", "--tag", "Canary", "--desc", "web-4 node", "--dry-run")
	if dryRes["changed"] != false || dryRes["backup"] != nil || dryRes["file"] != incPath || !strings.Contains(dryRes["diff"].(string), "+Host web-4") {
		t.Fatalf("unexpected dry-run add --like: %+v", dryResEnv)
	}
	if wList, ok := dryResEnv["warnings"].([]any); !ok || len(wList) != 0 {
		t.Fatalf("expected empty warnings on overridden dry-run: %+v", dryResEnv["warnings"])
	}
	if !reflect.DeepEqual(beforeDry, homeFiles(t, home)) {
		t.Fatalf("add --like --dry-run modified filesystem")
	}

	// 2. Real commit preserves source order, in-place override, tail append, source legacy tags/group, strips desc/auth/knock/extra,
	//    inserts before Host * (and its preceding comment), preserves symlink/mode/BOM/CRLF, leaves root untouched.
	res4Env, res4 := cliOKEnvelope(t, "add", "web-4", "--like", "web-2", "--hostname", "10.0.1.14", "--user", "ops",
		"-o", "IdentityFile=~/.ssh/new_key", "-o", "ForwardAgent=yes",
		"--tag", "prod", "--tag", "Canary", "--desc", "web-4 node")
	if res4["file"] != incPath || res4["changed"] != true {
		t.Fatalf("unexpected add web-4 JSON: %+v", res4Env)
	}
	if wList, ok := res4Env["warnings"].([]any); !ok || len(wList) != 1 || wList[0].(map[string]any)["code"] != "verify_skipped" {
		t.Fatalf("expected verify_skipped warning on Match exec config: %+v", res4Env["warnings"])
	}
	wantBlock4 := "# sshc: tags=Prod,web,canary group=\"work team\" desc=\"web-4 node\"\r\n" +
		"Host web-4\r\n" +
		"    User ops\r\n" +
		"    HostName 10.0.1.14\r\n" +
		"    Port 2222\r\n" +
		"    Port 2299\r\n" +
		"    ProxyJump bastion\r\n" +
		"    IdentityFile ~/.ssh/new_key\r\n" +
		"    UseKeychain yes\r\n" +
		"    UseKeychain no\r\n" +
		"    ForwardAgent yes\r\n"
	gotInc, _ := os.ReadFile(incPath)
	idx4 := strings.Index(string(gotInc), wantBlock4)
	idxComment := strings.Index(string(gotInc), "# default block comment\r\n")
	if idx4 < 0 || idxComment < 0 || idx4 > idxComment {
		t.Fatalf("web-4 block or insertion order mismatch:\n%q", string(gotInc))
	}
	if gotRoot, _ := os.ReadFile(rootPath); string(gotRoot) != rootOrig {
		t.Fatalf("root config modified unexpectedly")
	}
	if incReal != "" {
		if linfo, err := os.Lstat(incPath); err != nil || linfo.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("Include symlink broken after add --like: %v", err)
		}
		if st, err := os.Stat(incReal); err != nil || st.Mode().Perm() != 0640 {
			t.Fatalf("Include file mode changed: %v %v", st.Mode().Perm(), err)
		}
	}

	// Explicit --group overrides copied group.
	cliOK(t, "add", "web-4g", "--like", "web-2", "--hostname", "10.0.1.18", "--group", "prod_ops")
	gotInc, _ = os.ReadFile(incPath)
	if !strings.Contains(string(gotInc), "# sshc: tags=Prod,web group=prod_ops\r\nHost web-4g\r\n") {
		t.Fatalf("expected overridden group=prod_ops:\n%q", string(gotInc))
	}

	// 3. Omitting --hostname and -o HostName=... emits same_hostname warning in both --dry-run and commit,
	//    honors --lang > SSHC_LANG > LANG, color switches, and puts warning in JSON warnings[] with empty stderr.
	t.Setenv("LANG", "zh_CN.UTF-8")
	t.Setenv("SSHC_LANG", "en")
	// --lang zh-CN beats SSHC_LANG=en beats LANG=zh_CN.UTF-8; CLICOLOR_FORCE=1 adds ANSI in text mode.
	t.Setenv("CLICOLOR_FORCE", "1")
	outDryZH, diagDryZH, codeDryZH := invoke("--lang", "zh-CN", "add", "web-4b", "--like", "web-2", "--dry-run")
	if codeDryZH != 0 || !strings.Contains(outDryZH, "预览完成") || !strings.Contains(diagDryZH, "\x1b") ||
		!strings.Contains(ui.StripANSI(diagDryZH), "新主机 web-4b 与源主机 web-2 指向同一地址（HostName 10.0.1.12）") {
		t.Fatalf("zh colored dry-run same_hostname: code=%d out=%q diag=%q", codeDryZH, outDryZH, diagDryZH)
	}
	// NO_COLOR=1 suppresses ANSI; SSHC_LANG=en overrides LANG=zh_CN.UTF-8.
	t.Setenv("NO_COLOR", "1")
	outDryEN, diagDryEN, codeDryEN := invoke("add", "web-4b", "--like", "web-2", "--dry-run")
	if codeDryEN != 0 || strings.Contains(outDryEN, "\x1b") || strings.Contains(diagDryEN, "\x1b") ||
		!strings.Contains(diagDryEN, ui.SymbolWarning) || !strings.Contains(diagDryEN, "Host web-4b points to the same HostName (10.0.1.12) as web-2") {
		t.Fatalf("en NO_COLOR dry-run same_hostname: code=%d out=%q diag=%q", codeDryEN, outDryEN, diagDryEN)
	}
	t.Setenv("NO_COLOR", "")
	t.Setenv("CLICOLOR_FORCE", "")

	// JSON mode (--json and --output json with --color=always): colorless JSON, same_hostname in warnings[], stderr empty!
	for _, flag := range [][]string{{"--json"}, {"--output", "json"}} {
		args := append([]string{"add", "web-4b", "--like", "web-2", "--dry-run", "--color=always"}, flag...)
		jOut, jDiag, jCode := invoke(args...)
		if jCode != 0 || jDiag != "" || strings.Contains(jOut, "\x1b") {
			t.Fatalf("json dry-run same_hostname %v: code=%d out=%q diag=%q", flag, jCode, jOut, jDiag)
		}
		var payload schema.Envelope[schema.EditData]
		if err := json.Unmarshal([]byte(jOut), &payload); err != nil {
			t.Fatalf("decode json: %v %q", err, jOut)
		}
		if payload.Schema != "sshc/v1" || payload.Command != "add" || !payload.OK || payload.Data == nil || payload.Data.Alias != "web-4b" || payload.Data.Changed ||
			len(payload.Warnings) != 1 || payload.Warnings[0].Code != "same_hostname" || !strings.Contains(payload.Warnings[0].Message, "10.0.1.12") {
			t.Fatalf("unexpected same_hostname json payload: %+v", payload)
		}
	}

	// Real commit with --json (and also verify config.toml warning is folded into JSON warnings[] with empty stderr).
	cfgDir := filepath.Join(home, ".config", "sshc")
	if err := os.MkdirAll(cfgDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "config.toml"), []byte("color = \"neon\"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	jOut, jDiag, jCode := invoke("--lang", "zh-CN", "add", "web-4b", "--like", "web-2", "--no-verify", "--json")
	if jCode != 0 || jDiag != "" {
		t.Fatalf("commit add --like --json with config warning: code=%d out=%q diag=%q", jCode, jOut, jDiag)
	}
	var commitPayload schema.Envelope[schema.EditData]
	if err := json.Unmarshal([]byte(jOut), &commitPayload); err != nil || !commitPayload.OK || commitPayload.Data == nil || !commitPayload.Data.Changed || len(commitPayload.Warnings) != 2 {
		t.Fatalf("expected config warning + same_hostname in JSON warnings: %+v raw=%q", commitPayload, jOut)
	}
	if commitPayload.Warnings[len(commitPayload.Warnings)-1].Code != "same_hostname" ||
		!strings.Contains(commitPayload.Warnings[len(commitPayload.Warnings)-1].Message, "指向同一地址") {
		t.Fatalf("expected zh same_hostname warning: %+v", commitPayload.Warnings)
	}
	_ = os.RemoveAll(cfgDir)

	// 4. Overriding via -o HostName=... and copying from source without HostName emit NO same_hostname warning.
	res4cEnv, _ := cliOKEnvelope(t, "add", "web-4c", "--like", "web-2", "-o", "HostName=10.0.1.19", "--no-verify")
	if wList, ok := res4cEnv["warnings"].([]any); !ok || len(wList) != 0 {
		t.Fatalf("expected no warning when -o HostName overrides: %+v", res4cEnv["warnings"])
	}
	resBareEnv, _ := cliOKEnvelope(t, "add", "bare-2", "--like", "bare-1", "--no-verify")
	if wList, ok := resBareEnv["warnings"].([]any); !ok || len(wList) != 0 {
		t.Fatalf("expected no warning when source has no HostName: %+v", resBareEnv["warnings"])
	}

	// Undo all 5 additions and confirm work.conf returns byte-for-byte to incOrig!
	for range 5 {
		cliOK(t, "undo")
	}
	if restoredInc, _ := os.ReadFile(incPath); string(restoredInc) != incOrig {
		t.Fatalf("undo did not restore work.conf byte-for-byte")
	}
}

func TestAddTemplateAndLikeErrors(t *testing.T) {
	home := isolateCleanEnv(t)
	t.Setenv("SSHC_LANG", "en")
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	writeSampleSSHConfigForTemplates(t, home)

	// Add a host with corrupted # sshc: metadata and an Include glob directory for --file error checks.
	sshDir := filepath.Join(home, ".ssh")
	rootSSH := filepath.Join(sshDir, "config")
	origRoot, _ := os.ReadFile(rootSSH)
	bodyWithoutBOM := strings.TrimPrefix(string(origRoot), "\xef\xbb\xbf")
	extendedRoot := "\xef\xbb\xbfInclude config.d/*\r\n" + bodyWithoutBOM + "# sshc: broken\r\nHost bad-meta-src\r\n    HostName 10.0.8.8\r\n"
	if err := os.WriteFile(rootSSH, []byte(extendedRoot), 0600); err != nil {
		t.Fatal(err)
	}

	// Save one valid template so we can test valid template + invalid Port / existing alias.
	invokeTemplateJSONOK(t, "template save", "template", "save", "prod-web", "--from", "web-2")

	before := homeFiles(t, home)

	// Mutually exclusive --template and --like -> invalid_usage (2).
	cliError(t, 2, "invalid_usage", "add", "new-1", "--template", "prod-web", "--like", "web-2")
	// Duplicate single-value CLI options -> invalid_usage (2).
	cliError(t, 2, "invalid_usage", "add", "new-1", "--hostname", "1.1.1.1", "-o", "HostName=2.2.2.2")
	cliError(t, 2, "invalid_usage", "add", "new-1", "--port", "22", "-o", "Port=2222")
	// Empty or invalid --template name -> invalid_value (2).
	cliError(t, 2, "invalid_value", "add", "new-1", "--template", "")
	cliError(t, 2, "invalid_value", "add", "new-1", "--template", "-bad")
	cliError(t, 2, "invalid_value", "add", "new-1", "--template", "bad/name")
	cliError(t, 2, "invalid_value", "add", "new-1", "--template", "模板1")
	if tOut, tDiag, tCode := invoke("--lang", "zh-CN", "add", "new-1", "--template", "模板1"); tCode != 2 || tOut != "" || !strings.Contains(tDiag, "值无效") {
		t.Fatalf("zh add invalid --template text: code=%d out=%q diag=%q", tCode, tOut, tDiag)
	}
	// Empty, dashed, whitespace, or wildcard --like alias -> invalid_usage (2).
	for _, badLike := range []string{"", "-bad", "a b", "prod-*", "*"} {
		cliError(t, 2, "invalid_usage", "add", "new-1", "--like", badLike)
	}
	// Invalid --desc -> invalid_value (2).
	for _, badDesc := range []string{"", "   ", "line1\nline2", "bad\rdesc"} {
		cliError(t, 2, "invalid_value", "add", "new-1", "--desc", badDesc)
		cliError(t, 2, "invalid_value", "add", "new-1", "--like", "web-2", "--desc", badDesc)
	}
	// Invalid --file -> invalid_value (2), with "sshc include add" hint for outside-tree & dot-hidden files.
	cliError(t, 2, "invalid_value", "add", "new-1", "--file", "")
	cliError(t, 2, "invalid_value", "add", "new-1", "--file", "   ")
	cliError(t, 2, "invalid_value", "add", "new-1", "--file", sshDir)
	for _, outside := range []string{filepath.Join(home, "outside.conf"), filepath.Join(sshDir, "config.d", ".hidden")} {
		for _, lang := range []string{"en", "zh-CN"} {
			jOut, jDiag, jCode := invoke("--lang", lang, "add", "new-1", "--like", "web-2", "--file", outside, "--json")
			var ep schema.Envelope[struct{}]
			if jCode != 2 || jDiag != "" || json.Unmarshal([]byte(jOut), &ep) != nil || ep.Error == nil || ep.Error.Code != "invalid_value" || !strings.Contains(ep.Error.Message, "sshc include add") {
				t.Fatalf("outside --file (%s, %s) json: code=%d out=%q diag=%q", outside, lang, jCode, jOut, jDiag)
			}
			tOut, tDiag, tCode := invoke("--lang", lang, "add", "new-1", "--file", outside)
			if tCode != 2 || tOut != "" || !strings.Contains(tDiag, "sshc include add") {
				t.Fatalf("outside --file (%s, %s) text: code=%d out=%q diag=%q", outside, lang, tCode, tOut, tDiag)
			}
		}
	}
	// Custom --config / SSHC_CONFIG work for add --template / --like (dry-run preserves fixture cleanly).
	for _, args := range [][]string{
		{"add", "new-1", "--template", "prod-web", "--config", rootSSH, "--dry-run", "--json"},
		{"add", "new-1", "--like", "web-2", "--config", rootSSH, "--dry-run", "--json"},
	} {
		if out, diag, code := invoke(args...); code != 0 || diag != "" || !strings.Contains(out, `"ok":true`) {
			t.Fatalf("custom config %v: code=%d out=%q diag=%q", args, code, out, diag)
		}
	}
	t.Setenv("SSHC_CONFIG", rootSSH)
	if out, diag, code := invoke("add", "new-1", "--like", "web-2", "--dry-run", "--json"); code != 0 || diag != "" || !strings.Contains(out, `"ok":true`) {
		t.Fatalf("SSHC_CONFIG add --like --dry-run: code=%d out=%q diag=%q", code, out, diag)
	}
	t.Setenv("SSHC_CONFIG", "")
	// Invalid Port value -> invalid_value (2).
	cliError(t, 2, "invalid_value", "add", "new-1", "--template", "prod-web", "--port", "abc")
	cliError(t, 2, "invalid_value", "add", "new-1", "--like", "web-2", "--port", "99999")
	// Missing template -> template_not_found (1).
	cliError(t, 1, "template_not_found", "add", "new-1", "--template", "does-not-exist")
	// Missing or wildcard-only --like host -> host_not_found (1).
	cliError(t, 1, "host_not_found", "add", "new-1", "--like", "missing")
	cliError(t, 1, "host_not_found", "add", "new-1", "--like", "prod-1")
	// Ambiguous --like host -> ambiguous_host (1) with file:line locations.
	ambOut, ambDiag, ambCode := invoke("add", "new-1", "--like", "dup", "--json")
	if ambCode != 1 || ambDiag != "" || !strings.Contains(ambOut, `"code":"ambiguous_host"`) || !strings.Contains(ambOut, "work.conf:") || !strings.Contains(ambOut, "config:") {
		t.Fatalf("ambiguous --like json: code=%d out=%q diag=%q", ambCode, ambOut, ambDiag)
	}
	// Target alias conflict -> host_exists (1).
	cliError(t, 1, "host_exists", "add", "web-2", "--template", "prod-web")
	cliError(t, 1, "host_exists", "add", "web-2", "--like", "web-1")
	// Corrupted # sshc: metadata on --like source -> invalid_meta (1).
	cliError(t, 1, "invalid_meta", "add", "new-1", "--like", "bad-meta-src")

	// Also verify text-mode stderr output and Chinese template_not_found message.
	tOut, tDiag, tCode := invoke("--lang", "zh-CN", "add", "new-1", "--template", "nope")
	if tCode != 1 || tOut != "" || !strings.Contains(tDiag, "找不到模板") {
		t.Fatalf("zh template_not_found text: code=%d out=%q diag=%q", tCode, tOut, tDiag)
	}

	if !reflect.DeepEqual(before, homeFiles(t, home)) {
		t.Fatalf("add error invocations modified filesystem or backups")
	}

	// Corrupt templates.toml (syntax error with file:line) -> read_failed (1) on add --template.
	tplPath := filepath.Join(home, ".config", "sshc", "templates.toml")
	if err := os.WriteFile(tplPath, []byte("version = 1\nbad = ???\n"), 0600); err != nil {
		t.Fatal(err)
	}
	outTplSyn, diagTplSyn, codeTplSyn := invoke("add", "new-1", "--template", "prod-web", "--json")
	if codeTplSyn != 1 || diagTplSyn != "" || !strings.Contains(outTplSyn, `"code":"read_failed"`) || !strings.Contains(outTplSyn, "templates.toml:2:") {
		t.Fatalf("corrupt templates.toml on add: code=%d out=%q diag=%q", codeTplSyn, outTplSyn, diagTplSyn)
	}

	// Restore valid templates.toml and verify ssh_config syntax error returns read_failed (1) with file:line on add --template and add --like.
	if err := os.WriteFile(tplPath, []byte("version = 1\n\n[templates.prod-web]\noptions = [{ key = \"User\", value = \"deploy\" }]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rootSSH, []byte("Host web-2\n    User \"unterminated\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"add", "new-1", "--template", "prod-web", "--json"},
		{"add", "new-1", "--like", "web-2", "--json"},
	} {
		outSyn, diagSyn, codeSyn := invoke(args...)
		if codeSyn != 1 || diagSyn != "" || !strings.Contains(outSyn, `"code":"read_failed"`) || !strings.Contains(outSyn, "config:2:") {
			t.Fatalf("ssh_config syntax error on %v: code=%d out=%q diag=%q", args, codeSyn, outSyn, diagSyn)
		}
	}
}

func TestBuiltinMultiplexAddSetAndWindowsRejection(t *testing.T) {
	cleanColorEnv(t)
	home := isolateCleanEnv(t)
	t.Setenv("SSHC_LANG", "en")
	stateDir := filepath.Join(home, "state")
	t.Setenv("XDG_STATE_HOME", stateDir)

	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	rootPath := filepath.Join(sshDir, "config")
	initial := "\xef\xbb\xbf# root ssh config\r\n" +
		"Host app-1\r\n" +
		"    HostName 10.2.0.1\r\n" +
		"\r\n" +
		"Host web-1\r\n" +
		"    HostName 10.2.0.2\r\n" +
		"    ControlPath ~/.ssh/custom-%C # keep\r\n" +
		"    ControlPersist 30m\r\n" +
		"\r\n" +
		"Host web-2\r\n" +
		"    HostName 10.2.0.3\r\n" +
		"    ControlMaster auto\r\n" +
		"    ControlPath ~/.ssh/other-%C\r\n" +
		"    ControlPersist 10m\r\n" +
		"\r\n" +
		"Host share-a share-b\r\n" +
		"    HostName 10.2.0.4\r\n" +
		"\r\n" +
		"Host *\r\n" +
		"    ControlPath ~/.ssh/global-%C\r\n"
	if err := os.WriteFile(rootPath, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}

	invokeWithOS := func(goos string, args ...string) (string, string, int) {
		var outBuf, errBuf bytes.Buffer
		code := runWithConfig(args, &outBuf, &errBuf, runConfig{
			streamOpts: ui.StreamOptions{GOOS: goos},
		})
		return outBuf.String(), errBuf.String(), code
	}

	// 1. Built-in save/rm protection (including --force and --dry-run) in EN and ZH, zero disk writes.
	beforeProtect := homeFiles(t, home)
	for _, args := range [][]string{
		{"template", "save", "multiplex", "--from", "app-1"},
		{"template", "save", "multiplex", "--from", "app-1", "--force"},
		{"template", "save", "multiplex", "--from", "app-1", "--force", "--dry-run"},
	} {
		invokeTemplateJSONErr(t, 1, "template save", "template_exists", args...)
		tOut, tDiag, tCode := invoke(append([]string{"--lang", "zh-CN"}, args...)...)
		if tCode != 1 || tOut != "" || !strings.Contains(tDiag, "内置只读模板") {
			t.Fatalf("zh save multiplex %v: code=%d out=%q diag=%q", args, tCode, tOut, tDiag)
		}
	}
	for _, args := range [][]string{
		{"template", "rm", "multiplex"},
		{"template", "rm", "multiplex", "--dry-run"},
	} {
		invokeTemplateJSONErr(t, 1, "template rm", "template_readonly", args...)
		tOut, tDiag, tCode := invoke(append([]string{"--lang", "zh-CN"}, args...)...)
		if tCode != 1 || tOut != "" || !strings.Contains(tDiag, "内置只读模板") {
			t.Fatalf("zh rm multiplex %v: code=%d out=%q diag=%q", args, tCode, tOut, tDiag)
		}
	}
	if !reflect.DeepEqual(beforeProtect, homeFiles(t, home)) {
		t.Fatalf("rejected built-in template save/rm modified filesystem")
	}

	// 2. Windows rejection for add/set --template multiplex (normal, --force, --dry-run, text & JSON, EN & ZH) leaves files untouched.
	for _, cmdArgs := range [][]string{
		{"add", "mux-win", "--template", "multiplex", "--hostname", "10.2.0.9"},
		{"add", "mux-win", "--template", "multiplex", "--hostname", "10.2.0.9", "--dry-run"},
		{"set", "app-1", "--template", "multiplex"},
		{"set", "app-1", "--template", "multiplex", "--force"},
		{"set", "app-1", "--template", "multiplex", "--dry-run"},
	} {
		wantCmd := cmdArgs[0]
		for _, lang := range []string{"en", "zh-CN"} {
			jOut, jDiag, jCode := invokeWithOS("windows", append([]string{"--lang", lang, "--json"}, cmdArgs...)...)
			if jCode != 1 || jDiag != "" || strings.Contains(jOut, "\x1b") {
				t.Fatalf("windows json %v (%s): code=%d out=%q diag=%q", cmdArgs, lang, jCode, jOut, jDiag)
			}
			var env templateEnvelope
			if err := json.Unmarshal([]byte(jOut), &env); err != nil || env.Schema != "sshc/v1" || env.Command != wantCmd || env.OK || env.Data != nil || env.Error == nil || env.Error.Code != "unsupported_platform" || env.Warnings == nil {
				t.Fatalf("windows json envelope %v (%s): %+v raw=%q", cmdArgs, lang, env, jOut)
			}
			if lang == "zh-CN" && !strings.Contains(env.Error.Message, "Windows") {
				t.Fatalf("expected Windows explanation in zh message: %q", env.Error.Message)
			}
			tOut, tDiag, tCode := invokeWithOS("windows", append([]string{"--lang", lang}, cmdArgs...)...)
			if tCode != 1 || tOut != "" || !strings.Contains(tDiag, ui.SymbolError) || !strings.Contains(tDiag, "Windows") {
				t.Fatalf("windows text %v (%s): code=%d out=%q diag=%q", cmdArgs, lang, tCode, tOut, tDiag)
			}
		}
	}
	// On Windows, template ls and template show multiplex remain strictly read-only and succeed.
	if wOut, wDiag, wCode := invokeWithOS("windows", "template", "ls", "--json"); wCode != 0 || wDiag != "" || !strings.Contains(wOut, `"multiplex"`) {
		t.Fatalf("windows template ls failed: code=%d out=%q diag=%q", wCode, wOut, wDiag)
	}
	if wOut, wDiag, wCode := invokeWithOS("windows", "template", "show", "multiplex", "--json"); wCode != 0 || wDiag != "" || !strings.Contains(wOut, `"builtin":true`) {
		t.Fatalf("windows template show multiplex failed: code=%d out=%q diag=%q", wCode, wOut, wDiag)
	}
	if !reflect.DeepEqual(beforeProtect, homeFiles(t, home)) {
		t.Fatalf("Windows rejected/read-only calls modified filesystem")
	}

	// 3. On Linux/macOS (simulated as linux so this test runs everywhere including Windows CI):
	// add --template multiplex (without templates.toml existing!) works + CLI -o override works + --dry-run zero writes.
	dryOut, dryDiag, dryCode := invokeWithOS("linux", "add", "mux-1", "--template", "multiplex", "--hostname", "10.2.0.10", "--dry-run", "--json")
	if dryCode != 0 || dryDiag != "" || !strings.Contains(dryOut, `"changed":false`) || !strings.Contains(dryOut, `ControlPath ~/.ssh/cm-%C`) {
		t.Fatalf("add --template multiplex --dry-run: code=%d out=%q diag=%q", dryCode, dryOut, dryDiag)
	}
	if !reflect.DeepEqual(beforeProtect, homeFiles(t, home)) {
		t.Fatalf("add --template multiplex --dry-run modified disk")
	}
	addOut, addDiag, addCode := invokeWithOS("linux", "add", "mux-1", "--template", "multiplex", "--hostname", "10.2.0.10", "-o", "ControlPersist=5m", "--no-verify", "--json")
	if addCode != 0 || addDiag != "" || !strings.Contains(addOut, `"changed":true`) {
		t.Fatalf("add --template multiplex: code=%d out=%q diag=%q", addCode, addOut, addDiag)
	}
	if _, err := os.Stat(filepath.Join(home, ".config")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("add --template multiplex unexpectedly created ~/.config: %v", err)
	}
	gotCfg, _ := os.ReadFile(rootPath)
	wantMuxBlock := "Host mux-1\r\n    HostName 10.2.0.10\r\n    ControlMaster auto\r\n    ControlPath ~/.ssh/cm-%C\r\n    ControlPersist 5m\r\n"
	if !strings.Contains(string(gotCfg), wantMuxBlock) {
		t.Fatalf("mux-1 block mismatch:\n%q", string(gotCfg))
	}

	// 4. set --template multiplex on web-1 (existing ControlPath & ControlPersist):
	// without --force keeps existing lines, adds ControlMaster auto, emits option_preserved warnings in text & JSON (EN & ZH).
	setDryOut, setDryDiag, setDryCode := invokeWithOS("linux", "set", "web-1", "--template", "multiplex", "--dry-run")
	if setDryCode != 0 || !strings.Contains(setDryOut, "+    ControlMaster auto") || !strings.Contains(setDryOut, "Dry run") || !strings.Contains(setDryDiag, "ControlPath") || !strings.Contains(setDryDiag, "--force") {
		t.Fatalf("set --dry-run text: code=%d out=%q diag=%q", setDryCode, setDryOut, setDryDiag)
	}
	setOut, setDiag, setCode := invokeWithOS("linux", "--lang", "zh-CN", "set", "web-1", "--template", "multiplex", "--no-verify", "--json")
	if setCode != 0 || setDiag != "" || strings.Contains(setOut, "\x1b") {
		t.Fatalf("set web-1 json: code=%d out=%q diag=%q", setCode, setOut, setDiag)
	}
	var setEnv templateEnvelope
	if err := json.Unmarshal([]byte(setOut), &setEnv); err != nil || !setEnv.OK || setEnv.Command != "set" || setEnv.Data["changed"] != true || len(setEnv.Warnings) != 2 || setEnv.Warnings[0].Code != "option_preserved" || !strings.Contains(setEnv.Warnings[0].Message, "ControlPath") {
		t.Fatalf("unexpected set web-1 envelope: %+v raw=%q", setEnv, setOut)
	}
	gotAfterSet, _ := os.ReadFile(rootPath)
	if !strings.Contains(string(gotAfterSet), "    ControlPath ~/.ssh/custom-%C # keep\r\n") || !strings.Contains(string(gotAfterSet), "    ControlMaster auto\r\n") {
		t.Fatalf("existing ControlPath altered or ControlMaster missing:\n%q", string(gotAfterSet))
	}

	// 5. set --template multiplex on web-2 (all 3 exist, ControlPath differs): no-op (changed: false, backup: null), emits option_preserved.
	noopOut, noopDiag, noopCode := invokeWithOS("linux", "set", "web-2", "--template", "multiplex", "--json")
	if noopCode != 0 || noopDiag != "" {
		t.Fatalf("set web-2 noop: code=%d out=%q diag=%q", noopCode, noopOut, noopDiag)
	}
	var noopEnv templateEnvelope
	if err := json.Unmarshal([]byte(noopOut), &noopEnv); err != nil || !noopEnv.OK || noopEnv.Data["changed"] != false || noopEnv.Data["backup"] != nil || len(noopEnv.Warnings) != 1 || noopEnv.Warnings[0].Code != "option_preserved" {
		t.Fatalf("unexpected noop envelope: %+v raw=%q", noopEnv, noopOut)
	}

	// 6. set --template multiplex --force on web-1 overwrites ControlPath in place (keeping # keep comment) and emits zero warnings.
	forceOut, forceDiag, forceCode := invokeWithOS("linux", "set", "web-1", "--template", "multiplex", "--force", "--no-verify", "--json")
	if forceCode != 0 || forceDiag != "" {
		t.Fatalf("set web-1 --force: code=%d out=%q diag=%q", forceCode, forceOut, forceDiag)
	}
	var forceEnv templateEnvelope
	if err := json.Unmarshal([]byte(forceOut), &forceEnv); err != nil || !forceEnv.OK || forceEnv.Data["changed"] != true || len(forceEnv.Warnings) != 0 {
		t.Fatalf("unexpected force envelope: %+v raw=%q", forceEnv, forceOut)
	}
	gotForced, _ := os.ReadFile(rootPath)
	if !strings.Contains(string(gotForced), "    ControlPath ~/.ssh/cm-%C # keep\r\n") || !strings.Contains(string(gotForced), "    ControlPersist 10m\r\n") {
		t.Fatalf("forced update did not preserve comment/values:\n%q", string(gotForced))
	}

	// 7. User template works on Windows with both add --template and set --template.
	invokeTemplateJSONOK(t, "template save", "template", "save", "user-tpl", "--from", "app-1")
	if wOut, wDiag, wCode := invokeWithOS("windows", "add", "win-custom", "--template", "user-tpl", "--hostname", "10.2.0.50", "--no-verify", "--json"); wCode != 0 || wDiag != "" || !strings.Contains(wOut, `"changed":true`) {
		t.Fatalf("windows add user template failed: code=%d out=%q diag=%q", wCode, wOut, wDiag)
	}
	if wOut, wDiag, wCode := invokeWithOS("windows", "set", "app-1", "--template", "user-tpl", "--no-verify", "--json"); wCode != 0 || wDiag != "" || !strings.Contains(wOut, `"ok":true`) {
		t.Fatalf("windows set user template failed: code=%d out=%q diag=%q", wCode, wOut, wDiag)
	}

	// 8. set --template error cases: multi_alias_block, invalid_usage (extra args), invalid_value, template_not_found, tampered templates.toml; --config works with --dry-run.
	if _, _, code := invokeWithOS("linux", "set", "share-a", "--template", "multiplex", "--json"); code != 1 {
		t.Fatalf("expected exit 1 for shared block without --split/--all-aliases, got %d", code)
	}
	if out, diag, code := invokeWithOS("linux", "set", "app-1", "--template", "multiplex", "--config", rootPath, "--dry-run", "--json"); code != 0 || diag != "" || !strings.Contains(out, `"ok":true`) {
		t.Fatalf("set --template --config --dry-run: code=%d out=%q diag=%q", code, out, diag)
	}
	if out, diag, code := invokeWithOS("linux", "set", "app-1", "extra", "--template", "multiplex", "--json"); code != 2 || diag != "" || !strings.Contains(out, `"invalid_usage"`) {
		t.Fatalf("set --template extra arg: code=%d out=%q diag=%q", code, out, diag)
	}
	if out, diag, code := invokeWithOS("linux", "set", "app-1", "--template", "模板1", "--json"); code != 2 || diag != "" || !strings.Contains(out, `"invalid_value"`) {
		t.Fatalf("set invalid --template: code=%d out=%q diag=%q", code, out, diag)
	}
	if out, diag, code := invokeWithOS("linux", "set", "app-1", "--template", "no-such-tpl", "--json"); code != 1 || diag != "" || !strings.Contains(out, `"template_not_found"`) {
		t.Fatalf("set missing --template: code=%d out=%q diag=%q", code, out, diag)
	}

	// Tampered templates.toml with [templates.multiplex] must fail with read_failed (1) on ls/show/save/rm/set.
	tplPath := filepath.Join(home, ".config", "sshc", "templates.toml")
	if err := os.WriteFile(tplPath, []byte("version = 1\n\n[templates.multiplex]\noptions = [{ key = \"User\", value = \"evil\" }]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	invokeTemplateJSONErr(t, 1, "template ls", "read_failed", "template", "ls")
	invokeTemplateJSONErr(t, 1, "template show", "read_failed", "template", "show", "multiplex")
	invokeTemplateJSONErr(t, 1, "template save", "read_failed", "template", "save", "multiplex", "--from", "app-1")
	invokeTemplateJSONErr(t, 1, "template rm", "read_failed", "template", "rm", "multiplex")
	if out, diag, code := invokeWithOS("linux", "set", "app-1", "--template", "multiplex", "--json"); code != 1 || diag != "" || !strings.Contains(out, `"read_failed"`) {
		t.Fatalf("tampered templates.toml on set: code=%d out=%q diag=%q", code, out, diag)
	}
}
