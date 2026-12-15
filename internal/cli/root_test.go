package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func invoke(args ...string) (string, string, int) {
	var out, diag bytes.Buffer
	code := Run(append([]string{}, args...), &out, &diag)
	return out.String(), diag.String(), code
}

func isolateCleanEnv(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("XDG_STATE_HOME", "")
	t.Setenv("SSHC_DEPRECATED", "")
	t.Setenv("SSHC_COMPAT", "")
	return home
}

func TestRootHelp(t *testing.T) {
	isolateCleanEnv(t)
	t.Setenv("SSHC_LANG", "en")
	want, diag, code := invoke()
	if code != 0 || diag != "" || !strings.Contains(want, "Usage: sshc") {
		t.Fatalf("default help: %d %q %q", code, want, diag)
	}
	for _, arg := range []string{"--help", "-h"} {
		got, diag, code := invoke(arg)
		if got != want || diag != "" || code != 0 {
			t.Errorf("%s: %d %q %q", arg, code, got, diag)
		}
	}
	for _, mustHave := range []string{"Commands:", "version", "--version", "--json", "--output", "--lang", "--help"} {
		if !strings.Contains(want, mustHave) {
			t.Fatalf("root help missing %q:\n%s", mustHave, want)
		}
	}
	for _, mustNotHave := range []string{"completion", "-v,", "--tui", "-o,"} {
		if strings.Contains(want, mustNotHave) {
			t.Fatalf("root help unexpectedly contains %q:\n%s", mustNotHave, want)
		}
	}
}

func TestUnknownInput(t *testing.T) {
	isolateCleanEnv(t)
	for _, lang := range []string{"en", "zh-CN"} {
		t.Setenv("SSHC_LANG", lang)
		for _, arg := range []string{"unknown-command", "--tui", "-o", "completion", "help"} {
			out, diag, code := invoke(arg)
			if out != "" || !strings.Contains(diag, arg) || code != 2 {
				t.Errorf("lang=%s arg=%s: %d %q %q", lang, arg, code, out, diag)
			}
		}
	}
}

func TestHelpWithoutSSH(t *testing.T) {
	home := isolateCleanEnv(t)
	t.Setenv("PATH", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "config"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	check := func() {
		t.Helper()
		if _, diag, code := invoke("--help"); diag != "" || code != 0 {
			t.Fatalf("help: %d %q", code, diag)
		}
	}
	check()
	entries, err := os.ReadDir(home)
	if err != nil || len(entries) != 0 {
		t.Fatalf("home modified: %v %v", entries, err)
	}
	dir := filepath.Join(home, ".ssh")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(dir, "config")
	data := []byte("\xef\xbb\xbfHost example\r\n  HostName server\n")
	if err := os.WriteFile(config, data, 0400); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(config)
	if err != nil {
		t.Fatal(err)
	}
	check()
	after, err := os.Stat(config)
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(config)
	if err != nil || !bytes.Equal(data, got) || before.Mode() != after.Mode() || !os.SameFile(before, after) {
		t.Fatalf("SSH config changed: %v", err)
	}
	t.Run("symlink", func(t *testing.T) {
		target := filepath.Join(dir, "target")
		if err := os.Chmod(config, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(config, target); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(target, 0400); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, config); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		check()
		name, err := os.Readlink(config)
		if err != nil || name != target {
			t.Fatalf("link changed: %q %v", name, err)
		}
		got, err := os.ReadFile(target)
		if err != nil || !bytes.Equal(data, got) {
			t.Fatalf("target changed: %v", err)
		}
	})
}

func TestStructuredHelp(t *testing.T) {
	isolateCleanEnv(t)
	var first string
	for _, args := range [][]string{{"--json"}, {"--help", "--output", "json"}} {
		out, diag, code := invoke(args...)
		var help struct {
			Schema, Name, Usage string
			Commands, Flags     []string
		}
		if code != 0 || diag != "" || json.Unmarshal([]byte(out), &help) != nil ||
			help.Schema != "sshc/v1" ||
			help.Name != "sshc" || !strings.Contains(help.Usage, "sshc") ||
			!slices.Equal(help.Commands, []string{"add", "cp", "ls", "rename", "rm", "set", "show", "undo", "unset", "version"}) ||
			!slices.Equal(help.Flags, []string{"-h", "--help", "--json", "--lang", "--output", "--version"}) {
			t.Fatalf("%v: %d %q %q", args, code, out, diag)
		}
		if slices.Contains(help.Flags, "-v") || slices.Contains(help.Flags, "-o") {
			t.Fatalf("reserved shorthands exposed in flags: %v", help.Flags)
		}
		if first != "" && out != first {
			t.Fatal("help formats differ")
		}
		first = out
	}
}

func TestStructuredError(t *testing.T) {
	isolateCleanEnv(t)
	for _, args := range [][]string{
		{"--json", "unknown-command"},
		{"--output", "json", "unknown-command"},
		{"--json", "--tui"},
		{"--output", "text", "--tui", "--json"},
		{"--json=false", "--tui", "--output", "json"},
	} {
		out, diag, code := invoke(args...)
		var result struct {
			Schema string
			Error  struct{ Code, Message string }
		}
		if code != 2 || diag != "" || json.Unmarshal([]byte(out), &result) != nil ||
			result.Schema != "sshc/v1" ||
			result.Error.Code != "invalid_usage" || result.Error.Message == "" {
			t.Fatalf("%v: %d %q %q", args, code, out, diag)
		}
	}
}

func TestLanguageAndPlainOutput(t *testing.T) {
	isolateCleanEnv(t)
	t.Setenv("LC_ALL", "en_US.UTF-8")
	t.Setenv("SSHC_LANG", "zh-CN")
	t.Setenv("CLICOLOR_FORCE", "1")
	for _, noColor := range []string{"", "1"} {
		t.Setenv("NO_COLOR", noColor)
		for _, tc := range []struct {
			args []string
			want string
			code int
		}{
			{nil, "显示帮助", 0},
			{[]string{"--lang", "en"}, "Show help", 0},
			{[]string{"--tui"}, "未知选项", 2},
			{[]string{"--lang=en", "--tui"}, "Unknown option", 2},
			{[]string{"--json", "unknown-command"}, "未知参数", 2},
			{[]string{"--lang=en", "--json", "unknown-command"}, "Unknown argument", 2},
		} {
			out, diag, code := invoke(tc.args...)
			if code != tc.code || !strings.Contains(out+diag, tc.want) || strings.Contains(out+diag, "\x1b") {
				t.Errorf("%v: %d %q %q", tc.args, code, out, diag)
			}
			if slices.Contains(tc.args, "--json") {
				var payload map[string]any
				if err := json.Unmarshal([]byte(out), &payload); err != nil || payload["schema"] != "sshc/v1" {
					t.Errorf("%v: missing schema in JSON: %q err=%v", tc.args, out, err)
				}
			}
		}
	}
	t.Setenv("SSHC_LANG", "")
	t.Setenv("LC_ALL", "zh_CN.UTF-8")
	out, _, _ := invoke()
	if !strings.Contains(out, "用法") || !strings.Contains(out, "显示版本信息") {
		t.Fatal(out)
	}
}
