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

func TestRootHelp(t *testing.T) {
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
	if strings.Contains(want, "Commands:") || strings.Contains(want, "completion") {
		t.Fatal(want)
	}
}

func TestUnknownInput(t *testing.T) {
	for _, arg := range []string{"ls", "--tui", "-o", "completion"} {
		out, diag, code := invoke(arg)
		if out != "" || !strings.Contains(diag, arg) || code != 2 {
			t.Errorf("%s: %d %q %q", arg, code, out, diag)
		}
	}
}

func TestHelpWithoutSSH(t *testing.T) {
	home := t.TempDir()
	for _, key := range []string{"HOME", "USERPROFILE"} {
		t.Setenv(key, home)
	}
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
		if err := os.Rename(config, target); err != nil {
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
	var first string
	for _, args := range [][]string{{"--json"}, {"--help", "--output", "json"}} {
		out, diag, code := invoke(args...)
		var help struct {
			Name, Usage string
			Flags       []string
		}
		if code != 0 || diag != "" || json.Unmarshal([]byte(out), &help) != nil ||
			help.Name != "sshc" || !strings.Contains(help.Usage, "sshc") ||
			!slices.Equal(help.Flags, []string{"-h", "--help", "--json", "--lang", "--output"}) {
			t.Fatalf("%v: %d %q %q", args, code, out, diag)
		}
		if first != "" && out != first {
			t.Fatal("help formats differ")
		}
		first = out
	}
}

func TestStructuredError(t *testing.T) {
	for _, args := range [][]string{{"--json", "ls"}, {"--output", "json", "ls"}, {"--json", "--tui"}} {
		out, diag, code := invoke(args...)
		var result struct {
			Error struct{ Code, Message string }
		}
		if code != 2 || diag != "" || json.Unmarshal([]byte(out), &result) != nil ||
			result.Error.Code != "invalid_usage" || !strings.Contains(result.Error.Message, args[len(args)-1]) {
			t.Fatalf("%v: %d %q %q", args, code, out, diag)
		}
	}
}

func TestLanguageAndPlainOutput(t *testing.T) {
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
			{nil, "显示帮助", 0}, {[]string{"--lang", "en"}, "Show help", 0},
			{[]string{"--tui"}, "未知选项", 2}, {[]string{"--lang=en", "--tui"}, "Unknown option", 2},
			{[]string{"--json", "ls"}, "未知参数", 2}, {[]string{"--lang=en", "--json", "ls"}, "Unknown argument", 2},
		} {
			out, diag, code := invoke(tc.args...)
			if code != tc.code || !strings.Contains(out+diag, tc.want) || strings.Contains(out+diag, "\x1b") {
				t.Errorf("%v: %d %q %q", tc.args, code, out, diag)
			}
		}
	}
	t.Setenv("SSHC_LANG", "")
	t.Setenv("LC_ALL", "zh_CN.UTF-8")
	out, _, _ := invoke()
	if !strings.Contains(out, "用法") {
		t.Fatal(out)
	}
}
