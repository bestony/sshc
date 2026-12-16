package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"github.com/bestony/sshc/internal/schema"
	"github.com/bestony/sshc/internal/terminal"
	"github.com/bestony/sshc/internal/ui"
	"github.com/spf13/cobra"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

type fakeTermWriter struct {
	bytes.Buffer
	fd uintptr
}

func (f *fakeTermWriter) Fd() uintptr { return f.fd }

type fakeStdin struct {
	fd uintptr
}

func (f fakeStdin) Fd() uintptr { return f.fd }

func mapEnv(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func cleanColorEnv(t *testing.T) {
	t.Helper()
	t.Setenv("NO_COLOR", "")
	t.Setenv("CLICOLOR_FORCE", "")
	t.Setenv("FORCE_COLOR", "")
	t.Setenv("SSHC_OUTPUT", "")
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(t.TempDir(), "no-config"))
}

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
	t.Setenv("SSHC_OUTPUT", "")
	t.Setenv("SSHC_DEPRECATED", "")
	t.Setenv("SSHC_COMPAT", "")
	return home
}

func TestRootHelp(t *testing.T) {
	home := isolateCleanEnv(t)
	cleanColorEnv(t)
	t.Setenv("SSHC_LANG", "en")
	t.Setenv("SSHC_CONFIG", "")

	// Bare `sshc` outputs concise help (<= 10 lines) with common commands, --tui, help, and config path/source on last line.
	shortOut, shortDiag, shortCode := invoke()
	if shortCode != 0 || shortDiag != "" {
		t.Fatalf("bare sshc: %d %q %q", shortCode, shortOut, shortDiag)
	}
	lines := strings.Split(strings.TrimRight(shortOut, "\n"), "\n")
	if len(lines) > 10 {
		t.Fatalf("bare sshc must be <= 10 lines, got %d:\n%s", len(lines), shortOut)
	}
	for _, mustHave := range []string{"ls", "show", "add", "set", "connect", "sshc --tui", "sshc help"} {
		if !strings.Contains(shortOut, mustHave) {
			t.Fatalf("bare sshc missing %q:\n%s", mustHave, shortOut)
		}
	}
	lastLine := lines[len(lines)-1]
	if !strings.Contains(lastLine, "~/.ssh/config") || !strings.Contains(lastLine, "(default)") {
		t.Fatalf("bare sshc last line missing default config/source: %q", lastLine)
	}

	// SSHC_CONFIG source vs --config overriding SSHC_CONFIG.
	envCfg := filepath.Join(home, "env.conf")
	flagCfg := filepath.Join(home, "flag.conf")
	t.Setenv("SSHC_CONFIG", envCfg)
	envOut, envDiag, envCode := invoke()
	if envCode != 0 || envDiag != "" {
		t.Fatalf("SSHC_CONFIG bare sshc: %d %q %q", envCode, envOut, envDiag)
	}
	envLines := strings.Split(strings.TrimRight(envOut, "\n"), "\n")
	if len(envLines) > 10 || !strings.Contains(envLines[len(envLines)-1], "~/env.conf") || !strings.Contains(envLines[len(envLines)-1], "(SSHC_CONFIG)") {
		t.Fatalf("SSHC_CONFIG last line mismatch: %q", envLines[len(envLines)-1])
	}
	flagOut, flagDiag, flagCode := invoke("--config", flagCfg)
	if flagCode != 0 || flagDiag != "" {
		t.Fatalf("--config bare sshc: %d %q %q", flagCode, flagOut, flagDiag)
	}
	flagLines := strings.Split(strings.TrimRight(flagOut, "\n"), "\n")
	if len(flagLines) > 10 || !strings.Contains(flagLines[len(flagLines)-1], "~/flag.conf") || !strings.Contains(flagLines[len(flagLines)-1], "(--config)") {
		t.Fatalf("--config last line mismatch: %q", flagLines[len(flagLines)-1])
	}
	t.Setenv("SSHC_CONFIG", "")

	// Full help via --help, -h, and help remain identical and list all visible commands & options.
	want, diag, code := invoke("--help")
	if code != 0 || diag != "" || !strings.Contains(want, "Usage: sshc") {
		t.Fatalf("full root help: %d %q %q", code, want, diag)
	}
	for _, arg := range []string{"-h", "help"} {
		got, diag, code := invoke(arg)
		if got != want || diag != "" || code != 0 {
			t.Errorf("%s: %d %q %q", arg, code, got, diag)
		}
	}
	for _, mustHave := range []string{"Commands:", "agent", "askpass", "check", "completion", "doctor", "exec", "export", "files", "group", "help", "import", "include", "key", "knock", "known", "man", "mv", "settings", "tag", "tags", "template", "version", "--version", "--json", "--output", "--lang", "--help", "--tag", "--group"} {
		if !strings.Contains(want, mustHave) {
			t.Fatalf("root help missing %q:\n%s", mustHave, want)
		}
	}
	for _, mustNotHave := range []string{"__complete", "__completeNoDesc", "__askpass", "__update-check", "proxy", "-v,", "-o,"} {
		if strings.Contains(want, mustNotHave) {
			t.Fatalf("root help unexpectedly contains %q:\n%s", mustNotHave, want)
		}
	}
}

func TestUnknownInput(t *testing.T) {
	isolateCleanEnv(t)
	for _, lang := range []string{"en", "zh-CN"} {
		t.Setenv("SSHC_LANG", lang)
		for _, arg := range []string{"unknown-command", "--unknown-option", "-o"} {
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
		for _, args := range [][]string{nil, {"--help"}, {"help"}} {
			if _, diag, code := invoke(args...); diag != "" || code != 0 {
				t.Fatalf("%v: %d %q", args, code, diag)
			}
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
	home := isolateCleanEnv(t)
	t.Setenv("SSHC_CONFIG", "")
	wantDefaultPath := filepath.Join(home, ".ssh", "config")
	var first string
	for _, args := range [][]string{{"--json"}, {"--help", "--output", "json"}, {"--help", "--output", "json", "--color=always"}, {"help", "--json"}} {
		out, diag, code := invoke(args...)
		var help schema.Envelope[schema.CommandHelpData]
		if code != 0 || diag != "" || strings.Contains(out, "\x1b") || json.Unmarshal([]byte(out), &help) != nil ||
			help.Schema != "sshc/v1" || help.Command != "help" || !help.OK || help.Data == nil || help.Error != nil || help.Warnings == nil ||
			help.Data.Name != "sshc" || !strings.Contains(help.Data.Usage, "sshc") ||
			help.Data.ConfigFile == nil || help.Data.ConfigFile.Value == nil || *help.Data.ConfigFile.Value != wantDefaultPath || help.Data.ConfigSource != "default" ||
			!slices.Equal(help.Data.Commands, []string{"add", "agent", "askpass", "backup", "check", "cmd", "code", "completion", "connect", "cp", "doctor", "exec", "export", "files", "group", "help", "import", "include", "key", "knock", "known", "ls", "man", "mv", "pass", "rename", "rm", "schema", "set", "settings", "show", "tag", "tags", "template", "tunnel", "undo", "unset", "version"}) ||
			!slices.Equal(help.Data.Flags, []string{"--color", "--config", "--group", "-h", "--help", "--json", "--lang", "--output", "--schema", "--tag", "--tui", "--version"}) {
			t.Fatalf("%v: %d %q %q", args, code, out, diag)
		}
		if slices.Contains(help.Data.Commands, "proxy") || slices.Contains(help.Data.Commands, "__askpass") || slices.Contains(help.Data.Commands, "__update-check") {
			t.Fatalf("hidden internal command exposed in commands: %v", help.Data.Commands)
		}
		if slices.Contains(help.Data.Commands, "__complete") || slices.Contains(help.Data.Commands, "__completeNoDesc") {
			t.Fatalf("hidden completion protocol command exposed in commands: %v", help.Data.Commands)
		}
		if slices.Contains(help.Data.Flags, "-v") || slices.Contains(help.Data.Flags, "-o") {
			t.Fatalf("reserved shorthands exposed in flags: %v", help.Data.Flags)
		}
		if first != "" && out != first {
			t.Fatal("help formats differ")
		}
		first = out
	}

	// Verify config_source transitions for env, flag, and unresolvable home (config_file: null).
	envCfg := filepath.Join(home, "env.conf")
	flagCfg := filepath.Join(home, "flag.conf")
	t.Setenv("SSHC_CONFIG", envCfg)
	if out, diag, code := invoke("--json"); code != 0 || diag != "" || !strings.Contains(out, `"config_source":"env"`) {
		t.Fatalf("env json help: %d %q %q", code, out, diag)
	}
	if out, diag, code := invoke("--json", "--config", flagCfg); code != 0 || diag != "" || !strings.Contains(out, `"config_source":"flag"`) {
		t.Fatalf("flag json help: %d %q %q", code, out, diag)
	}
	var nullOut, nullErr bytes.Buffer
	nullCode := runWithConfig([]string{"--json"}, &nullOut, &nullErr, runConfig{
		getenv:      mapEnv(map[string]string{"SSHC_LANG": "en"}),
		userHomeDir: func() (string, error) { return "", errors.New("no home") },
	})
	if nullCode != 0 || nullErr.String() != "" || !strings.Contains(nullOut.String(), `"config_file":null`) || !strings.Contains(nullOut.String(), `"config_source":"default"`) {
		t.Fatalf("no-home json help: %d %q %q", nullCode, nullOut.String(), nullErr.String())
	}
}

func TestStructuredError(t *testing.T) {
	isolateCleanEnv(t)
	for _, args := range [][]string{
		{"--json", "unknown-command"},
		{"--output", "json", "unknown-command"},
		{"--json", "--unknown-option"},
		{"--output", "text", "--unknown-option", "--json"},
		{"--json=false", "--unknown-option", "--output", "json"},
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
	cleanColorEnv(t)
	t.Setenv("LC_ALL", "en_US.UTF-8")
	t.Setenv("SSHC_LANG", "zh-CN")
	t.Setenv("CLICOLOR_FORCE", "1")

	// With NO_COLOR=1 (beats CLICOLOR_FORCE), all text and JSON outputs must be strictly ANSI-free.
	t.Setenv("NO_COLOR", "1")
	for _, tc := range []struct {
		args []string
		want string
		code int
	}{
		{nil, "配置文件：~/.ssh/config（默认）", 0}, {[]string{"--lang", "en"}, "Config: ~/.ssh/config (default)", 0},
		{[]string{"--help"}, "显示帮助", 0}, {[]string{"--help", "--lang", "en"}, "Show help", 0},
		{[]string{"--help"}, "检查主机 TCP 端口连通性", 0}, {[]string{"--help", "--lang", "en"}, "Check TCP port reachability", 0},
		{[]string{"--help"}, "显示命令或主题帮助", 0}, {[]string{"--help", "--lang", "en"}, "Show help for a command or topic", 0},
		{[]string{"--help"}, "生成 man 手册页", 0}, {[]string{"--help", "--lang", "en"}, "Generate man pages", 0},
		{[]string{"man", "--help"}, "生成 man 手册页的目标根目录", 0}, {[]string{"man", "--help", "--lang", "en"}, "Target root directory for generated man pages", 0},
		{[]string{"--help"}, "执行主机端口敲门", 0}, {[]string{"--help", "--lang", "en"}, "Knock port sequence for a host", 0},
		{[]string{"--help"}, "生成 shell 补全脚本", 0}, {[]string{"--help", "--lang", "en"}, "Generate shell completion script", 0},
		{[]string{"--help"}, "管理 known_hosts 主机指纹", 0}, {[]string{"--help", "--lang", "en"}, "Manage known_hosts fingerprints", 0},
		{[]string{"--help"}, "列出、生成、部署、撤销并轮换 SSH 密钥", 0}, {[]string{"--help", "--lang", "en"}, "List, generate, install, revoke, and rotate SSH keys", 0},
		{[]string{"--help"}, "检测 SSH Agent 并配置 IdentityAgent", 0}, {[]string{"--help", "--lang", "en"}, "Inspect SSH agents and configure IdentityAgent", 0},
		{[]string{"--help"}, "管理命名主机模板", 0}, {[]string{"--help", "--lang", "en"}, "Manage named host templates", 0},
		{[]string{"--help"}, "显示 Include 文件结构", 0}, {[]string{"--help", "--lang", "en"}, "Show Include file tree", 0},
		{[]string{"--help"}, "在文件间移动主机", 0}, {[]string{"--help", "--lang", "en"}, "Move a host to another file", 0},
		{[]string{"mv", "--help"}, "Include 树中的目标配置文件路径", 0}, {[]string{"mv", "--help", "--lang", "en"}, "Target SSH config file in the Include tree", 0},
		{[]string{"mv", "--help"}, "多处定义时指定源配置文件路径", 0},
		{[]string{"--unknown-option"}, "未知选项", 2}, {[]string{"--lang=en", "--unknown-option"}, "Unknown option", 2},
		{[]string{"--json", "unknown-command"}, "未知参数", 2}, {[]string{"--lang=en", "--json", "unknown-command"}, "Unknown argument", 2},
	} {
		out, diag, code := invoke(tc.args...)
		if code != tc.code || !strings.Contains(out+diag, tc.want) || strings.Contains(out+diag, "\x1b") {
			t.Errorf("NO_COLOR=1 %v: %d %q %q", tc.args, code, out, diag)
		}
	}

	// With NO_COLOR unset and CLICOLOR_FORCE=1: text mode colors headings/errors while stripping ANSI preserves full copy;
	// --color=never disables color; JSON mode remains completely ANSI-free.
	t.Setenv("NO_COLOR", "")
	for _, tc := range []struct {
		args      []string
		want      string
		code      int
		wantColor bool
	}{
		{nil, "配置文件：~/.ssh/config（默认）", 0, true},
		{[]string{"--lang", "en"}, "Config: ~/.ssh/config (default)", 0, true},
		{[]string{"--color=never"}, "配置文件：~/.ssh/config（默认）", 0, false},
		{[]string{"--help"}, "显示帮助", 0, true},
		{[]string{"--help", "--lang", "en"}, "Show help", 0, true},
		{[]string{"--help", "--color=never"}, "显示帮助", 0, false},
		{[]string{"--unknown-option"}, "未知选项", 2, true},
		{[]string{"--lang=en", "--unknown-option"}, "Unknown option", 2, true},
		{[]string{"--color=never", "--unknown-option"}, "未知选项", 2, false},
		{[]string{"--json", "unknown-command"}, "未知参数", 2, false},
		{[]string{"--lang=en", "--json", "--color=always", "unknown-command"}, "Unknown argument", 2, false},
	} {
		out, diag, code := invoke(tc.args...)
		combined := out + diag
		hasANSI := strings.Contains(combined, "\x1b")
		if code != tc.code || hasANSI != tc.wantColor || !strings.Contains(ui.StripANSI(combined), tc.want) {
			t.Errorf("CLICOLOR_FORCE=1 %v: code=%d hasANSI=%v (want %v) out=%q diag=%q", tc.args, code, hasANSI, tc.wantColor, out, diag)
		}
	}

	// Fallback to shell locale when SSHC_LANG is unset.
	t.Setenv("CLICOLOR_FORCE", "")
	t.Setenv("SSHC_LANG", "")
	t.Setenv("LC_ALL", "zh_CN.UTF-8")
	out, _, code := invoke()
	if code != 0 || !strings.Contains(out, "配置文件：") || strings.Contains(out, "\x1b") {
		t.Fatalf("locale fallback (short help): %d %q", code, out)
	}
	fullOut, _, fullCode := invoke("--help")
	if fullCode != 0 || !strings.Contains(fullOut, "用法") || strings.Contains(fullOut, "\x1b") {
		t.Fatalf("locale fallback (full help): %d %q", fullCode, fullOut)
	}
}

func TestColorFlagAndConfigPrecedenceEndToEnd(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	cfgPath := filepath.Join(home, ".config", "sshc", "config.toml")
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, []byte("color = \"never\"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	ttyOut := &fakeTermWriter{fd: 700}
	pipeErr := &fakeTermWriter{fd: 701}
	prober := terminal.NewProber(
		func(fd int) bool { return fd == 700 },
		func(uintptr) bool { return false },
		nil,
		nil,
	)

	// 1. config.toml color="never" disables color on TTY when no flag/force env is set.
	code := runWithConfig([]string{"--help"}, ttyOut, pipeErr, runConfig{
		getenv:      mapEnv(map[string]string{"TERM": "xterm-256color", "SSHC_LANG": "en"}),
		userHomeDir: func() (string, error) { return home, nil },
		streamOpts:  ui.StreamOptions{Prober: prober, GOOS: "linux"},
	})
	if code != 0 || strings.Contains(ttyOut.String(), "\x1b") {
		t.Fatalf("config never on TTY: code=%d out=%q", code, ttyOut.String())
	}

	// 2. --color=always overrides NO_COLOR=1, TERM=dumb, config="never", and pipe (like | less -R).
	var pipeOut, errBuf bytes.Buffer
	code = runWithConfig([]string{"--help", "--color=always"}, &pipeOut, &errBuf, runConfig{
		getenv: mapEnv(map[string]string{
			"NO_COLOR":  "1",
			"TERM":      "dumb",
			"SSHC_LANG": "en",
		}),
		userHomeDir: func() (string, error) { return home, nil },
		streamOpts:  ui.StreamOptions{Prober: prober, GOOS: "linux"},
	})
	if code != 0 || !strings.Contains(pipeOut.String(), "\x1b[1mUsage:\x1b[0m") {
		t.Fatalf("--color=always pipe: code=%d out=%q err=%q", code, pipeOut.String(), errBuf.String())
	}

	// 3. Explicit --color=auto overrides config="never" on TTY.
	ttyOut.Reset()
	code = runWithConfig([]string{"--help", "--color=auto"}, ttyOut, pipeErr, runConfig{
		getenv:      mapEnv(map[string]string{"TERM": "xterm-256color", "SSHC_LANG": "en"}),
		userHomeDir: func() (string, error) { return home, nil },
		streamOpts:  ui.StreamOptions{Prober: prober, GOOS: "linux"},
	})
	if code != 0 || !strings.Contains(ttyOut.String(), "\x1b[1mUsage:\x1b[0m") {
		t.Fatalf("--color=auto overrides config never: code=%d out=%q", code, ttyOut.String())
	}

	// 3b. --color=never overrides CLICOLOR_FORCE=1, FORCE_COLOR=1, and TTY.
	ttyOut.Reset()
	code = runWithConfig([]string{"--help", "--color=never"}, ttyOut, pipeErr, runConfig{
		getenv: mapEnv(map[string]string{
			"TERM":           "xterm-256color",
			"CLICOLOR_FORCE": "1",
			"FORCE_COLOR":    "1",
			"SSHC_LANG":      "en",
		}),
		userHomeDir: func() (string, error) { return home, nil },
		streamOpts:  ui.StreamOptions{Prober: prober, GOOS: "linux"},
	})
	if code != 0 || strings.Contains(ttyOut.String(), "\x1b") {
		t.Fatalf("--color=never on forced TTY: code=%d out=%q", code, ttyOut.String())
	}

	// 4. Independent stdout (pipe) vs stderr (TTY) in default auto mode.
	var redirectedOut bytes.Buffer
	ttyErr := &fakeTermWriter{fd: 700}
	code = runWithConfig([]string{"--unknown-option"}, &redirectedOut, ttyErr, runConfig{
		getenv:      mapEnv(map[string]string{"TERM": "xterm-256color", "SSHC_LANG": "en"}),
		userHomeDir: func() (string, error) { return t.TempDir(), nil },
		streamOpts:  ui.StreamOptions{Prober: prober, GOOS: "linux"},
	})
	if code != 2 || redirectedOut.Len() != 0 || !strings.Contains(ttyErr.String(), "\x1b[31m") || !strings.Contains(ui.StripANSI(ttyErr.String()), "✗ Unknown option") {
		t.Fatalf("independent TTY stderr: code=%d out=%q err=%q", code, redirectedOut.String(), ttyErr.String())
	}

	// 5. Sanitized environment without HOME or XDG_CONFIG_HOME still renders help and exits 0.
	var sanitizedOut, sanitizedErr bytes.Buffer
	code = runWithConfig([]string{"--help"}, &sanitizedOut, &sanitizedErr, runConfig{
		getenv:      mapEnv(map[string]string{}),
		userHomeDir: func() (string, error) { return "", errors.New("$HOME is not defined") },
	})
	if code != 0 || sanitizedErr.Len() != 0 || !strings.Contains(sanitizedOut.String(), "Usage: sshc") {
		t.Fatalf("sanitized env help: code=%d out=%q err=%q", code, sanitizedOut.String(), sanitizedErr.String())
	}

	// 6. Forced-color config warning on redirected stderr restores Windows stdout console mode.
	badHome := t.TempDir()
	badCfg := filepath.Join(badHome, ".config", "sshc", "config.toml")
	if err := os.MkdirAll(filepath.Dir(badCfg), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(badCfg, []byte("color = \"invalid\"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	stdoutRestored := false
	winStdout := &fakeTermWriter{fd: 700}
	var redirectedStderr bytes.Buffer
	code = runWithConfig([]string{"--color=always"}, winStdout, &redirectedStderr, runConfig{
		getenv:      mapEnv(map[string]string{"SSHC_LANG": "en"}),
		userHomeDir: func() (string, error) { return badHome, nil },
		streamOpts: ui.StreamOptions{
			Prober: prober,
			GOOS:   "windows",
			EnableVT: func(io.Writer) (func() error, error) {
				return func() error {
					stdoutRestored = true
					return nil
				}, nil
			},
		},
	})
	if code != 0 || !stdoutRestored || !strings.Contains(redirectedStderr.String(), "\x1b[33m") {
		t.Fatalf("config warning Windows stdout guard: code=%d restored=%v err=%q", code, stdoutRestored, redirectedStderr.String())
	}
}

func TestInvalidColorFlagAndConfigErrors(t *testing.T) {
	t.Parallel()

	// Invalid --color flag value -> invalid_usage (exit 2) in EN/ZH and text/JSON.
	for _, tc := range []struct {
		name     string
		args     []string
		lang     string
		jsonMode bool
		wantSub  string
	}{
		{"flag_en_text", []string{"--color=red"}, "en", false, "Invalid --color value"},
		{"flag_zh_text", []string{"--color=red"}, "zh-CN", false, "--color 的值无效"},
		{"flag_en_json", []string{"--color=red", "--json"}, "en", true, "Invalid --color value"},
		{"flag_zh_json", []string{"--color=red", "--output", "json"}, "zh-CN", true, "--color 的值无效"},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var out, diag bytes.Buffer
			code := runWithConfig(tc.args, &out, &diag, runConfig{
				getenv:      mapEnv(map[string]string{"SSHC_LANG": tc.lang, "CLICOLOR_FORCE": "1"}),
				userHomeDir: func() (string, error) { return t.TempDir(), nil },
			})
			if code != 2 {
				t.Fatalf("exit code = %d, want 2 (out=%q diag=%q)", code, out.String(), diag.String())
			}
			if tc.jsonMode {
				if diag.Len() != 0 || strings.Contains(out.String(), "\x1b") {
					t.Fatalf("JSON error unexpected diag=%q out=%q", diag.String(), out.String())
				}
				var payload struct {
					Error struct{ Code, Message string }
				}
				if err := json.Unmarshal(out.Bytes(), &payload); err != nil || payload.Error.Code != "invalid_usage" || !strings.Contains(payload.Error.Message, tc.wantSub) {
					t.Fatalf("JSON payload = %q err=%v", out.String(), err)
				}
			} else {
				if out.Len() != 0 || !strings.Contains(ui.StripANSI(diag.String()), tc.wantSub) || !strings.Contains(ui.StripANSI(diag.String()), ui.SymbolError) {
					t.Fatalf("text error out=%q diag=%q", out.String(), diag.String())
				}
			}
		})
	}

	// Invalid config.toml color -> non-fatal localized warning + fallback to auto (exit 0) in EN/ZH and text/JSON.
	for _, cfgBody := range []string{"color = true\n", "color = \"red\"\n"} {
		for _, tc := range []struct {
			name     string
			args     []string
			lang     string
			jsonMode bool
			wantSub  string
		}{
			{"cfg_en_text", nil, "en", false, "color"},
			{"cfg_zh_text", nil, "zh-CN", false, "color"},
			{"cfg_en_json", []string{"--json", "--color=always"}, "en", true, "color"},
			{"cfg_zh_json", []string{"--output", "json", "--lang", "zh-CN"}, "en", true, "color"},
		} {
			cfgBody := cfgBody
			tc := tc
			t.Run(tc.name+"_"+strings.TrimSpace(cfgBody), func(t *testing.T) {
				t.Parallel()
				home := t.TempDir()
				cfgPath := filepath.Join(home, ".config", "sshc", "config.toml")
				if err := os.MkdirAll(filepath.Dir(cfgPath), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(cfgPath, []byte(cfgBody), 0600); err != nil {
					t.Fatal(err)
				}
				var out, diag bytes.Buffer
				code := runWithConfig(tc.args, &out, &diag, runConfig{
					getenv:      mapEnv(map[string]string{"SSHC_LANG": tc.lang, "CLICOLOR_FORCE": "1"}),
					userHomeDir: func() (string, error) { return home, nil },
				})
				if code != 0 {
					t.Fatalf("exit code = %d, want 0 (out=%q diag=%q)", code, out.String(), diag.String())
				}
				if tc.jsonMode {
					if strings.Contains(out.String(), "\x1b") || strings.Contains(diag.String(), "\x1b") {
						t.Fatalf("JSON mode must not emit ANSI: out=%q diag=%q", out.String(), diag.String())
					}
					var payload schema.Envelope[schema.CommandHelpData]
					if err := json.Unmarshal(out.Bytes(), &payload); err != nil || payload.Schema != "sshc/v1" || payload.Command != "help" || !payload.OK || payload.Data == nil || payload.Data.Name != "sshc" {
						t.Fatalf("JSON help payload = %q err=%v", out.String(), err)
					}
					if diag.String() != "" || len(payload.Warnings) == 0 || !strings.Contains(payload.Warnings[0].Message, tc.wantSub) {
						t.Fatalf("JSON help expected merged config warning with %q and empty stderr, got warnings=%+v diag=%q", tc.wantSub, payload.Warnings, diag.String())
					}
				} else {
					if out.Len() == 0 || !strings.Contains(ui.StripANSI(diag.String()), tc.wantSub) || !strings.Contains(ui.StripANSI(diag.String()), ui.SymbolWarning) {
						t.Fatalf("text config warning out=%q diag=%q", out.String(), diag.String())
					}
				}
			})
		}
	}
}

func TestTTYRequiredPasswordErrorsInMinttyAndPipe(t *testing.T) {
	t.Parallel()

	minttyIn := fakeStdin{fd: 800}
	pipeIn := fakeStdin{fd: 801}
	prober := terminal.NewProber(
		func(int) bool { return false },
		func(fd uintptr) bool { return fd == 800 },
		nil,
		func(int) ([]byte, error) {
			t.Fatal("ReadPassword must never be called for mintty or pipe")
			return nil, nil
		},
	)

	cases := []struct {
		name     string
		stdin    any
		args     []string
		lang     string
		jsonMode bool
		wants    []string
	}{
		{
			name:  "mintty_en_text",
			stdin: minttyIn,
			lang:  "en",
			wants: []string{"Windows Terminal", "winpty sshc", ui.SymbolError},
		},
		{
			name:  "mintty_zh_text",
			stdin: minttyIn,
			lang:  "zh-CN",
			wants: []string{"Windows Terminal", "winpty sshc", "无回显", ui.SymbolError},
		},
		{
			name:     "mintty_en_json",
			stdin:    minttyIn,
			args:     []string{"--json", "--color=always"},
			lang:     "en",
			jsonMode: true,
			wants:    []string{"Windows Terminal", "winpty sshc"},
		},
		{
			name:     "mintty_zh_json",
			stdin:    minttyIn,
			args:     []string{"--output", "json"},
			lang:     "zh-CN",
			jsonMode: true,
			wants:    []string{"Windows Terminal", "winpty sshc", "无回显"},
		},
		{
			name:  "pipe_en_text",
			stdin: pipeIn,
			lang:  "en",
			wants: []string{"interactive terminal", ui.SymbolError},
		},
		{
			name:  "pipe_zh_text",
			stdin: pipeIn,
			lang:  "zh-CN",
			wants: []string{"非交互终端", ui.SymbolError},
		},
		{
			name:     "pipe_en_json",
			stdin:    pipeIn,
			args:     []string{"--json"},
			lang:     "en",
			jsonMode: true,
			wants:    []string{"interactive terminal"},
		},
		{
			name:     "pipe_zh_json",
			stdin:    pipeIn,
			args:     []string{"--json"},
			lang:     "zh-CN",
			jsonMode: true,
			wants:    []string{"非交互终端"},
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var out, diag bytes.Buffer
			code := runWithConfig(tc.args, &out, &diag, runConfig{
				getenv:      mapEnv(map[string]string{"SSHC_LANG": tc.lang, "CLICOLOR_FORCE": "1"}),
				userHomeDir: func() (string, error) { return t.TempDir(), nil },
				streamOpts:  ui.StreamOptions{Prober: prober, GOOS: "windows"},
				onRootRun: func(options, *ui.Theme, *ui.Theme) error {
					_, err := prober.ReadPassword(tc.stdin)
					return err
				},
			})
			if code != 2 {
				t.Fatalf("exit code = %d, want 2 (out=%q diag=%q)", code, out.String(), diag.String())
			}
			if tc.jsonMode {
				if diag.Len() != 0 || strings.Contains(out.String(), "\x1b") {
					t.Fatalf("JSON invalid_usage unexpected diag=%q out=%q", diag.String(), out.String())
				}
				var payload struct {
					Error struct{ Code, Message string }
				}
				if err := json.Unmarshal(out.Bytes(), &payload); err != nil || payload.Error.Code != "invalid_usage" {
					t.Fatalf("JSON payload = %q err=%v", out.String(), err)
				}
				for _, want := range tc.wants {
					if !strings.Contains(payload.Error.Message, want) {
						t.Errorf("JSON message %q missing %q", payload.Error.Message, want)
					}
				}
			} else {
				if out.Len() != 0 {
					t.Fatalf("text tty_required wrote stdout=%q", out.String())
				}
				plain := ui.StripANSI(diag.String())
				for _, want := range tc.wants {
					if !strings.Contains(plain, want) {
						t.Errorf("stderr %q missing %q", plain, want)
					}
				}
			}
		})
	}
}

func TestTUIEntry(t *testing.T) {
	isolateCleanEnv(t)
	for _, lang := range []string{"en", "zh-CN"} {
		t.Setenv("SSHC_LANG", lang)
		help, diag, code := invoke("--help", "--tui")
		full, fullDiag, fullCode := invoke("--help")
		bare, bareDiag, bareCode := invoke()
		if help != full || fullDiag != "" || fullCode != 0 || !strings.Contains(help, "--tui") || diag != "" || code != 0 {
			t.Fatalf("help %s: %d %q", lang, code, diag)
		}
		if bareCode != 0 || bareDiag != "" || !strings.Contains(bare, "sshc --tui") {
			t.Fatalf("bare %s: %d %q %q", lang, bareCode, bare, bareDiag)
		}
		for _, flags := range [][]string{{"--json", "--tui"}, {"--tui", "--output", "json"}} {
			out, diag, code := invoke(flags...)
			var result struct {
				Error struct{ Code, Message string }
			}
			if json.Unmarshal([]byte(out), &result) != nil || result.Error.Code != "invalid_usage" || !strings.Contains(result.Error.Message, "JSON") || diag != "" || code != 2 {
				t.Fatalf("%s: %q %q %d", lang, out, diag, code)
			}
		}
		out, diag, code := invoke("--tui")
		if out != "" || diag == "" || code != 1 {
			t.Fatalf("redirect: %q %q %d", out, diag, code)
		}
		// Root --tag / --group without --tui must fail with invalid_usage (exit 2) in text and JSON.
		for _, args := range [][]string{{"--tag", "prod"}, {"--group", "work"}} {
			o, d, c := invoke(args...)
			if c != 2 || o != "" || d == "" {
				t.Fatalf("root filter without --tui %v (%s): %d %q %q", args, lang, c, o, d)
			}
			cliError(t, 2, "invalid_usage", args...)
		}
		// Invalid --tag / --group values with --tui must fail with invalid_value (exit 2) before launching TUI.
		for _, args := range [][]string{{"--tui", "--tag", ""}, {"--tui", "--tag", "a,b"}, {"--tui", "--group", "   "}, {"--tui", "--group", "a\nb"}} {
			o, d, c := invoke(args...)
			if c != 2 || o != "" || d == "" {
				t.Fatalf("invalid tui filter %v (%s): %d %q %q", args, lang, c, o, d)
			}
		}
		// Valid --tui --tag --group passes validation and reaches TTY check (exit 1 on non-TTY).
		o, d, c := invoke("--tui", "--tag", "A", "--tag", "b", "--group", "Work Team")
		if c != 1 || o != "" || d == "" {
			t.Fatalf("valid tui filter on non-tty (%s): %d %q %q", lang, c, o, d)
		}
	}
}

func TestSSHCOutputEnvPrecedenceAndErrors(t *testing.T) {
	home := isolateCleanEnv(t)
	t.Setenv("SSHC_LANG", "en")

	// 1. SSHC_OUTPUT=json switches bare root, version, and unknown-command error to ANSI-free JSON.
	t.Setenv("SSHC_OUTPUT", "json")
	t.Setenv("CLICOLOR_FORCE", "1")

	rootOut, rootDiag, rootCode := invoke()
	var rootHelp schema.Envelope[schema.CommandHelpData]
	if rootCode != 0 || rootDiag != "" || strings.Contains(rootOut, "\x1b") ||
		json.Unmarshal([]byte(rootOut), &rootHelp) != nil || rootHelp.Schema != "sshc/v1" || rootHelp.Command != "help" || !rootHelp.OK || rootHelp.Data == nil || rootHelp.Data.Name != "sshc" {
		t.Fatalf("SSHC_OUTPUT=json root: code=%d out=%q diag=%q", rootCode, rootOut, rootDiag)
	}

	verOut, verDiag, verCode := invoke("version")
	var verPayload schema.Envelope[schema.VersionData]
	if verCode != 0 || verDiag != "" || strings.Contains(verOut, "\x1b") ||
		json.Unmarshal([]byte(verOut), &verPayload) != nil || verPayload.Schema != "sshc/v1" || verPayload.Command != "version" || !verPayload.OK || verPayload.Data == nil || verPayload.Data.Name != "sshc" {
		t.Fatalf("SSHC_OUTPUT=json version: code=%d out=%q diag=%q", verCode, verOut, verDiag)
	}

	errOut, errDiag, errCode := invoke("unknown-command")
	var errPayload schema.Envelope[struct{}]
	if errCode != 2 || errDiag != "" || strings.Contains(errOut, "\x1b") ||
		json.Unmarshal([]byte(errOut), &errPayload) != nil || errPayload.Schema != "sshc/v1" || errPayload.OK || errPayload.Error == nil || errPayload.Error.Code != "invalid_usage" {
		t.Fatalf("SSHC_OUTPUT=json unknown-command: code=%d out=%q diag=%q", errCode, errOut, errDiag)
	}

	// 2. --tui and connect reject JSON mode inherited from SSHC_OUTPUT=json with invalid_usage (exit 2).
	for _, args := range [][]string{{"--tui"}, {"connect", "demo"}} {
		out, diag, code := invoke(args...)
		var payload struct {
			Schema string `json:"schema"`
			Error  struct{ Code string }
		}
		if code != 2 || diag != "" || json.Unmarshal([]byte(out), &payload) != nil ||
			payload.Schema != "sshc/v1" || payload.Error.Code != "invalid_usage" {
			t.Fatalf("SSHC_OUTPUT=json %v: code=%d out=%q diag=%q", args, code, out, diag)
		}
	}

	// 3. CLI --output text overrides SSHC_OUTPUT=json.
	textOut, textDiag, textCode := invoke("version", "--output", "text")
	if textCode != 0 || textDiag != "" || !strings.Contains(textOut, "JSON schema: sshc/v1") {
		t.Fatalf("--output text override: code=%d out=%q diag=%q", textCode, textOut, textDiag)
	}

	// 4. CLI --json overrides SSHC_OUTPUT=text.
	t.Setenv("SSHC_OUTPUT", "text")
	jsonOverrideOut, jsonOverrideDiag, jsonOverrideCode := invoke("version", "--json")
	if jsonOverrideCode != 0 || jsonOverrideDiag != "" || json.Unmarshal([]byte(jsonOverrideOut), &verPayload) != nil || verPayload.Schema != "sshc/v1" {
		t.Fatalf("--json override: code=%d out=%q diag=%q", jsonOverrideCode, jsonOverrideOut, jsonOverrideDiag)
	}

	// 5. Empty SSHC_OUTPUT="" falls back to text.
	t.Setenv("SSHC_OUTPUT", "")
	emptyOut, emptyDiag, emptyCode := invoke("version")
	if emptyCode != 0 || emptyDiag != "" || !strings.Contains(emptyOut, "JSON schema: sshc/v1") {
		t.Fatalf("empty SSHC_OUTPUT: code=%d out=%q diag=%q", emptyCode, emptyOut, emptyDiag)
	}

	// 6. Invalid SSHC_OUTPUT=xml fails with invalid_config (exit 3) in both text and explicit --json modes (EN & ZH).
	t.Setenv("SSHC_OUTPUT", "xml")
	for _, lang := range []string{"en", "zh-CN"} {
		t.Setenv("SSHC_LANG", lang)
		out, diag, code := invoke("version")
		if code != 3 || out != "" || !strings.Contains(ui.StripANSI(diag), "SSHC_OUTPUT") {
			t.Errorf("invalid SSHC_OUTPUT text (%s): code=%d out=%q diag=%q", lang, code, out, diag)
		}
		jOut, jDiag, jCode := invoke("version", "--json")
		var cfgErr struct {
			Schema string `json:"schema"`
			Error  struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		if jCode != 3 || jDiag != "" || strings.Contains(jOut, "\x1b") ||
			json.Unmarshal([]byte(jOut), &cfgErr) != nil || cfgErr.Schema != "sshc/v1" ||
			cfgErr.Error.Code != "invalid_config" || !strings.Contains(cfgErr.Error.Message, "SSHC_OUTPUT") {
			t.Errorf("invalid SSHC_OUTPUT json (%s): code=%d out=%q diag=%q", lang, jCode, jOut, jDiag)
		}
	}
	_ = home
}

func TestConfigLangPrecedenceEarlyErrorsAndInvalidFallback(t *testing.T) {
	t.Parallel()

	runIsolated := func(args []string, home string, env map[string]string) (string, string, int) {
		var out, diag bytes.Buffer
		code := runWithConfig(args, &out, &diag, runConfig{
			getenv:      mapEnv(env),
			userHomeDir: func() (string, error) { return home, nil },
		})
		return out.String(), diag.String(), code
	}

	home := t.TempDir()
	cfgDir := filepath.Join(home, ".config", "sshc")
	if err := os.MkdirAll(cfgDir, 0700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(cfgDir, "config.toml")

	// Acceptance 1 + alias normalization + BOM/CRLF preservation + earliest errors:
	// LANG=en_US.UTF-8 + config.toml lang = "zh-CN" (and aliases zh, zh_CN, zh-Hans) -> Chinese copy.
	for _, rawVal := range []string{"zh-CN", "zh", "zh_CN", "zh-Hans"} {
		rawBytes := []byte("\xef\xbb\xbflang = \"" + rawVal + "\"\r\n")
		if err := os.WriteFile(cfgPath, rawBytes, 0600); err != nil {
			t.Fatal(err)
		}
		baseEnv := map[string]string{"LANG": "en_US.UTF-8"}

		// sshc ls (missing ~/.ssh/config hint in Chinese, exit 0, empty stderr).
		out, diag, code := runIsolated([]string{"ls"}, home, baseEnv)
		if code != 0 || diag != "" || !strings.Contains(out, "还没有 ~/.ssh/config") {
			t.Fatalf("lang=%q sshc ls: code=%d out=%q diag=%q", rawVal, code, out, diag)
		}
		// Bare sshc short help in Chinese.
		out, diag, code = runIsolated(nil, home, baseEnv)
		if code != 0 || diag != "" || !strings.Contains(out, "配置文件：") {
			t.Fatalf("lang=%q bare sshc: code=%d out=%q diag=%q", rawVal, code, out, diag)
		}
		// Flag parse error in Chinese.
		out, diag, code = runIsolated([]string{"--unknown-option"}, home, baseEnv)
		if code != 2 || out != "" || !strings.Contains(ui.StripANSI(diag), "未知选项") {
			t.Fatalf("lang=%q unknown option: code=%d out=%q diag=%q", rawVal, code, out, diag)
		}
		// Invalid --lang flag error still falls back to config.toml's Chinese language.
		out, diag, code = runIsolated([]string{"--lang", "fr", "ls"}, home, baseEnv)
		if code != 2 || out != "" || !strings.Contains(ui.StripANSI(diag), "--lang 的值无效") {
			t.Fatalf("lang=%q invalid --lang: code=%d out=%q diag=%q", rawVal, code, out, diag)
		}
		// Earliest error (invalid SSHC_OUTPUT) uses config.toml's lang in both text and JSON modes.
		badOutEnv := map[string]string{"LANG": "en_US.UTF-8", "SSHC_OUTPUT": "xml"}
		out, diag, code = runIsolated([]string{"ls"}, home, badOutEnv)
		if code != 3 || out != "" || !strings.Contains(ui.StripANSI(diag), "环境变量 SSHC_OUTPUT 的值无效") {
			t.Fatalf("lang=%q invalid SSHC_OUTPUT text: code=%d out=%q diag=%q", rawVal, code, out, diag)
		}
		jOut, jDiag, jCode := runIsolated([]string{"ls", "--json"}, home, badOutEnv)
		var envErr schema.Envelope[struct{}]
		if jCode != 3 || jDiag != "" || json.Unmarshal([]byte(jOut), &envErr) != nil ||
			envErr.Error == nil || envErr.Error.Code != "invalid_config" ||
			!strings.Contains(envErr.Error.Message, "环境变量 SSHC_OUTPUT 的值无效") || len(envErr.Warnings) != 0 {
			t.Fatalf("lang=%q invalid SSHC_OUTPUT json: code=%d out=%q diag=%q", rawVal, jCode, jOut, jDiag)
		}
		// Read-only: BOM + CRLF bytes untouched.
		after, err := os.ReadFile(cfgPath)
		if err != nil || !bytes.Equal(after, rawBytes) {
			t.Fatalf("config.toml modified during read-only runs: err=%v", err)
		}
	}

	// Acceptance 2: SSHC_LANG=en, SSHC_LANG=auto (with LANG=en_US.UTF-8), and --lang en override config.toml back to English.
	if err := os.WriteFile(cfgPath, []byte("lang = \"zh-CN\"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		args []string
		env  map[string]string
	}{
		{"env_en", []string{"ls"}, map[string]string{"LANG": "en_US.UTF-8", "SSHC_LANG": "en"}},
		{"env_auto_en_locale", []string{"ls"}, map[string]string{"LANG": "en_US.UTF-8", "SSHC_LANG": "auto"}},
		{"flag_en_over_env_zh", []string{"--lang", "en", "ls"}, map[string]string{"LANG": "zh_CN.UTF-8", "SSHC_LANG": "zh-CN"}},
	} {
		out, diag, code := runIsolated(tc.args, home, tc.env)
		if code != 0 || diag != "" || !strings.Contains(out, "No ~/.ssh/config yet") {
			t.Fatalf("%s sshc ls: code=%d out=%q diag=%q", tc.name, code, out, diag)
		}
	}
	// Early SSHC_OUTPUT error also respects --lang en and SSHC_LANG=en over config.toml.
	out, diag, code := runIsolated([]string{"--lang", "en", "ls"}, home, map[string]string{"LANG": "zh_CN.UTF-8", "SSHC_OUTPUT": "xml"})
	if code != 3 || out != "" || !strings.Contains(ui.StripANSI(diag), "Invalid SSHC_OUTPUT value") {
		t.Fatalf("--lang en invalid SSHC_OUTPUT: code=%d out=%q diag=%q", code, out, diag)
	}
	out, diag, code = runIsolated([]string{"ls"}, home, map[string]string{"LANG": "zh_CN.UTF-8", "SSHC_LANG": "en", "SSHC_OUTPUT": "xml"})
	if code != 3 || out != "" || !strings.Contains(ui.StripANSI(diag), "Invalid SSHC_OUTPUT value") {
		t.Fatalf("SSHC_LANG=en invalid SSHC_OUTPUT: code=%d out=%q diag=%q", code, out, diag)
	}

	// lang = "auto" behaves identically to unset: LC_ALL > LC_MESSAGES > LANG > en.
	if err := os.WriteFile(cfgPath, []byte("lang = \"auto\"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		env    map[string]string
		wantZH bool
	}{
		{"lc_all_zh", map[string]string{"LC_ALL": "zh_CN.UTF-8", "LANG": "en_US.UTF-8"}, true},
		{"lc_all_en_beats_lang_zh", map[string]string{"LC_ALL": "en_US.UTF-8", "LANG": "zh_CN.UTF-8"}, false},
		{"lc_messages_zh", map[string]string{"LC_MESSAGES": "zh_CN.UTF-8", "LANG": "en_US.UTF-8"}, true},
		{"lang_zh", map[string]string{"LANG": "zh_CN.UTF-8"}, true},
		{"all_empty_defaults_en", map[string]string{}, false},
	} {
		out, diag, code := runIsolated([]string{"ls"}, home, tc.env)
		if code != 0 || diag != "" {
			t.Fatalf("auto %s: code=%d out=%q diag=%q", tc.name, code, out, diag)
		}
		if tc.wantZH && !strings.Contains(out, "还没有 ~/.ssh/config") {
			t.Fatalf("auto %s: want Chinese, got %q", tc.name, out)
		}
		if !tc.wantZH && !strings.Contains(out, "No ~/.ssh/config yet") {
			t.Fatalf("auto %s: want English, got %q", tc.name, out)
		}
	}

	// Acceptance 3: lang = "fr" emits one localized warning line, falls back to system locale, keeps exit code unchanged.
	if err := os.WriteFile(cfgPath, []byte("lang = \"fr\"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	// Under LANG=en_US.UTF-8 -> English warning + English ls hint + exit 0.
	outEN, diagEN, codeEN := runIsolated([]string{"ls"}, home, map[string]string{"LANG": "en_US.UTF-8"})
	diagLinesEN := strings.Split(strings.TrimSpace(ui.StripANSI(diagEN)), "\n")
	if codeEN != 0 || len(diagLinesEN) != 1 || !strings.Contains(diagLinesEN[0], `"lang"`) || !strings.Contains(diagLinesEN[0], `"fr"`) || !strings.Contains(outEN, "No ~/.ssh/config yet") {
		t.Fatalf("lang=fr (en locale): code=%d out=%q diag=%q", codeEN, outEN, diagEN)
	}
	// Under LANG=zh_CN.UTF-8 -> Chinese warning + Chinese ls hint + exit 0.
	outZH, diagZH, codeZH := runIsolated([]string{"ls"}, home, map[string]string{"LANG": "zh_CN.UTF-8"})
	diagLinesZH := strings.Split(strings.TrimSpace(ui.StripANSI(diagZH)), "\n")
	if codeZH != 0 || len(diagLinesZH) != 1 || !strings.Contains(diagLinesZH[0], `"lang"`) || !strings.Contains(diagLinesZH[0], `"fr"`) || !strings.Contains(outZH, "还没有 ~/.ssh/config") {
		t.Fatalf("lang=fr (zh locale): code=%d out=%q diag=%q", codeZH, outZH, diagZH)
	}
	// JSON mode routes lang="fr" warning into top-level warnings array with empty stderr and exit 0.
	jOut, jDiag, jCode := runIsolated([]string{"ls", "--json"}, home, map[string]string{"LANG": "zh_CN.UTF-8"})
	var lsEnv schema.Envelope[schema.ListData]
	if jCode != 0 || jDiag != "" || json.Unmarshal([]byte(jOut), &lsEnv) != nil || !lsEnv.OK {
		t.Fatalf("lang=fr ls --json: code=%d out=%q diag=%q", jCode, jOut, jDiag)
	}
	foundInvalidLang := false
	for _, w := range lsEnv.Warnings {
		if w.Code == "invalid_value" && strings.Contains(w.Message, `"lang"`) && strings.Contains(w.Message, `"fr"`) {
			foundInvalidLang = true
		}
	}
	if !foundInvalidLang {
		t.Fatalf("lang=fr ls --json missing invalid_value warning: %+v", lsEnv.Warnings)
	}
}

func TestIsInteractiveNonJSONTarget(t *testing.T) {
	var captured *cobra.Command
	var outBuf, errBuf bytes.Buffer
	_ = runWithConfig([]string{"--version"}, &outBuf, &errBuf, runConfig{
		onCommandTree: func(root *cobra.Command) {
			captured = root
		},
	})
	if captured == nil {
		t.Fatal("expected root command tree to be captured")
	}

	cases := []struct {
		args []string
		want bool
	}{
		{nil, false},
		{[]string{"ls"}, false},
		{[]string{"version"}, false},
		{[]string{"unknown-command"}, false},
		{[]string{"--help"}, false},
		{[]string{"-h"}, false},
		{[]string{"--tui"}, true},
		{[]string{"--tui=true"}, true},
		{[]string{"--tui=false"}, false},
		{[]string{"--config", "--tui"}, false},
		{[]string{"--config", "connect", "ls"}, false},
		{[]string{"--tag", "prod", "--group", "work", "--tui"}, true},
		{[]string{"--tui", "--help"}, false},
		{[]string{"--tui", "-h"}, false},
		{[]string{"--tui", "--help=false"}, true},
		{[]string{"connect", "web"}, true},
		{[]string{"connect"}, true},
		{[]string{"--config", "/tmp/c", "connect", "web"}, true},
		{[]string{"--config", "-h", "connect", "web"}, true},
		{[]string{"connect", "--tag", "prod", "--", "--json", "-h"}, true},
		{[]string{"connect", "--help"}, false},
		{[]string{"connect", "-h"}, false},
		{[]string{"connect", "-h=true"}, false},
		{[]string{"connect", "-h=false"}, true},
		{[]string{"help", "connect"}, false},
		{[]string{"tunnel", "prod-db", "db"}, true},
		{[]string{"tunnel", "prod-db", "db", "--", "-h", "--json"}, true},
		{[]string{"tunnel", "--", "add", "prod-db"}, true},
		{[]string{"tunnel"}, true},
		{[]string{"tunnel", "--help"}, false},
		{[]string{"tunnel", "ls"}, false},
		{[]string{"tunnel", "--config", "/tmp/c", "ls"}, false},
		{[]string{"tunnel", "add", "prod-db", "db", "-L", "5432:localhost:5432"}, false},
		{[]string{"tunnel", "-L", "5432:localhost:5432", "add", "prod-db", "db", "--dry-run"}, false},
		{[]string{"tunnel", "-R", "8080:localhost:3000", "add", "prod-db", "preview", "--dry-run"}, false},
		{[]string{"tunnel", "-D", "1080", "add", "prod-db", "socks", "--dry-run"}, false},
		{[]string{"tunnel", "--dry-run=true", "add", "prod-db", "db", "-L", "5432:localhost:5432"}, false},
		{[]string{"tunnel", "rm", "prod-db", "db"}, false},
		{[]string{"proxy", "web", "127.0.0.1", "22"}, true},
		{[]string{"--config", "/tmp/c", "proxy", "web", "127.0.0.1", "22"}, true},
		{[]string{"proxy", "--help"}, false},
	}
	for _, tc := range cases {
		if got := isInteractiveNonJSONTarget(captured, tc.args); got != tc.want {
			t.Errorf("isInteractiveNonJSONTarget(%v) = %v, want %v", tc.args, got, tc.want)
		}
	}
}

func TestConfigTOMLOutputSettingPrecedenceWarningsAndErrors(t *testing.T) {
	home := isolateCleanEnv(t)
	cleanColorEnv(t)
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("SSHC_LANG", "en")

	cfgDir := filepath.Join(home, ".config", "sshc")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(cfgDir, "config.toml")
	writeCfg := func(body []byte) {
		t.Helper()
		if err := os.WriteFile(cfgPath, body, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// 1. config.toml output = "json" (with BOM + CRLF + color = "always") + CLICOLOR_FORCE=1
	//    on empty ~/.ssh/config: ls emits colorless JSON with config_missing warning and NO text guidance;
	//    bare sshc emits help JSON envelope (no text short help); version emits JSON (no update reminder).
	t.Setenv("CLICOLOR_FORCE", "1")
	writeCfg(append([]byte{0xEF, 0xBB, 0xBF}, []byte("output = \"json\"\r\ncolor = \"always\"\r\n")...))

	lsMissOut, lsMissDiag, lsMissCode := invoke("ls")
	if lsMissCode != 0 || lsMissDiag != "" || strings.Contains(lsMissOut, "\x1b") {
		t.Fatalf("missing-ssh-config ls with output=json: code=%d diag=%q out=%q", lsMissCode, lsMissDiag, lsMissOut)
	}
	var lsMissEnv schema.Envelope[schema.ListData]
	if err := json.Unmarshal([]byte(lsMissOut), &lsMissEnv); err != nil ||
		lsMissEnv.Schema != "sshc/v1" || lsMissEnv.Command != "ls" || !lsMissEnv.OK ||
		lsMissEnv.Data == nil || len(lsMissEnv.Data.Hosts) != 0 ||
		len(lsMissEnv.Warnings) != 1 || lsMissEnv.Warnings[0].Code != "config_missing" {
		t.Fatalf("unexpected missing-ssh-config ls JSON: err=%v env=%+v raw=%q", err, lsMissEnv, lsMissOut)
	}

	bareOut, bareDiag, bareCode := invoke()
	var bareHelp schema.Envelope[schema.CommandHelpData]
	if bareCode != 0 || bareDiag != "" || strings.Contains(bareOut, "\x1b") ||
		json.Unmarshal([]byte(bareOut), &bareHelp) != nil || bareHelp.Schema != "sshc/v1" || bareHelp.Command != "help" || !bareHelp.OK {
		t.Fatalf("bare sshc with output=json: code=%d diag=%q out=%q", bareCode, bareDiag, bareOut)
	}

	verOut, verDiag, verCode := invoke("version")
	var verEnv schema.Envelope[schema.VersionData]
	if verCode != 0 || verDiag != "" || strings.Contains(verOut, "\x1b") ||
		json.Unmarshal([]byte(verOut), &verEnv) != nil || verEnv.Schema != "sshc/v1" || verEnv.Command != "version" || !verEnv.OK {
		t.Fatalf("version with output=json: code=%d diag=%q out=%q", verCode, verDiag, verOut)
	}

	// connect --help and root errors (unknown-command / unknown flag) honor config.toml output = "json".
	connHelpOut, connHelpDiag, connHelpCode := invoke("connect", "--help")
	var connHelp schema.Envelope[schema.CommandHelpData]
	if connHelpCode != 0 || connHelpDiag != "" || strings.Contains(connHelpOut, "\x1b") ||
		json.Unmarshal([]byte(connHelpOut), &connHelp) != nil || connHelp.Command != "help" || !connHelp.OK || connHelp.Data == nil || connHelp.Data.Name != "connect" {
		t.Fatalf("connect --help with output=json: code=%d diag=%q out=%q", connHelpCode, connHelpDiag, connHelpOut)
	}
	for _, badArgs := range [][]string{{"unknown-command"}, {"--bogus-root-flag"}} {
		eOut, eDiag, eCode := invoke(badArgs...)
		var eEnv schema.Envelope[struct{}]
		if eCode != 2 || eDiag != "" || strings.Contains(eOut, "\x1b") ||
			json.Unmarshal([]byte(eOut), &eEnv) != nil || eEnv.Schema != "sshc/v1" || eEnv.OK || eEnv.Error == nil || eEnv.Error.Code != "invalid_usage" {
			t.Fatalf("%v with output=json: code=%d diag=%q out=%q", badArgs, eCode, eDiag, eOut)
		}
	}

	// 2. Acceptance 1: normal SSH config + metadata warning + config.toml unknown key warning -> ls outputs JSON with valid warnings array.
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sshCfgPath := filepath.Join(sshDir, "config")
	if err := os.WriteFile(sshCfgPath, []byte("Host web\n    HostName 10.0.0.10\n    User ops\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	lsOut, lsDiag, lsCode := invoke("ls")
	var lsEnv schema.Envelope[schema.ListData]
	if lsCode != 0 || lsDiag != "" || strings.Contains(lsOut, "\x1b") ||
		json.Unmarshal([]byte(lsOut), &lsEnv) != nil || lsEnv.Schema != "sshc/v1" || lsEnv.Command != "ls" || !lsEnv.OK ||
		lsEnv.Data == nil || len(lsEnv.Data.Hosts) != 1 || lsEnv.Data.Hosts[0].Alias != "web" || lsEnv.Warnings == nil || len(lsEnv.Warnings) != 0 {
		t.Fatalf("acceptance 1 clean ls: code=%d diag=%q out=%q", lsCode, lsDiag, lsOut)
	}

	writeCfg([]byte("output = \"json\"\nunknown_extra = true\n"))
	if err := os.WriteFile(sshCfgPath, []byte("# sshc: bad=unterminated\"quote\nHost web\n    HostName 10.0.0.10\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	lsWarnOut, lsWarnDiag, lsWarnCode := invoke("ls")
	var lsWarnEnv schema.Envelope[schema.ListData]
	if lsWarnCode != 0 || lsWarnDiag != "" || strings.Contains(lsWarnOut, "\x1b") ||
		json.Unmarshal([]byte(lsWarnOut), &lsWarnEnv) != nil || !lsWarnEnv.OK || len(lsWarnEnv.Warnings) != 2 {
		t.Fatalf("acceptance 1 ls with warnings: code=%d diag=%q out=%q", lsWarnCode, lsWarnDiag, lsWarnOut)
	}
	if lsWarnEnv.Warnings[0].Code != "unknown_key" || lsWarnEnv.Warnings[1].Code != "invalid_meta" {
		t.Fatalf("unexpected warnings order/codes: %+v", lsWarnEnv.Warnings)
	}

	// 3. Acceptance 2: --output text and SSHC_OUTPUT=text override config.toml output = "json";
	//    empty SSHC_OUTPUT="" passes through to config.toml; SSHC_OUTPUT=json / --json override config.toml output = "text".
	writeCfg([]byte("output = \"json\"\n"))
	if err := os.WriteFile(sshCfgPath, []byte("Host web\n    HostName 10.0.0.10\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CLICOLOR_FORCE", "")
	t.Setenv("NO_COLOR", "1")

	textFlagOut, textFlagDiag, textFlagCode := invoke("--output", "text", "ls")
	if textFlagCode != 0 || textFlagDiag != "" || strings.HasPrefix(strings.TrimSpace(textFlagOut), "{") || !strings.Contains(textFlagOut, "web") {
		t.Fatalf("acceptance 2 --output text ls: code=%d diag=%q out=%q", textFlagCode, textFlagDiag, textFlagOut)
	}
	bareTextOut, bareTextDiag, bareTextCode := invoke("--output", "text")
	if bareTextCode != 0 || bareTextDiag != "" || strings.HasPrefix(strings.TrimSpace(bareTextOut), "{") || !strings.Contains(bareTextOut, "sshc --tui") {
		t.Fatalf("bare --output text: code=%d diag=%q out=%q", bareTextCode, bareTextDiag, bareTextOut)
	}

	t.Setenv("SSHC_OUTPUT", "text")
	envTextOut, envTextDiag, envTextCode := invoke("ls")
	if envTextCode != 0 || envTextDiag != "" || strings.HasPrefix(strings.TrimSpace(envTextOut), "{") || !strings.Contains(envTextOut, "web") {
		t.Fatalf("acceptance 2 SSHC_OUTPUT=text ls: code=%d diag=%q out=%q", envTextCode, envTextDiag, envTextOut)
	}

	t.Setenv("SSHC_OUTPUT", "")
	emptyEnvOut, emptyEnvDiag, emptyEnvCode := invoke("ls")
	if emptyEnvCode != 0 || emptyEnvDiag != "" || !strings.HasPrefix(strings.TrimSpace(emptyEnvOut), "{") {
		t.Fatalf("empty SSHC_OUTPUT should fall through to config.toml json: code=%d diag=%q out=%q", emptyEnvCode, emptyEnvDiag, emptyEnvOut)
	}

	writeCfg([]byte("output = \"text\"\n"))
	t.Setenv("SSHC_OUTPUT", "json")
	envOverFileOut, envOverFileDiag, envOverFileCode := invoke("ls")
	if envOverFileCode != 0 || envOverFileDiag != "" || !strings.HasPrefix(strings.TrimSpace(envOverFileOut), "{") {
		t.Fatalf("SSHC_OUTPUT=json over file text: code=%d diag=%q out=%q", envOverFileCode, envOverFileDiag, envOverFileOut)
	}
	t.Setenv("SSHC_OUTPUT", "")
	flagOverFileOut, flagOverFileDiag, flagOverFileCode := invoke("ls", "--json")
	if flagOverFileCode != 0 || flagOverFileDiag != "" || !strings.HasPrefix(strings.TrimSpace(flagOverFileOut), "{") {
		t.Fatalf("--json over file text: code=%d diag=%q out=%q", flagOverFileCode, flagOverFileDiag, flagOverFileOut)
	}

	// 4. Invalid config.toml output value/type warns 1 line to stderr, outputs text, exit 0 (EN & ZH);
	//    with explicit --json or SSHC_OUTPUT=json, warning moves into warnings[] and stderr is empty.
	for _, tc := range []struct {
		name     string
		body     string
		wantCode string
	}{
		{"invalid_string", "output = \"xml\"\n", "invalid_value"},
		{"wrong_case", "output = \"JSON\"\n", "invalid_value"},
		{"whitespace", "output = \" text \"\n", "invalid_value"},
		{"empty_string", "output = \"\"\n", "invalid_value"},
		{"bool_type", "output = true\n", "invalid_type"},
		{"int_type", "output = 1\n", "invalid_type"},
	} {
		writeCfg([]byte(tc.body))
		for _, lang := range []string{"en", "zh-CN"} {
			t.Setenv("SSHC_LANG", lang)
			t.Setenv("SSHC_OUTPUT", "")
			out, diag, code := invoke("ls")
			if code != 0 || strings.HasPrefix(strings.TrimSpace(out), "{") || !strings.Contains(out, "web") {
				t.Fatalf("invalid config.toml %s (%s) text: code=%d diag=%q out=%q", tc.name, lang, code, diag, out)
			}
			warnLines := strings.Split(strings.TrimSpace(diag), "\n")
			if len(warnLines) != 1 || !strings.Contains(diag, "output") {
				t.Fatalf("invalid config.toml %s (%s) expected 1 warning line, got %q", tc.name, lang, diag)
			}

			jOut, jDiag, jCode := invoke("ls", "--json")
			var jEnv schema.Envelope[schema.ListData]
			if jCode != 0 || jDiag != "" || json.Unmarshal([]byte(jOut), &jEnv) != nil ||
				!jEnv.OK || len(jEnv.Warnings) != 1 || jEnv.Warnings[0].Code != tc.wantCode {
				t.Fatalf("invalid config.toml %s (%s) --json: code=%d diag=%q out=%q", tc.name, lang, jCode, jDiag, jOut)
			}
		}
	}

	// 5. Invalid SSHC_OUTPUT=xml still fails with invalid_config (exit 3) even when config.toml has output = "json".
	writeCfg([]byte("output = \"json\"\n"))
	t.Setenv("SSHC_OUTPUT", "xml")
	t.Setenv("SSHC_LANG", "en")
	badEnvOut, badEnvDiag, badEnvCode := invoke("ls")
	if badEnvCode != 3 || badEnvOut != "" || !strings.Contains(badEnvDiag, "SSHC_OUTPUT") {
		t.Fatalf("invalid SSHC_OUTPUT with config.toml json: code=%d out=%q diag=%q", badEnvCode, badEnvOut, badEnvDiag)
	}
	badEnvJOut, badEnvJDiag, badEnvJCode := invoke("ls", "--json")
	var badEnvJSON schema.Envelope[struct{}]
	if badEnvJCode != 3 || badEnvJDiag != "" || json.Unmarshal([]byte(badEnvJOut), &badEnvJSON) != nil ||
		badEnvJSON.OK || badEnvJSON.Error == nil || badEnvJSON.Error.Code != "invalid_config" {
		t.Fatalf("invalid SSHC_OUTPUT --json with config.toml json: code=%d out=%q diag=%q", badEnvJCode, badEnvJOut, badEnvJDiag)
	}
}
