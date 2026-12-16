package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bestony/sshc/internal/connect"
	"github.com/bestony/sshc/internal/schema"
	"github.com/bestony/sshc/internal/ui"
	"github.com/charmbracelet/x/xpty"
)

type cliFakeStatInfo struct{ name string }

func (f cliFakeStatInfo) Name() string       { return f.name }
func (f cliFakeStatInfo) Size() int64        { return 0 }
func (f cliFakeStatInfo) Mode() fs.FileMode  { return 0o755 }
func (f cliFakeStatInfo) ModTime() time.Time { return time.Time{} }
func (f cliFakeStatInfo) IsDir() bool        { return false }
func (f cliFakeStatInfo) Sys() any           { return nil }

func cliFakeStat(paths ...string) func(string) (os.FileInfo, error) {
	set := make(map[string]bool, len(paths))
	for _, p := range paths {
		set[p] = true
	}
	return func(p string) (os.FileInfo, error) {
		if set[p] {
			return cliFakeStatInfo{name: filepath.Base(p)}, nil
		}
		return nil, os.ErrNotExist
	}
}

func cliFakeLookPath(m map[string]string) func(string) (string, error) {
	return func(name string) (string, error) {
		if p, ok := m[name]; ok {
			return p, nil
		}
		return "", exec.ErrNotFound
	}
}

func TestConnectNewWindowAndSixTerminalsCLI(t *testing.T) {
	home := isolateCleanEnv(t)
	cfgDir := t.TempDir()
	cfgPath := filepath.Join(cfgDir, "my ssh config")
	if err := os.WriteFile(cfgPath, []byte("Host web-1\n  HostName 10.0.0.1\n  User deploy\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. --new-window across macOS, Windows (wt.exe & conhost.exe), and Linux
	t.Run("default_new_window_three_platforms", func(t *testing.T) {
		cases := []struct {
			name         string
			goos         string
			env          map[string]string
			bins         map[string]string
			statPaths    []string
			wantTerminal string
			wantDetached bool
		}{
			{
				name:         "darwin_terminal_app",
				goos:         "darwin",
				bins:         map[string]string{"osascript": "/usr/bin/osascript"},
				statPaths:    []string{"/System/Applications/Utilities/Terminal.app"},
				wantTerminal: "terminal",
				wantDetached: false,
			},
			{
				name:         "windows11_wt",
				goos:         "windows",
				bins:         map[string]string{"wt.exe": `C:\WindowsApps\wt.exe`, "conhost.exe": `C:\Windows\System32\conhost.exe`},
				wantTerminal: "windows-terminal",
				wantDetached: false,
			},
			{
				name:         "windows10_conhost_fallback",
				goos:         "windows",
				bins:         map[string]string{"conhost.exe": `C:\Windows\System32\conhost.exe`},
				wantTerminal: "conhost",
				wantDetached: true,
			},
			{
				name:         "linux_gnome_terminal",
				goos:         "linux",
				bins:         map[string]string{"gnome-terminal": "/usr/bin/gnome-terminal"},
				wantTerminal: "gnome-terminal",
				wantDetached: false,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				fakeExe := "/opt/bin/sshc"
				if tc.goos == "windows" {
					fakeExe = `C:\Tools\sshc.exe`
				}
				var got connect.TerminalPlan
				rc := runConfig{
					streamOpts:        ui.StreamOptions{GOOS: tc.goos},
					getenv:            func(k string) string { return tc.env[k] },
					userHomeDir:       func() (string, error) { return home, nil },
					lookPath:          cliFakeLookPath(tc.bins),
					terminalStat:      cliFakeStat(tc.statPaths...),
					askpassExecutable: func() (string, error) { return fakeExe, nil },
					launchTerminal: func(plan connect.TerminalPlan) error {
						got = plan
						return nil
					},
				}
				out, diag, code := runCLIWithRC(
					[]string{"--config", cfgPath, "--lang", "zh-CN", "connect", "web-1", "--new-window", "--", "-L", "8080:localhost:80", "uptime", "", "a b"},
					rc,
				)
				if code != 0 || out != "" || diag != "" {
					t.Fatalf("code=%d out=%q diag=%q", code, out, diag)
				}
				if got.Terminal != tc.wantTerminal || got.Detached != tc.wantDetached {
					t.Fatalf("plan=%+v, want terminal=%s detached=%v", got, tc.wantTerminal, tc.wantDetached)
				}
				absCfg, _ := filepath.Abs(cfgPath)
				wantInner := []string{fakeExe, "--config", absCfg, "--lang", "zh-CN", "connect", "web-1", "--", "-L", "8080:localhost:80", "uptime", "", "a b"}
				if !reflect.DeepEqual(got.InnerArgv, wantInner) {
					t.Fatalf("InnerArgv =\n  %#v\nwant\n  %#v", got.InnerArgv, wantInner)
				}
				for _, forbid := range []string{"--new-window", "--terminal", "--json", "--output"} {
					if slices.Contains(got.InnerArgv, forbid) {
						t.Fatalf("InnerArgv leaked %q: %#v", forbid, got.InnerArgv)
					}
				}
			})
		}
	})

	// 2. All 6 --terminal names, display aliases, and combined --new-window --terminal
	t.Run("explicit_six_terminals_and_combined_flag", func(t *testing.T) {
		cases := []struct {
			goos     string
			flagVal  string
			combined bool
			bins     map[string]string
			stats    []string
			wantTerm string
		}{
			{"darwin", "Terminal", false, map[string]string{"osascript": "/usr/bin/osascript"}, []string{"/System/Applications/Utilities/Terminal.app"}, "terminal"},
			{"darwin", "terminal", false, map[string]string{"osascript": "/usr/bin/osascript"}, []string{"/System/Applications/Utilities/Terminal.app"}, "terminal"},
			{"darwin", "iTerm2", false, map[string]string{"osascript": "/usr/bin/osascript"}, []string{"/Applications/iTerm.app"}, "iterm2"},
			{"darwin", "iterm2", false, map[string]string{"osascript": "/usr/bin/osascript"}, []string{"/Applications/iTerm.app"}, "iterm2"},
			{"windows", "Windows Terminal", false, map[string]string{"wt.exe": `C:\wt.exe`}, nil, "windows-terminal"},
			{"windows", "windows-terminal", false, map[string]string{"wt.exe": `C:\wt.exe`}, nil, "windows-terminal"},
			{"windows", "wt", false, map[string]string{"wt.exe": `C:\wt.exe`}, nil, "windows-terminal"},
			{"linux", "GNOME Terminal", false, map[string]string{"gnome-terminal": "/usr/bin/gnome-terminal"}, nil, "gnome-terminal"},
			{"linux", "gnome-terminal", false, map[string]string{"gnome-terminal": "/usr/bin/gnome-terminal"}, nil, "gnome-terminal"},
			{"linux", "WezTerm", false, map[string]string{"wezterm": "/usr/bin/wezterm"}, nil, "wezterm"},
			{"linux", "wezterm", true, map[string]string{"wezterm": "/usr/bin/wezterm"}, nil, "wezterm"},
			{"linux", "kitty", false, map[string]string{"kitty": "/usr/bin/kitty"}, nil, "kitty"},
		}
		for _, tc := range cases {
			var got connect.TerminalPlan
			args := []string{"--config", cfgPath, "connect", "web-1"}
			if tc.combined {
				args = append(args, "--new-window")
			}
			args = append(args, "--terminal", tc.flagVal, "--", "echo 'a';b")
			rc := runConfig{
				streamOpts:        ui.StreamOptions{GOOS: tc.goos},
				userHomeDir:       func() (string, error) { return home, nil },
				lookPath:          cliFakeLookPath(tc.bins),
				terminalStat:      cliFakeStat(tc.stats...),
				askpassExecutable: func() (string, error) { return "/usr/bin/sshc", nil },
				launchTerminal: func(plan connect.TerminalPlan) error {
					got = plan
					return nil
				},
			}
			out, diag, code := runCLIWithRC(args, rc)
			if code != 0 || out != "" || diag != "" || got.Terminal != tc.wantTerm {
				t.Errorf("%s/%s: code=%d term=%q want=%q out=%q diag=%q", tc.goos, tc.flagVal, code, got.Terminal, tc.wantTerm, out, diag)
			}
			if tc.wantTerm == "windows-terminal" {
				last := got.Launch.Args[len(got.Launch.Args)-1]
				if last != `echo 'a'\;b` {
					t.Errorf("wt semicolon escape = %q", last)
				}
			}
		}
	})
}

func TestConnectWindowErrorsJSONRejectionAndReadOnly(t *testing.T) {
	home := isolateCleanEnv(t)
	dir := t.TempDir()
	marker := filepath.Join(dir, "match_exec_ran")
	raw := append([]byte{0xEF, 0xBB, 0xBF}, []byte(
		"Match exec \"touch "+marker+"\"\r\n"+
			"  User evil\r\n"+
			"Host web-1\n"+
			"  HostName 10.0.0.1\r\n"+
			"Host dup\n"+
			"  HostName 10.0.0.2\n"+
			"Host dup\n"+
			"  HostName 10.0.0.3\n"+
			"Host *\n"+
			"  User guest\n",
	)...)
	realCfg := filepath.Join(dir, "config")
	if err := os.WriteFile(realCfg, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath := realCfg
	linkCfg := filepath.Join(dir, "config-link")
	if err := os.Symlink(realCfg, linkCfg); err == nil {
		cfgPath = linkCfg
	}

	// 1. Unknown/empty/tmux/screen --terminal -> invalid_value (exit 2) listing all 6 terminals (both with & without alias, EN & ZH)
	for _, lang := range []string{"en", "zh-CN"} {
		t.Setenv("SSHC_LANG", lang)
		t.Setenv("NO_COLOR", "1")
		for _, bad := range []string{"unknown", "", "tmux", "screen", "alacritty"} {
			for _, args := range [][]string{
				{"--config", cfgPath, "connect", "web-1", "--terminal", bad},
				{"--config", cfgPath, "connect", "--terminal", bad},
			} {
				launched := false
				rc := runConfig{
					lookPath: func(string) (string, error) { return "/bin/true", nil },
					launchTerminal: func(connect.TerminalPlan) error {
						launched = true
						return nil
					},
				}
				out, diag, code := runCLIWithRC(args, rc)
				if code != 2 || out != "" || launched || !strings.Contains(diag, ui.SymbolError) {
					t.Fatalf("bad terminal (%s %v): code=%d launched=%v out=%q diag=%q", lang, args, code, launched, out, diag)
				}
				for _, termName := range connect.SupportedTerminalNames() {
					if !strings.Contains(diag, termName) {
						t.Errorf("bad terminal (%s %v) missing supported name %q in %q", lang, args, termName, diag)
					}
				}
			}
		}
	}

	// 2. terminal_not_found (exit 127): missing terminal, cross-platform unsupported, missing system default
	for _, tc := range []struct {
		name      string
		goos      string
		lang      string
		args      []string
		wantHint  string
	}{
		{"linux_missing_wezterm_en", "linux", "en", []string{"--config", cfgPath, "connect", "web-1", "--terminal", "wezterm"}, "wezterm"},
		{"linux_missing_wezterm_zh", "linux", "zh-CN", []string{"--config", cfgPath, "connect", "web-1", "--terminal", "wezterm"}, "wezterm"},
		{"linux_iterm2_cross_en", "linux", "en", []string{"--config", cfgPath, "connect", "web-1", "--terminal", "iterm2"}, "macOS"},
		{"linux_iterm2_cross_zh", "linux", "zh-CN", []string{"--config", cfgPath, "connect", "web-1", "--terminal", "iterm2"}, "macOS"},
		{"darwin_wt_cross_en", "darwin", "en", []string{"--config", cfgPath, "connect", "web-1", "--terminal", "windows-terminal"}, "Windows"},
		{"windows_kitty_cross_en", "windows", "en", []string{"--config", cfgPath, "connect", "web-1", "--terminal", "kitty"}, "macOS"},
		{"linux_no_default_en", "linux", "en", []string{"--config", cfgPath, "connect", "web-1", "--new-window"}, "default terminal"},
		{"linux_no_default_zh", "linux", "zh-CN", []string{"--config", cfgPath, "connect", "web-1", "--new-window"}, "系统默认终端"},
		{"windows_no_default_en", "windows", "en", []string{"--config", cfgPath, "connect", "web-1", "--new-window"}, "Windows"},
		{"darwin_no_default_en", "darwin", "en", []string{"--config", cfgPath, "connect", "web-1", "--new-window"}, "macOS"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SSHC_LANG", tc.lang)
			t.Setenv("NO_COLOR", "1")
			rc := runConfig{
				streamOpts: ui.StreamOptions{GOOS: tc.goos},
				getenv: func(k string) string {
					if k == "SSHC_LANG" {
						return tc.lang
					}
					if k == "NO_COLOR" {
						return "1"
					}
					return ""
				},
				lookPath:     cliFakeLookPath(nil),
				terminalStat: cliFakeStat(),
			}
			out, diag, code := runCLIWithRC(tc.args, rc)
			if code != 127 || out != "" || !strings.Contains(diag, ui.SymbolError) {
				t.Fatalf("code=%d out=%q diag=%q", code, out, diag)
			}
			if tc.name != "darwin_no_default_en" && !strings.Contains(diag, tc.wantHint) {
				t.Errorf("expected %q in %q", tc.wantHint, diag)
			}
		})
	}

	// 3. JSON mode rejected on connect --new-window / --terminal -> single colorless sshc/v1 invalid_usage (exit 2)
	t.Setenv("SSHC_LANG", "en")
	for _, jc := range []struct {
		envOut string
		args   []string
	}{
		{"", []string{"--config", cfgPath, "connect", "web-1", "--new-window", "--json", "--color=always"}},
		{"", []string{"--config", cfgPath, "connect", "web-1", "--terminal", "wezterm", "--output", "json"}},
		{"json", []string{"--config", cfgPath, "connect", "web-1", "--new-window"}},
	} {
		t.Setenv("SSHC_OUTPUT", jc.envOut)
		out, diag, code := runCLIWithRC(jc.args, runConfig{})
		if code != 2 || diag != "" || strings.Contains(out, "\x1b") {
			t.Fatalf("json reject (%v): code=%d out=%q diag=%q", jc.args, code, out, diag)
		}
		var env schema.Envelope[struct{}]
		if err := json.Unmarshal([]byte(out), &env); err != nil ||
			env.Schema != "sshc/v1" || env.Command != "connect" || env.OK || env.Data != nil ||
			env.Error == nil || env.Error.Code != "invalid_usage" {
			t.Fatalf("unexpected error envelope: %q", out)
		}
	}
	t.Setenv("SSHC_OUTPUT", "")

	// 4. Pre-launch validation (host_not_found, ambiguous_host, read_failed, non-TTY no alias) & launch_failed
	badCfg := filepath.Join(dir, "bad.conf")
	if err := os.WriteFile(badCfg, []byte("Host web-1\n  \"bad\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	okLinuxRC := func() runConfig {
		return runConfig{
			streamOpts: ui.StreamOptions{GOOS: "linux"},
			lookPath:   cliFakeLookPath(map[string]string{"wezterm": "/usr/bin/wezterm"}),
			launchTerminal: func(connect.TerminalPlan) error {
				t.Fatalf("terminal must not be launched on pre-launch error")
				return nil
			},
		}
	}
	for _, ec := range []struct {
		name     string
		args     []string
		wantExit int
		wantText string
	}{
		{"host_not_found", []string{"--config", cfgPath, "connect", "missing", "--terminal", "wezterm"}, 1, "Host not found"},
		{"wildcard_only", []string{"--config", cfgPath, "connect", "*", "--terminal", "wezterm"}, 1, "Host not found"},
		{"ambiguous_host", []string{"--config", cfgPath, "connect", "dup", "--terminal", "wezterm"}, 1, "Conflicting host definitions"},
		{"read_failed", []string{"--config", badCfg, "connect", "web-1", "--terminal", "wezterm"}, 1, "Cannot access SSH client or configuration"},
		{"non_tty_no_alias", []string{"--config", cfgPath, "connect", "--new-window"}, 2, "terminal"},
		{"alias_with_tag", []string{"--config", cfgPath, "connect", "web-1", "--tag", "prod", "--new-window"}, 2, "--tag"},
	} {
		out, diag, code := runCLIWithRC(ec.args, okLinuxRC())
		if code != ec.wantExit || out != "" || !strings.Contains(diag, ec.wantText) {
			t.Errorf("%s: code=%d (want %d) out=%q diag=%q", ec.name, code, ec.wantExit, out, diag)
		}
	}

	// launch_failed (exit 1)
	failRC := runConfig{
		streamOpts: ui.StreamOptions{GOOS: "linux"},
		lookPath:   cliFakeLookPath(map[string]string{"gnome-terminal": "/usr/bin/gnome-terminal"}),
		launchTerminal: func(connect.TerminalPlan) error {
			return &connect.Failure{Code: "launch_failed", Detail: "cannot open display"}
		},
	}
	out, diag, code := runCLIWithRC([]string{"--config", cfgPath, "connect", "web-1", "--terminal", "gnome-terminal"}, failRC)
	if code != 1 || out != "" || !strings.Contains(diag, ui.SymbolError) || !strings.Contains(diag, "cannot open display") {
		t.Fatalf("launch_failed: code=%d out=%q diag=%q", code, out, diag)
	}

	// 5. Read-only verification: original bytes/BOM/CRLF/symlink intact, Match exec never ran, HOME clean.
	if after, err := os.ReadFile(realCfg); err != nil || !bytes.Equal(after, raw) {
		t.Fatalf("config bytes modified")
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatalf("Match exec executed")
	}
	if cfgPath == linkCfg {
		if target, err := os.Readlink(linkCfg); err != nil || target != realCfg {
			t.Fatalf("symlink modified: %q %v", target, err)
		}
	}
	if entries, err := os.ReadDir(home); err != nil || len(entries) != 0 {
		t.Fatalf("unexpected files created in HOME: %v %v", entries, err)
	}
}

func TestInteractiveConnectPickerWithNewWindowAndTerminal(t *testing.T) {
	if runtime.GOOS == "windows" {
		// PTY interactive picker uses Unix shell shim for wezterm; Windows PTY is covered by TestInteractiveConnectTerminalSession.
		t.Skip("Unix shell shim test")
	}

	binDir := t.TempDir()
	outRecord := filepath.Join(t.TempDir(), "wezterm_args.txt")
	wezShim := filepath.Join(binDir, "wezterm")
	script := "#!/bin/sh\nfor a in \"$@\"; do printf '%s\\n' \"$a\" >> " + connect.QuotePOSIXSingle(outRecord) + "; done\n"
	if err := os.WriteFile(wezShim, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	// Subtest 1: Select host with --tag prod --terminal wezterm -- -L 8080:localhost:80 -> launches wezterm with inner sshc connect
	t.Run("select_launches_terminal", func(t *testing.T) {
		home := t.TempDir()
		sshDir := filepath.Join(home, ".ssh")
		if err := os.MkdirAll(sshDir, 0o700); err != nil {
			t.Fatal(err)
		}
		cfg := "# sshc: tags=dev\nHost dev-box\n  HostName 10.0.0.1\n# sshc: tags=prod\nHost prod-web\n  HostName 10.0.0.2\n"
		if err := os.WriteFile(filepath.Join(sshDir, "config"), []byte(cfg), 0o600); err != nil {
			t.Fatal(err)
		}
		rawArgs, _ := json.Marshal([]string{"--lang", "en", "connect", "--tag", "prod", "--terminal", "wezterm", "--", "-L", "8080:localhost:80"})

		p, err := xpty.NewPty(95, 30)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()

		cmd := exec.Command(os.Args[0], "-test.run=^TestConnectPickerChild$")
		cmd.Env = append(os.Environ(),
			"SSHC_CONNECT_TEST_CHILD=1",
			"SSHC_CONNECT_TEST_ARGS="+string(rawArgs),
			"HOME="+home,
			"USERPROFILE="+home,
			"PATH="+binDir+":/bin:/usr/bin",
			"SSHC_LANG=en",
			"TERM=xterm",
			"NO_COLOR=1",
			"XDG_CONFIG_HOME="+filepath.Join(home, "xdg-cfg"),
			"XDG_STATE_HOME="+filepath.Join(home, "xdg-state"),
		)
		if err := p.Start(cmd); err != nil {
			p.Close()
			t.Fatal(err)
		}
		defer p.Close()
		defer cmd.Process.Kill()

		chunks := make(chan string, 64)
		go func() {
			defer close(chunks)
			buf := make([]byte, 4096)
			for {
				n, rerr := p.Read(buf)
				if n > 0 {
					chunks <- string(buf[:n])
				}
				if rerr != nil {
					return
				}
			}
		}()

		var pending string
		wait := func(want string) {
			t.Helper()
			for !strings.Contains(pending, want) {
				select {
				case part, ok := <-chunks:
					if !ok {
						t.Fatalf("PTY closed waiting for %q; got %q", want, pending)
					}
					pending += part
				case <-ctx.Done():
					t.Fatalf("timeout waiting for %q; got %q", want, pending)
				}
			}
			_, pending, _ = strings.Cut(pending, want)
		}

		wait("prod-web")
		_, _ = io.WriteString(p, "\r")
		wait("picker-exit=0")

		if err := xpty.WaitProcess(ctx, cmd); err != nil || !cmd.ProcessState.Success() {
			t.Fatalf("picker child failed: state=%v err=%v", cmd.ProcessState, err)
		}

		// Detached wezterm shim writes its argv asynchronously; poll briefly.
		deadline := time.Now().Add(3 * time.Second)
		var gotLines []string
		for time.Now().Before(deadline) {
			if b, err := os.ReadFile(outRecord); err == nil && len(b) > 0 {
				gotLines = strings.Split(strings.TrimSpace(string(b)), "\n")
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		if len(gotLines) < 6 || gotLines[0] != "start" || gotLines[1] != "--" ||
			!slices.Contains(gotLines, "connect") || !slices.Contains(gotLines, "prod-web") ||
			!slices.Contains(gotLines, "-L") || !slices.Contains(gotLines, "8080:localhost:80") {
			t.Fatalf("wezterm shim received unexpected args: %#v", gotLines)
		}
		for _, forbid := range []string{"--new-window", "--terminal", "--tag"} {
			if slices.Contains(gotLines, forbid) {
				t.Fatalf("inner argv must not contain %q: %#v", forbid, gotLines)
			}
		}
	})

	// Subtest 2: Cancel with Esc -> exit 1 (cancelled), no terminal launched
	t.Run("cancel_does_not_launch_terminal", func(t *testing.T) {
		cancelMarker := filepath.Join(t.TempDir(), "should_not_exist")
		cancelBin := t.TempDir()
		if err := os.WriteFile(filepath.Join(cancelBin, "wezterm"), []byte("#!/bin/sh\ntouch "+connect.QuotePOSIXSingle(cancelMarker)+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		home := t.TempDir()
		sshDir := filepath.Join(home, ".ssh")
		if err := os.MkdirAll(sshDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(sshDir, "config"), []byte("Host web-1\n  HostName 10.0.0.1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		rawArgs, _ := json.Marshal([]string{"--lang", "en", "connect", "--terminal", "wezterm"})

		p, err := xpty.NewPty(95, 30)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()

		cmd := exec.Command(os.Args[0], "-test.run=^TestConnectPickerChild$")
		cmd.Env = append(os.Environ(),
			"SSHC_CONNECT_TEST_CHILD=1",
			"SSHC_CONNECT_TEST_ARGS="+string(rawArgs),
			"HOME="+home,
			"USERPROFILE="+home,
			"PATH="+cancelBin+":/bin:/usr/bin",
			"SSHC_LANG=en",
			"TERM=xterm",
			"NO_COLOR=1",
		)
		if err := p.Start(cmd); err != nil {
			p.Close()
			t.Fatal(err)
		}
		defer p.Close()
		defer cmd.Process.Kill()

		chunks := make(chan string, 64)
		go func() {
			defer close(chunks)
			buf := make([]byte, 4096)
			for {
				n, rerr := p.Read(buf)
				if n > 0 {
					chunks <- string(buf[:n])
				}
				if rerr != nil {
					return
				}
			}
		}()

		var pending string
		wait := func(want string) {
			t.Helper()
			for !strings.Contains(pending, want) {
				select {
				case part, ok := <-chunks:
					if !ok {
						t.Fatalf("PTY closed waiting for %q; got %q", want, pending)
					}
					pending += part
				case <-ctx.Done():
					t.Fatalf("timeout waiting for %q; got %q", want, pending)
				}
			}
			_, pending, _ = strings.Cut(pending, want)
		}

		wait("web-1")
		_, _ = io.WriteString(p, "\x1b")
		wait("Connection cancelled")
		wait("picker-exit=1")

		if err := xpty.WaitProcess(ctx, cmd); err != nil || !cmd.ProcessState.Success() {
			t.Fatalf("picker child failed: state=%v err=%v", cmd.ProcessState, err)
		}
		if _, err := os.Stat(cancelMarker); err == nil {
			t.Fatalf("terminal was launched despite cancel")
		}
	})
}
