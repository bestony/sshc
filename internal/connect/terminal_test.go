package connect

import (
	"bytes"
	"errors"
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
)

type fakeFileInfo struct{ name string }

func (f fakeFileInfo) Name() string       { return f.name }
func (f fakeFileInfo) Size() int64        { return 0 }
func (f fakeFileInfo) Mode() fs.FileMode  { return 0o755 }
func (f fakeFileInfo) ModTime() time.Time { return time.Time{} }
func (f fakeFileInfo) IsDir() bool        { return false }
func (f fakeFileInfo) Sys() any           { return nil }

func fakeLookPath(entries map[string]string) func(string) (string, error) {
	return func(name string) (string, error) {
		if p, ok := entries[name]; ok {
			return p, nil
		}
		return "", exec.ErrNotFound
	}
}

func fakeStat(paths ...string) func(string) (os.FileInfo, error) {
	set := make(map[string]bool, len(paths))
	for _, p := range paths {
		set[p] = true
	}
	return func(path string) (os.FileInfo, error) {
		if set[path] {
			return fakeFileInfo{name: filepath.Base(path)}, nil
		}
		return nil, os.ErrNotExist
	}
}

func writeTestHostConfig(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "ssh config")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestSupportedTerminalNames(t *testing.T) {
	want := []string{"gnome-terminal", "iterm2", "kitty", "terminal", "wezterm", "windows-terminal"}
	got := SupportedTerminalNames()
	if !slices.Equal(got, want) {
		t.Fatalf("SupportedTerminalNames() = %v, want %v", got, want)
	}
	// Mutating returned slice must not affect subsequent calls.
	got[0] = "mutated"
	if !slices.Equal(SupportedTerminalNames(), want) {
		t.Fatalf("SupportedTerminalNames() returned mutable shared slice")
	}
}

func TestParseTerminal(t *testing.T) {
	valid := []struct {
		raw  string
		want TerminalKind
	}{
		{"terminal", TerminalAppleTerminal},
		{"Terminal", TerminalAppleTerminal},
		{"  TERMINAL.APP  ", TerminalAppleTerminal},
		{"iterm2", TerminalITerm2},
		{"iTerm2", TerminalITerm2},
		{"iterm", TerminalITerm2},
		{"iTerm.app", TerminalITerm2},
		{"iTerm2.app", TerminalITerm2},
		{"windows-terminal", TerminalWindowsTerm},
		{"Windows Terminal", TerminalWindowsTerm},
		{"wt", TerminalWindowsTerm},
		{"WT.EXE", TerminalWindowsTerm},
		{"gnome-terminal", TerminalGnomeTerminal},
		{"GNOME Terminal", TerminalGnomeTerminal},
		{"wezterm", TerminalWezTerm},
		{"WezTerm", TerminalWezTerm},
		{"kitty", TerminalKitty},
		{"KITTY", TerminalKitty},
	}
	for _, tc := range valid {
		got, err := ParseTerminal(tc.raw)
		if err != nil {
			t.Errorf("ParseTerminal(%q) unexpected error: %v", tc.raw, err)
			continue
		}
		if got != tc.want {
			t.Errorf("ParseTerminal(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}

	invalid := []string{"", "   ", "unknown", "tmux", "screen", "alacritty", "konsole", "xterm", "cmd"}
	for _, raw := range invalid {
		got, err := ParseTerminal(raw)
		if err == nil {
			t.Errorf("ParseTerminal(%q) = %q, expected error", raw, got)
			continue
		}
		var fail *Failure
		if !errors.As(err, &fail) || fail.Code != "invalid_value" {
			t.Errorf("ParseTerminal(%q) error = %v, want Failure{Code: invalid_value}", raw, err)
		}
		var inv *InvalidTerminalError
		if !errors.As(err, &inv) || inv.Value != raw {
			t.Errorf("ParseTerminal(%q) missing InvalidTerminalError: %v", raw, err)
		}
	}
}

func TestBuildInnerConnectArgv(t *testing.T) {
	cfgDir := t.TempDir()
	cfgFile := filepath.Join(cfgDir, "my config")
	opts := TerminalOptions{
		GOOS:       "linux",
		Executable: func() (string, error) { return "/opt/bin/sshc", nil },
		ConfigPath: cfgFile,
		Lang:       "zh-CN",
	}
	got := BuildInnerConnectArgv("web-1", []string{"-L", "8080:localhost:80", "uptime", "", "a b"}, opts)
	absCfg, _ := filepath.Abs(cfgFile)
	want := []string{"/opt/bin/sshc", "--config", absCfg, "--lang", "zh-CN", "connect", "web-1", "--", "-L", "8080:localhost:80", "uptime", "", "a b"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("BuildInnerConnectArgv() =\n  %#v\nwant\n  %#v", got, want)
	}
	for _, forbidden := range []string{"--new-window", "--terminal", "--json", "--output"} {
		if slices.Contains(got, forbidden) {
			t.Fatalf("inner argv must not contain %q: %#v", forbidden, got)
		}
	}

	// Fallback to "sshc" when Executable fails, and omit --config/--lang/-- when unset.
	fallback := BuildInnerConnectArgv("web-1", nil, TerminalOptions{
		Executable: func() (string, error) { return "", errors.New("boom") },
	})
	wantFallback := []string{"sshc", "connect", "web-1"}
	if !reflect.DeepEqual(fallback, wantFallback) {
		t.Fatalf("fallback BuildInnerConnectArgv() = %#v, want %#v", fallback, wantFallback)
	}

	// Windows drive path must not be corrupted on non-Windows hosts.
	winArgv := BuildInnerConnectArgv("web-1", nil, TerminalOptions{
		GOOS:       "windows",
		Executable: func() (string, error) { return `C:\Tools\sshc.exe`, nil },
		ConfigPath: `C:\Users\alice\my config`,
	})
	if len(winArgv) < 4 || winArgv[1] != "--config" || winArgv[2] != `C:\Users\alice\my config` {
		t.Fatalf("Windows config path altered: %#v", winArgv)
	}
}

func TestPrepareTerminalLaunch_SixSupportedTerminals(t *testing.T) {
	cfg := writeTestHostConfig(t, "Host web-1\n  HostName 10.0.0.1\n")
	tail := []string{"-L", "8080:localhost:80", "echo 'hi'; $(id) `uname`", ""}

	t.Run("darwin_terminal_system_app", func(t *testing.T) {
		plan, _, err := PrepareTerminalLaunch("web-1", TerminalAppleTerminal, tail, TerminalOptions{
			GOOS:       "darwin",
			Executable: func() (string, error) { return "/usr/local/bin/sshc", nil },
			ConfigPath: cfg,
			Lang:       "en",
			LookPath:   fakeLookPath(map[string]string{"osascript": "/usr/bin/osascript"}),
			Stat:       fakeStat("/System/Applications/Utilities/Terminal.app"),
		})
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if plan.Terminal != "terminal" || plan.Detached {
			t.Fatalf("plan = %+v, want terminal Detached=false", plan)
		}
		if plan.Launch.Path != "/usr/bin/osascript" {
			t.Fatalf("path = %q", plan.Launch.Path)
		}
		joined := strings.Join(plan.Launch.Args, "\n")
		doIdx := strings.Index(joined, "do script (item 1 of argv)")
		actIdx := strings.Index(joined, "activate")
		if doIdx < 0 || actIdx < 0 || doIdx > actIdx {
			t.Fatalf("expected do script before activate in AppleScript: %s", joined)
		}
		// User inputs must never appear in script source, only in argv after "--".
		dashIdx := slices.Index(plan.Launch.Args, "--")
		if dashIdx < 0 || dashIdx+1 != len(plan.Launch.Args)-1 {
			t.Fatalf("expected single argv item after --: %#v", plan.Launch.Args)
		}
		scriptSrc := strings.Join(plan.Launch.Args[:dashIdx], "\n")
		if strings.Contains(scriptSrc, "web-1") || strings.Contains(scriptSrc, "$(id)") {
			t.Fatalf("user data leaked into AppleScript source: %s", scriptSrc)
		}
		cmdArg := plan.Launch.Args[dashIdx+1]
		if cmdArg != FormatPOSIXCommand(plan.InnerArgv) {
			t.Fatalf("posix command mismatch:\ngot:  %s\nwant: %s", cmdArg, FormatPOSIXCommand(plan.InnerArgv))
		}
	})

	t.Run("darwin_iterm2_home_app", func(t *testing.T) {
		plan, _, err := PrepareTerminalLaunch("web-1", TerminalITerm2, tail, TerminalOptions{
			GOOS:        "darwin",
			Executable:  func() (string, error) { return "/usr/local/bin/sshc", nil },
			UserHomeDir: func() (string, error) { return "/Users/alice", nil },
			ConfigPath:  cfg,
			LookPath:    fakeLookPath(map[string]string{"osascript": "/usr/bin/osascript"}),
			Stat:        fakeStat("/Users/alice/Applications/iTerm2.app"),
		})
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if plan.Terminal != "iterm2" || plan.Detached {
			t.Fatalf("plan = %+v, want iterm2 Detached=false", plan)
		}
		dashIdx := slices.Index(plan.Launch.Args, "--")
		if dashIdx < 0 || len(plan.Launch.Args[dashIdx+1:]) != 1 {
			t.Fatalf("expected 1 argv item after --: %#v", plan.Launch.Args)
		}
		scriptSrc := strings.Join(plan.Launch.Args[:dashIdx], "\n")
		if !strings.Contains(scriptSrc, `tell application id "com.googlecode.iterm2"`) {
			t.Fatalf("expected static iTerm2 bundle ID in AppleScript source: %s", scriptSrc)
		}
		if strings.Contains(scriptSrc, "web-1") || strings.Contains(scriptSrc, "$(id)") {
			t.Fatalf("user data leaked into AppleScript source: %s", scriptSrc)
		}
		if plan.Launch.Args[dashIdx+1] != FormatPOSIXCommand(plan.InnerArgv) {
			t.Fatalf("posix command mismatch: %q", plan.Launch.Args[dashIdx+1])
		}
	})

	t.Run("windows_terminal_semicolon_escape", func(t *testing.T) {
		plan, _, err := PrepareTerminalLaunch("web-1", TerminalWindowsTerm, []string{"echo a;b;c"}, TerminalOptions{
			GOOS:       "windows",
			Executable: func() (string, error) { return `C:\bin\sshc.exe`, nil },
			ConfigPath: cfg,
			LookPath:   fakeLookPath(map[string]string{"wt.exe": `C:\WindowsApps\wt.exe`}),
		})
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if plan.Terminal != "windows-terminal" || plan.Detached {
			t.Fatalf("plan = %+v, want windows-terminal Detached=false", plan)
		}
		if plan.Launch.Path != `C:\WindowsApps\wt.exe` {
			t.Fatalf("path = %q", plan.Launch.Path)
		}
		if !slices.Equal(plan.Launch.Args[:3], []string{"-w", "new", "--"}) {
			t.Fatalf("wt prefix = %#v", plan.Launch.Args[:3])
		}
		last := plan.Launch.Args[len(plan.Launch.Args)-1]
		if last != `echo a\;b\;c` {
			t.Fatalf("wt semicolon escape = %q, want %q", last, `echo a\;b\;c`)
		}
	})

	t.Run("linux_gnome_terminal", func(t *testing.T) {
		plan, _, err := PrepareTerminalLaunch("web-1", TerminalGnomeTerminal, tail, TerminalOptions{
			GOOS:       "linux",
			Executable: func() (string, error) { return "/usr/bin/sshc", nil },
			ConfigPath: cfg,
			LookPath:   fakeLookPath(map[string]string{"gnome-terminal": "/usr/bin/gnome-terminal"}),
		})
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if plan.Terminal != "gnome-terminal" || plan.Detached {
			t.Fatalf("plan = %+v, want gnome-terminal Detached=false", plan)
		}
		wantArgs := append([]string{"--window", "--"}, plan.InnerArgv...)
		if !reflect.DeepEqual(plan.Launch.Args, wantArgs) {
			t.Fatalf("args = %#v, want %#v", plan.Launch.Args, wantArgs)
		}
	})

	t.Run("wezterm_all_three_platforms_and_darwin_bundle", func(t *testing.T) {
		for _, goos := range []string{"linux", "windows", "darwin"} {
			t.Run(goos, func(t *testing.T) {
				opts := TerminalOptions{
					GOOS:       goos,
					Executable: func() (string, error) { return "/usr/bin/sshc", nil },
					ConfigPath: cfg,
					LookPath:   fakeLookPath(map[string]string{"wezterm": "/bin/wezterm", "wezterm.exe": `C:\wezterm.exe`}),
				}
				if goos == "darwin" {
					// Verify bundle fallback when PATH lacks wezterm.
					opts.LookPath = fakeLookPath(nil)
					opts.Stat = fakeStat("/Applications/WezTerm.app/Contents/MacOS/wezterm")
				}
				plan, _, err := PrepareTerminalLaunch("web-1", TerminalWezTerm, nil, opts)
				if err != nil {
					t.Fatalf("goos=%s unexpected err: %v", goos, err)
				}
				if plan.Terminal != "wezterm" || !plan.Detached {
					t.Fatalf("goos=%s plan = %+v, want wezterm Detached=true", goos, plan)
				}
				if !slices.Equal(plan.Launch.Args[:2], []string{"start", "--"}) {
					t.Fatalf("goos=%s prefix = %#v", goos, plan.Launch.Args[:2])
				}
			})
		}
	})

	t.Run("kitty_linux_and_darwin_bundle", func(t *testing.T) {
		plan, _, err := PrepareTerminalLaunch("web-1", TerminalKitty, nil, TerminalOptions{
			GOOS:        "darwin",
			Executable:  func() (string, error) { return "/usr/bin/sshc", nil },
			UserHomeDir: func() (string, error) { return "/Users/bob", nil },
			ConfigPath:  cfg,
			LookPath:    fakeLookPath(nil),
			Stat:        fakeStat("/Users/bob/Applications/kitty.app/Contents/MacOS/kitty"),
		})
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if plan.Terminal != "kitty" || !plan.Detached || plan.Launch.Path != "/Users/bob/Applications/kitty.app/Contents/MacOS/kitty" {
			t.Fatalf("plan = %+v", plan)
		}
		if plan.Launch.Args[0] != "--" {
			t.Fatalf("args = %#v", plan.Launch.Args)
		}
	})
}

func TestPrepareTerminalLaunch_DefaultResolution(t *testing.T) {
	cfg := writeTestHostConfig(t, "Host web-1\n  HostName 10.0.0.1\n")

	t.Run("darwin_default_terminal", func(t *testing.T) {
		plan, _, err := PrepareTerminalLaunch("web-1", "", nil, TerminalOptions{
			GOOS:       "darwin",
			ConfigPath: cfg,
			LookPath:   fakeLookPath(map[string]string{"osascript": "/usr/bin/osascript"}),
			Stat:       fakeStat("/Applications/Utilities/Terminal.app"),
		})
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if plan.Terminal != "terminal" || plan.Detached {
			t.Fatalf("plan = %+v", plan)
		}
	})

	t.Run("windows_prefers_wt_falls_back_to_conhost", func(t *testing.T) {
		planWT, _, err := PrepareTerminalLaunch("web-1", "", nil, TerminalOptions{
			GOOS:       "windows",
			ConfigPath: cfg,
			LookPath:   fakeLookPath(map[string]string{"wt.exe": `C:\wt.exe`, "conhost.exe": `C:\Windows\System32\conhost.exe`}),
		})
		if err != nil || planWT.Terminal != "windows-terminal" || planWT.Detached {
			t.Fatalf("expected wt.exe first, got plan=%+v err=%v", planWT, err)
		}

		planCon, _, err := PrepareTerminalLaunch("web-1", "", nil, TerminalOptions{
			GOOS:       "windows",
			ConfigPath: cfg,
			LookPath:   fakeLookPath(map[string]string{"conhost.exe": `C:\Windows\System32\conhost.exe`}),
		})
		if err != nil || planCon.Terminal != "conhost" || !planCon.Detached {
			t.Fatalf("expected conhost.exe fallback, got plan=%+v err=%v", planCon, err)
		}
		if !reflect.DeepEqual(planCon.Launch.Args, planCon.InnerArgv) {
			t.Fatalf("conhost args = %#v, want %#v", planCon.Launch.Args, planCon.InnerArgv)
		}

		_, _, err = PrepareTerminalLaunch("web-1", "", nil, TerminalOptions{
			GOOS:       "windows",
			ConfigPath: cfg,
			LookPath:   fakeLookPath(nil),
		})
		var fail *Failure
		if !errors.As(err, &fail) || fail.Code != "terminal_not_found" {
			t.Fatalf("expected terminal_not_found when wt & conhost absent, got %v", err)
		}
	})

	t.Run("linux_fallback_chain", func(t *testing.T) {
		// 1a. $TERMINAL matching supported terminal (wezterm)
		plan, _, err := PrepareTerminalLaunch("web-1", "", nil, TerminalOptions{
			GOOS:       "linux",
			ConfigPath: cfg,
			Getenv:     func(k string) string { if k == "TERMINAL" { return "/usr/bin/wezterm" }; return "" },
			LookPath:   fakeLookPath(map[string]string{"/usr/bin/wezterm": "/usr/bin/wezterm", "x-terminal-emulator": "/usr/bin/x-terminal-emulator"}),
		})
		if err != nil || plan.Terminal != "wezterm" || !plan.Detached || !slices.Equal(plan.Launch.Args[:2], []string{"start", "--"}) {
			t.Fatalf("$TERMINAL wezterm got plan=%+v err=%v", plan, err)
		}

		// 1b. $TERMINAL matching gnome-terminal (IPC)
		plan, _, err = PrepareTerminalLaunch("web-1", "", nil, TerminalOptions{
			GOOS:       "linux",
			ConfigPath: cfg,
			Getenv:     func(k string) string { if k == "TERMINAL" { return "gnome-terminal" }; return "" },
			LookPath:   fakeLookPath(map[string]string{"gnome-terminal": "/usr/bin/gnome-terminal"}),
		})
		if err != nil || plan.Terminal != "gnome-terminal" || plan.Detached || !slices.Equal(plan.Launch.Args[:2], []string{"--window", "--"}) {
			t.Fatalf("$TERMINAL gnome-terminal got plan=%+v err=%v", plan, err)
		}

		// 1c. $TERMINAL custom binary uses -e
		plan, _, err = PrepareTerminalLaunch("web-1", "", nil, TerminalOptions{
			GOOS:       "linux",
			ConfigPath: cfg,
			Getenv:     func(k string) string { if k == "TERMINAL" { return "myterm" }; return "" },
			LookPath:   fakeLookPath(map[string]string{"myterm": "/usr/local/bin/myterm"}),
		})
		if err != nil || plan.Terminal != "myterm" || !plan.Detached || plan.Launch.Args[0] != "-e" {
			t.Fatalf("$TERMINAL custom got plan=%+v err=%v", plan, err)
		}

		// 1d. Broken $TERMINAL falls through to x-terminal-emulator
		plan, _, err = PrepareTerminalLaunch("web-1", "", nil, TerminalOptions{
			GOOS:       "linux",
			ConfigPath: cfg,
			Getenv:     func(k string) string { if k == "TERMINAL" { return "nonexistent-term" }; return "" },
			LookPath:   fakeLookPath(map[string]string{"x-terminal-emulator": "/usr/bin/x-terminal-emulator", "xterm": "/usr/bin/xterm"}),
		})
		if err != nil || plan.Terminal != "x-terminal-emulator" || !plan.Detached || plan.Launch.Args[0] != "-e" {
			t.Fatalf("x-terminal-emulator fallback got plan=%+v err=%v", plan, err)
		}

		// 2. xdg-terminal-exec
		plan, _, err = PrepareTerminalLaunch("web-1", "", nil, TerminalOptions{
			GOOS:       "linux",
			ConfigPath: cfg,
			Getenv:     func(string) string { return "" },
			LookPath:   fakeLookPath(map[string]string{"xdg-terminal-exec": "/usr/bin/xdg-terminal-exec", "xterm": "/usr/bin/xterm"}),
		})
		if err != nil || plan.Terminal != "xdg-terminal-exec" || !plan.Detached || plan.Launch.Args[0] != "--" {
			t.Fatalf("xdg-terminal-exec fallback got plan=%+v err=%v", plan, err)
		}

		// 3. Common desktop terminals priority order
		desktopCases := []struct {
			name     string
			prefix   []string
			detached bool
		}{
			{"gnome-terminal", []string{"--window", "--"}, false},
			{"wezterm", []string{"start", "--"}, true},
			{"kitty", []string{"--"}, true},
			{"konsole", []string{"-e"}, true},
			{"xfce4-terminal", []string{"-x"}, true},
			{"alacritty", []string{"-e"}, true},
			{"foot", []string{"--"}, true},
			{"xterm", []string{"-e"}, true},
		}
		for _, dc := range desktopCases {
			plan, _, err := PrepareTerminalLaunch("web-1", "", nil, TerminalOptions{
				GOOS:       "linux",
				ConfigPath: cfg,
				Getenv:     func(string) string { return "" },
				LookPath:   fakeLookPath(map[string]string{dc.name: "/usr/bin/" + dc.name}),
			})
			if err != nil {
				t.Fatalf("desktop %s err: %v", dc.name, err)
			}
			if plan.Terminal != dc.name || plan.Detached != dc.detached || !slices.Equal(plan.Launch.Args[:len(dc.prefix)], dc.prefix) {
				t.Fatalf("desktop %s got plan=%+v", dc.name, plan)
			}
		}

		// 4. None available -> terminal_not_found
		_, _, err = PrepareTerminalLaunch("web-1", "", nil, TerminalOptions{
			GOOS:       "linux",
			ConfigPath: cfg,
			Getenv:     func(string) string { return "" },
			LookPath:   fakeLookPath(nil),
		})
		var fail *Failure
		if !errors.As(err, &fail) || fail.Code != "terminal_not_found" {
			t.Fatalf("expected terminal_not_found, got %v", err)
		}
	})
}

func TestPrepareTerminalLaunch_CrossPlatformUnsupportedAndMissing(t *testing.T) {
	cfg := writeTestHostConfig(t, "Host web-1\n  HostName 10.0.0.1\n")

	unsupported := []struct {
		goos string
		kind TerminalKind
	}{
		{"linux", TerminalAppleTerminal},
		{"linux", TerminalITerm2},
		{"linux", TerminalWindowsTerm},
		{"darwin", TerminalWindowsTerm},
		{"darwin", TerminalGnomeTerminal},
		{"windows", TerminalAppleTerminal},
		{"windows", TerminalITerm2},
		{"windows", TerminalGnomeTerminal},
		{"windows", TerminalKitty},
	}
	for _, tc := range unsupported {
		_, _, err := PrepareTerminalLaunch("web-1", tc.kind, nil, TerminalOptions{
			GOOS:       tc.goos,
			ConfigPath: cfg,
			LookPath:   fakeLookPath(map[string]string{"osascript": "/usr/bin/osascript", "wt.exe": "wt.exe", "gnome-terminal": "gnome-terminal", "kitty": "kitty"}),
			Stat:       fakeStat("/System/Applications/Utilities/Terminal.app", "/Applications/iTerm.app"),
		})
		var fail *Failure
		if !errors.As(err, &fail) || fail.Code != "terminal_not_found" {
			t.Errorf("%s/%s: got %v, want terminal_not_found", tc.goos, tc.kind, err)
			continue
		}
		var tnf *TerminalNotFoundError
		if !errors.As(err, &tnf) || len(tnf.SupportedOS) == 0 {
			t.Errorf("%s/%s: expected SupportedOS in TerminalNotFoundError, got %+v", tc.goos, tc.kind, tnf)
		}
	}
}

func TestPrepareTerminalLaunch_ValidationAndReadOnly(t *testing.T) {
	dir := t.TempDir()
	// BOM + mixed CRLF/LF + Match exec block (must never execute!)
	marker := filepath.Join(dir, "match_exec_ran")
	rawBytes := append([]byte{0xEF, 0xBB, 0xBF}, []byte(
		"Match exec \"touch "+marker+"\"\r\n"+
			"  User evil\r\n"+
			"Host web-1\n"+
			"  HostName 10.0.0.1\r\n"+
			"Host dup\n"+
			"  HostName 10.0.0.2\n"+
			"Host dup\n"+
			"  HostName 10.0.0.3\n"+
			"Host *\n"+
			"  ServerAliveInterval 30\n",
	)...)
	cfgPath := filepath.Join(dir, "config")
	if err := os.WriteFile(cfgPath, rawBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(dir, "config-link")
	if err := os.Symlink(cfgPath, linkPath); err != nil && runtime.GOOS != "windows" {
		t.Fatal(err)
	}
	targetCfg := cfgPath
	if _, err := os.Lstat(linkPath); err == nil {
		targetCfg = linkPath
	}

	opts := TerminalOptions{
		GOOS:       "linux",
		ConfigPath: targetCfg,
		LookPath:   fakeLookPath(map[string]string{"wezterm": "/usr/bin/wezterm"}),
	}

	// Valid host works and preserves exact bytes and does not execute Match exec.
	if _, _, err := PrepareTerminalLaunch("web-1", TerminalWezTerm, nil, opts); err != nil {
		t.Fatalf("valid host err: %v", err)
	}
	after, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(after, rawBytes) {
		t.Fatalf("config file was modified during PrepareTerminalLaunch")
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatalf("Match exec was executed during PrepareTerminalLaunch")
	}

	// Error paths before terminal lookup (LookPath returns nothing to prove config errors fire first).
	optsNoTerm := TerminalOptions{
		GOOS:       "linux",
		ConfigPath: targetCfg,
		LookPath:   fakeLookPath(nil),
	}
	cases := []struct {
		name     string
		alias    string
		kind     TerminalKind
		wantCode string
	}{
		{"invalid_terminal", "web-1", TerminalKind("tmux"), "invalid_value"},
		{"empty_alias", "", TerminalWezTerm, "invalid_usage"},
		{"dash_alias", "-bad", TerminalWezTerm, "invalid_usage"},
		{"control_char_alias", "web\n1", TerminalWezTerm, "invalid_usage"},
		{"missing_host", "nope", TerminalWezTerm, "host_not_found"},
		{"wildcard_only", "*", TerminalWezTerm, "host_not_found"},
		{"ambiguous_host", "dup", TerminalWezTerm, "ambiguous_host"},
	}
	for _, tc := range cases {
		_, _, err := PrepareTerminalLaunch(tc.alias, tc.kind, nil, optsNoTerm)
		var fail *Failure
		if !errors.As(err, &fail) || fail.Code != tc.wantCode {
			t.Errorf("%s: got %v, want Failure{Code: %q}", tc.name, err, tc.wantCode)
		}
	}

	// Syntax error / unreadable explicit config -> read_failed.
	badCfg := writeTestHostConfig(t, "Host web-1\n  \"unterminated\n")
	_, _, err = PrepareTerminalLaunch("web-1", TerminalWezTerm, nil, TerminalOptions{
		GOOS:       "linux",
		ConfigPath: badCfg,
		LookPath:   fakeLookPath(map[string]string{"wezterm": "/usr/bin/wezterm"}),
	})
	var fail *Failure
	if !errors.As(err, &fail) || fail.Code != "read_failed" {
		t.Fatalf("bad config got %v, want read_failed", err)
	}
}

func TestFormatPOSIXCommand_InjectionProof(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX sh verification runs on Unix")
	}
	shPath, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh not available")
	}
	dir := t.TempDir()
	injected := filepath.Join(dir, "pwned")
	// Script that prints each argument NUL-delimited to verify exact boundaries.
	dumper := filepath.Join(dir, "dump.sh")
	if err := os.WriteFile(dumper, []byte("#!/bin/sh\nfor a in \"$@\"; do printf '%s\\0' \"$a\"; done\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	argv := []string{
		dumper,
		"--config", filepath.Join(dir, "my 'dir' $(touch "+injected+")"),
		"connect", "web-1",
		"--",
		"echo $(touch " + injected + ")",
		"`touch " + injected + "`",
		"a; touch " + injected,
		"",
		`quote"and\slash`,
	}
	posix := FormatPOSIXCommand(argv)
	out, err := exec.Command(shPath, "-c", posix).Output()
	if err != nil {
		t.Fatalf("sh -c failed: %v", err)
	}
	if _, err := os.Stat(injected); err == nil {
		t.Fatalf("shell injection occurred!")
	}
	gotParts := strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00")
	if !reflect.DeepEqual(gotParts, argv[1:]) {
		t.Fatalf("POSIX roundtrip mismatch:\ngot:  %#v\nwant: %#v", gotParts, argv[1:])
	}
}

func TestLaunchTerminal_IPCAndDetached(t *testing.T) {
	if runtime.GOOS == "windows" {
		// On Windows still test empty path & missing binary launch_failed.
		if err := LaunchTerminal(TerminalPlan{}); err == nil {
			t.Fatal("expected launch_failed for empty path")
		}
		err := LaunchTerminal(TerminalPlan{
			Launch:   Launch{Path: filepath.Join(t.TempDir(), "nonexistent.exe")},
			Detached: false,
		})
		var fail *Failure
		if !errors.As(err, &fail) || fail.Code != "launch_failed" {
			t.Fatalf("got %v, want launch_failed", err)
		}
		return
	}

	dir := t.TempDir()

	// 1. IPC success
	okScript := filepath.Join(dir, "ok.sh")
	okOut := filepath.Join(dir, "ok.out")
	if err := os.WriteFile(okScript, []byte("#!/bin/sh\nprintf '%s' \"$*\" > "+QuotePOSIXSingle(okOut)+"\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := LaunchTerminal(TerminalPlan{
		Launch:   Launch{Path: okScript, Args: []string{"arg1", "arg2"}},
		Detached: false,
	}); err != nil {
		t.Fatalf("IPC ok failed: %v", err)
	}
	data, err := os.ReadFile(okOut)
	if err != nil || string(data) != "arg1 arg2" {
		t.Fatalf("IPC script output = %q err=%v", string(data), err)
	}

	// 2. IPC non-zero exit returns launch_failed with stderr message
	failScript := filepath.Join(dir, "fail.sh")
	if err := os.WriteFile(failScript, []byte("#!/bin/sh\necho 'no graphical display' >&2\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	err = LaunchTerminal(TerminalPlan{
		Launch:   Launch{Path: failScript},
		Detached: false,
	})
	var fail *Failure
	if !errors.As(err, &fail) || fail.Code != "launch_failed" || !strings.Contains(fail.Detail, "no graphical display") {
		t.Fatalf("IPC failure got %v, want launch_failed containing stderr", err)
	}

	// 3. Detached start returns immediately while child writes marker asynchronously
	detScript := filepath.Join(dir, "det.sh")
	detMarker := filepath.Join(dir, "det.done")
	if err := os.WriteFile(detScript, []byte("#!/bin/sh\nprintf 'launched' > "+QuotePOSIXSingle(detMarker)+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := LaunchTerminal(TerminalPlan{
		Launch:   Launch{Path: detScript},
		Detached: true,
	}); err != nil {
		t.Fatalf("Detached launch failed: %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if b, err := os.ReadFile(detMarker); err == nil && string(b) == "launched" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if b, err := os.ReadFile(detMarker); err != nil || string(b) != "launched" {
		t.Fatalf("detached child did not complete: %q err=%v", string(b), err)
	}

	// 4. Detached missing binary -> launch_failed
	err = LaunchTerminal(TerminalPlan{
		Launch:   Launch{Path: filepath.Join(dir, "missing-bin")},
		Detached: true,
	})
	if !errors.As(err, &fail) || fail.Code != "launch_failed" {
		t.Fatalf("detached missing got %v, want launch_failed", err)
	}

	// 5. Empty path -> launch_failed
	err = LaunchTerminal(TerminalPlan{})
	if !errors.As(err, &fail) || fail.Code != "launch_failed" {
		t.Fatalf("empty path got %v, want launch_failed", err)
	}
}

func TestPrepareTerminalLaunch_PinsTextOutputWhenEnvJSON(t *testing.T) {
	cfg := writeTestHostConfig(t, "Host web-1\n  HostName 10.0.0.1\n")
	plan, _, err := PrepareTerminalLaunch("web-1", TerminalKitty, nil, TerminalOptions{
		GOOS:       "linux",
		ConfigPath: cfg,
		Getenv: func(k string) string {
			if k == "SSHC_OUTPUT" {
				return "json"
			}
			return ""
		},
		LookPath: fakeLookPath(map[string]string{"kitty": "/usr/bin/kitty"}),
	})
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if !slices.Contains(plan.Launch.Env, "SSHC_OUTPUT=text") {
		t.Fatalf("expected SSHC_OUTPUT=text in Launch.Env when SSHC_OUTPUT=json, got %v", plan.Launch.Env)
	}
}

func TestAppleTerminalScriptCompilesOnDarwin(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("osacompile is macOS-only")
	}
	osacompile, err := exec.LookPath("osacompile")
	if err != nil {
		t.Skip("osacompile not available")
	}
	cfg := writeTestHostConfig(t, "Host web-1\n  HostName 10.0.0.1\n")
	plan, _, err := PrepareTerminalLaunch("web-1", TerminalAppleTerminal, nil, TerminalOptions{
		GOOS:       "darwin",
		ConfigPath: cfg,
		LookPath:   fakeLookPath(map[string]string{"osascript": "/usr/bin/osascript"}),
		Stat:       fakeStat("/System/Applications/Utilities/Terminal.app"),
	})
	if err != nil {
		t.Fatalf("PrepareTerminalLaunch: %v", err)
	}
	var compileArgs []string
	for i := 0; i < len(plan.Launch.Args); i++ {
		if plan.Launch.Args[i] == "--" {
			break
		}
		compileArgs = append(compileArgs, plan.Launch.Args[i])
	}
	compileArgs = append(compileArgs, "-o", filepath.Join(t.TempDir(), "terminal.scpt"))
	if out, err := exec.Command(osacompile, compileArgs...).CombinedOutput(); err != nil {
		t.Fatalf("osacompile Terminal.app script failed: %v\n%s", err, out)
	}
}
