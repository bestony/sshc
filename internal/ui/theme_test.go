package ui

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/bestony/sshc/internal/settings"
	"github.com/bestony/sshc/internal/terminal"
	"github.com/charmbracelet/lipgloss"
	"github.com/muesli/termenv"
)

type fakeStream struct {
	bytes.Buffer
	fd uintptr
}

func (f *fakeStream) Fd() uintptr { return f.fd }

func mapEnv(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestAutoModeIndependentStdoutAndStderr(t *testing.T) {
	t.Parallel()

	stdout := &fakeStream{fd: 100} // redirected file/pipe
	stderr := &fakeStream{fd: 101} // interactive terminal

	prober := terminal.NewProber(
		func(fd int) bool { return fd == 101 },
		func(uintptr) bool { return false },
		nil,
		nil,
	)

	in := PolicyInput{
		ConfigMode: settings.ColorAuto,
		Env:        mapEnv(map[string]string{"TERM": "xterm-256color"}),
	}
	opts := StreamOptions{Prober: prober, GOOS: "linux"}

	outTheme, outRestore := NewStreamTheme(stdout, false, in, opts)
	errTheme, errRestore := NewStreamTheme(stderr, false, in, opts)
	if outRestore != nil {
		outRestore()
	}
	if errRestore != nil {
		errRestore()
	}

	if outTheme.Enabled() {
		t.Fatalf("redirected stdout should not have color, got profile %v", outTheme.Profile())
	}
	if !errTheme.Enabled() || errTheme.Profile() != termenv.ANSI256 {
		t.Fatalf("TTY stderr should have ANSI256 color, got profile %v", errTheme.Profile())
	}

	// Reverse: stdout is mintty/Cygwin on Windows, stderr is redirected pipe.
	winProber := terminal.NewProber(
		func(int) bool { return false },
		func(fd uintptr) bool { return fd == 100 },
		nil,
		nil,
	)
	winOpts := StreamOptions{Prober: winProber, GOOS: "windows"}
	outWin, _ := NewStreamTheme(stdout, false, in, winOpts)
	errWin, _ := NewStreamTheme(stderr, false, in, winOpts)
	if !outWin.Enabled() {
		t.Fatal("Windows mintty stdout should enable color in auto mode")
	}
	if errWin.Enabled() {
		t.Fatal("Windows redirected stderr should disable color in auto mode")
	}
}

func TestColorPrecedenceMatrix(t *testing.T) {
	t.Parallel()

	ttyStream := &fakeStream{fd: 200}
	pipeStream := &fakeStream{fd: 201}
	prober := terminal.NewProber(
		func(fd int) bool { return fd == 200 },
		func(uintptr) bool { return false },
		nil,
		nil,
	)
	opts := StreamOptions{Prober: prober, GOOS: "linux"}

	cases := []struct {
		name     string
		stream   io.Writer
		isJSON   bool
		in       PolicyInput
		wantOn   bool
		wantProf termenv.Profile
	}{
		{
			name:   "json_always_colorless_even_with_all_forces",
			stream: ttyStream,
			isJSON: true,
			in: PolicyInput{
				JSONMode:   true,
				CLIFlag:    settings.ColorAlways,
				CLIFlagSet: true,
				ConfigMode: settings.ColorAlways,
				Env: mapEnv(map[string]string{
					"TERM":           "xterm-256color",
					"CLICOLOR_FORCE": "1",
					"FORCE_COLOR":    "1",
				}),
			},
			wantOn:   false,
			wantProf: termenv.Ascii,
		},
		{
			name:   "cli_always_beats_no_color_dumb_config_and_pipe",
			stream: pipeStream,
			in: PolicyInput{
				CLIFlag:    settings.ColorAlways,
				CLIFlagSet: true,
				ConfigMode: settings.ColorNever,
				Env: mapEnv(map[string]string{
					"NO_COLOR": "1",
					"TERM":     "dumb",
				}),
			},
			wantOn:   true,
			wantProf: termenv.ANSI,
		},
		{
			name:   "cli_never_beats_force_envs_and_tty",
			stream: ttyStream,
			in: PolicyInput{
				CLIFlag:    settings.ColorNever,
				CLIFlagSet: true,
				ConfigMode: settings.ColorAlways,
				Env: mapEnv(map[string]string{
					"TERM":           "xterm-256color",
					"CLICOLOR_FORCE": "1",
					"FORCE_COLOR":    "1",
				}),
			},
			wantOn:   false,
			wantProf: termenv.Ascii,
		},
		{
			name:   "a_no_color_beats_clicolor_force",
			stream: ttyStream,
			in: PolicyInput{
				ConfigMode: settings.ColorAuto,
				Env: mapEnv(map[string]string{
					"TERM":           "xterm-256color",
					"NO_COLOR":       "1",
					"CLICOLOR_FORCE": "1",
				}),
			},
			wantOn:   false,
			wantProf: termenv.Ascii,
		},
		{
			name:   "b_empty_no_color_inactive_force_color_wins",
			stream: pipeStream,
			in: PolicyInput{
				ConfigMode: settings.ColorAuto,
				Env: mapEnv(map[string]string{
					"TERM":        "xterm-256color",
					"NO_COLOR":    "",
					"FORCE_COLOR": "1",
				}),
			},
			wantOn:   true,
			wantProf: termenv.ANSI256,
		},
		{
			name:   "c_clicolor_force_beats_config_never",
			stream: pipeStream,
			in: PolicyInput{
				ConfigMode: settings.ColorNever,
				Env: mapEnv(map[string]string{
					"TERM":           "xterm",
					"CLICOLOR_FORCE": "1",
				}),
			},
			wantOn:   true,
			wantProf: termenv.ANSI,
		},
		{
			name:   "d_no_color_beats_config_always",
			stream: ttyStream,
			in: PolicyInput{
				ConfigMode: settings.ColorAlways,
				Env: mapEnv(map[string]string{
					"TERM":     "xterm-256color",
					"NO_COLOR": "1",
				}),
			},
			wantOn:   false,
			wantProf: termenv.Ascii,
		},
		{
			name:   "e_config_always_colors_pipe",
			stream: pipeStream,
			in: PolicyInput{
				ConfigMode: settings.ColorAlways,
				Env:        mapEnv(map[string]string{"TERM": "xterm"}),
			},
			wantOn:   true,
			wantProf: termenv.ANSI,
		},
		{
			name:   "f_term_dumb_disables_in_auto",
			stream: ttyStream,
			in: PolicyInput{
				ConfigMode: settings.ColorAuto,
				Env:        mapEnv(map[string]string{"TERM": "dumb"}),
			},
			wantOn:   false,
			wantProf: termenv.Ascii,
		},
		{
			name:   "g_explicit_cli_auto_overrides_config_never",
			stream: ttyStream,
			in: PolicyInput{
				CLIFlag:    settings.ColorAuto,
				CLIFlagSet: true,
				ConfigMode: settings.ColorNever,
				Env:        mapEnv(map[string]string{"TERM": "xterm-256color"}),
			},
			wantOn:   true,
			wantProf: termenv.ANSI256,
		},
		{
			name:   "zero_force_envs_do_not_force_on_pipe",
			stream: pipeStream,
			in: PolicyInput{
				ConfigMode: settings.ColorAuto,
				Env: mapEnv(map[string]string{
					"TERM":           "xterm-256color",
					"CLICOLOR_FORCE": "0",
					"FORCE_COLOR":    "0",
				}),
			},
			wantOn:   false,
			wantProf: termenv.Ascii,
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			prof, restore := ResolveProfile(tc.stream, tc.isJSON, tc.in, opts)
			if restore != nil {
				restore()
			}
			gotOn := prof != termenv.Ascii
			if gotOn != tc.wantOn || prof != tc.wantProf {
				t.Fatalf("got profile=%v (on=%v), want profile=%v (on=%v)", prof, gotOn, tc.wantProf, tc.wantOn)
			}
		})
	}
}

func TestColorCapabilityDetectionAndDegradation(t *testing.T) {
	t.Parallel()

	ttyStream := &fakeStream{fd: 300}
	pipeStream := &fakeStream{fd: 301}
	prober := terminal.NewProber(
		func(fd int) bool { return fd == 300 },
		func(uintptr) bool { return false },
		nil,
		nil,
	)
	opts := StreamOptions{Prober: prober, GOOS: "linux"}

	levels := []struct {
		name      string
		stream    io.Writer
		in        PolicyInput
		wantProf  termenv.Profile
		wantSeq   string
		forbidSeq string
	}{
		{
			name:   "truecolor",
			stream: ttyStream,
			in: PolicyInput{
				ConfigMode: settings.ColorAuto,
				Env:        mapEnv(map[string]string{"COLORTERM": "truecolor", "TERM": "xterm-256color"}),
			},
			wantProf: termenv.TrueColor,
			wantSeq:  "\x1b[38;2;",
		},
		{
			name:   "ansi256",
			stream: ttyStream,
			in: PolicyInput{
				ConfigMode: settings.ColorAuto,
				Env:        mapEnv(map[string]string{"TERM": "xterm-256color"}),
			},
			wantProf:  termenv.ANSI256,
			wantSeq:   "\x1b[38;5;",
			forbidSeq: "\x1b[38;2;",
		},
		{
			name:   "ansi16",
			stream: ttyStream,
			in: PolicyInput{
				ConfigMode: settings.ColorAuto,
				Env:        mapEnv(map[string]string{"TERM": "xterm"}),
			},
			wantProf:  termenv.ANSI,
			wantSeq:   "\x1b[",
			forbidSeq: "\x1b[38;",
		},
		{
			name:   "tmux_ansi16",
			stream: ttyStream,
			in: PolicyInput{
				ConfigMode: settings.ColorAuto,
				Env:        mapEnv(map[string]string{"TERM": "tmux"}),
			},
			wantProf:  termenv.ANSI,
			wantSeq:   "\x1b[",
			forbidSeq: "\x1b[38;",
		},
		{
			name:   "screen_ansi16",
			stream: ttyStream,
			in: PolicyInput{
				ConfigMode: settings.ColorAuto,
				Env:        mapEnv(map[string]string{"TERM": "screen"}),
			},
			wantProf:  termenv.ANSI,
			wantSeq:   "\x1b[",
			forbidSeq: "\x1b[38;",
		},
		{
			name:   "dumb_ascii",
			stream: ttyStream,
			in: PolicyInput{
				ConfigMode: settings.ColorAuto,
				Env:        mapEnv(map[string]string{"TERM": "dumb"}),
			},
			wantProf:  termenv.Ascii,
			forbidSeq: "\x1b[",
		},
		{
			name:   "forced_pipe_minimum_ansi16",
			stream: pipeStream,
			in: PolicyInput{
				CLIFlag:    settings.ColorAlways,
				CLIFlagSet: true,
				Env:        mapEnv(map[string]string{}),
			},
			wantProf:  termenv.ANSI,
			wantSeq:   "\x1b[",
			forbidSeq: "\x1b[38;",
		},
	}

	for _, tc := range levels {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			theme, restore := NewStreamTheme(tc.stream, false, tc.in, opts)
			if restore != nil {
				restore()
			}
			if theme.Profile() != tc.wantProf {
				t.Fatalf("profile = %v, want %v", theme.Profile(), tc.wantProf)
			}
			// Render a 24-bit color through lipgloss to verify automatic profile downsampling.
			sample := theme.Renderer().NewStyle().Foreground(lipgloss.Color("#ff5500")).Render("sample")
			if tc.wantSeq != "" && !strings.Contains(sample, tc.wantSeq) {
				t.Fatalf("rendered %q missing expected sequence %q", sample, tc.wantSeq)
			}
			if tc.forbidSeq != "" && strings.Contains(sample, tc.forbidSeq) {
				t.Fatalf("rendered %q contains forbidden sequence %q for profile %v", sample, tc.forbidSeq, tc.wantProf)
			}
		})
	}
}

func TestWindowsVirtualTerminalEnableAndLegacyFallback(t *testing.T) {
	t.Parallel()

	nativeConsole := &fakeStream{fd: 400}
	pipe := &fakeStream{fd: 401}
	mintty := &fakeStream{fd: 402}

	prober := terminal.NewProber(
		func(fd int) bool { return fd == 400 },
		func(fd uintptr) bool { return fd == 402 },
		nil,
		nil,
	)

	t.Run("windows10_enables_and_restores_vt", func(t *testing.T) {
		t.Parallel()
		enabled := false
		restored := false
		opts := StreamOptions{
			Prober: prober,
			GOOS:   "windows",
			EnableVT: func(io.Writer) (func() error, error) {
				enabled = true
				return func() error {
					restored = true
					return nil
				}, nil
			},
			DetectNative: func(io.Writer, termenv.Environ) termenv.Profile {
				return termenv.TrueColor
			},
		}

		theme, restore := NewStreamTheme(nativeConsole, false, PolicyInput{
			ConfigMode: settings.ColorAuto,
			Env:        mapEnv(map[string]string{}),
		}, opts)
		if !enabled {
			t.Fatal("expected Windows VT enabling to be called for native console")
		}
		if !theme.Enabled() || theme.Profile() != termenv.TrueColor {
			t.Fatalf("got profile %v, want TrueColor", theme.Profile())
		}
		if restore == nil {
			t.Fatal("expected non-nil restore callback")
		}
		restore()
		if !restored {
			t.Fatal("expected restore callback to restore console mode")
		}
	})

	t.Run("legacy_windows_console_falls_back_colorless", func(t *testing.T) {
		t.Parallel()
		opts := StreamOptions{
			Prober: prober,
			GOOS:   "windows",
			EnableVT: func(io.Writer) (func() error, error) {
				return nil, errors.New("SetConsoleMode: invalid parameter")
			},
		}
		// Even with --color=always, a legacy native console that rejects VT must not receive raw ANSI.
		theme, restore := NewStreamTheme(nativeConsole, false, PolicyInput{
			CLIFlag:    settings.ColorAlways,
			CLIFlagSet: true,
			Env:        mapEnv(map[string]string{}),
		}, opts)
		if restore != nil {
			t.Fatal("expected nil restore when VT enable fails")
		}
		if theme.Enabled() {
			t.Fatalf("legacy Windows console must be colorless, got %v", theme.Profile())
		}
		if got := theme.ErrorText("failed"); strings.Contains(got, "\x1b") {
			t.Fatalf("legacy Windows console leaked ANSI: %q", got)
		}
	})

	t.Run("windows_pipe_and_mintty_skip_console_vt_call", func(t *testing.T) {
		t.Parallel()
		vtCalled := false
		opts := StreamOptions{
			Prober: prober,
			GOOS:   "windows",
			EnableVT: func(io.Writer) (func() error, error) {
				vtCalled = true
				return nil, errors.New("should not be called for non-native stream")
			},
		}

		pipeTheme, _ := NewStreamTheme(pipe, false, PolicyInput{
			CLIFlag:    settings.ColorAlways,
			CLIFlagSet: true,
			Env:        mapEnv(map[string]string{}),
		}, opts)
		if !pipeTheme.Enabled() || pipeTheme.Profile() != termenv.ANSI {
			t.Fatalf("Windows pipe with --color=always should emit ANSI (16-color) for less -R, got %v", pipeTheme.Profile())
		}

		minttyTheme, _ := NewStreamTheme(mintty, false, PolicyInput{
			ConfigMode: settings.ColorAuto,
			Env:        mapEnv(map[string]string{"TERM": "xterm-256color"}),
		}, opts)
		if !minttyTheme.Enabled() || minttyTheme.Profile() != termenv.ANSI256 {
			t.Fatalf("Windows mintty should enable color, got %v", minttyTheme.Profile())
		}

		if vtCalled {
			t.Fatal("EnableVT must not be called for Windows pipe or mintty streams")
		}
	})

	t.Run("guard_console_mode_restores_native_windows_stdout", func(t *testing.T) {
		t.Parallel()
		restored := false
		opts := StreamOptions{
			Prober: prober,
			GOOS:   "windows",
			EnableVT: func(io.Writer) (func() error, error) {
				return func() error {
					restored = true
					return nil
				}, nil
			},
		}
		if r := GuardConsoleMode(pipe, opts); r != nil {
			t.Fatal("GuardConsoleMode should be nil for pipe")
		}
		restore := GuardConsoleMode(nativeConsole, opts)
		if restore == nil {
			t.Fatal("GuardConsoleMode should return restore func for native Windows console")
		}
		restore()
		if !restored {
			t.Fatal("GuardConsoleMode restore func was not invoked")
		}
	})
}

func TestSemanticPalette16ColorsAndAccessibilityEquivalence(t *testing.T) {
	t.Parallel()

	colored := NewThemeWithProfile(&bytes.Buffer{}, termenv.ANSI)
	plain := NewThemeWithProfile(&bytes.Buffer{}, termenv.Ascii)

	type sample struct {
		name      string
		colored   string
		plain     string
		wantPlain string
		wantSGR   string
	}

	samples := []sample{
		{
			name:      "success_en",
			colored:   colored.SuccessText("Host added"),
			plain:     plain.SuccessText("Host added"),
			wantPlain: "✓ Host added",
			wantSGR:   "\x1b[32m",
		},
		{
			name:      "success_zh",
			colored:   colored.SuccessText("已添加主机"),
			plain:     plain.SuccessText("已添加主机"),
			wantPlain: "✓ 已添加主机",
			wantSGR:   "\x1b[32m",
		},
		{
			name:      "warning_en",
			colored:   colored.WarnText("Match exec skipped"),
			plain:     plain.WarnText("Match exec skipped"),
			wantPlain: "! Match exec skipped",
			wantSGR:   "\x1b[33m",
		},
		{
			name:      "error_zh",
			colored:   colored.ErrorText("未知选项"),
			plain:     plain.ErrorText("未知选项"),
			wantPlain: "✗ 未知选项",
			wantSGR:   "\x1b[31m",
		},
		{
			name:      "host_alias_bold",
			colored:   colored.Alias("prod-web-1"),
			plain:     plain.Alias("prod-web-1"),
			wantPlain: "prod-web-1",
			wantSGR:   "\x1b[1m",
		},
		{
			name:      "source_gray",
			colored:   colored.SourceText("~/.ssh/config:42"),
			plain:     plain.SourceText("~/.ssh/config:42"),
			wantPlain: "~/.ssh/config:42",
			wantSGR:   "\x1b[90m",
		},
		{
			name:      "tag_cyan",
			colored:   colored.TagText("prod"),
			plain:     plain.TagText("prod"),
			wantPlain: "prod",
			wantSGR:   "\x1b[36m",
		},
		{
			name:      "diff_add_green",
			colored:   colored.DiffAddLine("+  Port 2222"),
			plain:     plain.DiffAddLine("+  Port 2222"),
			wantPlain: "+  Port 2222",
			wantSGR:   "\x1b[32m",
		},
		{
			name:      "diff_del_red",
			colored:   colored.DiffDelLine("-  Port 22"),
			plain:     plain.DiffDelLine("-  Port 22"),
			wantPlain: "-  Port 22",
			wantSGR:   "\x1b[31m",
		},
		{
			name:      "heading_bold",
			colored:   colored.HeadingText("用法:"),
			plain:     plain.HeadingText("用法:"),
			wantPlain: "用法:",
			wantSGR:   "\x1b[1m",
		},
	}

	for _, s := range samples {
		if strings.Contains(s.plain, "\x1b") {
			t.Errorf("%s: plain output contains ANSI: %q", s.name, s.plain)
		}
		if s.plain != s.wantPlain {
			t.Errorf("%s: plain = %q, want %q", s.name, s.plain, s.wantPlain)
		}
		if !strings.Contains(s.colored, s.wantSGR) {
			t.Errorf("%s: colored = %q, want SGR %q", s.name, s.colored, s.wantSGR)
		}
		// Must only use basic 16-color/bold SGR (no 256-color 38;5;, no truecolor 38;2;, no background 4x/48;).
		if strings.Contains(s.colored, "\x1b[38;") || strings.Contains(s.colored, "\x1b[48;") {
			t.Errorf("%s: default semantic style must use 16 basic colors only, got %q", s.name, s.colored)
		}
		if stripped := StripANSI(s.colored); stripped != s.plain {
			t.Errorf("%s: StripANSI(colored) = %q, want %q", s.name, stripped, s.plain)
		}
	}

	// Direct style usage (as future TUI views will do) must also emit zero ANSI when Ascii.
	for _, st := range []lipgloss.Style{
		plain.Success, plain.Warning, plain.Error, plain.HostAlias,
		plain.Source, plain.Tag, plain.DiffAdd, plain.DiffDel, plain.Heading,
	} {
		if rendered := st.Render("direct-tui-text"); rendered != "direct-tui-text" {
			t.Errorf("plain style emitted unexpected sequence: %q", rendered)
		}
	}
}

func TestEmptyAndMultibyteBilingualRendering(t *testing.T) {
	t.Parallel()

	colored := NewThemeWithProfile(&bytes.Buffer{}, termenv.TrueColor)
	plain := NewThemeWithProfile(&bytes.Buffer{}, termenv.Ascii)

	fns := []struct {
		name string
		cFn  func(string) string
		pFn  func(string) string
	}{
		{"SuccessText", colored.SuccessText, plain.SuccessText},
		{"WarnText", colored.WarnText, plain.WarnText},
		{"ErrorText", colored.ErrorText, plain.ErrorText},
		{"Alias", colored.Alias, plain.Alias},
		{"SourceText", colored.SourceText, plain.SourceText},
		{"TagText", colored.TagText, plain.TagText},
		{"DiffAddLine", colored.DiffAddLine, plain.DiffAddLine},
		{"DiffDelLine", colored.DiffDelLine, plain.DiffDelLine},
		{"HeadingText", colored.HeadingText, plain.HeadingText},
	}

	bilingual := "主机 prod-节点-01 — 路径 ~/.ssh/配置.d/主配置:12 ✓✗!"

	for _, f := range fns {
		if got := f.cFn(""); got != "" {
			t.Errorf("%s colored empty = %q, want empty", f.name, got)
		}
		if got := f.pFn(""); got != "" {
			t.Errorf("%s plain empty = %q, want empty", f.name, got)
		}
		gotC := f.cFn(bilingual)
		gotP := f.pFn(bilingual)
		if strings.Contains(gotP, "\x1b") {
			t.Errorf("%s plain bilingual leaked ANSI: %q", f.name, gotP)
		}
		if StripANSI(gotC) != gotP || !strings.Contains(gotP, bilingual) {
			t.Errorf("%s bilingual mismatch: stripped=%q plain=%q", f.name, StripANSI(gotC), gotP)
		}
	}
}
