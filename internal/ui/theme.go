package ui

import (
	"io"
	"os"
	"regexp"
	"runtime"
	"strings"

	"github.com/bestony/sshc/internal/settings"
	"github.com/bestony/sshc/internal/terminal"
	"github.com/charmbracelet/lipgloss"
	"github.com/muesli/termenv"
)

// Symbols paired with status colors so all output remains complete without color.
const (
	SymbolSuccess = "✓"
	SymbolWarning = "!"
	SymbolError   = "✗"
)

var ansiCSI = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]`)

// StripANSI removes ANSI CSI escape sequences from s.
func StripANSI(s string) string {
	return ansiCSI.ReplaceAllString(s, "")
}

// PolicyInput holds all inputs affecting whether a stream emits ANSI colors.
// Precedence (highest to lowest):
//  1. JSON output stream (always colorless)
//  2. Explicit CLI --color=always|never (--color=auto overrides config.toml and falls through)
//  3. Non-empty NO_COLOR (disables color)
//  4. Non-empty, non-"0" CLICOLOR_FORCE or FORCE_COLOR (enables color)
//  5. config.toml color setting
//  6. Auto-detection (TERM=dumb disables; otherwise per-stream terminal check including mintty/Cygwin)
type PolicyInput struct {
	JSONMode   bool
	CLIFlag    settings.ColorMode
	CLIFlagSet bool
	ConfigMode settings.ColorMode
	Env        func(string) string
}

// StreamOptions injects platform/terminal dependencies for deterministic cross-platform testing.
type StreamOptions struct {
	Prober       terminal.Prober
	GOOS         string
	EnableVT     func(io.Writer) (func() error, error)
	DetectNative func(io.Writer, termenv.Environ) termenv.Profile
}

// Theme provides per-stream isolated lipgloss styling shared by CLI output and future TUI views.
// Default styles use only basic 16-color ANSI indices and bold so they adapt to both light and dark
// user terminal themes.
type Theme struct {
	renderer *lipgloss.Renderer
	profile  termenv.Profile

	Success   lipgloss.Style
	Warning   lipgloss.Style
	Error     lipgloss.Style
	HostAlias lipgloss.Style
	Source    lipgloss.Style
	Tag       lipgloss.Style
	DiffAdd   lipgloss.Style
	DiffDel   lipgloss.Style
	Heading   lipgloss.Style
}

type funcEnviron struct {
	getenv func(string) string
}

func (e funcEnviron) Environ() []string { return nil }

func (e funcEnviron) Getenv(key string) string {
	if e.getenv != nil {
		return e.getenv(key)
	}
	return os.Getenv(key)
}

type colorDecision int

const (
	decisionAuto colorDecision = iota
	decisionAlways
	decisionNever
)

func isForceEnv(val string) bool {
	return val != "" && val != "0"
}

func resolveDecision(in PolicyInput, getenv func(string) string) colorDecision {
	if in.CLIFlagSet {
		switch in.CLIFlag {
		case settings.ColorNever:
			return decisionNever
		case settings.ColorAlways:
			return decisionAlways
		}
	}

	if getenv("NO_COLOR") != "" {
		return decisionNever
	}

	if isForceEnv(getenv("CLICOLOR_FORCE")) || isForceEnv(getenv("FORCE_COLOR")) {
		return decisionAlways
	}

	if !in.CLIFlagSet {
		switch in.ConfigMode {
		case settings.ColorNever:
			return decisionNever
		case settings.ColorAlways:
			return decisionAlways
		}
	}

	return decisionAuto
}

func defaultEnableVT(w io.Writer) (func() error, error) {
	out := termenv.NewOutput(w, termenv.WithProfile(termenv.Ascii))
	return termenv.EnableVirtualTerminalProcessing(out)
}

func defaultDetectNative(w io.Writer, env termenv.Environ) termenv.Profile {
	out := termenv.NewOutput(w, termenv.WithTTY(true), termenv.WithEnvironment(env))
	return out.ColorProfile()
}

// detectEnvTermProfile classifies terminal capability from standard COLORTERM/TERM env vars,
// matching termenv's capability hierarchy (TrueColor -> ANSI256 -> ANSI -> Ascii).
func detectEnvTermProfile(getenv func(string) string) (termenv.Profile, bool) {
	if getenv("GOOGLE_CLOUD_SHELL") == "true" {
		return termenv.TrueColor, true
	}

	termVal := getenv("TERM")
	colorTerm := getenv("COLORTERM")

	if strings.EqualFold(termVal, "dumb") {
		return termenv.Ascii, true
	}

	switch strings.ToLower(colorTerm) {
	case "24bit", "truecolor":
		if strings.HasPrefix(termVal, "screen") && getenv("TERM_PROGRAM") != "tmux" {
			return termenv.ANSI256, true
		}
		return termenv.TrueColor, true
	case "yes", "true":
		return termenv.ANSI256, true
	}

	if termVal == "" {
		return termenv.Ascii, false
	}

	switch termVal {
	case "alacritty", "contour", "rio", "wezterm", "xterm-ghostty", "xterm-kitty":
		return termenv.TrueColor, true
	case "linux", "xterm", "screen", "tmux":
		return termenv.ANSI, true
	}

	if strings.Contains(termVal, "256color") {
		return termenv.ANSI256, true
	}
	if strings.Contains(termVal, "color") || strings.Contains(termVal, "ansi") {
		return termenv.ANSI, true
	}

	return termenv.Ascii, true
}

// ResolveProfile computes the effective termenv.Profile for a single output stream and, when
// needed on Windows 10+ native consoles, enables ANSI virtual terminal processing and returns a
// restore callback to defer on exit.
func ResolveProfile(w io.Writer, isJSONStream bool, in PolicyInput, opts StreamOptions) (termenv.Profile, func()) {
	if isJSONStream {
		return termenv.Ascii, nil
	}

	getenv := in.Env
	if getenv == nil {
		getenv = os.Getenv
	}

	goos := opts.GOOS
	if goos == "" {
		goos = runtime.GOOS
	}

	enableVT := opts.EnableVT
	if enableVT == nil {
		enableVT = defaultEnableVT
	}

	detectNative := opts.DetectNative
	if detectNative == nil {
		detectNative = defaultDetectNative
	}

	decision := resolveDecision(in, getenv)
	if decision == decisionNever {
		return termenv.Ascii, nil
	}

	if decision == decisionAuto {
		if strings.EqualFold(getenv("TERM"), "dumb") {
			return termenv.Ascii, nil
		}
		if !opts.Prober.IsColorTerminal(w) {
			return termenv.Ascii, nil
		}
	}

	isNativeTTY := opts.Prober.IsTerminal(w)
	var restore func()
	if goos == "windows" && isNativeTTY {
		restoreErr, err := enableVT(w)
		if err != nil {
			// Legacy Windows console without ENABLE_VIRTUAL_TERMINAL_PROCESSING support:
			// degrade to colorless output so raw escape sequences are never printed.
			return termenv.Ascii, nil
		}
		if restoreErr != nil {
			restore = func() { _ = restoreErr() }
		}
	}

	envAdapter := funcEnviron{getenv: getenv}
	profile, explicit := detectEnvTermProfile(getenv)
	if !explicit {
		switch {
		case goos == "windows" && isNativeTTY:
			profile = detectNative(w, envAdapter)
		case goos == "windows" && opts.Prober.IsCygwinTerminal(w):
			profile = termenv.ANSI
		default:
			profile = termenv.Ascii
		}
	}

	if decision == decisionAlways && profile == termenv.Ascii {
		profile = termenv.ANSI
	}

	if profile == termenv.Ascii {
		if restore != nil {
			restore()
		}
		return termenv.Ascii, nil
	}

	return profile, restore
}

// GuardConsoleMode captures and restores a native Windows console's original mode on exit
// when styled output may be rendered to another stream (e.g. forced-color stderr while stdout
// is a Windows console), preventing lipgloss's one-time Windows VT initialization from leaving
// stdout's console mode altered after exit.
func GuardConsoleMode(w io.Writer, opts StreamOptions) func() {
	goos := opts.GOOS
	if goos == "" {
		goos = runtime.GOOS
	}
	if goos != "windows" || !opts.Prober.IsTerminal(w) {
		return nil
	}
	enableVT := opts.EnableVT
	if enableVT == nil {
		enableVT = defaultEnableVT
	}
	restoreErr, err := enableVT(w)
	if err != nil || restoreErr == nil {
		return nil
	}
	return func() { _ = restoreErr() }
}

// NewStreamTheme creates an isolated per-stream Theme and optional console restore callback.
// It never mutates lipgloss's global default renderer.
func NewStreamTheme(w io.Writer, isJSONStream bool, in PolicyInput, opts StreamOptions) (*Theme, func()) {
	profile, restore := ResolveProfile(w, isJSONStream, in, opts)
	return NewThemeWithProfile(w, profile), restore
}

// NewThemeWithProfile builds an isolated Theme fixed to the given termenv.Profile.
func NewThemeWithProfile(w io.Writer, profile termenv.Profile) *Theme {
	if w == nil {
		w = io.Discard
	}
	r := lipgloss.NewRenderer(w, termenv.WithProfile(profile), termenv.WithUnsafe())
	r.SetColorProfile(profile)

	t := &Theme{
		renderer: r,
		profile:  profile,
	}

	if profile == termenv.Ascii {
		plain := r.NewStyle()
		t.Success = plain
		t.Warning = plain
		t.Error = plain
		t.HostAlias = plain
		t.Source = plain
		t.Tag = plain
		t.DiffAdd = plain
		t.DiffDel = plain
		t.Heading = plain
		return t
	}

	// Default semantic palette: basic 16 ANSI colors only, adapting to light/dark themes.
	t.Success = r.NewStyle().Foreground(lipgloss.ANSIColor(2)) // Green
	t.Warning = r.NewStyle().Foreground(lipgloss.ANSIColor(3)) // Yellow
	t.Error = r.NewStyle().Foreground(lipgloss.ANSIColor(1))   // Red
	t.HostAlias = r.NewStyle().Bold(true)
	t.Source = r.NewStyle().Foreground(lipgloss.ANSIColor(8))  // Gray (Bright Black)
	t.Tag = r.NewStyle().Foreground(lipgloss.ANSIColor(6))     // Cyan
	t.DiffAdd = r.NewStyle().Foreground(lipgloss.ANSIColor(2)) // Green
	t.DiffDel = r.NewStyle().Foreground(lipgloss.ANSIColor(1)) // Red
	t.Heading = r.NewStyle().Bold(true)

	return t
}

// Profile returns the effective color profile for this stream.
func (t *Theme) Profile() termenv.Profile { return t.profile }

// Enabled reports whether ANSI styling is enabled on this stream.
func (t *Theme) Enabled() bool { return t.profile != termenv.Ascii }

// Renderer returns the isolated lipgloss renderer bound to this stream for CLI/TUI sharing.
func (t *Theme) Renderer() *lipgloss.Renderer { return t.renderer }

// Render applies style to s when styling is enabled and s is non-empty.
func (t *Theme) Render(style lipgloss.Style, s string) string {
	if s == "" || !t.Enabled() {
		return s
	}
	return style.Render(s)
}

// SuccessText formats a success message with the non-color ✓ symbol prefix.
func (t *Theme) SuccessText(msg string) string {
	if msg == "" {
		return ""
	}
	return t.Render(t.Success, SymbolSuccess+" "+msg)
}

// WarnText formats a warning message with the non-color ! symbol prefix.
func (t *Theme) WarnText(msg string) string {
	if msg == "" {
		return ""
	}
	return t.Render(t.Warning, SymbolWarning+" "+msg)
}

// ErrorText formats an error message with the non-color ✗ symbol prefix.
func (t *Theme) ErrorText(msg string) string {
	if msg == "" {
		return ""
	}
	return t.Render(t.Error, SymbolError+" "+msg)
}

// Alias styles a host alias in bold.
func (t *Theme) Alias(alias string) string { return t.Render(t.HostAlias, alias) }

// Source styles a source file path and line number in gray.
func (t *Theme) SourceText(src string) string { return t.Render(t.Source, src) }

// TagText styles a host tag in cyan.
func (t *Theme) TagText(tag string) string { return t.Render(t.Tag, tag) }

// DiffAddLine styles an added unified diff line (carrying its leading '+') in green.
func (t *Theme) DiffAddLine(line string) string { return t.Render(t.DiffAdd, line) }

// DiffDelLine styles a removed unified diff line (carrying its leading '-') in red.
func (t *Theme) DiffDelLine(line string) string { return t.Render(t.DiffDel, line) }

// HeadingText styles a section heading in bold.
func (t *Theme) HeadingText(heading string) string { return t.Render(t.Heading, heading) }
