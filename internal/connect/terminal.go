package connect

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/bestony/sshc/internal/askpass"
	"github.com/bestony/sshc/internal/hosts"
	sc "github.com/bestony/sshc/internal/sshconfig"
)

// TerminalKind identifies a canonical supported terminal emulator.
type TerminalKind string

const (
	TerminalAppleTerminal TerminalKind = "terminal"
	TerminalITerm2        TerminalKind = "iterm2"
	TerminalWindowsTerm   TerminalKind = "windows-terminal"
	TerminalGnomeTerminal TerminalKind = "gnome-terminal"
	TerminalWezTerm       TerminalKind = "wezterm"
	TerminalKitty         TerminalKind = "kitty"
)

// SupportedTerminalNames returns the canonical names of all supported
// --terminal targets in deterministic lexicographical order.
func SupportedTerminalNames() []string {
	return []string{
		string(TerminalGnomeTerminal),
		string(TerminalITerm2),
		string(TerminalKitty),
		string(TerminalAppleTerminal),
		string(TerminalWezTerm),
		string(TerminalWindowsTerm),
	}
}

// InvalidTerminalError describes an unsupported or empty --terminal value.
type InvalidTerminalError struct {
	Value string
}

func (e *InvalidTerminalError) Error() string {
	return fmt.Sprintf("unsupported terminal %q (supported: %s)", e.Value, strings.Join(SupportedTerminalNames(), ", "))
}

// TerminalNotFoundError describes a missing requested terminal, cross-platform
// incompatibility, or missing system default terminal.
type TerminalNotFoundError struct {
	Requested   TerminalKind // empty when resolving system default (--new-window)
	GOOS        string
	SupportedOS []string // non-empty when Requested is unsupported on GOOS
	Missing     string
}

func (e *TerminalNotFoundError) Error() string {
	if len(e.SupportedOS) > 0 {
		return fmt.Sprintf("terminal %q is only supported on %s (current platform: %s)", e.Requested, strings.Join(e.SupportedOS, "/"), e.GOOS)
	}
	if e.Requested != "" {
		if e.Missing != "" {
			return fmt.Sprintf("terminal %q not found (%s)", e.Requested, e.Missing)
		}
		return fmt.Sprintf("terminal %q not found", e.Requested)
	}
	if e.Missing != "" {
		return fmt.Sprintf("system default terminal not found (%s)", e.Missing)
	}
	return "system default terminal not found"
}

// ParseTerminal normalizes a user-provided --terminal name into a canonical
// TerminalKind. Unknown names, empty strings, tmux, and screen fail with
// *Failure{Code: "invalid_value"}.
func ParseTerminal(raw string) (TerminalKind, error) {
	norm := strings.ToLower(strings.TrimSpace(raw))
	switch norm {
	case "terminal", "terminal.app":
		return TerminalAppleTerminal, nil
	case "iterm2", "iterm", "iterm.app", "iterm2.app":
		return TerminalITerm2, nil
	case "windows-terminal", "windows terminal", "wt", "wt.exe":
		return TerminalWindowsTerm, nil
	case "gnome-terminal", "gnome terminal":
		return TerminalGnomeTerminal, nil
	case "wezterm":
		return TerminalWezTerm, nil
	case "kitty":
		return TerminalKitty, nil
	default:
		return "", &Failure{
			Code:   "invalid_value",
			Detail: raw,
			Err:    &InvalidTerminalError{Value: raw},
		}
	}
}

// TerminalOptions injects platform, environment, and filesystem probes for
// terminal planning. Nil fields fall back to standard library defaults.
type TerminalOptions struct {
	GOOS        string
	Getenv      func(string) string
	UserHomeDir func() (string, error)
	LookPath    func(string) (string, error)
	Stat        func(string) (os.FileInfo, error)
	Executable  func() (string, error)
	ConfigPath  string
	Lang        string
	LoadOptions []sc.LoadOption
}

// TerminalPlan describes a validated new-window launch plan.
type TerminalPlan struct {
	Alias     string
	Terminal  string   // canonical terminal name or fallback host (e.g. conhost, x-terminal-emulator)
	Launch    Launch   // external terminal or IPC command to launch
	InnerArgv []string // full inner `sshc connect` argv executed inside the new window
	Detached  bool     // true: Start+Release detached; false: synchronous IPC launcher checking exit code
}

func (o TerminalOptions) targetOS() string {
	if o.GOOS != "" {
		return o.GOOS
	}
	return runtime.GOOS
}

func (o TerminalOptions) env(key string) string {
	if o.Getenv != nil {
		return o.Getenv(key)
	}
	return os.Getenv(key)
}

func (o TerminalOptions) homeDir() string {
	fn := o.UserHomeDir
	if fn == nil {
		fn = os.UserHomeDir
	}
	home, err := fn()
	if err != nil {
		return ""
	}
	return home
}

func (o TerminalOptions) lookPath(file string) (string, error) {
	if o.LookPath != nil {
		return o.LookPath(file)
	}
	return exec.LookPath(file)
}

func (o TerminalOptions) stat(path string) (os.FileInfo, error) {
	if o.Stat != nil {
		return o.Stat(path)
	}
	return os.Stat(path)
}

func (o TerminalOptions) pathExists(path string) bool {
	if path == "" {
		return false
	}
	_, err := o.stat(path)
	return err == nil
}

// BuildInnerConnectArgv builds the inner `sshc connect` argument vector run
// inside the newly opened terminal window. It forwards explicit --config
// (resolved to an absolute path), --lang, and `-- <tail...>`, and never
// forwards --new-window, --terminal, or --json/--output.
func BuildInnerConnectArgv(alias string, tail []string, opts TerminalOptions) []string {
	exe := resolveConnectExecutable(opts.Executable, opts.targetOS())
	argv := []string{exe}
	if cfg := resolveAbsConfigPath(opts.ConfigPath, opts.homeDir(), opts.targetOS()); cfg != "" {
		argv = append(argv, "--config", cfg)
	}
	if opts.Lang != "" {
		argv = append(argv, "--lang", opts.Lang)
	}
	argv = append(argv, "connect", alias)
	if len(tail) > 0 {
		argv = append(argv, "--")
		argv = append(argv, tail...)
	}
	return argv
}

func resolveConnectExecutable(exeFn func() (string, error), targetOS string) string {
	if exeFn != nil && targetOS != runtime.GOOS {
		raw, err := exeFn()
		if err != nil || strings.TrimSpace(raw) == "" {
			return "sshc"
		}
		if (targetOS == "windows" && isWindowsAbsPath(raw)) || (targetOS != "windows" && strings.HasPrefix(raw, "/")) {
			return raw
		}
	}
	exe, err := askpass.ResolveExecutable(exeFn)
	if err != nil || strings.TrimSpace(exe) == "" {
		return "sshc"
	}
	return exe
}

func resolveAbsConfigPath(raw, home, targetOS string) string {
	if raw == "" {
		return ""
	}
	expanded := raw
	if home != "" {
		switch {
		case raw == "~":
			expanded = home
		case strings.HasPrefix(raw, "~/"):
			expanded = joinPathForOS(targetOS, home, raw[2:])
		case strings.HasPrefix(raw, `~\`):
			expanded = joinPathForOS(targetOS, home, raw[2:])
		}
	}
	if targetOS == "windows" && isWindowsAbsPath(expanded) {
		return expanded
	}
	if targetOS != "windows" && strings.HasPrefix(expanded, "/") {
		return expanded
	}
	if abs, err := filepath.Abs(expanded); err == nil {
		return abs
	}
	return filepath.Clean(expanded)
}

func isWindowsAbsPath(p string) bool {
	if strings.HasPrefix(p, `\\`) {
		return true
	}
	if len(p) >= 3 && ((p[0] >= 'a' && p[0] <= 'z') || (p[0] >= 'A' && p[0] <= 'Z')) && p[1] == ':' && (p[2] == '\\' || p[2] == '/') {
		return true
	}
	return false
}

func joinPathForOS(targetOS, base, rel string) string {
	if targetOS == "windows" {
		sep := `\`
		b := strings.TrimRight(base, `\/`)
		r := strings.TrimLeft(strings.ReplaceAll(rel, "/", `\`), `\`)
		if b == "" {
			return r
		}
		if r == "" {
			return b
		}
		return b + sep + r
	}
	return path.Join(strings.ReplaceAll(base, `\`, "/"), strings.ReplaceAll(rel, `\`, "/"))
}

func hasControlChars(s string) bool {
	for _, r := range s {
		if r == 0 || r == '\r' || r == '\n' {
			return true
		}
	}
	return false
}

// PrepareTerminalLaunch validates the optional explicit terminal kind, alias,
// and SSH configuration (strictly read-only, without invoking ssh or Match exec),
// then resolves the external terminal launcher and inner `sshc connect` argv.
// Pass kind == "" to resolve the platform's system default terminal (--new-window).
func PrepareTerminalLaunch(alias string, kind TerminalKind, tail []string, opts TerminalOptions) (TerminalPlan, *sc.ConfigTree, error) {
	var resolvedKind TerminalKind
	if kind != "" {
		parsed, err := ParseTerminal(string(kind))
		if err != nil {
			return TerminalPlan{}, nil, err
		}
		resolvedKind = parsed
	}
	if alias == "" || strings.HasPrefix(alias, "-") || hasControlChars(alias) {
		return TerminalPlan{}, nil, &Failure{Code: "invalid_usage", Detail: alias}
	}

	loadOpts := opts.LoadOptions
	if opts.UserHomeDir != nil {
		if home := opts.homeDir(); home != "" {
			loadOpts = append([]sc.LoadOption{sc.WithHomeDir(home)}, loadOpts...)
		}
	}
	tree, err := LoadChecked(opts.ConfigPath, loadOpts...)
	if err != nil {
		return TerminalPlan{}, nil, err
	}
	if _, err := hosts.Index(tree).Find(alias); err != nil {
		var he *hosts.Error
		if errors.As(err, &he) {
			err = &Failure{Code: he.Code, Detail: he.Detail}
		}
		return TerminalPlan{}, nil, err
	}

	innerArgv := BuildInnerConnectArgv(alias, tail, opts)
	plan, err := resolveTerminalPlan(alias, resolvedKind, innerArgv, opts)
	if err != nil {
		return TerminalPlan{}, nil, err
	}
	return plan, tree, nil
}

func resolveTerminalPlan(alias string, kind TerminalKind, innerArgv []string, opts TerminalOptions) (TerminalPlan, error) {
	goos := opts.targetOS()
	var (
		plan TerminalPlan
		err  error
	)
	if kind != "" {
		plan, err = resolveExplicitTerminal(alias, kind, goos, innerArgv, opts)
	} else {
		plan, err = resolveDefaultTerminal(alias, goos, innerArgv, opts)
	}
	if err != nil {
		return TerminalPlan{}, err
	}
	// If the caller ran `sshc --output text connect --new-window` while SSHC_OUTPUT=json
	// was exported in the environment, pin SSHC_OUTPUT=text in the child terminal's env
	// so the inner `sshc connect` does not reject JSON mode on inherited env.
	if strings.EqualFold(strings.TrimSpace(opts.env("SSHC_OUTPUT")), "json") {
		plan.Launch.Env = append(plan.Launch.Env, "SSHC_OUTPUT=text")
	}
	return plan, nil
}

func terminalNotFoundFailure(err *TerminalNotFoundError) error {
	detail := string(err.Requested)
	if detail == "" {
		detail = err.Missing
	}
	if detail == "" {
		detail = err.GOOS
	}
	return &Failure{
		Code:   "terminal_not_found",
		Detail: detail,
		Err:    err,
	}
}

func resolveExplicitTerminal(alias string, kind TerminalKind, goos string, innerArgv []string, opts TerminalOptions) (TerminalPlan, error) {
	switch kind {
	case TerminalAppleTerminal:
		if goos != "darwin" {
			return TerminalPlan{}, terminalNotFoundFailure(&TerminalNotFoundError{
				Requested:   kind,
				GOOS:        goos,
				SupportedOS: []string{"darwin"},
			})
		}
		return buildAppleTerminalPlan(alias, innerArgv, opts, kind)

	case TerminalITerm2:
		if goos != "darwin" {
			return TerminalPlan{}, terminalNotFoundFailure(&TerminalNotFoundError{
				Requested:   kind,
				GOOS:        goos,
				SupportedOS: []string{"darwin"},
			})
		}
		return buildITerm2Plan(alias, innerArgv, opts)

	case TerminalWindowsTerm:
		if goos != "windows" {
			return TerminalPlan{}, terminalNotFoundFailure(&TerminalNotFoundError{
				Requested:   kind,
				GOOS:        goos,
				SupportedOS: []string{"windows"},
			})
		}
		return buildWindowsTerminalPlan(alias, innerArgv, opts, kind)

	case TerminalGnomeTerminal:
		if goos != "linux" {
			return TerminalPlan{}, terminalNotFoundFailure(&TerminalNotFoundError{
				Requested:   kind,
				GOOS:        goos,
				SupportedOS: []string{"linux"},
			})
		}
		return buildGnomeTerminalPlan(alias, innerArgv, opts)

	case TerminalWezTerm:
		if goos != "darwin" && goos != "linux" && goos != "windows" {
			return TerminalPlan{}, terminalNotFoundFailure(&TerminalNotFoundError{
				Requested:   kind,
				GOOS:        goos,
				SupportedOS: []string{"darwin", "linux", "windows"},
			})
		}
		return buildWezTermPlan(alias, goos, innerArgv, opts)

	case TerminalKitty:
		if goos != "darwin" && goos != "linux" {
			return TerminalPlan{}, terminalNotFoundFailure(&TerminalNotFoundError{
				Requested:   kind,
				GOOS:        goos,
				SupportedOS: []string{"darwin", "linux"},
			})
		}
		return buildKittyPlan(alias, goos, innerArgv, opts)

	default:
		return TerminalPlan{}, &Failure{
			Code:   "invalid_value",
			Detail: string(kind),
			Err:    &InvalidTerminalError{Value: string(kind)},
		}
	}
}

func resolveDefaultTerminal(alias, goos string, innerArgv []string, opts TerminalOptions) (TerminalPlan, error) {
	switch goos {
	case "darwin":
		return buildAppleTerminalPlan(alias, innerArgv, opts, "")

	case "windows":
		if plan, err := buildWindowsTerminalPlan(alias, innerArgv, opts, ""); err == nil {
			return plan, nil
		}
		if conhost, err := lookPathFirst(opts, "conhost.exe", "conhost"); err == nil {
			return TerminalPlan{
				Alias:     alias,
				Terminal:  "conhost",
				Launch:    Launch{Path: conhost, Args: append([]string(nil), innerArgv...)},
				InnerArgv: append([]string(nil), innerArgv...),
				Detached:  true,
			}, nil
		}
		return TerminalPlan{}, terminalNotFoundFailure(&TerminalNotFoundError{
			GOOS:    goos,
			Missing: "wt.exe / conhost.exe",
		})

	case "linux":
		// 1. Non-empty $TERMINAL environment variable.
		if envTerm := strings.TrimSpace(opts.env("TERMINAL")); envTerm != "" {
			if bin, err := opts.lookPath(envTerm); err == nil {
				return buildLinuxEnvTerminalPlan(alias, bin, envTerm, innerArgv), nil
			}
		}
		// 2. Debian/Ubuntu x-terminal-emulator.
		if bin, err := opts.lookPath("x-terminal-emulator"); err == nil {
			return buildArgPrefixPlan(alias, "x-terminal-emulator", bin, []string{"-e"}, innerArgv, true), nil
		}
		// 3. XDG default terminal launcher.
		if bin, err := opts.lookPath("xdg-terminal-exec"); err == nil {
			return buildArgPrefixPlan(alias, "xdg-terminal-exec", bin, []string{"--"}, innerArgv, true), nil
		}
		// 4. Common installed desktop terminals in priority order.
		type linuxCandidate struct {
			name     string
			prefix   []string
			detached bool
		}
		candidates := []linuxCandidate{
			{name: "gnome-terminal", prefix: []string{"--window", "--"}, detached: false},
			{name: "wezterm", prefix: []string{"start", "--"}, detached: true},
			{name: "kitty", prefix: []string{"--"}, detached: true},
			{name: "konsole", prefix: []string{"-e"}, detached: true},
			{name: "xfce4-terminal", prefix: []string{"-x"}, detached: true},
			{name: "alacritty", prefix: []string{"-e"}, detached: true},
			{name: "foot", prefix: []string{"--"}, detached: true},
			{name: "xterm", prefix: []string{"-e"}, detached: true},
		}
		for _, c := range candidates {
			if bin, err := opts.lookPath(c.name); err == nil {
				return buildArgPrefixPlan(alias, c.name, bin, c.prefix, innerArgv, c.detached), nil
			}
		}
		return TerminalPlan{}, terminalNotFoundFailure(&TerminalNotFoundError{
			GOOS:    goos,
			Missing: "$TERMINAL / x-terminal-emulator / xdg-terminal-exec / desktop terminal",
		})

	default:
		return TerminalPlan{}, terminalNotFoundFailure(&TerminalNotFoundError{
			GOOS: goos,
		})
	}
}

func buildLinuxEnvTerminalPlan(alias, bin, rawEnv string, innerArgv []string) TerminalPlan {
	base := baseNameAnyOS(rawEnv)
	if base == "" {
		base = baseNameAnyOS(bin)
	}
	switch strings.ToLower(base) {
	case "gnome-terminal":
		return buildArgPrefixPlan(alias, string(TerminalGnomeTerminal), bin, []string{"--window", "--"}, innerArgv, false)
	case "wezterm":
		return buildArgPrefixPlan(alias, string(TerminalWezTerm), bin, []string{"start", "--"}, innerArgv, true)
	case "kitty":
		return buildArgPrefixPlan(alias, string(TerminalKitty), bin, []string{"--"}, innerArgv, true)
	case "xdg-terminal-exec":
		return buildArgPrefixPlan(alias, "xdg-terminal-exec", bin, []string{"--"}, innerArgv, true)
	case "xfce4-terminal":
		return buildArgPrefixPlan(alias, "xfce4-terminal", bin, []string{"-x"}, innerArgv, true)
	case "foot":
		return buildArgPrefixPlan(alias, "foot", bin, []string{"--"}, innerArgv, true)
	default:
		return buildArgPrefixPlan(alias, base, bin, []string{"-e"}, innerArgv, true)
	}
}

func buildArgPrefixPlan(alias, name, bin string, prefix, innerArgv []string, detached bool) TerminalPlan {
	args := make([]string, 0, len(prefix)+len(innerArgv))
	args = append(args, prefix...)
	args = append(args, innerArgv...)
	return TerminalPlan{
		Alias:     alias,
		Terminal:  name,
		Launch:    Launch{Path: bin, Args: args},
		InnerArgv: append([]string(nil), innerArgv...),
		Detached:  detached,
	}
}

func buildAppleTerminalPlan(alias string, innerArgv []string, opts TerminalOptions, requested TerminalKind) (TerminalPlan, error) {
	osascript, err := opts.lookPath("osascript")
	if err != nil {
		return TerminalPlan{}, terminalNotFoundFailure(&TerminalNotFoundError{
			Requested: requested,
			GOOS:      "darwin",
			Missing:   "osascript",
		})
	}
	appPaths := []string{
		"/System/Applications/Utilities/Terminal.app",
		"/Applications/Utilities/Terminal.app",
	}
	foundApp := false
	for _, p := range appPaths {
		if opts.pathExists(p) {
			foundApp = true
			break
		}
	}
	if !foundApp {
		return TerminalPlan{}, terminalNotFoundFailure(&TerminalNotFoundError{
			Requested: requested,
			GOOS:      "darwin",
			Missing:   "Terminal.app",
		})
	}
	posixCmd := FormatPOSIXCommand(innerArgv)
	return TerminalPlan{
		Alias:    alias,
		Terminal: string(TerminalAppleTerminal),
		Launch: Launch{
			Path: osascript,
			Args: []string{
				"-e", "on run argv",
				"-e", `tell application "Terminal"`,
				"-e", "do script (item 1 of argv)",
				"-e", "activate",
				"-e", "end tell",
				"-e", "end run",
				"--",
				posixCmd,
			},
		},
		InnerArgv: append([]string(nil), innerArgv...),
		Detached:  false,
	}, nil
}

func buildITerm2Plan(alias string, innerArgv []string, opts TerminalOptions) (TerminalPlan, error) {
	osascript, err := opts.lookPath("osascript")
	if err != nil {
		return TerminalPlan{}, terminalNotFoundFailure(&TerminalNotFoundError{
			Requested: TerminalITerm2,
			GOOS:      "darwin",
			Missing:   "osascript",
		})
	}
	home := opts.homeDir()
	candidates := []string{"/Applications/iTerm.app"}
	if home != "" {
		candidates = append(candidates, joinPathForOS("darwin", home, "Applications/iTerm.app"))
	}
	candidates = append(candidates, "/Applications/iTerm2.app")
	if home != "" {
		candidates = append(candidates, joinPathForOS("darwin", home, "Applications/iTerm2.app"))
	}
	var appPath string
	for _, p := range candidates {
		if opts.pathExists(p) {
			appPath = p
			break
		}
	}
	if appPath == "" {
		return TerminalPlan{}, terminalNotFoundFailure(&TerminalNotFoundError{
			Requested: TerminalITerm2,
			GOOS:      "darwin",
			Missing:   "iTerm.app",
		})
	}
	posixCmd := FormatPOSIXCommand(innerArgv)
	return TerminalPlan{
		Alias:    alias,
		Terminal: string(TerminalITerm2),
		Launch: Launch{
			Path: osascript,
			Args: []string{
				"-e", "on run argv",
				"-e", `tell application id "com.googlecode.iterm2"`,
				"-e", "activate",
				"-e", "set newWindow to (create window with default profile)",
				"-e", "tell current session of newWindow to write text (item 1 of argv)",
				"-e", "end tell",
				"-e", "end run",
				"--",
				posixCmd,
			},
		},
		InnerArgv: append([]string(nil), innerArgv...),
		Detached:  false,
	}, nil
}

func buildWindowsTerminalPlan(alias string, innerArgv []string, opts TerminalOptions, requested TerminalKind) (TerminalPlan, error) {
	wtPath, err := lookPathFirst(opts, "wt.exe", "wt")
	if err != nil {
		return TerminalPlan{}, terminalNotFoundFailure(&TerminalNotFoundError{
			Requested: requested,
			GOOS:      "windows",
			Missing:   "wt.exe",
		})
	}
	escaped := EscapeWindowsTerminalArgs(innerArgv)
	args := make([]string, 0, 3+len(escaped))
	args = append(args, "-w", "new", "--")
	args = append(args, escaped...)
	return TerminalPlan{
		Alias:     alias,
		Terminal:  string(TerminalWindowsTerm),
		Launch:    Launch{Path: wtPath, Args: args},
		InnerArgv: append([]string(nil), innerArgv...),
		Detached:  false,
	}, nil
}

func buildGnomeTerminalPlan(alias string, innerArgv []string, opts TerminalOptions) (TerminalPlan, error) {
	bin, err := opts.lookPath("gnome-terminal")
	if err != nil {
		return TerminalPlan{}, terminalNotFoundFailure(&TerminalNotFoundError{
			Requested: TerminalGnomeTerminal,
			GOOS:      "linux",
			Missing:   "gnome-terminal",
		})
	}
	return buildArgPrefixPlan(alias, string(TerminalGnomeTerminal), bin, []string{"--window", "--"}, innerArgv, false), nil
}

func buildWezTermPlan(alias, goos string, innerArgv []string, opts TerminalOptions) (TerminalPlan, error) {
	var names []string
	if goos == "windows" {
		names = []string{"wezterm.exe", "wezterm"}
	} else {
		names = []string{"wezterm"}
	}
	bin, err := lookPathFirst(opts, names...)
	if err != nil && goos == "darwin" {
		home := opts.homeDir()
		bundleCandidates := []string{"/Applications/WezTerm.app/Contents/MacOS/wezterm"}
		if home != "" {
			bundleCandidates = append(bundleCandidates, joinPathForOS("darwin", home, "Applications/WezTerm.app/Contents/MacOS/wezterm"))
		}
		for _, p := range bundleCandidates {
			if opts.pathExists(p) {
				bin = p
				err = nil
				break
			}
		}
	}
	if err != nil {
		return TerminalPlan{}, terminalNotFoundFailure(&TerminalNotFoundError{
			Requested: TerminalWezTerm,
			GOOS:      goos,
			Missing:   "wezterm",
		})
	}
	return buildArgPrefixPlan(alias, string(TerminalWezTerm), bin, []string{"start", "--"}, innerArgv, true), nil
}

func buildKittyPlan(alias, goos string, innerArgv []string, opts TerminalOptions) (TerminalPlan, error) {
	bin, err := opts.lookPath("kitty")
	if err != nil && goos == "darwin" {
		home := opts.homeDir()
		bundleCandidates := []string{"/Applications/kitty.app/Contents/MacOS/kitty"}
		if home != "" {
			bundleCandidates = append(bundleCandidates, joinPathForOS("darwin", home, "Applications/kitty.app/Contents/MacOS/kitty"))
		}
		for _, p := range bundleCandidates {
			if opts.pathExists(p) {
				bin = p
				err = nil
				break
			}
		}
	}
	if err != nil {
		return TerminalPlan{}, terminalNotFoundFailure(&TerminalNotFoundError{
			Requested: TerminalKitty,
			GOOS:      goos,
			Missing:   "kitty",
		})
	}
	return buildArgPrefixPlan(alias, string(TerminalKitty), bin, []string{"--"}, innerArgv, true), nil
}

func lookPathFirst(opts TerminalOptions, names ...string) (string, error) {
	var lastErr error
	for _, n := range names {
		p, err := opts.lookPath(n)
		if err == nil && p != "" {
			return p, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = exec.ErrNotFound
	}
	return "", lastErr
}

func baseNameAnyOS(p string) string {
	p = strings.TrimRight(p, `/\`)
	if idx := strings.LastIndexAny(p, `/\`); idx >= 0 {
		return p[idx+1:]
	}
	return p
}

// QuotePOSIXSingle quotes a single argument using strict POSIX single-quoting
// so shell metacharacters ($, `, ;, ", \, spaces, etc.) are completely inert.
func QuotePOSIXSingle(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// FormatPOSIXCommand joins argv into a single POSIX shell command string where
// every argument is safely single-quoted.
func FormatPOSIXCommand(argv []string) string {
	parts := make([]string, len(argv))
	for i, arg := range argv {
		parts[i] = QuotePOSIXSingle(arg)
	}
	return strings.Join(parts, " ")
}

// EscapeWindowsTerminalArgs escapes semicolons in argv as `\;` per Windows
// Terminal command-line delimiter rules so arguments containing `;` are not
// split into multiple wt subcommands.
func EscapeWindowsTerminalArgs(argv []string) []string {
	out := make([]string, len(argv))
	for i, arg := range argv {
		out[i] = strings.ReplaceAll(arg, ";", `\;`)
	}
	return out
}

// LaunchTerminal executes a prepared TerminalPlan.
// IPC launchers (Detached == false) run synchronously with Stdin=nil and report
// non-zero exit status as *Failure{Code: "launch_failed"}.
// Detached launchers (Detached == true) start in an independent session/process
// group with nil stdio streams and release the child handle immediately.
func LaunchTerminal(plan TerminalPlan) error {
	if strings.TrimSpace(plan.Launch.Path) == "" {
		return &Failure{Code: "launch_failed", Detail: "empty terminal executable"}
	}
	cmd := exec.Command(plan.Launch.Path, plan.Launch.Args...)
	if len(plan.Launch.Env) > 0 {
		cmd.Env = mergeEnv(os.Environ(), plan.Launch.Env)
	}
	if plan.Detached {
		configureDetachedTerminalCmd(cmd)
		cmd.Stdin = nil
		cmd.Stdout = nil
		cmd.Stderr = nil
		if err := cmd.Start(); err != nil {
			return &Failure{Code: "launch_failed", Detail: err.Error(), Err: err}
		}
		if cmd.Process != nil {
			_ = cmd.Process.Release()
		}
		return nil
	}

	cmd.Stdin = nil
	var stdoutBuf, stderrBuf bytes.Buffer
	cmd.Stdout = &stdoutBuf
	cmd.Stderr = &stderrBuf
	if err := cmd.Run(); err != nil {
		detail := strings.TrimSpace(stderrBuf.String())
		if detail == "" {
			detail = strings.TrimSpace(stdoutBuf.String())
		}
		if detail == "" {
			detail = err.Error()
		}
		return &Failure{Code: "launch_failed", Detail: detail, Err: err}
	}
	return nil
}
