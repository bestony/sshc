package settings

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"

	"github.com/BurntSushi/toml"
)

// OutputMode controls default CLI output format ("text" or "json").
type OutputMode string

const (
	OutputText OutputMode = "text"
	OutputJSON OutputMode = "json"
)

// ParseOutputMode validates an output mode string ("text" or "json").
func ParseOutputMode(raw string) (OutputMode, bool) {
	switch OutputMode(raw) {
	case OutputText, OutputJSON:
		return OutputMode(raw), true
	default:
		return "", false
	}
}

// ColorMode controls default ANSI color output policy from CLI flags or config.toml.
type ColorMode string

const (
	ColorAuto   ColorMode = "auto"
	ColorAlways ColorMode = "always"
	ColorNever  ColorMode = "never"
)

// ParseColorMode validates a color policy string ("auto", "always", or "never").
func ParseColorMode(raw string) (ColorMode, bool) {
	switch ColorMode(raw) {
	case ColorAuto, ColorAlways, ColorNever:
		return ColorMode(raw), true
	default:
		return "", false
	}
}

// DeprecatedPolicy controls how sshc reacts when a deprecated CLI option is used.
type DeprecatedPolicy string

const (
	PolicyWarn   DeprecatedPolicy = "warn"
	PolicySilent DeprecatedPolicy = "silent"
	PolicyError  DeprecatedPolicy = "error"
)

// SourceType identifies the configuration precedence layer that produced a setting value.
type SourceType string

const (
	SourceFlag    SourceType = "flag"
	SourceEnv     SourceType = "env"
	SourceFile    SourceType = "file"
	SourceDefault SourceType = "default"
)

// WarningCode classifies non-fatal configuration issues for CLI/GUI presentation.
type WarningCode string

const (
	WarnConfigRead   WarningCode = "config_read_error"
	WarnConfigSyntax WarningCode = "config_syntax_error"
	WarnUnknownKey   WarningCode = "unknown_key"
	WarnInvalidType  WarningCode = "invalid_type"
	WarnInvalidValue WarningCode = "invalid_value"
	WarnInvalidEnv   WarningCode = "invalid_env_value"
)

// Warning records a structured, non-fatal issue encountered while resolving settings.
type Warning struct {
	Code   WarningCode
	Source SourceType // SourceFile or SourceEnv
	Key    string     // Setting key or unrecognized top-level key name
	EnvVar string     // Populated when Source == SourceEnv
	Value  string     // Offending raw value when available
	Path   string     // Config file path when Source == SourceFile
	Line   int        // 1-based line number for TOML syntax errors (0 if unavailable)
	Detail string     // Underlying technical error detail
}

// CLIOverrides captures explicit CLI flag overrides applied on top of env and config.toml layers.
type CLIOverrides struct {
	Color    ColorMode
	ColorSet bool
}

// ResolvedItem records a single active setting's effective value, default, layer source, and issues.
type ResolvedItem struct {
	Key        string
	Value      any
	Default    any
	Source     string
	SourceType SourceType
	Invalid    bool
	Issues     []Warning
}

// Settings holds sshc's own compatibility, deprecation, and file-level color settings.
type Settings struct {
	Output     OutputMode
	Color      ColorMode
	Deprecated DeprecatedPolicy
	Compat     int
}

// Result is the complete read-only layered resolution snapshot returned by Load and Resolve.
type Result struct {
	Settings     Settings
	ConfigPath   string
	ConfigExists bool
	Items        []ResolvedItem
	UnknownKeys  []string
	Warnings     []Warning
}

// Default returns the default sshc settings.
func Default() Settings {
	return Settings{
		Output:     OutputText,
		Color:      ColorAuto,
		Deprecated: PolicyWarn,
		Compat:     0,
	}
}

// ConfigPath resolves $XDG_CONFIG_HOME/sshc/config.toml or ~/.config/sshc/config.toml
// uniformly across Windows, macOS, and Linux (never using os.UserConfigDir).
func ConfigPath(getenv func(string) string, userHomeDir func() (string, error)) (string, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	if userHomeDir == nil {
		userHomeDir = os.UserHomeDir
	}
	if xdg := getenv("XDG_CONFIG_HOME"); xdg != "" {
		return filepath.Join(xdg, "sshc", "config.toml"), nil
	}
	home, err := userHomeDir()
	if err != nil || home == "" {
		if err != nil {
			return "", fmt.Errorf("unable to resolve config path: %w", err)
		}
		return "", errors.New("unable to resolve config path: empty home directory")
	}
	return filepath.Join(home, ".config", "sshc", "config.toml"), nil
}

// Load reads settings strictly in read-only mode without CLI flag overrides.
func Load(getenv func(string) string, userHomeDir func() (string, error)) Result {
	return Resolve(getenv, userHomeDir, CLIOverrides{})
}

// Resolve computes effective settings strictly in read-only mode, explicitly recording the
// winning provenance layer (CLI flag > env var > config.toml > default) and collecting
// non-fatal warnings without creating or modifying any directories or files.
func Resolve(getenv func(string) string, userHomeDir func() (string, error), cli CLIOverrides) Result {
	if getenv == nil {
		getenv = os.Getenv
	}
	if userHomeDir == nil {
		userHomeDir = os.UserHomeDir
	}

	defaults := Default()
	res := Result{
		Settings:    defaults,
		UnknownKeys: []string{},
		Warnings:    []Warning{},
	}

	colorItem := ResolvedItem{
		Key:        "color",
		Value:      defaults.Color,
		Default:    defaults.Color,
		Source:     "default",
		SourceType: SourceDefault,
	}
	deprecatedItem := ResolvedItem{
		Key:        "deprecated",
		Value:      defaults.Deprecated,
		Default:    defaults.Deprecated,
		Source:     "default",
		SourceType: SourceDefault,
	}
	compatItem := ResolvedItem{
		Key:        "compat",
		Value:      defaults.Compat,
		Default:    defaults.Compat,
		Source:     "default",
		SourceType: SourceDefault,
	}

	// Layer 1: config.toml (strictly read-only).
	if path, err := ConfigPath(getenv, userHomeDir); err == nil && path != "" {
		displayPath := path
		if abs, absErr := filepath.Abs(path); absErr == nil {
			displayPath = abs
		}
		res.ConfigPath = displayPath
		loadFileLayer(path, displayPath, &res, &colorItem, &deprecatedItem, &compatItem)
	}

	// Layer 2 & 3 (color): align exactly with internal/ui/theme.go precedence.
	switch {
	case cli.ColorSet && (cli.Color == ColorAlways || cli.Color == ColorNever):
		colorItem.Value = cli.Color
		colorItem.Source = "--color"
		colorItem.SourceType = SourceFlag
	case getenv("NO_COLOR") != "":
		colorItem.Value = ColorNever
		colorItem.Source = "NO_COLOR"
		colorItem.SourceType = SourceEnv
	case isForceColorEnv(getenv("CLICOLOR_FORCE")):
		colorItem.Value = ColorAlways
		colorItem.Source = "CLICOLOR_FORCE"
		colorItem.SourceType = SourceEnv
	case isForceColorEnv(getenv("FORCE_COLOR")):
		colorItem.Value = ColorAlways
		colorItem.Source = "FORCE_COLOR"
		colorItem.SourceType = SourceEnv
	case cli.ColorSet && cli.Color == ColorAuto:
		colorItem.Value = ColorAuto
		colorItem.Source = "--color"
		colorItem.SourceType = SourceFlag
	}

	// Layer 2 (deprecated): SSHC_DEPRECATED overrides config.toml when valid;
	// invalid values emit a warning and fall back to the lower valid layer.
	if raw := getenv("SSHC_DEPRECATED"); raw != "" {
		if policy, ok := parseDeprecatedPolicy(raw); ok {
			res.Settings.Deprecated = policy
			deprecatedItem.Value = policy
			deprecatedItem.Source = "SSHC_DEPRECATED"
			deprecatedItem.SourceType = SourceEnv
		} else {
			w := Warning{
				Code:   WarnInvalidEnv,
				Source: SourceEnv,
				Key:    "deprecated",
				EnvVar: "SSHC_DEPRECATED",
				Value:  raw,
			}
			deprecatedItem.Invalid = true
			deprecatedItem.Issues = append(deprecatedItem.Issues, w)
			res.Warnings = append(res.Warnings, w)
		}
	}

	// Layer 2 (compat): SSHC_COMPAT overrides config.toml when valid;
	// invalid values emit a warning and fall back to the lower valid layer.
	if raw := getenv("SSHC_COMPAT"); raw != "" {
		if compat, ok := parseCompatEnv(raw); ok {
			res.Settings.Compat = compat
			compatItem.Value = compat
			compatItem.Source = "SSHC_COMPAT"
			compatItem.SourceType = SourceEnv
		} else {
			w := Warning{
				Code:   WarnInvalidEnv,
				Source: SourceEnv,
				Key:    "compat",
				EnvVar: "SSHC_COMPAT",
				Value:  raw,
			}
			compatItem.Invalid = true
			compatItem.Issues = append(compatItem.Issues, w)
			res.Warnings = append(res.Warnings, w)
		}
	}

	res.Items = []ResolvedItem{colorItem, deprecatedItem, compatItem}
	return res
}

func loadFileLayer(
	path, displayPath string,
	res *Result,
	colorItem, deprecatedItem, compatItem *ResolvedItem,
) {
	if _, lerr := os.Lstat(path); lerr != nil {
		if errors.Is(lerr, os.ErrNotExist) {
			return
		}
		res.Warnings = append(res.Warnings, Warning{
			Code:   WarnConfigRead,
			Source: SourceFile,
			Path:   displayPath,
			Detail: lerr.Error(),
		})
		return
	}

	res.ConfigExists = true
	data, err := os.ReadFile(path)
	if err != nil {
		res.Warnings = append(res.Warnings, Warning{
			Code:   WarnConfigRead,
			Source: SourceFile,
			Path:   displayPath,
			Detail: err.Error(),
		})
		return
	}

	// Strip optional leading UTF-8 BOM in memory without modifying disk bytes.
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})

	var raw map[string]any
	if _, err := toml.Decode(string(data), &raw); err != nil {
		line := 0
		var pe toml.ParseError
		if errors.As(err, &pe) {
			line = pe.Position.Line
			if line == 0 {
				line = pe.Line
			}
		}
		res.Warnings = append(res.Warnings, Warning{
			Code:   WarnConfigSyntax,
			Source: SourceFile,
			Path:   displayPath,
			Line:   line,
			Detail: err.Error(),
		})
		return
	}

	if v, ok := raw["color"]; ok {
		s, ok := v.(string)
		if !ok {
			w := Warning{
				Code:   WarnInvalidType,
				Source: SourceFile,
				Key:    "color",
				Path:   displayPath,
			}
			colorItem.Invalid = true
			colorItem.Issues = append(colorItem.Issues, w)
			res.Warnings = append(res.Warnings, w)
		} else if mode, ok := ParseColorMode(s); !ok {
			w := Warning{
				Code:   WarnInvalidValue,
				Source: SourceFile,
				Key:    "color",
				Value:  s,
				Path:   displayPath,
			}
			colorItem.Invalid = true
			colorItem.Issues = append(colorItem.Issues, w)
			res.Warnings = append(res.Warnings, w)
		} else {
			res.Settings.Color = mode
			colorItem.Value = mode
			colorItem.Source = "config.toml"
			colorItem.SourceType = SourceFile
		}
	}

	if v, ok := raw["deprecated"]; ok {
		s, ok := v.(string)
		if !ok {
			w := Warning{
				Code:   WarnInvalidType,
				Source: SourceFile,
				Key:    "deprecated",
				Path:   displayPath,
			}
			deprecatedItem.Invalid = true
			deprecatedItem.Issues = append(deprecatedItem.Issues, w)
			res.Warnings = append(res.Warnings, w)
		} else if policy, ok := parseDeprecatedPolicy(s); !ok {
			w := Warning{
				Code:   WarnInvalidValue,
				Source: SourceFile,
				Key:    "deprecated",
				Value:  s,
				Path:   displayPath,
			}
			deprecatedItem.Invalid = true
			deprecatedItem.Issues = append(deprecatedItem.Issues, w)
			res.Warnings = append(res.Warnings, w)
		} else {
			res.Settings.Deprecated = policy
			deprecatedItem.Value = policy
			deprecatedItem.Source = "config.toml"
			deprecatedItem.SourceType = SourceFile
		}
	}

	if v, ok := raw["compat"]; ok {
		n, ok := v.(int64)
		if !ok {
			w := Warning{
				Code:   WarnInvalidType,
				Source: SourceFile,
				Key:    "compat",
				Path:   displayPath,
			}
			compatItem.Invalid = true
			compatItem.Issues = append(compatItem.Issues, w)
			res.Warnings = append(res.Warnings, w)
		} else if n != 0 && n != 1 {
			w := Warning{
				Code:   WarnInvalidValue,
				Source: SourceFile,
				Key:    "compat",
				Value:  strconv.FormatInt(n, 10),
				Path:   displayPath,
			}
			compatItem.Invalid = true
			compatItem.Issues = append(compatItem.Issues, w)
			res.Warnings = append(res.Warnings, w)
		} else {
			res.Settings.Compat = int(n)
			compatItem.Value = int(n)
			compatItem.Source = "config.toml"
			compatItem.SourceType = SourceFile
		}
	}

	var unknown []string
	for k := range raw {
		switch k {
		case "color", "deprecated", "compat":
		default:
			unknown = append(unknown, k)
		}
	}
	if len(unknown) > 0 {
		slices.Sort(unknown)
		res.UnknownKeys = unknown
		for _, k := range unknown {
			res.Warnings = append(res.Warnings, Warning{
				Code:   WarnUnknownKey,
				Source: SourceFile,
				Key:    k,
				Path:   displayPath,
			})
		}
	}
}

func isForceColorEnv(val string) bool {
	return val != "" && val != "0"
}

func parseDeprecatedPolicy(raw string) (DeprecatedPolicy, bool) {
	switch DeprecatedPolicy(raw) {
	case PolicyWarn, PolicySilent, PolicyError:
		return DeprecatedPolicy(raw), true
	default:
		return "", false
	}
}

func parseCompatEnv(raw string) (int, bool) {
	switch raw {
	case "0":
		return 0, true
	case "1":
		return 1, true
	default:
		return 0, false
	}
}
