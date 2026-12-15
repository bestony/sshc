package settings

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	"github.com/BurntSushi/toml"
)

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

// Settings holds sshc's own compatibility and deprecation settings loaded from
// ~/.config/sshc/config.toml (or $XDG_CONFIG_HOME/sshc/config.toml) and env vars.
type Settings struct {
	Color      ColorMode
	Deprecated DeprecatedPolicy
	Compat     int
}

// Default returns the default sshc settings.
func Default() Settings {
	return Settings{
		Color:      ColorAuto,
		Deprecated: PolicyWarn,
		Compat:     0,
	}
}

// InvalidConfigError indicates a malformed or invalid sshc config file or env override.
type InvalidConfigError struct {
	Source string // "config" or "env"
	Key    string // "deprecated", "compat", "SSHC_DEPRECATED", "SSHC_COMPAT", or ""
	Value  string
	Path   string
	Reason string // "path", "read", "syntax", "type", "value"
	Err    error
}

func (e *InvalidConfigError) Error() string {
	switch e.Reason {
	case "path":
		return fmt.Sprintf("unable to resolve config path: %v", e.Err)
	case "read":
		return fmt.Sprintf("unable to read config %q: %v", e.Path, e.Err)
	case "syntax":
		return fmt.Sprintf("invalid TOML syntax in %q: %v", e.Path, e.Err)
	case "type":
		return fmt.Sprintf("invalid type for %q in %q", e.Key, e.Path)
	case "value":
		if e.Source == "env" {
			return fmt.Sprintf("invalid %s value %q", e.Key, e.Value)
		}
		return fmt.Sprintf("invalid value %q for %q in %q", e.Value, e.Key, e.Path)
	default:
		return "invalid sshc configuration"
	}
}

func (e *InvalidConfigError) Unwrap() error { return e.Err }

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
		return "", &InvalidConfigError{Source: "config", Reason: "path", Err: err}
	}
	return filepath.Join(home, ".config", "sshc", "config.toml"), nil
}

// Load reads settings strictly in read-only mode without creating directories or files.
// Precedence: non-empty env vars > config.toml > defaults.
func Load(getenv func(string) string, userHomeDir func() (string, error)) (Settings, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	if userHomeDir == nil {
		userHomeDir = os.UserHomeDir
	}

	cfg := Default()
	path, err := ConfigPath(getenv, userHomeDir)
	if err != nil {
		var ce *InvalidConfigError
		if !errors.As(err, &ce) || ce.Reason != "path" {
			return Settings{}, err
		}
	} else if err := loadFile(path, &cfg); err != nil {
		return Settings{}, err
	}

	if raw := getenv("SSHC_DEPRECATED"); raw != "" {
		policy, ok := parseDeprecatedPolicy(raw)
		if !ok {
			return Settings{}, &InvalidConfigError{
				Source: "env",
				Key:    "SSHC_DEPRECATED",
				Value:  raw,
				Reason: "value",
			}
		}
		cfg.Deprecated = policy
	}

	if raw := getenv("SSHC_COMPAT"); raw != "" {
		compat, ok := parseCompatEnv(raw)
		if !ok {
			return Settings{}, &InvalidConfigError{
				Source: "env",
				Key:    "SSHC_COMPAT",
				Value:  raw,
				Reason: "value",
			}
		}
		cfg.Compat = compat
	}

	return cfg, nil
}

func loadFile(path string, cfg *Settings) error {
	_, lerr := os.Lstat(path)
	if lerr != nil {
		if errors.Is(lerr, os.ErrNotExist) {
			return nil
		}
		return &InvalidConfigError{
			Source: "config",
			Path:   path,
			Reason: "read",
			Err:    lerr,
		}
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return &InvalidConfigError{
			Source: "config",
			Path:   path,
			Reason: "read",
			Err:    err,
		}
	}

	// Strip optional leading UTF-8 BOM in memory without modifying disk bytes.
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})

	var raw map[string]any
	if _, err := toml.Decode(string(data), &raw); err != nil {
		return &InvalidConfigError{
			Source: "config",
			Path:   path,
			Reason: "syntax",
			Err:    err,
		}
	}

	if v, ok := raw["color"]; ok {
		s, ok := v.(string)
		if !ok {
			return &InvalidConfigError{
				Source: "config",
				Key:    "color",
				Path:   path,
				Reason: "type",
			}
		}
		mode, ok := ParseColorMode(s)
		if !ok {
			return &InvalidConfigError{
				Source: "config",
				Key:    "color",
				Value:  s,
				Path:   path,
				Reason: "value",
			}
		}
		cfg.Color = mode
	}

	if v, ok := raw["deprecated"]; ok {
		s, ok := v.(string)
		if !ok {
			return &InvalidConfigError{
				Source: "config",
				Key:    "deprecated",
				Path:   path,
				Reason: "type",
			}
		}
		policy, ok := parseDeprecatedPolicy(s)
		if !ok {
			return &InvalidConfigError{
				Source: "config",
				Key:    "deprecated",
				Value:  s,
				Path:   path,
				Reason: "value",
			}
		}
		cfg.Deprecated = policy
	}

	if v, ok := raw["compat"]; ok {
		n, ok := v.(int64)
		if !ok {
			return &InvalidConfigError{
				Source: "config",
				Key:    "compat",
				Path:   path,
				Reason: "type",
			}
		}
		if n != 0 && n != 1 {
			return &InvalidConfigError{
				Source: "config",
				Key:    "compat",
				Value:  strconv.FormatInt(n, 10),
				Path:   path,
				Reason: "value",
			}
		}
		cfg.Compat = int(n)
	}

	return nil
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
