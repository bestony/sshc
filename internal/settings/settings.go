package settings

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"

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

// Settings holds sshc's own settings loaded read-only from
// $XDG_CONFIG_HOME/sshc/config.toml (or ~/.config/sshc/config.toml).
type Settings struct {
	Color ColorMode
}

// Default returns the default sshc settings.
func Default() Settings {
	return Settings{
		Color: ColorAuto,
	}
}

// InvalidConfigError indicates a malformed, unreadable, or invalid sshc config file.
type InvalidConfigError struct {
	Source string // "config"
	Key    string // "color" or ""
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

// Load reads sshc settings strictly in read-only mode without creating directories or files.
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
		var cfgErr *InvalidConfigError
		if errors.As(err, &cfgErr) && cfgErr.Reason == "path" {
			// Neither XDG_CONFIG_HOME nor a home directory is set (e.g. sanitized env):
			// treat as no config file present and use defaults instead of blocking startup.
			return cfg, nil
		}
		return Settings{}, err
	}

	if err := loadFile(path, &cfg); err != nil {
		return Settings{}, err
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

	return nil
}
