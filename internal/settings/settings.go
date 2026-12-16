package settings

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"
)

// OutputMode controls default CLI output format ("text" or "json").
type OutputMode string

var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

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

// SecretStoreMode controls which credential store backend sshc pass uses.
type SecretStoreMode string

const (
	SecretStoreAuto    SecretStoreMode = "auto"
	SecretStoreKeyring SecretStoreMode = "keyring"
	SecretStoreFile    SecretStoreMode = "file"
	SecretStorePass    SecretStoreMode = "pass"
)

// ParseSecretStoreMode validates a secret store backend string ("auto", "keyring", "file", or "pass").
func ParseSecretStoreMode(raw string) (SecretStoreMode, bool) {
	switch SecretStoreMode(raw) {
	case SecretStoreAuto, SecretStoreKeyring, SecretStoreFile, SecretStorePass:
		return SecretStoreMode(raw), true
	default:
		return "", false
	}
}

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
	Color        ColorMode
	ColorSet     bool
	Lang         LangMode
	LangSet      bool
	Output       OutputMode
	OutputSource string
	OutputSet    bool
	Config       string
	ConfigSet    bool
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

const (
	// DefaultBackupCount is the default number of backups retained per file.
	DefaultBackupCount = 10
	// MinBackupCount is the minimum allowed per-file backup retention count.
	MinBackupCount = 1
	// MaxBackupCount is the maximum allowed per-file backup retention count.
	MaxBackupCount = 100
	// DefaultSSHBinary is the default OpenSSH client executable name.
	DefaultSSHBinary = "ssh"
	// DefaultConfirmRM controls whether interactive `sshc rm` prompts by default.
	DefaultConfirmRM = true
	// DefaultVerifyWrite controls whether post-write ssh -G verification runs by default.
	DefaultVerifyWrite = true
	// DefaultAllowExec controls whether ssh -G may run when the config tree contains Match exec.
	DefaultAllowExec = false
)

// DefaultUpdateCheckBuild may be overridden at build time by distribution packagers via:
//
//	-ldflags "-X github.com/bestony/sshc/internal/settings.DefaultUpdateCheckBuild=false"
var DefaultUpdateCheckBuild = "true"

// DefaultUpdateCheck returns the effective compile-time default for update_check.
// Only "false" (case-insensitive, trimmed) switches the default to false.
func DefaultUpdateCheck() bool {
	return !strings.EqualFold(strings.TrimSpace(DefaultUpdateCheckBuild), "false")
}

// Settings holds sshc's own application settings.
type Settings struct {
	Output        OutputMode
	OutputSource  SourceType
	Color         ColorMode
	Deprecated    DeprecatedPolicy
	Compat        int
	SecretStore   SecretStoreMode
	Backup        int
	SSH           string
	SSHSource     SourceType
	SSHConfigPath string
	ConfirmRM     bool
	VerifyWrite   bool
	AllowExec     bool
	Lang          LangMode
	UpdateCheck   bool
	Config        string
	ConfigRaw     string
	ConfigSource  SourceType
	ConfigFileDir string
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
		Output:       OutputText,
		OutputSource: SourceDefault,
		Color:        ColorAuto,
		Deprecated:   PolicyWarn,
		Compat:       0,
		SecretStore:  SecretStoreAuto,
		Backup:       DefaultBackupCount,
		SSH:          DefaultSSHBinary,
		SSHSource:    SourceDefault,
		ConfirmRM:    DefaultConfirmRM,
		VerifyWrite:  DefaultVerifyWrite,
		AllowExec:    DefaultAllowExec,
		Lang:         LangAuto,
		UpdateCheck:  DefaultUpdateCheck(),
		ConfigSource: SourceDefault,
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

	var (
		displayPath string
		exists      bool
		rawBytes    []byte
		readErr     error
	)
	if path, err := ConfigPath(getenv, userHomeDir); err == nil && path != "" {
		displayPath = path
		if abs, absErr := filepath.Abs(path); absErr == nil {
			displayPath = abs
		}
		if _, lerr := os.Lstat(path); lerr != nil {
			if !errors.Is(lerr, os.ErrNotExist) {
				readErr = lerr
			}
		} else {
			exists = true
			rawBytes, readErr = os.ReadFile(path)
		}
	}

	homeDir := resolveHomeDir(userHomeDir)
	return resolveFromBytes(displayPath, exists, rawBytes, readErr, getenv, homeDir, cli)
}

func resolveFromBytes(
	displayPath string,
	exists bool,
	rawBytes []byte,
	readErr error,
	getenv func(string) string,
	homeDir string,
	cli CLIOverrides,
) Result {
	if getenv == nil {
		getenv = os.Getenv
	}

	defaults := Default()
	res := Result{
		Settings:     defaults,
		ConfigPath:   displayPath,
		ConfigExists: exists,
		UnknownKeys:  []string{},
		Warnings:     []Warning{},
	}

	items := make([]ResolvedItem, len(activeDescriptors))
	byKey := make(map[string]*ResolvedItem, len(activeDescriptors))
	for i, desc := range activeDescriptors {
		defVal := desc.effectiveDefault()
		val := defVal
		if desc.Key == "config" && homeDir != "" {
			val = filepath.Join(homeDir, ".ssh", "config")
		}
		items[i] = ResolvedItem{
			Key:        desc.Key,
			Value:      val,
			Default:    defVal,
			Source:     "default",
			SourceType: SourceDefault,
		}
		byKey[desc.Key] = &items[i]
	}

	// Layer 1: config.toml (strictly read-only).
	if readErr != nil {
		res.Warnings = append(res.Warnings, Warning{
			Code:   WarnConfigRead,
			Source: SourceFile,
			Path:   displayPath,
			Detail: readErr.Error(),
		})
	} else if exists {
		applyFileLayerBytes(rawBytes, displayPath, homeDir, &res, byKey)
	}

	// Layer 2 & 3 (color): align exactly with internal/ui/theme.go precedence.
	if colorItem := byKey["color"]; colorItem != nil {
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
	}

	// Layer 2 (deprecated): SSHC_DEPRECATED overrides config.toml when valid;
	// invalid values emit a warning and fall back to the lower valid layer.
	if deprecatedItem := byKey["deprecated"]; deprecatedItem != nil {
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
	}

	// Layer 2 (compat): SSHC_COMPAT overrides config.toml when valid;
	// invalid values emit a warning and fall back to the lower valid layer.
	if compatItem := byKey["compat"]; compatItem != nil {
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
	}

	// Layer 2 (secret_store): SSHC_SECRET_STORE overrides config.toml when valid;
	// invalid values emit a warning and fall back to the lower valid layer.
	if storeItem := byKey["secret_store"]; storeItem != nil {
		if raw := getenv("SSHC_SECRET_STORE"); raw != "" {
			if mode, ok := ParseSecretStoreMode(raw); ok {
				res.Settings.SecretStore = mode
				storeItem.Value = mode
				storeItem.Source = "SSHC_SECRET_STORE"
				storeItem.SourceType = SourceEnv
			} else {
				w := Warning{
					Code:   WarnInvalidEnv,
					Source: SourceEnv,
					Key:    "secret_store",
					EnvVar: "SSHC_SECRET_STORE",
					Value:  raw,
				}
				storeItem.Invalid = true
				storeItem.Issues = append(storeItem.Issues, w)
				res.Warnings = append(res.Warnings, w)
			}
		}
	}

	// Layer 2 & 3 (lang): --lang > SSHC_LANG > config.toml > default auto.
	// Invalid SSHC_LANG emits a warning and falls back to the lower valid layer;
	// system locale vars (LC_ALL/LC_MESSAGES/LANG) are lower priority than config.toml
	// and are evaluated only when effective lang is auto.
	if langItem := byKey["lang"]; langItem != nil {
		if raw := getenv("SSHC_LANG"); raw != "" {
			if mode, ok := ParseLangMode(raw); ok {
				res.Settings.Lang = mode
				langItem.Value = mode
				langItem.Source = "SSHC_LANG"
				langItem.SourceType = SourceEnv
			} else {
				w := Warning{
					Code:   WarnInvalidEnv,
					Source: SourceEnv,
					Key:    "lang",
					EnvVar: "SSHC_LANG",
					Value:  raw,
				}
				langItem.Invalid = true
				langItem.Issues = append(langItem.Issues, w)
				res.Warnings = append(res.Warnings, w)
			}
		}
		if cli.LangSet {
			res.Settings.Lang = cli.Lang
			langItem.Value = cli.Lang
			langItem.Source = "--lang"
			langItem.SourceType = SourceFlag
		}
	}

	// Layer 2 & 3 (output): CLI --json / --output > SSHC_OUTPUT > config.toml > text.
	if outputItem := byKey["output"]; outputItem != nil {
		if raw := getenv("SSHC_OUTPUT"); raw != "" {
			if mode, ok := ParseOutputMode(raw); ok {
				res.Settings.Output = mode
				res.Settings.OutputSource = SourceEnv
				outputItem.Value = mode
				outputItem.Source = "SSHC_OUTPUT"
				outputItem.SourceType = SourceEnv
			} else {
				w := Warning{
					Code:   WarnInvalidEnv,
					Source: SourceEnv,
					Key:    "output",
					EnvVar: "SSHC_OUTPUT",
					Value:  raw,
				}
				outputItem.Invalid = true
				outputItem.Issues = append(outputItem.Issues, w)
				res.Warnings = append(res.Warnings, w)
			}
		}
		if cli.OutputSet {
			src := cli.OutputSource
			if src == "" {
				src = "--output"
			}
			res.Settings.Output = cli.Output
			res.Settings.OutputSource = SourceFlag
			outputItem.Value = cli.Output
			outputItem.Source = src
			outputItem.SourceType = SourceFlag
		}
	}

	// Layer 2 (update_check): SSHC_NO_UPDATE_CHECK disables background update checks when
	// set to any non-empty value other than "0" or case-insensitive "false".
	if updateItem := byKey["update_check"]; updateItem != nil {
		if isUpdateCheckDisabledEnv(getenv("SSHC_NO_UPDATE_CHECK")) {
			res.Settings.UpdateCheck = false
			updateItem.Value = false
			updateItem.Source = "SSHC_NO_UPDATE_CHECK"
			updateItem.SourceType = SourceEnv
		}
	}

	// Layer 2 & 3 (config): --config > SSHC_CONFIG > config.toml > ~/.ssh/config.
	if cfgItem := byKey["config"]; cfgItem != nil {
		if envCfg := getenv("SSHC_CONFIG"); envCfg != "" {
			cfgItem.Value = ResolveSSHConfigPath(envCfg, "", homeDir)
			cfgItem.Source = "SSHC_CONFIG"
			cfgItem.SourceType = SourceEnv
		}
		if cli.ConfigSet && cli.Config != "" {
			cfgItem.Value = ResolveSSHConfigPath(cli.Config, "", homeDir)
			cfgItem.Source = "--config"
			cfgItem.SourceType = SourceFlag
		}
	}

	res.Items = items
	return res
}

func applyFileLayerBytes(
	data []byte,
	displayPath string,
	homeDir string,
	res *Result,
	byKey map[string]*ResolvedItem,
) {
	// Strip optional leading UTF-8 BOM in memory without modifying disk bytes.
	data = bytes.TrimPrefix(data, utf8BOM)

	var raw map[string]any
	if _, err := toml.Decode(string(data), &raw); err != nil {
		line := extractTOMLErrorLine(err)
		res.Warnings = append(res.Warnings, Warning{
			Code:   WarnConfigSyntax,
			Source: SourceFile,
			Path:   displayPath,
			Line:   line,
			Detail: err.Error(),
		})
		return
	}

	for _, desc := range activeDescriptors {
		v, ok := raw[desc.Key]
		if !ok {
			continue
		}
		item := byKey[desc.Key]
		parsed, invalidType, rawStr, valid := desc.ParseTOML(v)
		if !valid {
			w := Warning{
				Source: SourceFile,
				Key:    desc.Key,
				Path:   displayPath,
			}
			if invalidType {
				w.Code = WarnInvalidType
			} else {
				w.Code = WarnInvalidValue
				w.Value = rawStr
			}
			item.Invalid = true
			item.Issues = append(item.Issues, w)
			res.Warnings = append(res.Warnings, w)
			continue
		}
		desc.Apply(&res.Settings, parsed)
		if desc.Key == "ssh" {
			res.Settings.SSHSource = SourceFile
			res.Settings.SSHConfigPath = displayPath
		}
		if desc.Key == "output" {
			res.Settings.OutputSource = SourceFile
		}
		if desc.Key == "config" {
			baseDir := ""
			if displayPath != "" {
				baseDir = filepath.Dir(displayPath)
			}
			resolved := ResolveSSHConfigPath(parsed.(string), baseDir, homeDir)
			res.Settings.Config = resolved
			res.Settings.ConfigSource = SourceFile
			res.Settings.ConfigFileDir = baseDir
			item.Value = resolved
		} else {
			item.Value = parsed
		}
		item.Source = "config.toml"
		item.SourceType = SourceFile
	}

	var unknown []string
	for k := range raw {
		if _, known := LookupDescriptor(k); !known {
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

func extractTOMLErrorLine(err error) int {
	var pe toml.ParseError
	if errors.As(err, &pe) {
		if pe.Position.Line > 0 {
			return pe.Position.Line
		}
		if pe.Line > 0 {
			return pe.Line
		}
	}
	return 0
}

func isForceColorEnv(val string) bool {
	return val != "" && val != "0"
}

func isUpdateCheckDisabledEnv(val string) bool {
	v := strings.TrimSpace(val)
	return v != "" && v != "0" && !strings.EqualFold(v, "false")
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

func parseBoolStrict(raw string) (bool, bool) {
	switch raw {
	case "true":
		return true, true
	case "false":
		return false, true
	default:
		return false, false
	}
}
