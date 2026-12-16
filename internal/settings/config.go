package settings

import (
	"os"
	"path"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"
)

// DefaultSSHConfigDisplay is the canonical display default for the `config` setting.
const DefaultSSHConfigDisplay = "~/.ssh/config"

// ResolvedSSHConfig describes the active SSH configuration file path and its winning
// precedence layer (--config > SSHC_CONFIG > config.toml > ~/.ssh/config).
type ResolvedSSHConfig struct {
	Path       string     // Resolved absolute path (empty only when SourceDefault and home dir is unavailable)
	Raw        string     // Raw string from the winning layer (DefaultSSHConfigDisplay for default)
	Source     string     // "--config", "SSHC_CONFIG", "config.toml", or "default"
	SourceType SourceType // SourceFlag, SourceEnv, SourceFile, or SourceDefault
}

// IsCustom reports whether the active SSH config path came from an explicit layer
// (--config, SSHC_CONFIG, or config.toml) rather than the built-in default ~/.ssh/config.
func (r ResolvedSSHConfig) IsCustom() bool {
	return r.SourceType != SourceDefault && r.Path != ""
}

func isValidConfigSetting(raw string) bool {
	return utf8.ValidString(raw) && strings.TrimSpace(raw) != "" && strings.IndexFunc(raw, unicode.IsControl) < 0
}

// ResolveSSHConfigPath expands leading ~, ~/, or ~\ against homeDir and normalizes raw to an
// absolute path without dereferencing symlinks. When baseDir is non-empty (used for values from
// config.toml), relative paths are resolved relative to baseDir; otherwise they are resolved
// relative to the current working directory.
func ResolveSSHConfigPath(raw, baseDir, homeDir string) string {
	if raw == "" {
		return ""
	}
	expanded := raw
	isTilde := raw == "~" || strings.HasPrefix(raw, "~/") || strings.HasPrefix(raw, `~\`)
	if isTilde {
		if homeDir == "" {
			return raw
		}
		if isWindowsStylePath(homeDir) {
			if raw == "~" {
				return cleanWindowsPath(homeDir)
			}
			return joinWindowsPath(homeDir, raw[2:])
		}
		switch {
		case raw == "~":
			expanded = homeDir
		case strings.HasPrefix(raw, "~/"):
			expanded = filepath.Join(homeDir, filepath.FromSlash(raw[2:]))
		case strings.HasPrefix(raw, `~\`):
			expanded = filepath.Join(homeDir, filepath.FromSlash(strings.ReplaceAll(raw[2:], `\`, "/")))
		}
	} else if isWindowsStylePath(expanded) {
		return cleanWindowsPath(expanded)
	} else if !filepath.IsAbs(expanded) && baseDir != "" {
		if isWindowsStylePath(baseDir) {
			return joinWindowsPath(baseDir, expanded)
		}
		expanded = filepath.Join(baseDir, expanded)
	}
	if abs, err := filepath.Abs(expanded); err == nil {
		return abs
	}
	return filepath.Clean(expanded)
}

func isWindowsStylePath(p string) bool {
	if strings.HasPrefix(p, `\\`) {
		return true
	}
	return len(p) >= 3 && ((p[0] >= 'a' && p[0] <= 'z') || (p[0] >= 'A' && p[0] <= 'Z')) && p[1] == ':' && (p[2] == '\\' || p[2] == '/')
}

func cleanWindowsPath(p string) string {
	if strings.HasPrefix(p, `\\`) {
		rest := strings.ReplaceAll(p[2:], `\`, `/`)
		return `\\` + strings.ReplaceAll(path.Clean(rest), `/`, `\`)
	}
	norm := strings.ReplaceAll(p, `\`, `/`)
	return strings.ReplaceAll(path.Clean(norm), `/`, `\`)
}

func joinWindowsPath(base, rel string) string {
	b := strings.ReplaceAll(base, `\`, `/`)
	r := strings.ReplaceAll(rel, `\`, `/`)
	if strings.HasPrefix(b, "//") {
		rest := strings.TrimPrefix(b, "//")
		return `\\` + strings.ReplaceAll(path.Clean(rest+"/"+r), `/`, `\`)
	}
	return strings.ReplaceAll(path.Clean(b+"/"+r), `/`, `\`)
}

// ResolveSSHConfig computes the active SSH configuration file and provenance layer according to
// --config > SSHC_CONFIG > config.toml > ~/.ssh/config.
func ResolveSSHConfig(
	configFlag string,
	configFlagSet bool,
	envConfig string,
	cfg Settings,
	homeDir string,
) ResolvedSSHConfig {
	if configFlagSet && configFlag != "" {
		return ResolvedSSHConfig{
			Path:       ResolveSSHConfigPath(configFlag, "", homeDir),
			Raw:        configFlag,
			Source:     "--config",
			SourceType: SourceFlag,
		}
	}
	if envConfig != "" {
		return ResolvedSSHConfig{
			Path:       ResolveSSHConfigPath(envConfig, "", homeDir),
			Raw:        envConfig,
			Source:     "SSHC_CONFIG",
			SourceType: SourceEnv,
		}
	}
	if cfg.ConfigSource == SourceFile {
		path := cfg.Config
		if path == "" && cfg.ConfigRaw != "" {
			path = ResolveSSHConfigPath(cfg.ConfigRaw, cfg.ConfigFileDir, homeDir)
		}
		if path != "" {
			raw := cfg.ConfigRaw
			if raw == "" {
				raw = path
			}
			return ResolvedSSHConfig{
				Path:       path,
				Raw:        raw,
				Source:     "config.toml",
				SourceType: SourceFile,
			}
		}
	}
	defaultPath := ""
	if homeDir != "" {
		defaultPath = filepath.Join(homeDir, ".ssh", "config")
	}
	return ResolvedSSHConfig{
		Path:       defaultPath,
		Raw:        DefaultSSHConfigDisplay,
		Source:     "default",
		SourceType: SourceDefault,
	}
}

func resolveHomeDir(userHomeDir func() (string, error)) string {
	if userHomeDir == nil {
		userHomeDir = os.UserHomeDir
	}
	home, err := userHomeDir()
	if err != nil {
		return ""
	}
	return home
}
