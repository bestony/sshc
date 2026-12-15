// Package templates manages named SSH host option templates stored in
// ~/.config/sshc/templates.toml (or $XDG_CONFIG_HOME/sshc/templates.toml)
// uniformly across Windows, macOS, and Linux without touching ssh_config.
package templates

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode"

	sc "github.com/bestony/sshc/internal/sshconfig"
)

// CurrentVersion is the supported schema version for templates.toml.
const CurrentVersion = 1

// Option represents a single ordered ssh_config directive saved in a template.
type Option struct {
	Key   string `toml:"key" json:"key"`
	Value string `toml:"value" json:"value"`
}

// Template represents a named template with its ordered options.
type Template struct {
	Name        string   `json:"name"`
	OptionCount int      `json:"option_count"`
	Options     []Option `json:"options"`
}

// Snapshot holds a point-in-time read of templates.toml along with file metadata
// needed for concurrent-modification detection and lossless metadata preservation.
type Snapshot struct {
	Path        string
	Canonical   string
	Existed     bool
	Raw         []byte
	Info        os.FileInfo
	Permissions string
	HasBOM      bool
	EOL         string
	Templates   map[string][]Option
}

// Plan represents a pending atomic mutation (save or remove) to templates.toml.
type Plan struct {
	Command     string // "save" or "rm"
	Name        string
	Overwritten bool
	Snapshot    *Snapshot
	After       []byte
}

// Error is a structured error returned by template operations.
type Error struct {
	Code   string
	Detail string
}

func (e *Error) Error() string {
	if e.Detail == "" {
		return e.Code
	}
	return e.Code + ": " + e.Detail
}

// StorePath resolves $XDG_CONFIG_HOME/sshc/templates.toml or ~/.config/sshc/templates.toml
// uniformly across Windows, macOS, and Linux (never using os.UserConfigDir, Windows AppData,
// or macOS Application Support), returning an expanded absolute path.
func StorePath(getenv func(string) string, userHomeDir func() (string, error)) (string, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	if userHomeDir == nil {
		userHomeDir = os.UserHomeDir
	}

	var p string
	if xdg := getenv("XDG_CONFIG_HOME"); xdg != "" {
		p = filepath.Join(xdg, "sshc", "templates.toml")
	} else {
		home, err := userHomeDir()
		if err != nil || home == "" {
			return "", &Error{
				Code:   "read_failed",
				Detail: fmt.Sprintf("unable to resolve templates path: %v", err),
			}
		}
		p = filepath.Join(home, ".config", "sshc", "templates.toml")
	}

	abs, err := filepath.Abs(p)
	if err != nil {
		return "", &Error{Code: "read_failed", Detail: err.Error()}
	}
	return abs, nil
}

// ValidateName checks that a template name is a valid single-line concrete identifier
// without leading '-', whitespace, control characters, wildcards, quotes, or path separators.
func ValidateName(name string) error {
	if name == "" ||
		strings.HasPrefix(name, "-") ||
		strings.IndexFunc(name, unicode.IsControl) >= 0 ||
		strings.IndexFunc(name, unicode.IsSpace) >= 0 ||
		strings.ContainsAny(name, "*!?#=\\\"'/") {
		return &Error{Code: "invalid_usage", Detail: name}
	}
	return nil
}

// ValidateOption validates a template option against directive injection and control-character
// hazards, forbids HostName and structural control directives (Host/Match/Include/IgnoreUnknown),
// canonicalizes known OpenSSH directive names, and preserves valid unknown keywords (e.g. UseKeychain).
func ValidateOption(opt Option) (Option, error) {
	if opt.Key == "" ||
		strings.IndexFunc(opt.Key, unicode.IsControl) >= 0 ||
		strings.IndexFunc(opt.Key, unicode.IsSpace) >= 0 ||
		strings.ContainsAny(opt.Key, "=\"'#") {
		return Option{}, &Error{Code: "read_failed", Detail: fmt.Sprintf("invalid template option key %q", opt.Key)}
	}
	if opt.Value == "" || strings.IndexFunc(opt.Value, unicode.IsControl) >= 0 {
		return Option{}, &Error{Code: "read_failed", Detail: fmt.Sprintf("invalid value for template option %q", opt.Key)}
	}

	key := opt.Key
	if spec, ok := sc.LookupDirective(opt.Key); ok {
		if spec.Kind == sc.ValueControl {
			return Option{}, &Error{Code: "read_failed", Detail: fmt.Sprintf("control directive %q is not allowed in templates", opt.Key)}
		}
		key = spec.EffectiveCanonical()
	}
	if strings.EqualFold(key, "HostName") {
		return Option{}, &Error{Code: "read_failed", Detail: "HostName is not allowed in templates"}
	}

	doc := sc.ParseBytes("", []byte(key+" "+opt.Value))
	dirs := doc.AllDirectives()
	if len(dirs) != 1 || dirs[0].Invalid || dirs[0].Spec.Kind == sc.ValueControl || dirs[0].InlineComment != "" {
		return Option{}, &Error{Code: "read_failed", Detail: fmt.Sprintf("invalid ssh_config directive for template option %q", key)}
	}
	if strings.EqualFold(dirs[0].CanonicalKey, "HostName") {
		return Option{}, &Error{Code: "read_failed", Detail: "HostName is not allowed in templates"}
	}

	return Option{Key: key, Value: opt.Value}, nil
}
