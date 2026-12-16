package settings

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// SSHSpec describes the effective ssh executable setting and its provenance layer.
type SSHSpec struct {
	Value      string     // Configured binary name or path (empty defaults to "ssh")
	Source     string     // "config.toml" or "default"
	SourceType SourceType // SourceFile or SourceDefault
	ConfigPath string     // Expanded config.toml path when SourceType == SourceFile
}

// DefaultSSHSpec returns the built-in default ssh specification.
func DefaultSSHSpec() SSHSpec {
	return SSHSpec{
		Value:      DefaultSSHBinary,
		Source:     "default",
		SourceType: SourceDefault,
	}
}

// Normalized returns a copy of s with empty fields filled with built-in defaults.
func (s SSHSpec) Normalized() SSHSpec {
	if s.Value == "" {
		s.Value = DefaultSSHBinary
		s.Source = "default"
		s.SourceType = SourceDefault
		s.ConfigPath = ""
		return s
	}
	if s.SourceType == "" {
		if s.Source == "config.toml" {
			s.SourceType = SourceFile
		} else {
			s.SourceType = SourceDefault
			s.Source = "default"
		}
	}
	if s.Source == "" {
		if s.SourceType == SourceFile {
			s.Source = "config.toml"
		} else {
			s.Source = "default"
		}
	}
	return s
}

// FromConfig reports whether this ssh executable was explicitly specified in config.toml.
func (s SSHSpec) FromConfig() bool {
	return s.Normalized().SourceType == SourceFile
}

// SSHSpec returns the effective ssh executable specification from resolved Settings.
func (s Settings) SSHSpec() SSHSpec {
	if s.SSH == "" {
		return DefaultSSHSpec()
	}
	if s.SSHSource == SourceFile {
		return SSHSpec{
			Value:      s.SSH,
			Source:     "config.toml",
			SourceType: SourceFile,
			ConfigPath: s.SSHConfigPath,
		}
	}
	return SSHSpec{
		Value:      s.SSH,
		Source:     "default",
		SourceType: SourceDefault,
	}
}

// SSHNotFoundError indicates that the configured or default ssh executable could not be found
// or executed. It matches errors.Is(err, exec.ErrNotFound) for backward compatibility while
// exposing Spec so callers can report whether the path came from config.toml.
type SSHNotFoundError struct {
	Spec     SSHSpec
	Expanded string
	Err      error
}

func (e *SSHNotFoundError) Error() string {
	if e == nil {
		return ""
	}
	spec := e.Spec.Normalized()
	if spec.FromConfig() {
		return fmt.Sprintf("configured ssh binary %q (set by %q in config.toml) not found", spec.Value, "ssh")
	}
	return fmt.Sprintf("ssh executable %q not found in PATH", spec.Value)
}

func (e *SSHNotFoundError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// Is allows errors.Is(err, exec.ErrNotFound) checks to recognize SSHNotFoundError uniformly
// even when exec.LookPath failed with os.ErrNotExist for an explicit path.
func (e *SSHNotFoundError) Is(target error) bool {
	return target == exec.ErrNotFound
}

// ResolveSSHOptions configures filesystem and PATH lookup hooks for ResolveSSH.
type ResolveSSHOptions struct {
	LookPath    func(string) (string, error)
	UserHomeDir func() (string, error)
	Stat        func(string) (os.FileInfo, error)
}

// ExpandSSHPath expands a leading ~/ or ~\ (or bare ~) in an ssh setting value across
// Linux, macOS, and Windows without splitting arguments or invoking a shell.
func ExpandSSHPath(raw string, userHomeDir func() (string, error)) (string, error) {
	if raw == "" {
		return DefaultSSHBinary, nil
	}
	if raw == "~" || strings.HasPrefix(raw, "~/") || strings.HasPrefix(raw, `~\`) {
		if userHomeDir == nil {
			userHomeDir = os.UserHomeDir
		}
		home, err := userHomeDir()
		if err != nil || home == "" {
			if err == nil {
				err = errors.New("empty home directory")
			}
			return "", err
		}
		if raw == "~" {
			return home, nil
		}
		rest := strings.ReplaceAll(raw[2:], `\`, "/")
		return filepath.Join(home, filepath.FromSlash(rest)), nil
	}
	return raw, nil
}

// ResolveSSH is the single shared ssh executable resolver for all sshc commands and core packages.
// It treats spec.Value strictly as a single program name or path (never splitting arguments or
// invoking a shell), expands leading ~/ or ~\, resolves bare names via PATH (including Windows
// PATHEXT) and explicit paths directly, rejects directories, and maps all missing/non-executable
// outcomes consistently to *SSHNotFoundError.
func ResolveSSH(spec SSHSpec, opts ResolveSSHOptions) (string, error) {
	spec = spec.Normalized()
	expanded, err := ExpandSSHPath(spec.Value, opts.UserHomeDir)
	if err != nil {
		return "", &SSHNotFoundError{Spec: spec, Expanded: spec.Value, Err: err}
	}
	if !isValidSSHSetting(expanded) {
		return "", &SSHNotFoundError{Spec: spec, Expanded: expanded, Err: exec.ErrNotFound}
	}

	customLookPath := opts.LookPath != nil
	lookPath := opts.LookPath
	if lookPath == nil {
		lookPath = exec.LookPath
	}

	resolved, err := lookPath(expanded)
	if err != nil {
		return "", &SSHNotFoundError{Spec: spec, Expanded: expanded, Err: err}
	}

	statFn := opts.Stat
	if statFn == nil && !customLookPath {
		statFn = os.Stat
	}
	if statFn != nil {
		info, statErr := statFn(resolved)
		if statErr != nil || info.IsDir() {
			if statErr == nil {
				statErr = fs.ErrPermission
			}
			return "", &SSHNotFoundError{Spec: spec, Expanded: expanded, Err: statErr}
		}
	}

	return resolved, nil
}
