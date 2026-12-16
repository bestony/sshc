// Package secrets provides cross-platform, presentation-independent credential storage
// backends for sshc (OS keyring, post-quantum age1pq1 encrypted files with Linux kernel
// keyring caching, and external pass CLI). It intentionally has zero dependency on CLI
// or TUI packages so GUI consumers can reuse it directly.
package secrets

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"
)

const (
	// ServiceName is the OS keyring service name and pass namespace used by sshc.
	ServiceName = "sshc"
	// KernelKeyringTTL is the fixed cache duration for unlocked age identities in the Linux kernel keyring.
	KernelKeyringTTL = 15 * time.Minute
)

// ErrNotFound reports that no secret exists for the requested account key.
var ErrNotFound = errors.New("secret not found")

// Mode selects how sshc resolves the active credential store backend.
type Mode string

const (
	ModeAuto    Mode = "auto"
	ModeKeyring Mode = "keyring"
	ModeFile    Mode = "file"
	ModePass    Mode = "pass"
)

// BackendKind identifies the concrete credential backend in use.
type BackendKind string

const (
	BackendKeyring BackendKind = "keyring"
	BackendFile    BackendKind = "file"
	BackendPass    BackendKind = "pass"
)

// EntryMeta describes one stored credential entry without exposing its secret value.
type EntryMeta struct {
	Account  string      `json:"account"`
	Store    BackendKind `json:"store"`
	Location string      `json:"location"`
}

// Error carries a stable machine-readable error code for CLI and GUI consumers.
type Error struct {
	Code   string
	Detail string
	Err    error
}

func (e *Error) Error() string {
	switch {
	case e.Detail != "":
		return e.Code + ": " + e.Detail
	case e.Err != nil:
		return e.Code + ": " + e.Err.Error()
	default:
		return e.Code
	}
}

func (e *Error) Unwrap() error { return e.Err }

// Prompter decouples interactive master password prompting from CLI/GUI presentation.
// When confirm is true (first-time file store initialization), implementations should
// ask twice and return *Error{Code: "invalid_value"} on empty or mismatched input.
type Prompter interface {
	PromptMasterPassword(confirm bool) ([]byte, error)
}

// PrompterFunc adapts a function to Prompter.
type PrompterFunc func(confirm bool) ([]byte, error)

func (f PrompterFunc) PromptMasterPassword(confirm bool) ([]byte, error) {
	return f(confirm)
}

// IdentityCache caches unlocked age hybrid identities in memory/kernel keyring.
type IdentityCache interface {
	Get(key string) ([]byte, bool)
	Set(key string, val []byte, ttl time.Duration)
	Delete(key string)
}

// NoopCache is an IdentityCache implementation that never caches unlocked identities.
type NoopCache struct{}

func (NoopCache) Get(string) ([]byte, bool)         { return nil, false }
func (NoopCache) Set(string, []byte, time.Duration) {}
func (NoopCache) Delete(string)                     {}

// Store defines the backend-agnostic credential store contract.
type Store interface {
	Kind() BackendKind
	Location() string
	CheckAvailable() error
	Set(account string, secret []byte) error
	Get(account string) ([]byte, error)
	Delete(account string) (removed bool, err error)
	List() ([]EntryMeta, error)
}

// ValidateAccount checks that account is a safe, non-empty user@hostname:port identifier
// free of control characters, whitespace, and path-traversal separators.
func ValidateAccount(account string) error {
	if account == "" {
		return &Error{Code: "invalid_value", Detail: "empty credential account"}
	}
	if strings.ContainsAny(account, "/\\") || strings.Contains(account, "..") {
		return &Error{Code: "invalid_value", Detail: fmt.Sprintf("unsafe credential account %q", account)}
	}
	if strings.IndexFunc(account, func(r rune) bool {
		return unicode.IsControl(r) || unicode.IsSpace(r)
	}) >= 0 {
		return &Error{Code: "invalid_value", Detail: fmt.Sprintf("invalid characters in credential account %q", account)}
	}
	at := strings.LastIndexByte(account, '@')
	colon := strings.LastIndexByte(account, ':')
	if at <= 0 || colon <= at+1 || colon >= len(account)-1 {
		return &Error{Code: "invalid_value", Detail: fmt.Sprintf("credential account %q must match user@hostname:port", account)}
	}
	return nil
}

// ConfigDir resolves $XDG_CONFIG_HOME/sshc or ~/.config/sshc uniformly across
// Linux, macOS, and Windows (never using Windows AppData or macOS Application Support).
func ConfigDir(getenv func(string) string, userHomeDir func() (string, error)) (string, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	if userHomeDir == nil {
		userHomeDir = os.UserHomeDir
	}
	if xdg := getenv("XDG_CONFIG_HOME"); xdg != "" {
		abs, err := filepath.Abs(filepath.Join(xdg, "sshc"))
		if err != nil {
			return "", err
		}
		return abs, nil
	}
	home, err := userHomeDir()
	if err != nil || home == "" {
		if err != nil {
			return "", fmt.Errorf("unable to resolve sshc config dir: %w", err)
		}
		return "", errors.New("unable to resolve sshc config dir: empty home directory")
	}
	return filepath.Abs(filepath.Join(home, ".config", "sshc"))
}
