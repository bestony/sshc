// Package sshkey implements decoupled SSH key generation (delegated to system ssh-keygen)
// and cross-platform public key installation & verification (delegated to system ssh).
package sshkey

import (
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"

	"github.com/bestony/sshc/internal/hosts"
	sc "github.com/bestony/sshc/internal/sshconfig"
)

// Error represents a structured error returned by sshkey operations.
type Error struct {
	Code    string
	Detail  string
	KeyPath string
	Err     error
}

func (e *Error) Error() string {
	if e.Detail != "" {
		return e.Code + ": " + e.Detail
	}
	if e.Err != nil {
		return e.Code + ": " + e.Err.Error()
	}
	return e.Code
}

func (e *Error) Unwrap() error { return e.Err }

func expandUserPath(raw, home string) string {
	s := strings.TrimSpace(raw)
	if home == "" {
		return s
	}
	if s == "~" {
		return home
	}
	if strings.HasPrefix(s, "~/") || strings.HasPrefix(s, `~\`) {
		return filepath.Join(home, s[2:])
	}
	return s
}

func mapHostErr(err error) *Error {
	if err == nil {
		return nil
	}
	var ke *Error
	if errors.As(err, &ke) {
		return ke
	}
	var he *hosts.Error
	if errors.As(err, &he) {
		switch he.Code {
		case "host_not_found":
			return &Error{Code: "host_not_found", Detail: he.Detail, Err: err}
		case "ambiguous_host":
			return &Error{Code: "host_conflict", Detail: he.Detail, Err: err}
		case "multi_alias_block":
			return &Error{Code: "multi_alias_block", Detail: he.Detail, Err: err}
		case "identity_conflict":
			return &Error{Code: "identity_conflict", Detail: he.Detail, Err: err}
		case "concurrent_modification":
			return &Error{Code: "file_changed", Detail: he.Detail, Err: err}
		case "invalid_usage":
			return &Error{Code: "usage_error", Detail: he.Detail, Err: err}
		case "invalid_value":
			return &Error{Code: "invalid_value", Detail: he.Detail, Err: err}
		case "parse_error":
			return &Error{Code: "parse_error", Detail: he.Detail, Err: err}
		case "read_failed", "write_failed":
			if errors.Is(err, fs.ErrPermission) {
				return &Error{Code: "permission_denied", Detail: he.Detail, Err: err}
			}
			return &Error{Code: "io_error", Detail: he.Detail, Err: err}
		default:
			return &Error{Code: he.Code, Detail: he.Detail, Err: err}
		}
	}
	if errors.Is(err, fs.ErrPermission) {
		return &Error{Code: "permission_denied", Detail: err.Error(), Err: err}
	}
	return &Error{Code: "io_error", Detail: err.Error(), Err: err}
}

func validateTree(tree *sc.ConfigTree) error {
	if tree == nil {
		return nil
	}
	for _, diag := range tree.Diagnostics {
		if diag.Severity != sc.SeverityError {
			continue
		}
		switch diag.Code {
		case sc.ErrFilePermissionDenied:
			return &Error{Code: "permission_denied", Detail: diag.Pos.String()}
		case sc.ErrFileReadError, sc.ErrIncludeCycle, sc.ErrIncludeDepthExceeded:
			return &Error{Code: "io_error", Detail: diag.Pos.String()}
		default:
			return &Error{Code: "parse_error", Detail: fmt.Sprintf("%s: %s", diag.Pos.String(), diag.Message)}
		}
	}
	return nil
}
