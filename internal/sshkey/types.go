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
	if strings.HasPrefix(s, "~/") {
		return filepath.Join(home, filepath.FromSlash(s[2:]))
	}
	if strings.HasPrefix(s, `~\`) {
		return filepath.Join(home, filepath.FromSlash(strings.ReplaceAll(s[2:], `\`, "/")))
	}
	return s
}

func mapHostErr(err error, defaultCode string) *Error {
	if err == nil {
		return nil
	}
	var ke *Error
	if errors.As(err, &ke) {
		return ke
	}
	var he *hosts.Error
	if errors.As(err, &he) {
		return &Error{Code: he.Code, Detail: he.Detail, Err: err}
	}
	if defaultCode == "" {
		defaultCode = "write_failed"
	}
	return &Error{Code: defaultCode, Detail: err.Error(), Err: err}
}

func validateTree(tree *sc.ConfigTree) error {
	if tree == nil {
		return nil
	}
	for _, diag := range tree.Diagnostics {
		if diag.Severity != sc.SeverityError {
			continue
		}
		detail := diag.Pos.String()
		if diag.Message != "" {
			detail = fmt.Sprintf("%s: %s", diag.Pos.String(), diag.Message)
		}
		if diag.Code == sc.ErrFilePermissionDenied {
			return &Error{Code: "read_failed", Detail: detail, Err: fs.ErrPermission}
		}
		return &Error{Code: "read_failed", Detail: detail}
	}
	return nil
}
