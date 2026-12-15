// Package knownhosts provides decoupled core logic for listing, surgically removing,
// and scanning/writing OpenSSH known_hosts entries with lossless preservation and
// safe backup isolation.
package knownhosts

import (
	"errors"
	"fmt"
	"io/fs"
	"strings"

	"github.com/bestony/sshc/internal/hosts"
	sc "github.com/bestony/sshc/internal/sshconfig"
)

// Error represents a structured error from known_hosts operations.
type Error struct {
	Code   string
	Detail string
	Err    error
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

// Warning describes a structured non-fatal diagnostic emitted during known_hosts operations.
type Warning struct {
	Code   string
	File   string
	Line   int
	Detail string
}

// EntryView is the presentation-ready and JSON-serializable view of a known_hosts entry.
type EntryView struct {
	File              string `json:"file"`
	Scope             string `json:"scope"`
	Line              int    `json:"line"`
	Host              string `json:"host"`
	RawHost           string `json:"raw_host"`
	Hashed            bool   `json:"hashed"`
	Marker            string `json:"marker"`
	KeyType           string `json:"key_type"`
	ShortKeyType      string `json:"short_key_type"`
	Fingerprint       string `json:"fingerprint"`
	FingerprintSHA256 string `json:"fingerprint_sha256"`
	FingerprintMD5    string `json:"fingerprint_md5"`
	Comment           string `json:"comment"`
}

// ListResult holds the read-only outcome of known ls.
type ListResult struct {
	Alias           *string     `json:"alias"`
	Target          *string     `json:"target"`
	FingerprintHash string      `json:"fingerprint_hash"`
	Incomplete      bool        `json:"incomplete"`
	Entries         []EntryView `json:"entries"`
	Warnings        []Warning   `json:"-"`
}

// Options configures dependency injection and cross-platform overrides for knownhosts operations.
type Options struct {
	LoadOptions []sc.LoadOption
	Getenv      func(string) string
	UserHomeDir func() (string, error)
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

func findHostBlock(tree *sc.ConfigTree, alias string) (*hosts.Block, error) {
	if err := validateTree(tree); err != nil {
		return nil, err
	}
	if strings.TrimSpace(alias) == "" || strings.HasPrefix(alias, "-") {
		return nil, &Error{Code: "usage_error", Detail: alias}
	}
	cat := hosts.Index(tree)
	b, err := cat.Find(alias)
	if err != nil {
		var he *hosts.Error
		if errors.As(err, &he) {
			switch he.Code {
			case "host_not_found":
				return nil, &Error{Code: "host_not_found", Detail: he.Detail}
			case "ambiguous_host":
				return nil, &Error{Code: "host_conflict", Detail: he.Detail}
			default:
				return nil, &Error{Code: he.Code, Detail: he.Detail}
			}
		}
		return nil, &Error{Code: "io_error", Detail: err.Error(), Err: err}
	}
	return b, nil
}

func classifyIOErr(path string, err error) *Error {
	if errors.Is(err, fs.ErrPermission) {
		return &Error{Code: "permission_denied", Detail: path, Err: err}
	}
	return &Error{Code: "io_error", Detail: fmt.Sprintf("%s: %v", path, err), Err: err}
}

func collectCollectionWarnings(col *sc.KnownHostsCollection) []Warning {
	if col == nil {
		return nil
	}
	var out []Warning
	for _, d := range col.Diagnostics {
		switch d.Code {
		case sc.ErrKnownHostsCommandSkipped:
			out = append(out, Warning{Code: string(d.Code), File: d.Pos.File, Line: d.Pos.Line, Detail: d.Message})
		case sc.ErrFilePermissionDenied, sc.ErrFileReadError:
			out = append(out, Warning{Code: string(d.Code), File: d.Pos.File, Line: d.Pos.Line, Detail: d.Message})
		case sc.ErrCompatUTF8BOM, sc.ErrCompatOpenSSHVersion:
			out = append(out, Warning{Code: string(d.Code), File: d.Pos.File, Line: d.Pos.Line, Detail: d.Message})
		default:
			if d.Severity == sc.SeverityError || d.Severity == sc.SeverityWarning {
				out = append(out, Warning{Code: string(d.Code), File: d.Pos.File, Line: d.Pos.Line, Detail: d.Message})
			}
		}
	}
	return out
}
