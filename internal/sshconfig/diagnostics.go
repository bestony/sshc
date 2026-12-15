package sshconfig

import "fmt"

// Severity classifies diagnostic entries emitted during lexing, parsing, loading, or evaluation.
type Severity string

const (
	SeverityError   Severity = "error"
	SeverityWarning Severity = "warning"
	SeverityCompat  Severity = "compat"
)

// ErrorCode is a stable, English-only identifier for parser, loader, and evaluator diagnostics.
type ErrorCode string

const (
	ErrUnterminatedQuote            ErrorCode = "unterminated_quote"
	ErrInvalidEqualsSeparator       ErrorCode = "invalid_equals_separator"
	ErrMissingArgument              ErrorCode = "missing_argument"
	ErrExtraArguments               ErrorCode = "extra_arguments"
	ErrInvalidMatchSyntax           ErrorCode = "invalid_match_syntax"
	ErrIncludeCycle                 ErrorCode = "include_cycle"
	ErrIncludeDepthExceeded         ErrorCode = "include_depth_exceeded"
	ErrFilePermissionDenied         ErrorCode = "file_permission_denied"
	ErrFileReadError                ErrorCode = "file_read_error"
	ErrUnknownKeyword               ErrorCode = "unknown_keyword"
	ErrIncludeNotFound              ErrorCode = "include_not_found"
	ErrCompatUTF8BOM                ErrorCode = "compat_utf8_bom"
	ErrCompatOpenSSH81InlineComment ErrorCode = "compat_openssh81_inline_comment"
	ErrCompatOpenSSHVersion         ErrorCode = "compat_openssh_version"
	ErrDynamicMatchSkipped          ErrorCode = "dynamic_match_skipped"

	ErrInvalidKnownHostsMarker   ErrorCode = "invalid_known_hosts_marker"
	ErrInvalidKnownHostsLine     ErrorCode = "invalid_known_hosts_line"
	ErrInvalidKnownHostsHost     ErrorCode = "invalid_known_hosts_host"
	ErrInvalidKnownHostsHash     ErrorCode = "invalid_known_hosts_hash"
	ErrUnsupportedKnownHostsHash ErrorCode = "unsupported_known_hosts_hash"
	ErrInvalidKnownHostsKey      ErrorCode = "invalid_known_hosts_key"
	ErrKnownHostsKeyTypeMismatch ErrorCode = "known_hosts_key_type_mismatch"
	ErrKnownHostsCommandSkipped  ErrorCode = "known_hosts_command_skipped"
)

// SourcePos identifies the 1-based line (and optional column) within a file.
type SourcePos struct {
	File   string
	Line   int
	Column int
}

func (p SourcePos) String() string {
	if p.File == "" {
		if p.Column > 0 {
			return fmt.Sprintf("line %d:%d", p.Line, p.Column)
		}
		return fmt.Sprintf("line %d", p.Line)
	}
	if p.Column > 0 {
		return fmt.Sprintf("%s:%d:%d", p.File, p.Line, p.Column)
	}
	return fmt.Sprintf("%s:%d", p.File, p.Line)
}

// Diagnostic describes a syntax error, warning, or OpenSSH compatibility note.
type Diagnostic struct {
	Severity   Severity
	Code       ErrorCode
	Pos        SourcePos
	Message    string
	MinVersion string // Optional minimum OpenSSH version for compat diagnostics (e.g. "8.5", "8.8", "9.4").
}

func (d Diagnostic) String() string {
	if d.Pos.Line > 0 || d.Pos.File != "" {
		return fmt.Sprintf("%s: [%s/%s] %s", d.Pos, d.Severity, d.Code, d.Message)
	}
	return fmt.Sprintf("[%s/%s] %s", d.Severity, d.Code, d.Message)
}

func (d Diagnostic) Error() string {
	return d.String()
}
