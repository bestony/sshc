package settings

import "fmt"

// Error represents a structured, CLI/GUI-consumable error returned by settings planning and writing.
type Error struct {
	Code    string   // invalid_value, invalid_config, read_failed, write_failed, concurrent_modification
	Key     string   // Setting key involved when applicable
	Value   string   // Offending raw CLI value when applicable
	Path    string   // Config or backup file path when applicable
	Line    int      // 1-based line number for TOML syntax errors (0 if unavailable)
	Allowed []string // Allowed keys or allowed values for invalid_value errors
	Detail  string   // Underlying technical detail
	Err     error    // Wrapped root error when available
}

func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	if e.Detail != "" {
		return fmt.Sprintf("%s: %s", e.Code, e.Detail)
	}
	return e.Code
}

func (e *Error) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}
