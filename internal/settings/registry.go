package settings

import (
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// ValueKind classifies the TOML scalar type expected for an active setting key.
type ValueKind uint8

const (
	// KindStringEnum represents a string-valued setting with a fixed set of allowed values.
	KindStringEnum ValueKind = iota
	// KindIntEnum represents an integer-valued setting with a fixed set of allowed values.
	KindIntEnum
	// KindIntRange represents an integer-valued setting bounded by [Min, Max].
	KindIntRange
	// KindString represents a free-form non-empty string setting without control characters.
	KindString
	// KindBool represents a boolean-valued setting ("true" or "false").
	KindBool
)

// KeyDescriptor defines a single active sshc setting key shared across read-only
// resolution, strict write validation, unsetting, and shell completion.
type KeyDescriptor struct {
	Key          string
	Kind         ValueKind
	Allowed      []string
	Min, Max     int
	DefaultValue any
	DefaultFunc  func() any
	ParseCLI     func(raw string) (any, bool)
	ParseTOML    func(v any) (val any, invalidType bool, rawValue string, ok bool)
	FormatTOML   func(val any) string
	Apply        func(s *Settings, val any)
}

func (d KeyDescriptor) effectiveDefault() any {
	if d.DefaultFunc != nil {
		return d.DefaultFunc()
	}
	return d.DefaultValue
}

func isValidSSHSetting(raw string) bool {
	return utf8.ValidString(raw) && strings.TrimSpace(raw) != "" && strings.IndexFunc(raw, unicode.IsControl) < 0
}

var activeDescriptors = []KeyDescriptor{
	{
		Key:          "color",
		Kind:         KindStringEnum,
		Allowed:      []string{string(ColorAuto), string(ColorAlways), string(ColorNever)},
		DefaultValue: ColorAuto,
		ParseCLI: func(raw string) (any, bool) {
			mode, ok := ParseColorMode(raw)
			if !ok {
				return nil, false
			}
			return mode, true
		},
		ParseTOML: func(v any) (any, bool, string, bool) {
			s, ok := v.(string)
			if !ok {
				return nil, true, "", false
			}
			mode, ok := ParseColorMode(s)
			if !ok {
				return nil, false, s, false
			}
			return mode, false, s, true
		},
		FormatTOML: func(val any) string {
			return strconv.Quote(string(val.(ColorMode)))
		},
		Apply: func(s *Settings, val any) {
			s.Color = val.(ColorMode)
		},
	},
	{
		Key:          "deprecated",
		Kind:         KindStringEnum,
		Allowed:      []string{string(PolicyWarn), string(PolicySilent), string(PolicyError)},
		DefaultValue: PolicyWarn,
		ParseCLI: func(raw string) (any, bool) {
			policy, ok := parseDeprecatedPolicy(raw)
			if !ok {
				return nil, false
			}
			return policy, true
		},
		ParseTOML: func(v any) (any, bool, string, bool) {
			s, ok := v.(string)
			if !ok {
				return nil, true, "", false
			}
			policy, ok := parseDeprecatedPolicy(s)
			if !ok {
				return nil, false, s, false
			}
			return policy, false, s, true
		},
		FormatTOML: func(val any) string {
			return strconv.Quote(string(val.(DeprecatedPolicy)))
		},
		Apply: func(s *Settings, val any) {
			s.Deprecated = val.(DeprecatedPolicy)
		},
	},
	{
		Key:          "compat",
		Kind:         KindIntEnum,
		Allowed:      []string{"0", "1"},
		DefaultValue: 0,
		ParseCLI: func(raw string) (any, bool) {
			n, ok := parseCompatEnv(raw)
			if !ok {
				return nil, false
			}
			return n, true
		},
		ParseTOML: func(v any) (any, bool, string, bool) {
			n, ok := v.(int64)
			if !ok {
				return nil, true, "", false
			}
			if n != 0 && n != 1 {
				return nil, false, strconv.FormatInt(n, 10), false
			}
			return int(n), false, strconv.FormatInt(n, 10), true
		},
		FormatTOML: func(val any) string {
			return strconv.Itoa(val.(int))
		},
		Apply: func(s *Settings, val any) {
			s.Compat = val.(int)
		},
	},
	{
		Key:          "secret_store",
		Kind:         KindStringEnum,
		Allowed:      []string{string(SecretStoreAuto), string(SecretStoreKeyring), string(SecretStoreFile), string(SecretStorePass)},
		DefaultValue: SecretStoreAuto,
		ParseCLI: func(raw string) (any, bool) {
			mode, ok := ParseSecretStoreMode(raw)
			if !ok {
				return nil, false
			}
			return mode, true
		},
		ParseTOML: func(v any) (any, bool, string, bool) {
			s, ok := v.(string)
			if !ok {
				return nil, true, "", false
			}
			mode, ok := ParseSecretStoreMode(s)
			if !ok {
				return nil, false, s, false
			}
			return mode, false, s, true
		},
		FormatTOML: func(val any) string {
			return strconv.Quote(string(val.(SecretStoreMode)))
		},
		Apply: func(s *Settings, val any) {
			s.SecretStore = val.(SecretStoreMode)
		},
	},
	{
		Key:          "backup",
		Kind:         KindIntRange,
		Min:          MinBackupCount,
		Max:          MaxBackupCount,
		DefaultValue: DefaultBackupCount,
		ParseCLI: func(raw string) (any, bool) {
			n, err := strconv.Atoi(raw)
			if err != nil || strconv.Itoa(n) != raw || n < MinBackupCount || n > MaxBackupCount {
				return nil, false
			}
			return n, true
		},
		ParseTOML: func(v any) (any, bool, string, bool) {
			n, ok := v.(int64)
			if !ok {
				return nil, true, "", false
			}
			if n < MinBackupCount || n > MaxBackupCount {
				return nil, false, strconv.FormatInt(n, 10), false
			}
			return int(n), false, strconv.FormatInt(n, 10), true
		},
		FormatTOML: func(val any) string {
			return strconv.Itoa(val.(int))
		},
		Apply: func(s *Settings, val any) {
			s.Backup = val.(int)
		},
	},
	{
		Key:          "ssh",
		Kind:         KindString,
		DefaultValue: DefaultSSHBinary,
		ParseCLI: func(raw string) (any, bool) {
			if !isValidSSHSetting(raw) {
				return nil, false
			}
			return raw, true
		},
		ParseTOML: func(v any) (any, bool, string, bool) {
			s, ok := v.(string)
			if !ok {
				return nil, true, "", false
			}
			if !isValidSSHSetting(s) {
				return nil, false, s, false
			}
			return s, false, s, true
		},
		FormatTOML: func(val any) string {
			return strconv.Quote(val.(string))
		},
		Apply: func(s *Settings, val any) {
			s.SSH = val.(string)
		},
	},
	{
		Key:          "confirm_rm",
		Kind:         KindBool,
		Allowed:      []string{"true", "false"},
		DefaultValue: DefaultConfirmRM,
		ParseCLI:     parseBoolCLI,
		ParseTOML:    parseBoolTOML,
		FormatTOML:   formatBoolTOML,
		Apply: func(s *Settings, val any) {
			s.ConfirmRM = val.(bool)
		},
	},
	{
		Key:          "verify_write",
		Kind:         KindBool,
		Allowed:      []string{"true", "false"},
		DefaultValue: DefaultVerifyWrite,
		ParseCLI:     parseBoolCLI,
		ParseTOML:    parseBoolTOML,
		FormatTOML:   formatBoolTOML,
		Apply: func(s *Settings, val any) {
			s.VerifyWrite = val.(bool)
		},
	},
	{
		Key:          "allow_exec",
		Kind:         KindBool,
		Allowed:      []string{"true", "false"},
		DefaultValue: DefaultAllowExec,
		ParseCLI:     parseBoolCLI,
		ParseTOML:    parseBoolTOML,
		FormatTOML:   formatBoolTOML,
		Apply: func(s *Settings, val any) {
			s.AllowExec = val.(bool)
		},
	},
	{
		Key:          "lang",
		Kind:         KindStringEnum,
		Allowed:      []string{string(LangAuto), string(LangEN), string(LangZHCN)},
		DefaultValue: LangAuto,
		ParseCLI: func(raw string) (any, bool) {
			mode, ok := ParseLangMode(raw)
			if !ok {
				return nil, false
			}
			return mode, true
		},
		ParseTOML: func(v any) (any, bool, string, bool) {
			s, ok := v.(string)
			if !ok {
				return nil, true, "", false
			}
			mode, ok := ParseLangMode(s)
			if !ok {
				return nil, false, s, false
			}
			return mode, false, s, true
		},
		FormatTOML: func(val any) string {
			return strconv.Quote(string(val.(LangMode)))
		},
		Apply: func(s *Settings, val any) {
			s.Lang = val.(LangMode)
		},
	},
	{
		Key:          "output",
		Kind:         KindStringEnum,
		Allowed:      []string{string(OutputText), string(OutputJSON)},
		DefaultValue: OutputText,
		ParseCLI: func(raw string) (any, bool) {
			mode, ok := ParseOutputMode(raw)
			if !ok {
				return nil, false
			}
			return mode, true
		},
		ParseTOML: func(v any) (any, bool, string, bool) {
			s, ok := v.(string)
			if !ok {
				return nil, true, "", false
			}
			mode, ok := ParseOutputMode(s)
			if !ok {
				return nil, false, s, false
			}
			return mode, false, s, true
		},
		FormatTOML: func(val any) string {
			return strconv.Quote(string(val.(OutputMode)))
		},
		Apply: func(s *Settings, val any) {
			s.Output = val.(OutputMode)
		},
	},
	{
		Key:         "update_check",
		Kind:        KindBool,
		Allowed:     []string{"true", "false"},
		DefaultFunc: func() any { return DefaultUpdateCheck() },
		ParseCLI:    parseBoolCLI,
		ParseTOML:   parseBoolTOML,
		FormatTOML:  formatBoolTOML,
		Apply: func(s *Settings, val any) {
			s.UpdateCheck = val.(bool)
		},
	},
	{
		Key:          "config",
		Kind:         KindString,
		DefaultValue: DefaultSSHConfigDisplay,
		ParseCLI: func(raw string) (any, bool) {
			if !isValidConfigSetting(raw) {
				return nil, false
			}
			return raw, true
		},
		ParseTOML: func(v any) (any, bool, string, bool) {
			s, ok := v.(string)
			if !ok {
				return nil, true, "", false
			}
			if !isValidConfigSetting(s) {
				return nil, false, s, false
			}
			return s, false, s, true
		},
		FormatTOML: func(val any) string {
			return strconv.Quote(val.(string))
		},
		Apply: func(s *Settings, val any) {
			s.ConfigRaw = val.(string)
		},
	},
}

func parseBoolCLI(raw string) (any, bool) {
	b, ok := parseBoolStrict(raw)
	if !ok {
		return nil, false
	}
	return b, true
}

func parseBoolTOML(v any) (any, bool, string, bool) {
	b, ok := v.(bool)
	if !ok {
		return nil, true, "", false
	}
	return b, false, strconv.FormatBool(b), true
}

func formatBoolTOML(val any) string {
	return strconv.FormatBool(val.(bool))
}

// Descriptors returns copies of all currently wired setting descriptors in canonical display order.
func Descriptors() []KeyDescriptor {
	out := make([]KeyDescriptor, len(activeDescriptors))
	for i, d := range activeDescriptors {
		d.Allowed = slices.Clone(d.Allowed)
		d.DefaultValue = d.effectiveDefault()
		out[i] = d
	}
	return out
}

// ActiveKeys returns the canonical ordered list of all currently wired setting key names.
func ActiveKeys() []string {
	keys := make([]string, len(activeDescriptors))
	for i, d := range activeDescriptors {
		keys[i] = d.Key
	}
	return keys
}

// LookupDescriptor looks up an active setting descriptor by exact case-sensitive key name.
func LookupDescriptor(key string) (KeyDescriptor, bool) {
	for _, d := range activeDescriptors {
		if d.Key == key {
			d.Allowed = slices.Clone(d.Allowed)
			d.DefaultValue = d.effectiveDefault()
			return d, true
		}
	}
	return KeyDescriptor{}, false
}
