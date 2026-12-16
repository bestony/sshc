package settings

import (
	"os"
	"strings"
	"unicode"
	"unicode/utf8"
)

// LangMode controls sshc UI language selection ("auto", "en", or "zh-CN").
type LangMode string

const (
	// LangAuto defers UI language selection to system locale variables (LC_ALL > LC_MESSAGES > LANG > en).
	LangAuto LangMode = "auto"
	// LangEN forces English UI copy.
	LangEN LangMode = "en"
	// LangZHCN forces Simplified Chinese UI copy.
	LangZHCN LangMode = "zh-CN"
)

// ParseLangMode validates and normalizes a language setting value from config.toml,
// SSHC_LANG, or `sshc settings set lang`. Accepted aliases (such as "zh", "zh_CN",
// "zh_CN.UTF-8", "zh-SG", "zh-Hans", "en_US", "en-US") normalize to canonical
// "auto", "en", or "zh-CN".
func ParseLangMode(raw string) (LangMode, bool) {
	if raw == "" || !utf8.ValidString(raw) {
		return "", false
	}
	if strings.IndexFunc(raw, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}) >= 0 {
		return "", false
	}

	lower := strings.ToLower(raw)
	if lower == string(LangAuto) {
		return LangAuto, true
	}

	if before, mod, hasMod := strings.Cut(lower, "@"); hasMod {
		if mod == "" || strings.Contains(mod, "@") {
			return "", false
		}
		lower = before
	}
	if before, enc, hasEnc := strings.Cut(lower, "."); hasEnc {
		if enc == "" || strings.Contains(enc, ".") {
			return "", false
		}
		lower = before
	}

	base := strings.ReplaceAll(lower, "_", "-")
	if !isValidLangTag(base) {
		return "", false
	}

	switch {
	case base == "zh" || base == "zh-cn" || base == "zh-sg" || base == "zh-hans" || strings.HasPrefix(base, "zh-hans-"):
		return LangZHCN, true
	case base == "en" || strings.HasPrefix(base, "en-"):
		return LangEN, true
	default:
		return "", false
	}
}

func isValidLangTag(tag string) bool {
	if tag == "" {
		return false
	}
	parts := strings.Split(tag, "-")
	for _, part := range parts {
		if part == "" {
			return false
		}
		for i := 0; i < len(part); i++ {
			c := part[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
				return false
			}
		}
	}
	return true
}

// ParseLangFlag validates the CLI --lang flag strictly ("en" or "zh-CN").
func ParseLangFlag(raw string) (LangMode, bool) {
	switch LangMode(raw) {
	case LangEN:
		return LangEN, true
	case LangZHCN:
		return LangZHCN, true
	default:
		return "", false
	}
}

// IsSimplifiedChineseLocale reports whether a POSIX/BCP-47 locale value selects Simplified Chinese.
func IsSimplifiedChineseLocale(raw string) bool {
	base, _, _ := strings.Cut(strings.ToLower(raw), ".")
	base, _, _ = strings.Cut(base, "@")
	base = strings.ReplaceAll(base, "_", "-")
	return base == "zh" || base == "zh-cn" || base == "zh-sg" || strings.HasPrefix(base, "zh-hans")
}

// EffectiveLang resolves a LangMode into the concrete UI language (LangEN or LangZHCN).
// When setting is LangAuto (or empty), it falls back to the first non-empty system locale
// variable in LC_ALL > LC_MESSAGES > LANG > en order.
func EffectiveLang(setting LangMode, getenv func(string) string) LangMode {
	switch setting {
	case LangZHCN:
		return LangZHCN
	case LangEN:
		return LangEN
	}
	if getenv == nil {
		getenv = os.Getenv
	}
	for _, key := range []string{"LC_ALL", "LC_MESSAGES", "LANG"} {
		if locale := getenv(key); locale != "" {
			if IsSimplifiedChineseLocale(locale) {
				return LangZHCN
			}
			return LangEN
		}
	}
	return LangEN
}
