package sshconfig

import "strings"

// ParseHostPattern parses a single OpenSSH Host/Match pattern entry (handling leading '!').
func ParseHostPattern(raw string) HostPattern {
	neg := false
	pat := raw
	if strings.HasPrefix(pat, "!") {
		neg = true
		pat = pat[1:]
	}
	return HostPattern{
		Raw:         raw,
		Pattern:     pat,
		Negated:     neg,
		HasWildcard: strings.ContainsAny(pat, "*?"),
	}
}

// ParsePatternList parses an OpenSSH comma-separated pattern-list (used in Match criteria and IgnoreUnknown).
func ParsePatternList(raw string) []HostPattern {
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]HostPattern, 0, len(parts))
	for _, p := range parts {
		out = append(out, ParseHostPattern(p))
	}
	return out
}

// MatchPattern implements OpenSSH match_pattern: case-sensitive wildcard matching supporting ONLY '*' and '?'.
// Characters such as '[' and ']' are matched literally (unlike filepath.Match/glob).
func MatchPattern(s, pattern string) bool {
	si, pi := 0, 0
	starIdx, matchIdx := -1, 0

	for si < len(s) {
		if pi < len(pattern) && (pattern[pi] == '?' || pattern[pi] == s[si]) {
			si++
			pi++
		} else if pi < len(pattern) && pattern[pi] == '*' {
			starIdx = pi
			matchIdx = si
			pi++
		} else if starIdx != -1 {
			pi = starIdx + 1
			matchIdx++
			si = matchIdx
		} else {
			return false
		}
	}

	for pi < len(pattern) && pattern[pi] == '*' {
		pi++
	}
	return pi == len(pattern)
}

// MatchPatterns evaluates a slice of OpenSSH HostPatterns (either space-separated Host patterns
// or comma-separated Match pattern-list entries):
// - If any negated pattern matches, the entire list returns false (veto).
// - At least one positive pattern must match; negated-only lists never match.
func MatchPatterns(s string, patterns []HostPattern) bool {
	matchedPositive := false
	for _, p := range patterns {
		if MatchPattern(s, p.Pattern) {
			if p.Negated {
				return false
			}
			matchedPositive = true
		}
	}
	return matchedPositive
}

// MatchPatternList evaluates an OpenSSH comma-separated pattern-list against s.
func MatchPatternList(s, patternList string) bool {
	return MatchPatterns(s, ParsePatternList(patternList))
}

// MatchPatternListCaseInsensitive evaluates an OpenSSH pattern-list case-insensitively (e.g. IgnoreUnknown).
func MatchPatternListCaseInsensitive(s, patternList string) bool {
	return MatchPatternList(strings.ToLower(s), strings.ToLower(patternList))
}
