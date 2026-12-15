package sshconfig

import "testing"

func TestMatchPatternOpenSSHSemantics(t *testing.T) {
	tests := []struct {
		s       string
		pattern string
		want    bool
	}{
		{"usdevbox", "usdevbox", true},
		{"usdevbox", "USDEVBOX", false}, // case-sensitive
		{"web-01", "web-*", true},
		{"web-01", "web-??", true},
		{"web-1", "web-??", false},
		{"web1", "web[0-9]", false},    // '[' and ']' are literal in OpenSSH match_pattern
		{"web[0-9]", "web[0-9]", true}, // literal bracket matches literal bracket
		{"foo", "foo,bar", false},      // single pattern does not split on comma
		{"foo,bar", "foo,bar", true},
		{"anything", "*", true},
		{"", "*", true},
		{"", "?", false},
	}

	for _, tc := range tests {
		if got := MatchPattern(tc.s, tc.pattern); got != tc.want {
			t.Errorf("MatchPattern(%q, %q) = %v, want %v", tc.s, tc.pattern, got, tc.want)
		}
	}
}

func TestMatchPatternsAndLists(t *testing.T) {
	tests := []struct {
		name     string
		target   string
		patterns []string
		want     bool
	}{
		{"negated only never matches", "foo", []string{"!bar"}, false},
		{"negated plus wildcard matches other", "foo", []string{"!bar", "*"}, true},
		{"negated vetoes positive wildcard regardless of order", "foo", []string{"*", "!foo"}, false},
		{"negated before positive vetoes", "web-canary", []string{"!web-canary", "web-*"}, false},
		{"multi alias match", "gitea-lan", []string{"usdevbox", "gitea-lan"}, true},
		{"case sensitive mismatch", "Gitea-Lan", []string{"gitea-lan"}, false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			hp := make([]HostPattern, len(tc.patterns))
			for i, p := range tc.patterns {
				hp[i] = ParseHostPattern(p)
			}
			if got := MatchPatterns(tc.target, hp); got != tc.want {
				t.Errorf("MatchPatterns(%q, %v) = %v, want %v", tc.target, tc.patterns, got, tc.want)
			}
		})
	}

	// Comma-separated pattern-list (Match criteria).
	if !MatchPatternList("api.prod", "*.prod,!bastion.prod") {
		t.Errorf("expected api.prod to match *.prod,!bastion.prod")
	}
	if MatchPatternList("bastion.prod", "*.prod,!bastion.prod") {
		t.Errorf("expected bastion.prod to be vetoed by !bastion.prod")
	}
}
