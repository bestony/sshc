package sshconfig

import (
	"crypto/hmac"
	"crypto/sha1"
	"strings"
)

// KnownHostsMatchOptions configures optional target addresses when matching known_hosts entries.
type KnownHostsMatchOptions struct {
	// Addresses provides optional caller-resolved IP addresses to match alongside the primary target
	// without performing implicit DNS lookups.
	Addresses []string
}

// KnownHostsMatch describes a single known_hosts entry matching a target host or address.
type KnownHostsMatch struct {
	File           string
	Scope          KnownHostsScope
	Line           int
	Entry          *KnownHostsEntry
	MatchedTarget  string
	MatchedPattern string
	IsHashed       bool
	Marker         KnownHostsMarker
}

// FormatKnownHostTarget formats a hostname or IP address and port into OpenSSH's canonical
// known_hosts lookup key (matching OpenSSH put_host_port + lowercase):
//   - empty or "22" port returns lowercase host (e.g. "example.org", "2001:db8::1")
//   - non-22 port returns "[host]:port" (e.g. "[db.internal]:2222", "[2001:db8::1]:2222")
func FormatKnownHostTarget(host, port string) string {
	h := strings.TrimSpace(host)
	p := strings.TrimSpace(port)
	if h == "" {
		return ""
	}
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") && !strings.Contains(h[1:len(h)-1], "]") {
		h = h[1 : len(h)-1]
	}
	h = strings.ToLower(h)
	if p == "" || p == "22" {
		return h
	}
	return "[" + h + "]:" + p
}

// Matches verifies whether target matches this OpenSSH |1| HMAC-SHA1 hashed host entry
// using constant-time digest comparison over the lowercased target.
func (h *HashedHost) Matches(target string) bool {
	if h == nil || h.Version != "1" || len(h.Salt) != sha1.Size || len(h.Hash) != sha1.Size {
		return false
	}
	norm := strings.ToLower(strings.TrimSpace(target))
	if norm == "" {
		return false
	}
	mac := hmac.New(sha1.New, h.Salt)
	_, _ = mac.Write([]byte(norm))
	return hmac.Equal(mac.Sum(nil), h.Hash)
}

// MatchTarget evaluates whether a single canonical known_hosts target string (such as
// "example.org" or "[db.internal]:2222") matches this entry.
// Plain pattern matching is case-insensitive with OpenSSH '*'/'?' wildcards and '!' veto semantics.
// Hashed entries use constant-time HMAC-SHA1 verification.
func (e *KnownHostsEntry) MatchTarget(target string) (matchedPattern string, matched bool) {
	if e == nil || e.Invalid {
		return "", false
	}
	norm := strings.ToLower(strings.TrimSpace(target))
	if norm == "" {
		return "", false
	}

	if e.IsHashed {
		if e.Hashed != nil && e.Hashed.Matches(norm) {
			return "", true
		}
		return "", false
	}

	for _, p := range e.Patterns {
		if MatchPattern(norm, strings.ToLower(p.Pattern)) {
			if p.Negated {
				return "", false
			}
			if !matched {
				matched = true
				matchedPattern = p.Pattern
			}
		}
	}
	return matchedPattern, matched
}

// MatchesHostPort formats (host, port) with FormatKnownHostTarget and matches against this entry.
func (e *KnownHostsEntry) MatchesHostPort(host, port string) (string, bool) {
	return e.MatchTarget(FormatKnownHostTarget(host, port))
}

// MatchTargets returns all valid entries in this document matching any target in targets.
// Each matching line is emitted at most once (recording the first matching target).
func (d *KnownHostsDocument) MatchTargets(targets []string, scope KnownHostsScope) []KnownHostsMatch {
	if d == nil || len(targets) == 0 {
		return nil
	}
	normTargets := dedupLowerTargets(targets)
	if len(normTargets) == 0 {
		return nil
	}

	var matches []KnownHostsMatch
	for _, line := range d.Lines {
		entry, ok := line.(*KnownHostsEntry)
		if !ok || entry.Invalid {
			continue
		}
		for _, target := range normTargets {
			if pat, hit := entry.MatchTarget(target); hit {
				matches = append(matches, KnownHostsMatch{
					File:           d.Path,
					Scope:          scope,
					Line:           entry.Position.Line,
					Entry:          entry,
					MatchedTarget:  target,
					MatchedPattern: pat,
					IsHashed:       entry.IsHashed,
					Marker:         entry.Marker,
				})
				break
			}
		}
	}
	return matches
}

// MatchHost matches host, port, and any optional Addresses against this document.
func (d *KnownHostsDocument) MatchHost(host, port string, opts ...KnownHostsMatchOptions) []KnownHostsMatch {
	targets := buildLookupTargets(FormatKnownHostTarget(host, port), port, opts...)
	return d.MatchTargets(targets, "")
}

func buildLookupTargets(primary, port string, opts ...KnownHostsMatchOptions) []string {
	var targets []string
	if primary != "" {
		targets = append(targets, primary)
	}
	for _, opt := range opts {
		for _, addr := range opt.Addresses {
			if t := FormatKnownHostTarget(addr, port); t != "" {
				targets = append(targets, t)
			}
		}
	}
	return dedupLowerTargets(targets)
}

func dedupLowerTargets(raw []string) []string {
	seen := make(map[string]bool, len(raw))
	out := make([]string, 0, len(raw))
	for _, t := range raw {
		norm := strings.ToLower(strings.TrimSpace(t))
		if norm == "" || seen[norm] {
			continue
		}
		seen[norm] = true
		out = append(out, norm)
	}
	return out
}
