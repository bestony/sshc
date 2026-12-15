package version

import (
	"fmt"
	"strconv"
	"strings"
)

// SchemaVersion is the JSON output schema version emitted at the top level of
// all structured CLI responses. It is bumped only on breaking structural changes.
const SchemaVersion = "sshc/v1"

// BuildVersion holds the semantic version of sshc. Release builds inject
// MAJOR.MINOR.PATCH via -ldflags "-X github.com/bestony/sshc/internal/version.BuildVersion=...".
var BuildVersion = "0.0.0-dev"

// SemVer represents a parsed SemVer 2.0.0 version.
type SemVer struct {
	Major      int
	Minor      int
	Patch      int
	PreRelease string
	Build      string
	Raw        string
}

// String returns the canonical SemVer string.
func (v SemVer) String() string {
	if v.Raw != "" {
		return v.Raw
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%d.%d.%d", v.Major, v.Minor, v.Patch)
	if v.PreRelease != "" {
		b.WriteByte('-')
		b.WriteString(v.PreRelease)
	}
	if v.Build != "" {
		b.WriteByte('+')
		b.WriteString(v.Build)
	}
	return b.String()
}

// Current parses and returns the current BuildVersion.
func Current() (SemVer, error) {
	return Parse(BuildVersion)
}

// Parse strictly validates and parses a SemVer 2.0.0 string (MAJOR.MINOR.PATCH[-prerelease][+build]).
func Parse(raw string) (SemVer, error) {
	if raw == "" {
		return SemVer{}, fmt.Errorf("invalid semver %q: empty version", raw)
	}

	rest := raw
	var build string
	if before, after, ok := strings.Cut(rest, "+"); ok {
		if after == "" {
			return SemVer{}, fmt.Errorf("invalid semver %q: empty build metadata", raw)
		}
		if !validDotIdentifiers(after, false) {
			return SemVer{}, fmt.Errorf("invalid semver %q: invalid build metadata", raw)
		}
		build = after
		rest = before
	}

	var pre string
	if before, after, ok := strings.Cut(rest, "-"); ok {
		if after == "" {
			return SemVer{}, fmt.Errorf("invalid semver %q: empty prerelease", raw)
		}
		if !validDotIdentifiers(after, true) {
			return SemVer{}, fmt.Errorf("invalid semver %q: invalid prerelease", raw)
		}
		pre = after
		rest = before
	}

	parts := strings.Split(rest, ".")
	if len(parts) != 3 {
		return SemVer{}, fmt.Errorf("invalid semver %q: expected MAJOR.MINOR.PATCH", raw)
	}

	major, err := parseCoreNumber(parts[0])
	if err != nil {
		return SemVer{}, fmt.Errorf("invalid semver %q: invalid major: %w", raw, err)
	}
	minor, err := parseCoreNumber(parts[1])
	if err != nil {
		return SemVer{}, fmt.Errorf("invalid semver %q: invalid minor: %w", raw, err)
	}
	patch, err := parseCoreNumber(parts[2])
	if err != nil {
		return SemVer{}, fmt.Errorf("invalid semver %q: invalid patch: %w", raw, err)
	}

	return SemVer{
		Major:      major,
		Minor:      minor,
		Patch:      patch,
		PreRelease: pre,
		Build:      build,
		Raw:        raw,
	}, nil
}

func parseCoreNumber(s string) (int, error) {
	if s == "" {
		return 0, fmt.Errorf("empty numeric identifier")
	}
	if len(s) > 1 && s[0] == '0' {
		return 0, fmt.Errorf("leading zero in %q", s)
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, fmt.Errorf("non-digit in %q", s)
		}
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("out of range %q", s)
	}
	return n, nil
}

func validDotIdentifiers(s string, checkNumericLeadingZero bool) bool {
	for _, ident := range strings.Split(s, ".") {
		if ident == "" {
			return false
		}
		allDigits := true
		for i := 0; i < len(ident); i++ {
			c := ident[i]
			isDigit := c >= '0' && c <= '9'
			isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
			if !isDigit && !isAlpha && c != '-' {
				return false
			}
			if !isDigit {
				allDigits = false
			}
		}
		if checkNumericLeadingZero && allDigits && len(ident) > 1 && ident[0] == '0' {
			return false
		}
	}
	return true
}
