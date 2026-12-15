package version

import "testing"

func TestParseValidSemVer(t *testing.T) {
	cases := []struct {
		raw        string
		major      int
		minor      int
		patch      int
		preRelease string
		build      string
	}{
		{raw: "0.0.0-dev", major: 0, minor: 0, patch: 0, preRelease: "dev"},
		{raw: "1.0.0", major: 1, minor: 0, patch: 0},
		{raw: "1.1.0", major: 1, minor: 1, patch: 0},
		{raw: "1.1.1", major: 1, minor: 1, patch: 1},
		{raw: "2.0.0-rc.1+build.042", major: 2, minor: 0, patch: 0, preRelease: "rc.1", build: "build.042"},
		{raw: "1.2.3-0a.0", major: 1, minor: 2, patch: 3, preRelease: "0a.0"},
	}

	for _, tc := range cases {
		got, err := Parse(tc.raw)
		if err != nil {
			t.Fatalf("Parse(%q) unexpected error: %v", tc.raw, err)
		}
		if got.Major != tc.major || got.Minor != tc.minor || got.Patch != tc.patch ||
			got.PreRelease != tc.preRelease || got.Build != tc.build || got.String() != tc.raw {
			t.Fatalf("Parse(%q) = %+v, want %+v", tc.raw, got, tc)
		}
	}
}

func TestParseInvalidSemVer(t *testing.T) {
	invalid := []string{
		"",
		"v1.0.0",
		"1.0",
		"1.0.0.0",
		"01.0.0",
		"1.01.0",
		"1.0.01",
		"1.0.0-",
		"1.0.0+",
		"1.0.0-01",
		"1.0.0-a..b",
		"1.0.0+a_b",
		" 1.0.0",
		"-1.0.0",
	}
	for _, raw := range invalid {
		if got, err := Parse(raw); err == nil {
			t.Errorf("Parse(%q) succeeded with %+v, want error", raw, got)
		}
	}
}

func TestCurrentAndSchemaVersion(t *testing.T) {
	if SchemaVersion != "sshc/v1" {
		t.Fatalf("SchemaVersion = %q, want %q", SchemaVersion, "sshc/v1")
	}
	got, err := Current()
	if err != nil {
		t.Fatalf("Current() error: %v", err)
	}
	if got.String() != BuildVersion {
		t.Fatalf("Current() = %q, want %q", got.String(), BuildVersion)
	}
}
