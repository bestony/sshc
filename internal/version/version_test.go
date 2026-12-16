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

func TestSemVerIsDev(t *testing.T) {
	cases := []struct {
		raw  string
		want bool
	}{
		{"0.0.0-dev", true},
		{"0.0.0-dev+abc123", true},
		{"0.0.0", false},
		{"0.0.0-dev.1", false},
		{"0.0.0-alpha", false},
		{"0.0.1-dev", false},
		{"1.0.0-dev", false},
		{"1.2.3", false},
	}
	for _, tc := range cases {
		v, err := Parse(tc.raw)
		if err != nil {
			t.Fatalf("Parse(%q): %v", tc.raw, err)
		}
		if got := v.IsDev(); got != tc.want {
			t.Errorf("Parse(%q).IsDev() = %v, want %v", tc.raw, got, tc.want)
		}
	}
}

func TestSemVerCompare(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.0.0", "1.0.0", 0},
		{"1.0.0+build.1", "1.0.0+build.2", 0},
		{"1.0.0", "2.0.0", -1},
		{"2.0.0", "1.9.9", 1},
		{"1.2.0", "1.10.0", -1},
		{"1.2.3", "1.2.4", -1},
		{"1.2.4", "1.2.3", 1},
		// SemVer 2.0.0 §11 precedence chain
		{"1.0.0-alpha", "1.0.0-alpha.1", -1},
		{"1.0.0-alpha.1", "1.0.0-alpha.beta", -1},
		{"1.0.0-alpha.beta", "1.0.0-beta", -1},
		{"1.0.0-beta", "1.0.0-beta.2", -1},
		{"1.0.0-beta.2", "1.0.0-beta.11", -1},
		{"1.0.0-beta.11", "1.0.0-rc.1", -1},
		{"1.0.0-rc.1", "1.0.0", -1},
		{"1.0.0-rc.1+001", "1.0.0-rc.1+999", 0},
		{"1.0.0-1", "1.0.0-alpha", -1},
		{"1.0.0-alpha", "1.0.0-1", 1},
		{"1.0.0-999999999999999999999999", "1.0.0-1000000000000000000000000", -1},
		{"0.0.0-dev", "1.0.0", -1},
	}
	for _, tc := range cases {
		va, err := Parse(tc.a)
		if err != nil {
			t.Fatalf("Parse(%q): %v", tc.a, err)
		}
		vb, err := Parse(tc.b)
		if err != nil {
			t.Fatalf("Parse(%q): %v", tc.b, err)
		}
		if got := va.Compare(vb); got != tc.want {
			t.Errorf("%q.Compare(%q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
		if gotRev := vb.Compare(va); gotRev != -tc.want {
			t.Errorf("%q.Compare(%q) = %d, want %d", tc.b, tc.a, gotRev, -tc.want)
		}
	}
}
