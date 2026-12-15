package deprecation

import (
	"errors"
	"testing"

	"github.com/bestony/sshc/internal/settings"
	"github.com/bestony/sshc/internal/version"
)

func mustSemVer(t *testing.T, raw string) version.SemVer {
	t.Helper()
	v, err := version.Parse(raw)
	if err != nil {
		t.Fatalf("Parse(%q): %v", raw, err)
	}
	return v
}

func TestSpecValidate(t *testing.T) {
	valid := Spec{
		Flag:             "legacy-format",
		Replacement:      "--output",
		DeprecatedIn:     mustSemVer(t, "1.2.0"),
		RemovedInMajor:   2,
		CompatUntilMajor: 2,
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid spec failed: %v", err)
	}

	invalid := []Spec{
		{Flag: "", Replacement: "--output", DeprecatedIn: mustSemVer(t, "1.0.0"), RemovedInMajor: 2, CompatUntilMajor: 2},
		{Flag: "old", Replacement: "", DeprecatedIn: mustSemVer(t, "1.0.0"), RemovedInMajor: 2, CompatUntilMajor: 2},
		{Flag: "old", Replacement: "--new", DeprecatedIn: mustSemVer(t, "1.2.0"), RemovedInMajor: 1, CompatUntilMajor: 2},
		{Flag: "old", Replacement: "--new", DeprecatedIn: mustSemVer(t, "1.2.0"), RemovedInMajor: 2, CompatUntilMajor: 1},
	}
	for i, s := range invalid {
		if err := s.Validate(); err == nil {
			t.Errorf("invalid[%d] unexpectedly succeeded", i)
		}
	}
}

func TestEvaluateLifecycleAcrossMajors(t *testing.T) {
	spec := Spec{
		Flag:             "legacy-format",
		Replacement:      "--output",
		DeprecatedIn:     mustSemVer(t, "1.2.0"),
		RemovedInMajor:   2,
		CompatUntilMajor: 2,
	}

	cases := []struct {
		name      string
		ver       string
		compat    int
		wantAct   bool
		wantComp  bool
	}{
		{"v1_default", "1.2.0", 0, true, false},
		{"v1_preconfigured_compat1", "1.5.0", 1, true, false},
		{"v2_removed_by_default", "2.0.0", 0, false, false},
		{"v2_restored_with_compat1", "2.0.0", 1, true, true},
		{"v2_minor_restored_with_compat1", "2.4.1", 1, true, true},
		{"v3_expired_without_compat", "3.0.0", 0, false, false},
		{"v3_expired_even_with_compat1", "3.0.0", 1, false, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Evaluate(mustSemVer(t, tc.ver), settings.Settings{Deprecated: settings.PolicyWarn, Compat: tc.compat}, spec)
			if got.Active != tc.wantAct || got.ViaCompat != tc.wantComp {
				t.Fatalf("Evaluate(%s, compat=%d) = %+v, want active=%v viaCompat=%v",
					tc.ver, tc.compat, got, tc.wantAct, tc.wantComp)
			}
		})
	}
}

func TestTrackerPoliciesAndDeduplication(t *testing.T) {
	specA := Spec{
		Flag:             "legacy-a",
		Replacement:      "--new-a",
		DeprecatedIn:     mustSemVer(t, "1.1.0"),
		RemovedInMajor:   2,
		CompatUntilMajor: 2,
	}
	specB := Spec{
		Flag:             "legacy-b",
		Replacement:      "--new-b",
		DeprecatedIn:     mustSemVer(t, "1.1.0"),
		RemovedInMajor:   2,
		CompatUntilMajor: 2,
	}
	eval := Evaluation{Active: true, ViaCompat: false}

	tr := NewTracker()
	warn, err := tr.Check(specA, eval, settings.PolicyWarn)
	if err != nil || !warn {
		t.Fatalf("first warn = %v, %v; want true, nil", warn, err)
	}
	warn, err = tr.Check(specA, eval, settings.PolicyWarn)
	if err != nil || warn {
		t.Fatalf("duplicate warn = %v, %v; want false, nil", warn, err)
	}
	warn, err = tr.Check(specB, eval, settings.PolicyWarn)
	if err != nil || !warn {
		t.Fatalf("distinct flag warn = %v, %v; want true, nil", warn, err)
	}

	warn, err = NewTracker().Check(specA, eval, settings.PolicySilent)
	if err != nil || warn {
		t.Fatalf("silent = %v, %v; want false, nil", warn, err)
	}

	warn, err = NewTracker().Check(specA, Evaluation{Active: true, ViaCompat: true}, settings.PolicyError)
	var depErr *DeprecatedOptionError
	if warn || !errors.As(err, &depErr) || !depErr.ViaCompat || depErr.Spec.Flag != "legacy-a" {
		t.Fatalf("error policy = %v, %v; want DeprecatedOptionError", warn, err)
	}
}
