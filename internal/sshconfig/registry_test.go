package sshconfig

import (
	"slices"
	"strings"
	"testing"
)

func TestEditableDirectivesAndEnums(t *testing.T) {
	items := EditableDirectives()
	if len(items) == 0 {
		t.Fatal("expected editable directives")
	}

	byKey := make(map[string]DirectiveSpec, len(items))
	for i, spec := range items {
		if spec.Kind == ValueControl {
			t.Fatalf("unexpected control directive %q in EditableDirectives", spec.CanonicalName)
		}
		if spec.Deprecated {
			t.Fatalf("unexpected deprecated directive %q in EditableDirectives", spec.CanonicalName)
		}
		if i > 0 && strings.ToLower(items[i-1].CanonicalName) >= strings.ToLower(spec.CanonicalName) {
			t.Fatalf("EditableDirectives not strictly sorted at %d: %q vs %q", i, items[i-1].CanonicalName, spec.CanonicalName)
		}
		byKey[spec.CanonicalName] = spec
	}

	for _, forbidden := range []string{"Host", "Match", "Include", "IgnoreUnknown", "Protocol", "ChallengeResponseAuthentication"} {
		if _, ok := byKey[forbidden]; ok {
			t.Fatalf("forbidden directive %q exposed by EditableDirectives", forbidden)
		}
	}

	// Verify representative enum metadata and EnumOpen flags.
	checks := []struct {
		name     string
		want     []string
		wantOpen bool
	}{
		{"ForwardAgent", []string{"yes", "no"}, true},
		{"Compression", []string{"yes", "no"}, false},
		{"StrictHostKeyChecking", []string{"yes", "no", "ask", "accept-new", "off"}, false},
		{"AddressFamily", []string{"any", "inet", "inet6"}, false},
		{"ControlMaster", []string{"yes", "no", "ask", "auto", "autoask"}, false},
		{"ControlPersist", []string{"yes", "no"}, true},
		{"RequestTTY", []string{"yes", "no", "force", "auto"}, false},
		{"LogLevel", []string{"QUIET", "FATAL", "ERROR", "INFO", "VERBOSE", "DEBUG", "DEBUG1", "DEBUG2", "DEBUG3"}, false},
	}
	for _, tc := range checks {
		spec, ok := byKey[tc.name]
		if !ok {
			t.Fatalf("missing directive %q", tc.name)
		}
		if !slices.Equal(spec.EnumValues, tc.want) || spec.EnumOpen != tc.wantOpen {
			t.Fatalf("%s = (%v, open=%v), want (%v, open=%v)", tc.name, spec.EnumValues, spec.EnumOpen, tc.want, tc.wantOpen)
		}
	}

	// Mutating returned EnumValues must not affect registry state.
	spec, ok := LookupDirective("Compression")
	if !ok || len(spec.EnumValues) == 0 {
		t.Fatalf("LookupDirective(Compression) = %+v, %v", spec, ok)
	}
	spec.EnumValues[0] = "corrupted"
	again, _ := LookupDirective("Compression")
	if again.EnumValues[0] != "yes" {
		t.Fatalf("registry enum slice mutated: %v", again.EnumValues)
	}
}
