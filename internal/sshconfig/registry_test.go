package sshconfig

import (
	"slices"
	"strings"
	"testing"
)

func TestCompletableDirectivesAndEnums(t *testing.T) {
	dirs := CompletableDirectives()
	if len(dirs) == 0 {
		t.Fatal("CompletableDirectives returned empty slice")
	}

	names := make([]string, len(dirs))
	for i, d := range dirs {
		if d.Kind == ValueControl {
			t.Errorf("control directive %q leaked into CompletableDirectives", d.CanonicalName)
		}
		if d.Deprecated {
			t.Errorf("deprecated directive %q leaked into CompletableDirectives", d.CanonicalName)
		}
		if d.CompletionKind == ValueCompleteEnum {
			if len(d.EnumValues) == 0 {
				t.Errorf("enum directive %q has empty EnumValues", d.CanonicalName)
			}
			if !slices.IsSorted(d.EnumValues) {
				t.Errorf("enum directive %q EnumValues not sorted: %v", d.CanonicalName, d.EnumValues)
			}
		}
		names[i] = d.CanonicalName
	}
	if !slices.IsSorted(names) {
		t.Fatalf("CompletableDirectives not sorted: %v", names)
	}
	for _, want := range []string{"StrictHostKeyChecking", "ForwardAgent", "HostName", "IdentityFile", "ProxyJump", "ServerAliveInterval"} {
		if !slices.Contains(names, want) {
			t.Errorf("CompletableDirectives missing %q", want)
		}
	}
	for _, forbid := range []string{"Host", "Match", "Include", "IgnoreUnknown", "ChallengeResponseAuthentication", "UseRsh"} {
		if slices.Contains(names, forbid) {
			t.Errorf("CompletableDirectives unexpectedly contains %q", forbid)
		}
	}

	// StrictHostKeyChecking enum values
	spec, ok := LookupEffectiveDirective("stricthostkeychecking")
	if !ok || spec.CanonicalName != "StrictHostKeyChecking" || spec.CompletionKind != ValueCompleteEnum {
		t.Fatalf("StrictHostKeyChecking spec = %+v ok=%v", spec, ok)
	}
	if want := []string{"accept-new", "ask", "no", "off", "yes"}; !slices.Equal(spec.EnumValues, want) {
		t.Fatalf("StrictHostKeyChecking enums = %v, want %v", spec.EnumValues, want)
	}

	// Deprecated alias resolves to canonical spec with its enum values
	aliasSpec, ok := LookupEffectiveDirective("ChallengeResponseAuthentication")
	if !ok || aliasSpec.CanonicalName != "KbdInteractiveAuthentication" || aliasSpec.CompletionKind != ValueCompleteEnum || !slices.Equal(aliasSpec.EnumValues, []string{"no", "yes"}) {
		t.Fatalf("alias lookup failed: %+v ok=%v", aliasSpec, ok)
	}

	// File and ProxyJump kinds
	for _, key := range []string{"IdentityFile", "CertificateFile", "UserKnownHostsFile", "GlobalKnownHostsFile", "RevokedHostKeys"} {
		s, ok := LookupEffectiveDirective(key)
		if !ok || s.CompletionKind != ValueCompleteFile {
			t.Errorf("%s expected ValueCompleteFile, got %+v ok=%v", key, s, ok)
		}
	}
	if s, ok := LookupEffectiveDirective("ProxyJump"); !ok || s.CompletionKind != ValueCompleteHostOrNone {
		t.Fatalf("ProxyJump expected ValueCompleteHostOrNone, got %+v ok=%v", s, ok)
	}
	if _, ok := LookupEffectiveDirective("NoSuchDirective"); ok {
		t.Fatal("unknown directive unexpectedly resolved")
	}
}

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
		{"ForwardAgent", []string{"no", "yes"}, true},
		{"Compression", []string{"no", "yes"}, false},
		{"StrictHostKeyChecking", []string{"accept-new", "ask", "no", "off", "yes"}, false},
		{"AddressFamily", []string{"any", "inet", "inet6"}, false},
		{"ControlMaster", []string{"ask", "auto", "autoask", "no", "yes"}, false},
		{"ControlPersist", []string{"no", "yes"}, true},
		{"IdentityAgent", []string{"SSH_AUTH_SOCK", "none"}, true},
		{"RequestTTY", []string{"auto", "force", "no", "yes"}, false},
		{"LogLevel", []string{"DEBUG", "DEBUG1", "DEBUG2", "DEBUG3", "ERROR", "FATAL", "INFO", "QUIET", "VERBOSE"}, false},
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
	if again.EnumValues[0] != "no" {
		t.Fatalf("registry enum slice mutated: %v", again.EnumValues)
	}
}
