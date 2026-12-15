package sshconfig

import (
	"slices"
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
