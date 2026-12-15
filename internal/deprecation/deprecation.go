package deprecation

import (
	"fmt"
	"strings"

	"github.com/bestony/sshc/internal/settings"
	"github.com/bestony/sshc/internal/version"
)

// Spec describes a deprecated CLI option and its lifecycle across major versions.
type Spec struct {
	Flag             string
	Replacement      string
	DeprecatedIn     version.SemVer
	RemovedInMajor   int
	CompatUntilMajor int
}

// Option returns the flag name formatted with leading dashes for display.
func (s Spec) Option() string {
	if strings.HasPrefix(s.Flag, "-") {
		return s.Flag
	}
	return "--" + s.Flag
}

// Validate verifies the lifecycle invariants of Spec:
// deprecated parameters are kept until at least MAJOR+1, and their
// compatibility layer is retained for at least one full major version.
func (s Spec) Validate() error {
	if strings.TrimSpace(s.Flag) == "" {
		return fmt.Errorf("deprecation spec requires a non-empty flag")
	}
	if strings.TrimSpace(s.Replacement) == "" {
		return fmt.Errorf("deprecation spec %q requires a replacement", s.Flag)
	}
	if s.DeprecatedIn.Major < 0 {
		return fmt.Errorf("deprecation spec %q has invalid DeprecatedIn major %d", s.Flag, s.DeprecatedIn.Major)
	}
	if s.RemovedInMajor < s.DeprecatedIn.Major+1 {
		return fmt.Errorf("deprecation spec %q must keep flag until at least major %d (got %d)",
			s.Flag, s.DeprecatedIn.Major+1, s.RemovedInMajor)
	}
	if s.CompatUntilMajor < s.RemovedInMajor {
		return fmt.Errorf("deprecation spec %q must retain compat layer for at least one major version (>= %d, got %d)",
			s.Flag, s.RemovedInMajor, s.CompatUntilMajor)
	}
	return nil
}

// Evaluation describes whether a deprecated option is active in the current run.
type Evaluation struct {
	Active    bool
	ViaCompat bool
}

// Evaluate determines whether spec is accepted under the current version and settings.
func Evaluate(current version.SemVer, cfg settings.Settings, spec Spec) Evaluation {
	if current.Major < spec.RemovedInMajor {
		return Evaluation{Active: true, ViaCompat: false}
	}
	if current.Major <= spec.CompatUntilMajor && cfg.Compat > 0 && cfg.Compat == spec.DeprecatedIn.Major {
		return Evaluation{Active: true, ViaCompat: true}
	}
	return Evaluation{Active: false, ViaCompat: false}
}

// DeprecatedOptionError is returned when policy is deprecated=error and a deprecated option is used.
type DeprecatedOptionError struct {
	Spec      Spec
	ViaCompat bool
}

func (e *DeprecatedOptionError) Error() string {
	if e.ViaCompat {
		return fmt.Sprintf("option %s was removed in v%d and is disallowed under deprecated=error; use %s instead",
			e.Spec.Option(), e.Spec.RemovedInMajor, e.Spec.Replacement)
	}
	return fmt.Sprintf("option %s is deprecated and disallowed under deprecated=error; use %s instead",
		e.Spec.Option(), e.Spec.Replacement)
}

// Tracker deduplicates deprecation warnings per invocation without shared global state.
type Tracker struct {
	warned map[string]struct{}
}

// NewTracker creates an isolated per-invocation deprecation tracker.
func NewTracker() *Tracker {
	return &Tracker{warned: make(map[string]struct{})}
}

// Check applies the effective deprecated policy to a triggered active option.
// It returns shouldWarn=true at most once per distinct option per Tracker instance.
func (t *Tracker) Check(spec Spec, eval Evaluation, policy settings.DeprecatedPolicy) (bool, error) {
	if !eval.Active {
		return false, nil
	}
	switch policy {
	case settings.PolicyError:
		return false, &DeprecatedOptionError{Spec: spec, ViaCompat: eval.ViaCompat}
	case settings.PolicySilent:
		return false, nil
	default:
		key := spec.Option()
		if _, seen := t.warned[key]; seen {
			return false, nil
		}
		t.warned[key] = struct{}{}
		return true, nil
	}
}
