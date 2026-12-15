package hosts

import (
	"strings"
	"unicode"

	sc "github.com/bestony/sshc/internal/sshconfig"
)

func isAccumulativeKey(key string) bool {
	spec, ok := showRegistry.LookupEffective(key)
	return ok && (spec.Kind == sc.ValueAccumulate || spec.Kind == sc.ValueSendEnv)
}

func validateBaseSetting(a Setting) (Setting, error) {
	if a.Key == "" ||
		strings.IndexFunc(a.Key, unicode.IsControl) >= 0 ||
		strings.IndexFunc(a.Key, unicode.IsSpace) >= 0 ||
		strings.ContainsAny(a.Key, "=\"'#") {
		return a, &Error{"read_failed", a.Key}
	}
	if !plain(a.Value) {
		return a, &Error{"read_failed", a.Key}
	}
	key := a.Key
	if spec, ok := showRegistry.Lookup(a.Key); ok {
		if spec.Kind == sc.ValueControl {
			return a, &Error{"read_failed", a.Key}
		}
		key = spec.EffectiveCanonical()
	}
	if strings.EqualFold(key, "HostName") {
		return a, &Error{"read_failed", "HostName"}
	}
	d := sc.ParseBytes("", []byte(key+" "+a.Value))
	parsed := d.AllDirectives()
	if len(parsed) != 1 || parsed[0].Invalid || parsed[0].Spec.Kind == sc.ValueControl || parsed[0].InlineComment != "" {
		return a, &Error{"read_failed", key}
	}
	return Setting{Key: key, Value: a.Value}, nil
}

// ExtractTemplateOptions reads direct, valid, non-control, non-HostName options from the
// concrete Host block matching alias, excluding # sshc: metadata and inherited Host * / Match
// directives. Accumulative directives (such as IdentityFile or LocalForward) keep all
// occurrences in order; single-value directives keep the first effective occurrence.
// Known directives are canonicalized; valid unknown directives (e.g. UseKeychain) retain
// their original keyword.
func (c *Catalog) ExtractTemplateOptions(alias string) ([]Setting, error) {
	for _, diag := range c.Tree.Diagnostics {
		switch diag.Code {
		case sc.ErrIncludeCycle, sc.ErrIncludeDepthExceeded, sc.ErrFilePermissionDenied, sc.ErrFileReadError:
			return nil, &Error{"read_failed", diag.Pos.String()}
		}
	}
	if !concrete(alias) {
		return nil, &Error{"invalid_usage", alias}
	}
	b, err := c.Find(alias)
	if err != nil {
		return nil, err
	}

	out := []Setting{}
	seenSingle := make(map[string]bool)
	for _, n := range b.body {
		dir, ok := n.(*sc.Directive)
		if !ok || dir.Invalid || dir.Spec.Kind == sc.ValueControl {
			continue
		}
		key := dir.RawKeyword
		if !dir.Unknown && dir.CanonicalKey != "" {
			key = dir.CanonicalKey
		}
		if strings.EqualFold(key, "HostName") {
			continue
		}
		val := dir.RawValue
		if !plain(val) {
			continue
		}
		accum := !dir.Unknown && (dir.Spec.Kind == sc.ValueAccumulate || dir.Spec.Kind == sc.ValueSendEnv)
		if !accum {
			lk := strings.ToLower(key)
			if seenSingle[lk] {
				continue
			}
			seenSingle[lk] = true
		}
		out = append(out, Setting{Key: key, Value: val})
	}
	return out, nil
}

// mergeAddSettings validates base options (from a named template or --like host) and merges
// CLI override settings on top of them using case-insensitive canonical keys.
// CLI HostName is emitted first; overridden keys replace all base occurrences in-place
// (including accumulative directives like IdentityFile); remaining CLI options are appended.
func mergeAddSettings(base, overrides []Setting) ([]Setting, error) {
	validBase := make([]Setting, 0, len(base))
	for _, s := range base {
		v, err := validateBaseSetting(s)
		if err != nil {
			return nil, err
		}
		validBase = append(validBase, v)
	}

	byKey := make(map[string][]Setting, len(overrides))
	overrideOrder := make([]string, 0, len(overrides))
	for _, s := range overrides {
		lk := strings.ToLower(s.Key)
		if _, exists := byKey[lk]; !exists {
			overrideOrder = append(overrideOrder, lk)
		}
		byKey[lk] = append(byKey[lk], s)
	}

	out := make([]Setting, 0, len(validBase)+len(overrides))
	emitted := make(map[string]bool, len(byKey))

	if vals, ok := byKey["hostname"]; ok {
		out = append(out, vals...)
		emitted["hostname"] = true
	}

	for _, b := range validBase {
		lk := strings.ToLower(b.Key)
		if vals, overridden := byKey[lk]; overridden {
			if !emitted[lk] {
				out = append(out, vals...)
				emitted[lk] = true
			}
			continue
		}
		out = append(out, b)
	}

	for _, lk := range overrideOrder {
		if !emitted[lk] {
			out = append(out, byKey[lk]...)
			emitted[lk] = true
		}
	}

	return out, nil
}

