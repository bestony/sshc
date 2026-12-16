package hosts

import (
	"slices"
	"strings"
	"unicode"

	sc "github.com/bestony/sshc/internal/sshconfig"
)

// LikeSource holds the direct options, metadata, and source document extracted from a
// concrete Host block for `sshc add --like`.
type LikeSource struct {
	Alias         string
	File          string
	Doc           *sc.Document
	Options       []Setting
	FirstHostName string
	Tags          []string
	Group         string
}

func isAccumulativeKey(key string) bool {
	spec, ok := showRegistry.LookupEffective(key)
	return ok && (spec.Kind == sc.ValueAccumulate || spec.Kind == sc.ValueSendEnv)
}

func validateBaseSetting(a Setting, allowHostName bool) (Setting, error) {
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
	if !allowHostName && strings.EqualFold(key, "HostName") {
		return a, &Error{"read_failed", "HostName"}
	}
	d := sc.ParseBytes("", []byte(key+" "+a.Value))
	parsed := d.AllDirectives()
	if len(parsed) != 1 || parsed[0].Invalid || parsed[0].Spec.Kind == sc.ValueControl || parsed[0].InlineComment != "" {
		return a, &Error{"read_failed", key}
	}
	return Setting{Key: key, Value: a.Value}, nil
}

func extractDirectOptions(b *Block, includeHostName bool) ([]Setting, string) {
	out := []Setting{}
	firstHostName := ""
	for _, n := range b.body {
		dir, ok := n.(*sc.Directive)
		if !ok || dir.Invalid || dir.Spec.Kind == sc.ValueControl {
			continue
		}
		key := dir.RawKeyword
		if !dir.Unknown && dir.CanonicalKey != "" {
			key = dir.CanonicalKey
		}
		isHostName := strings.EqualFold(key, "HostName")
		if isHostName && !includeHostName {
			continue
		}
		val := dir.RawValue
		if !plain(val) {
			continue
		}
		if isHostName && firstHostName == "" {
			firstHostName = val
		}
		out = append(out, Setting{Key: key, Value: val})
	}
	return out, firstHostName
}

// ExtractTemplateOptions reads all direct, valid, non-control, non-HostName options from the
// concrete Host block matching alias in file order, including duplicate occurrences (single-value,
// accumulative, and unknown directives), while excluding # sshc: metadata and inherited Host * /
// Match directives. Known directives are canonicalized; valid unknown directives (e.g. UseKeychain)
// retain their original keyword.
func (c *Catalog) ExtractTemplateOptions(alias string) ([]Setting, error) {
	if err := c.checkTreeErrors(); err != nil {
		return nil, err
	}
	if !concrete(alias) {
		return nil, &Error{"invalid_usage", alias}
	}
	b, err := c.Find(alias)
	if err != nil {
		return nil, err
	}
	opts, _ := extractDirectOptions(b, false)
	return opts, nil
}

// ExtractLikeSource extracts all direct, valid, non-control options (including HostName and
// duplicate/unknown directives) in file order plus source tags, group, and owning document from
// the concrete Host block matching alias. Corrupted effective # sshc: metadata fails with
// invalid_meta.
func (c *Catalog) ExtractLikeSource(alias string) (*LikeSource, error) {
	if err := c.checkTreeErrors(); err != nil {
		return nil, err
	}
	if !concrete(alias) {
		return nil, &Error{"invalid_usage", alias}
	}
	b, err := c.Find(alias)
	if err != nil {
		return nil, err
	}
	if b.InvalidMeta {
		return nil, &Error{"invalid_meta", b.invalidMetaPos.String()}
	}
	opts, firstHostName := extractDirectOptions(b, true)
	return &LikeSource{
		Alias:         alias,
		File:          absCleanPath(b.Doc.Path),
		Doc:           b.Doc,
		Options:       opts,
		FirstHostName: firstHostName,
		Tags:          slices.Clone(b.Tags),
		Group:         b.Group,
	}, nil
}

// mergeAddSettings validates base options (from a named template or --like host) and merges
// CLI override settings on top of them using case-insensitive canonical keys.
// When hostNameFirst is true (named templates), CLI HostName is emitted first; otherwise
// (--like) overridden keys (including HostName) replace all base occurrences in-place at the
// first occurrence and new CLI options are appended to the block end in CLI order.
func mergeAddSettings(base, overrides []Setting, allowBaseHostName, hostNameFirst bool) ([]Setting, error) {
	validBase := make([]Setting, 0, len(base))
	for _, s := range base {
		v, err := validateBaseSetting(s, allowBaseHostName)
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

	if hostNameFirst {
		if vals, ok := byKey["hostname"]; ok {
			out = append(out, vals...)
			emitted["hostname"] = true
		}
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
