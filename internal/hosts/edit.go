package hosts

import (
	"os"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/bestony/sshc/internal/safewrite"
	sc "github.com/bestony/sshc/internal/sshconfig"
)

type Setting struct{ Key, Value string }
type Request struct {
	Command, Alias, Target, Group string
	GroupSet                      bool
	Tags                          []string
	AddTags                       []string
	RemoveTags                    []string
	UnsetGroup                    bool
	BaseSettings                  []Setting
	Settings                      []Setting
	Split, AllAliases, Force      bool
}
type Plan struct {
	Command, Alias, Target, File, Canonical string
	Before, After                           []byte
	Existed, Delete                         bool
	Lines, BeforeStar                       int
	Changes                                 []Setting
	Old                                     []string
	ResultTags                              []string
	ResultGroup                             string
	tree                                    *sc.ConfigTree
	undoID                                  string
	info                                    os.FileInfo
	permissions                             string
}

func plain(s string) bool { return s != "" && strings.IndexFunc(s, unicode.IsControl) < 0 }
func concrete(s string) bool {
	return plain(s) && !strings.HasPrefix(s, "-") && !strings.ContainsAny(s, "*!?#=\\\"'") && strings.IndexFunc(s, unicode.IsSpace) < 0
}

func validateSetting(a Setting, unset, force bool) (Setting, error) {
	spec, ok := showRegistry.Lookup(a.Key)
	if !ok || spec.Kind == sc.ValueControl {
		return a, &Error{"invalid_usage", a.Key}
	}
	a.Key = spec.EffectiveCanonical()
	if unset {
		return a, nil
	}
	if !plain(a.Value) {
		return a, &Error{"invalid_value", a.Key}
	}
	if a.Key == "Port" && !force {
		n, e := strconv.ParseUint(a.Value, 10, 16)
		if e != nil || n == 0 {
			return a, &Error{"invalid_value", "Port"}
		}
	}
	d := sc.ParseBytes("", []byte(a.Key+" "+a.Value))
	parsed := d.AllDirectives()
	if len(parsed) != 1 || parsed[0].Invalid || parsed[0].InlineComment != "" {
		return a, &Error{"invalid_value", a.Key}
	}
	return a, nil
}

type blockText struct {
	header      *sc.Directive
	body        []sc.Node
	eol, indent string
}

func shape(b *Block) blockText {
	h := b.Section.Header
	t := blockText{header: h, eol: h.Format.LineEnding, indent: "    "}
	end := 0
	for i, n := range b.body {
		switch v := n.(type) {
		case *sc.Directive:
			end = i + 1
		case *sc.CommentLine:
			if v.Format.Indent != "" {
				end = i + 1
			}
		}
	}
	t.body = b.body[:end]
	if t.eol == "" {
		t.eol = documentEnding(b.Doc)
	}
	for _, n := range t.body {
		if _, ok := n.(*sc.Directive); ok {
			t.indent = n.RawFormat().Indent
			break
		}
	}
	return t
}
func documentEnding(d *sc.Document) string {
	for _, s := range d.Sections {
		if s.Header != nil && s.Header.Format.LineEnding != "" {
			return s.Header.Format.LineEnding
		}
		for _, n := range s.Nodes {
			if eol := n.RawFormat().LineEnding; eol != "" {
				return eol
			}
		}
	}
	return "\n"
}
func prefix(d *sc.Directive) string { return d.Format.Indent + d.RawKeyword + d.Format.Separator }
func replaceValue(d *sc.Directive, v string) string {
	return prefix(d) + v + d.Format.TrailingWS + d.InlineComment + d.Format.LineEnding
}
func lineOffset(d *sc.Document, line int) int {
	at := 0
	if d.HasBOM {
		at = 3
	}
	for _, s := range d.Sections {
		if s.Header != nil {
			if s.Header.Pos().Line == line {
				return at
			}
			at += len(s.Header.RawLine())
		}
		for _, n := range s.Nodes {
			if n.Pos().Line == line {
				return at
			}
			at += len(n.RawLine())
		}
	}
	return at
}
func joinLines(a, b, eol string) string {
	if a != "" && b != "" && !strings.HasSuffix(a, "\n") && !strings.HasSuffix(a, "\r") {
		return a + eol + b
	}
	return a + b
}

func (t blockText) render(header string, settings []Setting, unset bool) (string, []string) {
	replacements := map[string]int{}
	old := make([]string, len(settings))
	seen := make([]bool, len(settings))
	for i, s := range settings {
		replacements[s.Key] = i
	}
	var body strings.Builder
	body.WriteString(header)
	for _, n := range t.body {
		d, ok := n.(*sc.Directive)
		if !ok {
			body.WriteString(n.RawLine())
			continue
		}
		i, edit := replacements[d.CanonicalKey]
		if !edit {
			body.WriteString(n.RawLine())
			continue
		}
		if seen[i] {
			if !unset && d.Spec.Kind != sc.ValueAccumulate && d.Spec.Kind != sc.ValueSendEnv {
				body.WriteString(n.RawLine())
			}
			continue
		}
		seen[i] = true
		old[i] = d.RawValue
		if !unset {
			body.WriteString(replaceValue(d, settings[i].Value))
		}
	}
	out := body.String()
	for i, s := range settings {
		if !unset && !seen[i] {
			out = joinLines(out, t.indent+s.Key+" "+s.Value+t.eol, t.eol)
		}
	}
	return out, old
}

func (c *Catalog) Plan(r Request) (*Plan, error) {
	for _, diag := range c.Tree.Diagnostics {
		switch diag.Code {
		case sc.ErrIncludeCycle, sc.ErrIncludeDepthExceeded, sc.ErrFilePermissionDenied, sc.ErrFileReadError:
			return nil, &Error{"read_failed", diag.Pos.String()}
		}
	}
	if !concrete(r.Alias) {
		return nil, &Error{"invalid_usage", r.Alias}
	}
	if r.Split && r.AllAliases {
		return nil, &Error{"invalid_usage", "--split / --all-aliases"}
	}
	keys := map[string]bool{}
	for i, s := range r.Settings {
		v, e := validateSetting(s, r.Command == "unset", r.Force)
		if e != nil {
			return nil, e
		}
		if keys[v.Key] && !(r.Command == "add" && isAccumulativeKey(v.Key)) {
			return nil, &Error{"invalid_usage", v.Key}
		}
		keys[v.Key] = true
		r.Settings[i] = v
	}
	if r.Command == "add" {
		r.Target = r.Alias
	}
	if r.Command == "add" || r.Command == "cp" || r.Command == "rename" {
		if !concrete(r.Target) {
			return nil, &Error{"invalid_usage", r.Target}
		}
		if len(c.byAlias[r.Target]) > 0 {
			return nil, &Error{"host_exists", r.Target}
		}
	}
	var normAddTags []string
	if r.Command == "tag" {
		if len(r.AddTags)+len(r.RemoveTags) == 0 {
			return nil, &Error{"invalid_usage", "tag"}
		}
		normAddTags = make([]string, 0, len(r.AddTags))
		for _, s := range r.AddTags {
			norm, err := NormalizeTag(s)
			if err != nil {
				return nil, err
			}
			normAddTags = append(normAddTags, norm)
		}
		for _, s := range r.RemoveTags {
			if err := ValidateFilterTag(s); err != nil {
				return nil, err
			}
		}
		for _, addTag := range normAddTags {
			for _, rmTag := range r.RemoveTags {
				if strings.EqualFold(addTag, rmTag) {
					return nil, &Error{"invalid_usage", "--add / --rm"}
				}
			}
		}
	}
	if r.Command == "group" {
		if r.UnsetGroup {
			if r.GroupSet || r.Group != "" {
				return nil, &Error{"invalid_usage", "--unset"}
			}
		} else {
			if !r.GroupSet && r.Group == "" {
				return nil, &Error{"invalid_usage", "group"}
			}
			if _, err := ValidateGroup(r.Group); err != nil {
				return nil, err
			}
		}
	}
	p := &Plan{Command: r.Command, Alias: r.Alias, Target: r.Target, tree: c.Tree, Changes: r.Settings}
	if r.Command == "add" {
		normalizedTags := make([]string, 0, len(r.Tags))
		seenTags := make(map[string]bool, len(r.Tags))
		for _, s := range r.Tags {
			norm, err := NormalizeTag(s)
			if err != nil {
				return nil, err
			}
			if !seenTags[norm] {
				seenTags[norm] = true
				normalizedTags = append(normalizedTags, norm)
			}
		}
		if r.GroupSet || r.Group != "" {
			if _, err := ValidateGroup(r.Group); err != nil {
				return nil, err
			}
		}
		effectiveSettings := r.Settings
		if len(r.BaseSettings) > 0 {
			merged, err := mergeAddSettings(r.BaseSettings, r.Settings)
			if err != nil {
				return nil, err
			}
			effectiveSettings = merged
			p.Changes = merged
		}
		doc := c.Tree.Root
		if doc == nil {
			doc = sc.ParseBytes(c.Tree.RootPath, nil)
		}
		p.File = doc.Path
		p.Canonical = doc.Canonical
		p.Before = doc.Bytes()
		p.Existed = c.Tree.Exists
		eol := documentEnding(doc)
		var fields []string
		if len(normalizedTags) > 0 {
			fields = append(fields, encodeField("tags", strings.Join(normalizedTags, ",")))
		}
		if r.Group != "" {
			fields = append(fields, encodeField("group", r.Group))
		}
		var rows []string
		if len(fields) > 0 {
			rows = append(rows, metaPrefix+" "+strings.Join(fields, " "))
		}
		rows = append(rows, "Host "+r.Alias)
		for _, v := range effectiveSettings {
			rows = append(rows, "    "+v.Key+" "+v.Value)
		}
		at := len(p.Before)
		for i, s := range doc.Sections {
			if s.Kind == sc.SectionHost && len(s.Patterns) == 1 && s.Patterns[0].Raw == "*" {
				p.BeforeStar = s.Header.Pos().Line
				line := p.BeforeStar
				if i > 0 {
					line -= len(trailingComments(doc.Sections[i-1].Nodes))
				}
				at = lineOffset(doc, line)
				break
			}
		}
		left := string(p.Before[:at])
		block := strings.Join(rows, eol) + eol
		if doc.HasBOM && at == 3 {
			left += block
		} else {
			left = joinHost(left, block, eol)
		}
		p.After = []byte(left + string(p.Before[at:]))
		return p, nil
	}
	b, e := c.Find(r.Alias)
	if e != nil {
		return nil, e
	}
	if (r.Command == "tag" || r.Command == "group") && b.InvalidMeta {
		return nil, &Error{"invalid_meta", b.invalidMetaPos.String()}
	}
	shared := len(b.Section.Patterns) > 1
	if shared && !r.Split && !r.AllAliases {
		return nil, &Error{"multi_alias_block", r.Alias}
	}
	if r.Split {
		for _, pat := range b.Section.Patterns {
			if pat.Negated || pat.HasWildcard {
				return nil, &Error{"invalid_usage", "--split"}
			}
		}
	}
	p.File = b.Doc.Path
	p.Canonical = b.Doc.Canonical
	p.Before = b.Doc.Bytes()
	p.Existed = true
	t := shape(b)
	start := lineOffset(b.Doc, t.header.Pos().Line)
	orig, _ := t.render(t.header.RawLine(), nil, false)
	end := start + len(orig)
	p.Lines = 1 + len(t.body)
	var updated string
	switch r.Command {
	case "rm":
		var ordinary strings.Builder
		for _, n := range b.prelude {
			start -= len(n.RawLine())
			if isMeta(n) {
				p.Lines++
			} else {
				ordinary.WriteString(n.RawLine())
			}
		}
		updated = ordinary.String()
	case "rename":
		updated, _ = t.render(replaceValue(t.header, r.Target), nil, false)
	case "cp":
		copy, _ := t.render(replaceValue(t.header, r.Target), r.Settings, false)
		if b.effective != nil {
			copy = b.effective.RawLine() + copy
		}
		updated = joinHost(orig, copy, t.eol)
	case "set", "unset":
		updated, p.Old = t.render(t.header.RawLine(), r.Settings, r.Command == "unset")
		if shared && r.Split && updated != orig {
			others := []string{}
			for i, pat := range b.Section.Patterns {
				if pat.Pattern != r.Alias {
					others = append(others, t.header.Args[i].Raw)
				}
			}
			original := ""
			if len(others) > 0 {
				original, _ = t.render(replaceValue(t.header, strings.Join(others, " ")), nil, false)
			}
			selected, _ := t.render(replaceValue(t.header, r.Alias), r.Settings, r.Command == "unset")
			if original != "" {
				keepKnock := splitPreservesKnock(b, r)
				var org []string
				for _, f := range b.fields {
					switch f.key {
					case "tags", "group", "desc":
						org = append(org, f.raw)
					case "knock", "knock-delay":
						if keepKnock {
							org = append(org, f.raw)
						}
					}
				}
				if len(org) > 0 {
					selected = t.header.Format.Indent + metaPrefix + " " + strings.Join(org, " ") + t.eol + selected
				}
			}
			updated = joinHost(original, selected, t.eol)
		}
	case "tag":
		resultTags := make([]string, 0, len(b.Tags)+len(normAddTags))
		for _, existing := range b.Tags {
			removed := false
			for _, rmTag := range r.RemoveTags {
				if strings.EqualFold(existing, rmTag) {
					removed = true
					break
				}
			}
			if !removed {
				resultTags = append(resultTags, existing)
			}
		}
		for _, addTag := range normAddTags {
			exists := false
			for _, cur := range resultTags {
				if strings.EqualFold(cur, addTag) {
					exists = true
					break
				}
			}
			if !exists {
				resultTags = append(resultTags, addTag)
			}
		}
		p.ResultTags = resultTags
		if slices.Equal(b.Tags, resultTags) {
			p.After = p.Before
			return p, nil
		}
		val := strings.Join(resultTags, ",")
		removeKey := len(resultTags) == 0
		if shared && r.Split {
			p.After = spliceSplitMeta(p.Before, b, t, start, end, r.Alias, "tags", val, removeKey)
			return p, nil
		}
		p.After = spliceMeta(p.Before, b, t, "tags", val, removeKey)
		return p, nil
	case "group":
		resultGroup := r.Group
		if r.UnsetGroup {
			resultGroup = ""
		}
		p.ResultGroup = resultGroup
		if b.Group == resultGroup {
			p.After = p.Before
			return p, nil
		}
		removeKey := resultGroup == ""
		if shared && r.Split {
			p.After = spliceSplitMeta(p.Before, b, t, start, end, r.Alias, "group", resultGroup, removeKey)
			return p, nil
		}
		p.After = spliceMeta(p.Before, b, t, "group", resultGroup, removeKey)
		return p, nil
	default:
		return nil, &Error{"invalid_usage", r.Command}
	}
	// Removing the last directive can expose an orphan just before the next Host.
	if r.Command == "unset" && updated != orig && b.followedByHost && len(t.body) == len(b.body) && endsInMetadata(updated) {
		updated = joinLines(updated, t.eol, t.eol)
	}
	p.After = slices.Concat(p.Before[:start], []byte(updated), p.Before[end:])
	return p, nil
}

// Diff emits a unified hunk after trimming the common prefix and suffix.
func (p *Plan) Diff() string {
	return safewrite.UnifiedDiff(p.File, p.Before, p.After, p.Existed, p.Delete)
}

func updateMetaFields(existing []metaField, key, value string, remove bool) []string {
	out := make([]string, 0, len(existing)+1)
	replaced := false
	for _, f := range existing {
		if f.key == key {
			if !remove {
				out = append(out, encodeField(key, value))
			}
			replaced = true
			continue
		}
		out = append(out, f.raw)
	}
	if !remove && !replaced {
		out = append(out, encodeField(key, value))
	}
	return out
}

func spliceMeta(before []byte, b *Block, t blockText, key, value string, remove bool) []byte {
	fields := updateMetaFields(b.fields, key, value, remove)
	headerStart := lineOffset(b.Doc, t.header.Pos().Line)
	if b.effective != nil {
		if len(fields) > 0 {
			metaStart := lineOffset(b.Doc, b.effective.Pos().Line)
			metaEnd := metaStart + len(b.effective.RawLine())
			metaEOL := b.effective.Format.LineEnding
			if metaEOL == "" {
				metaEOL = t.eol
			}
			newMeta := b.effective.Format.Indent + metaPrefix + " " + strings.Join(fields, " ") + metaEOL
			return slices.Concat(before[:metaStart], []byte(newMeta), before[metaEnd:])
		}
		// Removing the last key clears all candidate # sshc: lines in the prelude
		// so shadowed duplicate lines cannot resurface, while keeping ordinary comments intact.
		preludeStart := headerStart
		var ordinary strings.Builder
		for _, n := range b.prelude {
			preludeStart -= len(n.RawLine())
			if !isMeta(n) {
				ordinary.WriteString(n.RawLine())
			}
		}
		return slices.Concat(before[:preludeStart], []byte(ordinary.String()), before[headerStart:])
	}
	if len(fields) == 0 {
		return before
	}
	inserted := t.header.Format.Indent + metaPrefix + " " + strings.Join(fields, " ") + t.eol
	return slices.Concat(before[:headerStart], []byte(inserted), before[headerStart:])
}

func spliceSplitMeta(before []byte, b *Block, t blockText, headerStart, headerEnd int, alias, key, value string, remove bool) []byte {
	others := remainingAliases(b, t.header, alias)
	if len(others) == 0 {
		return spliceMeta(before, b, t, key, value, remove)
	}
	original, _ := t.render(replaceValue(t.header, strings.Join(others, " ")), nil, false)
	selected, _ := t.render(replaceValue(t.header, alias), nil, false)
	var orgExisting []metaField
	for _, f := range b.fields {
		switch f.key {
		case "tags", "group", "desc":
			orgExisting = append(orgExisting, f)
		}
	}
	splitFields := updateMetaFields(orgExisting, key, value, remove)
	if len(splitFields) > 0 {
		selected = t.header.Format.Indent + metaPrefix + " " + strings.Join(splitFields, " ") + t.eol + selected
	}
	updated := joinHost(original, selected, t.eol)
	return slices.Concat(before[:headerStart], []byte(updated), before[headerEnd:])
}
