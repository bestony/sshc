package hosts

import (
	"bytes"
	"fmt"
	sc "github.com/bestony/sshc/internal/sshconfig"
	"os"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

type Setting struct{ Key, Value string }
type Request struct {
	Command, Alias, Target, Group string
	Tags                          []string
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
		if keys[v.Key] {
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
	p := &Plan{Command: r.Command, Alias: r.Alias, Target: r.Target, tree: c.Tree, Changes: r.Settings}
	if r.Command == "add" {
		for _, s := range r.Tags {
			if !plain(s) || strings.Contains(s, ",") {
				return nil, &Error{"invalid_value", "--tag"}
			}
		}
		if r.Group != "" && !plain(r.Group) {
			return nil, &Error{"invalid_value", "--group"}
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
		if len(r.Tags) > 0 {
			fields = append(fields, encodeField("tags", strings.Join(r.Tags, ",")))
		}
		if r.Group != "" {
			fields = append(fields, encodeField("group", r.Group))
		}
		var rows []string
		if len(fields) > 0 {
			rows = append(rows, metaPrefix+" "+strings.Join(fields, " "))
		}
		rows = append(rows, "Host "+r.Alias)
		for _, v := range r.Settings {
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
	if bytes.Equal(p.Before, p.After) && p.Existed != p.Delete {
		return ""
	}
	lines := func(b []byte) []string {
		if len(b) == 0 {
			return nil
		}
		s := strings.SplitAfter(string(b), "\n")
		if s[len(s)-1] == "" {
			s = s[:len(s)-1]
		}
		return s
	}
	a, b := lines(p.Before), lines(p.After)
	i := 0
	for i < len(a) && i < len(b) && a[i] == b[i] {
		i++
	}
	a = a[i:]
	b = b[i:]
	for len(a) > 0 && len(b) > 0 && a[len(a)-1] == b[len(b)-1] {
		a = a[:len(a)-1]
		b = b[:len(b)-1]
	}
	span := func(n int) string {
		if n == 0 {
			return fmt.Sprintf("%d,0", i)
		}
		if n == 1 {
			return strconv.Itoa(i + 1)
		}
		return fmt.Sprintf("%d,%d", i+1, n)
	}
	var out strings.Builder
	fmt.Fprintf(&out, "--- %s\n+++ %s (after)\n@@ -%s +%s @@\n", p.File, p.File, span(len(a)), span(len(b)))
	emit := func(sign string, items []string) {
		for _, s := range items {
			out.WriteString(sign + s)
			if !strings.HasSuffix(s, "\n") {
				out.WriteString("\n\\ No newline at end of file\n")
			}
		}
	}
	emit("-", a)
	emit("+", b)
	return out.String()
}
