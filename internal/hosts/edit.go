package hosts

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/bestony/sshc/internal/safewrite"
	sc "github.com/bestony/sshc/internal/sshconfig"
)

type Setting struct{ Key, Value string }

// PlanWarning represents a structured, locale-agnostic warning emitted while planning an edit.
type PlanWarning struct {
	Code          string
	Alias         string
	Source        string
	HostName      string
	File          string
	Key           string
	ExistingValue string
	TemplateValue string
}

type Request struct {
	Command, Alias, Target, Group string
	GroupSet                      bool
	Desc                          string
	DescSet                       bool
	TargetFile                    string
	TargetFileSet                 bool
	LikeAlias                     string
	LikeSet                       bool
	TemplateSet                   bool
	HomeDir                       string
	TargetOS                      string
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
	Lines, BeforeStar, CopiedCount          int
	Changes                                 []Setting
	Old                                     []string
	ResultTags                              []string
	ResultGroup                             string
	Warnings                                []PlanWarning
	Verify                                  VerifyOptions
	VerifyWarnings                          []VerifyWarning
	UndoFiles                               []FileMovePlan
	UndoBackups                             []string
	BackupKeep                              int
	tree                                    *sc.ConfigTree
	backupCheckTree                         *sc.ConfigTree
	rootConfig                              string
	loadOpts                                []sc.LoadOption
	undoID          string
	info            os.FileInfo
	permissions     string
	getenv          func(string) string
	userHomeDir     func() (string, error)
	now             func() time.Time
}

func plain(s string) bool { return s != "" && strings.IndexFunc(s, unicode.IsControl) < 0 }
func concrete(s string) bool {
	return plain(s) && !strings.HasPrefix(s, "-") && !strings.ContainsAny(s, "*!?#=\\\"'") && strings.IndexFunc(s, unicode.IsSpace) < 0
}

// ValidateAlias checks that alias is a concrete, non-option Host alias.
func ValidateAlias(alias string) error {
	if !concrete(alias) {
		return &Error{"invalid_usage", alias}
	}
	return nil
}

// ValidateTag checks that a single newly written # sshc: tag value is valid ASCII [A-Za-z0-9._-]+.
func ValidateTag(tag string) error {
	if !IsValidMetaToken(tag) {
		return &Error{"invalid_value", "--tag"}
	}
	return nil
}

// ValidateGroup checks that an optional newly written # sshc: group value is valid ASCII [A-Za-z0-9._-]+.
func ValidateGroup(group string) error {
	if group != "" && !IsValidMetaToken(group) {
		return &Error{"invalid_value", "--group"}
	}
	return nil
}

// ValidateSetting validates and normalizes a single SSH directive key/value pair.
func ValidateSetting(a Setting, unset, force bool) (Setting, error) {
	return validateSetting(a, unset, force)
}

// DirectiveEntry describes an editable directive line inside a Host block.
type DirectiveEntry struct {
	Index        int
	RawKeyword   string
	CanonicalKey string
	RawValue     string
	Unknown      bool
	Line         int
}

// BlockInfo summarizes a single physical Host block for interactive editors.
type BlockInfo struct {
	Alias      string
	File       string
	Line       int
	Patterns   []string
	Shared     bool
	Splittable bool
	Tags       []string
	Group      string
	Directives []DirectiveEntry
}

// PatchOp specifies how an existing directive line is handled in PlanEdit.
type PatchOp uint8

const (
	PatchKeep PatchOp = iota
	PatchUpdate
	PatchDelete
)

// DirectiveChange targets an existing directive in BlockInfo.Directives by Index.
type DirectiveChange struct {
	Index int
	Op    PatchOp
	Value string
}

// EditRequest describes an atomic set of modifications, deletions, and additions on one Host block.
type EditRequest struct {
	Alias      string
	Changes    []DirectiveChange
	Add        []Setting
	Split      bool
	AllAliases bool
	Force      bool
}

// HasAlias reports whether alias is defined in any concrete Host block in the catalog.
func (c *Catalog) HasAlias(alias string) bool {
	return len(c.byAlias[alias]) > 0
}

func editableDirectives(nodes []sc.Node) []*sc.Directive {
	var out []*sc.Directive
	for _, n := range nodes {
		if d, ok := n.(*sc.Directive); ok && d.Spec.Kind != sc.ValueControl {
			out = append(out, d)
		}
	}
	return out
}

// InspectBlock returns read-only block details and ordered directive lines for alias.
func (c *Catalog) InspectBlock(alias string) (*BlockInfo, error) {
	b, err := c.Find(alias)
	if err != nil {
		return nil, err
	}
	t := shape(b)
	patterns := make([]string, 0, len(b.Section.Patterns))
	shared := len(b.Section.Patterns) > 1
	splittable := shared
	for _, pat := range b.Section.Patterns {
		patterns = append(patterns, pat.Raw)
		if pat.Negated || pat.HasWildcard {
			splittable = false
		}
	}
	dirs := editableDirectives(t.body)
	entries := make([]DirectiveEntry, len(dirs))
	for i, d := range dirs {
		entries[i] = DirectiveEntry{
			Index:        i,
			RawKeyword:   d.RawKeyword,
			CanonicalKey: d.CanonicalKey,
			RawValue:     d.RawValue,
			Unknown:      d.Unknown,
			Line:         d.Pos().Line,
		}
	}
	return &BlockInfo{
		Alias:      alias,
		File:       b.Doc.Path,
		Line:       b.Section.Header.Pos().Line,
		Patterns:   patterns,
		Shared:     shared,
		Splittable: splittable,
		Tags:       slices.Clone(b.Tags),
		Group:      b.Group,
		Directives: entries,
	}, nil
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
	if err := c.checkTreeErrors(); err != nil {
		return nil, err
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
	if r.Command == "cp" || r.Command == "rename" {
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
			if _, err := ValidateGroupValue(r.Group); err != nil {
				return nil, err
			}
		}
	}
	p := &Plan{Command: r.Command, Alias: r.Alias, Target: r.Target, BackupKeep: c.BackupKeep, tree: c.Tree, Changes: r.Settings}
	if r.HomeDir != "" {
		p.loadOpts = []sc.LoadOption{sc.WithHomeDir(r.HomeDir)}
	}
	if r.Command == "add" {
		if r.LikeSet && len(r.BaseSettings) > 0 {
			return nil, &Error{"invalid_usage", "--template / --like"}
		}
		if r.LikeSet && !concrete(r.LikeAlias) {
			return nil, &Error{"invalid_usage", r.LikeAlias}
		}
		cliTags := make([]string, 0, len(r.Tags))
		for _, s := range r.Tags {
			norm, err := NormalizeTag(s)
			if err != nil {
				return nil, err
			}
			cliTags = append(cliTags, norm)
		}
		if r.GroupSet || r.Group != "" {
			if _, err := ValidateGroupValue(r.Group); err != nil {
				return nil, err
			}
		}
		if r.DescSet || r.Desc != "" {
			if _, err := ValidateDesc(r.Desc); err != nil {
				return nil, err
			}
		}
		var (
			targetDoc       *sc.Document
			targetExisted   bool
			conditionalOnly bool
		)
		if r.TargetFileSet || r.TargetFile != "" {
			var terr error
			targetDoc, targetExisted, conditionalOnly, terr = resolveAddTarget(c.Tree, r.TargetFile, r.HomeDir, r.TargetOS)
			if terr != nil {
				return nil, terr
			}
		}
		var likeSrc *LikeSource
		if r.LikeSet {
			var lerr error
			likeSrc, lerr = c.ExtractLikeSource(r.LikeAlias)
			if lerr != nil {
				return nil, lerr
			}
			p.CopiedCount = len(likeSrc.Options)
		}
		if len(c.byAlias[r.Target]) > 0 {
			return nil, &Error{"host_exists", r.Target}
		}

		mergedTags := make([]string, 0, len(cliTags))
		if likeSrc != nil {
			mergedTags = append(mergedTags, likeSrc.Tags...)
		}
		for _, norm := range cliTags {
			dup := false
			for _, existing := range mergedTags {
				if strings.EqualFold(existing, norm) {
					dup = true
					break
				}
			}
			if !dup {
				mergedTags = append(mergedTags, norm)
			}
		}
		mergedGroup := ""
		if likeSrc != nil {
			mergedGroup = likeSrc.Group
		}
		if r.GroupSet || r.Group != "" {
			mergedGroup = r.Group
		}
		mergedDesc := ""
		if r.DescSet || r.Desc != "" {
			mergedDesc = r.Desc
		}

		effectiveSettings := r.Settings
		if likeSrc != nil {
			merged, err := mergeAddSettings(likeSrc.Options, r.Settings, true, false)
			if err != nil {
				return nil, err
			}
			effectiveSettings = merged
			p.Changes = merged
			if likeSrc.FirstHostName != "" && !hasSettingKey(r.Settings, "HostName") {
				p.Warnings = append(p.Warnings, PlanWarning{
					Code:     "same_hostname",
					Alias:    r.Alias,
					Source:   r.LikeAlias,
					HostName: likeSrc.FirstHostName,
				})
			}
		} else if len(r.BaseSettings) > 0 {
			merged, err := mergeAddSettings(r.BaseSettings, r.Settings, false, true)
			if err != nil {
				return nil, err
			}
			effectiveSettings = merged
			p.Changes = merged
		}

		var doc *sc.Document
		existed := false
		switch {
		case targetDoc != nil:
			doc = targetDoc
			existed = targetExisted
			if conditionalOnly {
				p.Warnings = append(p.Warnings, PlanWarning{
					Code: "conditional_include",
					File: absCleanPath(doc.Path),
				})
			}
		case likeSrc != nil && likeSrc.Doc != nil:
			doc = likeSrc.Doc
			existed = true
		default:
			doc = c.Tree.Root
			existed = c.Tree.Exists
			if doc == nil {
				doc = sc.ParseBytes(c.Tree.RootPath, nil)
			}
		}
		p.File = absCleanPath(doc.Path)
		p.Canonical = doc.Canonical
		p.Before = doc.Bytes()
		p.Existed = existed
		eol := documentEnding(doc)
		var fields []string
		if len(mergedTags) > 0 {
			fields = append(fields, encodeField("tags", strings.Join(mergedTags, ",")))
		}
		if mergedGroup != "" {
			fields = append(fields, encodeField("group", mergedGroup))
		}
		if mergedDesc != "" {
			fields = append(fields, encodeField("desc", mergedDesc))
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
		var (
			replaceMap map[string]setKeyOp
			appendOps  []Setting
		)
		if r.Command == "set" && r.TemplateSet {
			var planErr error
			replaceMap, appendOps, p.Warnings, planErr = planSetTemplate(t, r.Alias, r.BaseSettings, r.Settings, r.Force)
			if planErr != nil {
				return nil, planErr
			}
			updated, p.Changes, p.Old = t.renderTemplateSet(t.header.RawLine(), replaceMap, appendOps)
		} else {
			updated, p.Old = t.render(t.header.RawLine(), r.Settings, r.Command == "unset")
		}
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
			var selected string
			if r.Command == "set" && r.TemplateSet {
				selected, _, _ = t.renderTemplateSet(replaceValue(t.header, r.Alias), replaceMap, appendOps)
			} else {
				selected, _ = t.render(replaceValue(t.header, r.Alias), r.Settings, r.Command == "unset")
			}
			if original != "" {
				knockReq := r
				if r.Command == "set" && r.TemplateSet {
					knockReq.Settings = p.Changes
				}
				keepKnock := splitPreservesKnock(b, knockReq)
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

func (t blockText) renderPatch(header string, changes map[int]DirectiveChange, add []Setting) (string, bool) {
	var body strings.Builder
	body.WriteString(header)
	dirIdx := 0
	hasDelete := false
	for _, n := range t.body {
		d, ok := n.(*sc.Directive)
		if !ok || d.Spec.Kind == sc.ValueControl {
			body.WriteString(n.RawLine())
			continue
		}
		ch, edited := changes[dirIdx]
		dirIdx++
		if !edited || ch.Op == PatchKeep {
			body.WriteString(n.RawLine())
			continue
		}
		if ch.Op == PatchDelete {
			hasDelete = true
			continue
		}
		body.WriteString(replaceValue(d, ch.Value))
	}
	out := body.String()
	for _, s := range add {
		out = joinLines(out, t.indent+s.Key+" "+s.Value+t.eol, t.eol)
	}
	return out, hasDelete
}

// PlanEdit builds a single atomic Plan combining directive updates, deletions, and additions.
func (c *Catalog) PlanEdit(r EditRequest) (*Plan, error) {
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
	b, err := c.Find(r.Alias)
	if err != nil {
		return nil, err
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

	t := shape(b)
	dirs := editableDirectives(t.body)
	byIndex := make(map[int]DirectiveChange, len(r.Changes))
	for _, ch := range r.Changes {
		if ch.Index < 0 || ch.Index >= len(dirs) {
			return nil, &Error{"invalid_usage", fmt.Sprintf("directive index %d", ch.Index)}
		}
		if _, dup := byIndex[ch.Index]; dup {
			return nil, &Error{"invalid_usage", fmt.Sprintf("duplicate directive index %d", ch.Index)}
		}
		switch ch.Op {
		case PatchKeep, PatchDelete:
			byIndex[ch.Index] = ch
		case PatchUpdate:
			orig := dirs[ch.Index]
			if ch.Value == orig.RawValue {
				byIndex[ch.Index] = DirectiveChange{Index: ch.Index, Op: PatchKeep}
				continue
			}
			if orig.Unknown {
				return nil, &Error{"invalid_usage", orig.RawKeyword}
			}
			validated, verr := validateSetting(Setting{Key: orig.CanonicalKey, Value: ch.Value}, false, r.Force)
			if verr != nil {
				return nil, verr
			}
			byIndex[ch.Index] = DirectiveChange{Index: ch.Index, Op: PatchUpdate, Value: validated.Value}
		default:
			return nil, &Error{"invalid_usage", "patch op"}
		}
	}

	addSingleKeys := map[string]bool{}
	validatedAdd := make([]Setting, 0, len(r.Add))
	for _, s := range r.Add {
		v, verr := validateSetting(s, false, r.Force)
		if verr != nil {
			return nil, verr
		}
		spec, _ := showRegistry.Lookup(v.Key)
		if spec.Kind != sc.ValueAccumulate && spec.Kind != sc.ValueSendEnv {
			if addSingleKeys[v.Key] {
				return nil, &Error{"invalid_usage", v.Key}
			}
			addSingleKeys[v.Key] = true
		}
		validatedAdd = append(validatedAdd, v)
	}

	p := &Plan{
		Command:    "edit",
		Alias:      r.Alias,
		Target:     r.Alias,
		File:       b.Doc.Path,
		Canonical:  b.Doc.Canonical,
		Before:     b.Doc.Bytes(),
		Existed:    true,
		Lines:      1 + len(t.body),
		Changes:    validatedAdd,
		BackupKeep: c.BackupKeep,
		tree:       c.Tree,
	}

	start := lineOffset(b.Doc, t.header.Pos().Line)
	orig, _ := t.render(t.header.RawLine(), nil, false)
	end := start + len(orig)
	updated, hasDelete := t.renderPatch(t.header.RawLine(), byIndex, validatedAdd)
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
		selected, _ := t.renderPatch(replaceValue(t.header, r.Alias), byIndex, validatedAdd)
		if original != "" {
			keepKnock := splitEditPreservesKnock(b, dirs, byIndex, validatedAdd)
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
	if hasDelete && updated != orig && b.followedByHost && len(t.body) == len(b.body) && endsInMetadata(updated) {
		updated = joinLines(updated, t.eol, t.eol)
	}
	p.After = slices.Concat(p.Before[:start], []byte(updated), p.Before[end:])
	return p, nil
}

func splitEditPreservesKnock(b *Block, dirs []*sc.Directive, changes map[int]DirectiveChange, add []Setting) bool {
	if !b.HasKnock {
		return false
	}
	for idx, ch := range changes {
		if ch.Op == PatchKeep {
			continue
		}
		if dirs[idx].CanonicalKey == "ProxyCommand" {
			if ch.Op == PatchDelete || !IsManagedProxyCommand(ch.Value) {
				return false
			}
		}
	}
	for _, s := range add {
		if s.Key == "ProxyCommand" && !IsManagedProxyCommand(s.Value) {
			return false
		}
	}
	return true
}

// Diff emits a unified hunk after trimming the common prefix and suffix.
func (p *Plan) Diff() string {
	if len(p.UndoFiles) > 0 {
		var out strings.Builder
		for _, f := range p.UndoFiles {
			d := f.Diff()
			if d == "" {
				continue
			}
			if out.Len() > 0 && !strings.HasSuffix(out.String(), "\n") {
				out.WriteByte('\n')
			}
			out.WriteString(d)
		}
		return out.String()
	}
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

func hasSettingKey(settings []Setting, key string) bool {
	for _, s := range settings {
		if strings.EqualFold(s.Key, key) {
			return true
		}
	}
	return false
}

func resolveAddTarget(tree *sc.ConfigTree, rawPath, homeDir, targetOS string) (*sc.Document, bool, bool, error) {
	if strings.TrimSpace(rawPath) == "" || strings.IndexFunc(rawPath, unicode.IsControl) >= 0 {
		return nil, false, false, &Error{"invalid_value", "--file"}
	}
	if targetOS == "" {
		targetOS = runtime.GOOS
	}
	if homeDir == "" {
		if h, err := os.UserHomeDir(); err == nil {
			homeDir = h
		}
	}
	targetAbs, err := resolveMovePath(rawPath, homeDir, targetOS)
	if err != nil {
		return nil, false, false, &Error{"invalid_value", "--file"}
	}
	if info, statErr := os.Stat(targetAbs); statErr == nil && info.IsDir() {
		return nil, false, false, &Error{"invalid_value", "target_is_directory:" + targetAbs}
	}
	targetCanon, err := canonical(targetAbs)
	if err != nil {
		return nil, false, false, &Error{"invalid_value", "target_not_included:" + targetAbs}
	}
	if tree != nil && !tree.Exists && tree.RootPath != "" {
		rootAbs := absCleanPath(tree.RootPath)
		rootCanon := canonicalOrFallback("", rootAbs)
		if sameCanonicalPath(rootCanon, targetCanon, targetOS) {
			doc := sc.ParseBytes(rootAbs, nil)
			doc.Canonical = targetCanon
			return doc, false, false, nil
		}
		return nil, false, false, &Error{"invalid_value", "target_not_included:" + targetAbs}
	}
	targetDoc, conditionalOnly, inTree, err := matchIncludeTreeTarget(tree, targetAbs, targetCanon, targetOS)
	if err != nil {
		return nil, false, false, err
	}
	if !inTree {
		return nil, false, false, &Error{"invalid_value", "target_not_included:" + targetAbs}
	}
	if targetDoc != nil {
		return targetDoc, true, conditionalOnly, nil
	}
	if data, rerr := os.ReadFile(targetCanon); rerr == nil {
		doc := sc.ParseBytes(targetAbs, data)
		doc.Canonical = targetCanon
		return doc, true, conditionalOnly, nil
	} else if !errors.Is(rerr, os.ErrNotExist) {
		return nil, false, false, &Error{"read_failed", targetAbs}
	}
	doc := sc.ParseBytes(targetAbs, nil)
	doc.Canonical = targetCanon
	return doc, false, conditionalOnly, nil
}
