// Package hosts indexes physical Host definitions in a parsed SSH configuration.
package hosts

import (
	"fmt"
	"os"
	"os/user"
	"sort"
	"strconv"
	"strings"

	sc "github.com/bestony/sshc/internal/sshconfig"
)

type Error struct{ Code, Detail string }

func (e *Error) Error() string { return e.Code + " " + e.Detail }

type KnockMeta struct {
	Store    string   `json:"store"`
	Sequence []string `json:"sequence"`
}

type Block struct {
	followedByHost bool
	Doc            *sc.Document
	Section        *sc.Section
	prelude        []sc.Node
	body           []sc.Node
	fields         []metaField
	effective      *sc.CommentLine
	InvalidMeta    bool
	invalidMetaPos sc.SourcePos
	Tags           []string
	Group          string
	HasKnock       bool
	Knock          *KnockMeta
	KnockDelay     *string
}
type Entry struct {
	Alias string
	Block *Block
}
type Catalog struct {
	Tree     *sc.ConfigTree
	Warnings []MetaWarning
	Entries  []Entry
	Patterns [][]string
	blocks   []*Block
	byAlias  map[string][]*Block
}

func Index(tree *sc.ConfigTree) *Catalog {
	c := &Catalog{Tree: tree, byAlias: make(map[string][]*Block), Patterns: [][]string{}}
	seen := map[string]bool{}
	var visit func(*sc.Document)
	visit = func(d *sc.Document) {
		if d == nil || seen[d.Canonical] {
			return
		}
		seen[d.Canonical] = true
		var prelude []sc.Node
		for i, s := range d.Sections {
			body := s.Nodes
			var nextPrelude []sc.Node
			followedByHost := i+1 < len(d.Sections) && d.Sections[i+1].Kind == sc.SectionHost
			if followedByHost {
				nextPrelude = trailingComments(body)
				body = body[:len(body)-len(nextPrelude)]
			}
			if s.Kind == sc.SectionHost {
				b := &Block{Doc: d, Section: s, Tags: []string{}, prelude: prelude, body: body, followedByHost: followedByHost}
				c.readMetadata(b)
				c.blocks = append(c.blocks, b)
				patterns := []string{}
				names := map[string]bool{}
				for _, p := range s.Patterns {
					if !p.Negated && !p.HasWildcard && !names[p.Pattern] {
						names[p.Pattern] = true
						c.Entries = append(c.Entries, Entry{p.Pattern, b})
						c.byAlias[p.Pattern] = append(c.byAlias[p.Pattern], b)
					}
					patterns = append(patterns, p.Raw)
				}
				if len(names) == 0 {
					c.Patterns = append(c.Patterns, patterns)
				}
			}
			prelude = nextPrelude
			for _, n := range s.Nodes {
				if dir, ok := n.(*sc.Directive); ok && dir.Include != nil {
					for _, entry := range dir.Include.Entries {
						for _, child := range entry.Documents {
							visit(child)
						}
					}
				}
			}
		}
	}
	visit(tree.Root)
	return c
}

func (c *Catalog) Find(alias string) (*Block, error) {
	blocks := c.byAlias[alias]
	switch len(blocks) {
	case 0:
		return nil, &Error{"host_not_found", alias}
	case 1:
		return blocks[0], nil
	}
	places := []string{}
	for _, b := range blocks {
		places = append(places, fmt.Sprintf("%s:%d", b.Doc.Path, b.Section.Header.Pos().Line))
	}
	return nil, &Error{"ambiguous_host", alias + " (" + strings.Join(places, ", ") + ")"}
}

func Context() sc.EvalContext {
	h, _ := os.UserHomeDir()
	host, _ := os.Hostname()
	ctx := sc.EvalContext{HomeDir: h, LocalHost: host, LocalHostShort: strings.Split(host, ".")[0], Env: os.LookupEnv}
	if u, e := user.Current(); e == nil {
		ctx.LocalUser = u.Username
		ctx.LocalUID = u.Uid
	}
	return ctx
}

type Row struct {
	Alias      string     `json:"alias"`
	HostName   string     `json:"hostname"`
	User       string     `json:"user"`
	Port       *int       `json:"port"`
	Tags       []string   `json:"tags"`
	Group      string     `json:"group"`
	File       string     `json:"file"`
	Knock      *KnockMeta `json:"knock"`
	KnockDelay *string    `json:"knock_delay"`
}

// TagCount represents the number of concrete hosts carrying a tag.
type TagCount struct {
	Tag   string `json:"tag"`
	Hosts int    `json:"hosts"`
}

func (c *Catalog) rowForEntry(entry Entry, ctx sc.EvalContext) Row {
	r := c.Tree.Resolve(entry.Alias, ctx)
	port := 22
	row := Row{
		Alias:      entry.Alias,
		HostName:   r.EffectiveHost,
		User:       ctx.LocalUser,
		Port:       &port,
		Tags:       entry.Block.Tags,
		Group:      entry.Block.Group,
		File:       entry.Block.Doc.Path,
		Knock:      entry.Block.Knock,
		KnockDelay: entry.Block.KnockDelay,
	}
	if v, ok := r.Get("User"); ok {
		row.User = v.Expanded
	}
	if v, ok := r.Get("Port"); ok {
		n, e := strconv.Atoi(v.Expanded)
		if e == nil && n > 0 && n <= 65535 {
			row.Port = &n
		} else {
			row.Port = nil
		}
	}
	return row
}

func (c *Catalog) Rows(ctx sc.EvalContext) []Row {
	return c.FilteredRows(ctx, Filter{})
}

// FilteredRows returns concrete hosts matching all filter criteria (case-insensitive
// --tag intersection, case-insensitive --group, and case-insensitive substring keyword
// across alias, HostName, User, and tags) using static evaluation only.
func (c *Catalog) FilteredRows(ctx sc.EvalContext, f Filter) []Row {
	entries := c.FilterEntries(f)
	rows := make([]Row, 0, len(entries))
	kw := strings.ToLower(f.Keyword)
	for _, entry := range entries {
		row := c.rowForEntry(entry, ctx)
		if kw != "" && !rowMatchesKeyword(row, kw) {
			continue
		}
		rows = append(rows, row)
	}
	return rows
}

func rowMatchesKeyword(row Row, kwLower string) bool {
	if strings.Contains(strings.ToLower(row.Alias), kwLower) ||
		strings.Contains(strings.ToLower(row.HostName), kwLower) ||
		strings.Contains(strings.ToLower(row.User), kwLower) {
		return true
	}
	for _, tag := range row.Tags {
		if strings.Contains(strings.ToLower(tag), kwLower) {
			return true
		}
	}
	return false
}

// TagCounts aggregates concrete host counts per tag (case-insensitive, deduplicated per host),
// excluding pure pattern blocks, sorted by host count descending then tag name ascending.
func (c *Catalog) TagCounts() []TagCount {
	if c == nil {
		return []TagCount{}
	}
	counts := make(map[string]int)
	for _, entry := range c.Entries {
		seenHost := make(map[string]bool, len(entry.Block.Tags))
		for _, tag := range entry.Block.Tags {
			if tag == "" {
				continue
			}
			key := strings.ToLower(tag)
			if seenHost[key] {
				continue
			}
			seenHost[key] = true
			counts[key]++
		}
	}
	out := make([]TagCount, 0, len(counts))
	for tag, n := range counts {
		out = append(out, TagCount{Tag: tag, Hosts: n})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Hosts != out[j].Hosts {
			return out[i].Hosts > out[j].Hosts
		}
		return out[i].Tag < out[j].Tag
	})
	return out
}

// Aliases returns concrete (non-wildcard, non-negated) host aliases in Include expansion order, deduplicated.
func (c *Catalog) Aliases() []string {
	if c == nil {
		return []string{}
	}
	seen := make(map[string]bool, len(c.Entries))
	out := make([]string, 0, len(c.Entries))
	for _, entry := range c.Entries {
		if entry.Alias == "" || seen[entry.Alias] {
			continue
		}
		seen[entry.Alias] = true
		out = append(out, entry.Alias)
	}
	return out
}

// AllTags returns all unique tags from valid # sshc: metadata across concrete hosts, sorted ascending.
func (c *Catalog) AllTags() []string {
	if c == nil {
		return []string{}
	}
	seen := make(map[string]bool)
	out := []string{}
	for _, entry := range c.Entries {
		for _, tag := range entry.Block.Tags {
			if tag == "" || seen[tag] {
				continue
			}
			seen[tag] = true
			out = append(out, tag)
		}
	}
	sort.Strings(out)
	return out
}

// AllGroups returns all unique non-empty group names from valid # sshc: metadata across concrete hosts, sorted ascending.
func (c *Catalog) AllGroups() []string {
	if c == nil {
		return []string{}
	}
	seen := make(map[string]bool)
	out := []string{}
	for _, entry := range c.Entries {
		g := entry.Block.Group
		if g == "" || seen[g] {
			continue
		}
		seen[g] = true
		out = append(out, g)
	}
	sort.Strings(out)
	return out
}

// HostOptionKeys returns unique canonical known option keys configured directly inside Host block(s)
// matching alias (excluding Host headers, unknown directives, and control directives), sorted ascending.
func (c *Catalog) HostOptionKeys(alias string) []string {
	if c == nil || alias == "" {
		return []string{}
	}
	blocks := c.byAlias[alias]
	if len(blocks) == 0 {
		return []string{}
	}
	seen := make(map[string]bool)
	out := []string{}
	for _, b := range blocks {
		for _, n := range b.body {
			dir, ok := n.(*sc.Directive)
			if !ok || dir.Invalid || dir.Unknown || dir.CanonicalKey == "" || dir.Spec.Kind == sc.ValueControl {
				continue
			}
			if !seen[dir.CanonicalKey] {
				seen[dir.CanonicalKey] = true
				out = append(out, dir.CanonicalKey)
			}
		}
	}
	sort.Strings(out)
	return out
}
