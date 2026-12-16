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
	Sequence []string `json:"sequence" jsonschema:"nullable"`
}

type Block struct {
	followedByHost bool
	Doc            *sc.Document
	Section        *sc.Section
	IncludeChain   []string
	prelude        []sc.Node
	body           []sc.Node
	fields         []metaField
	effective      *sc.CommentLine
	InvalidMeta    bool
	invalidMetaPos sc.SourcePos
	Tags           []string
	Group          string
	Desc           *string
	Auth           *string
	HasKnock       bool
	Knock          *KnockMeta
	KnockDelay     *string
	Tunnels        []TunnelMeta
	Extra          map[string]string
	MetaLine       *int
}
type Entry struct {
	Alias string
	Block *Block
}
type Catalog struct {
	Tree       *sc.ConfigTree
	Warnings   []MetaWarning
	Entries    []Entry
	Patterns   [][]string
	BackupKeep int
	blocks     []*Block
	byAlias    map[string][]*Block
}

func Index(tree *sc.ConfigTree) *Catalog {
	c := &Catalog{Tree: tree, byAlias: make(map[string][]*Block), Patterns: [][]string{}}
	if tree == nil {
		return c
	}
	seen := map[string]bool{}
	var visit func(*sc.Document, []string)
	visit = func(d *sc.Document, chain []string) {
		if d == nil || seen[d.Canonical] {
			return
		}
		seen[d.Canonical] = true
		docPath := absCleanPath(d.Path)
		nextChain := make([]string, len(chain)+1)
		copy(nextChain, chain)
		nextChain[len(chain)] = docPath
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
				blockChain := make([]string, len(chain))
				copy(blockChain, chain)
				b := &Block{
					Doc:            d,
					Section:        s,
					IncludeChain:   blockChain,
					Tags:           []string{},
					Tunnels:        []TunnelMeta{},
					Extra:          map[string]string{},
					prelude:        prelude,
					body:           body,
					followedByHost: followedByHost,
				}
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
							visit(child, nextChain)
						}
					}
				}
			}
		}
	}
	visit(tree.Root, nil)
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

// AliasCount returns the number of concrete Host definitions matching alias across the catalog.
func (c *Catalog) AliasCount(alias string) int {
	if c == nil || alias == "" {
		return 0
	}
	return len(c.byAlias[alias])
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

// HostSource describes the physical config file, Host line number, and Include chain
// of a concrete host definition.
type HostSource struct {
	File         string   `json:"file"`
	Line         int      `json:"line"`
	IncludeChain []string `json:"include_chain"`
}

// HostMeta holds all parsed # sshc: metadata fields for a concrete host.
type HostMeta struct {
	Tags       []string          `json:"tags"`
	Group      *string           `json:"group"`
	Desc       *string           `json:"desc"`
	Auth       *string           `json:"auth"`
	Knock      *KnockMeta        `json:"knock"`
	KnockDelay *string           `json:"knock_delay"`
	Tunnels    []TunnelMeta      `json:"tunnels"`
	Extra      map[string]string `json:"extra"`
	Line       *int              `json:"line"`
}

// HostOption represents a single direct directive inside a concrete Host block in file order.
type HostOption struct {
	Key   string `json:"key"`
	Value string `json:"value"`
	Line  int    `json:"line"`
	Known bool   `json:"known"`
}

// HostRecord is the complete, presentation-independent representation of a concrete host
// shared by ls --json, export, future import json, and GUI consumers.
type HostRecord struct {
	Alias    string       `json:"alias"`
	Patterns []string     `json:"patterns"`
	HostName *string      `json:"hostname"`
	User     *string      `json:"user"`
	Port     *int         `json:"port"`
	Source   HostSource   `json:"source"`
	Meta     HostMeta     `json:"meta"`
	Options  []HostOption `json:"options"`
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

func (c *Catalog) filterEntriesWithRows(ctx sc.EvalContext, f Filter) ([]Entry, []Row) {
	if c == nil {
		return []Entry{}, []Row{}
	}
	entries := c.FilterEntries(f)
	matchedEntries := make([]Entry, 0, len(entries))
	rows := make([]Row, 0, len(entries))
	kw := strings.ToLower(f.Keyword)
	for _, entry := range entries {
		row := c.rowForEntry(entry, ctx)
		if kw != "" && !rowMatchesKeyword(row, kw) {
			continue
		}
		matchedEntries = append(matchedEntries, entry)
		rows = append(rows, row)
	}
	return matchedEntries, rows
}

// FilteredRows returns concrete hosts matching all filter criteria (case-insensitive
// --tag intersection, case-insensitive --group, and case-insensitive substring keyword
// across alias, HostName, User, and tags) using static evaluation only.
func (c *Catalog) FilteredRows(ctx sc.EvalContext, f Filter) []Row {
	_, rows := c.filterEntriesWithRows(ctx, f)
	return rows
}

// FilteredHostRecords returns complete HostRecord objects for concrete hosts matching
// the exact same filter criteria and order as FilteredRows, without calling ssh -G,
// executing Match exec, or accessing any credential store.
func (c *Catalog) FilteredHostRecords(ctx sc.EvalContext, f Filter) []HostRecord {
	entries, _ := c.filterEntriesWithRows(ctx, f)
	records := make([]HostRecord, 0, len(entries))
	for _, entry := range entries {
		records = append(records, HostRecordForEntry(entry))
	}
	return records
}

// HostRecordForEntry constructs a complete HostRecord from a concrete catalog Entry.
// Top-level hostname, user, and port reflect only values declared directly in the Host block
// (nil when omitted); options preserve all direct valid non-control directives in file order.
func HostRecordForEntry(entry Entry) HostRecord {
	b := entry.Block
	patterns := make([]string, 0, len(b.Section.Patterns))
	for _, p := range b.Section.Patterns {
		patterns = append(patterns, p.Raw)
	}

	var hostName, userVal *string
	var portVal *int
	seenPort := false
	options := make([]HostOption, 0, len(b.body))
	for _, n := range b.body {
		dir, ok := n.(*sc.Directive)
		if !ok || dir.Invalid || dir.Spec.Kind == sc.ValueControl {
			continue
		}
		known := !dir.Unknown
		key := dir.RawKeyword
		if known && dir.CanonicalKey != "" {
			key = dir.CanonicalKey
		}
		options = append(options, HostOption{
			Key:   key,
			Value: dir.RawValue,
			Line:  dir.Position.Line,
			Known: known,
		})
		if known && len(dir.Args) > 0 {
			switch dir.CanonicalKey {
			case "HostName":
				if hostName == nil {
					v := dir.Args[0].Value
					hostName = &v
				}
			case "User":
				if userVal == nil {
					v := dir.Args[0].Value
					userVal = &v
				}
			case "Port":
				if !seenPort {
					seenPort = true
					rawPort := dir.Args[0].Value
					if !strings.HasPrefix(rawPort, "+") {
						if n, err := strconv.Atoi(rawPort); err == nil && n > 0 && n <= 65535 {
							portVal = &n
						}
					}
				}
			}
		}
	}

	chain := make([]string, len(b.IncludeChain))
	copy(chain, b.IncludeChain)

	tags := make([]string, len(b.Tags))
	copy(tags, b.Tags)

	var groupPtr *string
	if b.Group != "" {
		g := b.Group
		groupPtr = &g
	}
	var descPtr *string
	if b.Desc != nil {
		d := *b.Desc
		descPtr = &d
	}
	var authPtr *string
	if b.Auth != nil {
		a := *b.Auth
		authPtr = &a
	}
	var knockPtr *KnockMeta
	if b.Knock != nil {
		km := KnockMeta{Store: b.Knock.Store}
		if b.Knock.Sequence != nil {
			km.Sequence = make([]string, len(b.Knock.Sequence))
			copy(km.Sequence, b.Knock.Sequence)
		}
		knockPtr = &km
	}
	var knockDelayPtr *string
	if b.KnockDelay != nil {
		kd := *b.KnockDelay
		knockDelayPtr = &kd
	}
	tunnels := make([]TunnelMeta, len(b.Tunnels))
	copy(tunnels, b.Tunnels)
	extra := make(map[string]string, len(b.Extra))
	for k, v := range b.Extra {
		extra[k] = v
	}
	var metaLinePtr *int
	if b.MetaLine != nil {
		ml := *b.MetaLine
		metaLinePtr = &ml
	}

	return HostRecord{
		Alias:    entry.Alias,
		Patterns: patterns,
		HostName: hostName,
		User:     userVal,
		Port:     portVal,
		Source: HostSource{
			File:         absCleanPath(b.Doc.Path),
			Line:         b.Section.Header.Pos().Line,
			IncludeChain: chain,
		},
		Meta: HostMeta{
			Tags:       tags,
			Group:      groupPtr,
			Desc:       descPtr,
			Auth:       authPtr,
			Knock:      knockPtr,
			KnockDelay: knockDelayPtr,
			Tunnels:    tunnels,
			Extra:      extra,
			Line:       metaLinePtr,
		},
		Options: options,
	}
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

// FindTunnel looks up a named tunnel preset parsed on this Host block.
func (b *Block) FindTunnel(name string) (TunnelMeta, bool) {
	if b == nil {
		return TunnelMeta{}, false
	}
	for _, tm := range b.Tunnels {
		if tm.Name == name {
			return tm, true
		}
	}
	return TunnelMeta{}, false
}

// Tunnels returns all valid tunnel presets across concrete hosts in Include expansion order.
// Multi-alias concrete blocks emit one row per concrete alias; pure pattern blocks are excluded.
func (c *Catalog) Tunnels() []TunnelEntry {
	if c == nil {
		return []TunnelEntry{}
	}
	out := []TunnelEntry{}
	for _, entry := range c.Entries {
		file := absCleanPath(entry.Block.Doc.Path)
		for _, tm := range entry.Block.Tunnels {
			out = append(out, TunnelEntry{
				Alias: entry.Alias,
				Name:  tm.Name,
				Type:  tm.Type,
				Spec:  tm.Spec,
				File:  file,
			})
		}
	}
	return out
}

// HostTunnels returns all valid tunnel presets configured on the unique concrete host alias.
func (c *Catalog) HostTunnels(alias string) ([]TunnelEntry, error) {
	if c == nil {
		return nil, &Error{"host_not_found", alias}
	}
	b, err := c.Find(alias)
	if err != nil {
		return nil, err
	}
	file := absCleanPath(b.Doc.Path)
	out := make([]TunnelEntry, 0, len(b.Tunnels))
	for _, tm := range b.Tunnels {
		out = append(out, TunnelEntry{
			Alias: alias,
			Name:  tm.Name,
			Type:  tm.Type,
			Spec:  tm.Spec,
			File:  file,
		})
	}
	return out, nil
}

// HostTunnelNames returns the valid tunnel preset names configured on a uniquely defined concrete host
// for shell completion. Missing, ambiguous, or unreadable hosts return an empty slice.
func (c *Catalog) HostTunnelNames(alias string) []string {
	if c == nil || alias == "" {
		return []string{}
	}
	blocks := c.byAlias[alias]
	if len(blocks) != 1 {
		return []string{}
	}
	b := blocks[0]
	out := make([]string, 0, len(b.Tunnels))
	for _, tm := range b.Tunnels {
		out = append(out, tm.Name)
	}
	return out
}
