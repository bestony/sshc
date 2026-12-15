// Package hosts indexes physical Host definitions in a parsed SSH configuration.
package hosts

import (
	"fmt"
	"os"
	"os/user"
	"strconv"
	"strings"

	sc "github.com/bestony/sshc/internal/sshconfig"
)

type Error struct{ Code, Detail string }

func (e *Error) Error() string { return e.Code + " " + e.Detail }

type Block struct {
	Doc     *sc.Document
	Section *sc.Section
	Tags    []string
	Group   string
}
type Entry struct {
	Alias string
	Block *Block
}
type Catalog struct {
	Tree     *sc.ConfigTree
	Entries  []Entry
	Patterns [][]string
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
		for _, s := range d.Sections {
			if s.Kind == sc.SectionHost {
				b := &Block{Doc: d, Section: s, Tags: []string{}}
				for _, n := range s.Nodes {
					comment, ok := n.(*sc.CommentLine)
					if !ok {
						continue
					}
					body, ok := strings.CutPrefix(comment.Text, "# sshc: ")
					if !ok {
						continue
					}
					key, value, _ := strings.Cut(strings.TrimSpace(body), "=")
					switch key {
					case "tags":
						b.Tags = append(b.Tags, strings.Split(value, ",")...)
					case "group":
						b.Group = value
					}
				}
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
	Alias    string   `json:"alias"`
	HostName string   `json:"hostname"`
	User     string   `json:"user"`
	Port     *int     `json:"port"`
	Tags     []string `json:"tags"`
	File     string   `json:"file"`
}

func (c *Catalog) Rows(ctx sc.EvalContext) []Row {
	rows := []Row{}
	for _, entry := range c.Entries {
		r := c.Tree.Resolve(entry.Alias, ctx)
		port := 22
		row := Row{entry.Alias, r.EffectiveHost, ctx.LocalUser, &port, entry.Block.Tags, entry.Block.Doc.Path}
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
		rows = append(rows, row)
	}
	return rows
}
