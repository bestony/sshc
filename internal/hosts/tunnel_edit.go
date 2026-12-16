package hosts

import (
	"fmt"
	"slices"
	"strings"
)

// TunnelRequest specifies a lossless tunnel add or tunnel rm metadata edit on a concrete host.
type TunnelRequest struct {
	Command    string // "tunnel-add" or "tunnel-rm"
	Alias      string
	Name       string
	Type       TunnelType // tunnel-add only
	Spec       string     // tunnel-add only
	Force      bool       // tunnel-add only
	Split      bool
	AllAliases bool
}

// TunnelPlanResult bundles the lossless write Plan with resolved tunnel metadata and overwrite status.
type TunnelPlanResult struct {
	Plan        *Plan
	Tunnel      *TunnelMeta
	Overwritten bool
}

// PlanTunnel validates and constructs a lossless write plan for adding/overwriting or removing
// a named port forwarding preset stored as tunnel.<name>=<L|R|D>:<spec> in the host's # sshc: line.
func (c *Catalog) PlanTunnel(r TunnelRequest) (*TunnelPlanResult, error) {
	if err := c.checkTreeErrors(); err != nil {
		return nil, err
	}
	if r.Command != "tunnel-add" && r.Command != "tunnel-rm" {
		return nil, &Error{"invalid_usage", r.Command}
	}
	if !concrete(r.Alias) {
		return nil, &Error{"invalid_usage", r.Alias}
	}
	if r.Split && r.AllAliases {
		return nil, &Error{"invalid_usage", "--split / --all-aliases"}
	}
	if err := ValidateTunnelName(r.Name); err != nil {
		return nil, err
	}

	var cleanSpec string
	if r.Command == "tunnel-add" {
		var err error
		cleanSpec, err = ParseTunnelSpec(r.Type, r.Spec)
		if err != nil {
			return nil, err
		}
	}

	b, err := c.Find(r.Alias)
	if err != nil {
		return nil, err
	}
	if b.InvalidMeta {
		return nil, &Error{"invalid_meta", b.invalidMetaPos.String()}
	}

	shared := len(b.Section.Patterns) > 1
	if shared && !r.Split && !r.AllAliases {
		names := make([]string, 0, len(b.Section.Patterns))
		for _, p := range b.Section.Patterns {
			names = append(names, p.Raw)
		}
		return nil, &Error{"multi_alias_block", fmt.Sprintf("%s (%s)", r.Alias, strings.Join(names, ", "))}
	}
	if r.Split {
		for _, pat := range b.Section.Patterns {
			if pat.Negated || pat.HasWildcard {
				return nil, &Error{"invalid_usage", "--split"}
			}
		}
	}

	t := shape(b)
	headerStart := lineOffset(b.Doc, t.header.Pos().Line)
	origBlock, _ := t.render(t.header.RawLine(), nil, false)
	headerEnd := headerStart + len(origBlock)

	p := &Plan{
		Command:    r.Command,
		Alias:      r.Alias,
		File:       b.Doc.Path,
		Canonical:  b.Doc.Canonical,
		Before:     b.Doc.Bytes(),
		Existed:    true,
		Lines:      1 + len(t.body),
		BackupKeep: c.BackupKeep,
		tree:       c.Tree,
	}

	metaKey := TunnelMetaKey(r.Name)

	if r.Command == "tunnel-add" {
		existing, exists := b.FindTunnel(r.Name)
		if exists && !r.Force {
			return nil, &Error{"tunnel_exists", r.Name}
		}

		tm := TunnelMeta{Name: r.Name, Type: r.Type, Spec: cleanSpec}
		sameSpec := exists && existing.Type == r.Type && existing.Spec == cleanSpec
		if sameSpec && !(shared && r.Split) {
			p.After = p.Before
			return &TunnelPlanResult{Plan: p, Tunnel: &tm, Overwritten: false}, nil
		}

		encoded := EncodeTunnelValue(r.Type, cleanSpec)
		if shared && r.Split {
			p.After = spliceSplitTunnelMeta(p.Before, b, t, headerStart, headerEnd, r.Alias, metaKey, encoded, false)
		} else {
			p.After = spliceMeta(p.Before, b, t, metaKey, encoded, false)
		}
		return &TunnelPlanResult{
			Plan:        p,
			Tunnel:      &tm,
			Overwritten: exists && !sameSpec,
		}, nil
	}

	// tunnel-rm
	if _, exists := b.FindTunnel(r.Name); !exists {
		return nil, &Error{"tunnel_not_found", r.Name}
	}

	if shared && r.Split {
		p.After = spliceSplitTunnelMeta(p.Before, b, t, headerStart, headerEnd, r.Alias, metaKey, "", true)
	} else {
		p.After = spliceMeta(p.Before, b, t, metaKey, "", true)
	}
	return &TunnelPlanResult{Plan: p}, nil
}

func spliceSplitTunnelMeta(before []byte, b *Block, t blockText, headerStart, headerEnd int, alias, key, value string, remove bool) []byte {
	others := remainingAliases(b, t.header, alias)
	if len(others) == 0 {
		return spliceMeta(before, b, t, key, value, remove)
	}
	original, _ := t.render(replaceValue(t.header, strings.Join(others, " ")), nil, false)
	selected, _ := t.render(replaceValue(t.header, alias), nil, false)
	var inherited []metaField
	for _, f := range b.fields {
		switch {
		case f.key == "tags" || f.key == "group" || f.key == "desc":
			inherited = append(inherited, f)
		case strings.HasPrefix(f.key, "tunnel."):
			inherited = append(inherited, f)
		}
	}
	splitFields := updateMetaFields(inherited, key, value, remove)
	if len(splitFields) > 0 {
		selected = t.header.Format.Indent + metaPrefix + " " + strings.Join(splitFields, " ") + t.eol + selected
	}
	updated := joinHost(original, selected, t.eol)
	return slices.Concat(before[:headerStart], []byte(updated), before[headerEnd:])
}
