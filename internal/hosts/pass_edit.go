package hosts

import (
	"bytes"
	"fmt"
	"strings"
)

// PassAuthRequest specifies a lossless # sshc: auth=password metadata edit on a concrete host.
type PassAuthRequest struct {
	Command    string // "pass-set" or "pass-rm"
	Alias      string
	Split      bool
	AllAliases bool
}

// PassAuthPlanResult bundles the lossless write Plan with whether ssh_config bytes changed.
type PassAuthPlanResult struct {
	Plan        *Plan
	AuthChanged bool
}

// PlanPassAuth validates and constructs a lossless write plan for adding (pass-set) or removing
// (pass-rm) auth=password in the target host's # sshc: metadata line.
func (c *Catalog) PlanPassAuth(r PassAuthRequest) (*PassAuthPlanResult, error) {
	if err := c.checkTreeErrors(); err != nil {
		return nil, err
	}
	if r.Command != "pass-set" && r.Command != "pass-rm" {
		return nil, &Error{"invalid_usage", r.Command}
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
	if b.InvalidMeta {
		return nil, &Error{"invalid_meta", b.invalidMetaPos.String()}
	}

	shared := len(b.Section.Patterns) > 1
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

	if r.Command == "pass-set" {
		if shared && !r.Split && !r.AllAliases {
			return nil, multiAliasBlockError(r.Alias, b)
		}
		if b.Auth != nil && *b.Auth == "password" && !(shared && r.Split) {
			p.After = p.Before
			return &PassAuthPlanResult{Plan: p, AuthChanged: false}, nil
		}
		if shared && r.Split {
			p.After = spliceSplitMeta(p.Before, b, t, headerStart, headerEnd, r.Alias, "auth", "password", false)
		} else {
			p.After = spliceMeta(p.Before, b, t, "auth", "password", false)
		}
		return &PassAuthPlanResult{
			Plan:        p,
			AuthChanged: !bytes.Equal(p.Before, p.After),
		}, nil
	}

	// pass-rm: only touch ssh_config when auth=password is currently set on this block.
	if b.Auth == nil || *b.Auth != "password" {
		p.After = p.Before
		return &PassAuthPlanResult{Plan: p, AuthChanged: false}, nil
	}
	if shared && !r.Split && !r.AllAliases {
		return nil, multiAliasBlockError(r.Alias, b)
	}
	if shared && r.Split {
		p.After = spliceSplitMeta(p.Before, b, t, headerStart, headerEnd, r.Alias, "auth", "", true)
	} else {
		p.After = spliceMeta(p.Before, b, t, "auth", "", true)
	}
	return &PassAuthPlanResult{
		Plan:        p,
		AuthChanged: !bytes.Equal(p.Before, p.After),
	}, nil
}

// SetEnv overrides the environment and home directory resolvers used by Commit
// for isolated, parallel-safe callers.
func (p *Plan) SetEnv(getenv func(string) string, userHomeDir func() (string, error)) {
	if p == nil {
		return
	}
	p.getenv = getenv
	p.userHomeDir = userHomeDir
}

func multiAliasBlockError(alias string, b *Block) error {
	names := make([]string, 0, len(b.Section.Patterns))
	for _, pat := range b.Section.Patterns {
		names = append(names, pat.Raw)
	}
	return &Error{"multi_alias_block", fmt.Sprintf("%s (%s)", alias, strings.Join(names, ", "))}
}
