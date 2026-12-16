package hosts

import (
	"fmt"
	"slices"
	"strings"

	sc "github.com/bestony/sshc/internal/sshconfig"
)

// GlobalOptionPlan holds the edit plan for updating or appending a global Host * option.
type GlobalOptionPlan struct {
	Plan             *Plan
	Line             int
	MultipleHostStar bool
	AddedHostStar    bool
}

// FormatDirectiveValue wraps raw in double quotes when it contains spaces or tabs
// and is not already quoted, preserving OpenSSH ssh_config tokenization rules.
func FormatDirectiveValue(raw string) string {
	if raw == "" {
		return raw
	}
	if len(raw) >= 2 && raw[0] == '"' && raw[len(raw)-1] == '"' {
		return raw
	}
	if strings.ContainsAny(raw, " \t") {
		return `"` + raw + `"`
	}
	return raw
}

func unquoteDirectiveValue(raw string) string {
	if len(raw) >= 2 && raw[0] == '"' && raw[len(raw)-1] == '"' {
		return raw[1 : len(raw)-1]
	}
	return raw
}

func (c *Catalog) checkTreeErrors() error {
	for _, diag := range c.Tree.Diagnostics {
		detail := diag.Pos.String()
		if diag.Message != "" {
			detail = fmt.Sprintf("%s: %s", diag.Pos.String(), diag.Message)
		}
		switch diag.Code {
		case sc.ErrIncludeCycle, sc.ErrIncludeDepthExceeded, sc.ErrFilePermissionDenied, sc.ErrFileReadError:
			return &Error{"read_failed", detail}
		}
		if diag.Severity == sc.SeverityError {
			return &Error{"read_failed", detail}
		}
	}
	return nil
}

// PlanGlobalOption plans a lossless update of a single OpenSSH directive inside the first
// Host * block of the root ssh_config, or appends a new Host * block at the end of the file
// when none exists. Multiple Host * blocks are flagged so callers can emit a warning.
func (c *Catalog) PlanGlobalOption(command, key, value string) (*GlobalOptionPlan, error) {
	if err := c.checkTreeErrors(); err != nil {
		return nil, err
	}
	formatted := FormatDirectiveValue(value)
	setting, err := validateSetting(Setting{Key: key, Value: formatted}, false, false)
	if err != nil {
		return nil, err
	}

	doc := c.Tree.Root
	if doc == nil {
		doc = sc.ParseBytes(c.Tree.RootPath, nil)
	}
	p := &Plan{
		Command:    command,
		Alias:      "*",
		File:       doc.Path,
		Canonical:  doc.Canonical,
		Before:     doc.Bytes(),
		Existed:    c.Tree.Exists,
		Changes:    []Setting{setting},
		BackupKeep: c.BackupKeep,
		tree:       c.Tree,
	}

	var starIndices []int
	for i, s := range doc.Sections {
		if s.Kind == sc.SectionHost && len(s.Patterns) == 1 && s.Patterns[0].Raw == "*" {
			starIndices = append(starIndices, i)
		}
	}

	if len(starIndices) > 0 {
		idx := starIndices[0]
		sec := doc.Sections[idx]
		body := sec.Nodes
		if idx+1 < len(doc.Sections) && doc.Sections[idx+1].Kind == sc.SectionHost {
			body = body[:len(body)-len(trailingComments(body))]
		}
		b := &Block{Doc: doc, Section: sec, body: body}
		t := shape(b)
		start := lineOffset(doc, t.header.Pos().Line)
		orig, _ := t.render(t.header.RawLine(), nil, false)
		end := start + len(orig)
		updated, old := t.render(t.header.RawLine(), []Setting{setting}, false)
		p.Old = old
		p.After = slices.Concat(p.Before[:start], []byte(updated), p.Before[end:])
		return &GlobalOptionPlan{
			Plan:             p,
			Line:             sec.Header.Pos().Line,
			MultipleHostStar: len(starIndices) > 1,
		}, nil
	}

	eol := documentEnding(doc)
	block := "Host *" + eol + "    " + setting.Key + " " + setting.Value + eol
	var after string
	if len(p.Before) == 0 {
		after = block
	} else if doc.HasBOM && len(p.Before) == 3 {
		after = string(p.Before) + block
	} else {
		after = joinHost(string(p.Before), block, eol)
	}
	p.After = []byte(after)

	headerLine := 1
	prefixLen := len(after) - len(block)
	if prefixLen > 0 {
		headerLine = strings.Count(after[:prefixLen], "\n") + 1
	}
	return &GlobalOptionPlan{
		Plan:          p,
		Line:          headerLine,
		AddedHostStar: true,
	}, nil
}

// PlanKeyBinding plans binding an IdentityFile to alias via key gen, checking for
// existing differing IdentityFile directives unless force is true and preserving
// multi-alias block safeguards (--split / --all-aliases).
func (c *Catalog) PlanKeyBinding(alias, identityValue string, split, allAliases, force bool) (*Plan, int, error) {
	return c.PlanKeyBindingForCommand("key gen", alias, identityValue, split, allAliases, force)
}

// PlanKeyBindingForCommand plans binding an IdentityFile to alias under the given
// history command label (e.g. "key gen" or "key copy"), checking for existing
// differing IdentityFile directives unless force is true and preserving multi-alias
// block safeguards (--split / --all-aliases).
func (c *Catalog) PlanKeyBindingForCommand(command, alias, identityValue string, split, allAliases, force bool) (*Plan, int, error) {
	if err := c.checkTreeErrors(); err != nil {
		return nil, 0, err
	}
	if !concrete(alias) {
		return nil, 0, &Error{"invalid_usage", alias}
	}
	if split && allAliases {
		return nil, 0, &Error{"invalid_usage", "--split / --all-aliases"}
	}
	formatted := FormatDirectiveValue(identityValue)
	setting, err := validateSetting(Setting{Key: "IdentityFile", Value: formatted}, false, false)
	if err != nil {
		return nil, 0, err
	}
	b, err := c.Find(alias)
	if err != nil {
		return nil, 0, err
	}
	shared := len(b.Section.Patterns) > 1
	if shared && !split && !allAliases {
		return nil, 0, &Error{"multi_alias_block", alias}
	}
	if split {
		for _, pat := range b.Section.Patterns {
			if pat.Negated || pat.HasWildcard {
				return nil, 0, &Error{"invalid_usage", "--split"}
			}
		}
	}

	wantUnquoted := unquoteDirectiveValue(setting.Value)
	var existing []string
	for _, n := range b.body {
		d, ok := n.(*sc.Directive)
		if !ok || d.CanonicalKey != "IdentityFile" {
			continue
		}
		existing = append(existing, d.RawValue)
	}
	if len(existing) > 0 {
		allMatch := len(existing) == 1 && unquoteDirectiveValue(existing[0]) == wantUnquoted
		if !allMatch && !force {
			return nil, 0, &Error{"identity_conflict", existing[0]}
		}
	}

	p, err := c.Plan(Request{
		Command:    "set",
		Alias:      alias,
		Settings:   []Setting{setting},
		Split:      split,
		AllAliases: allAliases,
	})
	if err != nil {
		return nil, 0, err
	}
	if strings.TrimSpace(command) == "" {
		command = "key gen"
	}
	p.Command = command
	return p, b.Section.Header.Pos().Line, nil
}
