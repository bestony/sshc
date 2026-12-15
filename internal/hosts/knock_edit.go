package hosts

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	sc "github.com/bestony/sshc/internal/sshconfig"
)

// ManagedProxyCommand is the exact ProxyCommand value managed by sshc knock set/unset.
const ManagedProxyCommand = "sshc proxy %n %h %p"

// IsManagedProxyCommand reports whether a ProxyCommand directive value is managed by sshc.
func IsManagedProxyCommand(rawValue string) bool {
	return slices.Equal(strings.Fields(rawValue), []string{"sshc", "proxy", "%n", "%h", "%p"})
}

// KnockRequest specifies a lossless knock set or knock unset edit on a concrete host.
type KnockRequest struct {
	Command    string // "knock-set" or "knock-unset"
	Alias      string
	Sequence   []string
	Delay      string // non-empty only when --delay was explicitly passed
	Force      bool
	Split      bool
	AllAliases bool
}

// KnockPlanResult bundles the lossless file Plan with non-fatal warning codes and normalized metadata.
type KnockPlanResult struct {
	Plan       *Plan
	Warnings   []string
	Knock      *KnockMeta
	KnockDelay *string
}

// PlanKnock validates and constructs a lossless write plan for knock set / knock unset.
func (c *Catalog) PlanKnock(r KnockRequest) (*KnockPlanResult, error) {
	for _, diag := range c.Tree.Diagnostics {
		if diag.Severity != sc.SeverityError {
			continue
		}
		switch diag.Code {
		case sc.ErrFilePermissionDenied:
			return nil, &Error{"permission_denied", diag.Pos.String()}
		case sc.ErrFileReadError, sc.ErrIncludeCycle, sc.ErrIncludeDepthExceeded:
			return nil, &Error{"io_error", diag.Pos.String()}
		default:
			return nil, &Error{"parse_error", diag.String()}
		}
	}

	if r.Alias == "" {
		return nil, &Error{"usage_error", r.Alias}
	}
	if r.Split && r.AllAliases {
		return nil, &Error{"usage_error", "--split / --all-aliases"}
	}
	if r.Command != "knock-set" && r.Command != "knock-unset" {
		return nil, &Error{"usage_error", r.Command}
	}

	var normSeq []string
	if r.Command == "knock-set" {
		var err error
		normSeq, err = ParseKnockSequence(r.Sequence)
		if err != nil {
			return nil, &Error{"invalid_value", err.Error()}
		}
		if r.Delay != "" {
			d, err := time.ParseDuration(r.Delay)
			if err != nil || d <= 0 {
				return nil, &Error{"invalid_value", "--delay " + r.Delay}
			}
		}
	}

	b, err := c.Find(r.Alias)
	if err != nil {
		var he *Error
		if errors.As(err, &he) && he.Code == "ambiguous_host" {
			return nil, &Error{"host_conflict", he.Detail}
		}
		return nil, err
	}
	if b.InvalidMeta {
		return nil, &Error{"parse_error", fmt.Sprintf("%s: invalid # sshc: metadata line", b.Doc.Path)}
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
				return nil, &Error{"usage_error", "--split"}
			}
		}
	}

	t := shape(b)
	headerStart := lineOffset(b.Doc, t.header.Pos().Line)
	origBlock, _ := t.render(t.header.RawLine(), nil, false)
	headerEnd := headerStart + len(origBlock)

	p := &Plan{
		Command:   r.Command,
		Alias:     r.Alias,
		File:      b.Doc.Path,
		Canonical: b.Doc.Canonical,
		Before:    b.Doc.Bytes(),
		Existed:   true,
		Lines:     1 + len(t.body),
		tree:      c.Tree,
	}

	if r.Command == "knock-set" {
		// Reject ProxyJump unconditionally (even with --force): check both local block and effective config.
		if pj := findEffectiveProxyJump(c, b, r.Alias); pj != "" {
			return nil, &Error{"proxy_conflict_jump", pj}
		}
		// Reject existing custom ProxyCommand unless --force is supplied.
		if existingPC := findBlockCustomProxyCommand(t.body); existingPC != "" && !r.Force {
			return nil, &Error{"proxy_conflict", existingPC}
		}

		knockMeta := &KnockMeta{Store: "config", Sequence: normSeq}
		var knockDelay *string
		if r.Delay != "" {
			d := r.Delay
			knockDelay = &d
		}
		seqValue := strings.Join(normSeq, ",")

		if shared && r.Split {
			others := remainingAliases(b, t.header, r.Alias)
			original := ""
			if len(others) > 0 {
				original, _ = t.render(replaceValue(t.header, strings.Join(others, " ")), nil, false)
			}
			selected, _ := t.render(replaceValue(t.header, r.Alias), []Setting{{Key: "ProxyCommand", Value: ManagedProxyCommand}}, false)
			splitFields := orgMetaRawFields(b.fields)
			splitFields = append(splitFields, encodeField("knock", seqValue))
			if r.Delay != "" {
				splitFields = append(splitFields, encodeField("knock-delay", r.Delay))
			}
			selected = t.header.Format.Indent + metaPrefix + " " + strings.Join(splitFields, " ") + t.eol + selected
			updated := joinHost(original, selected, t.eol)
			p.After = slices.Concat(p.Before[:headerStart], []byte(updated), p.Before[headerEnd:])
			return &KnockPlanResult{Plan: p, Knock: knockMeta, KnockDelay: knockDelay}, nil
		}

		newBlock, _ := t.render(t.header.RawLine(), []Setting{{Key: "ProxyCommand", Value: ManagedProxyCommand}}, false)
		p.After = spliceMetaAndBlock(p.Before, b, t, headerStart, headerEnd, newBlock, func(existing []metaField) []string {
			return upsertKnockFields(existing, seqValue, r.Delay)
		})
		return &KnockPlanResult{Plan: p, Knock: knockMeta, KnockDelay: knockDelay}, nil
	}

	// knock-unset
	if !b.HasKnock {
		return nil, &Error{"knock_not_set", r.Alias}
	}

	var warnings []string
	newBody, customPreserved := removeManagedProxyCommand(t, t.header.RawLine())
	if customPreserved {
		warnings = append(warnings, "custom_proxy_command_preserved")
	}

	if shared && r.Split {
		others := remainingAliases(b, t.header, r.Alias)
		original := ""
		if len(others) > 0 {
			original, _ = t.render(replaceValue(t.header, strings.Join(others, " ")), nil, false)
		}
		selected, _ := removeManagedProxyCommand(t, replaceValue(t.header, r.Alias))
		org := orgMetaRawFields(b.fields)
		if len(org) > 0 {
			selected = t.header.Format.Indent + metaPrefix + " " + strings.Join(org, " ") + t.eol + selected
		}
		updated := joinHost(original, selected, t.eol)
		p.After = slices.Concat(p.Before[:headerStart], []byte(updated), p.Before[headerEnd:])
		return &KnockPlanResult{Plan: p, Warnings: warnings}, nil
	}

	p.After = spliceMetaAndBlock(p.Before, b, t, headerStart, headerEnd, newBody, removeKnockFields)
	return &KnockPlanResult{Plan: p, Warnings: warnings}, nil
}

func findEffectiveProxyJump(c *Catalog, b *Block, alias string) string {
	for _, n := range b.body {
		if d, ok := n.(*sc.Directive); ok && d.CanonicalKey == "ProxyJump" {
			v := strings.TrimSpace(d.RawValue)
			if v != "" && !strings.EqualFold(v, "none") {
				return v
			}
		}
	}
	resolved := c.Tree.Resolve(alias, Context())
	if pj, ok := resolved.Get("ProxyJump"); ok && !pj.IsNone && strings.TrimSpace(pj.Expanded) != "" {
		return pj.Expanded
	}
	return ""
}

func findBlockCustomProxyCommand(body []sc.Node) string {
	for _, n := range body {
		if d, ok := n.(*sc.Directive); ok && d.CanonicalKey == "ProxyCommand" {
			if !IsManagedProxyCommand(d.RawValue) {
				return d.RawValue
			}
		}
	}
	return ""
}

func remainingAliases(b *Block, header *sc.Directive, target string) []string {
	var others []string
	for i, pat := range b.Section.Patterns {
		if pat.Pattern != target {
			others = append(others, header.Args[i].Raw)
		}
	}
	return others
}

func orgMetaRawFields(fields []metaField) []string {
	var org []string
	for _, f := range fields {
		switch f.key {
		case "tags", "group", "desc":
			org = append(org, f.raw)
		}
	}
	return org
}

func upsertKnockFields(existing []metaField, seqValue, delay string) []string {
	out := make([]string, 0, len(existing)+2)
	wroteKnock := false
	wroteDelay := false
	for _, f := range existing {
		switch f.key {
		case "knock":
			out = append(out, encodeField("knock", seqValue))
			wroteKnock = true
		case "knock-delay":
			if delay != "" {
				out = append(out, encodeField("knock-delay", delay))
				wroteDelay = true
			}
		default:
			out = append(out, f.raw)
		}
	}
	if !wroteKnock {
		out = append(out, encodeField("knock", seqValue))
	}
	if delay != "" && !wroteDelay {
		out = append(out, encodeField("knock-delay", delay))
	}
	return out
}

func removeKnockFields(existing []metaField) []string {
	out := make([]string, 0, len(existing))
	for _, f := range existing {
		if f.key == "knock" || f.key == "knock-delay" {
			continue
		}
		out = append(out, f.raw)
	}
	return out
}

func removeManagedProxyCommand(t blockText, header string) (string, bool) {
	var b strings.Builder
	b.WriteString(header)
	customPreserved := false
	for _, n := range t.body {
		d, ok := n.(*sc.Directive)
		if ok && d.CanonicalKey == "ProxyCommand" {
			if IsManagedProxyCommand(d.RawValue) {
				continue
			}
			customPreserved = true
		}
		b.WriteString(n.RawLine())
	}
	return b.String(), customPreserved
}

func spliceMetaAndBlock(
	before []byte,
	b *Block,
	t blockText,
	headerStart, headerEnd int,
	newBlock string,
	buildFields func([]metaField) []string,
) []byte {
	fields := buildFields(b.fields)
	if b.effective != nil {
		metaStart := lineOffset(b.Doc, b.effective.Pos().Line)
		metaEnd := metaStart + len(b.effective.RawLine())
		metaEOL := b.effective.Format.LineEnding
		if metaEOL == "" {
			metaEOL = t.eol
		}
		var newMeta string
		if len(fields) > 0 {
			newMeta = b.effective.Format.Indent + metaPrefix + " " + strings.Join(fields, " ") + metaEOL
		}
		return slices.Concat(
			before[:metaStart],
			[]byte(newMeta),
			before[metaEnd:headerStart],
			[]byte(newBlock),
			before[headerEnd:],
		)
	}

	var insertedMeta string
	if len(fields) > 0 {
		insertedMeta = t.header.Format.Indent + metaPrefix + " " + strings.Join(fields, " ") + t.eol
	}
	return slices.Concat(
		before[:headerStart],
		[]byte(insertedMeta),
		[]byte(newBlock),
		before[headerEnd:],
	)
}
