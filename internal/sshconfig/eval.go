package sshconfig

import (
	"fmt"
	"strings"
)

// EvalContext provides caller-supplied context for static OpenSSH configuration evaluation.
type EvalContext struct {
	User           string                      // Optional explicit target user (e.g. ssh user@host)
	LocalUser      string                      // Local username (%u and Match localuser)
	LocalHost      string                      // Local hostname (%l and %C)
	LocalHostShort string                      // Optional short local hostname (%L)
	HomeDir        string                      // Local home directory (%d)
	LocalUID       string                      // Local UID (%i)
	Tag            string                      // Optional initial Tag (like ssh -P)
	Env            func(string) (string, bool) // Optional environment variable resolver for ${ENV}
}

// OptionValue stores a resolved option's canonical key, original spelling, raw & expanded values, and provenance.
type OptionValue struct {
	CanonicalKey      string
	RawKeyword        string
	RawValue          string
	Expanded          string
	Tokens            []string
	ExpandedTokens    []string
	Source            SourcePos
	SectionLine       int
	IsNone            bool
	AlgorithmModifier byte // '+', '-', '^', or 0
}

// SkippedMatch records a dynamic Match block that static evaluation skipped without executing external logic.
type SkippedMatch struct {
	Pos      SourcePos
	Reason   string // "exec", "canonical", or "localnetwork"
	Criteria []MatchCriterion
}

// AppliedSection records a Host or Match section that matched (or dynamically may match)
// the target host in OpenSSH evaluation order.
type AppliedSection struct {
	Kind    SectionKind
	Header  string
	File    string
	Line    int
	Section *Section
	Dynamic bool
	Reason  string // "" for matched static sections, or "exec" / "canonical" / "localnetwork"
}

// ResolvedConfig represents the effective static OpenSSH configuration for a single target host alias.
type ResolvedConfig struct {
	OriginalHost    string
	ProxyOption     string // First applicable ProxyCommand or ProxyJump; OpenSSH only uses one.
	MatchedSection  bool   // A Match condition applied to the target.
	EffectiveHost   string
	Options         map[string]OptionValue
	MultiOptions    map[string][]OptionValue
	HasMatchExec    bool
	SkippedDynamic  []SkippedMatch
	MatchedMatches  []SourcePos
	AppliedSections []AppliedSection
	Incomplete      bool
	Diagnostics     []Diagnostic
}

// Get returns a resolved first-wins option by canonical or case-insensitive keyword name (including aliases).
func (r *ResolvedConfig) Get(key string) (OptionValue, bool) {
	if r == nil {
		return OptionValue{}, false
	}
	canon := canonicalLookupKey(key)
	v, ok := r.Options[canon]
	return v, ok
}

// GetAll returns resolved accumulative option entries by canonical or case-insensitive keyword name.
func (r *ResolvedConfig) GetAll(key string) []OptionValue {
	if r == nil {
		return nil
	}
	canon := canonicalLookupKey(key)
	return r.MultiOptions[canon]
}

func canonicalLookupKey(key string) string {
	if spec, ok := defaultRegistry.Lookup(key); ok {
		return spec.EffectiveCanonical()
	}
	return key
}

// Resolve evaluates the effective OpenSSH configuration for target host alias using a single Document.
func (d *Document) Resolve(target string, ctx EvalContext) *ResolvedConfig {
	tree := &ConfigTree{
		RootPath:           d.Path,
		Exists:             true,
		Root:               d,
		Files:              []*Document{d},
		HasMatchExec:       d.HasMatchExec,
		MatchExecLocations: append([]SourcePos(nil), d.MatchExecLocations...),
		Diagnostics:        append([]Diagnostic(nil), d.Diagnostics...),
	}
	return tree.Resolve(target, ctx)
}

// Resolve evaluates the effective OpenSSH configuration for target host alias across the full ConfigTree.
// It never executes Match exec commands and follows OpenSSH activep scoping, first-match-wins,
// multi-value accumulation, SendEnv negation, Tag/Match tagged, and Match final second-pass rules.
func (t *ConfigTree) Resolve(target string, ctx EvalContext) *ResolvedConfig {
	res := &ResolvedConfig{
		OriginalHost:  target,
		EffectiveHost: target,
		Options:       make(map[string]OptionValue),
		MultiOptions:  make(map[string][]OptionValue),
	}
	if t == nil || t.Root == nil {
		return res
	}
	res.HasMatchExec = t.HasMatchExec

	st := &evalState{
		originalHost:    target,
		effectiveHost:   target,
		effectiveUser:   ctx.User,
		effectiveTag:    ctx.Tag,
		ctx:             ctx,
		res:             res,
		appliedPos:      make(map[SourcePos]bool),
		skippedPos:      make(map[SourcePos]bool),
		matchedMatchPos: make(map[SourcePos]bool),
		appliedSecPos:   make(map[SourcePos]bool),
	}

	wantFinal := treeHasMatchFinal(t)

	// Pass 1: standard OpenSSH evaluation pass.
	st.evalDocument(t.Root, true, false)

	// Pass 2: OpenSSH final pass when any Match final exists in the tree.
	if wantFinal {
		st.evalDocument(t.Root, true, true)
	}

	res.EffectiveHost = st.effectiveHost

	// Finalize token expansion across all resolved options using settled values.
	tokCtx := st.tokenContext()
	for k, opt := range res.Options {
		spec, ok := defaultRegistry.Lookup(opt.CanonicalKey)
		if !ok {
			continue
		}
		if k == "HostName" {
			// HostName was already expanded against OriginalHost (%h = OriginalHost, %% = %).
			opt.ExpandedTokens = []string{opt.Expanded}
			res.Options[k] = opt
			continue
		}
		if len(opt.Tokens) > 1 && spec.Kind != ValueRestOfLine {
			opt.ExpandedTokens = make([]string, len(opt.Tokens))
			for i, tok := range opt.Tokens {
				opt.ExpandedTokens[i] = ExpandTokens(spec, tok, tokCtx)
			}
			opt.Expanded = strings.Join(opt.ExpandedTokens, " ")
		} else {
			opt.Expanded = ExpandTokens(spec, opt.RawValue, tokCtx)
			if len(opt.Tokens) == 1 {
				opt.ExpandedTokens = []string{opt.Expanded}
			}
		}
		res.Options[k] = opt
	}
	for k, list := range res.MultiOptions {
		spec, ok := defaultRegistry.Lookup(k)
		if !ok {
			continue
		}
		for i := range list {
			if len(list[i].Tokens) > 1 && spec.Kind != ValueRestOfLine {
				list[i].ExpandedTokens = make([]string, len(list[i].Tokens))
				for j, tok := range list[i].Tokens {
					list[i].ExpandedTokens[j] = ExpandTokens(spec, tok, tokCtx)
				}
				list[i].Expanded = strings.Join(list[i].ExpandedTokens, " ")
			} else {
				list[i].Expanded = ExpandTokens(spec, list[i].RawValue, tokCtx)
				if len(list[i].Tokens) == 1 {
					list[i].ExpandedTokens = []string{list[i].Expanded}
				}
			}
		}
		res.MultiOptions[k] = list
	}

	return res
}

// HostAliases returns concrete (non-wildcard, non-negated) host aliases declared in Host blocks
// in encounter order across the ConfigTree (deduplicated).
func (t *ConfigTree) HostAliases() []string {
	if t == nil {
		return nil
	}
	seen := make(map[string]bool)
	var out []string
	for _, doc := range t.Files {
		for _, sec := range doc.Sections {
			if sec.Kind != SectionHost {
				continue
			}
			for _, p := range sec.Patterns {
				if p.Negated || p.HasWildcard || p.Pattern == "" {
					continue
				}
				if !seen[p.Pattern] {
					seen[p.Pattern] = true
					out = append(out, p.Pattern)
				}
			}
		}
	}
	return out
}

func treeHasMatchFinal(t *ConfigTree) bool {
	for _, doc := range t.Files {
		for _, sec := range doc.Sections {
			if sec.Kind != SectionMatch {
				continue
			}
			for _, c := range sec.Criteria {
				if c.Keyword == "final" {
					return true
				}
			}
		}
	}
	return false
}

type evalState struct {
	originalHost    string
	effectiveHost   string
	effectiveUser   string
	effectiveTag    string
	ctx             EvalContext
	res             *ResolvedConfig
	appliedPos      map[SourcePos]bool
	skippedPos      map[SourcePos]bool
	matchedMatchPos map[SourcePos]bool
	appliedSecPos   map[SourcePos]bool
}

func (s *evalState) recordAppliedSection(doc *Document, sec *Section, dynamic bool, reason string) {
	if sec == nil || sec.Header == nil {
		return
	}
	pos := sec.Header.Position
	if s.appliedSecPos[pos] {
		return
	}
	s.appliedSecPos[pos] = true
	s.res.AppliedSections = append(s.res.AppliedSections, AppliedSection{
		Kind:    sec.Kind,
		Header:  strings.TrimSpace(sec.Header.Format.RawText),
		File:    doc.Path,
		Line:    pos.Line,
		Section: sec,
		Dynamic: dynamic,
		Reason:  reason,
	})
}

func (s *evalState) tokenContext() TokenContext {
	port := "22"
	if v, ok := s.res.Options["Port"]; ok && v.RawValue != "" {
		port = v.RawValue
	}
	user := s.effectiveUser
	if user == "" {
		user = s.ctx.LocalUser
	}
	hostKeyAlias := ""
	if v, ok := s.res.Options["HostKeyAlias"]; ok {
		hostKeyAlias = v.RawValue
	}
	proxyJump := ""
	if v, ok := s.res.Options["ProxyJump"]; ok {
		proxyJump = v.RawValue
	}
	return TokenContext{
		OriginalHost:   s.originalHost,
		RemoteHost:     s.effectiveHost,
		RemotePort:     port,
		RemoteUser:     user,
		LocalUser:      s.ctx.LocalUser,
		LocalHost:      s.ctx.LocalHost,
		LocalHostShort: s.ctx.LocalHostShort,
		HomeDir:        s.ctx.HomeDir,
		LocalUID:       s.ctx.LocalUID,
		HostKeyAlias:   hostKeyAlias,
		ProxyJump:      proxyJump,
		Env:            s.ctx.Env,
	}
}

// evalDocument faithfully mirrors OpenSSH readconf.c activep scoping:
// Each included document starts with its own local active flag (inheriting true when entered),
// and Host/Match directives inside the document never mutate the caller's active state.
func (s *evalState) evalDocument(doc *Document, initialActive bool, finalPass bool) {
	active := initialActive
	for _, sec := range doc.Sections {
		sectionLine := 0
		switch sec.Kind {
		case SectionGlobal:
			active = initialActive
		case SectionHost:
			if sec.Header != nil {
				sectionLine = sec.Header.Position.Line
			}
			active = MatchPatterns(s.originalHost, sec.Patterns)
			if active {
				s.recordAppliedSection(doc, sec, false, "")
			}
		case SectionMatch:
			if sec.Header != nil {
				sectionLine = sec.Header.Position.Line
			}
			matched, dynamicReason := s.evalMatchSection(sec, finalPass)
			active = matched
			if dynamicReason != "" {
				if !s.excludedByFixedMatchCriteria(sec, finalPass) {
					s.recordAppliedSection(doc, sec, true, dynamicReason)
				}
			} else if active {
				s.recordAppliedSection(doc, sec, false, "")
				s.res.MatchedSection = true
				if sec.Header != nil && !s.matchedMatchPos[sec.Header.Position] {
					s.matchedMatchPos[sec.Header.Position] = true
					s.res.MatchedMatches = append(s.res.MatchedMatches, sec.Header.Position)
				}
			}
		}

		if !active {
			continue
		}

		for _, node := range sec.Nodes {
			dir, ok := node.(*Directive)
			if !ok || dir.Invalid || dir.Unknown {
				continue
			}

			if dir.CanonicalKey == "Include" {
				if dir.Include == nil {
					continue
				}
				// Conditional Include inside an active block: each included doc starts active=true
				// and does not leak inner Host/Match state back into this document.
				for _, entry := range dir.Include.Entries {
					for _, subDoc := range entry.Documents {
						s.evalDocument(subDoc, true, finalPass)
					}
				}
				continue
			}

			if dir.Spec.Kind == ValueControl {
				continue
			}

			// Do not double-apply directives already processed in Pass 1 during Pass 2.
			if s.appliedPos[dir.Position] {
				continue
			}
			s.appliedPos[dir.Position] = true

			s.applyDirective(dir, sectionLine)
		}
	}
}

func (s *evalState) excludedByFixedMatchCriteria(sec *Section, finalPass bool) bool {
	for _, crit := range sec.Criteria {
		var matched bool
		switch crit.Keyword {
		case "final":
			matched = finalPass
		case "originalhost":
			matched = MatchPatterns(s.originalHost, crit.Patterns)
		case "localuser":
			if s.ctx.LocalUser == "" {
				continue
			}
			matched = MatchPatterns(s.ctx.LocalUser, crit.Patterns)
		default:
			continue
		}
		if crit.Negated {
			matched = !matched
		}
		if !matched {
			return true
		}
	}
	return false
}

func (s *evalState) evalMatchSection(sec *Section, finalPass bool) (bool, string) {
	// Check for dynamic runtime-only criteria (exec, canonical, localnetwork) first so we never
	// execute shell commands or silently guess dynamic match outcomes.
	for _, crit := range sec.Criteria {
		switch crit.Keyword {
		case "exec", "canonical", "localnetwork":
			if crit.Keyword == "exec" {
				s.res.HasMatchExec = true
			}
			pos := SourcePos{}
			if sec.Header != nil {
				pos = sec.Header.Position
			}
			if !s.skippedPos[pos] {
				s.skippedPos[pos] = true
				s.res.Incomplete = true
				s.res.SkippedDynamic = append(s.res.SkippedDynamic, SkippedMatch{
					Pos:      pos,
					Reason:   crit.Keyword,
					Criteria: sec.Criteria,
				})
				s.res.Diagnostics = append(s.res.Diagnostics, Diagnostic{
					Severity: SeverityWarning,
					Code:     ErrDynamicMatchSkipped,
					Pos:      pos,
					Message:  fmt.Sprintf("skipped dynamic Match %s block during static evaluation", crit.Keyword),
				})
			}
			return false, crit.Keyword
		}
	}

	for _, crit := range sec.Criteria {
		var matched bool
		switch crit.Keyword {
		case "all":
			matched = true
		case "final":
			matched = finalPass
		case "originalhost":
			matched = MatchPatterns(s.originalHost, crit.Patterns)
		case "host":
			matched = MatchPatterns(s.effectiveHost, crit.Patterns)
		case "user":
			user := s.effectiveUser
			if user == "" {
				user = s.ctx.LocalUser
			}
			matched = MatchPatterns(user, crit.Patterns)
		case "localuser":
			matched = MatchPatterns(s.ctx.LocalUser, crit.Patterns)
		case "tagged":
			matched = s.effectiveTag != "" && MatchPatterns(s.effectiveTag, crit.Patterns)
		default:
			return false, ""
		}
		if crit.Negated {
			matched = !matched
		}
		if !matched {
			return false, ""
		}
	}
	return true, ""
}

func (s *evalState) applyDirective(dir *Directive, sectionLine int) {
	key := dir.CanonicalKey
	spec := dir.Spec
	if s.res.ProxyOption == "" && (key == "ProxyJump" || key == "ProxyCommand") {
		s.res.ProxyOption = key
	}

	switch spec.Kind {
	case ValueSendEnv:
		// SendEnv accumulates patterns across lines and removes previously added matching patterns on "-pattern".
		existing := s.res.MultiOptions[key]
		for _, arg := range dir.Args {
			pat := arg.Value
			if strings.HasPrefix(pat, "-") && len(pat) > 1 {
				removePat := pat[1:]
				filtered := existing[:0]
				for _, item := range existing {
					if !MatchPattern(item.RawValue, removePat) {
						filtered = append(filtered, item)
					}
				}
				existing = filtered
				continue
			}
			existing = append(existing, OptionValue{
				CanonicalKey: key,
				RawKeyword:   dir.RawKeyword,
				RawValue:     pat,
				Expanded:     pat,
				Tokens:       []string{pat},
				Source:       dir.Position,
				SectionLine:  sectionLine,
			})
		}
		s.res.MultiOptions[key] = existing

	case ValueAccumulate:
		ov := buildOptionValue(dir, sectionLine)
		s.res.MultiOptions[key] = append(s.res.MultiOptions[key], ov)

	default:
		// Single-value, optional-two, single-line multi-token (SetEnv, UserKnownHostsFile, etc.),
		// rest-of-line commands, and algorithm lists all follow OpenSSH first-obtained-value-wins.
		if _, exists := s.res.Options[key]; exists {
			return
		}
		ov := buildOptionValue(dir, sectionLine)

		// Apply dynamic state updates needed by subsequent Match criteria in the same or final pass.
		switch key {
		case "HostName":
			hnSpec, _ := defaultRegistry.Lookup("HostName")
			expanded := ExpandTokens(hnSpec, ov.RawValue, TokenContext{
				OriginalHost: s.originalHost,
				RemoteHost:   s.originalHost,
			})
			ov.Expanded = expanded
			s.effectiveHost = expanded
		case "User":
			if s.effectiveUser == "" {
				s.effectiveUser = ov.RawValue
			}
		case "Tag":
			if !ov.IsNone {
				s.effectiveTag = ov.RawValue
			} else {
				s.effectiveTag = ""
			}
		}
		s.res.Options[key] = ov
	}
}

func buildOptionValue(dir *Directive, sectionLine int) OptionValue {
	vals := dir.Values()
	rawVal := dir.RawValue
	if dir.Spec.Kind != ValueRestOfLine {
		if len(vals) == 1 {
			rawVal = vals[0]
		} else if len(vals) > 1 {
			rawVal = strings.Join(vals, " ")
		}
	}

	isNone := dir.Spec.SupportsNone && len(vals) == 1 && strings.EqualFold(vals[0], "none")
	var algMod byte
	if dir.Spec.Kind == ValueAlgorithmList && len(rawVal) > 0 {
		switch rawVal[0] {
		case '+', '-', '^':
			algMod = rawVal[0]
		}
	}

	return OptionValue{
		CanonicalKey:      dir.CanonicalKey,
		RawKeyword:        dir.RawKeyword,
		RawValue:          rawVal,
		Expanded:          rawVal,
		Tokens:            vals,
		Source:            dir.Position,
		SectionLine:       sectionLine,
		IsNone:            isNone,
		AlgorithmModifier: algMod,
	}
}
