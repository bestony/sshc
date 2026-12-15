package sshconfig

import (
	"fmt"
	"strings"
)

// ParseOption configures single-file parsing.
type ParseOption func(*parseConfig)

type parseConfig struct {
	registry *Registry
}

// WithRegistry configures ParseBytes to use a custom or extended directive registry.
func WithRegistry(reg *Registry) ParseOption {
	return func(c *parseConfig) {
		if reg != nil {
			c.registry = reg
		}
	}
}

// ParseBytes parses a single ssh_config document from raw bytes into a lossless CST.
// Syntax errors are collected in Document.Diagnostics without aborting subsequent lines.
func ParseBytes(path string, data []byte, opts ...ParseOption) *Document {
	cfg := parseConfig{registry: defaultRegistry}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	hasBOM, lines := splitLines(data)
	doc := &Document{
		Path:   path,
		HasBOM: hasBOM,
	}

	if hasBOM {
		doc.Diagnostics = append(doc.Diagnostics, Diagnostic{
			Severity: SeverityCompat,
			Code:     ErrCompatUTF8BOM,
			Pos:      SourcePos{File: path, Line: 1, Column: 1},
			Message:  "UTF-8 BOM detected; OpenSSH (Linux, macOS, and Windows OpenSSH 8.1) rejects configuration files with a leading BOM",
		})
	}

	var currentSection *Section
	ensureGlobal := func() *Section {
		if currentSection == nil {
			currentSection = &Section{Kind: SectionGlobal}
			doc.Sections = append(doc.Sections, currentSection)
		}
		return currentSection
	}

	var ignoreUnknownPatterns []string

	for _, raw := range lines {
		pos := SourcePos{File: path, Line: raw.lineNum}
		lr := lexLine(raw, cfg.registry)
		fmtMeta := RawFormat{
			Indent:     lr.indent,
			Separator:  lr.separator,
			TrailingWS: lr.trailingWS,
			LineEnding: raw.lineEnding,
			RawText:    raw.text,
		}

		switch lr.kind {
		case lexBlank:
			sec := ensureGlobal()
			sec.Nodes = append(sec.Nodes, &BlankLine{Position: pos, Format: fmtMeta})
			continue

		case lexComment:
			sec := ensureGlobal()
			sec.Nodes = append(sec.Nodes, &CommentLine{
				Position: pos,
				Text:     lr.commentText,
				Format:   fmtMeta,
			})
			continue
		}

		dir := &Directive{
			Position:      pos,
			RawKeyword:    lr.rawKeyword,
			Args:          lr.args,
			RawValue:      lr.rawValue,
			InlineComment: lr.inlineComment,
			Format:        fmtMeta,
		}

		spec, known := cfg.registry.Lookup(lr.keyword)
		if known {
			dir.Spec = spec
			dir.CanonicalKey = spec.EffectiveCanonical()
		} else {
			dir.CanonicalKey = lr.keyword
			dir.Unknown = true
		}

		// Record lexical errors first without stopping parsing of subsequent lines.
		if lr.unterminatedQ {
			dir.Invalid = true
			doc.Diagnostics = append(doc.Diagnostics, Diagnostic{
				Severity: SeverityError,
				Code:     ErrUnterminatedQuote,
				Pos:      SourcePos{File: path, Line: raw.lineNum, Column: lr.untermCol},
				Message:  fmt.Sprintf("unterminated quote in directive %q", lr.rawKeyword),
			})
			sec := ensureGlobal()
			sec.Nodes = append(sec.Nodes, dir)
			continue
		}

		if lr.doubleEquals {
			dir.Invalid = true
			doc.Diagnostics = append(doc.Diagnostics, Diagnostic{
				Severity: SeverityError,
				Code:     ErrInvalidEqualsSeparator,
				Pos:      SourcePos{File: path, Line: raw.lineNum, Column: lr.equalsCol},
				Message:  fmt.Sprintf("unexpected extra '=' separator in directive %q", lr.rawKeyword),
			})
			sec := ensureGlobal()
			sec.Nodes = append(sec.Nodes, dir)
			continue
		}

		// Inline '#' comments on standard directives are unsupported by OpenSSH 8.1 (introduced with argv_split in 8.5+).
		if dir.InlineComment != "" && (!known || spec.Kind != ValueRestOfLine) {
			doc.Diagnostics = append(doc.Diagnostics, Diagnostic{
				Severity:   SeverityCompat,
				Code:       ErrCompatOpenSSH81InlineComment,
				Pos:        pos,
				MinVersion: "8.5",
				Message:    fmt.Sprintf("inline '#' comment on directive %q is unsupported by OpenSSH 8.1 (requires OpenSSH 8.5+)", lr.rawKeyword),
			})
		}

		// Unknown keyword handling with IgnoreUnknown support.
		if dir.Unknown {
			ignored := false
			for _, pat := range ignoreUnknownPatterns {
				if MatchPatternListCaseInsensitive(lr.keyword, pat) {
					ignored = true
					break
				}
			}
			dir.IgnoredUnknown = ignored
			if !ignored {
				doc.Diagnostics = append(doc.Diagnostics, Diagnostic{
					Severity: SeverityWarning,
					Code:     ErrUnknownKeyword,
					Pos:      pos,
					Message:  fmt.Sprintf("unknown configuration keyword %q", lr.rawKeyword),
				})
			}
			sec := ensureGlobal()
			sec.Nodes = append(sec.Nodes, dir)
			continue
		}

		// OpenSSH 8.1+ version compatibility diagnostics for newer directives.
		if spec.MinOpenSSHVersion != "" {
			doc.Diagnostics = append(doc.Diagnostics, Diagnostic{
				Severity:   SeverityCompat,
				Code:       ErrCompatOpenSSHVersion,
				Pos:        pos,
				MinVersion: spec.MinOpenSSHVersion,
				Message:    fmt.Sprintf("directive %q requires OpenSSH %s+ (unsupported on OpenSSH 8.1)", dir.RawKeyword, spec.MinOpenSSHVersion),
			})
		}

		// Structural control directives.
		switch dir.CanonicalKey {
		case "Host":
			if len(dir.Args) == 0 {
				dir.Invalid = true
				doc.Diagnostics = append(doc.Diagnostics, Diagnostic{
					Severity: SeverityError,
					Code:     ErrMissingArgument,
					Pos:      pos,
					Message:  "Host directive requires at least one pattern",
				})
				sec := ensureGlobal()
				sec.Nodes = append(sec.Nodes, dir)
				continue
			}
			patterns := make([]HostPattern, 0, len(dir.Args))
			for _, arg := range dir.Args {
				patterns = append(patterns, ParseHostPattern(arg.Value))
			}
			sec := &Section{
				Kind:     SectionHost,
				Header:   dir,
				Patterns: patterns,
			}
			doc.Sections = append(doc.Sections, sec)
			currentSection = sec
			continue

		case "Match":
			if len(dir.Args) == 0 {
				dir.Invalid = true
				doc.Diagnostics = append(doc.Diagnostics, Diagnostic{
					Severity: SeverityError,
					Code:     ErrMissingArgument,
					Pos:      pos,
					Message:  "Match directive requires at least one criterion",
				})
				sec := ensureGlobal()
				sec.Nodes = append(sec.Nodes, dir)
				continue
			}
			criteria, diags, hasExec, invalid := parseMatchCriteria(pos, dir.Args)
			doc.Diagnostics = append(doc.Diagnostics, diags...)
			if hasExec {
				doc.HasMatchExec = true
				doc.MatchExecLocations = append(doc.MatchExecLocations, pos)
			}
			if invalid {
				dir.Invalid = true
				sec := ensureGlobal()
				sec.Nodes = append(sec.Nodes, dir)
				continue
			}
			sec := &Section{
				Kind:     SectionMatch,
				Header:   dir,
				Criteria: criteria,
			}
			doc.Sections = append(doc.Sections, sec)
			currentSection = sec
			continue

		case "IgnoreUnknown":
			if len(dir.Args) == 0 {
				dir.Invalid = true
				doc.Diagnostics = append(doc.Diagnostics, Diagnostic{
					Severity: SeverityError,
					Code:     ErrMissingArgument,
					Pos:      pos,
					Message:  "IgnoreUnknown directive requires a pattern-list argument",
				})
			} else {
				if len(dir.Args) > 1 {
					doc.Diagnostics = append(doc.Diagnostics, Diagnostic{
						Severity: SeverityError,
						Code:     ErrExtraArguments,
						Pos:      pos,
						Message:  "IgnoreUnknown directive has extra arguments",
					})
				}
				ignoreUnknownPatterns = append(ignoreUnknownPatterns, dir.Args[0].Value)
			}
			sec := ensureGlobal()
			sec.Nodes = append(sec.Nodes, dir)
			continue

		case "Include":
			if len(dir.Args) == 0 {
				dir.Invalid = true
				doc.Diagnostics = append(doc.Diagnostics, Diagnostic{
					Severity: SeverityError,
					Code:     ErrMissingArgument,
					Pos:      pos,
					Message:  "Include directive requires at least one pathname",
				})
			} else {
				dir.Include = &IncludeRef{Patterns: dir.Values()}
			}
			sec := ensureGlobal()
			sec.Nodes = append(sec.Nodes, dir)
			continue
		}

		// Standard directive argument count validation.
		if spec.Kind == ValueRestOfLine {
			if strings.TrimSpace(dir.RawValue) == "" {
				dir.Invalid = true
				doc.Diagnostics = append(doc.Diagnostics, Diagnostic{
					Severity: SeverityError,
					Code:     ErrMissingArgument,
					Pos:      pos,
					Message:  fmt.Sprintf("directive %q requires an argument", dir.RawKeyword),
				})
			}
		} else {
			if len(dir.Args) < spec.MinArgs {
				dir.Invalid = true
				doc.Diagnostics = append(doc.Diagnostics, Diagnostic{
					Severity: SeverityError,
					Code:     ErrMissingArgument,
					Pos:      pos,
					Message:  fmt.Sprintf("directive %q requires at least %d argument(s)", dir.RawKeyword, spec.MinArgs),
				})
			} else if spec.MaxArgs > 0 && len(dir.Args) > spec.MaxArgs {
				dir.Invalid = true
				doc.Diagnostics = append(doc.Diagnostics, Diagnostic{
					Severity: SeverityError,
					Code:     ErrExtraArguments,
					Pos:      pos,
					Message:  fmt.Sprintf("directive %q accepts at most %d argument(s), got %d", dir.RawKeyword, spec.MaxArgs, len(dir.Args)),
				})
			}
		}

		sec := ensureGlobal()
		sec.Nodes = append(sec.Nodes, dir)
	}

	return doc
}

type matchCriterionSpec struct {
	takesArg      bool
	isPatternList bool
	minVersion    string
}

var validMatchCriteria = map[string]matchCriterionSpec{
	"all":          {takesArg: false},
	"canonical":    {takesArg: false},
	"final":        {takesArg: false},
	"host":         {takesArg: true, isPatternList: true},
	"originalhost": {takesArg: true, isPatternList: true},
	"user":         {takesArg: true, isPatternList: true},
	"localuser":    {takesArg: true, isPatternList: true},
	"exec":         {takesArg: true, isPatternList: false},
	"tagged":       {takesArg: true, isPatternList: true, minVersion: "8.8"},
	"localnetwork": {takesArg: true, isPatternList: true, minVersion: "9.4"},
}

func parseMatchCriteria(pos SourcePos, args []Arg) ([]MatchCriterion, []Diagnostic, bool, bool) {
	var criteria []MatchCriterion
	var diags []Diagnostic
	hasExec := false
	invalid := false
	seenAll := false
	seenNonPass := false

	for i := 0; i < len(args); i++ {
		tok := args[i].Value
		rawName := tok
		sep := " "
		inlineArg := ""
		hasInlineArg := false

		// Support criterion=value form (e.g., host=*.prod,!bastion.prod or !user=root).
		if eqIdx := strings.IndexByte(tok, '='); eqIdx != -1 {
			rawName = tok[:eqIdx]
			inlineArg = tok[eqIdx+1:]
			sep = "="
			hasInlineArg = true
		}

		negated := false
		nameWithoutBang := rawName
		if strings.HasPrefix(nameWithoutBang, "!") {
			negated = true
			nameWithoutBang = nameWithoutBang[1:]
		}
		lower := strings.ToLower(nameWithoutBang)

		spec, ok := validMatchCriteria[lower]
		if !ok {
			invalid = true
			diags = append(diags, Diagnostic{
				Severity: SeverityError,
				Code:     ErrInvalidMatchSyntax,
				Pos:      pos,
				Message:  fmt.Sprintf("unknown Match criterion %q", rawName),
			})
			continue
		}

		if spec.minVersion != "" {
			diags = append(diags, Diagnostic{
				Severity:   SeverityCompat,
				Code:       ErrCompatOpenSSHVersion,
				Pos:        pos,
				MinVersion: spec.minVersion,
				Message:    fmt.Sprintf("Match criterion %q requires OpenSSH %s+ (unsupported on OpenSSH 8.1)", lower, spec.minVersion),
			})
		}

		if lower == "all" {
			if negated || hasInlineArg || seenNonPass || i != len(args)-1 {
				invalid = true
				diags = append(diags, Diagnostic{
					Severity: SeverityError,
					Code:     ErrInvalidMatchSyntax,
					Pos:      pos,
					Message:  "Match 'all' criterion must appear alone or immediately after 'canonical'/'final' without negation or argument",
				})
				continue
			}
			seenAll = true
			criteria = append(criteria, MatchCriterion{
				Keyword: lower,
				RawName: nameWithoutBang,
			})
			continue
		}

		if seenAll {
			invalid = true
			diags = append(diags, Diagnostic{
				Severity: SeverityError,
				Code:     ErrInvalidMatchSyntax,
				Pos:      pos,
				Message:  "Match 'all' cannot be combined with subsequent criteria",
			})
			continue
		}

		if !spec.takesArg {
			if hasInlineArg {
				invalid = true
				diags = append(diags, Diagnostic{
					Severity: SeverityError,
					Code:     ErrInvalidMatchSyntax,
					Pos:      pos,
					Message:  fmt.Sprintf("Match criterion %q does not accept an argument", lower),
				})
				continue
			}
			criteria = append(criteria, MatchCriterion{
				Keyword: lower,
				RawName: nameWithoutBang,
				Negated: negated,
			})
			continue
		}

		seenNonPass = true
		var argVal string
		if hasInlineArg {
			if inlineArg != "" {
				argVal = inlineArg
			} else if i+1 < len(args) {
				// Handles "Match host= foo".
				i++
				argVal = args[i].Value
			} else {
				invalid = true
				diags = append(diags, Diagnostic{
					Severity: SeverityError,
					Code:     ErrMissingArgument,
					Pos:      pos,
					Message:  fmt.Sprintf("Match criterion %q requires an argument", lower),
				})
				continue
			}
		} else {
			if i+1 >= len(args) {
				invalid = true
				diags = append(diags, Diagnostic{
					Severity: SeverityError,
					Code:     ErrMissingArgument,
					Pos:      pos,
					Message:  fmt.Sprintf("Match criterion %q requires an argument", lower),
				})
				continue
			}
			// Handles "Match host = foo" and "Match host =foo".
			if args[i+1].Raw == "=" {
				sep = "="
				if i+2 >= len(args) {
					invalid = true
					diags = append(diags, Diagnostic{
						Severity: SeverityError,
						Code:     ErrMissingArgument,
						Pos:      pos,
						Message:  fmt.Sprintf("Match criterion %q requires an argument after '='", lower),
					})
					i++
					continue
				}
				i += 2
				argVal = args[i].Value
			} else if strings.HasPrefix(args[i+1].Raw, "=") && len(args[i+1].Raw) > 1 {
				sep = "="
				i++
				argVal = args[i].Value[1:]
			} else {
				i++
				argVal = args[i].Value
			}
		}

		if lower == "exec" {
			hasExec = true
		}

		crit := MatchCriterion{
			Keyword:   lower,
			RawName:   nameWithoutBang,
			Negated:   negated,
			RawArg:    argVal,
			Separator: sep,
		}
		if spec.isPatternList {
			crit.Patterns = ParsePatternList(argVal)
		}
		criteria = append(criteria, crit)
	}

	return criteria, diags, hasExec, invalid
}
