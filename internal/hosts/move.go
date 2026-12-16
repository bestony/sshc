package hosts

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/bestony/sshc/internal/safewrite"
	sc "github.com/bestony/sshc/internal/sshconfig"
)

// MoveRequest describes a cross-file lossless host move request.
type MoveRequest struct {
	Alias      string
	TargetFile string
	FromFile   string
	FromSet    bool
	Split      bool
	HomeDir    string
	TargetOS   string
}

// ChangeOp records a structured file-level host mutation with 1-based inclusive line bounds.
type ChangeOp struct {
	Op    string `json:"op"`
	Lines [2]int `json:"lines"`
}

// FileMovePlan holds before/after lossless snapshots and structured changes for one file in a move.
type FileMovePlan struct {
	Role        string
	File        string
	Canonical   string
	Before      []byte
	After       []byte
	Existed     bool
	Delete      bool
	Changes     []ChangeOp
	info        os.FileInfo
	permissions string
}

// Diff emits a unified diff for this single file plan (empty when unchanged).
func (f FileMovePlan) Diff() string {
	return safewrite.UnifiedDiff(f.File, f.Before, f.After, f.Existed, f.Delete)
}

// MovePlan is a presentation-independent, two-file lossless move plan.
type MovePlan struct {
	Command  string
	Alias    string
	From     string
	To       string
	Changed  bool
	Warnings []string
	Verify     VerifyOptions
	Source     FileMovePlan
	Target     FileMovePlan
	BackupKeep int
	tree       *sc.ConfigTree
	loadOpts   []sc.LoadOption
}

// MoveCommitResult reports the outcome and individual backup paths of a committed MovePlan.
type MoveCommitResult struct {
	Changed        bool
	SourceBackup   string
	TargetBackup   string
	VerifyWarnings []VerifyWarning
}

// Diffs returns the unified diffs for source and target respectively.
func (p *MovePlan) Diffs() (sourceDiff, targetDiff string) {
	if p == nil || !p.Changed {
		return "", ""
	}
	return p.Source.Diff(), p.Target.Diff()
}

// CombinedDiff returns source and target unified diffs concatenated for text preview.
func (p *MovePlan) CombinedDiff() string {
	srcDiff, dstDiff := p.Diffs()
	switch {
	case srcDiff == "":
		return dstDiff
	case dstDiff == "":
		return srcDiff
	default:
		if !strings.HasSuffix(srcDiff, "\n") {
			return srcDiff + "\n" + dstDiff
		}
		return srcDiff + dstDiff
	}
}

// PlanMove validates a cross-file move request and builds a lossless two-file MovePlan without writing to disk.
func (c *Catalog) PlanMove(r MoveRequest) (*MovePlan, error) {
	for _, diag := range c.Tree.Diagnostics {
		switch diag.Code {
		case sc.ErrIncludeCycle, sc.ErrIncludeDepthExceeded, sc.ErrFilePermissionDenied, sc.ErrFileReadError:
			return nil, &Error{"read_failed", diag.Pos.String()}
		}
		if diag.Severity == sc.SeverityError {
			return nil, &Error{"read_failed", diag.Pos.String()}
		}
	}
	if !concrete(r.Alias) {
		return nil, &Error{"invalid_usage", r.Alias}
	}
	if strings.TrimSpace(r.TargetFile) == "" {
		return nil, &Error{"invalid_value", "--file"}
	}
	if r.FromSet && strings.TrimSpace(r.FromFile) == "" {
		return nil, &Error{"invalid_value", "--from"}
	}

	targetOS := r.TargetOS
	if targetOS == "" {
		targetOS = runtime.GOOS
	}
	homeDir := r.HomeDir
	if homeDir == "" {
		if h, err := os.UserHomeDir(); err == nil {
			homeDir = h
		}
	}

	targetAbs, err := resolveMovePath(r.TargetFile, homeDir, targetOS)
	if err != nil {
		return nil, &Error{"invalid_value", "--file"}
	}
	if info, statErr := os.Stat(targetAbs); statErr == nil && info.IsDir() {
		return nil, &Error{"invalid_value", "target_is_directory:" + targetAbs}
	}
	targetCanon, err := canonical(targetAbs)
	if err != nil {
		return nil, &Error{"invalid_value", "target_not_included:" + targetAbs}
	}

	var srcBlock *Block
	if r.FromSet {
		fromAbs, ferr := resolveMovePath(r.FromFile, homeDir, targetOS)
		if ferr != nil {
			return nil, &Error{"invalid_value", "--from"}
		}
		fromCanon, ferr := canonical(fromAbs)
		if ferr != nil {
			fromCanon = fromAbs
		}
		srcBlock, err = c.findInFile(r.Alias, fromAbs, fromCanon, targetOS)
	} else {
		srcBlock, err = c.Find(r.Alias)
	}
	if err != nil {
		return nil, err
	}

	targetDoc, conditionalOnly, inTree, err := matchIncludeTreeTarget(c.Tree, targetAbs, targetCanon, targetOS)
	if err != nil {
		return nil, err
	}
	if !inTree {
		return nil, &Error{"invalid_value", "target_not_included:" + targetAbs}
	}

	var warnings []string
	if conditionalOnly {
		warnings = append(warnings, "conditional_include")
	}

	if r.Split {
		for _, pat := range srcBlock.Section.Patterns {
			if pat.Negated || pat.HasWildcard {
				return nil, &Error{"invalid_usage", "--split"}
			}
		}
	}

	sourceAbs := absCleanPath(srcBlock.Doc.Path)
	sourceCanon := canonicalOrFallback(srcBlock.Doc.Canonical, srcBlock.Doc.Path)
	sourceBefore := srcBlock.Doc.Bytes()

	var loadOpts []sc.LoadOption
	if r.HomeDir != "" {
		loadOpts = []sc.LoadOption{sc.WithHomeDir(r.HomeDir)}
	}

	if sameCanonicalPath(sourceCanon, targetCanon, targetOS) {
		return &MovePlan{
			Command:  "mv",
			Alias:    r.Alias,
			From:     sourceAbs,
			To:       targetAbs,
			Changed:  false,
			Warnings: warnings,
			Source: FileMovePlan{
				Role:      "source",
				File:      sourceAbs,
				Canonical: sourceCanon,
				Before:    sourceBefore,
				After:     sourceBefore,
				Existed:   true,
				Changes:   []ChangeOp{},
			},
			Target: FileMovePlan{
				Role:      "target",
				File:      targetAbs,
				Canonical: targetCanon,
				Before:    sourceBefore,
				After:     sourceBefore,
				Existed:   true,
				Changes:   []ChangeOp{},
			},
			tree:     c.Tree,
			loadOpts: loadOpts,
		}, nil
	}

	shared := len(srcBlock.Section.Patterns) > 1
	if shared && !r.Split {
		return nil, &Error{"multi_alias_block", r.Alias}
	}

	// Guard against creating duplicate definitions in the target file.
	for _, existing := range c.byAlias[r.Alias] {
		exCanon := canonicalOrFallback(existing.Doc.Canonical, existing.Doc.Path)
		if sameCanonicalPath(exCanon, targetCanon, targetOS) {
			return nil, &Error{"host_exists", r.Alias}
		}
	}

	targetExisted := targetDoc != nil
	if targetDoc == nil {
		// Check whether an existing file on disk matches (e.g., created concurrently);
		// otherwise construct an empty document for lossless insertion.
		if data, rerr := os.ReadFile(targetCanon); rerr == nil {
			targetDoc = sc.ParseBytes(targetAbs, data)
			targetDoc.Canonical = targetCanon
			targetExisted = true
		} else if !errors.Is(rerr, os.ErrNotExist) {
			return nil, &Error{"read_failed", targetAbs}
		} else {
			targetDoc = sc.ParseBytes(targetAbs, nil)
			targetDoc.Canonical = targetCanon
		}
	}

	t := shape(srcBlock)
	headerStart := lineOffset(srcBlock.Doc, t.header.Pos().Line)
	orig, _ := t.render(t.header.RawLine(), nil, false)
	blockEnd := headerStart + len(orig)

	var (
		sourceAfter  []byte
		sourceChange ChangeOp
		movedBlock   string
	)

	others := remainingAliases(srcBlock, t.header, r.Alias)
	if shared && r.Split && len(others) > 0 {
		// Rewrite only the Host header line in source; keep original prelude and body untouched.
		headerEnd := headerStart + len(t.header.RawLine())
		newHeader := replaceValue(t.header, strings.Join(others, " "))
		sourceAfter = slices.Concat(sourceBefore[:headerStart], []byte(newHeader), sourceBefore[headerEnd:])
		headerLine := t.header.Pos().Line
		sourceChange = ChangeOp{Op: "remove_host", Lines: [2]int{headerLine, headerLine}}

		selected, _ := t.render(replaceValue(t.header, r.Alias), nil, false)
		var org []string
		for _, f := range srcBlock.fields {
			switch f.key {
			case "tags", "group", "desc":
				org = append(org, f.raw)
			case "knock", "knock-delay":
				if srcBlock.HasKnock {
					org = append(org, f.raw)
				}
			}
		}
		if len(org) > 0 {
			selected = t.header.Format.Indent + metaPrefix + " " + strings.Join(org, " ") + t.eol + selected
		}
		movedBlock = selected
	} else {
		// Move the full Host block plus its contiguous preceding comment segment (# sshc: and ordinary comments).
		preludeStart := headerStart
		firstLine := t.header.Pos().Line
		if len(srcBlock.prelude) > 0 {
			firstLine = srcBlock.prelude[0].Pos().Line
			for _, n := range srcBlock.prelude {
				preludeStart -= len(n.RawLine())
			}
		}
		lastLine := t.header.Pos().Line
		if len(t.body) > 0 {
			lastLine = t.body[len(t.body)-1].Pos().Line
		}
		if shared && r.Split && len(others) == 0 {
			// Degenerate case like `Host web-1 web-1` with --split: move prelude + normalized single-alias block.
			var preludeBuf strings.Builder
			for _, n := range srcBlock.prelude {
				preludeBuf.WriteString(n.RawLine())
			}
			selected, _ := t.render(replaceValue(t.header, r.Alias), nil, false)
			movedBlock = preludeBuf.String() + selected
		} else {
			movedBlock = string(sourceBefore[preludeStart:blockEnd])
		}
		sourceAfter = slices.Concat(sourceBefore[:preludeStart], sourceBefore[blockEnd:])
		sourceChange = ChangeOp{Op: "remove_host", Lines: [2]int{firstLine, lastLine}}
	}

	targetBefore := targetDoc.Bytes()
	targetEOL := documentEnding(targetDoc)
	if !targetExisted && t.eol != "" {
		targetEOL = t.eol
	}
	blockEOL := t.eol
	if blockEOL == "" {
		blockEOL = targetEOL
	}

	// Insert before the first Host * or Match section (and its preceding comment segment), else append at EOF.
	at := len(targetBefore)
	for i, s := range targetDoc.Sections {
		isHostStar := s.Kind == sc.SectionHost && len(s.Patterns) == 1 && s.Patterns[0].Raw == "*"
		isMatch := s.Kind == sc.SectionMatch
		if isHostStar || isMatch {
			line := s.Header.Pos().Line
			if i > 0 {
				line -= len(trailingComments(targetDoc.Sections[i-1].Nodes))
			}
			at = lineOffset(targetDoc, line)
			break
		}
	}

	left := string(targetBefore[:at])
	right := string(targetBefore[at:])
	insertBlock := movedBlock
	if right != "" && insertBlock != "" && !strings.HasSuffix(insertBlock, "\n") && !strings.HasSuffix(insertBlock, "\r") {
		insertBlock += blockEOL
	}

	var joined string
	if targetDoc.HasBOM && at == 3 {
		joined = left + insertBlock
	} else {
		joined = joinHost(left, insertBlock, targetEOL)
	}
	targetAfter := []byte(joined + right)

	blockStartOffset := len(joined) - len(insertBlock)
	addStartLine := 1 + countLinesBefore(targetAfter[:blockStartOffset])
	addLineCount := countNonEmptyBlockLines(insertBlock)
	addEndLine := addStartLine + max(addLineCount-1, 0)
	targetChange := ChangeOp{Op: "add_host", Lines: [2]int{addStartLine, addEndLine}}

	return &MovePlan{
		Command:    "mv",
		Alias:      r.Alias,
		From:       sourceAbs,
		To:         targetAbs,
		Changed:    true,
		Warnings:   warnings,
		BackupKeep: c.BackupKeep,
		Source: FileMovePlan{
			Role:      "source",
			File:      sourceAbs,
			Canonical: sourceCanon,
			Before:    sourceBefore,
			After:     sourceAfter,
			Existed:   true,
			Changes:   []ChangeOp{sourceChange},
		},
		Target: FileMovePlan{
			Role:      "target",
			File:      targetAbs,
			Canonical: targetCanon,
			Before:    targetBefore,
			After:     targetAfter,
			Existed:   targetExisted,
			Changes:   []ChangeOp{targetChange},
		},
		tree:     c.Tree,
		loadOpts: loadOpts,
	}, nil
}

func (c *Catalog) findInFile(alias, fromAbs, fromCanon, targetOS string) (*Block, error) {
	all := c.byAlias[alias]
	var matches []*Block
	for _, b := range all {
		docCanon := canonicalOrFallback(b.Doc.Canonical, b.Doc.Path)
		docAbs := absCleanPath(b.Doc.Path)
		if sameCanonicalPath(docCanon, fromCanon, targetOS) || sameCanonicalPath(docAbs, fromAbs, targetOS) {
			matches = append(matches, b)
		}
	}
	switch len(matches) {
	case 0:
		return nil, &Error{"host_not_found", alias}
	case 1:
		return matches[0], nil
	default:
		places := make([]string, 0, len(matches))
		for _, b := range matches {
			places = append(places, fmt.Sprintf("%s:%d", b.Doc.Path, b.Section.Header.Pos().Line))
		}
		return nil, &Error{"ambiguous_host", alias + " (" + strings.Join(places, ", ") + ")"}
	}
}

func matchIncludeTreeTarget(tree *sc.ConfigTree, targetAbs, targetCanon, targetOS string) (targetDoc *sc.Document, conditionalOnly bool, matched bool, err error) {
	if tree == nil || !tree.Exists || tree.Root == nil {
		return nil, false, false, nil
	}

	type visitKey struct {
		canon string
		cond  bool
	}
	visited := make(map[visitKey]bool)
	var matchedUncond, matchedCond bool

	var walk func(doc *sc.Document, viaCond bool) error
	walk = func(doc *sc.Document, viaCond bool) error {
		if doc == nil {
			return nil
		}
		docCanon := canonicalOrFallback(doc.Canonical, doc.Path)
		key := visitKey{canon: normalizeCompareKey(docCanon, targetOS), cond: viaCond}
		if visited[key] {
			return nil
		}
		visited[key] = true

		if sameCanonicalPath(docCanon, targetCanon, targetOS) {
			targetDoc = doc
			if viaCond {
				matchedCond = true
			} else {
				matchedUncond = true
			}
		}

		for _, sec := range doc.Sections {
			secCond := viaCond || sec.Kind != sc.SectionGlobal
			for _, n := range sec.Nodes {
				dir, ok := n.(*sc.Directive)
				if !ok || dir.CanonicalKey != "Include" || dir.Include == nil {
					continue
				}
				for _, entry := range dir.Include.Entries {
					for _, child := range entry.Documents {
						if werr := walk(child, secCond); werr != nil {
							return werr
						}
					}
					if entry.Status == sc.IncludeDepthExceeded || entry.Status == sc.IncludeError {
						continue
					}
					okMatch, merr := sc.MatchIncludePatternCanonical(entry.Resolved, targetAbs, targetOS, canonical)
					if merr != nil {
						continue
					}
					if okMatch {
						if secCond {
							matchedCond = true
						} else {
							matchedUncond = true
						}
					}
				}
			}
		}
		return nil
	}

	if werr := walk(tree.Root, false); werr != nil {
		return nil, false, false, werr
	}

	if !matchedUncond && !matchedCond {
		return nil, false, false, nil
	}
	return targetDoc, !matchedUncond && matchedCond, true, nil
}

func resolveMovePath(raw, homeDir, targetOS string) (string, error) {
	expanded := raw
	if homeDir != "" {
		switch {
		case raw == "~":
			expanded = homeDir
		case strings.HasPrefix(raw, "~/"):
			expanded = filepath.Join(homeDir, filepath.FromSlash(raw[2:]))
		case targetOS == "windows" && strings.HasPrefix(raw, `~\`):
			expanded = filepath.Join(homeDir, filepath.FromSlash(strings.ReplaceAll(raw[2:], `\`, "/")))
		}
	}
	abs, err := filepath.Abs(expanded)
	if err != nil {
		return "", err
	}
	return absCleanPath(abs), nil
}

func canonicalOrFallback(canon, rawPath string) string {
	if rawPath != "" {
		if c, err := canonical(rawPath); err == nil && c != "" {
			return c
		}
	}
	if canon != "" {
		return canon
	}
	return rawPath
}

func normalizeCompareKey(p, targetOS string) string {
	if targetOS == "windows" {
		return strings.ToLower(path.Clean(strings.ReplaceAll(p, `\`, `/`)))
	}
	return filepath.Clean(p)
}

func sameCanonicalPath(a, b, targetOS string) bool {
	if a == "" || b == "" {
		return false
	}
	if targetOS == "windows" {
		return strings.EqualFold(
			path.Clean(strings.ReplaceAll(a, `\`, `/`)),
			path.Clean(strings.ReplaceAll(b, `\`, `/`)),
		)
	}
	return samePath(a, b)
}

func countLinesBefore(prefix []byte) int {
	n := 0
	for i := 0; i < len(prefix); i++ {
		if prefix[i] == '\r' {
			n++
			if i+1 < len(prefix) && prefix[i+1] == '\n' {
				i++
			}
		} else if prefix[i] == '\n' {
			n++
		}
	}
	return n
}

func countNonEmptyBlockLines(block string) int {
	if block == "" {
		return 0
	}
	b := []byte(block)
	lines := countLinesBefore(b)
	if !bytes.HasSuffix(b, []byte("\n")) && !bytes.HasSuffix(b, []byte("\r")) {
		lines++
	}
	return lines
}
