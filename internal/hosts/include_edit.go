package hosts

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/bestony/sshc/internal/safewrite"
	sc "github.com/bestony/sshc/internal/sshconfig"
)

// IncludeAddRequest specifies an unconditional top-level Include insertion into
// the main ssh_config or a target file already loaded in the Include tree.
type IncludeAddRequest struct {
	Pattern   string
	File      string
	HomeDir   string
	TargetOS  string
	FS        sc.FileSystem
	ExtraOpts []sc.LoadOption
}

// IncludeChange describes a single structured Include mutation for JSON output.
type IncludeChange struct {
	Op       string `json:"op"`
	Pattern  string `json:"pattern"`
	Resolved string `json:"resolved"`
	Line     int    `json:"line"`
}

// IncludeAddResult bundles the lossless write Plan, resolved paths, structured change
// records, idempotency flag, and non-fatal warning codes (such as "include_no_match").
type IncludeAddResult struct {
	Plan            *Plan
	File            string
	Pattern         string
	Resolved        string
	Line            int
	AlreadyIncluded bool
	Changes         []IncludeChange
	WarningCodes    []string
}

// PlanIncludeAdd validates and constructs a lossless write plan that inserts an
// unconditional top-level Include directive without touching any other bytes.
func (c *Catalog) PlanIncludeAdd(req IncludeAddRequest) (*IncludeAddResult, error) {
	if c == nil || c.Tree == nil {
		return nil, &Error{Code: "read_failed", Detail: "missing configuration tree"}
	}
	if err := c.checkTreeErrors(); err != nil {
		return nil, err
	}

	formattedArg, err := formatIncludeArg(req.Pattern)
	if err != nil {
		return nil, err
	}

	targetOS := req.TargetOS
	if targetOS == "" {
		targetOS = runtime.GOOS
	}
	baseFS := req.FS
	if baseFS == nil {
		baseFS = osIncludeFS{}
	}
	homeDir := req.HomeDir
	if homeDir == "" {
		if h, herr := baseFS.UserHomeDir(); herr == nil {
			homeDir = h
		}
	}

	loadOpts := make([]sc.LoadOption, 0, len(req.ExtraOpts)+3)
	if homeDir != "" {
		loadOpts = append(loadOpts, sc.WithHomeDir(homeDir))
	}
	if req.TargetOS != "" {
		loadOpts = append(loadOpts, sc.WithTargetOS(req.TargetOS))
	}
	if req.FS != nil {
		loadOpts = append(loadOpts, sc.WithFileSystem(req.FS))
	}
	loadOpts = append(loadOpts, req.ExtraOpts...)

	resolvedPat := sc.ResolveIncludePattern(req.Pattern, loadOpts...)
	if sc.HasGlobMeta(resolvedPat) {
		if err := validateGlobSyntax(resolvedPat, targetOS, baseFS); err != nil {
			return nil, &Error{Code: "invalid_value", Detail: req.Pattern}
		}
	}

	targetDoc, existed, err := resolveIncludeTargetDoc(c.Tree, req.File, homeDir, targetOS, req.FS, loadOpts)
	if err != nil {
		return nil, err
	}

	absTargetFile := absCleanForOS(targetDoc.Path, targetOS)
	absResolvedPat := absCleanForOS(resolvedPat, targetOS)

	p := &Plan{
		Command:    "include add",
		Alias:      "",
		Target:     req.Pattern,
		File:       targetDoc.Path,
		Canonical:  targetDoc.Canonical,
		Before:     targetDoc.Bytes(),
		Existed:    existed,
		BackupKeep: c.BackupKeep,
		tree:       c.Tree,
		loadOpts:   loadOpts,
	}

	if hasEquivalentTopLevelInclude(targetDoc, resolvedPat, baseFS, targetOS, loadOpts) {
		p.After = p.Before
		return &IncludeAddResult{
			Plan:            p,
			File:            absTargetFile,
			Pattern:         req.Pattern,
			Resolved:        absResolvedPat,
			Line:            0,
			AlreadyIncluded: true,
			Changes:         []IncludeChange{},
			WarningCodes:    []string{},
		}, nil
	}

	after, insertLine := insertTopLevelInclude(targetDoc, formattedArg)
	p.After = after

	simTree, noMatch, err := simulateIncludeAdd(c.Tree, targetDoc, existed, after, insertLine, baseFS, targetOS, loadOpts)
	if err != nil {
		return nil, err
	}
	p.backupCheckTree = simTree

	warnings := []string{}
	if noMatch {
		warnings = append(warnings, "include_no_match")
	}

	return &IncludeAddResult{
		Plan:            p,
		File:            absTargetFile,
		Pattern:         req.Pattern,
		Resolved:        absResolvedPat,
		Line:            insertLine,
		AlreadyIncluded: false,
		Changes: []IncludeChange{
			{
				Op:       "add_include",
				Pattern:  req.Pattern,
				Resolved: absResolvedPat,
				Line:     insertLine,
			},
		},
		WarningCodes: warnings,
	}, nil
}

// formatIncludeArg validates rawPat and returns the exact ssh_config token to write after
// "Include ". It never expands '~' or relative paths, preserves verbatim unquoted tokens
// when unambiguous, quotes paths containing whitespace or leading '#', and round-trip
// verifies the resulting line through sshconfig.ParseBytes.
func formatIncludeArg(rawPat string) (string, error) {
	if rawPat == "" || strings.TrimSpace(rawPat) == "" {
		return "", &Error{Code: "invalid_value", Detail: "Include path must not be empty"}
	}
	if strings.IndexFunc(rawPat, unicode.IsControl) >= 0 {
		return "", &Error{Code: "invalid_value", Detail: "Include path must not contain control characters"}
	}
	if strings.ContainsRune(rawPat, '"') {
		return "", &Error{Code: "invalid_value", Detail: "Include path must not contain double quotes"}
	}

	// Prefer verbatim unquoted output whenever OpenSSH parses it back as the exact single token.
	if !strings.ContainsAny(rawPat, " \t'\"=") && !strings.HasPrefix(rawPat, "#") {
		if roundTripsInclude(rawPat, rawPat) {
			return rawPat, nil
		}
	}

	quoted := quoteIncludeArg(rawPat)
	if roundTripsInclude(quoted, rawPat) {
		return quoted, nil
	}
	return "", &Error{Code: "invalid_value", Detail: rawPat}
}

func quoteIncludeArg(raw string) string {
	var b strings.Builder
	b.Grow(len(raw) + 2)
	b.WriteByte('"')
	for i := 0; i < len(raw); i++ {
		ch := raw[i]
		if ch == '\\' {
			// Escape backslashes only when followed by '\\', '"' or at end-of-string so
			// ordinary Windows paths like "C:\Users\Alice Smith\.ssh\work\*" stay clean
			// and compatible across both OpenSSH 8.1 and OpenSSH 8.5+.
			if i+1 == len(raw) || raw[i+1] == '\\' || raw[i+1] == '"' {
				b.WriteString(`\\`)
				continue
			}
		}
		b.WriteByte(ch)
	}
	b.WriteByte('"')
	return b.String()
}

func roundTripsInclude(token, want string) bool {
	doc := sc.ParseBytes("", []byte("Include "+token+"\n"))
	dirs := doc.AllDirectives()
	if len(dirs) != 1 {
		return false
	}
	d := dirs[0]
	if d.Invalid || d.InlineComment != "" || d.CanonicalKey != "Include" || d.Include == nil {
		return false
	}
	return len(d.Include.Patterns) == 1 && d.Include.Patterns[0] == want
}

func validateGlobSyntax(resolved, targetOS string, baseFS sc.FileSystem) error {
	// Always validate syntax on slash-normalized form so cross-OS tests catch bad patterns too.
	slashPat := resolved
	if targetOS == "windows" {
		slashPat = strings.ReplaceAll(slashPat, `\`, `/`)
	}
	if _, err := path.Match(slashPat, ""); errors.Is(err, path.ErrBadPattern) {
		return err
	}
	if _, err := baseFS.Glob(resolved); errors.Is(err, filepath.ErrBadPattern) || errors.Is(err, path.ErrBadPattern) {
		return err
	}
	return nil
}

func resolveIncludeTargetDoc(
	tree *sc.ConfigTree,
	fileFlag string,
	homeDir string,
	targetOS string,
	customFS sc.FileSystem,
	loadOpts []sc.LoadOption,
) (*sc.Document, bool, error) {
	if fileFlag == "" {
		if tree.Exists && tree.Root != nil {
			return tree.Root, true, nil
		}
		if tree.RootPath == "" {
			return nil, false, &Error{Code: "read_failed", Detail: "unable to determine root SSH config path"}
		}
		return sc.ParseBytes(tree.RootPath, nil), false, nil
	}

	if strings.TrimSpace(fileFlag) == "" || strings.IndexFunc(fileFlag, unicode.IsControl) >= 0 {
		return nil, false, &Error{Code: "invalid_value", Detail: "--file"}
	}
	if !tree.Exists || len(tree.Files) == 0 {
		return nil, false, &Error{Code: "invalid_value", Detail: fmt.Sprintf("--file %s is not in the Include tree", fileFlag)}
	}

	expanded := expandUserPathForOS(fileFlag, homeDir, targetOS)
	if !isAbsPathForOS(targetOS, expanded) && customFS == nil {
		if abs, err := filepath.Abs(expanded); err == nil {
			expanded = abs
		}
	}

	wantKey := sc.CanonicalPathKey(expanded, loadOpts...)
	wantClean := cleanKeyForOS(expanded, targetOS)
	wantOSCanon := ""
	if customFS == nil {
		if cpath, err := safewrite.Canonical(expanded); err == nil {
			wantOSCanon = cleanKeyForOS(cpath, targetOS)
		}
	}

	for _, doc := range tree.Files {
		if doc == nil {
			continue
		}
		docKey := cleanKeyForOS(doc.Canonical, targetOS)
		docPathKey := cleanKeyForOS(doc.Path, targetOS)
		if docKey != "" && (docKey == wantKey || docKey == wantClean || (wantOSCanon != "" && docKey == wantOSCanon)) {
			return doc, true, nil
		}
		if docPathKey != "" && (docPathKey == wantKey || docPathKey == wantClean || (wantOSCanon != "" && docPathKey == wantOSCanon)) {
			return doc, true, nil
		}
		if customFS == nil {
			if dc, err := safewrite.Canonical(doc.Path); err == nil {
				dcKey := cleanKeyForOS(dc, targetOS)
				if dcKey == wantKey || dcKey == wantClean || (wantOSCanon != "" && dcKey == wantOSCanon) {
					return doc, true, nil
				}
			}
		}
	}

	return nil, false, &Error{Code: "invalid_value", Detail: fmt.Sprintf("--file %s is not in the Include tree", fileFlag)}
}

func hasEquivalentTopLevelInclude(
	doc *sc.Document,
	wantResolved string,
	baseFS sc.FileSystem,
	targetOS string,
	loadOpts []sc.LoadOption,
) bool {
	if doc == nil {
		return false
	}
	wantKey := normalizedPatternKey(wantResolved, baseFS, targetOS)
	for _, sec := range doc.Sections {
		if sec.Kind != sc.SectionGlobal {
			continue
		}
		for _, node := range sec.Nodes {
			dir, ok := node.(*sc.Directive)
			if !ok || dir.CanonicalKey != "Include" || dir.Include == nil {
				continue
			}
			if len(dir.Include.Entries) > 0 {
				for _, entry := range dir.Include.Entries {
					if normalizedPatternKey(entry.Resolved, baseFS, targetOS) == wantKey {
						return true
					}
				}
			} else {
				for _, pat := range dir.Include.Patterns {
					res := sc.ResolveIncludePattern(pat, loadOpts...)
					if normalizedPatternKey(res, baseFS, targetOS) == wantKey {
						return true
					}
				}
			}
		}
	}
	return false
}

// normalizedPatternKey normalizes a resolved Include path or glob pattern for equivalence
// comparison across relative/~ aliases, Windows slash/case variations, and symlinked targets
// or symlinked parent directories.
func normalizedPatternKey(resolved string, baseFS sc.FileSystem, targetOS string) string {
	if resolved == "" {
		return ""
	}
	if !sc.HasGlobMeta(resolved) {
		if realPath, err := baseFS.EvalSymlinks(resolved); err == nil && realPath != "" {
			return cleanKeyForOS(realPath, targetOS)
		}
		return canonicalizeMissingPath(resolved, baseFS, targetOS)
	}

	prefix, suffix := splitGlobPrefix(resolved, targetOS)
	if prefix == "" {
		return cleanKeyForOS(resolved, targetOS)
	}
	canonPrefix := canonicalizeMissingPath(prefix, baseFS, targetOS)
	joined := joinCleanForOS(canonPrefix, suffix, targetOS)
	if targetOS == "windows" {
		return strings.ToLower(joined)
	}
	return joined
}

func canonicalizeMissingPath(p string, baseFS sc.FileSystem, targetOS string) string {
	cur := cleanForTargetOS(p, targetOS)
	var tail []string
	for {
		if realPath, err := baseFS.EvalSymlinks(cur); err == nil && realPath != "" {
			cur = cleanForTargetOS(realPath, targetOS)
			break
		}
		parent, base := splitDirBaseForOS(cur, targetOS)
		if parent == cur || base == "" {
			break
		}
		tail = append(tail, base)
		cur = parent
	}
	for i := len(tail) - 1; i >= 0; i-- {
		cur = joinCleanForOS(cur, tail[i], targetOS)
	}
	if targetOS == "windows" {
		return strings.ToLower(cur)
	}
	return cur
}

func splitGlobPrefix(p, targetOS string) (string, string) {
	norm := p
	if targetOS == "windows" {
		norm = strings.ReplaceAll(norm, `\`, `/`)
	}
	idx := strings.IndexAny(norm, "*?[")
	if idx < 0 {
		return p, ""
	}
	slash := strings.LastIndexByte(norm[:idx], '/')
	if slash < 0 {
		return "", p
	}
	prefix := norm[:slash]
	if prefix == "" && strings.HasPrefix(norm, "/") {
		prefix = "/"
	}
	suffix := norm[slash+1:]
	if targetOS == "windows" {
		prefix = strings.ReplaceAll(prefix, "/", `\`)
		suffix = strings.ReplaceAll(suffix, "/", `\`)
	}
	return prefix, suffix
}

func insertTopLevelInclude(doc *sc.Document, formattedArg string) ([]byte, int) {
	before := doc.Bytes()
	eol := documentEnding(doc)
	offset, line, needLeadingEOL := findIncludeInsertPoint(doc)
	inserted := "Include " + formattedArg + eol
	if needLeadingEOL {
		inserted = eol + inserted
	}
	after := slices.Concat(before[:offset], []byte(inserted), before[offset:])
	return after, line
}

// findIncludeInsertPoint locates the byte offset and 1-based line number for inserting a new
// top-level Include directive: after leading file-header comments and any contiguous leading
// top-level Include lines, before blank lines, other global directives, any # sshc: metadata
// attached to the first Host block, and the first Host/Match section.
func findIncludeInsertPoint(doc *sc.Document) (offset int, line int, needLeadingEOL bool) {
	bomOffset := 0
	if doc != nil && doc.HasBOM {
		bomOffset = 3
	}
	if doc == nil || len(doc.Sections) == 0 || doc.Sections[0].Kind != sc.SectionGlobal {
		return bomOffset, 1, false
	}

	sec := doc.Sections[0]
	limit := len(sec.Nodes)
	if len(doc.Sections) > 1 && doc.Sections[1].Kind == sc.SectionHost {
		prelude := trailingComments(sec.Nodes)
		preludeStart := len(sec.Nodes) - len(prelude)
		for k, n := range prelude {
			if isMeta(n) {
				limit = preludeStart + k
				break
			}
		}
	}

	i := 0
	for i < limit {
		if _, ok := sec.Nodes[i].(*sc.CommentLine); ok {
			i++
			continue
		}
		break
	}
	for i < limit {
		if d, ok := sec.Nodes[i].(*sc.Directive); ok && d.CanonicalKey == "Include" {
			i++
			continue
		}
		break
	}

	if i == 0 {
		return bomOffset, 1, false
	}
	prev := sec.Nodes[i-1]
	off := lineOffset(doc, prev.Pos().Line) + len(prev.RawLine())
	return off, prev.Pos().Line + 1, prev.RawFormat().LineEnding == ""
}

func simulateIncludeAdd(
	preTree *sc.ConfigTree,
	targetDoc *sc.Document,
	existed bool,
	after []byte,
	insertLine int,
	baseFS sc.FileSystem,
	targetOS string,
	loadOpts []sc.LoadOption,
) (*sc.ConfigTree, bool, error) {
	targetKey := cleanKeyForOS(targetDoc.Canonical, targetOS)
	if targetKey == "" {
		targetKey = canonicalizeMissingPath(targetDoc.Path, baseFS, targetOS)
	}
	canonicalVirtualPath := targetDoc.Path
	if !existed {
		canonicalVirtualPath = resolveVirtualPath(targetDoc.Path, baseFS, targetOS)
		targetKey = cleanKeyForOS(canonicalVirtualPath, targetOS)
	}

	ofs := &overlayFileSystem{
		base:                 baseFS,
		targetOS:             targetOS,
		targetPath:           targetDoc.Path,
		canonicalVirtualPath: canonicalVirtualPath,
		targetKey:            targetKey,
		targetBytes:          after,
		virtualNew:           !existed,
	}

	simOpts := make([]sc.LoadOption, 0, len(loadOpts)+1)
	simOpts = append(simOpts, loadOpts...)
	simOpts = append(simOpts, sc.WithFileSystem(ofs))

	simTree, err := sc.LoadFile(preTree.RootPath, simOpts...)
	if err != nil {
		return nil, false, &Error{Code: "read_failed", Detail: err.Error()}
	}

	for _, diag := range simTree.Diagnostics {
		switch diag.Code {
		case sc.ErrIncludeCycle, sc.ErrIncludeDepthExceeded:
			return nil, false, &Error{Code: "invalid_value", Detail: diag.Message}
		}
	}
	for _, diag := range simTree.Diagnostics {
		switch diag.Code {
		case sc.ErrFilePermissionDenied, sc.ErrFileReadError:
			return nil, false, &Error{Code: "read_failed", Detail: fmt.Sprintf("%s: %s", diag.Pos.String(), diag.Message)}
		}
	}

	foundEntry := false
	loadedAny := false
	for _, doc := range simTree.Files {
		if doc == nil {
			continue
		}
		if cleanKeyForOS(doc.Canonical, targetOS) != targetKey {
			continue
		}
		for _, sec := range doc.Sections {
			if sec.Kind != sc.SectionGlobal {
				continue
			}
			for _, node := range sec.Nodes {
				dir, ok := node.(*sc.Directive)
				if !ok || dir.CanonicalKey != "Include" || dir.Include == nil || dir.Pos().Line != insertLine {
					continue
				}
				for _, entry := range dir.Include.Entries {
					foundEntry = true
					if entry.Status == sc.IncludeLoaded || len(entry.Documents) > 0 {
						loadedAny = true
					}
				}
			}
		}
	}

	noMatch := foundEntry && !loadedAny
	return simTree, noMatch, nil
}

type overlayFileSystem struct {
	base                 sc.FileSystem
	targetOS             string
	targetPath           string
	canonicalVirtualPath string
	targetKey            string
	targetBytes          []byte
	virtualNew           bool
}

func (o *overlayFileSystem) matches(name string) bool {
	if cleanKeyForOS(name, o.targetOS) == o.targetKey {
		return true
	}
	if !o.virtualNew {
		if realPath, err := o.base.EvalSymlinks(name); err == nil && realPath != "" {
			if cleanKeyForOS(realPath, o.targetOS) == o.targetKey {
				return true
			}
		}
		return false
	}
	return canonicalizeMissingPath(name, o.base, o.targetOS) == o.targetKey
}

func (o *overlayFileSystem) ReadFile(name string) ([]byte, error) {
	if o.matches(name) {
		return append([]byte(nil), o.targetBytes...), nil
	}
	return o.base.ReadFile(name)
}

func (o *overlayFileSystem) Stat(name string) (fs.FileInfo, error) {
	if o.matches(name) {
		if !o.virtualNew {
			if info, err := o.base.Stat(name); err == nil {
				return info, nil
			}
		}
		_, base := splitDirBaseForOS(o.targetPath, o.targetOS)
		return virtualFileInfo{name: base, size: int64(len(o.targetBytes))}, nil
	}
	return o.base.Stat(name)
}

func (o *overlayFileSystem) EvalSymlinks(name string) (string, error) {
	if o.virtualNew && o.matches(name) {
		return o.canonicalVirtualPath, nil
	}
	return o.base.EvalSymlinks(name)
}

func (o *overlayFileSystem) Glob(pattern string) ([]string, error) {
	matches, err := o.base.Glob(pattern)
	if err != nil {
		return nil, err
	}
	if o.virtualNew {
		normPat := strings.ReplaceAll(pattern, `\`, `/`)
		if o.targetOS == "windows" {
			normPat = strings.ToLower(normPat)
		}
		for _, cand := range []string{o.targetPath, o.canonicalVirtualPath} {
			if cand == "" {
				continue
			}
			normCand := strings.ReplaceAll(cand, `\`, `/`)
			if o.targetOS == "windows" {
				normCand = strings.ToLower(normCand)
			}
			if ok, merr := path.Match(normPat, normCand); merr == nil && ok {
				if !slices.Contains(matches, o.targetPath) {
					matches = append(matches, o.targetPath)
				}
				break
			}
		}
	}
	return matches, nil
}

func (o *overlayFileSystem) UserHomeDir() (string, error) {
	return o.base.UserHomeDir()
}

type virtualFileInfo struct {
	name string
	size int64
}

func (v virtualFileInfo) Name() string       { return v.name }
func (v virtualFileInfo) Size() int64        { return v.size }
func (v virtualFileInfo) Mode() fs.FileMode  { return 0o600 }
func (v virtualFileInfo) ModTime() time.Time { return time.Time{} }
func (v virtualFileInfo) IsDir() bool        { return false }
func (v virtualFileInfo) Sys() any           { return nil }

type osIncludeFS struct{}

func (osIncludeFS) ReadFile(name string) ([]byte, error)  { return os.ReadFile(name) }
func (osIncludeFS) Stat(name string) (fs.FileInfo, error) { return os.Stat(name) }
func (osIncludeFS) EvalSymlinks(name string) (string, error) {
	abs, err := filepath.Abs(name)
	if err != nil {
		return filepath.EvalSymlinks(name)
	}
	return filepath.EvalSymlinks(abs)
}
func (osIncludeFS) Glob(pattern string) ([]string, error) { return filepath.Glob(pattern) }
func (osIncludeFS) UserHomeDir() (string, error)          { return os.UserHomeDir() }

func resolveVirtualPath(p string, baseFS sc.FileSystem, targetOS string) string {
	cur := cleanForTargetOS(p, targetOS)
	var tail []string
	for {
		if realPath, err := baseFS.EvalSymlinks(cur); err == nil && realPath != "" {
			cur = cleanForTargetOS(realPath, targetOS)
			break
		}
		parent, base := splitDirBaseForOS(cur, targetOS)
		if parent == cur || base == "" {
			break
		}
		tail = append(tail, base)
		cur = parent
	}
	for i := len(tail) - 1; i >= 0; i-- {
		cur = joinCleanForOS(cur, tail[i], targetOS)
	}
	return cur
}

func expandUserPathForOS(p, homeDir, targetOS string) string {
	if homeDir == "" {
		return p
	}
	if p == "~" {
		return homeDir
	}
	if strings.HasPrefix(p, "~/") {
		return joinCleanForOS(homeDir, p[2:], targetOS)
	}
	if targetOS == "windows" && strings.HasPrefix(p, `~\`) {
		return joinCleanForOS(homeDir, p[2:], targetOS)
	}
	return p
}

func isAbsPathForOS(targetOS, p string) bool {
	if targetOS == "windows" {
		return isWindowsDriveAbs(p) || strings.HasPrefix(p, `\\`) || strings.HasPrefix(p, "//")
	}
	return strings.HasPrefix(p, "/")
}

func cleanForTargetOS(p, targetOS string) string {
	if p == "" {
		return ""
	}
	if targetOS == "windows" {
		if strings.HasPrefix(p, `\\`) || strings.HasPrefix(p, "//") {
			rest := strings.ReplaceAll(p[2:], `\`, `/`)
			return `\\` + strings.ReplaceAll(path.Clean(rest), "/", `\`)
		}
		norm := strings.ReplaceAll(p, `\`, `/`)
		cleaned := path.Clean(norm)
		if len(cleaned) == 2 && cleaned[1] == ':' {
			cleaned += "/"
		}
		return strings.ReplaceAll(cleaned, "/", `\`)
	}
	return path.Clean(p)
}

func cleanKeyForOS(p, targetOS string) string {
	c := cleanForTargetOS(p, targetOS)
	if targetOS == "windows" {
		return strings.ToLower(c)
	}
	return c
}

func absCleanForOS(p, targetOS string) string {
	if p == "" {
		return ""
	}
	if targetOS == "windows" || isWindowsDriveAbs(p) || strings.HasPrefix(p, `\\`) {
		return cleanForTargetOS(p, "windows")
	}
	return absCleanPath(p)
}

func joinCleanForOS(a, b, targetOS string) string {
	if a == "" {
		return cleanForTargetOS(b, targetOS)
	}
	if b == "" {
		return cleanForTargetOS(a, targetOS)
	}
	if targetOS == "windows" {
		na := strings.ReplaceAll(a, `\`, `/`)
		nb := strings.ReplaceAll(b, `\`, `/`)
		if strings.HasPrefix(na, "//") {
			return `\\` + strings.ReplaceAll(path.Clean(strings.TrimPrefix(na, "//")+"/"+nb), "/", `\`)
		}
		return strings.ReplaceAll(path.Clean(na+"/"+nb), "/", `\`)
	}
	return path.Clean(a + "/" + b)
}

func splitDirBaseForOS(p, targetOS string) (string, string) {
	norm := p
	if targetOS == "windows" {
		norm = strings.ReplaceAll(norm, `\`, `/`)
	}
	norm = strings.TrimRight(norm, "/")
	if norm == "" {
		return p, ""
	}
	if targetOS == "windows" && len(norm) == 2 && norm[1] == ':' {
		return norm + `\`, ""
	}
	idx := strings.LastIndexByte(norm, '/')
	if idx < 0 {
		return ".", norm
	}
	dir := norm[:idx]
	base := norm[idx+1:]
	if dir == "" {
		dir = "/"
	}
	if targetOS == "windows" {
		if len(dir) == 2 && dir[1] == ':' {
			dir += "/"
		}
		dir = strings.ReplaceAll(dir, "/", `\`)
	}
	return dir, base
}
