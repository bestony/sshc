package sshconfig

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
)

// DefaultMaxIncludeDepth matches OpenSSH READCONF_MAX_DEPTH (16).
const DefaultMaxIncludeDepth = 16

// FileSystem abstracts read-only filesystem operations so the loader works consistently
// across Linux, macOS, Windows, and deterministic unit tests.
type FileSystem interface {
	ReadFile(name string) ([]byte, error)
	Stat(name string) (fs.FileInfo, error)
	EvalSymlinks(name string) (string, error)
	Glob(pattern string) ([]string, error)
	UserHomeDir() (string, error)
}

type osFileSystem struct{}

func (osFileSystem) ReadFile(name string) ([]byte, error)  { return os.ReadFile(name) }
func (osFileSystem) Stat(name string) (fs.FileInfo, error) { return os.Stat(name) }
func (osFileSystem) EvalSymlinks(name string) (string, error) {
	abs, err := filepath.Abs(name)
	if err != nil {
		return filepath.EvalSymlinks(name)
	}
	return filepath.EvalSymlinks(abs)
}
func (osFileSystem) Glob(pattern string) ([]string, error) { return filepath.Glob(pattern) }
func (osFileSystem) UserHomeDir() (string, error)          { return os.UserHomeDir() }

// LoadOption configures multi-file ssh_config loading.
type LoadOption func(*loadConfig)

type loadConfig struct {
	fsys            FileSystem
	registry        *Registry
	homeDir         string
	sshDir          string
	systemSSHDir    string
	systemConfig    bool
	maxIncludeDepth int
	targetOS        string
}

// WithFileSystem injects a custom read-only FileSystem implementation.
func WithFileSystem(fsys FileSystem) LoadOption {
	return func(c *loadConfig) {
		if fsys != nil {
			c.fsys = fsys
		}
	}
}

// WithLoadRegistry configures a custom directive registry for all loaded files.
func WithLoadRegistry(reg *Registry) LoadOption {
	return func(c *loadConfig) {
		if reg != nil {
			c.registry = reg
		}
	}
}

// WithHomeDir overrides the home directory used for '~' expansion and default ~/.ssh resolution.
func WithHomeDir(dir string) LoadOption {
	return func(c *loadConfig) { c.homeDir = dir }
}

// WithSSHDir overrides the base directory for relative Include paths (defaults to <home>/.ssh).
func WithSSHDir(dir string) LoadOption {
	return func(c *loadConfig) { c.sshDir = dir }
}

// WithSystemSSHDir overrides the system SSH directory (defaults to /etc/ssh on Unix or
// %ProgramData%\ssh on Windows) used for global known_hosts and system configs.
func WithSystemSSHDir(dir string) LoadOption {
	return func(c *loadConfig) { c.systemSSHDir = dir }
}

// WithSystemConfig treats the loaded file as a system ssh_config (relative Includes default to
// /etc/ssh on Unix or %ProgramData%\ssh on Windows unless WithSSHDir overrides it).
func WithSystemConfig(isSystem bool) LoadOption {
	return func(c *loadConfig) { c.systemConfig = isSystem }
}

// WithMaxIncludeDepth overrides OpenSSH's default recursion depth limit (16).
func WithMaxIncludeDepth(depth int) LoadOption {
	return func(c *loadConfig) {
		if depth > 0 {
			c.maxIncludeDepth = depth
		}
	}
}

// WithTargetOS overrides OS path semantics ("linux", "darwin", "windows"); defaults to runtime.GOOS.
func WithTargetOS(goos string) LoadOption {
	return func(c *loadConfig) {
		if goos != "" {
			c.targetOS = goos
		}
	}
}

func newLoadConfig(opts []LoadOption) loadConfig {
	cfg := loadConfig{
		fsys:            osFileSystem{},
		registry:        defaultRegistry,
		maxIncludeDepth: DefaultMaxIncludeDepth,
		targetOS:        runtime.GOOS,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if cfg.homeDir == "" {
		if home, err := cfg.fsys.UserHomeDir(); err == nil {
			cfg.homeDir = home
		}
	}
	if cfg.systemSSHDir == "" {
		if cfg.targetOS == "windows" {
			if runtime.GOOS == "windows" {
				if pd := os.Getenv("ProgramData"); pd != "" {
					cfg.systemSSHDir = joinForOS("windows", pd, "ssh")
				}
			}
			if cfg.systemSSHDir == "" {
				cfg.systemSSHDir = `C:\ProgramData\ssh`
			}
		} else {
			cfg.systemSSHDir = "/etc/ssh"
		}
	}
	if cfg.sshDir == "" {
		if cfg.systemConfig {
			cfg.sshDir = cfg.systemSSHDir
		} else if cfg.homeDir != "" {
			cfg.sshDir = joinForOS(cfg.targetOS, cfg.homeDir, ".ssh")
		}
	}
	return cfg
}

// LoadDefault loads the current user's default ~/.ssh/config without creating any files or directories.
// If the default file does not exist, it returns a non-nil ConfigTree with Exists == false and nil error.
func LoadDefault(opts ...LoadOption) (*ConfigTree, error) {
	cfg := newLoadConfig(opts)
	if cfg.homeDir == "" && cfg.sshDir == "" {
		return &ConfigTree{Exists: false}, fmt.Errorf("unable to determine user home directory")
	}
	rootPath := joinForOS(cfg.targetOS, cfg.sshDir, "config")
	return loadTree(rootPath, cfg, true)
}

// LoadFile loads a specific ssh_config file and recursively expands its Include directives.
func LoadFile(filePath string, opts ...LoadOption) (*ConfigTree, error) {
	cfg := newLoadConfig(opts)
	expanded := expandTilde(filePath, cfg.homeDir, cfg.targetOS)
	return loadTree(expanded, cfg, false)
}

// LoadFileAllowMissing loads a specific ssh_config file like LoadFile, except that if the root
// file does not exist it returns a non-nil ConfigTree with Exists == false and nil error.
// Directories, permission errors, and other I/O failures still return an error.
func LoadFileAllowMissing(filePath string, opts ...LoadOption) (*ConfigTree, error) {
	cfg := newLoadConfig(opts)
	expanded := expandTilde(filePath, cfg.homeDir, cfg.targetOS)
	return loadTree(expanded, cfg, true)
}

func loadTree(rootPath string, cfg loadConfig, allowMissingRoot bool) (*ConfigTree, error) {
	tree := &ConfigTree{
		RootPath: rootPath,
	}

	data, err := cfg.fsys.ReadFile(rootPath)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			tree.Exists = false
			if allowMissingRoot {
				return tree, nil
			}
			tree.Diagnostics = append(tree.Diagnostics, Diagnostic{
				Severity: SeverityError,
				Code:     ErrFileReadError,
				Pos:      SourcePos{File: rootPath},
				Message:  fmt.Sprintf("configuration file does not exist: %v", err),
			})
			return tree, err
		}
		tree.Exists = true
		code := classifyReadError(err)
		tree.Diagnostics = append(tree.Diagnostics, Diagnostic{
			Severity: SeverityError,
			Code:     code,
			Pos:      SourcePos{File: rootPath},
			Message:  fmt.Sprintf("cannot read configuration file %q: %v", rootPath, err),
		})
		return tree, err
	}

	tree.Exists = true
	canon := canonicalKey(rootPath, cfg.fsys, cfg.targetOS)
	activeStack := map[string]bool{canon: true}

	rootDoc := ParseBytes(rootPath, data, WithRegistry(cfg.registry))
	rootDoc.Canonical = canon
	tree.Root = rootDoc
	recordDoc(tree, rootDoc)

	expandIncludes(tree, rootDoc, cfg, 0, activeStack)
	return tree, nil
}

func recordDoc(tree *ConfigTree, doc *Document) {
	tree.Files = append(tree.Files, doc)
	tree.Diagnostics = append(tree.Diagnostics, doc.Diagnostics...)
	if doc.HasMatchExec {
		tree.HasMatchExec = true
		tree.MatchExecLocations = append(tree.MatchExecLocations, doc.MatchExecLocations...)
	}
}

func expandIncludes(tree *ConfigTree, doc *Document, cfg loadConfig, depth int, activeStack map[string]bool) {
	for _, sec := range doc.Sections {
		for _, node := range sec.Nodes {
			dir, ok := node.(*Directive)
			if !ok || dir.CanonicalKey != "Include" || dir.Include == nil {
				continue
			}
			entries := make([]IncludeEntry, 0, len(dir.Include.Patterns))
			for _, rawPat := range dir.Include.Patterns {
				entry := loadIncludePattern(tree, dir.Position, rawPat, cfg, depth, activeStack)
				entries = append(entries, entry)
			}
			dir.Include.Entries = entries
		}
	}
}

func loadIncludePattern(tree *ConfigTree, pos SourcePos, rawPat string, cfg loadConfig, depth int, activeStack map[string]bool) IncludeEntry {
	resolved := resolveIncludePath(rawPat, cfg)
	entry := IncludeEntry{
		Pattern:  rawPat,
		Resolved: resolved,
	}

	if depth+1 > cfg.maxIncludeDepth {
		entry.Status = IncludeDepthExceeded
		entry.ErrorCode = ErrIncludeDepthExceeded
		tree.Diagnostics = append(tree.Diagnostics, Diagnostic{
			Severity: SeverityError,
			Code:     ErrIncludeDepthExceeded,
			Pos:      pos,
			Message:  fmt.Sprintf("too many recursive configuration includes (exceeds limit %d) for %q", cfg.maxIncludeDepth, rawPat),
		})
		return entry
	}

	var targets []string
	isGlob := hasGlobMeta(resolved)
	if isGlob {
		matches, err := cfg.fsys.Glob(resolved)
		if err != nil {
			entry.Status = IncludeError
			entry.ErrorCode = ErrFileReadError
			tree.Diagnostics = append(tree.Diagnostics, Diagnostic{
				Severity: SeverityError,
				Code:     ErrFileReadError,
				Pos:      pos,
				Message:  fmt.Sprintf("invalid Include glob pattern %q: %v", rawPat, err),
			})
			return entry
		}
		for _, m := range matches {
			if !allowGlobDotMatch(resolved, m, cfg.targetOS) {
				continue
			}
			info, statErr := cfg.fsys.Stat(m)
			if statErr == nil && info.IsDir() {
				continue
			}
			targets = append(targets, m)
		}
		sort.Strings(targets)
		if len(targets) == 0 {
			entry.Status = IncludeNoMatch
			entry.ErrorCode = ErrIncludeNotFound
			tree.Diagnostics = append(tree.Diagnostics, Diagnostic{
				Severity: SeverityWarning,
				Code:     ErrIncludeNotFound,
				Pos:      pos,
				Message:  fmt.Sprintf("Include pattern %q matched no files", rawPat),
			})
			return entry
		}
	} else {
		targets = []string{resolved}
	}

	loadedAny := false
	hadCycle := false
	hadError := false
	var lastErrCode ErrorCode
	for _, target := range targets {
		info, statErr := cfg.fsys.Stat(target)
		if statErr != nil {
			if errors.Is(statErr, fs.ErrNotExist) {
				if !isGlob {
					entry.Status = IncludeNotFound
					entry.ErrorCode = ErrIncludeNotFound
					tree.Diagnostics = append(tree.Diagnostics, Diagnostic{
						Severity: SeverityWarning,
						Code:     ErrIncludeNotFound,
						Pos:      pos,
						Message:  fmt.Sprintf("Include file %q does not exist", rawPat),
					})
					return entry
				}
				continue
			}
			code := classifyReadError(statErr)
			hadError = true
			lastErrCode = code
			msg := fmt.Sprintf("cannot access Include file %q: %v", target, statErr)
			entry.Targets = append(entry.Targets, IncludeTarget{
				Path:      target,
				Status:    IncludeError,
				ErrorCode: code,
				Message:   msg,
			})
			tree.Diagnostics = append(tree.Diagnostics, Diagnostic{
				Severity: SeverityError,
				Code:     code,
				Pos:      pos,
				Message:  msg,
			})
			continue
		}
		if info.IsDir() {
			continue
		}

		canon := canonicalKey(target, cfg.fsys, cfg.targetOS)
		if activeStack[canon] {
			hadCycle = true
			msg := fmt.Sprintf("cyclic Include detected for %q (canonical %q)", target, canon)
			entry.Targets = append(entry.Targets, IncludeTarget{
				Path:      target,
				Canonical: canon,
				Status:    IncludeCycle,
				ErrorCode: ErrIncludeCycle,
				Message:   msg,
			})
			tree.Diagnostics = append(tree.Diagnostics, Diagnostic{
				Severity: SeverityError,
				Code:     ErrIncludeCycle,
				Pos:      pos,
				Message:  msg,
			})
			continue
		}

		data, readErr := cfg.fsys.ReadFile(target)
		if readErr != nil {
			code := classifyReadError(readErr)
			hadError = true
			lastErrCode = code
			msg := fmt.Sprintf("cannot read Include file %q: %v", target, readErr)
			entry.Targets = append(entry.Targets, IncludeTarget{
				Path:      target,
				Canonical: canon,
				Status:    IncludeError,
				ErrorCode: code,
				Message:   msg,
			})
			tree.Diagnostics = append(tree.Diagnostics, Diagnostic{
				Severity: SeverityError,
				Code:     code,
				Pos:      pos,
				Message:  msg,
			})
			continue
		}

		subDoc := ParseBytes(target, data, WithRegistry(cfg.registry))
		subDoc.Canonical = canon
		recordDoc(tree, subDoc)
		entry.Documents = append(entry.Documents, subDoc)
		entry.Targets = append(entry.Targets, IncludeTarget{
			Path:      target,
			Canonical: canon,
			Status:    IncludeLoaded,
			Document:  subDoc,
		})
		loadedAny = true

		activeStack[canon] = true
		expandIncludes(tree, subDoc, cfg, depth+1, activeStack)
		delete(activeStack, canon)
	}

	if entry.Status == "" {
		switch {
		case loadedAny:
			entry.Status = IncludeLoaded
			entry.ErrorCode = ""
		case hadCycle:
			entry.Status = IncludeCycle
			entry.ErrorCode = ErrIncludeCycle
		case hadError:
			entry.Status = IncludeError
			entry.ErrorCode = lastErrCode
		default:
			entry.Status = IncludeNoMatch
			entry.ErrorCode = ErrIncludeNotFound
		}
	}
	return entry
}

func classifyReadError(err error) ErrorCode {
	if errors.Is(err, fs.ErrPermission) {
		return ErrFilePermissionDenied
	}
	return ErrFileReadError
}

// ResolveIncludePattern resolves rawPat according to OpenSSH Include rules:
// expanding leading '~' (and '~\' on Windows), joining relative paths against
// the SSH configuration directory (default ~/.ssh), and cleaning OS separators.
func ResolveIncludePattern(rawPat string, opts ...LoadOption) string {
	cfg := newLoadConfig(opts)
	return resolveIncludePath(rawPat, cfg)
}

// CanonicalPathKey resolves symlinks when possible and returns an OS-normalized
// comparison key (lowercased on Windows) matching the loader's canonical document key.
func CanonicalPathKey(p string, opts ...LoadOption) string {
	cfg := newLoadConfig(opts)
	return canonicalKey(p, cfg.fsys, cfg.targetOS)
}

func resolveIncludePath(rawPat string, cfg loadConfig) string {
	p := expandTilde(rawPat, cfg.homeDir, cfg.targetOS)
	if isAbsForOS(cfg.targetOS, p) {
		return cleanForOS(cfg.targetOS, p)
	}
	if cfg.sshDir != "" {
		return joinForOS(cfg.targetOS, cfg.sshDir, p)
	}
	return cleanForOS(cfg.targetOS, p)
}

func expandTilde(p, homeDir, targetOS string) string {
	if homeDir == "" {
		return p
	}
	if p == "~" {
		return homeDir
	}
	if strings.HasPrefix(p, "~/") {
		return joinForOS(targetOS, homeDir, p[2:])
	}
	if targetOS == "windows" && strings.HasPrefix(p, `~\`) {
		return joinForOS(targetOS, homeDir, p[2:])
	}
	return p
}

func hasGlobMeta(p string) bool {
	return strings.ContainsAny(p, "*?[")
}

// allowGlobDotMatch enforces OpenSSH/POSIX glob(3) semantics: wildcards ('*', '?', '[')
// do not match a leading '.' in a path segment unless the pattern segment explicitly starts with '.'.
func allowGlobDotMatch(pattern, candidate, targetOS string) bool {
	patSegs := splitSegments(pattern, targetOS)
	candSegs := splitSegments(candidate, targetOS)
	if len(patSegs) != len(candSegs) {
		// Compare at least the final base segment if prefix normalization differs.
		pBase := baseSegment(pattern, targetOS)
		cBase := baseSegment(candidate, targetOS)
		if strings.HasPrefix(cBase, ".") && cBase != "." && cBase != ".." && !strings.HasPrefix(pBase, ".") {
			return false
		}
		return true
	}
	for i := range candSegs {
		cs := candSegs[i]
		ps := patSegs[i]
		if strings.HasPrefix(cs, ".") && cs != "." && cs != ".." && !strings.HasPrefix(ps, ".") {
			return false
		}
	}
	return true
}

func splitSegments(p, targetOS string) []string {
	norm := p
	if targetOS == "windows" {
		norm = strings.ReplaceAll(norm, `\`, `/`)
	}
	return strings.Split(strings.Trim(norm, "/"), "/")
}

func baseSegment(p, targetOS string) string {
	segs := splitSegments(p, targetOS)
	if len(segs) == 0 {
		return ""
	}
	return segs[len(segs)-1]
}

func isAbsForOS(targetOS, p string) bool {
	if targetOS == "windows" {
		if len(p) >= 3 && isASCIIAlpha(p[0]) && p[1] == ':' && (p[2] == '\\' || p[2] == '/') {
			return true
		}
		if strings.HasPrefix(p, `\\`) || strings.HasPrefix(p, "//") {
			return true
		}
		return false
	}
	return strings.HasPrefix(p, "/")
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func joinForOS(targetOS string, elems ...string) string {
	if targetOS == "windows" {
		parts := make([]string, 0, len(elems))
		for _, e := range elems {
			if e == "" {
				continue
			}
			parts = append(parts, strings.ReplaceAll(e, `\`, `/`))
		}
		joined := strings.Join(parts, "/")
		if strings.HasPrefix(joined, "//") {
			return `\\` + strings.ReplaceAll(path.Clean(strings.TrimPrefix(joined, "//")), "/", `\`)
		}
		return strings.ReplaceAll(path.Clean(joined), "/", `\`)
	}
	return path.Clean(strings.Join(elems, "/"))
}

func cleanForOS(targetOS, p string) string {
	if targetOS == "windows" {
		// Preserve UNC prefix if present.
		if strings.HasPrefix(p, `\\`) || strings.HasPrefix(p, "//") {
			rest := strings.ReplaceAll(p[2:], `\`, `/`)
			return `\\` + strings.ReplaceAll(path.Clean(rest), "/", `\`)
		}
		norm := strings.ReplaceAll(p, `\`, `/`)
		return strings.ReplaceAll(path.Clean(norm), "/", `\`)
	}
	return path.Clean(p)
}

func canonicalKey(p string, fsys FileSystem, targetOS string) string {
	resolved := p
	if realPath, err := fsys.EvalSymlinks(p); err == nil && realPath != "" {
		resolved = realPath
	}
	resolved = cleanForOS(targetOS, resolved)
	if targetOS == "windows" {
		return strings.ToLower(resolved)
	}
	return resolved
}
