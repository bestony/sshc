package hosts

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/bestony/sshc/internal/safewrite"
	"github.com/bestony/sshc/internal/settings"
	sc "github.com/bestony/sshc/internal/sshconfig"
)

// DoctorSeverity classifies diagnostic severity levels emitted by sshc doctor.
type DoctorSeverity string

const (
	SeverityError DoctorSeverity = "error"
	SeverityWarn  DoctorSeverity = "warn"
	SeverityInfo  DoctorSeverity = "info"
)

// OpenSSHVersion represents a parsed OpenSSH major.minor client version.
type OpenSSHVersion struct {
	Major int
	Minor int
}

// String formats OpenSSHVersion as "major.minor".
func (v OpenSSHVersion) String() string {
	return fmt.Sprintf("%d.%d", v.Major, v.Minor)
}

// LessThan reports whether v is strictly older than other.
func (v OpenSSHVersion) LessThan(other OpenSSHVersion) bool {
	if v.Major != other.Major {
		return v.Major < other.Major
	}
	return v.Minor < other.Minor
}

var (
	openSSHVersionRe = regexp.MustCompile(`OpenSSH_(?:for_Windows_)?(\d+)\.(\d+)`)
	minVersionRe     = regexp.MustCompile(`^(\d+)\.(\d+)$`)
	matchCritMsgRe   = regexp.MustCompile(`^Match criterion "([^"]+)"`)
)

// ParseOpenSSHVersion extracts major.minor from `ssh -V` output (Linux, macOS, and Windows).
func ParseOpenSSHVersion(raw string) (OpenSSHVersion, bool) {
	m := openSSHVersionRe.FindStringSubmatch(raw)
	if len(m) != 3 {
		return OpenSSHVersion{}, false
	}
	maj, err1 := strconv.Atoi(m[1])
	min, err2 := strconv.Atoi(m[2])
	if err1 != nil || err2 != nil {
		return OpenSSHVersion{}, false
	}
	return OpenSSHVersion{Major: maj, Minor: min}, true
}

// ParseMinOpenSSHVersion parses a "major.minor" minimum version string such as "8.5" or "9.4".
func ParseMinOpenSSHVersion(raw string) (OpenSSHVersion, bool) {
	m := minVersionRe.FindStringSubmatch(strings.TrimSpace(raw))
	if len(m) != 3 {
		return OpenSSHVersion{}, false
	}
	maj, err1 := strconv.Atoi(m[1])
	min, err2 := strconv.Atoi(m[2])
	if err1 != nil || err2 != nil {
		return OpenSSHVersion{}, false
	}
	return OpenSSHVersion{Major: maj, Minor: min}, true
}

// DetectOpenSSHVersion resolves spec via settings.ResolveSSH and runs `<ssh> -V`
// (pure version query; never reads config or runs Match exec) without writing to disk.
func DetectOpenSSHVersion(ctx context.Context, spec settings.SSHSpec, resolveOpts settings.ResolveSSHOptions) (OpenSSHVersion, bool) {
	sshPath, err := settings.ResolveSSH(spec, resolveOpts)
	if err != nil {
		return OpenSSHVersion{}, false
	}
	if ctx == nil {
		ctx = context.Background()
	}
	runCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(runCtx, sshPath, "-V")
	cmd.WaitDelay = 500 * time.Millisecond
	out, err := cmd.CombinedOutput()
	if ver, ok := ParseOpenSSHVersion(string(out)); ok {
		return ver, true
	}
	if err != nil {
		return OpenSSHVersion{}, false
	}
	return OpenSSHVersion{}, false
}

// DetectLocalOpenSSHVersion runs `ssh -V` (pure version query; never reads config or runs Match exec)
// without writing any cache files to disk.
func DetectLocalOpenSSHVersion(ctx context.Context) (OpenSSHVersion, bool) {
	return DetectOpenSSHVersion(ctx, settings.DefaultSSHSpec(), settings.ResolveSSHOptions{})
}

// DoctorOptions configures static diagnostics with injectable system dependencies for cross-platform testing.
type DoctorOptions struct {
	Context          context.Context
	ConfigFile       string
	HomeDir          string
	SSHDir           string
	Strict           bool
	TargetOS         string
	EvalCtx          sc.EvalContext
	HasEvalCtx       bool
	SSH              settings.SSHSpec
	UserHomeDir      func() (string, error)
	Stat             func(string) (fs.FileInfo, error)
	LookPath         func(string) (string, error)
	DetectSSHVersion func(context.Context) (OpenSSHVersion, bool)
	AuditPermissions func(sshDir string, files []string, homeDir string) []safewrite.PermissionIssue
}

// FindingDetail carries language-neutral structured data for CLI/GUI localization and hint rendering.
type FindingDetail struct {
	Option          string
	Value           string
	ExpandedPath    string
	Suggestion      string
	PermKind        safewrite.PermissionKind
	PermMode        fs.FileMode
	BadOwner        bool
	FixCmd          string
	WinnerSection   string
	WinnerFile      string
	WinnerLine      int
	WinnerOption    string
	WinnerValue     string
	PossibleMatch   bool
	FirstFile       string
	FirstLine       int
	OccurrenceCount int
	IncludePattern  string
	MatchedFile     string
	LocalVersion    string
	MinVersion      string
	RawMessage      string
	IsMatchHeader   bool
	TargetOS        string
	SameBlock       bool
	JumpTarget      string
	JumpChain       []string
	JumpDepth       int
	InheritedLoop   bool
}

// DoctorFinding is a single static diagnostic emitted by Diagnose.
type DoctorFinding struct {
	Severity DoctorSeverity `json:"severity"`
	Code     string         `json:"code"`
	File     *string        `json:"file"`
	Line     *int           `json:"line"`
	Aliases  []string       `json:"aliases"`
	Message  string         `json:"message"`
	Hint     string         `json:"hint"`
	Detail   FindingDetail  `json:"-"`
}

// DoctorSummary counts findings per severity level.
type DoctorSummary struct {
	Error int `json:"error"`
	Warn  int `json:"warn"`
	Info  int `json:"info"`
	Total int `json:"total"`
}

// DoctorReport is the presentation-independent static diagnosis output shared by CLI and GUI callers.
type DoctorReport struct {
	ConfigFile     string          `json:"config_file"`
	Exists         bool            `json:"exists"`
	Strict         bool            `json:"strict"`
	OpenSSHVersion *string         `json:"openssh_version"`
	Findings       []DoctorFinding `json:"findings"`
	Summary        DoctorSummary   `json:"summary"`
}

// HasFailure reports whether the report fails exit-code criteria under its Strict setting.
func (r *DoctorReport) HasFailure() bool {
	if r == nil {
		return false
	}
	return r.Summary.Error > 0 || (r.Strict && r.Summary.Warn > 0)
}

// Diagnose runs all read-only static configuration diagnostics on a loaded ConfigTree.
// It never calls `ssh -G`, never executes `Match exec`, and never writes to disk.
func Diagnose(tree *sc.ConfigTree, opts DoctorOptions) *DoctorReport {
	targetOS := opts.TargetOS
	if targetOS == "" {
		targetOS = runtime.GOOS
	}
	homeDir := opts.HomeDir
	if homeDir == "" {
		if h, err := os.UserHomeDir(); err == nil {
			homeDir = h
		}
	}
	sshDir := opts.SSHDir
	if sshDir == "" && homeDir != "" {
		sshDir = filepath.Join(homeDir, ".ssh")
	}
	evalCtx := opts.EvalCtx
	if !opts.HasEvalCtx {
		evalCtx = Context()
		if homeDir != "" {
			evalCtx.HomeDir = homeDir
		}
	} else if evalCtx.HomeDir == "" && homeDir != "" {
		evalCtx.HomeDir = homeDir
	}
	statFn := opts.Stat
	if statFn == nil {
		statFn = os.Stat
	}
	lookPathFn := opts.LookPath
	if lookPathFn == nil {
		lookPathFn = exec.LookPath
	}
	detectSSH := opts.DetectSSHVersion
	if detectSSH == nil {
		sshSpec := opts.SSH
		resolveOpts := settings.ResolveSSHOptions{
			LookPath:    opts.LookPath,
			UserHomeDir: opts.UserHomeDir,
		}
		if resolveOpts.UserHomeDir == nil && homeDir != "" {
			h := homeDir
			resolveOpts.UserHomeDir = func() (string, error) { return h, nil }
		}
		detectSSH = func(ctx context.Context) (OpenSSHVersion, bool) {
			return DetectOpenSSHVersion(ctx, sshSpec, resolveOpts)
		}
	}
	auditPerms := opts.AuditPermissions
	if auditPerms == nil {
		auditPerms = safewrite.AuditSSHPaths
	}
	ctx := opts.Context
	if ctx == nil {
		ctx = context.Background()
	}

	cfgFile := opts.ConfigFile
	if cfgFile == "" && tree != nil {
		cfgFile = tree.RootPath
	}
	if cfgFile != "" {
		cfgFile = absCleanPath(cfgFile)
	}

	report := &DoctorReport{
		ConfigFile: cfgFile,
		Exists:     tree != nil && tree.Exists && tree.Root != nil,
		Strict:     opts.Strict,
		Findings:   []DoctorFinding{},
	}

	localVer, hasLocalVer := detectSSH(ctx)
	if hasLocalVer {
		s := localVer.String()
		report.OpenSSHVersion = &s
	}

	// Collect unique loaded documents in load order.
	uniqueDocs := collectUniqueDocs(tree)
	fileOrder := make(map[string]int, len(uniqueDocs)+1)
	filePaths := make([]string, 0, len(uniqueDocs))
	if sshDir != "" {
		fileOrder[absCleanPath(sshDir)] = 0
	}
	for i, doc := range uniqueDocs {
		p := absCleanPath(doc.Path)
		if _, ok := fileOrder[p]; !ok {
			fileOrder[p] = i + 1
		}
		filePaths = append(filePaths, doc.Path)
	}

	findings := []DoctorFinding{}

	// 1. Permissions audit for ~/.ssh, root config, and all included config files.
	for _, issue := range auditPerms(sshDir, filePaths, homeDir) {
		target := absCleanPath(issue.Target)
		if target == "" {
			target = absCleanPath(issue.Path)
		}
		findings = append(findings, DoctorFinding{
			Severity: SeverityError,
			Code:     "insecure_permissions",
			File:     strPtr(target),
			Line:     nil,
			Aliases:  []string{},
			Detail: FindingDetail{
				PermKind: issue.Kind,
				PermMode: issue.Mode,
				BadOwner: issue.BadOwner,
				FixCmd:   issue.FixCmd,
				TargetOS: targetOS,
			},
		})
	}

	if !report.Exists {
		finalizeDoctorReport(report, findings, fileOrder)
		return report
	}

	cat := Index(tree)

	// 2. Missing IdentityFile directives.
	findings = append(findings, diagnoseIdentityFiles(tree, uniqueDocs, homeDir, targetOS, evalCtx, statFn)...)

	// 3. sshc in PATH when port knocking or bare `sshc` ProxyCommand is configured.
	findings = append(findings, diagnoseKnockPath(cat, uniqueDocs, targetOS, lookPathFn)...)

	// 4. Static option shadowing, same-block duplicate first-wins options, and ProxyJump/ProxyCommand conflicts (no ssh -G, no Match exec).
	findings = append(findings, diagnoseShadowedOptions(tree, cat, uniqueDocs, evalCtx)...)

	// 4b. Static ProxyJump chain validation (jump_host_missing, jump_cycle, jump_depth_exceeded).
	findings = append(findings, diagnoseJumpChains(tree, cat, uniqueDocs, evalCtx, fileOrder)...)

	// 5. Unknown / misspelled option keywords (honoring IgnoreUnknown).
	findings = append(findings, diagnoseUnknownKeywords(uniqueDocs)...)

	// 6. Duplicate concrete host definitions.
	findings = append(findings, diagnoseDuplicateAliases(cat)...)

	// 7. Unmatched Include directives and wildcard-matched .bak files.
	findings = append(findings, diagnoseIncludes(uniqueDocs)...)

	// 8. Metadata issues (duplicate_meta, invalid_meta).
	findings = append(findings, diagnoseMetadata(cat)...)

	// 9. Local OpenSSH version compatibility (options, Match criteria, inline comments).
	if hasLocalVer {
		findings = append(findings, diagnoseOpenSSHCompat(uniqueDocs, localVer)...)
	}

	// 10. Hard errors within the readable config tree (UTF-8 BOM, syntax errors, include cycles/depth/unreadable child).
	findings = append(findings, diagnoseTreeHardErrors(tree, uniqueDocs)...)

	finalizeDoctorReport(report, findings, fileOrder)
	return report
}

func finalizeDoctorReport(report *DoctorReport, findings []DoctorFinding, fileOrder map[string]int) {
	if findings == nil {
		findings = []DoctorFinding{}
	}
	for i := range findings {
		if findings[i].Aliases == nil {
			findings[i].Aliases = []string{}
		}
	}
	sort.SliceStable(findings, func(i, j int) bool {
		return compareDoctorFindings(findings[i], findings[j], fileOrder) < 0
	})
	report.Findings = findings
	var sum DoctorSummary
	for _, f := range findings {
		switch f.Severity {
		case SeverityError:
			sum.Error++
		case SeverityWarn:
			sum.Warn++
		case SeverityInfo:
			sum.Info++
		}
	}
	sum.Total = len(findings)
	report.Summary = sum
}

func severityRank(s DoctorSeverity) int {
	switch s {
	case SeverityError:
		return 0
	case SeverityWarn:
		return 1
	case SeverityInfo:
		return 2
	default:
		return 3
	}
}

func compareDoctorFindings(a, b DoctorFinding, fileOrder map[string]int) int {
	if ra, rb := severityRank(a.Severity), severityRank(b.Severity); ra != rb {
		return ra - rb
	}
	fa, fb := derefStr(a.File), derefStr(b.File)
	oa, oka := fileOrder[fa]
	ob, okb := fileOrder[fb]
	if oka && okb && oa != ob {
		return oa - ob
	}
	if fa != fb {
		return strings.Compare(fa, fb)
	}
	la, lb := derefInt(a.Line), derefInt(b.Line)
	if la != lb {
		return la - lb
	}
	if a.Code != b.Code {
		return strings.Compare(a.Code, b.Code)
	}
	aa, ab := strings.Join(a.Aliases, ","), strings.Join(b.Aliases, ",")
	if aa != ab {
		return strings.Compare(aa, ab)
	}
	if a.Detail.Option != b.Detail.Option {
		return strings.Compare(a.Detail.Option, b.Detail.Option)
	}
	if a.Detail.MatchedFile != b.Detail.MatchedFile {
		return strings.Compare(a.Detail.MatchedFile, b.Detail.MatchedFile)
	}
	if a.Detail.IncludePattern != b.Detail.IncludePattern {
		return strings.Compare(a.Detail.IncludePattern, b.Detail.IncludePattern)
	}
	if a.Detail.ExpandedPath != b.Detail.ExpandedPath {
		return strings.Compare(a.Detail.ExpandedPath, b.Detail.ExpandedPath)
	}
	if a.Detail.JumpTarget != b.Detail.JumpTarget {
		return strings.Compare(a.Detail.JumpTarget, b.Detail.JumpTarget)
	}
	return strings.Compare(strings.Join(a.Detail.JumpChain, "->"), strings.Join(b.Detail.JumpChain, "->"))
}

func collectUniqueDocs(tree *sc.ConfigTree) []*sc.Document {
	if tree == nil {
		return nil
	}
	seen := make(map[string]bool, len(tree.Files))
	out := make([]*sc.Document, 0, len(tree.Files))
	for _, doc := range tree.Files {
		if doc == nil {
			continue
		}
		key := doc.Canonical
		if key == "" {
			key = absCleanPath(doc.Path)
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, doc)
	}
	return out
}

func sectionConcreteAliases(sec *sc.Section) []string {
	if sec == nil || sec.Kind != sc.SectionHost {
		return []string{}
	}
	seen := make(map[string]bool, len(sec.Patterns))
	out := []string{}
	for _, p := range sec.Patterns {
		if p.Negated || p.HasWildcard || p.Pattern == "" || seen[p.Pattern] {
			continue
		}
		seen[p.Pattern] = true
		out = append(out, p.Pattern)
	}
	return out
}

func isExplicitHostBlockFor(sec *sc.Section, alias string) bool {
	if sec == nil || sec.Kind != sc.SectionHost {
		return false
	}
	for _, p := range sec.Patterns {
		if !p.Negated && !p.HasWildcard && p.Pattern == alias {
			return true
		}
	}
	return false
}

// --- 2. Missing IdentityFile ---

func diagnoseIdentityFiles(
	tree *sc.ConfigTree,
	docs []*sc.Document,
	homeDir, targetOS string,
	evalCtx sc.EvalContext,
	statFn func(string) (fs.FileInfo, error),
) []DoctorFinding {
	type idKey struct {
		file     string
		line     int
		expanded string
	}
	indexByKey := make(map[idKey]int)
	findings := []DoctorFinding{}

	addMissing := func(docFile string, line int, rawVal, expanded string, aliases []string) {
		k := idKey{file: docFile, line: line, expanded: expanded}
		if idx, exists := indexByKey[k]; exists {
			findings[idx].Aliases = appendUniqueStrings(findings[idx].Aliases, aliases...)
			return
		}
		indexByKey[k] = len(findings)
		findings = append(findings, DoctorFinding{
			Severity: SeverityError,
			Code:     "missing_identity_file",
			File:     strPtr(docFile),
			Line:     intPtr(line),
			Aliases:  appendUniqueStrings([]string{}, aliases...),
			Detail: FindingDetail{
				Option:       "IdentityFile",
				Value:        rawVal,
				ExpandedPath: expanded,
			},
		})
	}

	resolvedCache := make(map[string]*sc.ResolvedConfig)
	resolveHost := func(alias string) *sc.ResolvedConfig {
		if r, ok := resolvedCache[alias]; ok {
			return r
		}
		r := tree.Resolve(alias, evalCtx)
		resolvedCache[alias] = r
		return r
	}

	for _, doc := range docs {
		docFile := absCleanPath(doc.Path)
		for _, sec := range doc.Sections {
			aliases := sectionConcreteAliases(sec)
			for _, node := range sec.Nodes {
				dir, ok := node.(*sc.Directive)
				if !ok || dir.Invalid || dir.Unknown || dir.CanonicalKey != "IdentityFile" || len(dir.Args) == 0 {
					continue
				}
				rawVal := strings.TrimSpace(dir.Args[0].Value)
				if rawVal == "" || strings.EqualFold(rawVal, "none") {
					continue
				}
				if hasUnresolvedEnvInRaw(rawVal, evalCtx.Env) {
					continue
				}

				hostDep := usesHostDependentToken(rawVal)
				if hostDep {
					if len(aliases) == 0 {
						// Wildcard/global/Match block with host-dependent token (%n, %h, etc.): skip statically.
						continue
					}
					for _, alias := range aliases {
						tokCtx := tokenContextFromResolved(resolveHost(alias), evalCtx)
						if hasUnresolvedPercentInRaw(rawVal, dir.Spec.TokenMask, tokCtx, true) {
							continue
						}
						expanded := expandIdentityPath(dir.Spec, rawVal, tokCtx, homeDir, targetOS)
						if expanded == "" {
							continue
						}
						if _, err := statFn(expanded); errors.Is(err, fs.ErrNotExist) {
							addMissing(docFile, dir.Pos().Line, rawVal, expanded, []string{alias})
						}
					}
					continue
				}

				tokCtx := hostIndependentTokenContext(evalCtx, homeDir)
				if hasUnresolvedPercentInRaw(rawVal, dir.Spec.TokenMask, tokCtx, false) {
					continue
				}
				expanded := expandIdentityPath(dir.Spec, rawVal, tokCtx, homeDir, targetOS)
				if expanded == "" {
					continue
				}
				if _, err := statFn(expanded); errors.Is(err, fs.ErrNotExist) {
					addMissing(docFile, dir.Pos().Line, rawVal, expanded, aliases)
				}
			}
		}
	}
	return findings
}

func hostIndependentTokenContext(evalCtx sc.EvalContext, homeDir string) sc.TokenContext {
	h := evalCtx.HomeDir
	if h == "" {
		h = homeDir
	}
	return sc.TokenContext{
		LocalUser:      evalCtx.LocalUser,
		LocalHost:      evalCtx.LocalHost,
		LocalHostShort: evalCtx.LocalHostShort,
		HomeDir:        h,
		LocalUID:       evalCtx.LocalUID,
		Env:            evalCtx.Env,
	}
}

func tokenContextFromResolved(res *sc.ResolvedConfig, evalCtx sc.EvalContext) sc.TokenContext {
	port := "22"
	if v, ok := res.Get("Port"); ok && v.RawValue != "" {
		port = v.RawValue
	}
	remoteUser := evalCtx.User
	if v, ok := res.Get("User"); ok && v.RawValue != "" {
		remoteUser = v.RawValue
	}
	if remoteUser == "" {
		remoteUser = evalCtx.LocalUser
	}
	hostKeyAlias := ""
	if v, ok := res.Get("HostKeyAlias"); ok {
		hostKeyAlias = v.RawValue
	}
	proxyJump := ""
	if v, ok := res.Get("ProxyJump"); ok {
		proxyJump = v.RawValue
	}
	return sc.TokenContext{
		OriginalHost:   res.OriginalHost,
		RemoteHost:     res.EffectiveHost,
		RemotePort:     port,
		RemoteUser:     remoteUser,
		LocalUser:      evalCtx.LocalUser,
		LocalHost:      evalCtx.LocalHost,
		LocalHostShort: evalCtx.LocalHostShort,
		HomeDir:        evalCtx.HomeDir,
		LocalUID:       evalCtx.LocalUID,
		HostKeyAlias:   hostKeyAlias,
		ProxyJump:      proxyJump,
		Env:            evalCtx.Env,
	}
}

func usesHostDependentToken(raw string) bool {
	for i := 0; i < len(raw); i++ {
		if raw[i] != '%' || i+1 >= len(raw) {
			continue
		}
		tok := raw[i+1]
		i++
		switch tok {
		case 'n', 'h', 'p', 'r', 'k', 'j', 'C':
			return true
		}
	}
	return false
}

func hasUnresolvedEnvInRaw(raw string, env func(string) (string, bool)) bool {
	for i := 0; i < len(raw); {
		if i+1 < len(raw) && raw[i] == '$' && raw[i+1] == '{' {
			end := strings.IndexByte(raw[i+2:], '}')
			if end != -1 {
				name := raw[i+2 : i+2+end]
				if env == nil {
					return true
				}
				if _, ok := env(name); !ok {
					return true
				}
				i += 2 + end + 1
				continue
			}
		}
		i++
	}
	return false
}

func hasUnresolvedPercentInRaw(raw string, mask sc.TokenMask, ctx sc.TokenContext, hasHost bool) bool {
	for i := 0; i < len(raw); i++ {
		if raw[i] != '%' || i+1 >= len(raw) {
			continue
		}
		tok := raw[i+1]
		i++
		switch tok {
		case '%':
			continue
		case 'd':
			if mask&sc.Tokend == 0 || ctx.HomeDir == "" {
				return true
			}
		case 'u':
			if mask&sc.Tokenu == 0 || ctx.LocalUser == "" {
				return true
			}
		case 'i':
			if mask&sc.Tokeni == 0 || ctx.LocalUID == "" {
				return true
			}
		case 'l':
			if mask&sc.Tokenl == 0 || ctx.LocalHost == "" {
				return true
			}
		case 'L':
			if mask&sc.TokenL == 0 || (ctx.LocalHostShort == "" && ctx.LocalHost == "") {
				return true
			}
		case 'n':
			if !hasHost || mask&sc.Tokenn == 0 || ctx.OriginalHost == "" {
				return true
			}
		case 'h':
			if !hasHost || mask&sc.Tokenh == 0 || (ctx.RemoteHost == "" && ctx.OriginalHost == "") {
				return true
			}
		case 'p':
			if !hasHost || mask&sc.Tokenp == 0 {
				return true
			}
		case 'r':
			if !hasHost || mask&sc.Tokenr == 0 || (ctx.RemoteUser == "" && ctx.LocalUser == "") {
				return true
			}
		case 'k':
			if !hasHost || mask&sc.Tokenk == 0 || (ctx.HostKeyAlias == "" && ctx.OriginalHost == "") {
				return true
			}
		case 'j':
			if !hasHost || mask&sc.Tokenj == 0 {
				return true
			}
		case 'C':
			if !hasHost || mask&sc.TokenC == 0 || ctx.LocalHost == "" {
				return true
			}
		default:
			// Unknown or disallowed token: skip to avoid false positive.
			return true
		}
	}
	return false
}

func expandIdentityPath(spec sc.DirectiveSpec, raw string, tokCtx sc.TokenContext, homeDir, targetOS string) string {
	val := sc.ExpandTokens(spec, raw, tokCtx)
	if val == "" {
		return ""
	}
	if homeDir != "" {
		switch {
		case val == "~":
			val = homeDir
		case strings.HasPrefix(val, "~/"):
			val = filepath.Join(homeDir, filepath.FromSlash(val[2:]))
		case targetOS == "windows" && strings.HasPrefix(val, `~\`):
			val = filepath.Join(homeDir, filepath.FromSlash(strings.ReplaceAll(val[2:], `\`, "/")))
		}
	}
	return val
}

// --- 3. Knock sshc PATH check ---

func diagnoseKnockPath(
	cat *Catalog,
	docs []*sc.Document,
	targetOS string,
	lookPath func(string) (string, error),
) []DoctorFinding {
	type trigger struct {
		file    string
		line    int
		aliases []string
		option  string
		value   string
	}
	var triggers []trigger
	coveredSections := make(map[*sc.Section]bool)
	seenLine := make(map[string]bool)

	for _, doc := range docs {
		docFile := absCleanPath(doc.Path)
		for _, sec := range doc.Sections {
			aliases := sectionConcreteAliases(sec)
			for _, node := range sec.Nodes {
				dir, ok := node.(*sc.Directive)
				if !ok || dir.Invalid || dir.Unknown || dir.CanonicalKey != "ProxyCommand" {
					continue
				}
				if !usesBareSSHCommand(dir.RawValue) {
					continue
				}
				coveredSections[sec] = true
				k := fmt.Sprintf("%s:%d", docFile, dir.Pos().Line)
				if seenLine[k] {
					continue
				}
				seenLine[k] = true
				triggers = append(triggers, trigger{
					file:    docFile,
					line:    dir.Pos().Line,
					aliases: aliases,
					option:  "ProxyCommand",
					value:   strings.TrimSpace(dir.RawValue),
				})
			}
		}
	}

	for _, b := range cat.blocks {
		if !b.HasKnock || coveredSections[b.Section] {
			continue
		}
		docFile := absCleanPath(b.Doc.Path)
		line := b.Section.Header.Pos().Line
		if b.effective != nil {
			line = b.effective.Pos().Line
		}
		k := fmt.Sprintf("%s:%d", docFile, line)
		if seenLine[k] {
			continue
		}
		seenLine[k] = true
		triggers = append(triggers, trigger{
			file:    docFile,
			line:    line,
			aliases: sectionConcreteAliases(b.Section),
			option:  "knock",
		})
	}

	if len(triggers) == 0 {
		return nil
	}
	if _, err := lookPath("sshc"); err == nil {
		return nil
	}

	findings := make([]DoctorFinding, 0, len(triggers))
	for _, tr := range triggers {
		findings = append(findings, DoctorFinding{
			Severity: SeverityError,
			Code:     "sshc_not_in_path",
			File:     strPtr(tr.file),
			Line:     intPtr(tr.line),
			Aliases:  appendUniqueStrings([]string{}, tr.aliases...),
			Detail: FindingDetail{
				Option:   tr.option,
				Value:    tr.value,
				TargetOS: targetOS,
			},
		})
	}
	return findings
}

// usesBareSSHCommand reports whether a ProxyCommand invokes bare "sshc" (or "sshc.exe")
// relying on PATH rather than an explicit directory path.
func usesBareSSHCommand(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" {
		return false
	}
	var tok string
	if s[0] == '"' || s[0] == '\'' {
		q := s[0]
		if end := strings.IndexByte(s[1:], q); end >= 0 {
			tok = s[1 : 1+end]
		} else {
			tok = s[1:]
		}
	} else {
		fields := strings.Fields(s)
		if len(fields) == 0 {
			return false
		}
		tok = fields[0]
	}
	if strings.ContainsAny(tok, `/\`) {
		return false
	}
	return strings.EqualFold(tok, "sshc") || strings.EqualFold(tok, "sshc.exe")
}

// --- 4. Static option shadowing & same-block duplicate options ---

type evalMode uint8

const (
	modeInactive evalMode = iota
	modeDefinite
	modePossible
)

type slotWinner struct {
	file        string
	line        int
	section     *sc.Section
	sectionDesc string
	option      string
	value       string
	isMatch     bool
}

type shadowAggKey struct {
	code          string
	file          string
	line          int
	winnerFile    string
	winnerLine    int
	winnerOption  string
	possibleMatch bool
}

func diagnoseShadowedOptions(tree *sc.ConfigTree, cat *Catalog, docs []*sc.Document, evalCtx sc.EvalContext) []DoctorFinding {
	if tree == nil || tree.Root == nil || cat == nil {
		return nil
	}
	aliases := cat.Aliases()

	aggIndex := make(map[shadowAggKey]int)
	conflictLines := make(map[string]bool)
	findings := []DoctorFinding{}

	recordShadow := func(
		sev DoctorSeverity,
		code string,
		file string,
		line int,
		alias string,
		dir *sc.Directive,
		winner slotWinner,
		possible bool,
		sameBlock bool,
	) {
		k := shadowAggKey{
			code:          code,
			file:          file,
			line:          line,
			winnerFile:    winner.file,
			winnerLine:    winner.line,
			winnerOption:  winner.option,
			possibleMatch: possible,
		}
		if code == "proxy_conflict" {
			conflictLines[fmt.Sprintf("%s:%d", file, line)] = true
		}
		if idx, exists := aggIndex[k]; exists {
			findings[idx].Aliases = appendUniqueStrings(findings[idx].Aliases, alias)
			return
		}
		aggIndex[k] = len(findings)
		findings = append(findings, DoctorFinding{
			Severity: sev,
			Code:     code,
			File:     strPtr(file),
			Line:     intPtr(line),
			Aliases:  []string{alias},
			Detail: FindingDetail{
				Option:        dir.CanonicalKey,
				Value:         directiveDisplayValue(dir),
				WinnerSection: winner.sectionDesc,
				WinnerFile:    winner.file,
				WinnerLine:    winner.line,
				WinnerOption:  winner.option,
				WinnerValue:   winner.value,
				PossibleMatch: possible,
				SameBlock:     sameBlock,
			},
		})
	}

	for _, alias := range aliases {
		st := &shadowState{
			alias:         alias,
			effectiveHost: alias,
			effectiveUser: evalCtx.User,
			effectiveTag:  evalCtx.Tag,
			evalCtx:       evalCtx,
			definite:      make(map[string]slotWinner),
			possible:      make(map[string]slotWinner),
			record:        recordShadow,
		}
		st.walkDoc(tree.Root, modeDefinite)
	}

	// Catch same-block active ProxyJump + ProxyCommand conflicts in pure pattern blocks or global
	// preambles (concrete Host blocks are already evaluated in full by the per-alias loop above).
	for _, doc := range docs {
		docFile := absCleanPath(doc.Path)
		for _, sec := range doc.Sections {
			secAliases := sectionConcreteAliases(sec)
			if sec.Kind == sc.SectionMatch || len(secAliases) > 0 {
				continue
			}
			secDesc := describeSection(sec)
			seenProxyKey := make(map[string]bool, 2)
			var firstProxy *slotWinner
			for _, node := range sec.Nodes {
				dir, ok := node.(*sc.Directive)
				if !ok || dir.Invalid || dir.Unknown {
					continue
				}
				key := dir.CanonicalKey
				if key != "ProxyJump" && key != "ProxyCommand" {
					continue
				}
				if seenProxyKey[key] {
					continue
				}
				seenProxyKey[key] = true
				if isDirectiveNone(dir) {
					continue
				}
				if firstProxy == nil {
					firstProxy = &slotWinner{
						file:        docFile,
						line:        dir.Pos().Line,
						section:     sec,
						sectionDesc: secDesc,
						option:      key,
						value:       directiveDisplayValue(dir),
					}
					continue
				}
				if firstProxy.option == key {
					continue
				}
				lineKey := fmt.Sprintf("%s:%d", docFile, dir.Pos().Line)
				if conflictLines[lineKey] {
					continue
				}
				conflictLines[lineKey] = true
				findings = append(findings, DoctorFinding{
					Severity: SeverityError,
					Code:     "proxy_conflict",
					File:     strPtr(docFile),
					Line:     intPtr(dir.Pos().Line),
					Aliases:  appendUniqueStrings([]string{}, secAliases...),
					Detail: FindingDetail{
						Option:        key,
						Value:         directiveDisplayValue(dir),
						WinnerSection: firstProxy.sectionDesc,
						WinnerFile:    firstProxy.file,
						WinnerLine:    firstProxy.line,
						WinnerOption:  firstProxy.option,
						WinnerValue:   firstProxy.value,
						SameBlock:     true,
					},
				})
			}
		}
	}

	return findings
}

func isDirectiveNone(dir *sc.Directive) bool {
	if dir == nil || !dir.Spec.SupportsNone {
		return false
	}
	vals := dir.Values()
	return len(vals) == 1 && strings.EqualFold(vals[0], "none")
}

type shadowState struct {
	alias               string
	effectiveHost       string
	effectiveUser       string
	effectiveTag        string
	evalCtx             sc.EvalContext
	definite            map[string]slotWinner
	possible            map[string]slotWinner
	definiteActiveProxy *slotWinner
	possibleProxy       *slotWinner
	record              func(sev DoctorSeverity, code, file string, line int, alias string, dir *sc.Directive, winner slotWinner, possible, sameBlock bool)
}

func (s *shadowState) walkDoc(doc *sc.Document, initialMode evalMode) {
	if doc == nil || initialMode == modeInactive {
		return
	}
	docFile := absCleanPath(doc.Path)
	curMode := initialMode
	for _, sec := range doc.Sections {
		switch sec.Kind {
		case sc.SectionGlobal:
			curMode = initialMode
		case sc.SectionHost:
			if sc.MatchPatterns(s.alias, sec.Patterns) {
				curMode = initialMode
			} else {
				curMode = modeInactive
			}
		case sc.SectionMatch:
			curMode = s.classifyMatchPass1(sec, initialMode)
		}

		if curMode == modeInactive {
			continue
		}

		explicitHost := isExplicitHostBlockFor(sec, s.alias)
		secDesc := describeSection(sec)

		for _, node := range sec.Nodes {
			dir, ok := node.(*sc.Directive)
			if !ok || dir.Invalid || dir.Unknown {
				continue
			}

			if dir.CanonicalKey == "Include" {
				if dir.Include == nil {
					continue
				}
				for _, entry := range dir.Include.Entries {
					for _, subDoc := range entry.Documents {
						// Included document starts active with curMode; inner Host/Match never leaks back.
						s.walkDoc(subDoc, curMode)
					}
				}
				continue
			}

			if !isFirstWinsDirective(dir.Spec.Kind) {
				continue
			}

			key := dir.CanonicalKey
			isProxy := key == "ProxyJump" || key == "ProxyCommand"
			isNone := isProxy && isDirectiveNone(dir)

			if curMode == modeDefinite {
				if winner, exists := s.definite[key]; exists {
					if winner.file == docFile && winner.line == dir.Pos().Line {
						continue
					}
					if explicitHost {
						code := "shadowed_option"
						if winner.section == sec {
							code = "duplicate_option"
						}
						s.record(SeverityWarn, code, docFile, dir.Pos().Line, s.alias, dir, winner, false, winner.section == sec)
					}
					continue
				}
				if isProxy && !isNone && s.definiteActiveProxy != nil && s.definiteActiveProxy.option != key {
					if s.definiteActiveProxy.file == docFile && s.definiteActiveProxy.line == dir.Pos().Line {
						continue
					}
					if explicitHost {
						s.record(SeverityError, "proxy_conflict", docFile, dir.Pos().Line, s.alias, dir, *s.definiteActiveProxy, false, s.definiteActiveProxy.section == sec)
					}
					continue
				}

				// No definite winner yet; check whether an earlier Match block may override this directive.
				if explicitHost {
					if pw, exists := s.possible[key]; exists {
						s.record(SeverityWarn, "shadowed_option", docFile, dir.Pos().Line, s.alias, dir, pw, true, false)
					} else if isProxy && !isNone && s.possibleProxy != nil {
						s.record(SeverityWarn, "shadowed_option", docFile, dir.Pos().Line, s.alias, dir, *s.possibleProxy, true, false)
					}
				}

				w := slotWinner{
					file:        docFile,
					line:        dir.Pos().Line,
					section:     sec,
					sectionDesc: secDesc,
					option:      key,
					value:       directiveDisplayValue(dir),
				}
				s.definite[key] = w
				if isProxy && !isNone && s.definiteActiveProxy == nil {
					wc := w
					s.definiteActiveProxy = &wc
				}
				s.updateStaticState(dir)
				continue
			}

			// curMode == modePossible (inside a potentially matching Match block or its conditional Include).
			if _, hasDef := s.definite[key]; !hasDef {
				if _, hasPos := s.possible[key]; !hasPos {
					s.possible[key] = slotWinner{
						file:        docFile,
						line:        dir.Pos().Line,
						section:     sec,
						sectionDesc: secDesc,
						option:      key,
						value:       directiveDisplayValue(dir),
						isMatch:     true,
					}
				}
			}
			if isProxy && !isNone && s.definiteActiveProxy == nil && s.possibleProxy == nil {
				s.possibleProxy = &slotWinner{
					file:        docFile,
					line:        dir.Pos().Line,
					section:     sec,
					sectionDesc: secDesc,
					option:      key,
					value:       directiveDisplayValue(dir),
					isMatch:     true,
				}
			}
		}
	}
}

// --- 4b. Static ProxyJump chain validation (jump_host_missing, jump_cycle, jump_depth_exceeded) ---

func diagnoseJumpChains(
	tree *sc.ConfigTree,
	cat *Catalog,
	docs []*sc.Document,
	evalCtx sc.EvalContext,
	fileOrder map[string]int,
) []DoctorFinding {
	if tree == nil || cat == nil {
		return nil
	}

	findings := []DoctorFinding{}
	resolvedCache := make(map[string]*sc.ResolvedConfig)
	resolveHost := func(alias string) *sc.ResolvedConfig {
		if r, ok := resolvedCache[alias]; ok {
			return r
		}
		r := tree.Resolve(alias, evalCtx)
		resolvedCache[alias] = r
		return r
	}

	// Index (file, line) -> section to detect Host * inherited self-loops cleanly.
	type fileLine struct {
		file string
		line int
	}
	sectionByLine := make(map[fileLine]*sc.Section)
	for _, doc := range docs {
		docFile := absCleanPath(doc.Path)
		for _, sec := range doc.Sections {
			for _, node := range sec.Nodes {
				if dir, ok := node.(*sc.Directive); ok {
					sectionByLine[fileLine{file: docFile, line: dir.Pos().Line}] = sec
				}
			}
		}
	}

	// 1. jump_host_missing across every valid non-none ProxyJump directive.
	type missingKey struct {
		file   string
		line   int
		target string
	}
	missingIdx := make(map[missingKey]int)
	addMissing := func(file string, line int, hop JumpHop, aliases []string) {
		k := missingKey{file: file, line: line, target: hop.Host}
		if idx, exists := missingIdx[k]; exists {
			findings[idx].Aliases = appendUniqueStrings(findings[idx].Aliases, aliases...)
			return
		}
		missingIdx[k] = len(findings)
		findings = append(findings, DoctorFinding{
			Severity: SeverityError,
			Code:     "jump_host_missing",
			File:     strPtr(file),
			Line:     intPtr(line),
			Aliases:  appendUniqueStrings([]string{}, aliases...),
			Detail: FindingDetail{
				Option:     "ProxyJump",
				Value:      hop.Raw,
				JumpTarget: hop.Host,
			},
		})
	}
	checkHops := func(file string, line int, val string, aliases []string) {
		for _, hop := range ParseProxyJumpValue(val, file, line) {
			if hop.HasToken || hop.DirectAddr || hop.Host == "" {
				continue
			}
			if cat.AliasCount(hop.Host) > 0 {
				continue
			}
			addMissing(file, line, hop, aliases)
		}
	}

	for _, doc := range docs {
		docFile := absCleanPath(doc.Path)
		for _, sec := range doc.Sections {
			secAliases := sectionConcreteAliases(sec)
			for _, node := range sec.Nodes {
				dir, ok := node.(*sc.Directive)
				if !ok || dir.Invalid || dir.Unknown || dir.CanonicalKey != "ProxyJump" || len(dir.Args) == 0 {
					continue
				}
				rawVal := strings.TrimSpace(dir.Args[0].Value)
				if rawVal == "" || strings.EqualFold(rawVal, "none") {
					continue
				}
				if containsUnexpandedJumpToken(rawVal) {
					if len(secAliases) == 0 {
						// Pattern/global/Match block with dynamic token: skip statically.
						continue
					}
					for _, alias := range secAliases {
						tokCtx := tokenContextFromResolved(resolveHost(alias), evalCtx)
						if hasUnresolvedPercentInRaw(rawVal, dir.Spec.TokenMask, tokCtx, true) || hasUnresolvedEnvInRaw(rawVal, evalCtx.Env) {
							continue
						}
						expanded := sc.ExpandTokens(dir.Spec, rawVal, tokCtx)
						checkHops(docFile, dir.Pos().Line, expanded, []string{alias})
					}
					continue
				}
				checkHops(docFile, dir.Pos().Line, rawVal, secAliases)
			}
		}
	}

	// 2. jump_cycle & jump_depth_exceeded across all concrete host aliases.
	seenCycle := make(map[string]bool)
	type depthKey struct {
		file  string
		line  int
		depth int
		tail  string
	}
	depthIdx := make(map[depthKey]int)

	for _, alias := range cat.Aliases() {
		chain := cat.ResolveJumpChain(alias, evalCtx)
		if chain.HasCycle && len(chain.CycleKeys) >= 2 {
			ring := chain.CycleKeys[:len(chain.CycleKeys)-1]
			canonRing := canonicalizeJumpCycleRing(ring)
			canonKey := strings.Join(canonRing, "\x00")
			if seenCycle[canonKey] {
				continue
			}
			seenCycle[canonKey] = true

			anchorFile := chain.CycleFile
			anchorLine := chain.CycleLine
			anchorMember := canonRing[0]
			hasAnchor := false
			cycleAliases := make([]string, 0, len(canonRing))
			for _, member := range canonRing {
				if cat.AliasCount(member) > 0 {
					cycleAliases = appendUniqueStrings(cycleAliases, member)
					if pj, ok := effectiveProxyJump(resolveHost(member)); ok {
						f := absCleanPath(pj.Source.File)
						l := pj.Source.Line
						if !hasAnchor || compareFileLineOrder(f, l, anchorFile, anchorLine, fileOrder) < 0 {
							hasAnchor = true
							anchorFile = f
							anchorLine = l
							anchorMember = member
						}
					}
				}
			}

			// Rotate ring so display path begins at the anchored member.
			displayRing := rotateRingFrom(canonRing, anchorMember)
			displayPath := append(append([]string(nil), displayRing...), displayRing[0])

			inheritedLoop := false
			if len(canonRing) == 1 {
				if sec := sectionByLine[fileLine{file: anchorFile, line: anchorLine}]; sec != nil && !isExplicitHostBlockFor(sec, canonRing[0]) {
					inheritedLoop = true
				}
			}

			findings = append(findings, DoctorFinding{
				Severity: SeverityError,
				Code:     "jump_cycle",
				File:     strPtr(anchorFile),
				Line:     intPtr(anchorLine),
				Aliases:  cycleAliases,
				Detail: FindingDetail{
					Option:        "ProxyJump",
					JumpChain:     displayPath,
					InheritedLoop: inheritedLoop,
				},
			})
			continue
		}

		if !chain.HasCycle && chain.Depth > MaxRecommendedJumpHops {
			tail := ""
			if len(chain.Nodes) > 1 {
				tail = strings.Join(chain.Nodes[1:], " → ")
			}
			k := depthKey{file: chain.SourceFile, line: chain.SourceLine, depth: chain.Depth, tail: tail}
			if idx, exists := depthIdx[k]; exists {
				findings[idx].Aliases = appendUniqueStrings(findings[idx].Aliases, alias)
				continue
			}
			depthIdx[k] = len(findings)
			findings = append(findings, DoctorFinding{
				Severity: SeverityWarn,
				Code:     "jump_depth_exceeded",
				File:     strPtr(chain.SourceFile),
				Line:     intPtr(chain.SourceLine),
				Aliases:  []string{alias},
				Detail: FindingDetail{
					Option:    "ProxyJump",
					JumpDepth: chain.Depth,
					JumpChain: append([]string(nil), chain.Nodes...),
				},
			})
		}
	}

	return findings
}

func canonicalizeJumpCycleRing(ring []string) []string {
	if len(ring) <= 1 {
		return append([]string(nil), ring...)
	}
	minIdx := 0
	for i := 1; i < len(ring); i++ {
		if ring[i] < ring[minIdx] {
			minIdx = i
		}
	}
	out := make([]string, 0, len(ring))
	out = append(out, ring[minIdx:]...)
	out = append(out, ring[:minIdx]...)
	return out
}

func rotateRingFrom(ring []string, start string) []string {
	for i, v := range ring {
		if v == start {
			out := make([]string, 0, len(ring))
			out = append(out, ring[i:]...)
			out = append(out, ring[:i]...)
			return out
		}
	}
	return append([]string(nil), ring...)
}

func compareFileLineOrder(fa string, la int, fb string, lb int, fileOrder map[string]int) int {
	oa, oka := fileOrder[fa]
	ob, okb := fileOrder[fb]
	if oka && okb && oa != ob {
		return oa - ob
	}
	if fa != fb {
		return strings.Compare(fa, fb)
	}
	return la - lb
}

func (s *shadowState) classifyMatchPass1(sec *sc.Section, parentMode evalMode) evalMode {
	if parentMode == modeInactive || sec == nil || len(sec.Criteria) == 0 {
		return modeInactive
	}
	hasDynamic := false
	for _, crit := range sec.Criteria {
		switch crit.Keyword {
		case "final":
			// Non-negated `Match final` only runs during OpenSSH's second pass after Pass 1 finishes.
			if !crit.Negated {
				return modeInactive
			}
		case "all":
			if crit.Negated {
				return modeInactive
			}
		case "originalhost":
			matched := sc.MatchPatterns(s.alias, crit.Patterns)
			if crit.Negated {
				matched = !matched
			}
			if !matched {
				return modeInactive
			}
		case "localuser":
			if s.evalCtx.LocalUser != "" {
				matched := sc.MatchPatterns(s.evalCtx.LocalUser, crit.Patterns)
				if crit.Negated {
					matched = !matched
				}
				if !matched {
					return modeInactive
				}
			} else {
				hasDynamic = true
			}
		case "exec", "canonical", "localnetwork":
			// Never execute Match exec or guess network/canonical runtime state.
			hasDynamic = true
		}
	}

	if hasDynamic {
		return modePossible
	}

	for _, crit := range sec.Criteria {
		var matched bool
		switch crit.Keyword {
		case "all", "final", "originalhost", "localuser":
			continue
		case "host":
			matched = sc.MatchPatterns(s.effectiveHost, crit.Patterns)
		case "user":
			u := s.effectiveUser
			if u == "" {
				u = s.evalCtx.LocalUser
			}
			matched = sc.MatchPatterns(u, crit.Patterns)
		case "tagged":
			matched = s.effectiveTag != "" && sc.MatchPatterns(s.effectiveTag, crit.Patterns)
		default:
			return modeInactive
		}
		if crit.Negated {
			matched = !matched
		}
		if !matched {
			return modeInactive
		}
	}
	return modePossible
}

func (s *shadowState) updateStaticState(dir *sc.Directive) {
	vals := dir.Values()
	if len(vals) == 0 {
		return
	}
	switch dir.CanonicalKey {
	case "HostName":
		if spec, ok := sc.LookupDirective("HostName"); ok {
			s.effectiveHost = sc.ExpandTokens(spec, vals[0], sc.TokenContext{
				OriginalHost: s.alias,
				RemoteHost:   s.alias,
			})
		} else {
			s.effectiveHost = vals[0]
		}
	case "User":
		if s.effectiveUser == "" {
			s.effectiveUser = vals[0]
		}
	case "Tag":
		if strings.EqualFold(vals[0], "none") {
			s.effectiveTag = ""
		} else {
			s.effectiveTag = vals[0]
		}
	}
}

func isFirstWinsDirective(kind sc.ValueKind) bool {
	switch kind {
	case sc.ValueControl, sc.ValueAccumulate, sc.ValueSendEnv:
		return false
	default:
		return true
	}
}

func describeSection(sec *sc.Section) string {
	if sec == nil || sec.Kind == sc.SectionGlobal || sec.Header == nil {
		return "global"
	}
	return strings.TrimSpace(sec.Header.Format.RawText)
}

func directiveDisplayValue(dir *sc.Directive) string {
	if dir == nil {
		return ""
	}
	if dir.Spec.Kind == sc.ValueRestOfLine {
		return strings.TrimSpace(dir.RawValue)
	}
	vals := dir.Values()
	if len(vals) > 0 {
		return strings.Join(vals, " ")
	}
	return strings.TrimSpace(dir.RawValue)
}

// --- 5. Unknown / misspelled keywords ---

func diagnoseUnknownKeywords(docs []*sc.Document) []DoctorFinding {
	candidates := knownDirectiveCandidates()
	findings := []DoctorFinding{}
	for _, doc := range docs {
		docFile := absCleanPath(doc.Path)
		for _, sec := range doc.Sections {
			aliases := sectionConcreteAliases(sec)
			for _, node := range sec.Nodes {
				dir, ok := node.(*sc.Directive)
				if !ok || !dir.Unknown || dir.IgnoredUnknown {
					continue
				}
				suggestion := suggestDirectiveName(dir.RawKeyword, candidates)
				findings = append(findings, DoctorFinding{
					Severity: SeverityWarn,
					Code:     string(sc.ErrUnknownKeyword),
					File:     strPtr(docFile),
					Line:     intPtr(dir.Pos().Line),
					Aliases:  appendUniqueStrings([]string{}, aliases...),
					Detail: FindingDetail{
						Option:     dir.RawKeyword,
						Suggestion: suggestion,
					},
				})
			}
		}
	}
	return findings
}

func knownDirectiveCandidates() []string {
	dirs := sc.CompletableDirectives()
	out := make([]string, 0, len(dirs)+4)
	out = append(out, "Host", "Match", "Include", "IgnoreUnknown")
	for _, d := range dirs {
		out = append(out, d.CanonicalName)
	}
	sort.Strings(out)
	return out
}

// suggestDirectiveName finds the closest known OpenSSH directive name using case-insensitive
// Optimal String Alignment (Damerau-Levenshtein) distance within strict sanity thresholds.
func suggestDirectiveName(raw string, candidates []string) string {
	needle := strings.ToLower(strings.TrimSpace(raw))
	if len(needle) < 2 {
		return ""
	}
	maxDist := 2
	switch {
	case len(needle) <= 4:
		maxDist = 1
	case len(needle) >= 10:
		maxDist = 3
	}

	best := ""
	bestDist := maxDist + 1
	bestLenDiff := 1 << 30
	for _, cand := range candidates {
		lower := strings.ToLower(cand)
		d := osaDistance(needle, lower)
		if d == 0 || d > maxDist {
			continue
		}
		minLen := min(len(needle), len(lower))
		if d*2 >= minLen {
			continue
		}
		lenDiff := len(needle) - len(lower)
		if lenDiff < 0 {
			lenDiff = -lenDiff
		}
		if d < bestDist || (d == bestDist && lenDiff < bestLenDiff) || (d == bestDist && lenDiff == bestLenDiff && cand < best) {
			best = cand
			bestDist = d
			bestLenDiff = lenDiff
		}
	}
	return best
}

// osaDistance computes Optimal String Alignment (restricted Damerau-Levenshtein) distance on ASCII/runes.
func osaDistance(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	la, lb := len(ra), len(rb)
	if la == 0 {
		return lb
	}
	if lb == 0 {
		return la
	}
	dp := make([][]int, la+1)
	for i := range dp {
		dp[i] = make([]int, lb+1)
		dp[i][0] = i
	}
	for j := 0; j <= lb; j++ {
		dp[0][j] = j
	}
	for i := 1; i <= la; i++ {
		for j := 1; j <= lb; j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			v := min(dp[i-1][j]+1, dp[i][j-1]+1, dp[i-1][j-1]+cost)
			if i > 1 && j > 1 && ra[i-1] == rb[j-2] && ra[i-2] == rb[j-1] {
				v = min(v, dp[i-2][j-2]+1)
			}
			dp[i][j] = v
		}
	}
	return dp[la][lb]
}

// --- 6. Duplicate concrete host definitions ---

func diagnoseDuplicateAliases(cat *Catalog) []DoctorFinding {
	if cat == nil {
		return nil
	}
	findings := []DoctorFinding{}
	for _, alias := range cat.Aliases() {
		blocks := cat.byAlias[alias]
		if len(blocks) < 2 {
			continue
		}
		first := blocks[0]
		firstFile := absCleanPath(first.Doc.Path)
		firstLine := first.Section.Header.Pos().Line
		for _, dup := range blocks[1:] {
			dupFile := absCleanPath(dup.Doc.Path)
			dupLine := dup.Section.Header.Pos().Line
			findings = append(findings, DoctorFinding{
				Severity: SeverityWarn,
				Code:     "duplicate_alias",
				File:     strPtr(dupFile),
				Line:     intPtr(dupLine),
				Aliases:  []string{alias},
				Detail: FindingDetail{
					FirstFile:       firstFile,
					FirstLine:       firstLine,
					OccurrenceCount: len(blocks),
				},
			})
		}
	}
	return findings
}

// --- 7. Unmatched Includes & wildcard-matched .bak files ---

func diagnoseIncludes(docs []*sc.Document) []DoctorFinding {
	findings := []DoctorFinding{}
	for _, doc := range docs {
		docFile := absCleanPath(doc.Path)
		for _, sec := range doc.Sections {
			aliases := sectionConcreteAliases(sec)
			for _, node := range sec.Nodes {
				dir, ok := node.(*sc.Directive)
				if !ok || dir.Invalid || dir.CanonicalKey != "Include" || dir.Include == nil {
					continue
				}
				for _, entry := range dir.Include.Entries {
					if entry.Status == sc.IncludeNotFound || entry.Status == sc.IncludeNoMatch {
						findings = append(findings, DoctorFinding{
							Severity: SeverityInfo,
							Code:     "include_no_match",
							File:     strPtr(docFile),
							Line:     intPtr(dir.Pos().Line),
							Aliases:  appendUniqueStrings([]string{}, aliases...),
							Detail: FindingDetail{
								IncludePattern: entry.Pattern,
							},
						})
						continue
					}
					if strings.ContainsAny(entry.Pattern, "*?[") {
						for _, tgt := range entry.Targets {
							if tgt.Status != sc.IncludeLoaded {
								continue
							}
							if isBackupConfigPath(tgt.Path) {
								findings = append(findings, DoctorFinding{
									Severity: SeverityWarn,
									Code:     "include_backup_file",
									File:     strPtr(docFile),
									Line:     intPtr(dir.Pos().Line),
									Aliases:  appendUniqueStrings([]string{}, aliases...),
									Detail: FindingDetail{
										IncludePattern: entry.Pattern,
										MatchedFile:    absCleanPath(tgt.Path),
									},
								})
							}
						}
					}
				}
			}
		}
	}
	return findings
}

func isBackupConfigPath(p string) bool {
	norm := strings.ReplaceAll(p, `\`, `/`)
	base := norm
	if idx := strings.LastIndexByte(norm, '/'); idx >= 0 {
		base = norm[idx+1:]
	}
	return strings.HasSuffix(strings.ToLower(base), ".bak")
}

// --- 8. Metadata issues (duplicate_meta, invalid_meta) ---

func diagnoseMetadata(cat *Catalog) []DoctorFinding {
	if cat == nil {
		return nil
	}
	findings := []DoctorFinding{}
	for _, b := range cat.blocks {
		docFile := absCleanPath(b.Doc.Path)
		aliases := sectionConcreteAliases(b.Section)
		var candidate *sc.CommentLine
		for _, n := range b.prelude {
			if isMeta(n) {
				if candidate != nil {
					findings = append(findings, DoctorFinding{
						Severity: SeverityWarn,
						Code:     "duplicate_meta",
						File:     strPtr(docFile),
						Line:     intPtr(candidate.Pos().Line),
						Aliases:  appendUniqueStrings([]string{}, aliases...),
					})
				}
				candidate = n.(*sc.CommentLine)
			}
		}
		if b.InvalidMeta && b.invalidMetaPos.Line > 0 {
			findings = append(findings, DoctorFinding{
				Severity: SeverityWarn,
				Code:     "invalid_meta",
				File:     strPtr(docFile),
				Line:     intPtr(b.invalidMetaPos.Line),
				Aliases:  appendUniqueStrings([]string{}, aliases...),
			})
		}
	}
	return findings
}

// --- 9. Local OpenSSH version compatibility ---

type lineMeta struct {
	sec           *sc.Section
	dir           *sc.Directive
	ignoreUnknown []string
}

func indexDocumentLines(doc *sc.Document) map[int]lineMeta {
	out := make(map[int]lineMeta)
	var ignorePatterns []string
	for _, sec := range doc.Sections {
		if sec.Header != nil {
			out[sec.Header.Pos().Line] = lineMeta{
				sec:           sec,
				dir:           sec.Header,
				ignoreUnknown: slices.Clone(ignorePatterns),
			}
		}
		for _, node := range sec.Nodes {
			dir, ok := node.(*sc.Directive)
			if !ok {
				continue
			}
			out[dir.Pos().Line] = lineMeta{
				sec:           sec,
				dir:           dir,
				ignoreUnknown: slices.Clone(ignorePatterns),
			}
			if !dir.Invalid && dir.CanonicalKey == "IgnoreUnknown" && len(dir.Args) > 0 {
				ignorePatterns = append(ignorePatterns, dir.Args[0].Value)
			}
		}
	}
	return out
}

func matchesAnyIgnoreUnknown(keyword string, patterns []string) bool {
	for _, pat := range patterns {
		if sc.MatchPatternListCaseInsensitive(keyword, pat) {
			return true
		}
	}
	return false
}

func diagnoseOpenSSHCompat(docs []*sc.Document, localVer OpenSSHVersion) []DoctorFinding {
	findings := []DoctorFinding{}
	for _, doc := range docs {
		docFile := absCleanPath(doc.Path)
		lines := indexDocumentLines(doc)
		for _, diag := range doc.Diagnostics {
			switch diag.Code {
			case sc.ErrCompatOpenSSHVersion:
				minVer, ok := ParseMinOpenSSHVersion(diag.MinVersion)
				if !ok || !localVer.LessThan(minVer) {
					continue
				}
				lm := lines[diag.Pos.Line]
				isMatch := lm.dir != nil && lm.dir.CanonicalKey == "Match"
				optName := ""
				if isMatch {
					if m := matchCritMsgRe.FindStringSubmatch(diag.Message); len(m) == 2 {
						optName = "Match " + m[1]
					} else {
						optName = "Match"
					}
				} else if lm.dir != nil {
					if matchesAnyIgnoreUnknown(lm.dir.RawKeyword, lm.ignoreUnknown) ||
						matchesAnyIgnoreUnknown(lm.dir.CanonicalKey, lm.ignoreUnknown) {
						continue
					}
					optName = lm.dir.RawKeyword
				}
				aliases := []string{}
				if !isMatch {
					aliases = sectionConcreteAliases(lm.sec)
				}
				findings = append(findings, DoctorFinding{
					Severity: SeverityWarn,
					Code:     string(sc.ErrCompatOpenSSHVersion),
					File:     strPtr(docFile),
					Line:     intPtr(diag.Pos.Line),
					Aliases:  aliases,
					Detail: FindingDetail{
						Option:        optName,
						LocalVersion:  localVer.String(),
						MinVersion:    minVer.String(),
						IsMatchHeader: isMatch,
						RawMessage:    diag.Message,
					},
				})

			case sc.ErrCompatOpenSSH81InlineComment:
				minVer, ok := ParseMinOpenSSHVersion(diag.MinVersion)
				if !ok {
					minVer = OpenSSHVersion{Major: 8, Minor: 5}
				}
				if !localVer.LessThan(minVer) {
					continue
				}
				lm := lines[diag.Pos.Line]
				optName := ""
				if lm.dir != nil {
					optName = lm.dir.RawKeyword
				}
				findings = append(findings, DoctorFinding{
					Severity: SeverityWarn,
					Code:     string(sc.ErrCompatOpenSSH81InlineComment),
					File:     strPtr(docFile),
					Line:     intPtr(diag.Pos.Line),
					Aliases:  sectionConcreteAliases(lm.sec),
					Detail: FindingDetail{
						Option:       optName,
						LocalVersion: localVer.String(),
						MinVersion:   minVer.String(),
						RawMessage:   diag.Message,
					},
				})
			}
		}
	}
	return findings
}

// --- 10. Hard errors inside readable config tree (BOM, syntax, Include cycles/depth/unreadable child) ---

func diagnoseTreeHardErrors(tree *sc.ConfigTree, docs []*sc.Document) []DoctorFinding {
	if tree == nil {
		return nil
	}
	docLines := make(map[string]map[int]lineMeta, len(docs))
	for _, doc := range docs {
		docLines[absCleanPath(doc.Path)] = indexDocumentLines(doc)
	}

	type errKey struct {
		code string
		file string
		line int
		msg  string
	}
	seen := make(map[errKey]bool)
	findings := []DoctorFinding{}

	for _, diag := range tree.Diagnostics {
		if diag.Code != sc.ErrCompatUTF8BOM && diag.Severity != sc.SeverityError {
			continue
		}
		file := absCleanPath(diag.Pos.File)
		line := diag.Pos.Line
		if diag.Code == sc.ErrCompatUTF8BOM && line == 0 {
			line = 1
		}
		k := errKey{code: string(diag.Code), file: file, line: line, msg: diag.Message}
		if seen[k] {
			continue
		}
		seen[k] = true

		aliases := []string{}
		if diag.Code != sc.ErrCompatUTF8BOM {
			if lm, ok := docLines[file][line]; ok {
				aliases = sectionConcreteAliases(lm.sec)
			}
		}
		var filePtr *string
		if file != "" {
			filePtr = strPtr(file)
		}
		var lineP *int
		if line > 0 {
			lineP = intPtr(line)
		}
		findings = append(findings, DoctorFinding{
			Severity: SeverityError,
			Code:     string(diag.Code),
			File:     filePtr,
			Line:     lineP,
			Aliases:  aliases,
			Detail: FindingDetail{
				RawMessage: diag.Message,
			},
		})
	}
	return findings
}

func appendUniqueStrings(dst []string, items ...string) []string {
	for _, s := range items {
		if s == "" || slices.Contains(dst, s) {
			continue
		}
		dst = append(dst, s)
	}
	return dst
}

func strPtr(s string) *string { return &s }
func intPtr(n int) *int       { return &n }

func derefStr(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func derefInt(p *int) int {
	if p == nil {
		return 0
	}
	return *p
}
