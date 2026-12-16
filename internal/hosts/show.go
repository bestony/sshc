package hosts

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/bestony/sshc/internal/safewrite"
	"github.com/bestony/sshc/internal/settings"
	sc "github.com/bestony/sshc/internal/sshconfig"
)

type Source struct {
	File        string `json:"file"`
	Line        int    `json:"line"`
	Section     string `json:"section"`
	SectionLine int    `json:"sectionLine"`
}
type Option struct {
	Key       string    `json:"key"`
	InFile    []string  `json:"inFile"`
	Effective []string  `json:"effective"`
	Sources   []*Source `json:"sources"`
}
type ShowOptions struct {
	AllowExec    bool
	CustomConfig bool
	NoEffective  bool
	SSH          settings.SSHSpec
	LookPath     func(string) (string, error)
	UserHomeDir  func() (string, error)
}

type AppliedBlock struct {
	Kind    string // "host" or "match"
	Header  string
	File    string
	Line    int
	Dynamic bool
	Reason  string
}

type Comparison struct {
	Block         *Block
	Mode, Reason  string
	Options       []*Option
	AppliedBlocks []AppliedBlock
	JumpChain     []string
	JumpHasCycle  bool
}

func systemTree() (*sc.ConfigTree, error) {
	dir := "/etc/ssh"
	if runtime.GOOS == "windows" {
		dir = filepath.Join(os.Getenv("ProgramData"), "ssh")
	}
	tree, err := sc.LoadFile(filepath.Join(dir, "ssh_config"), sc.WithSystemConfig(true), sc.WithSSHDir(dir))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return tree, err
}

// Copy each Include target separately so its Host/Match scope has the same lifetime.
// All Include paths handed to ssh point into the private snapshot.
func snapshot(dir string, d *sc.Document, allow bool) (string, error) {
	if d.HasBOM {
		return "", errors.New("bom")
	}
	f, err := os.CreateTemp(dir, "config-")
	if err != nil {
		return "", err
	}
	defer f.Close()
	var data strings.Builder
	for _, line := range d.AllDirectives() {
		if line.Invalid || line.Unknown || strings.ContainsRune(line.RawLine(), 0) {
			return "", errors.New("incomplete_config")
		}
		if line.CanonicalKey == "Match" && !allow {
			// Only reproduce simple, unquoted criteria whose token boundaries are unambiguous.
			if strings.ContainsAny(line.RawValue, "'\"\\#=") || strings.Contains(strings.ToLower(line.RawValue), "exec") {
				return "", errors.New("dynamic_match")
			}
		}
		if line.CanonicalKey != "Include" {
			data.WriteString(line.Format.RawText)
			data.WriteByte('\n')
			continue
		}
		if line.Include == nil {
			return "", errors.New("incomplete_config")
		}
		for _, entry := range line.Include.Entries {
			if strings.ContainsAny(entry.Pattern, "%$`") || (strings.HasPrefix(entry.Pattern, "~") && !strings.HasPrefix(entry.Pattern, "~/")) {
				return "", errors.New("dynamic_include")
			}
			for _, child := range entry.Documents {
				p, e := snapshot(dir, child, allow)
				if e != nil {
					return "", e
				}
				fmt.Fprintf(&data, "Include \"%s\"\n", filepath.ToSlash(p))
			}
		}
	}
	_, err = f.WriteString(data.String())
	if err == nil {
		err = f.Sync()
	}
	return f.Name(), err
}

type queryFunc func(context.Context, string, string) ([]byte, error)

// CompareOptions configures Catalog.CompareWithOptions, including the ssh binary
// specification and injectable lookup hooks.
type CompareOptions struct {
	AllowExec   bool
	Custom      bool
	SSH         settings.SSHSpec
	LookPath    func(string) (string, error)
	UserHomeDir func() (string, error)
}

func systemQueryWithOptions(spec settings.SSHSpec, resolveOpts settings.ResolveSSHOptions) queryFunc {
	return func(ctx context.Context, path, alias string) ([]byte, error) {
		sshPath, err := settings.ResolveSSH(spec, resolveOpts)
		if err != nil {
			return nil, err
		}
		cmd := exec.CommandContext(ctx, sshPath, "-G", "-F", path, "--", alias)
		cmd.WaitDelay = time.Second
		return cmd.Output()
	}
}

func systemQuery(ctx context.Context, path, alias string) ([]byte, error) {
	return systemQueryWithOptions(settings.DefaultSSHSpec(), settings.ResolveSSHOptions{})(ctx, path, alias)
}

func (c *Catalog) Show(ctx context.Context, alias string, opts ShowOptions) (Comparison, error) {
	if opts.NoEffective && opts.AllowExec {
		return Comparison{}, &Error{Code: "invalid_usage", Detail: "--no-effective and --allow-exec cannot be used together"}
	}
	if opts.NoEffective {
		return c.showNoEffective(alias)
	}
	query := systemQueryWithOptions(opts.SSH, settings.ResolveSSHOptions{
		LookPath:    opts.LookPath,
		UserHomeDir: opts.UserHomeDir,
	})
	if opts.CustomConfig {
		return c.compare(ctx, alias, opts.AllowExec, nil, nil, query)
	}
	sys, err := systemTree()
	return c.compare(ctx, alias, opts.AllowExec, sys, err, query)
}

func (c *Catalog) Compare(ctx context.Context, alias string, allow, custom bool) (Comparison, error) {
	return c.Show(ctx, alias, ShowOptions{AllowExec: allow, CustomConfig: custom})
}

func (c *Catalog) CompareWithOptions(ctx context.Context, alias string, opts CompareOptions) (Comparison, error) {
	return c.Show(ctx, alias, ShowOptions{
		AllowExec:    opts.AllowExec,
		CustomConfig: opts.Custom,
		SSH:          opts.SSH,
		LookPath:     opts.LookPath,
		UserHomeDir:  opts.UserHomeDir,
	})
}

func (c *Catalog) showNoEffective(alias string) (Comparison, error) {
	if strings.HasPrefix(alias, "-") {
		return Comparison{}, &Error{"invalid_usage", alias}
	}
	b, err := c.Find(alias)
	if err != nil {
		return Comparison{}, err
	}
	evalContext := Context()
	jc := c.ResolveJumpChain(alias, evalContext)
	result := Comparison{
		Block:         b,
		Mode:          "static",
		Reason:        "no_effective",
		Options:       []*Option{},
		AppliedBlocks: []AppliedBlock{},
		JumpChain:     jc.Nodes,
		JumpHasCycle:  jc.HasCycle,
	}

	fieldsByFold := map[string]*Option{}
	for _, n := range b.Section.Nodes {
		d, ok := n.(*sc.Directive)
		if !ok || d.Invalid || d.Spec.Kind == sc.ValueControl {
			continue
		}
		key := d.RawKeyword
		if !d.Unknown && d.CanonicalKey != "" {
			key = d.CanonicalKey
		}
		fold := strings.ToLower(key)
		o := fieldsByFold[fold]
		if o == nil {
			o = &Option{
				Key:       key,
				InFile:    []string{},
				Effective: []string{},
				Sources:   []*Source{},
			}
			fieldsByFold[fold] = o
			result.Options = append(result.Options, o)
		}
		o.InFile = append(o.InFile, d.RawValue)
	}
	sort.Slice(result.Options, func(i, j int) bool { return result.Options[i].Key < result.Options[j].Key })

	static := c.Tree.Resolve(alias, evalContext)
	for _, sec := range static.AppliedSections {
		if sec.Section == b.Section {
			continue
		}
		kind := "host"
		if sec.Kind == sc.SectionMatch {
			kind = "match"
		}
		result.AppliedBlocks = append(result.AppliedBlocks, AppliedBlock{
			Kind:    kind,
			Header:  sec.Header,
			File:    sec.File,
			Line:    sec.Line,
			Dynamic: sec.Dynamic,
			Reason:  sec.Reason,
		})
	}
	return result, nil
}
func (c *Catalog) compare(ctx context.Context, alias string, allow bool, sys *sc.ConfigTree, sysErr error, query queryFunc) (Comparison, error) {
	b, err := c.Find(alias)
	if err != nil {
		return Comparison{}, err
	}
	if strings.HasPrefix(alias, "-") {
		return Comparison{}, &Error{"invalid_usage", alias}
	}
	result := Comparison{Block: b, Mode: "static"}
	fields := map[string]*Option{}
	field := func(key string) *Option {
		if fields[key] == nil {
			fields[key] = &Option{Key: key, InFile: []string{}, Effective: []string{}, Sources: []*Source{}}
		}
		return fields[key]
	}
	for _, key := range []string{"HostName", "User", "Port"} {
		field(key)
	}
	for _, n := range b.Section.Nodes {
		if d, ok := n.(*sc.Directive); ok && d.Spec.Kind != sc.ValueControl {
			v := field(d.CanonicalKey)
			v.InFile = append(v.InFile, d.RawValue)
		}
	}
	evalContext := Context()
	jc := c.resolveJumpChainWithOptions(alias, evalContext, "", false, sys)
	result.JumpChain = jc.Nodes
	result.JumpHasCycle = jc.HasCycle
	static := c.Tree.Resolve(alias, evalContext)
	sources := map[string]map[int]string{}
	for _, d := range c.Tree.Files {
		headers := map[int]string{}
		for _, s := range d.Sections {
			if s.Header != nil {
				headers[s.Header.Pos().Line] = strings.TrimSpace(s.Header.Format.RawText)
			}
		}
		sources[d.Path] = headers
	}
	add := func(v sc.OptionValue) {
		o := field(v.CanonicalKey)
		o.Effective = append(o.Effective, v.Expanded)
		o.Sources = append(o.Sources, &Source{v.Source.File, v.Source.Line, sources[v.Source.File][v.SectionLine], v.SectionLine})
	}
	for _, v := range static.Options {
		add(v)
	}
	for _, values := range static.MultiOptions {
		for _, v := range values {
			add(v)
		}
	}
	for key, value := range map[string]string{"HostName": alias, "User": evalContext.LocalUser, "Port": "22"} {
		o := field(key)
		if len(o.Effective) == 0 {
			o.Effective = []string{value}
			o.Sources = []*Source{nil}
		}
	}
	trees := []*sc.ConfigTree{c.Tree, sys}
	switch {
	case sysErr != nil:
		result.Reason = "incomplete_config"
	default:
		values, reason := querySnapshot(ctx, alias, allow, trees, query)
		result.Reason = reason
		if reason == "" {
			result.Mode = "openssh"
			seedPJ := ""
			if pjVals := values["proxyjump"]; len(pjVals) > 0 {
				seedPJ = pjVals[0]
			}
			effJC := c.resolveJumpChainWithOptions(alias, evalContext, seedPJ, true, sys)
			result.JumpChain = effJC.Nodes
			result.JumpHasCycle = effJC.HasCycle
			for key, o := range fields {
				actual := values[strings.ToLower(key)]
				if !slices.Equal(actual, o.Effective) || static.Incomplete {
					o.Sources = make([]*Source, len(actual))
				}
				o.Effective = append([]string{}, actual...)
			}
			if sys != nil {
				for key := range systemKeys(sys) {
					if fields[key] != nil {
						continue
					}
					if v, ok := values[strings.ToLower(key)]; ok {
						o := field(key)
						o.Effective = v
						o.Sources = make([]*Source, len(v))
					}
				}
			}
		}
	}
	for _, o := range fields {
		result.Options = append(result.Options, o)
	}
	sort.Slice(result.Options, func(i, j int) bool { return result.Options[i].Key < result.Options[j].Key })
	return result, nil
}

var showRegistry = sc.NewRegistry()

func systemKeys(tree *sc.ConfigTree) map[string]bool {
	keys := map[string]bool{}
	for _, d := range tree.Files {
		for _, v := range d.AllDirectives() {
			if v.Spec.Kind != sc.ValueControl {
				keys[v.CanonicalKey] = true
			}
		}
	}
	return keys
}

func querySnapshot(ctx context.Context, alias string, allow bool, trees []*sc.ConfigTree, query queryFunc) (map[string][]string, string) {
	for _, tree := range trees {
		if tree == nil {
			continue
		}
		if tree.HasMatchExec && !allow {
			return nil, "match_exec"
		}
		for _, d := range tree.Diagnostics {
			if d.Severity == sc.SeverityError {
				return nil, "incomplete_config"
			}
		}
	}
	dir, err := os.MkdirTemp("", "sshc-show-")
	if err != nil {
		return nil, "snapshot_failed"
	}
	defer os.RemoveAll(dir)
	if err := safewrite.PrivateDir(dir); err != nil {
		return nil, "snapshot_failed"
	}
	if strings.ContainsAny(filepath.ToSlash(dir), "\"\r\n%$*?[]\\") {
		return nil, "snapshot_failed"
	}
	var wrapper strings.Builder
	for _, tree := range trees {
		if tree == nil || tree.Root == nil {
			continue
		}
		p, e := snapshot(dir, tree.Root, allow)
		if e != nil {
			return nil, e.Error()
		}
		fmt.Fprintf(&wrapper, "Host *\nInclude \"%s\"\n", filepath.ToSlash(p))
	}
	path := filepath.Join(dir, "config")
	if err := os.WriteFile(path, []byte(wrapper.String()), 0600); err != nil {
		return nil, "snapshot_failed"
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	data, err := query(ctx, path, alias)
	if err != nil {
		if ctx.Err() != nil {
			return nil, "timeout"
		}
		if errors.Is(err, exec.ErrNotFound) {
			return nil, "ssh_not_found"
		}
		return nil, "ssh_unavailable"
	}
	values := map[string][]string{}
	for _, line := range strings.Split(string(data), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), " ")
		if ok {
			values[strings.ToLower(k)] = append(values[strings.ToLower(k)], v)
		}
	}
	if len(values["hostname"]) == 0 {
		return nil, "ssh_unavailable"
	}
	return values, ""
}
