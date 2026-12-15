package sshconfig

import (
	"errors"
	"fmt"
	"io/fs"
	"strings"
)

// KnownHostsFileSpec describes one resolved known_hosts file path and its OpenSSH scope.
type KnownHostsFileSpec struct {
	RawPath string
	Path    string
	Scope   KnownHostsScope
}

// KnownHostsPlan captures the static known_hosts resolution plan derived from a ResolvedConfig
// without touching the filesystem, running external commands, or performing DNS queries.
type KnownHostsPlan struct {
	OriginalHost         string
	EffectiveHost        string
	Port                 string
	HostKeyAlias         string
	PrimaryTarget        string
	Files                []KnownHostsFileSpec
	HashKnownHosts       bool
	FingerprintHash      FingerprintAlg
	CheckHostIP          bool
	HasKnownHostsCommand bool
	KnownHostsCommand    string
	KnownHostsCommandPos SourcePos
	Incomplete           bool
	Diagnostics          []Diagnostic
}

// KnownHostsFileResult records the read-only load outcome for a single known_hosts file.
type KnownHostsFileResult struct {
	Spec        KnownHostsFileSpec
	Exists      bool
	Document    *KnownHostsDocument
	ErrorCode   ErrorCode
	Diagnostics []Diagnostic
}

// KnownHostsCollection aggregates all loaded known_hosts documents and diagnostics for a plan.
type KnownHostsCollection struct {
	Plan        KnownHostsPlan
	Files       []KnownHostsFileResult
	Incomplete  bool
	Diagnostics []Diagnostic
}

// PlanKnownHosts derives the applicable user/global known_hosts files, lookup target (respecting
// HostKeyAlias and Port), and relevant options from an evaluated ResolvedConfig.
// It is strictly pure and never executes KnownHostsCommand or invokes external tools.
func PlanKnownHosts(res *ResolvedConfig, opts ...LoadOption) KnownHostsPlan {
	cfg := newLoadConfig(opts)
	plan := KnownHostsPlan{
		Port:            "22",
		FingerprintHash: FingerprintSHA256,
	}

	if res != nil {
		plan.OriginalHost = res.OriginalHost
		plan.EffectiveHost = res.EffectiveHost
		if plan.EffectiveHost == "" {
			plan.EffectiveHost = res.OriginalHost
		}
		if res.Incomplete {
			plan.Incomplete = true
		}

		if v, ok := res.Get("Port"); ok && strings.TrimSpace(v.RawValue) != "" {
			plan.Port = strings.TrimSpace(v.RawValue)
		}
		if v, ok := res.Get("HostKeyAlias"); ok && !v.IsNone && strings.TrimSpace(v.RawValue) != "" {
			plan.HostKeyAlias = strings.TrimSpace(v.RawValue)
		}
		if v, ok := res.Get("HashKnownHosts"); ok && strings.EqualFold(strings.TrimSpace(v.RawValue), "yes") {
			plan.HashKnownHosts = true
		}
		if v, ok := res.Get("FingerprintHash"); ok && strings.EqualFold(strings.TrimSpace(v.RawValue), string(FingerprintMD5)) {
			plan.FingerprintHash = FingerprintMD5
		}
		if v, ok := res.Get("CheckHostIP"); ok && strings.EqualFold(strings.TrimSpace(v.RawValue), "yes") {
			plan.CheckHostIP = true
		}
		if v, ok := res.Get("KnownHostsCommand"); ok && !v.IsNone && strings.TrimSpace(v.RawValue) != "" {
			plan.HasKnownHostsCommand = true
			plan.KnownHostsCommand = v.RawValue
			plan.KnownHostsCommandPos = v.Source
			plan.Incomplete = true
			plan.Diagnostics = append(plan.Diagnostics, Diagnostic{
				Severity: SeverityWarning,
				Code:     ErrKnownHostsCommandSkipped,
				Pos:      v.Source,
				Message:  fmt.Sprintf("skipped KnownHostsCommand %q during static known_hosts resolution", v.RawValue),
			})
		}
	}

	// OpenSSH sshconnect.c: when HostKeyAlias is configured, use it directly (lowercased)
	// without wrapping in [alias]:port; otherwise format (EffectiveHost, Port).
	if plan.HostKeyAlias != "" {
		plan.PrimaryTarget = strings.ToLower(plan.HostKeyAlias)
	} else {
		plan.PrimaryTarget = FormatKnownHostTarget(plan.EffectiveHost, plan.Port)
	}

	// 1. UserKnownHostsFile (OpenSSH checks user files before global files).
	plan.Files = append(plan.Files, resolveUserKnownHostsFiles(res, cfg)...)
	// 2. GlobalKnownHostsFile.
	plan.Files = append(plan.Files, resolveGlobalKnownHostsFiles(res, cfg)...)

	return plan
}

func resolveUserKnownHostsFiles(res *ResolvedConfig, cfg loadConfig) []KnownHostsFileSpec {
	if res != nil {
		if v, ok := res.Get("UserKnownHostsFile"); ok {
			if v.IsNone {
				return nil
			}
			tokens := v.ExpandedTokens
			if len(tokens) == 0 {
				tokens = v.Tokens
			}
			out := make([]KnownHostsFileSpec, 0, len(tokens))
			for _, tok := range tokens {
				tok = strings.TrimSpace(tok)
				if tok == "" || strings.EqualFold(tok, "none") {
					continue
				}
				resolved := cleanForOS(cfg.targetOS, expandTilde(tok, cfg.homeDir, cfg.targetOS))
				out = append(out, KnownHostsFileSpec{
					RawPath: tok,
					Path:    resolved,
					Scope:   KnownHostsScopeUser,
				})
			}
			return out
		}
	}

	userSSHDir := cfg.sshDir
	if cfg.systemConfig && cfg.homeDir != "" {
		userSSHDir = joinForOS(cfg.targetOS, cfg.homeDir, ".ssh")
	}
	if userSSHDir == "" {
		return nil
	}
	return []KnownHostsFileSpec{
		{
			RawPath: "~/.ssh/known_hosts",
			Path:    joinForOS(cfg.targetOS, userSSHDir, "known_hosts"),
			Scope:   KnownHostsScopeUser,
		},
		{
			RawPath: "~/.ssh/known_hosts2",
			Path:    joinForOS(cfg.targetOS, userSSHDir, "known_hosts2"),
			Scope:   KnownHostsScopeUser,
		},
	}
}

func resolveGlobalKnownHostsFiles(res *ResolvedConfig, cfg loadConfig) []KnownHostsFileSpec {
	if res != nil {
		if v, ok := res.Get("GlobalKnownHostsFile"); ok {
			if v.IsNone {
				return nil
			}
			out := make([]KnownHostsFileSpec, 0, len(v.Tokens))
			for _, tok := range v.Tokens {
				tok = strings.TrimSpace(tok)
				if tok == "" || strings.EqualFold(tok, "none") {
					continue
				}
				resolved := cleanForOS(cfg.targetOS, tok)
				out = append(out, KnownHostsFileSpec{
					RawPath: tok,
					Path:    resolved,
					Scope:   KnownHostsScopeGlobal,
				})
			}
			return out
		}
	}

	sysDir := cfg.systemSSHDir
	if sysDir == "" {
		return nil
	}
	return []KnownHostsFileSpec{
		{
			RawPath: joinForOS(cfg.targetOS, sysDir, "ssh_known_hosts"),
			Path:    joinForOS(cfg.targetOS, sysDir, "ssh_known_hosts"),
			Scope:   KnownHostsScopeGlobal,
		},
		{
			RawPath: joinForOS(cfg.targetOS, sysDir, "ssh_known_hosts2"),
			Path:    joinForOS(cfg.targetOS, sysDir, "ssh_known_hosts2"),
			Scope:   KnownHostsScopeGlobal,
		},
	}
}

// LoadKnownHostsFile loads and parses a single known_hosts file read-only without creating files or directories.
func LoadKnownHostsFile(filePath string, opts ...LoadOption) (*KnownHostsDocument, error) {
	cfg := newLoadConfig(opts)
	resolved := cleanForOS(cfg.targetOS, expandTilde(filePath, cfg.homeDir, cfg.targetOS))

	data, err := cfg.fsys.ReadFile(resolved)
	if err != nil {
		code := classifyReadError(err)
		doc := &KnownHostsDocument{
			Path: resolved,
			Diagnostics: []Diagnostic{{
				Severity: SeverityError,
				Code:     code,
				Pos:      SourcePos{File: resolved},
				Message:  fmt.Sprintf("cannot read known_hosts file %q: %v", resolved, err),
			}},
		}
		return doc, err
	}

	doc := ParseKnownHostsBytes(resolved, data)
	doc.Canonical = canonicalKey(resolved, cfg.fsys, cfg.targetOS)
	return doc, nil
}

// LoadKnownHosts reads all files specified by plan in OpenSSH priority order.
// Missing files (such as ~/.ssh/known_hosts2) are silently tolerated with Exists=false;
// permission/ACL errors produce structured diagnostics without aborting other files.
func LoadKnownHosts(plan KnownHostsPlan, opts ...LoadOption) *KnownHostsCollection {
	cfg := newLoadConfig(opts)
	col := &KnownHostsCollection{
		Plan:        plan,
		Files:       make([]KnownHostsFileResult, 0, len(plan.Files)),
		Incomplete:  plan.Incomplete,
		Diagnostics: append([]Diagnostic(nil), plan.Diagnostics...),
	}

	for _, spec := range plan.Files {
		res := KnownHostsFileResult{Spec: spec}
		data, err := cfg.fsys.ReadFile(spec.Path)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				res.Exists = false
				col.Files = append(col.Files, res)
				continue
			}
			res.Exists = true
			code := classifyReadError(err)
			res.ErrorCode = code
			diag := Diagnostic{
				Severity: SeverityError,
				Code:     code,
				Pos:      SourcePos{File: spec.Path},
				Message:  fmt.Sprintf("cannot read known_hosts file %q: %v", spec.Path, err),
			}
			res.Diagnostics = append(res.Diagnostics, diag)
			col.Diagnostics = append(col.Diagnostics, diag)
			col.Files = append(col.Files, res)
			continue
		}

		doc := ParseKnownHostsBytes(spec.Path, data)
		doc.Canonical = canonicalKey(spec.Path, cfg.fsys, cfg.targetOS)
		res.Exists = true
		res.Document = doc
		res.Diagnostics = append(res.Diagnostics, doc.Diagnostics...)
		col.Diagnostics = append(col.Diagnostics, doc.Diagnostics...)
		col.Files = append(col.Files, res)
	}

	return col
}

// LoadKnownHostsForConfig plans and loads all known_hosts files applicable to res.
func LoadKnownHostsForConfig(res *ResolvedConfig, opts ...LoadOption) *KnownHostsCollection {
	return LoadKnownHosts(PlanKnownHosts(res, opts...), opts...)
}

// Match searches all loaded known_hosts documents in OpenSSH order (user files then global files)
// against the plan's PrimaryTarget and any optional caller-supplied Addresses.
func (c *KnownHostsCollection) Match(opts ...KnownHostsMatchOptions) []KnownHostsMatch {
	if c == nil {
		return nil
	}
	targets := buildLookupTargets(c.Plan.PrimaryTarget, c.Plan.Port, opts...)
	if len(targets) == 0 {
		return nil
	}

	var out []KnownHostsMatch
	for _, f := range c.Files {
		if f.Document == nil {
			continue
		}
		out = append(out, f.Document.MatchTargets(targets, f.Spec.Scope)...)
	}
	return out
}
