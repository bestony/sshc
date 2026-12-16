package askpass

import (
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/bestony/sshc/internal/hosts"
	sc "github.com/bestony/sshc/internal/sshconfig"
)

// MatchStatus classifies the outcome of resolving a password prompt against an SSH config tree.
type MatchStatus uint8

const (
	// MatchNone indicates no auth=password host in the config tree matches user@host.
	MatchNone MatchStatus = iota
	// MatchUnique indicates exactly one concrete alias and effective port with valid auth=password matches.
	MatchUnique
	// MatchAmbiguous indicates user@host maps to multiple aliases or multiple effective ports
	// (with at least one auth=password entry), so auto-fill must be refused with a warning.
	MatchAmbiguous
)

// MatchResult describes the static SSH configuration match for a parsed "<user>@<host>" password prompt.
type MatchResult struct {
	Status  MatchStatus
	Alias   string
	User    string
	Host    string
	Port    int
	Account string
	Aliases []string
	Ports   []int
}

// ResolveCandidate statically resolves all concrete hosts in tree against (promptUser, promptHost)
// without invoking `ssh -G` or executing any `Match exec` blocks.
func ResolveCandidate(tree *sc.ConfigTree, evalCtx sc.EvalContext, promptUser, promptHost string) MatchResult {
	if tree == nil || tree.Root == nil || promptUser == "" || promptHost == "" {
		return MatchResult{Status: MatchNone}
	}
	wantHost := NormalizeHost(promptHost)
	cat := hosts.Index(tree)
	if len(cat.Entries) == 0 {
		return MatchResult{Status: MatchNone}
	}

	type resolvedEntry struct {
		alias        string
		user         string
		rawHost      string
		port         int
		authPassword bool
		duplicateDef bool
	}

	var matched []resolvedEntry
	hasAuthPassword := false

	for _, entry := range cat.Entries {
		res := tree.Resolve(entry.Alias, evalCtx)
		effHostRaw := res.EffectiveHost
		if effHostRaw == "" {
			effHostRaw = entry.Alias
		}
		if NormalizeHost(effHostRaw) != wantHost {
			continue
		}

		effUser := evalCtx.LocalUser
		if opt, ok := res.Get("User"); ok && strings.TrimSpace(opt.Expanded) != "" {
			effUser = strings.TrimSpace(opt.Expanded)
		}
		if effUser == "" || effUser != promptUser {
			continue
		}

		effPort := 22
		if opt, ok := res.Get("Port"); ok && strings.TrimSpace(opt.Expanded) != "" {
			if p, err := strconv.Atoi(strings.TrimSpace(opt.Expanded)); err == nil && p >= 1 && p <= 65535 {
				effPort = p
			}
		}

		isAuthPass := entry.Block != nil &&
			!entry.Block.InvalidMeta &&
			entry.Block.Auth != nil &&
			*entry.Block.Auth == "password"
		if isAuthPass {
			hasAuthPassword = true
		}

		matched = append(matched, resolvedEntry{
			alias:        entry.Alias,
			user:         effUser,
			rawHost:      effHostRaw,
			port:         effPort,
			authPassword: isAuthPass,
			duplicateDef: cat.AliasCount(entry.Alias) > 1,
		})
	}

	if !hasAuthPassword || len(matched) == 0 {
		return MatchResult{Status: MatchNone}
	}

	var aliases []string
	var ports []int
	hasDuplicateAliasDef := false
	for _, m := range matched {
		if !slices.Contains(aliases, m.alias) {
			aliases = append(aliases, m.alias)
		}
		if !slices.Contains(ports, m.port) {
			ports = append(ports, m.port)
		}
		if m.duplicateDef {
			hasDuplicateAliasDef = true
		}
	}
	sort.Ints(ports)

	if len(aliases) > 1 || len(ports) > 1 || hasDuplicateAliasDef {
		return MatchResult{
			Status:  MatchAmbiguous,
			User:    promptUser,
			Host:    promptHost,
			Aliases: aliases,
			Ports:   ports,
		}
	}

	only := matched[0]
	return MatchResult{
		Status:  MatchUnique,
		Alias:   only.alias,
		User:    only.user,
		Host:    only.rawHost,
		Port:    only.port,
		Account: FormatAccount(only.user, only.rawHost, only.port),
		Aliases: aliases,
		Ports:   ports,
	}
}
