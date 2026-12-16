package hosts

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"unicode"

	"github.com/bestony/sshc/internal/netprobe"
	sc "github.com/bestony/sshc/internal/sshconfig"
)

// ResolvePort parses a configured OpenSSH Port value as a decimal port (1-65535)
// or a recognized TCP service name (e.g. "https" -> 443).
func ResolvePort(raw string) (int, error) {
	if raw == "" {
		return 0, fmt.Errorf("invalid port %q", raw)
	}
	if n, err := strconv.Atoi(raw); err == nil {
		if n < 1 || n > 65535 {
			return 0, fmt.Errorf("invalid port %q", raw)
		}
		return n, nil
	}
	n, err := net.LookupPort("tcp", raw)
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("invalid port %q", raw)
	}
	return n, nil
}

// Filter selects concrete host entries by optional keyword, tag intersection, and optional group.
type Filter struct {
	Keyword string
	Tags    []string
	Group   string
}

// CheckWarning captures a non-fatal advisory discovered while selecting check targets.
type CheckWarning struct {
	Code   string
	Alias  string
	Detail string
}

// CheckSelection holds resolved TCP check targets in display order plus any warnings.
type CheckSelection struct {
	Targets  []netprobe.Target
	Warnings []CheckWarning
}

// FilterEntries returns concrete entries matching all requested tags (case-insensitive AND)
// and optional group (case-insensitive), preserving configuration order and excluding pure pattern blocks.
func (c *Catalog) FilterEntries(f Filter) []Entry {
	out := make([]Entry, 0, len(c.Entries))
	for _, entry := range c.Entries {
		if f.Group != "" && !strings.EqualFold(entry.Block.Group, f.Group) {
			continue
		}
		if len(f.Tags) > 0 && !hasAllTags(entry.Block.Tags, f.Tags) {
			continue
		}
		out = append(out, entry)
	}
	return out
}

func hasAllTags(have, want []string) bool {
	for _, wantTag := range want {
		matched := false
		for _, haveTag := range have {
			if strings.EqualFold(haveTag, wantTag) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

// SelectCheckTargets resolves concrete hosts into netprobe.Targets using static evaluation only.
// It never invokes ssh -G or executes Match exec commands.
func (c *Catalog) SelectCheckTargets(aliases []string, filter Filter, portOverride int, ctx sc.EvalContext) (CheckSelection, error) {
	if len(aliases) > 0 && (len(filter.Tags) > 0 || filter.Group != "") {
		return CheckSelection{}, &Error{Code: "invalid_usage", Detail: "aliases cannot be combined with --tag or --group"}
	}
	if portOverride < 0 || portOverride > 65535 {
		return CheckSelection{}, &Error{Code: "invalid_value", Detail: "--port"}
	}

	var entries []Entry
	var warnings []CheckWarning
	if len(aliases) > 0 {
		entries = make([]Entry, 0, len(aliases))
		for _, alias := range aliases {
			if alias == "" || strings.HasPrefix(alias, "-") || strings.IndexFunc(alias, unicode.IsControl) >= 0 {
				return CheckSelection{}, &Error{Code: "invalid_usage", Detail: alias}
			}
			block, err := c.Find(alias)
			if err != nil {
				return CheckSelection{}, err
			}
			entries = append(entries, Entry{Alias: alias, Block: block})
		}
	} else {
		entries = c.FilterEntries(filter)
		if len(entries) == 0 {
			warnings = append(warnings, CheckWarning{Code: "no_matching_hosts"})
			return CheckSelection{Targets: []netprobe.Target{}, Warnings: warnings}, nil
		}
		warnedDup := map[string]bool{}
		for _, entry := range entries {
			if blocks := c.byAlias[entry.Alias]; len(blocks) > 1 && !warnedDup[entry.Alias] {
				warnedDup[entry.Alias] = true
				places := make([]string, 0, len(blocks))
				for _, b := range blocks {
					places = append(places, fmt.Sprintf("%s:%d", b.Doc.Path, b.Section.Header.Pos().Line))
				}
				warnings = append(warnings, CheckWarning{
					Code:   "duplicate_alias",
					Alias:  entry.Alias,
					Detail: strings.Join(places, ", "),
				})
			}
		}
	}

	targets := make([]netprobe.Target, 0, len(entries))
	for _, entry := range entries {
		resolved := c.Tree.Resolve(entry.Alias, ctx)
		chain := c.ResolveJumpChain(entry.Alias, ctx)

		var host string
		var port int
		hasProxyJump := false
		viaJump := false
		jumpHost := ""

		if len(chain.Hops) > 0 || chain.HasCycle {
			hasProxyJump = true
			viaJump = true
			probeHop := chain.EntryHop
			if chain.HasCycle {
				warnings = append(warnings, CheckWarning{
					Code:   "jump_cycle",
					Alias:  entry.Alias,
					Detail: strings.Join(chain.CyclePath, " → "),
				})
				probeHop = chain.ImmediateHop
			}
			if probeHop != nil {
				jumpHost = probeHop.Raw
				port = 22
				if probeHop.Host != "" && c.AliasCount(probeHop.Host) > 0 {
					hopRes := c.Tree.Resolve(probeHop.Host, ctx)
					host = hopRes.EffectiveHost
					if host == "" {
						host = probeHop.Host
					}
					if probeHop.HasExplicitP && !probeHop.BadPort {
						port = probeHop.Port
					} else if v, ok := hopRes.Get("Port"); ok {
						if n, err := ResolvePort(v.Expanded); err == nil {
							port = n
						}
					}
				} else {
					host = probeHop.Host
					if host == "" {
						host = probeHop.Raw
					}
					if probeHop.HasExplicitP && !probeHop.BadPort {
						port = probeHop.Port
					}
				}
				if portOverride > 0 {
					port = portOverride
				}
			}
		}

		if !viaJump {
			host = resolved.EffectiveHost
			if host == "" {
				host = entry.Alias
			}
			port = 22
			if portOverride > 0 {
				port = portOverride
			} else if v, ok := resolved.Get("Port"); ok {
				n, err := ResolvePort(v.Expanded)
				if err != nil {
					return CheckSelection{}, &Error{Code: "invalid_value", Detail: fmt.Sprintf("%s Port=%s", entry.Alias, v.Expanded)}
				}
				port = n
			}
		}

		matchAffected := len(resolved.SkippedDynamic) > 0 || len(resolved.MatchedMatches) > 0
		if matchAffected {
			var locs []string
			for _, sm := range resolved.SkippedDynamic {
				locs = append(locs, sm.Pos.String())
			}
			for _, pos := range resolved.MatchedMatches {
				locs = append(locs, pos.String())
			}
			warnings = append(warnings, CheckWarning{
				Code:   "match_affected",
				Alias:  entry.Alias,
				Detail: strings.Join(locs, ", "),
			})
		}

		targets = append(targets, netprobe.Target{
			Alias:           entry.Alias,
			Host:            host,
			Port:            port,
			KnockConfigured: entry.Block.HasKnock,
			HasProxyJump:    hasProxyJump,
			ViaJump:         viaJump,
			JumpHost:        jumpHost,
			MatchAffected:   matchAffected,
		})
	}

	return CheckSelection{Targets: targets, Warnings: warnings}, nil
}

// BlockHasKnock reports whether a concrete block declares a non-empty knock metadata key.
func (b *Block) BlockHasKnock() bool {
	return b != nil && b.HasKnock
}
