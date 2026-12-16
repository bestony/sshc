package hosts

import (
	"fmt"
	"strings"

	sc "github.com/bestony/sshc/internal/sshconfig"
)

// AccountResolution holds the statically evaluated credential account key (user@hostname:port)
// for a unique concrete host alias, without invoking ssh -G or executing Match exec.
type AccountResolution struct {
	Alias         string
	User          string
	HostName      string
	Port          int
	Account       string
	Block         *Block
	MatchAffected bool
}

// FormatCredentialAccount formats a credential account identifier as user@hostname:port,
// enclosing bare IPv6 literals in square brackets (e.g. ops@[2001:db8::1]:22).
func FormatCredentialAccount(user, hostname string, port int) string {
	host := hostname
	if strings.Contains(host, ":") && !(strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]")) {
		host = "[" + host + "]"
	}
	return fmt.Sprintf("%s@%s:%d", user, host, port)
}

// ResolveAccount statically computes the effective user@hostname:port credential key for
// a concrete host alias. It never runs ssh -G or executes Match exec commands.
func (c *Catalog) ResolveAccount(alias string, ctx sc.EvalContext) (AccountResolution, error) {
	if c == nil {
		return AccountResolution{}, &Error{"host_not_found", alias}
	}
	b, err := c.Find(alias)
	if err != nil {
		return AccountResolution{}, err
	}
	return c.resolveEntryAccount(Entry{Alias: alias, Block: b}, ctx)
}

func (c *Catalog) resolveEntryAccount(entry Entry, ctx sc.EvalContext) (AccountResolution, error) {
	resolved := c.Tree.Resolve(entry.Alias, ctx)
	host := strings.TrimSpace(resolved.EffectiveHost)
	if host == "" {
		host = entry.Alias
	}
	user := strings.TrimSpace(ctx.LocalUser)
	if uv, ok := resolved.Get("User"); ok && strings.TrimSpace(uv.Expanded) != "" {
		user = strings.TrimSpace(uv.Expanded)
	}
	if user == "" {
		return AccountResolution{}, &Error{"invalid_value", "User"}
	}

	port := 22
	if pv, ok := resolved.Get("Port"); ok && strings.TrimSpace(pv.Expanded) != "" {
		p, err := ResolvePort(strings.TrimSpace(pv.Expanded))
		if err != nil {
			return AccountResolution{}, &Error{"invalid_value", "Port"}
		}
		port = p
	}

	matchAffected := resolved.MatchedSection || len(resolved.SkippedDynamic) > 0 || resolved.Incomplete
	return AccountResolution{
		Alias:         entry.Alias,
		User:          user,
		HostName:      host,
		Port:          port,
		Account:       FormatCredentialAccount(user, host, port),
		Block:         entry.Block,
		MatchAffected: matchAffected,
	}, nil
}

// AccountAliases maps each statically resolved user@hostname:port account to the ordered,
// deduplicated concrete host aliases in the catalog that resolve to it.
func (c *Catalog) AccountAliases(ctx sc.EvalContext) (map[string][]string, bool) {
	out := map[string][]string{}
	if c == nil {
		return out, false
	}
	seenPerAccount := map[string]map[string]bool{}
	anyMatch := false
	for _, entry := range c.Entries {
		res, err := c.resolveEntryAccount(entry, ctx)
		if err != nil {
			continue
		}
		if res.MatchAffected {
			anyMatch = true
		}
		if seenPerAccount[res.Account] == nil {
			seenPerAccount[res.Account] = map[string]bool{}
		}
		if seenPerAccount[res.Account][entry.Alias] {
			continue
		}
		seenPerAccount[res.Account][entry.Alias] = true
		out[res.Account] = append(out[res.Account], entry.Alias)
	}
	return out, anyMatch
}
