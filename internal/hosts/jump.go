package hosts

import (
	"net/netip"
	"strings"

	sc "github.com/bestony/sshc/internal/sshconfig"
)

// MaxRecommendedJumpHops is the maximum jump depth before `sshc doctor` emits
// a `jump_depth_exceeded` warning.
const MaxRecommendedJumpHops = 5

// JumpHop represents one parsed hop from a ProxyJump comma-separated value.
type JumpHop struct {
	Raw          string // Trimmed hop text as written (e.g. "bastion", "ops@edge:2222")
	User         string // Explicit user@ prefix, if any
	Host         string // Extracted alias, hostname, or IP literal without brackets
	Port         int    // Explicit :port (1-65535 or named TCP service); 0 when omitted or invalid
	HasExplicitP bool   // True when an explicit :port suffix was present
	BadPort      bool   // True when an explicit :port suffix was not a valid TCP port or service name
	DirectAddr   bool   // True when exempt from jump_host_missing (user@, :port, ssh://, IP literal, or dotted FQDN)
	HasToken     bool   // True when the hop still contains an unexpanded % token or ${ENV} reference
	SourceFile   string // Expanded absolute path of the ProxyJump directive
	SourceLine   int    // 1-based line number of the ProxyJump directive
}

// JumpChain describes the statically resolved OpenSSH ProxyJump chain for a concrete host alias.
type JumpChain struct {
	Alias        string    // Target host alias
	Nodes        []string  // Full chain from target to outermost entry hop (e.g. ["web-1","bastion","edge"]); empty [] when no jump
	Hops         []JumpHop // Ordered jump hops from target outward (excluding target itself)
	EntryHop     *JumpHop  // Outermost entry hop first reached by localhost (last hop in Hops when acyclic; nil if none or cyclic)
	ImmediateHop *JumpHop  // Target's own outermost ProxyJump hop (used by check as fallback on cycles)
	HasCycle     bool      // True when chain expansion stopped upon closing a cycle
	CyclePath    []string  // Display labels forming the cycle (e.g. ["A","B","A"])
	CycleKeys    []string  // Canonical host keys forming the cycle (e.g. ["A","B","A"])
	CycleFile    string    // Absolute path of the ProxyJump directive that closed the cycle
	CycleLine    int       // 1-based line of the ProxyJump directive that closed the cycle
	Depth        int       // Effective jump hop count (len(Hops) when acyclic)
	SourceFile   string    // Absolute path of the target's effective ProxyJump directive
	SourceLine   int       // 1-based line of the target's effective ProxyJump directive
}

// ParseProxyJumpValue parses an OpenSSH ProxyJump directive value into its
// comma-separated hops without invoking external processes.
func ParseProxyJumpValue(raw, sourceFile string, sourceLine int) []JumpHop {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.EqualFold(trimmed, "none") {
		return nil
	}
	parts := strings.Split(trimmed, ",")
	out := make([]JumpHop, 0, len(parts))
	for _, part := range parts {
		tok := strings.TrimSpace(part)
		if tok == "" {
			continue
		}
		out = append(out, parseJumpHopToken(tok, sourceFile, sourceLine))
	}
	return out
}

func parseJumpHopToken(tok, sourceFile string, sourceLine int) JumpHop {
	hop := JumpHop{
		Raw:        tok,
		HasToken:   containsUnexpandedJumpToken(tok),
		SourceFile: sourceFile,
		SourceLine: sourceLine,
	}

	s := tok
	hasScheme := false
	if len(s) >= 6 && strings.EqualFold(s[:6], "ssh://") {
		hasScheme = true
		s = strings.TrimSuffix(s[6:], "/")
	}

	hasUser := false
	if at := strings.LastIndexByte(s, '@'); at >= 0 {
		hasUser = true
		hop.User = s[:at]
		s = s[at+1:]
	}

	isIP := false
	switch {
	case strings.HasPrefix(s, "["):
		if closeIdx := strings.IndexByte(s, ']'); closeIdx > 1 {
			hop.Host = s[1:closeIdx]
			rest := s[closeIdx+1:]
			if strings.HasPrefix(rest, ":") {
				hop.HasExplicitP = true
				hop.Port, hop.BadPort = parseJumpPort(rest[1:])
			}
		} else {
			hop.Host = s
		}
	case isIPLiteral(s):
		hop.Host = s
		isIP = true
	case strings.Count(s, ":") == 1:
		hostPart, portPart, _ := strings.Cut(s, ":")
		hop.Host = hostPart
		hop.HasExplicitP = true
		hop.Port, hop.BadPort = parseJumpPort(portPart)
	default:
		hop.Host = s
	}

	if !isIP && hop.Host != "" {
		isIP = isIPLiteral(hop.Host)
	}
	isFQDN := strings.Contains(hop.Host, ".")
	hop.DirectAddr = hasScheme || hasUser || hop.HasExplicitP || isIP || isFQDN
	return hop
}

func parseJumpPort(raw string) (int, bool) {
	if raw == "" || strings.HasPrefix(raw, "+") || strings.HasPrefix(raw, "-") {
		return 0, true
	}
	n, err := ResolvePort(raw)
	if err != nil {
		return 0, true
	}
	return n, false
}

func isIPLiteral(s string) bool {
	if s == "" {
		return false
	}
	_, err := netip.ParseAddr(s)
	return err == nil
}

func containsUnexpandedJumpToken(raw string) bool {
	for i := 0; i < len(raw); i++ {
		if raw[i] == '%' && i+1 < len(raw) {
			if raw[i+1] == '%' {
				i++
				continue
			}
			return true
		}
		if raw[i] == '$' && i+1 < len(raw) && raw[i+1] == '{' {
			if strings.IndexByte(raw[i+2:], '}') >= 0 {
				return true
			}
		}
	}
	return false
}

// effectiveProxyJump returns the effective non-none ProxyJump directive from a
// statically resolved config, honoring OpenSSH's ProxyCommand/ProxyJump precedence.
func effectiveProxyJump(res *sc.ResolvedConfig) (sc.OptionValue, bool) {
	if res == nil {
		return sc.OptionValue{}, false
	}
	if res.ProxyOption == "ProxyCommand" {
		return sc.OptionValue{}, false
	}
	pj, ok := res.Get("ProxyJump")
	if !ok || pj.IsNone || strings.TrimSpace(pj.Expanded) == "" {
		return sc.OptionValue{}, false
	}
	return pj, true
}

// resolveJumpHopContext builds the EvalContext for a jump hop invocation.
// OpenSSH does not inherit the destination host's User into jump hops; only an
// explicit user@ prefix on the hop sets EvalContext.User.
func resolveJumpHopContext(base sc.EvalContext, user string) sc.EvalContext {
	ctx := base
	ctx.User = user
	return ctx
}

// ResolveJumpChain statically resolves a concrete host alias's OpenSSH ProxyJump
// chain without invoking `ssh -G` or executing `Match exec`.
//
// In OpenSSH, `ProxyJump gw,mid` on `web-1` connects `local -> outer -> gw -> mid -> web-1`
// (expanding config ProxyJump recursively only for the leftmost entry hop `gw`).
// Nodes is ordered from target outward (`["web-1", "mid", "gw", "outer"]`) so
// EntryHop (last hop in Hops when acyclic) is the outermost hop first dialed by localhost.
func (c *Catalog) ResolveJumpChain(alias string, evalCtx sc.EvalContext) JumpChain {
	return c.resolveJumpChainWithOptions(alias, evalCtx, "", false, nil)
}

func (c *Catalog) resolveJumpChainWithOptions(
	alias string,
	evalCtx sc.EvalContext,
	seedProxyJump string,
	hasSeed bool,
	sysTree *sc.ConfigTree,
) JumpChain {
	chain := JumpChain{
		Alias: alias,
		Nodes: []string{},
		Hops:  []JumpHop{},
	}
	if c == nil || c.Tree == nil || alias == "" {
		return chain
	}

	trees := []*sc.ConfigTree{c.Tree}
	if sysTree != nil {
		trees = append(trees, sysTree)
	}

	type cacheKey struct {
		treeIdx int
		host    string
		user    string
	}
	resolved := make(map[cacheKey]*sc.ResolvedConfig)
	resolveEffectivePJ := func(host, user string) (sc.OptionValue, bool) {
		ctx := resolveJumpHopContext(evalCtx, user)
		for idx, tr := range trees {
			if tr == nil || tr.Root == nil {
				continue
			}
			k := cacheKey{treeIdx: idx, host: host, user: user}
			r, ok := resolved[k]
			if !ok {
				r = tr.Resolve(host, ctx)
				resolved[k] = r
			}
			if r.ProxyOption == "ProxyCommand" {
				return sc.OptionValue{}, false
			}
			if pj, hasPJ := r.Get("ProxyJump"); hasPJ {
				if pj.IsNone || strings.TrimSpace(pj.Expanded) == "" {
					return sc.OptionValue{}, false
				}
				return pj, true
			}
		}
		return sc.OptionValue{}, false
	}

	var (
		firstHops []JumpHop
		firstFile string
		firstLine int
	)
	if hasSeed {
		if strings.TrimSpace(seedProxyJump) == "" || strings.EqualFold(strings.TrimSpace(seedProxyJump), "none") {
			return chain
		}
		if staticPJ, ok := resolveEffectivePJ(alias, evalCtx.User); ok {
			firstFile = absCleanPath(staticPJ.Source.File)
			firstLine = staticPJ.Source.Line
		}
		firstHops = ParseProxyJumpValue(seedProxyJump, firstFile, firstLine)
	} else {
		firstPJ, ok := resolveEffectivePJ(alias, evalCtx.User)
		if !ok {
			return chain
		}
		firstFile = absCleanPath(firstPJ.Source.File)
		firstLine = firstPJ.Source.Line
		firstHops = ParseProxyJumpValue(firstPJ.Expanded, firstFile, firstLine)
	}
	if len(firstHops) == 0 {
		return chain
	}

	chain.SourceFile = firstFile
	chain.SourceLine = firstLine
	imm := firstHops[0]
	chain.ImmediateHop = &imm

	type hopVisitKey struct {
		host string
		port int
	}
	chain.Nodes = []string{alias}
	nodeKeys := []string{alias}
	visitedRecursive := map[string]int{alias: 0}
	visitedHop := map[hopVisitKey]int{{host: alias, port: 0}: 0}

	curHops := firstHops
	curFile := firstFile
	curLine := firstLine

	for {
		for i := len(curHops) - 1; i >= 0; i-- {
			hop := curHops[i]
			key := hop.Host
			if key == "" {
				key = hop.Raw
			}
			hKey := hopVisitKey{host: key, port: hop.Port}

			cycleIdx := -1
			if idx, seen := visitedRecursive[key]; seen {
				cycleIdx = idx
			} else if idx, seen := visitedHop[hKey]; seen {
				cycleIdx = idx
			}
			if cycleIdx >= 0 {
				chain.Nodes = append(chain.Nodes, hop.Raw)
				chain.HasCycle = true
				chain.CyclePath = append([]string(nil), chain.Nodes[cycleIdx:]...)
				chain.CycleKeys = append(append([]string(nil), nodeKeys[cycleIdx:]...), key)
				chain.CycleFile = curFile
				chain.CycleLine = curLine
				return chain
			}

			pos := len(chain.Nodes)
			visitedHop[hKey] = pos
			if i == 0 {
				// Only the leftmost hop expands its own config ProxyJump recursively.
				visitedRecursive[key] = pos
			}
			chain.Nodes = append(chain.Nodes, hop.Raw)
			nodeKeys = append(nodeKeys, key)
			chain.Hops = append(chain.Hops, hop)
		}

		outer := curHops[0]
		if outer.Host == "" || outer.HasToken {
			break
		}
		nextPJ, hasNext := resolveEffectivePJ(outer.Host, outer.User)
		if !hasNext {
			break
		}
		nextFile := absCleanPath(nextPJ.Source.File)
		nextHops := ParseProxyJumpValue(nextPJ.Expanded, nextFile, nextPJ.Source.Line)
		if len(nextHops) == 0 {
			break
		}
		curHops = nextHops
		curFile = nextFile
		curLine = nextPJ.Source.Line
	}

	chain.Depth = len(chain.Hops)
	if len(chain.Hops) > 0 {
		entry := chain.Hops[len(chain.Hops)-1]
		chain.EntryHop = &entry
	}
	return chain
}
