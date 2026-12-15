package sshconfig

import (
	"crypto/sha1"
	"encoding/hex"
	"strings"
)

// TokenContext holds the contextual values used to expand OpenSSH %-tokens and ${ENV} variables.
type TokenContext struct {
	OriginalHost   string // %n
	RemoteHost     string // %h
	RemotePort     string // %p (defaults to "22")
	RemoteUser     string // %r
	LocalUser      string // %u
	LocalHost      string // %l (FQDN)
	LocalHostShort string // %L (short hostname before first '.')
	HomeDir        string // %d
	LocalUID       string // %i
	HostKeyAlias   string // %k (defaults to OriginalHost)
	ProxyJump      string // %j (empty if unset or "none")
	Env            func(string) (string, bool)
}

// ConnectionHash computes OpenSSH's %C token: SHA-1 hex digest of %l%h%p%r%j.
func (c TokenContext) ConnectionHash() string {
	h := c.RemoteHost
	if h == "" {
		h = c.OriginalHost
	}
	p := c.RemotePort
	if p == "" {
		p = "22"
	}
	r := c.RemoteUser
	if r == "" {
		r = c.LocalUser
	}
	j := c.ProxyJump
	if strings.EqualFold(j, "none") {
		j = ""
	}
	sum := sha1.Sum([]byte(c.LocalHost + h + p + r + j))
	return hex.EncodeToString(sum[:])
}

// ExpandTokens expands ${ENV} (when supported by spec and ctx.Env != nil) and %-tokens
// strictly according to OpenSSH's per-directive allowlist in spec.TokenMask.
func ExpandTokens(spec DirectiveSpec, raw string, ctx TokenContext) string {
	val := raw
	if spec.SupportsEnvExpand && ctx.Env != nil && allowEnvOnValue(spec, val) {
		val = expandEnvVars(val, ctx.Env)
	}
	if spec.TokenMask == TokenNone || !strings.ContainsRune(val, '%') {
		return val
	}

	remoteHost := ctx.RemoteHost
	if remoteHost == "" {
		remoteHost = ctx.OriginalHost
	}
	remotePort := ctx.RemotePort
	if remotePort == "" {
		remotePort = "22"
	}
	remoteUser := ctx.RemoteUser
	if remoteUser == "" {
		remoteUser = ctx.LocalUser
	}
	hostKeyAlias := ctx.HostKeyAlias
	if hostKeyAlias == "" || strings.EqualFold(hostKeyAlias, "none") {
		hostKeyAlias = ctx.OriginalHost
	}
	proxyJump := ctx.ProxyJump
	if strings.EqualFold(proxyJump, "none") {
		proxyJump = ""
	}
	localShort := ctx.LocalHostShort
	if localShort == "" && ctx.LocalHost != "" {
		localShort, _, _ = strings.Cut(ctx.LocalHost, ".")
	}

	var b strings.Builder
	b.Grow(len(val))
	for i := 0; i < len(val); i++ {
		if val[i] != '%' || i+1 >= len(val) {
			b.WriteByte(val[i])
			continue
		}
		tok := val[i+1]
		rep, ok := lookupToken(spec.TokenMask, tok, ctx, remoteHost, remotePort, remoteUser, hostKeyAlias, proxyJump, localShort)
		if !ok {
			// Leave disallowed or runtime-only tokens verbatim.
			b.WriteByte('%')
			b.WriteByte(tok)
			i++
			continue
		}
		b.WriteString(rep)
		i++
	}
	return b.String()
}

func allowEnvOnValue(spec DirectiveSpec, val string) bool {
	// Per ssh_config(5): LocalForward and RemoteForward support ${ENV} only for Unix domain socket paths.
	if spec.CanonicalName == "LocalForward" || spec.CanonicalName == "RemoteForward" {
		return strings.ContainsAny(val, `/\`)
	}
	return true
}

func expandEnvVars(s string, lookup func(string) (string, bool)) string {
	if !strings.Contains(s, "${") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if i+1 < len(s) && s[i] == '$' && s[i+1] == '{' {
			end := strings.IndexByte(s[i+2:], '}')
			if end != -1 {
				name := s[i+2 : i+2+end]
				if val, ok := lookup(name); ok {
					b.WriteString(val)
				} else {
					b.WriteString(s[i : i+2+end+1])
				}
				i += 2 + end + 1
				continue
			}
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

func lookupToken(mask TokenMask, tok byte, ctx TokenContext, remoteHost, remotePort, remoteUser, hostKeyAlias, proxyJump, localShort string) (string, bool) {
	switch tok {
	case '%':
		if mask&TokenPercent != 0 {
			return "%", true
		}
	case 'C':
		if mask&TokenC != 0 {
			return ctx.ConnectionHash(), true
		}
	case 'd':
		if mask&Tokend != 0 {
			return ctx.HomeDir, true
		}
	case 'h':
		if mask&Tokenh != 0 {
			return remoteHost, true
		}
	case 'i':
		if mask&Tokeni != 0 {
			return ctx.LocalUID, true
		}
	case 'j':
		if mask&Tokenj != 0 {
			return proxyJump, true
		}
	case 'k':
		if mask&Tokenk != 0 {
			return hostKeyAlias, true
		}
	case 'L':
		if mask&TokenL != 0 {
			return localShort, true
		}
	case 'l':
		if mask&Tokenl != 0 {
			return ctx.LocalHost, true
		}
	case 'n':
		if mask&Tokenn != 0 {
			return ctx.OriginalHost, true
		}
	case 'p':
		if mask&Tokenp != 0 {
			return remotePort, true
		}
	case 'r':
		if mask&Tokenr != 0 {
			return remoteUser, true
		}
	case 'u':
		if mask&Tokenu != 0 {
			return ctx.LocalUser, true
		}
	}
	return "", false
}
