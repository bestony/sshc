package connect

import (
	"github.com/bestony/sshc/internal/hosts"
	sc "github.com/bestony/sshc/internal/sshconfig"
	"slices"
	"strings"
)

// Expand flattens the selected rules. Keep command-valued options intact:
// the SSH client owns their quoting and its run-time token expansion.
func Expand(tree *sc.ConfigTree, alias string) (Launch, bool) {
	r := tree.Resolve(alias, hosts.Context())
	l := Launch{Path: "ssh"}
	if p, ok := r.Get("Port"); ok {
		l.Args = append(l.Args, "-p", p.Expanded)
	}
	for _, i := range r.GetAll("IdentityFile") {
		l.Args = append(l.Args, "-i", i.RawValue)
	}
	if v, ok := r.Get("ProxyJump"); ok && r.ProxyOption == "ProxyJump" {
		l.Args = append(l.Args, "-J", v.RawValue)
	}
	options := map[string][]sc.OptionValue{}
	for k, v := range r.Options {
		options[k] = []sc.OptionValue{v}
	}
	for k, v := range r.MultiOptions {
		options[k] = v
	}
	keys := make([]string, 0, len(options))
	aliasDependent := false
	for k, values := range options {
		keys = append(keys, k)
		for _, v := range values {
			if strings.Contains(v.RawValue, "%n") || strings.Contains(v.RawValue, "%k") {
				aliasDependent = true
			}
		}
	}
	slices.Sort(keys)
	for _, k := range keys {
		switch k {
		case "Port", "IdentityFile", "ProxyJump", "HostName", "User":
			continue
		}
		if k == "ProxyCommand" && r.ProxyOption != "ProxyCommand" {
			continue
		}
		spec, _ := sc.LookupDirective(k)
		for _, v := range options[k] {
			val := v.RawValue
			if spec.Kind != sc.ValueRestOfLine {
				args := append([]string(nil), v.Tokens...)
				for i, s := range args {
					args[i] = configWord(s)
				}
				val = strings.Join(args, " ")
			}
			l.Args = append(l.Args, "-o", k+"="+val)
		}
	}
	dest := r.EffectiveHost
	if aliasDependent && dest != alias {
		l.Args = append(l.Args, "-o", "HostName="+configWord(dest))
		dest = alias
	}
	if u, ok := r.Get("User"); ok {
		dest = u.Expanded + "@" + dest
	}
	if strings.HasPrefix(dest, "-") {
		l.Args = append(l.Args, "--")
	}
	l.Args = append(l.Args, dest)
	return l, r.MatchedSection || len(r.SkippedDynamic) > 0
}
func configWord(s string) string {
	if s != "" && !strings.ContainsAny(s, " \t\\\"'") {
		return s
	}
	return "\"" + strings.NewReplacer("\\", "\\\\", "\"", "\\\"").Replace(s) + "\""
}
