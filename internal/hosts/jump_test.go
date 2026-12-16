package hosts

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	sc "github.com/bestony/sshc/internal/sshconfig"
)

func TestParseProxyJumpValueFormatsAndDirectAddressDetection(t *testing.T) {
	t.Parallel()

	if got := ParseProxyJumpValue("none", "/cfg", 1); len(got) != 0 {
		t.Fatalf("none: got %+v, want empty", got)
	}
	if got := ParseProxyJumpValue("  NONE  ", "/cfg", 1); len(got) != 0 {
		t.Fatalf("NONE: got %+v, want empty", got)
	}

	cases := []struct {
		raw          string
		wantUser     string
		wantHost     string
		wantPort     int
		wantExplicit bool
		wantBadPort  bool
		wantDirect   bool
		wantToken    bool
	}{
		{"bastion", "", "bastion", 0, false, false, false, false},
		{"edge-1", "", "edge-1", 0, false, false, false, false},
		{"ops@bastion", "ops", "bastion", 0, false, false, true, false},
		{"ops@bastion:2222", "ops", "bastion", 2222, true, false, true, false},
		{"bastion:2200", "", "bastion", 2200, true, false, true, false},
		{"jump.example.com", "", "jump.example.com", 0, false, false, true, false},
		{"10.0.0.1", "", "10.0.0.1", 0, false, false, true, false},
		{"10.0.0.1:2222", "", "10.0.0.1", 2222, true, false, true, false},
		{"2001:db8::1", "", "2001:db8::1", 0, false, false, true, false},
		{"[2001:db8::1]", "", "2001:db8::1", 0, false, false, true, false},
		{"[2001:db8::1]:2224", "", "2001:db8::1", 2224, true, false, true, false},
		{"ops@[2001:db8::1]:2224", "ops", "2001:db8::1", 2224, true, false, true, false},
		{"ssh://ops@edge.example.com:2201", "ops", "edge.example.com", 2201, true, false, true, false},
		{"SSH://bastion", "", "bastion", 0, false, false, true, false},
		{"user@corp@jump:22", "user@corp", "jump", 22, true, false, true, false},
		{"bastion:99999", "", "bastion", 0, true, true, true, false},
		{"%r@%h", "%r", "%h", 0, false, false, true, true},
		{"${JUMP_HOST}", "", "${JUMP_HOST}", 0, false, false, false, true},
	}

	for _, tc := range cases {
		hops := ParseProxyJumpValue(tc.raw, "/cfg", 7)
		if len(hops) != 1 {
			t.Fatalf("raw=%q: len=%d, want 1", tc.raw, len(hops))
		}
		got := hops[0]
		if got.Raw != tc.raw || got.User != tc.wantUser || got.Host != tc.wantHost ||
			got.Port != tc.wantPort || got.HasExplicitP != tc.wantExplicit ||
			got.BadPort != tc.wantBadPort || got.DirectAddr != tc.wantDirect ||
			got.HasToken != tc.wantToken || got.SourceFile != "/cfg" || got.SourceLine != 7 {
			t.Errorf("raw=%q:\ngot  %+v\nwant user=%q host=%q port=%d explicit=%v badPort=%v direct=%v token=%v",
				tc.raw, got, tc.wantUser, tc.wantHost, tc.wantPort, tc.wantExplicit, tc.wantBadPort, tc.wantDirect, tc.wantToken)
		}
	}

	multi := ParseProxyJumpValue("edge, ops@mid:2222 , [::1]:2200", "/cfg", 12)
	if len(multi) != 3 {
		t.Fatalf("multi len=%d, want 3", len(multi))
	}
	if multi[0].Host != "edge" || multi[1].Host != "mid" || multi[1].Port != 2222 || multi[2].Host != "::1" || multi[2].Port != 2200 {
		t.Fatalf("unexpected multi hops: %+v", multi)
	}
}

func TestResolveJumpChainNestedCommaCycleAndPrecedence(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config")
	body := strings.Join([]string{
		"Host web-1",
		"    HostName 10.10.0.5",
		"    ProxyJump bastion",
		"",
		"Host bastion",
		"    HostName 10.0.0.2",
		"    ProxyJump edge",
		"",
		"Host edge",
		"    HostName 203.0.113.10",
		"    Port 2222",
		"",
		"Host app-1",
		"    HostName 10.20.0.8",
		"    ProxyJump gw,mid",
		"",
		"Host gw",
		"    ProxyJump outer",
		"",
		"Host mid",
		"    ProxyJump ignored-hop",
		"",
		"Host outer",
		"    HostName 203.0.113.20",
		"",
		"Host user-hop",
		"    ProxyJump ops@bastion:2299",
		"",
		"Host none-jump",
		"    ProxyJump none",
		"",
		"Host pc-wins",
		"    ProxyCommand ssh -W %h:%p other",
		"    ProxyJump bastion",
		"",
		"Host pc-none-wins",
		"    ProxyCommand none",
		"    ProxyJump bastion",
		"",
		"Host loop-a",
		"    ProxyJump loop-b",
		"",
		"Host loop-b",
		"    ProxyJump loop-a",
		"",
		"Host into-loop",
		"    ProxyJump loop-a",
		"",
		"Host self-loop",
		"    ProxyJump self-loop",
		"",
		"Host comma-loop",
		"    ProxyJump cl-1,cl-2",
		"",
		"Host cl-1",
		"    ProxyJump comma-loop",
		"",
		"Host cl-2",
		"    HostName 10.0.0.9",
		"",
	}, "\n")
	if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	tree, err := sc.LoadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	cat := Index(tree)
	ctx := Context()

	// 1. Nested chain: web-1 -> bastion -> edge
	c1 := cat.ResolveJumpChain("web-1", ctx)
	if c1.HasCycle || c1.Depth != 2 || !slices.Equal(c1.Nodes, []string{"web-1", "bastion", "edge"}) {
		t.Fatalf("web-1 chain = %+v", c1)
	}
	if c1.EntryHop == nil || c1.EntryHop.Host != "edge" || c1.ImmediateHop == nil || c1.ImmediateHop.Host != "bastion" {
		t.Fatalf("web-1 entry/immediate = %+v / %+v", c1.EntryHop, c1.ImmediateHop)
	}

	// 2. Comma + recursive leftmost hop: app-1 -> mid -> gw -> outer (mid's ProxyJump ignored)
	c2 := cat.ResolveJumpChain("app-1", ctx)
	if c2.HasCycle || c2.Depth != 3 || !slices.Equal(c2.Nodes, []string{"app-1", "mid", "gw", "outer"}) {
		t.Fatalf("app-1 chain = %+v", c2)
	}
	if c2.EntryHop == nil || c2.EntryHop.Host != "outer" || c2.ImmediateHop == nil || c2.ImmediateHop.Host != "gw" {
		t.Fatalf("app-1 entry/immediate = %+v / %+v", c2.EntryHop, c2.ImmediateHop)
	}

	// 3. user@alias:port continues through defined alias bastion -> edge
	c3 := cat.ResolveJumpChain("user-hop", ctx)
	if c3.HasCycle || c3.Depth != 2 || !slices.Equal(c3.Nodes, []string{"user-hop", "ops@bastion:2299", "edge"}) {
		t.Fatalf("user-hop chain = %+v", c3)
	}
	if c3.EntryHop == nil || c3.EntryHop.Host != "edge" {
		t.Fatalf("user-hop entry = %+v", c3.EntryHop)
	}

	// 4. ProxyJump none / earlier ProxyCommand / earlier ProxyCommand none -> empty chain
	for _, name := range []string{"none-jump", "pc-wins", "pc-none-wins", "edge"} {
		c := cat.ResolveJumpChain(name, ctx)
		if len(c.Nodes) != 0 || len(c.Hops) != 0 || c.EntryHop != nil || c.HasCycle {
			t.Fatalf("%s expected empty chain, got %+v", name, c)
		}
	}

	// 5. Two-hop cycle: loop-a -> loop-b -> loop-a
	cLoop := cat.ResolveJumpChain("loop-a", ctx)
	if !cLoop.HasCycle || !slices.Equal(cLoop.Nodes, []string{"loop-a", "loop-b", "loop-a"}) ||
		!slices.Equal(cLoop.CyclePath, []string{"loop-a", "loop-b", "loop-a"}) ||
		cLoop.EntryHop != nil || cLoop.ImmediateHop == nil || cLoop.ImmediateHop.Host != "loop-b" {
		t.Fatalf("loop-a chain = %+v", cLoop)
	}

	// 6. Entering cycle from non-cycle host: into-loop -> loop-a -> loop-b -> loop-a
	cInto := cat.ResolveJumpChain("into-loop", ctx)
	if !cInto.HasCycle || !slices.Equal(cInto.Nodes, []string{"into-loop", "loop-a", "loop-b", "loop-a"}) ||
		!slices.Equal(cInto.CyclePath, []string{"loop-a", "loop-b", "loop-a"}) {
		t.Fatalf("into-loop chain = %+v", cInto)
	}

	// 7. Self loop
	cSelf := cat.ResolveJumpChain("self-loop", ctx)
	if !cSelf.HasCycle || !slices.Equal(cSelf.CyclePath, []string{"self-loop", "self-loop"}) {
		t.Fatalf("self-loop chain = %+v", cSelf)
	}

	// 8. Comma cycle: comma-loop -> cl-2 -> cl-1 -> comma-loop
	cComma := cat.ResolveJumpChain("comma-loop", ctx)
	if !cComma.HasCycle || !slices.Equal(cComma.Nodes, []string{"comma-loop", "cl-2", "cl-1", "comma-loop"}) ||
		!slices.Equal(cComma.CyclePath, []string{"comma-loop", "cl-2", "cl-1", "comma-loop"}) {
		t.Fatalf("comma-loop chain = %+v", cComma)
	}
}

func TestResolveJumpChainReviewEdgeCases(t *testing.T) {
	t.Parallel()

	// Named TCP service port (:https -> 443).
	named := ParseProxyJumpValue("edge.example:https", "/cfg", 1)
	if len(named) != 1 || named[0].Host != "edge.example" || named[0].Port != 443 || !named[0].HasExplicitP || named[0].BadPort || !named[0].DirectAddr {
		t.Fatalf("named port :https = %+v", named)
	}

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config")
	body := strings.Join([]string{
		"Host app-wild",
		"    ProxyJump edge-prod.example",
		"",
		"Host edge-*.example",
		"    HostName 127.0.0.1",
		"    Port 2222",
		"    ProxyJump outer-gw",
		"",
		"Host outer-gw",
		"    HostName 203.0.113.50",
		"",
		"Host app-user",
		"    ProxyJump deploy@edge-login",
		"",
		"Match originalhost edge-login user deploy",
		"    ProxyJump deploy-gw",
		"    Port 2229",
		"",
		"Host edge-login",
		"    HostName 198.51.100.20",
		"    Port 22",
		"",
		"Host deploy-gw",
		"    HostName 203.0.113.60",
		"",
		"Host two-ports",
		"    ProxyJump edge-login:2200,edge-login:2222",
		"",
	}, "\n")
	if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	tree, err := sc.LoadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	cat := Index(tree)
	ctx := Context()
	ctx.LocalUser = "alice"

	// 1. Wildcard-matched jump host expands its own ProxyJump.
	cw := cat.ResolveJumpChain("app-wild", ctx)
	if cw.HasCycle || cw.Depth != 2 || !slices.Equal(cw.Nodes, []string{"app-wild", "edge-prod.example", "outer-gw"}) ||
		cw.EntryHop == nil || cw.EntryHop.Host != "outer-gw" {
		t.Fatalf("app-wild chain = %+v", cw)
	}

	// 2. Explicit user@ on hop feeds Match user during route resolution.
	cu := cat.ResolveJumpChain("app-user", ctx)
	if cu.HasCycle || cu.Depth != 2 || !slices.Equal(cu.Nodes, []string{"app-user", "deploy@edge-login", "deploy-gw"}) ||
		cu.EntryHop == nil || cu.EntryHop.Host != "deploy-gw" {
		t.Fatalf("app-user chain = %+v", cu)
	}

	// 3. Same host with distinct ports in comma list is NOT a cycle.
	cp := cat.ResolveJumpChain("two-ports", ctx)
	if cp.HasCycle || cp.Depth != 2 || !slices.Equal(cp.Nodes, []string{"two-ports", "edge-login:2222", "edge-login:2200"}) ||
		cp.EntryHop == nil || cp.EntryHop.Host != "edge-login" || cp.EntryHop.Port != 2200 {
		t.Fatalf("two-ports chain = %+v", cp)
	}
}
