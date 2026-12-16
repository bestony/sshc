package sshconfig

import (
	"reflect"
	"testing"
)

func TestEvalPrecedenceAccumulationAliasesTagAndFinal(t *testing.T) {
	cfg := `# Global preamble applies first!
ServerAliveInterval 30

Host usdevbox
        User root
        HostName 170.106.116.76

Host gitea-lan
        User git
        HostName 127.0.0.1
        Port 2222
        ProxyJump homelab
        HostKeyAlias gitea-lan
        Tag internal-git
        ChallengeResponseAuthentication no
        PubkeyAcceptedKeyTypes +ssh-rsa
        SetEnv A=first B=1
        SetEnv A=second C=2
        UserKnownHostsFile ~/.ssh/kh1 ~/.ssh/kh2
        UserKnownHostsFile ~/.ssh/kh3
        IdentityFile ~/.ssh/id_primary_%r
        IdentityFile ~/.ssh/id_secondary
        CertificateFile ~/.ssh/cert1
        CertificateFile ~/.ssh/cert2
        LocalForward 8080 127.0.0.1:80
        LocalForward 5432 127.0.0.1:5432
        RemoteForward 9000 127.0.0.1:90
        RemoteForward 9001 127.0.0.1:91
        DynamicForward 1080
        DynamicForward 1081
        SendEnv LANG LC_* COLORTERM
        SendEnv -LC_*
        ProxyCommand none

Match tagged internal-git
        ForwardAgent yes
        KbdInteractiveAuthentication yes

Match final host 127.0.0.1
        ControlPath ~/.ssh/cm-%r@%h:%p-%C
        Compression yes

Host *
        ServerAliveInterval 60
        User fallback
        Port 22
        Compression no
`
	doc := ParseBytes("~/.ssh/config", []byte(cfg))
	ctx := EvalContext{
		LocalUser: "dev",
		LocalHost: "laptop.local",
		HomeDir:   "/home/dev",
		LocalUID:  "1000",
	}

	// 1. Check usdevbox
	us := doc.Resolve("usdevbox", ctx)
	if v, ok := us.Get("User"); !ok || v.RawValue != "root" {
		t.Errorf("usdevbox User = %+v, want root", v)
	}
	if v, ok := us.Get("HostName"); !ok || v.RawValue != "170.106.116.76" {
		t.Errorf("usdevbox HostName = %+v, want 170.106.116.76", v)
	}
	if v, ok := us.Get("ServerAliveInterval"); !ok || v.RawValue != "30" || v.SectionLine != 0 {
		t.Errorf("usdevbox ServerAliveInterval should come from global preamble (line 0), got %+v", v)
	}
	if v, ok := us.Get("Port"); !ok || v.RawValue != "22" {
		t.Errorf("usdevbox Port should fall back to Host *, got %+v", v)
	}

	// 2. Check gitea-lan
	gt := doc.Resolve("gitea-lan", ctx)
	if gt.EffectiveHost != "127.0.0.1" {
		t.Errorf("EffectiveHost = %q, want 127.0.0.1", gt.EffectiveHost)
	}
	checks := map[string]string{
		"User":                         "git",
		"HostName":                     "127.0.0.1",
		"Port":                         "2222",
		"ProxyJump":                    "homelab",
		"HostKeyAlias":                 "gitea-lan",
		"ServerAliveInterval":          "30",  // global preamble beat Host *
		"ForwardAgent":                 "yes", // Match tagged internal-git
		"KbdInteractiveAuthentication": "no",  // ChallengeResponseAuthentication alias beat later KbdInteractiveAuthentication
		"PubkeyAcceptedAlgorithms":     "+ssh-rsa",
		"Compression":                  "no", // Host * ran in Pass 1 before Match final in Pass 2!
	}
	for k, want := range checks {
		v, ok := gt.Get(k)
		if !ok || v.RawValue != want {
			t.Errorf("gitea-lan %s = %+v (ok=%v), want %q", k, v, ok, want)
		}
	}

	// Verify deprecated alias provenance retains original keyword spelling & line.
	kbd, _ := gt.Get("KbdInteractiveAuthentication")
	if kbd.RawKeyword != "ChallengeResponseAuthentication" || kbd.Source.Line != 15 {
		t.Errorf("expected deprecated alias provenance, got %+v", kbd)
	}
	pub, _ := gt.Get("PubkeyAcceptedAlgorithms")
	if pub.RawKeyword != "PubkeyAcceptedKeyTypes" || pub.AlgorithmModifier != '+' {
		t.Errorf("expected algorithm modifier '+' and raw keyword, got %+v", pub)
	}

	// Verify none sentinel on ProxyCommand.
	pc, ok := gt.Get("ProxyCommand")
	if !ok || !pc.IsNone || pc.RawValue != "none" {
		t.Errorf("ProxyCommand none sentinel = %+v, ok=%v", pc, ok)
	}

	// Verify single-line multi-token first-wins (SetEnv and UserKnownHostsFile).
	setEnv, ok := gt.Get("SetEnv")
	if !ok || !reflect.DeepEqual(setEnv.Tokens, []string{"A=first", "B=1"}) {
		t.Errorf("SetEnv should be first-wins single line, got %+v", setEnv)
	}
	ukh, ok := gt.Get("UserKnownHostsFile")
	if !ok || !reflect.DeepEqual(ukh.Tokens, []string{"~/.ssh/kh1", "~/.ssh/kh2"}) {
		t.Errorf("UserKnownHostsFile should be first-wins single line, got %+v", ukh)
	}

	// Verify accumulative options & token expansion preserving RawValue.
	ids := gt.GetAll("IdentityFile")
	if len(ids) != 2 || ids[0].RawValue != "~/.ssh/id_primary_%r" || ids[0].Expanded != "~/.ssh/id_primary_git" || ids[1].RawValue != "~/.ssh/id_secondary" {
		t.Errorf("IdentityFile accumulation/expansion = %+v", ids)
	}
	if len(gt.GetAll("CertificateFile")) != 2 || len(gt.GetAll("LocalForward")) != 2 || len(gt.GetAll("RemoteForward")) != 2 || len(gt.GetAll("DynamicForward")) != 2 {
		t.Errorf("multi-value forward/cert counts mismatch: cert=%d lf=%d rf=%d df=%d",
			len(gt.GetAll("CertificateFile")), len(gt.GetAll("LocalForward")), len(gt.GetAll("RemoteForward")), len(gt.GetAll("DynamicForward")))
	}

	// Verify SendEnv accumulation + "-pattern" removal.
	sendEnvs := gt.GetAll("SendEnv")
	var gotSendEnv []string
	for _, se := range sendEnvs {
		gotSendEnv = append(gotSendEnv, se.RawValue)
	}
	if !reflect.DeepEqual(gotSendEnv, []string{"LANG", "COLORTERM"}) {
		t.Errorf("SendEnv after -LC_* removal = %v, want [LANG COLORTERM]", gotSendEnv)
	}

	// Verify Match final populated ControlPath (unset in Pass 1) and expanded %r@%h:%p-%C.
	cp, ok := gt.Get("ControlPath")
	if !ok {
		t.Fatalf("ControlPath from Match final missing")
	}
	if cp.RawValue != "~/.ssh/cm-%r@%h:%p-%C" {
		t.Errorf("ControlPath RawValue = %q", cp.RawValue)
	}
	wantHash := TokenContext{
		LocalHost:  "laptop.local",
		RemoteHost: "127.0.0.1",
		RemotePort: "2222",
		RemoteUser: "git",
		ProxyJump:  "homelab",
	}.ConnectionHash()
	if cp.Expanded != "~/.ssh/cm-git@127.0.0.1:2222-"+wantHash {
		t.Errorf("ControlPath Expanded = %q, want %q", cp.Expanded, "~/.ssh/cm-git@127.0.0.1:2222-"+wantHash)
	}
}

func TestEvalConditionalIncludeScopingNegationAndCaseSensitivity(t *testing.T) {
	fsys := &fakeFS{
		home:     "/home/u",
		targetOS: "linux",
		files: map[string][]byte{
			"/home/u/.ssh/config": []byte(`Include top_other.conf
ServerAliveCountMax 5

Host bar
  Include bar_only.conf

Host foo
  Include foo_cond.conf
  Port 2222

Host FOO
  User wrong_upper_case

Host !bar
  ForwardX11 yes

Host !foo *
  User wildcard_not_foo
`),
			"/home/u/.ssh/top_other.conf": []byte(`Host unrelated
  ServerAliveCountMax 99
`),
			"/home/u/.ssh/bar_only.conf": []byte(`Host foo
  User must_never_apply_from_bar_block
`),
			"/home/u/.ssh/foo_cond.conf": []byte(`IdentityFile ~/.ssh/from_cond_bare
Host unrelated_inside_cond
  Port 9999
  User wrong_inner
`),
		},
	}

	tree, err := LoadDefault(WithFileSystem(fsys), WithTargetOS("linux"))
	if err != nil {
		t.Fatalf("LoadDefault error: %v", err)
	}

	// Target: foo
	foo := tree.Resolve("foo", EvalContext{LocalUser: "dev"})
	// 1. Top-level Include's inner `Host unrelated` MUST NOT leak into parent's global preamble.
	if v, ok := foo.Get("ServerAliveCountMax"); !ok || v.RawValue != "5" {
		t.Errorf("foo ServerAliveCountMax = %+v (ok=%v), want 5 (parent active must not be leaked by top_other.conf)", v, ok)
	}
	// 2. Conditional Include inside non-matching `Host bar` MUST be skipped even though bar_only.conf contains `Host foo`.
	//    And `Host FOO` is case-sensitive mismatch; `Host !foo *` vetoes `foo`. So User must remain unset!
	if v, ok := foo.Get("User"); ok {
		t.Errorf("foo User should be unset (bar_only skipped, FOO case mismatch, !foo * vetoed), got %+v", v)
	}
	// 3. Conditional Include inside matching `Host foo` applies bare IdentityFile, ignores inner `Host unrelated_inside_cond`,
	//    and restores parent's active state so `Port 2222` in parent still applies!
	ids := foo.GetAll("IdentityFile")
	if len(ids) != 1 || ids[0].RawValue != "~/.ssh/from_cond_bare" {
		t.Errorf("foo IdentityFile from conditional include = %+v", ids)
	}
	if v, ok := foo.Get("Port"); !ok || v.RawValue != "2222" {
		t.Errorf("foo Port after conditional include = %+v (ok=%v), want 2222", v, ok)
	}
	// 4. Negated-only `Host !bar` NEVER matches `foo`.
	if v, ok := foo.Get("ForwardX11"); ok {
		t.Errorf("Host !bar (negated-only) must never match foo, got ForwardX11=%+v", v)
	}

	// Target: baz (matches `Host !foo *`, does NOT match `Host !bar`)
	baz := tree.Resolve("baz", EvalContext{LocalUser: "dev"})
	if v, ok := baz.Get("User"); !ok || v.RawValue != "wildcard_not_foo" {
		t.Errorf("baz User = %+v (ok=%v), want wildcard_not_foo", v, ok)
	}
	if v, ok := baz.Get("ForwardX11"); ok {
		t.Errorf("Host !bar must not match baz, got %+v", v)
	}
}

func TestEvalAppliedSectionsOrderIncludesAndDynamicMatchFiltering(t *testing.T) {
	fsys := &fakeFS{
		home:     "/home/u",
		targetOS: "linux",
		files: map[string][]byte{
			"/home/u/.ssh/config": []byte(`Include common.conf

Host db-*
  Include db_only.conf

Host web-*
  User deploy
  Include web_cond.conf

Host !web-1 web-*
  Port 2299

Host web-1
  HostName 10.0.1.11
  Port 2222

Match originalhost web-*
  ForwardAgent yes

Match originalhost db-*
  ForwardAgent no

Match host 10.0.1.*
  Compression yes

Match originalhost db-* exec "exit 1"
  Port 9001

Match localuser root exec "exit 1"
  Port 9002

Match exec "exit 1"
  Port 9003

Match canonical host *.internal
  User canon

Match localnetwork 10.0.0.0/8
  User lan

Match final host 10.0.1.*
  ServerAliveCountMax 4

Match final originalhost db-* exec "exit 1"
  Port 9004

Match final exec "exit 1"
  Port 9005

Host *
  ServerAliveInterval 30
`),
			"/home/u/.ssh/common.conf": []byte(`Host *.internal
  Port 2200
Host web-*
  ControlMaster auto
`),
			"/home/u/.ssh/db_only.conf": []byte(`Host *
  User from_inactive_include
Match all
  Compression no
`),
			"/home/u/.ssh/web_cond.conf": []byte(`Match all
  BatchMode yes
`),
		},
	}

	tree, err := LoadDefault(WithFileSystem(fsys), WithTargetOS("linux"))
	if err != nil {
		t.Fatalf("LoadDefault error: %v", err)
	}

	res := tree.Resolve("web-1", EvalContext{LocalUser: "dev"})
	if !res.HasMatchExec || !res.Incomplete || len(res.SkippedDynamic) == 0 {
		t.Fatalf("expected HasMatchExec/Incomplete/SkippedDynamic preserved, got %+v", res)
	}

	type wantSec struct {
		kind    SectionKind
		header  string
		file    string
		line    int
		dynamic bool
		reason  string
	}
	want := []wantSec{
		{SectionHost, "Host web-*", "/home/u/.ssh/common.conf", 3, false, ""},
		{SectionHost, "Host web-*", "/home/u/.ssh/config", 6, false, ""},
		{SectionMatch, "Match all", "/home/u/.ssh/web_cond.conf", 1, false, ""},
		{SectionHost, "Host web-1", "/home/u/.ssh/config", 13, false, ""},
		{SectionMatch, "Match originalhost web-*", "/home/u/.ssh/config", 17, false, ""},
		{SectionMatch, "Match host 10.0.1.*", "/home/u/.ssh/config", 23, false, ""},
		{SectionMatch, `Match exec "exit 1"`, "/home/u/.ssh/config", 32, true, "exec"},
		{SectionMatch, "Match canonical host *.internal", "/home/u/.ssh/config", 35, true, "canonical"},
		{SectionMatch, "Match localnetwork 10.0.0.0/8", "/home/u/.ssh/config", 38, true, "localnetwork"},
		{SectionHost, "Host *", "/home/u/.ssh/config", 50, false, ""},
		{SectionMatch, "Match final host 10.0.1.*", "/home/u/.ssh/config", 41, false, ""},
		{SectionMatch, `Match final exec "exit 1"`, "/home/u/.ssh/config", 47, true, "exec"},
	}

	if len(res.AppliedSections) != len(want) {
		t.Fatalf("AppliedSections len=%d, want %d:\ngot:  %+v\nwant: %+v", len(res.AppliedSections), len(want), res.AppliedSections, want)
	}
	for i, w := range want {
		g := res.AppliedSections[i]
		if g.Kind != w.kind || g.Header != w.header || g.File != w.file || g.Line != w.line || g.Dynamic != w.dynamic || g.Reason != w.reason || g.Section == nil {
			t.Errorf("AppliedSections[%d] = %+v, want %+v", i, g, w)
		}
	}
}
