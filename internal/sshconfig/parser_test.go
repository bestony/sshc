package sshconfig

import "testing"

func TestParseStandardHostBlocksAndFormats(t *testing.T) {
	input := `# sample ssh config
Host usdevbox
        user root
        HOSTNAME 170.106.116.76 # dev server

Host gitea-lan
        User = git
        HostName 127.0.0.1#localtag
        Port=2222
        ProxyJump homelab
        HostKeyAlias gitea-lan
        IdentityFile "~/.ssh/gitea key"
        ProxyCommand ssh -W %h:%p homelab # keep hash and "quotes"
`
	doc := ParseBytes("~/.ssh/config", []byte(input))

	// No errors expected; only one compat warning for inline '#' comment on HostName.
	for _, d := range doc.Diagnostics {
		if d.Severity == SeverityError {
			t.Fatalf("unexpected error diagnostic: %v", d)
		}
	}

	if len(doc.Sections) != 3 {
		t.Fatalf("len(Sections) = %d, want 3 (global comment + usdevbox + gitea-lan)", len(doc.Sections))
	}
	if doc.Sections[0].Kind != SectionGlobal {
		t.Fatalf("section 0 kind = %v, want global", doc.Sections[0].Kind)
	}
	if _, ok := doc.Sections[0].Nodes[0].(*CommentLine); !ok {
		t.Fatalf("section 0 node 0 expected CommentLine, got %T", doc.Sections[0].Nodes[0])
	}

	us := doc.Sections[1]
	if us.Kind != SectionHost || len(us.Patterns) != 1 || us.Patterns[0].Pattern != "usdevbox" {
		t.Fatalf("unexpected usdevbox section: %+v", us)
	}
	dir0 := us.Nodes[0].(*Directive)
	if dir0.CanonicalKey != "User" || dir0.RawKeyword != "user" || dir0.Args[0].Value != "root" {
		t.Errorf("unexpected User directive: %+v", dir0)
	}
	dir1 := us.Nodes[1].(*Directive)
	if dir1.CanonicalKey != "HostName" || dir1.Args[0].Value != "170.106.116.76" || dir1.InlineComment != "# dev server" {
		t.Errorf("unexpected HostName directive: %+v", dir1)
	}

	gitea := doc.Sections[2]
	if gitea.Kind != SectionHost || len(gitea.Patterns) != 1 || gitea.Patterns[0].Pattern != "gitea-lan" {
		t.Fatalf("unexpected gitea-lan section: %+v", gitea)
	}
	got := map[string]*Directive{}
	for _, n := range gitea.Nodes {
		if d, ok := n.(*Directive); ok {
			got[d.CanonicalKey] = d
		}
	}
	wantVals := map[string]string{
		"User":         "git",
		"HostName":     "127.0.0.1#localtag",
		"Port":         "2222",
		"ProxyJump":    "homelab",
		"HostKeyAlias": "gitea-lan",
		"IdentityFile": "~/.ssh/gitea key",
		"ProxyCommand": `ssh -W %h:%p homelab # keep hash and "quotes"`,
	}
	for k, w := range wantVals {
		d, ok := got[k]
		if !ok {
			t.Fatalf("missing directive %s in gitea-lan", k)
		}
		if d.Args[0].Value != w {
			t.Errorf("%s value = %q, want %q", k, d.Args[0].Value, w)
		}
	}
	if got["ProxyCommand"].InlineComment != "" {
		t.Errorf("ProxyCommand must not strip inline comment, got %q", got["ProxyCommand"].InlineComment)
	}
}

func TestParseUnknownIgnoreUnknownAndSyntaxErrors(t *testing.T) {
	input := `BeforeIgnoreOpt 1
IgnoreUnknown UseKeychain,Custom*
Host broken
  UseKeychain yes
  customfoo bar
  StillUnknown 42
  IdentityFile "~/.ssh/unclosed
  User == alice
  Port
  Port 2222 extra
  HostName 10.0.0.5
`
	doc := ParseBytes("/tmp/test_config", []byte(input))

	// Collect diagnostics by line -> code.
	type diagKey struct {
		line int
		code ErrorCode
	}
	seen := map[diagKey]Diagnostic{}
	for _, d := range doc.Diagnostics {
		if d.Pos.File != "/tmp/test_config" {
			t.Errorf("diagnostic file = %q, want /tmp/test_config", d.Pos.File)
		}
		seen[diagKey{line: d.Pos.Line, code: d.Code}] = d
	}

	wantDiags := []diagKey{
		{line: 1, code: ErrUnknownKeyword},         // BeforeIgnoreOpt appears before IgnoreUnknown
		{line: 6, code: ErrUnknownKeyword},         // StillUnknown not matched by IgnoreUnknown
		{line: 7, code: ErrUnterminatedQuote},      // IdentityFile unclosed quote
		{line: 8, code: ErrInvalidEqualsSeparator}, // User == alice
		{line: 9, code: ErrMissingArgument},        // Port without value
		{line: 10, code: ErrExtraArguments},        // Port 2222 extra
	}
	for _, w := range wantDiags {
		if _, ok := seen[w]; !ok {
			t.Errorf("missing expected diagnostic line=%d code=%s; got %+v", w.line, w.code, doc.Diagnostics)
		}
	}

	// Ensure ignored unknown keywords do NOT emit unknown_keyword warnings.
	for _, line := range []int{4, 5} {
		if d, ok := seen[diagKey{line: line, code: ErrUnknownKeyword}]; ok {
			t.Errorf("unexpected unknown_keyword diagnostic on ignored line %d: %v", line, d)
		}
	}

	// Verify structural preservation of unknown directives and continued parsing of valid HostName on line 11.
	if len(doc.Sections) != 2 {
		t.Fatalf("len(Sections) = %d, want 2", len(doc.Sections))
	}
	broken := doc.Sections[1]
	var foundUseKeychain, foundCustomFoo, foundStillUnknown, foundHostName *Directive
	for _, n := range broken.Nodes {
		d, ok := n.(*Directive)
		if !ok {
			continue
		}
		switch d.RawKeyword {
		case "UseKeychain":
			foundUseKeychain = d
		case "customfoo":
			foundCustomFoo = d
		case "StillUnknown":
			foundStillUnknown = d
		case "HostName":
			foundHostName = d
		}
	}
	if foundUseKeychain == nil || !foundUseKeychain.Unknown || !foundUseKeychain.IgnoredUnknown {
		t.Errorf("expected UseKeychain Unknown=true IgnoredUnknown=true, got %+v", foundUseKeychain)
	}
	if foundCustomFoo == nil || !foundCustomFoo.Unknown || !foundCustomFoo.IgnoredUnknown {
		t.Errorf("expected customfoo Unknown=true IgnoredUnknown=true, got %+v", foundCustomFoo)
	}
	if foundStillUnknown == nil || !foundStillUnknown.Unknown || foundStillUnknown.IgnoredUnknown {
		t.Errorf("expected StillUnknown Unknown=true IgnoredUnknown=false, got %+v", foundStillUnknown)
	}
	if foundHostName == nil || foundHostName.Invalid || foundHostName.Args[0].Value != "10.0.0.5" {
		t.Errorf("subsequent valid HostName line should still parse cleanly, got %+v", foundHostName)
	}
}

func TestParseSectionsGlobalHostAndMatchCriteria(t *testing.T) {
	input := `ServerAliveInterval 60
Host web-* !web-canary web[0-9] foo,bar
  User deploy
Match host=*.prod,!bastion.prod user=ops !localuser root
  Port 2200
Match originalhost = gitea-lan tagged web
  ForwardAgent yes
Match final all
  Compression yes
Match canonical exec "test -f /tmp/flag" localnetwork 10.0.0.0/8
  BatchMode yes
`
	doc := ParseBytes("config", []byte(input))

	for _, d := range doc.Diagnostics {
		if d.Severity == SeverityError {
			t.Fatalf("unexpected error diagnostic: %v", d)
		}
	}

	if len(doc.Sections) != 6 {
		t.Fatalf("len(Sections) = %d, want 6", len(doc.Sections))
	}

	// 0: implicit global preamble
	if doc.Sections[0].Kind != SectionGlobal {
		t.Fatalf("section 0 kind = %v, want global", doc.Sections[0].Kind)
	}
	if d := doc.Sections[0].Nodes[0].(*Directive); d.CanonicalKey != "ServerAliveInterval" {
		t.Errorf("global directive = %q, want ServerAliveInterval", d.CanonicalKey)
	}

	// 1: Host multi-pattern with literal brackets and literal comma
	hostSec := doc.Sections[1]
	if hostSec.Kind != SectionHost || len(hostSec.Patterns) != 4 {
		t.Fatalf("unexpected Host section: %+v", hostSec)
	}
	if hostSec.Patterns[0].Pattern != "web-*" || !hostSec.Patterns[0].HasWildcard || hostSec.Patterns[0].Negated {
		t.Errorf("pattern 0 = %+v", hostSec.Patterns[0])
	}
	if hostSec.Patterns[1].Pattern != "web-canary" || !hostSec.Patterns[1].Negated {
		t.Errorf("pattern 1 = %+v", hostSec.Patterns[1])
	}
	if hostSec.Patterns[2].Pattern != "web[0-9]" || hostSec.Patterns[2].HasWildcard {
		t.Errorf("pattern 2 should treat brackets literally: %+v", hostSec.Patterns[2])
	}
	if hostSec.Patterns[3].Pattern != "foo,bar" {
		t.Errorf("pattern 3 should preserve comma literally: %+v", hostSec.Patterns[3])
	}

	// 2: Match host=*.prod,!bastion.prod user=ops !localuser root
	m1 := doc.Sections[2]
	if m1.Kind != SectionMatch || len(m1.Criteria) != 3 {
		t.Fatalf("unexpected Match 1: %+v", m1)
	}
	if m1.Criteria[0].Keyword != "host" || len(m1.Criteria[0].Patterns) != 2 || !m1.Criteria[0].Patterns[1].Negated {
		t.Errorf("Match 1 crit 0 = %+v", m1.Criteria[0])
	}
	if m1.Criteria[1].Keyword != "user" || m1.Criteria[1].RawArg != "ops" || m1.Criteria[1].Separator != "=" {
		t.Errorf("Match 1 crit 1 = %+v", m1.Criteria[1])
	}
	if m1.Criteria[2].Keyword != "localuser" || !m1.Criteria[2].Negated || m1.Criteria[2].RawArg != "root" {
		t.Errorf("Match 1 crit 2 = %+v", m1.Criteria[2])
	}

	// 3: Match originalhost = gitea-lan tagged web
	m2 := doc.Sections[3]
	if len(m2.Criteria) != 2 || m2.Criteria[0].Keyword != "originalhost" || m2.Criteria[0].RawArg != "gitea-lan" || m2.Criteria[1].Keyword != "tagged" || m2.Criteria[1].RawArg != "web" {
		t.Errorf("unexpected Match 2 criteria: %+v", m2.Criteria)
	}

	// 4: Match final all
	m3 := doc.Sections[4]
	if len(m3.Criteria) != 2 || m3.Criteria[0].Keyword != "final" || m3.Criteria[1].Keyword != "all" {
		t.Errorf("unexpected Match 3 criteria: %+v", m3.Criteria)
	}

	// 5: Match canonical exec "..." localnetwork 10.0.0.0/8
	m4 := doc.Sections[5]
	if len(m4.Criteria) != 3 || m4.Criteria[0].Keyword != "canonical" || m4.Criteria[1].Keyword != "exec" || m4.Criteria[1].RawArg != "test -f /tmp/flag" || m4.Criteria[2].Keyword != "localnetwork" || m4.Criteria[2].RawArg != "10.0.0.0/8" {
		t.Errorf("unexpected Match 4 criteria: %+v", m4.Criteria)
	}
	if !doc.HasMatchExec || len(doc.MatchExecLocations) != 1 || doc.MatchExecLocations[0].Line != 10 {
		t.Errorf("expected HasMatchExec at line 10, got %v %+v", doc.HasMatchExec, doc.MatchExecLocations)
	}
}

func TestParseInvalidMatchAndOpenSSH81CompatDiagnostics(t *testing.T) {
	input := `Match host foo all
Match !all
Match host
Match unknowncrit value
Host modern
  Port 2222 # inline comment breaks OpenSSH 8.1
  Tag prod
Match tagged prod
  User ops
Match localnetwork 192.168.0.0/16
  ForwardAgent yes
`
	doc := ParseBytes("compat.conf", []byte(input))

	type wantDiag struct {
		line       int
		sev        Severity
		code       ErrorCode
		minVersion string
	}
	wants := []wantDiag{
		{line: 1, sev: SeverityError, code: ErrInvalidMatchSyntax},
		{line: 2, sev: SeverityError, code: ErrInvalidMatchSyntax},
		{line: 3, sev: SeverityError, code: ErrMissingArgument},
		{line: 4, sev: SeverityError, code: ErrInvalidMatchSyntax},
		{line: 6, sev: SeverityCompat, code: ErrCompatOpenSSH81InlineComment, minVersion: "8.5"},
		{line: 7, sev: SeverityCompat, code: ErrCompatOpenSSHVersion, minVersion: "8.8"},
		{line: 8, sev: SeverityCompat, code: ErrCompatOpenSSHVersion, minVersion: "8.8"},
		{line: 10, sev: SeverityCompat, code: ErrCompatOpenSSHVersion, minVersion: "9.4"},
	}

	for _, w := range wants {
		matched := false
		for _, d := range doc.Diagnostics {
			if d.Pos.Line == w.line && d.Severity == w.sev && d.Code == w.code && d.MinVersion == w.minVersion {
				matched = true
				break
			}
		}
		if !matched {
			t.Errorf("missing expected diagnostic %+v; got %+v", w, doc.Diagnostics)
		}
	}
}
