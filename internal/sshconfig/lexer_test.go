package sshconfig

import "testing"

func TestLexStandardDirectives(t *testing.T) {
	reg := NewRegistry()

	tests := []struct {
		name          string
		line          string
		wantKeyword   string
		wantArgs      []string
		wantComment   string
		wantSep       string
		wantDoubleEq  bool
		wantUntermQ   bool
		wantRestValue string
	}{
		{
			name:        "whitespace separated",
			line:        "        User root",
			wantKeyword: "User",
			wantArgs:    []string{"root"},
			wantSep:     " ",
		},
		{
			name:        "equals without spaces",
			line:        "  Port=2222",
			wantKeyword: "Port",
			wantArgs:    []string{"2222"},
			wantSep:     "=",
		},
		{
			name:        "equals with surrounding spaces",
			line:        "  User = git",
			wantKeyword: "User",
			wantArgs:    []string{"git"},
			wantSep:     " = ",
		},
		{
			name:        "double quoted path with spaces",
			line:        `  IdentityFile "~/.ssh/my prod key"`,
			wantKeyword: "IdentityFile",
			wantArgs:    []string{"~/.ssh/my prod key"},
			wantSep:     " ",
		},
		{
			name:        "single quoted path with spaces",
			line:        `  IdentityFile '~/.ssh/my key'`,
			wantKeyword: "IdentityFile",
			wantArgs:    []string{"~/.ssh/my key"},
			wantSep:     " ",
		},
		{
			name:        "selective backslash escape preserves windows path",
			line:        `  IdentityFile C:\Users\alice\.ssh\id_ed25519`,
			wantKeyword: "IdentityFile",
			wantArgs:    []string{`C:\Users\alice\.ssh\id_ed25519`},
			wantSep:     " ",
		},
		{
			name:        "selective backslash escape handles space and quotes",
			line:        `  IdentityFile a\ b`,
			wantKeyword: "IdentityFile",
			wantArgs:    []string{"a b"},
			wantSep:     " ",
		},
		{
			name:        "inline comment after whitespace",
			line:        "  HostName 170.106.116.76 # us dev box",
			wantKeyword: "HostName",
			wantArgs:    []string{"170.106.116.76"},
			wantComment: "# us dev box",
			wantSep:     " ",
		},
		{
			name:        "hash attached to value is not comment",
			line:        "  HostName 1.2.3.4#tag",
			wantKeyword: "HostName",
			wantArgs:    []string{"1.2.3.4#tag"},
			wantComment: "",
			wantSep:     " ",
		},
		{
			name:        "quoted hash is literal",
			line:        `  User "alice #1"`,
			wantKeyword: "User",
			wantArgs:    []string{"alice #1"},
			wantComment: "",
			wantSep:     " ",
		},
		{
			name:          "ProxyCommand rest-of-line keeps hash and quotes verbatim",
			line:          `  ProxyCommand ssh -W %h:%p bastion # keep comment & "quotes"`,
			wantKeyword:   "ProxyCommand",
			wantArgs:      []string{`ssh -W %h:%p bastion # keep comment & "quotes"`},
			wantComment:   "",
			wantSep:       " ",
			wantRestValue: `ssh -W %h:%p bastion # keep comment & "quotes"`,
		},
		{
			name:          "LocalCommand rest-of-line keeps hash verbatim",
			line:          `  LocalCommand echo "hi" # shell comment`,
			wantKeyword:   "LocalCommand",
			wantArgs:      []string{`echo "hi" # shell comment`},
			wantComment:   "",
			wantSep:       " ",
			wantRestValue: `echo "hi" # shell comment`,
		},
		{
			name:          "RemoteCommand rest-of-line keeps hash verbatim",
			line:          `  RemoteCommand tmux attach # keep`,
			wantKeyword:   "RemoteCommand",
			wantArgs:      []string{`tmux attach # keep`},
			wantComment:   "",
			wantSep:       " ",
			wantRestValue: `tmux attach # keep`,
		},
		{
			name:          "KnownHostsCommand rest-of-line keeps hash verbatim",
			line:          `  KnownHostsCommand /usr/bin/fetch %H # keep`,
			wantKeyword:   "KnownHostsCommand",
			wantArgs:      []string{`/usr/bin/fetch %H # keep`},
			wantComment:   "",
			wantSep:       " ",
			wantRestValue: `/usr/bin/fetch %H # keep`,
		},
		{
			name:         "double equals flagged",
			line:         "  User == alice",
			wantKeyword:  "User",
			wantDoubleEq: true,
			wantSep:      " =",
		},
		{
			name:        "unterminated quote flagged",
			line:        `  IdentityFile "~/.ssh/unterminated`,
			wantKeyword: "IdentityFile",
			wantUntermQ: true,
			wantSep:     " ",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			lr := lexLine(rawLine{lineNum: 1, text: tc.line, lineEnding: "\n"}, reg)
			if lr.kind != lexDirective {
				t.Fatalf("expected lexDirective, got %v", lr.kind)
			}
			if lr.keyword != tc.wantKeyword {
				t.Errorf("keyword = %q, want %q", lr.keyword, tc.wantKeyword)
			}
			if lr.separator != tc.wantSep {
				t.Errorf("separator = %q, want %q", lr.separator, tc.wantSep)
			}
			if lr.doubleEquals != tc.wantDoubleEq {
				t.Errorf("doubleEquals = %v, want %v", lr.doubleEquals, tc.wantDoubleEq)
			}
			if lr.unterminatedQ != tc.wantUntermQ {
				t.Errorf("unterminatedQ = %v, want %v", lr.unterminatedQ, tc.wantUntermQ)
			}
			if lr.doubleEquals || lr.unterminatedQ {
				return
			}
			if lr.inlineComment != tc.wantComment {
				t.Errorf("inlineComment = %q, want %q", lr.inlineComment, tc.wantComment)
			}
			if tc.wantRestValue != "" && lr.rawValue != tc.wantRestValue {
				t.Errorf("rawValue = %q, want %q", lr.rawValue, tc.wantRestValue)
			}
			if len(lr.args) != len(tc.wantArgs) {
				t.Fatalf("len(args) = %d (%v), want %d (%v)", len(lr.args), lr.args, len(tc.wantArgs), tc.wantArgs)
			}
			for i, want := range tc.wantArgs {
				if lr.args[i].Value != want {
					t.Errorf("args[%d].Value = %q, want %q", i, lr.args[i].Value, want)
				}
			}
		})
	}
}
