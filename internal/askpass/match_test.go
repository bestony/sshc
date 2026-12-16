package askpass

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	sc "github.com/bestony/sshc/internal/sshconfig"
)

func TestParsePasswordPrompt(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name      string
		prompt    string
		promptEnv string
		wantUser  string
		wantHost  string
		wantOK    bool
	}{
		{"standard", "admin@db.internal's password: ", "", "admin", "db.internal", true},
		{"no_trailing_space", "admin@10.0.0.5's password:", "", "admin", "10.0.0.5", true},
		{"uppercase_host", "Deploy@DB.Internal's password: ", "", "Deploy", "db.internal", true},
		{"ipv6_bracketed", "ops@[2001:db8::1]'s password: ", "", "ops", "2001:db8::1", true},
		{"ipv6_bare", "ops@2001:db8::1's password: ", "", "ops", "2001:db8::1", true},
		{"email_user", "alice@corp@gateway.example's password: ", "", "alice@corp", "gateway.example", true},
		{"confirm_env_rejected", "admin@db.internal's password: ", "confirm", "", "", false},
		{"none_env_rejected", "admin@db.internal's password: ", "none", "", "", false},
		{"host_key_confirm", "Are you sure you want to continue connecting (yes/no/[fingerprint])? ", "confirm", "", "", false},
		{"key_passphrase", "Enter passphrase for key '/home/u/.ssh/id_ed25519': ", "", "", "", false},
		{"otp_prompt", "Verification code: ", "", "", "", false},
		{"kbd_interactive_parens", "(admin@db.internal) Password: ", "", "", "", false},
		{"leading_space_rejected", " admin@db.internal's password: ", "", "", "", false},
		{"sentence_spoof_rejected", "Please enter admin@db.internal's password: ", "", "", "", false},
		{"newline_rejected", "admin@db.internal's password:\n", "", "", "", false},
		{"missing_user", "@db.internal's password: ", "", "", "", false},
		{"missing_host", "admin@'s password: ", "", "", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			u, h, ok := ParsePasswordPrompt(tc.prompt, tc.promptEnv)
			if ok != tc.wantOK || u != tc.wantUser || h != tc.wantHost {
				t.Fatalf("ParsePasswordPrompt(%q, %q) = (%q, %q, %v), want (%q, %q, %v)",
					tc.prompt, tc.promptEnv, u, h, ok, tc.wantUser, tc.wantHost, tc.wantOK)
			}
		})
	}
}

func TestClassifyPrompt(t *testing.T) {
	t.Parallel()
	if ClassifyPrompt("") != PromptSecret {
		t.Fatal("empty should be PromptSecret")
	}
	if ClassifyPrompt("confirm") != PromptConfirm || ClassifyPrompt("CONFIRM") != PromptConfirm {
		t.Fatal("confirm should be PromptConfirm")
	}
	if ClassifyPrompt("none") != PromptNone {
		t.Fatal("none should be PromptNone")
	}
}

func TestFormatAccount(t *testing.T) {
	t.Parallel()
	if got := FormatAccount("admin", "10.0.1.20", 2222); got != "admin@10.0.1.20:2222" {
		t.Fatalf("got %q", got)
	}
	if got := FormatAccount("ops", "2001:db8::1", 22); got != "ops@[2001:db8::1]:22" {
		t.Fatalf("got %q", got)
	}
	if got := FormatAccount("ops", "[2001:db8::1]", 22); got != "ops@[2001:db8::1]:22" {
		t.Fatalf("got %q", got)
	}
}

func TestResolveCandidateScenarios(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	incDir := filepath.Join(dir, "conf.d")
	if err := os.MkdirAll(incDir, 0o700); err != nil {
		t.Fatal(err)
	}
	incPath := filepath.Join(incDir, "extra.conf")
	incBytes := []byte("\ufeff# sshc: auth=password\r\nHost inc-db\r\n  HostName 10.20.0.9\r\n  User dba\r\n  Port 2200\r\n")
	if err := os.WriteFile(incPath, incBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	cfgPath := filepath.Join(dir, "config")
	cfgText := "\ufeffInclude " + filepath.ToSlash(incDir) + "/*.conf\r\n\r\n" +
		"Match exec \"exit 99\"\r\n  User should-never-run\r\n\r\n" +
		"# sshc: auth=password\r\nHost nas\r\n  HostName 192.168.1.20\r\n\r\n" +
		"# sshc: auth=password\r\nHost ipv6-box\r\n  HostName 2001:db8::1\r\n  User ops\r\n\r\n" +
		"Host key-only\r\n  HostName 10.0.0.8\r\n  User deploy\r\n\r\n" +
		"# sshc: auth=password brokenfield\r\nHost broken-meta\r\n  HostName 10.0.0.9\r\n  User deploy\r\n\r\n" +
		"# sshc: auth=password\r\nHost multi-port-a\r\n  HostName 10.0.0.5\r\n  User admin\r\n  Port 22\r\n\r\n" +
		"Host multi-port-b\r\n  HostName 10.0.0.5\r\n  User admin\r\n  Port 2222\r\n\r\n" +
		"# sshc: auth=password\r\nHost alias-1 alias-2\r\n  HostName 10.0.0.6\r\n  User admin\r\n\r\n" +
		"# sshc: auth=password\r\nHost dup-host\r\n  HostName 10.0.0.7\r\n  User admin\r\n\r\n" +
		"Host dup-host\r\n  HostName 10.0.0.7\r\n  User admin\r\n\r\n" +
		"Host *\r\n  Port 22\r\n"
	if err := os.WriteFile(cfgPath, []byte(cfgText), 0o600); err != nil {
		t.Fatal(err)
	}

	tree, err := sc.LoadFile(cfgPath, sc.WithHomeDir(dir))
	if err != nil {
		t.Fatalf("LoadFile: %v", err)
	}
	evalCtx := sc.EvalContext{LocalUser: "localdev", HomeDir: dir}

	t.Run("unique_from_include_with_bom_crlf", func(t *testing.T) {
		m := ResolveCandidate(tree, evalCtx, "dba", "10.20.0.9")
		if m.Status != MatchUnique || m.Alias != "inc-db" || m.Port != 2200 || m.Account != "dba@10.20.0.9:2200" {
			t.Fatalf("got %+v", m)
		}
		gotInc, _ := os.ReadFile(incPath)
		if string(gotInc) != string(incBytes) {
			t.Fatal("include file bytes modified")
		}
	})

	t.Run("unique_default_user_and_port", func(t *testing.T) {
		m := ResolveCandidate(tree, evalCtx, "localdev", "192.168.1.20")
		if m.Status != MatchUnique || m.Alias != "nas" || m.Port != 22 || m.Account != "localdev@192.168.1.20:22" {
			t.Fatalf("got %+v", m)
		}
	})

	t.Run("unique_ipv6_account_format", func(t *testing.T) {
		m := ResolveCandidate(tree, evalCtx, "ops", "2001:db8::1")
		if m.Status != MatchUnique || m.Alias != "ipv6-box" || m.Account != "ops@[2001:db8::1]:22" {
			t.Fatalf("got %+v", m)
		}
	})

	t.Run("non_auth_password_returns_none", func(t *testing.T) {
		m := ResolveCandidate(tree, evalCtx, "deploy", "10.0.0.8")
		if m.Status != MatchNone {
			t.Fatalf("want MatchNone, got %+v", m)
		}
	})

	t.Run("broken_metadata_returns_none", func(t *testing.T) {
		m := ResolveCandidate(tree, evalCtx, "deploy", "10.0.0.9")
		if m.Status != MatchNone {
			t.Fatalf("want MatchNone for invalid_meta, got %+v", m)
		}
	})

	t.Run("multi_port_even_when_second_lacks_auth_password_is_ambiguous", func(t *testing.T) {
		m := ResolveCandidate(tree, evalCtx, "admin", "10.0.0.5")
		if m.Status != MatchAmbiguous {
			t.Fatalf("want MatchAmbiguous, got %+v", m)
		}
		if !slices.Equal(m.Ports, []int{22, 2222}) || len(m.Aliases) != 2 {
			t.Fatalf("unexpected ambiguity details: %+v", m)
		}
	})

	t.Run("multi_alias_shared_block_is_ambiguous", func(t *testing.T) {
		m := ResolveCandidate(tree, evalCtx, "admin", "10.0.0.6")
		if m.Status != MatchAmbiguous || len(m.Aliases) != 2 {
			t.Fatalf("want MatchAmbiguous with 2 aliases, got %+v", m)
		}
	})

	t.Run("duplicate_alias_definition_is_ambiguous", func(t *testing.T) {
		m := ResolveCandidate(tree, evalCtx, "admin", "10.0.0.7")
		if m.Status != MatchAmbiguous {
			t.Fatalf("want MatchAmbiguous for duplicate alias def, got %+v", m)
		}
	})
}
