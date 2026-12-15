package hosts

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	sc "github.com/bestony/sshc/internal/sshconfig"
)

func TestKnockSetUnsetLosslessRoundTrip(t *testing.T) {
	t.Parallel()

	t.Run("with_existing_meta_bom_crlf_and_comments", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		cfg := filepath.Join(dir, "config")
		original := "\ufeff# header comment\r\n# sshc: tags=prod\r\n# team note\r\nHost web-1\r\n    HostName 10.0.1.11\r\n    User ops # keep comment\r\n\r\nHost other\r\n    HostName 10.0.1.99\r\n"
		if err := os.WriteFile(cfg, []byte(original), 0600); err != nil {
			t.Fatal(err)
		}

		tree, err := sc.LoadFile(cfg)
		if err != nil {
			t.Fatal(err)
		}
		cat := Index(tree)
		res, err := cat.PlanKnock(KnockRequest{
			Command:  "knock-set",
			Alias:    "web-1",
			Sequence: []string{"TCP:7000", "udp:8000", "tcp:9000"},
			Delay:    "200ms",
		})
		if err != nil {
			t.Fatal(err)
		}
		wantAfter := "\ufeff# header comment\r\n# sshc: tags=prod knock=tcp:7000,udp:8000,tcp:9000 knock-delay=200ms\r\n# team note\r\nHost web-1\r\n    HostName 10.0.1.11\r\n    User ops # keep comment\r\n    ProxyCommand sshc proxy %n %h %p\r\n\r\nHost other\r\n    HostName 10.0.1.99\r\n"
		if string(res.Plan.After) != wantAfter {
			t.Fatalf("after set mismatch:\ngot:\n%q\nwant:\n%q", string(res.Plan.After), wantAfter)
		}

		// Write and verify metadata parses back cleanly, then unset restores original byte-for-byte.
		if err := os.WriteFile(cfg, res.Plan.After, 0600); err != nil {
			t.Fatal(err)
		}
		tree2, err := sc.LoadFile(cfg)
		if err != nil {
			t.Fatal(err)
		}
		cat2 := Index(tree2)
		b, err := cat2.Find("web-1")
		if err != nil || b.Knock == nil || b.Knock.Store != "config" || strings.Join(b.Knock.Sequence, ",") != "tcp:7000,udp:8000,tcp:9000" || b.KnockDelay == nil || *b.KnockDelay != "200ms" {
			t.Fatalf("parsed back metadata mismatch: block=%+v err=%v", b, err)
		}

		unsetRes, err := cat2.PlanKnock(KnockRequest{
			Command: "knock-unset",
			Alias:   "web-1",
		})
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(unsetRes.Plan.After, []byte(original)) {
			t.Fatalf("round-trip unset did not restore original bytes:\ngot:\n%q\nwant:\n%q", string(unsetRes.Plan.After), original)
		}
	})

	t.Run("without_prior_meta_line_omits_default_delay_and_restores", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		cfg := filepath.Join(dir, "config")
		original := "Host bare\n    HostName 10.0.2.1\n"
		if err := os.WriteFile(cfg, []byte(original), 0600); err != nil {
			t.Fatal(err)
		}
		tree, err := sc.LoadFile(cfg)
		if err != nil {
			t.Fatal(err)
		}
		res, err := Index(tree).PlanKnock(KnockRequest{
			Command:  "knock-set",
			Alias:    "bare",
			Sequence: []string{"tcp:7000"},
		})
		if err != nil {
			t.Fatal(err)
		}
		want := "# sshc: knock=tcp:7000\nHost bare\n    HostName 10.0.2.1\n    ProxyCommand sshc proxy %n %h %p\n"
		if string(res.Plan.After) != want {
			t.Fatalf("got:\n%q\nwant:\n%q", string(res.Plan.After), want)
		}
		if err := os.WriteFile(cfg, res.Plan.After, 0600); err != nil {
			t.Fatal(err)
		}
		tree2, _ := sc.LoadFile(cfg)
		unsetRes, err := Index(tree2).PlanKnock(KnockRequest{Command: "knock-unset", Alias: "bare"})
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(unsetRes.Plan.After, []byte(original)) {
			t.Fatalf("unset did not remove empty # sshc: line:\ngot:\n%q\nwant:\n%q", string(unsetRes.Plan.After), original)
		}
	})
}

func TestKnockConflictsMultiAliasAndCustomProxyPreserved(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config")
	body := strings.Join([]string{
		"Host has-pc",
		"    HostName 10.0.0.1",
		"    ProxyCommand nc %h %p",
		"Host has-pj",
		"    HostName 10.0.0.2",
		"    ProxyJump bastion",
		"# sshc: tags=prod group=work",
		"Host multi-a multi-b",
		"    HostName 10.0.0.3",
		"Host wild-a *.example.com",
		"    HostName 10.0.0.4",
		"Host dup",
		"    HostName 10.0.0.5",
		"Host dup",
		"    HostName 10.0.0.6",
		"# sshc: knock=tcp:7000",
		"Host custom-pc",
		"    HostName 10.0.0.7",
		"    ProxyCommand custom-tunnel %h %p",
		"",
	}, "\n")
	if err := os.WriteFile(cfg, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	tree, err := sc.LoadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cat := Index(tree)

	assertErr := func(name string, err error, code string) {
		t.Helper()
		var he *Error
		if !errors.As(err, &he) || he.Code != code {
			t.Fatalf("%s: got err=%v, want code=%q", name, err, code)
		}
	}

	// ProxyCommand conflict without --force, allowed with --force.
	_, err = cat.PlanKnock(KnockRequest{Command: "knock-set", Alias: "has-pc", Sequence: []string{"tcp:7000"}})
	assertErr("proxy_command_no_force", err, "proxy_conflict")
	forced, err := cat.PlanKnock(KnockRequest{Command: "knock-set", Alias: "has-pc", Sequence: []string{"tcp:7000"}, Force: true})
	if err != nil || !strings.Contains(string(forced.Plan.After), "ProxyCommand sshc proxy %n %h %p") {
		t.Fatalf("forced ProxyCommand overwrite failed: err=%v", err)
	}

	// ProxyJump rejected even with --force.
	_, err = cat.PlanKnock(KnockRequest{Command: "knock-set", Alias: "has-pj", Sequence: []string{"tcp:7000"}})
	assertErr("proxy_jump_no_force", err, "proxy_conflict_jump")
	_, err = cat.PlanKnock(KnockRequest{Command: "knock-set", Alias: "has-pj", Sequence: []string{"tcp:7000"}, Force: true})
	assertErr("proxy_jump_with_force", err, "proxy_conflict_jump")

	// Multi-alias block requires --split or --all-aliases.
	_, err = cat.PlanKnock(KnockRequest{Command: "knock-set", Alias: "multi-a", Sequence: []string{"tcp:7000"}})
	assertErr("multi_no_flag", err, "multi_alias_block")
	splitRes, err := cat.PlanKnock(KnockRequest{Command: "knock-set", Alias: "multi-a", Sequence: []string{"tcp:7000"}, Split: true})
	if err != nil {
		t.Fatal(err)
	}
	gotSplit := string(splitRes.Plan.After)
	if !strings.Contains(gotSplit, "Host multi-b") || !strings.Contains(gotSplit, "# sshc: tags=prod group=work knock=tcp:7000\nHost multi-a\n") {
		t.Fatalf("unexpected split result:\n%s", gotSplit)
	}

	// Wildcard block rejects --split.
	_, err = cat.PlanKnock(KnockRequest{Command: "knock-set", Alias: "wild-a", Sequence: []string{"tcp:7000"}, Split: true})
	assertErr("wild_split", err, "invalid_usage")

	// Duplicate alias -> ambiguous_host.
	_, err = cat.PlanKnock(KnockRequest{Command: "knock-set", Alias: "dup", Sequence: []string{"tcp:7000"}})
	assertErr("dup_set", err, "ambiguous_host")

	// Unset on host without knock -> knock_not_set.
	_, err = cat.PlanKnock(KnockRequest{Command: "knock-unset", Alias: "has-pc"})
	assertErr("not_set", err, "knock_not_set")

	// Unset preserves customized ProxyCommand and emits warning.
	customRes, err := cat.PlanKnock(KnockRequest{Command: "knock-unset", Alias: "custom-pc"})
	if err != nil {
		t.Fatal(err)
	}
	if len(customRes.Warnings) != 1 || customRes.Warnings[0] != "custom_proxy_command_preserved" {
		t.Fatalf("expected custom_proxy_command_preserved warning, got %v", customRes.Warnings)
	}
	if !strings.Contains(string(customRes.Plan.After), "ProxyCommand custom-tunnel %h %p") || strings.Contains(string(customRes.Plan.After), "# sshc: knock=tcp:7000") {
		t.Fatalf("unexpected custom-pc unset result:\n%s", string(customRes.Plan.After))
	}

	// Sequence validation: empty, >16 items, invalid proto, invalid port.
	_, err = cat.PlanKnock(KnockRequest{Command: "knock-set", Alias: "has-pc", Force: true, Sequence: nil})
	assertErr("empty_seq", err, "invalid_value")
	seventeen := make([]string, 17)
	for i := range seventeen {
		seventeen[i] = "tcp:7000"
	}
	_, err = cat.PlanKnock(KnockRequest{Command: "knock-set", Alias: "has-pc", Force: true, Sequence: seventeen})
	assertErr("too_many_steps", err, "invalid_value")
	_, err = cat.PlanKnock(KnockRequest{Command: "knock-set", Alias: "has-pc", Force: true, Sequence: []string{"icmp:7000"}})
	assertErr("bad_proto", err, "invalid_value")
	_, err = cat.PlanKnock(KnockRequest{Command: "knock-set", Alias: "has-pc", Force: true, Sequence: []string{"tcp:70000"}})
	assertErr("bad_port", err, "invalid_value")
}
