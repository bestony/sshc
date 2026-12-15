package hosts

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	sc "github.com/bestony/sshc/internal/sshconfig"
)

func TestSelectCheckTargetsSelectionAndMetadata(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config")
	body := strings.Join([]string{
		"# sshc: tags=prod,db group=work",
		"Host db-main",
		"    HostName db.internal",
		"    Port 2222",
		"",
		"# sshc: tags=prod group=work knock=tcp:7000,udp:8000",
		"Host web-1",
		"    HostName 10.0.1.11",
		"",
		"# sshc: tags=prod group=ops knock=keyring",
		"Host v6-host",
		"    HostName 2001:db8::1",
		"    ProxyJump bastion",
		"",
		"Host fallback-host",
		"",
		"Host *",
		"    ServerAliveInterval 30",
		"",
		"Match exec \"false\"",
		"    Port 9999",
		"",
	}, "\n")
	if err := os.WriteFile(cfgPath, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}

	tree, err := sc.LoadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	cat := Index(tree)

	// Explicit alias + port override + fallback + IPv6.
	sel, err := cat.SelectCheckTargets([]string{"db-main", "fallback-host", "v6-host"}, Filter{}, 0, Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(sel.Targets) != 3 {
		t.Fatalf("len(targets) = %d, want 3", len(sel.Targets))
	}
	if sel.Targets[0].Host != "db.internal" || sel.Targets[0].Port != 2222 || sel.Targets[0].KnockConfigured {
		t.Fatalf("unexpected db-main target: %+v", sel.Targets[0])
	}
	if sel.Targets[1].Host != "fallback-host" || sel.Targets[1].Port != 22 {
		t.Fatalf("unexpected fallback-host target: %+v", sel.Targets[1])
	}
	if sel.Targets[2].Host != "2001:db8::1" || sel.Targets[2].Port != 22 || !sel.Targets[2].KnockConfigured || !sel.Targets[2].HasProxyJump || !sel.Targets[2].MatchAffected {
		t.Fatalf("unexpected v6-host target: %+v", sel.Targets[2])
	}

	// Port override replaces configured port.
	override, err := cat.SelectCheckTargets([]string{"db-main"}, Filter{}, 443, Context())
	if err != nil || len(override.Targets) != 1 || override.Targets[0].Port != 443 {
		t.Fatalf("port override = %+v, err=%v", override, err)
	}

	// Tag intersection + group filter.
	filtered, err := cat.SelectCheckTargets(nil, Filter{Tags: []string{"prod", "db"}, Group: "work"}, 0, Context())
	if err != nil || len(filtered.Targets) != 1 || filtered.Targets[0].Alias != "db-main" {
		t.Fatalf("filtered = %+v, err=%v", filtered, err)
	}

	// No args selects all concrete hosts (excluding Host *).
	all, err := cat.SelectCheckTargets(nil, Filter{}, 0, Context())
	if err != nil || len(all.Targets) != 4 {
		t.Fatalf("all targets = %+v, err=%v", all, err)
	}
	if !all.Targets[1].KnockConfigured {
		t.Fatalf("web-1 should report KnockConfigured=true: %+v", all.Targets[1])
	}

	// Unmatched filter emits no_matching_hosts warning and empty slice.
	empty, err := cat.SelectCheckTargets(nil, Filter{Tags: []string{"nonexistent"}}, 0, Context())
	if err != nil || len(empty.Targets) != 0 || len(empty.Warnings) != 1 || empty.Warnings[0].Code != "no_matching_hosts" {
		t.Fatalf("empty filter = %+v, err=%v", empty, err)
	}
}

func TestSelectCheckTargetsErrorsAndDuplicateBatch(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config")
	body := strings.Join([]string{
		"Host dup",
		"    HostName 127.0.0.1",
		"Host dup",
		"    HostName 127.0.0.2",
		"Host web-*",
		"    HostName 10.0.0.1",
		"",
	}, "\n")
	if err := os.WriteFile(cfgPath, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}

	tree, err := sc.LoadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	cat := Index(tree)

	assertCode := func(name string, err error, want string) {
		t.Helper()
		var he *Error
		if !errors.As(err, &he) || he.Code != want {
			t.Fatalf("%s: err=%v, want code %q", name, err, want)
		}
	}

	_, err = cat.SelectCheckTargets([]string{"missing"}, Filter{}, 0, Context())
	assertCode("missing", err, "host_not_found")

	_, err = cat.SelectCheckTargets([]string{"web-1"}, Filter{}, 0, Context())
	assertCode("pattern-only", err, "host_not_found")

	_, err = cat.SelectCheckTargets([]string{"dup"}, Filter{}, 0, Context())
	assertCode("duplicate-explicit", err, "ambiguous_host")

	_, err = cat.SelectCheckTargets([]string{"dup"}, Filter{Tags: []string{"prod"}}, 0, Context())
	assertCode("mix-alias-and-filter", err, "invalid_usage")

	_, err = cat.SelectCheckTargets([]string{"-bad"}, Filter{}, 0, Context())
	assertCode("leading-dash", err, "invalid_usage")

	_, err = cat.SelectCheckTargets(nil, Filter{}, 70000, Context())
	assertCode("bad-port", err, "invalid_value")

	// Batch mode warns about duplicate aliases while still probing concrete entries.
	batch, err := cat.SelectCheckTargets(nil, Filter{}, 0, Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(batch.Targets) != 2 {
		t.Fatalf("len(batch.Targets) = %d, want 2", len(batch.Targets))
	}
	foundDupWarn := false
	for _, w := range batch.Warnings {
		if w.Code == "duplicate_alias" && w.Alias == "dup" {
			foundDupWarn = true
		}
	}
	if !foundDupWarn {
		t.Fatalf("expected duplicate_alias warning, got %+v", batch.Warnings)
	}
}

func TestFilterEntriesCaseInsensitiveAndLegacyValues(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config")
	body := strings.Join([]string{
		`# sshc: tags="Prod,DB,My Tag" group="Work Team"`,
		"Host db-main",
		"    HostName db.internal",
		"",
		"# sshc: tags=prod,web group=Work",
		"Host web-1",
		"    HostName 10.0.1.11",
		"",
		"# sshc: tags=PROD,Web group=work",
		"Host web-2",
		"    HostName 10.0.1.12",
		"",
		"Host *",
		"    ServerAliveInterval 30",
		"",
	}, "\n")
	if err := os.WriteFile(cfgPath, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}

	tree, err := sc.LoadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	cat := Index(tree)

	// Case-insensitive tag intersection.
	got := cat.FilterEntries(Filter{Tags: []string{"PROD", "web"}})
	if len(got) != 2 || got[0].Alias != "web-1" || got[1].Alias != "web-2" {
		t.Fatalf("case-insensitive tags = %+v", got)
	}

	// Case-insensitive legacy group with space and legacy tag with space.
	got = cat.FilterEntries(Filter{Tags: []string{"db", "my tag"}, Group: "work team"})
	if len(got) != 1 || got[0].Alias != "db-main" {
		t.Fatalf("legacy tag/group filter = %+v", got)
	}

	// Case-insensitive group matches both Work and work.
	got = cat.FilterEntries(Filter{Group: "WORK"})
	if len(got) != 2 || got[0].Alias != "web-1" || got[1].Alias != "web-2" {
		t.Fatalf("case-insensitive group = %+v", got)
	}
}
