package hosts

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	sc "github.com/bestony/sshc/internal/sshconfig"
)

func loadExecTestCatalog(t *testing.T, rootContent string, includes map[string]string) *Catalog {
	t.Helper()
	dir := t.TempDir()
	sshDir := filepath.Join(dir, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatalf("MkdirAll .ssh: %v", err)
	}
	for rel, content := range includes {
		full := filepath.Join(sshDir, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatalf("MkdirAll %s: %v", full, err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatalf("WriteFile %s: %v", full, err)
		}
	}
	cfgPath := filepath.Join(sshDir, "config")
	if err := os.WriteFile(cfgPath, []byte(rootContent), 0o600); err != nil {
		t.Fatalf("WriteFile config: %v", err)
	}
	tree, err := sc.LoadFile(cfgPath, sc.WithHomeDir(dir))
	if err != nil {
		t.Fatalf("LoadFile: %v", err)
	}
	return Index(tree)
}

func aliasNames(entries []Entry) []string {
	out := make([]string, len(entries))
	for i, e := range entries {
		out[i] = e.Alias
	}
	return out
}

func TestSelectExecTargetsExplicitAndDedup(t *testing.T) {
	cat := loadExecTestCatalog(t, `
Include conf.d/*.conf

Host *
    User default

# sshc: tags=Prod,web group="Work Team"
Host web-1 web-2
    HostName 10.0.1.1

Match exec "exit 99"
    User should-never-run
`, map[string]string{
		"conf.d/db.conf": `
# sshc: tags=prod,DB group="work team"
Host db-1
    HostName 10.0.2.1
`,
	})

	sel, err := cat.SelectExecTargets([]string{"db-1", "web-2", "db-1", "web-1"}, Filter{})
	if err != nil {
		t.Fatalf("SelectExecTargets explicit: %v", err)
	}
	want := []string{"db-1", "web-2", "web-1"}
	if got := aliasNames(sel.Entries); !slices.Equal(got, want) {
		t.Fatalf("explicit aliases = %v, want %v", got, want)
	}
	if len(sel.Warnings) != 0 {
		t.Fatalf("unexpected warnings: %+v", sel.Warnings)
	}
}

func TestSelectExecTargetsFilterTagGroupAndDuplicateAliasDedup(t *testing.T) {
	cat := loadExecTestCatalog(t, `
Include conf.d/*.conf

# sshc: tags=Prod,web group="Work Team"
Host *
    User wildcard

# sshc: tags=Prod,web group="Work Team"
Host web-1 web-2
    HostName 10.0.1.1

# sshc: tags=prod,web group="Work Team"
Host dup-host
    HostName 10.0.1.9

# sshc: tags=prod,web group="Work Team"
Host dup-host
    HostName 10.0.1.10
`, map[string]string{
		"conf.d/extra.conf": `
# sshc: tags=PROD,Web,canary group="work team"
Host edge-1
    HostName 10.0.3.1

# sshc: tags=prod,db group=ops
Host db-1
    HostName 10.0.2.1
`,
	})

	sel, err := cat.SelectExecTargets(nil, Filter{Tags: []string{"PROD", "WEB"}, Group: "work team"})
	if err != nil {
		t.Fatalf("SelectExecTargets filter: %v", err)
	}
	want := []string{"edge-1", "web-1", "web-2", "dup-host"}
	if got := aliasNames(sel.Entries); !slices.Equal(got, want) {
		t.Fatalf("filtered aliases = %v, want %v", got, want)
	}
	if len(sel.Warnings) != 1 || sel.Warnings[0].Code != "duplicate_alias" || sel.Warnings[0].Alias != "dup-host" {
		t.Fatalf("expected 1 duplicate_alias warning for dup-host, got %+v", sel.Warnings)
	}
	if !strings.Contains(sel.Warnings[0].Detail, ":") {
		t.Fatalf("expected file:line locations in duplicate_alias detail, got %q", sel.Warnings[0].Detail)
	}

	// Explicit selection of a multi-defined alias must fail with ambiguous_host.
	_, err = cat.SelectExecTargets([]string{"dup-host"}, Filter{})
	var he *Error
	if !errors.As(err, &he) || he.Code != "ambiguous_host" {
		t.Fatalf("expected ambiguous_host for explicit dup-host, got %v", err)
	}
}

func TestSelectExecTargetsErrors(t *testing.T) {
	cat := loadExecTestCatalog(t, `
Host *
    User wildcard

# sshc: tags=prod group=core
Host web-1
    HostName 10.0.1.1
`, nil)

	cases := []struct {
		name     string
		aliases  []string
		filter   Filter
		wantCode string
	}{
		{
			name:     "no selector",
			wantCode: "invalid_usage",
		},
		{
			name:     "mix alias and tag",
			aliases:  []string{"web-1"},
			filter:   Filter{Tags: []string{"prod"}},
			wantCode: "invalid_usage",
		},
		{
			name:     "mix alias and group",
			aliases:  []string{"web-1"},
			filter:   Filter{Group: "core"},
			wantCode: "invalid_usage",
		},
		{
			name:     "alias starting with dash",
			aliases:  []string{"-bad"},
			wantCode: "invalid_usage",
		},
		{
			name:     "alias with control char",
			aliases:  []string{"web\n1"},
			wantCode: "invalid_usage",
		},
		{
			name:     "invalid tag with comma",
			filter:   Filter{Tags: []string{"prod,db"}},
			wantCode: "invalid_value",
		},
		{
			name:     "invalid blank tag",
			filter:   Filter{Tags: []string{"   "}},
			wantCode: "invalid_value",
		},
		{
			name:     "invalid group with control char",
			filter:   Filter{Group: "core\x00"},
			wantCode: "invalid_value",
		},
		{
			name:     "explicit missing host",
			aliases:  []string{"missing"},
			wantCode: "host_not_found",
		},
		{
			name:     "explicit pattern-only host",
			aliases:  []string{"*"},
			wantCode: "host_not_found",
		},
		{
			name:     "filter matches no hosts",
			filter:   Filter{Tags: []string{"staging"}},
			wantCode: "no_hosts_matched",
		},
		{
			name:     "tag+group intersection empty",
			filter:   Filter{Tags: []string{"prod"}, Group: "other"},
			wantCode: "no_hosts_matched",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := cat.SelectExecTargets(tc.aliases, tc.filter)
			var he *Error
			if !errors.As(err, &he) || he.Code != tc.wantCode {
				t.Fatalf("SelectExecTargets(%v, %+v) err = %v, want code %q", tc.aliases, tc.filter, err, tc.wantCode)
			}
		})
	}
}
