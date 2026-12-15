package hosts

import (
	"errors"
	sc "github.com/bestony/sshc/internal/sshconfig"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestFindPhysicalDefinitions(t *testing.T) {
	dir := t.TempDir()
	for p, s := range map[string]string{"config": "Include child\nInclude child\nHost shared\n", "child": "Host unique\nHost shared\n"} {
		if err := os.WriteFile(filepath.Join(dir, p), []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
	}
	tree, e := sc.LoadFile(filepath.Join(dir, "config"), sc.WithSSHDir(dir))
	if e != nil {
		t.Fatal(e)
	}
	c := Index(tree)
	if _, err := c.Find("unique"); err != nil {
		t.Fatal(err)
	}
	for alias, code := range map[string]string{"missing": "host_not_found", "shared": "ambiguous_host"} {
		_, err := c.Find(alias)
		var he *Error
		if !errors.As(err, &he) || he.Code != code {
			t.Fatal(err)
		}
		if alias == "shared" && (!strings.Contains(he.Detail, "config:3") || !strings.Contains(he.Detail, "child:2")) {
			t.Fatal(he)
		}
	}
}

func TestCatalogCompletionQueries(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"config": strings.Join([]string{
			"Include conf.d/*",
			"# sshc: tags=prod,web group=work",
			"Host web-1 web-2",
			"  HostName 10.0.0.1",
			"  port 2222",
			"  ServerAliveInterval 30",
			"  CustomUnknownOpt yes",
			"# sshc: tags=bad,,tag",
			"Host broken-meta",
			"  User ops",
			"Host nas *.home",
			"  User admin",
			"Host *",
			"  Port 22",
			"Host !old db-*",
			"  User ignored",
		}, "\n") + "\n",
		"conf.d/db": strings.Join([]string{
			"# sshc: tags=db,prod group=data",
			"Host db-main",
			"  HostName db.internal",
			"  ForwardAgent yes",
			"Host web-1",
			"  User override",
		}, "\n") + "\n",
	}
	if err := os.MkdirAll(filepath.Join(dir, "conf.d"), 0700); err != nil {
		t.Fatal(err)
	}
	for rel, body := range files {
		if err := os.WriteFile(filepath.Join(dir, rel), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}

	tree, err := sc.LoadFile(filepath.Join(dir, "config"), sc.WithSSHDir(dir))
	if err != nil {
		t.Fatal(err)
	}
	cat := Index(tree)

	wantAliases := []string{"db-main", "web-1", "web-2", "broken-meta", "nas"}
	if got := cat.Aliases(); !slices.Equal(got, wantAliases) {
		t.Fatalf("Aliases() = %v, want %v", got, wantAliases)
	}
	wantTags := []string{"db", "prod", "web"}
	if got := cat.AllTags(); !slices.Equal(got, wantTags) {
		t.Fatalf("AllTags() = %v, want %v", got, wantTags)
	}
	wantGroups := []string{"data", "work"}
	if got := cat.AllGroups(); !slices.Equal(got, wantGroups) {
		t.Fatalf("AllGroups() = %v, want %v", got, wantGroups)
	}
	// web-1 appears in both conf.d/db (User) and config (HostName, Port, ServerAliveInterval; CustomUnknownOpt excluded)
	wantOpts := []string{"HostName", "Port", "ServerAliveInterval", "User"}
	if got := cat.HostOptionKeys("web-1"); !slices.Equal(got, wantOpts) {
		t.Fatalf("HostOptionKeys(web-1) = %v, want %v", got, wantOpts)
	}
	if got := cat.HostOptionKeys("missing"); len(got) != 0 {
		t.Fatalf("HostOptionKeys(missing) = %v, want empty", got)
	}
	var nilCat *Catalog
	if len(nilCat.Aliases()) != 0 || len(nilCat.AllTags()) != 0 || len(nilCat.AllGroups()) != 0 || len(nilCat.HostOptionKeys("web-1")) != 0 {
		t.Fatal("nil catalog helpers must return empty slices")
	}
}

func TestCatalogFilteredRowsAndTagCounts(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"config": strings.Join([]string{
			"Include child",
			`# sshc: tags=Prod,prod,Web group="Work Team"`,
			"Host web-1 web-2",
			"  HostName edge.example.org",
			"  User deploy",
			"# sshc: tags=prod,canary group=Ops",
			"Host api-1",
			"  HostName 10.0.2.10",
			"  User ops",
			"# sshc: tags=ignored group=pattern",
			"Host *",
			"  Port 22",
			`Match exec "exit 1"`,
			"  Port 9999",
		}, "\n") + "\n",
		"child": strings.Join([]string{
			"# sshc: tags=PROD,db group=work",
			"Host db-main",
			"  HostName db.internal",
			"  User admin",
			"  Port 2222",
		}, "\n") + "\n",
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	tree, err := sc.LoadFile(filepath.Join(dir, "config"), sc.WithSSHDir(dir))
	if err != nil {
		t.Fatal(err)
	}
	cat := Index(tree)

	// TagCounts counts concrete aliases only, deduplicating per host and folding case,
	// sorted by host count descending then tag ascending.
	gotCounts := cat.TagCounts()
	wantCounts := []TagCount{
		{Tag: "prod", Hosts: 4},
		{Tag: "web", Hosts: 2},
		{Tag: "canary", Hosts: 1},
		{Tag: "db", Hosts: 1},
	}
	if !slices.Equal(gotCounts, wantCounts) {
		t.Fatalf("TagCounts() = %+v, want %+v", gotCounts, wantCounts)
	}
	var nilCat *Catalog
	if tc := nilCat.TagCounts(); tc == nil || len(tc) != 0 {
		t.Fatalf("nil TagCounts = %#v", tc)
	}

	// FilteredRows preserves group field and applies case-insensitive keyword + tag AND + group.
	rows := cat.FilteredRows(Context(), Filter{Tags: []string{"PROD", "web"}, Group: "work team"})
	if len(rows) != 2 || rows[0].Alias != "web-1" || rows[1].Alias != "web-2" || rows[0].Group != "Work Team" {
		t.Fatalf("tag+group rows = %+v", rows)
	}
	// Keyword matches HostName, User, alias, and tags case-insensitively.
	for kw, wantAliases := range map[string][]string{
		"DB.INTERNAL": {"db-main"},
		"ADMIN":       {"db-main"},
		"CANARY":      {"api-1"},
		"WEB-2":       {"web-2"},
	} {
		matched := cat.FilteredRows(Context(), Filter{Keyword: kw})
		got := make([]string, len(matched))
		for i, r := range matched {
			got[i] = r.Alias
		}
		if !slices.Equal(got, wantAliases) {
			t.Fatalf("keyword %q = %v, want %v", kw, got, wantAliases)
		}
	}
}
