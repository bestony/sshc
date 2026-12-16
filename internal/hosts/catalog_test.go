package hosts

import (
	"encoding/json"
	"errors"
	sc "github.com/bestony/sshc/internal/sshconfig"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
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

func TestIndexIncludeChainNested(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "conf.d"), 0700); err != nil {
		t.Fatal(err)
	}
	rootPath := filepath.Join(dir, "config")
	midPath := filepath.Join(dir, "conf.d", "mid")
	leafPath := filepath.Join(dir, "conf.d", "leaf")
	for p, body := range map[string]string{
		rootPath: "Include conf.d/mid\nHost root-box\n  HostName 10.0.0.1\n",
		midPath:  "Include conf.d/leaf\nHost mid-box\n  HostName 10.0.0.2\n",
		leafPath: "Host leaf-box\n  HostName 10.0.0.3\n",
	} {
		if err := os.WriteFile(p, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	tree, err := sc.LoadFile(rootPath, sc.WithSSHDir(dir))
	if err != nil {
		t.Fatal(err)
	}
	cat := Index(tree)

	wantRoot := absCleanPath(rootPath)
	wantMid := absCleanPath(midPath)
	for alias, wantChain := range map[string][]string{
		"root-box": {},
		"mid-box":  {wantRoot},
		"leaf-box": {wantRoot, wantMid},
	} {
		b, err := cat.Find(alias)
		if err != nil {
			t.Fatal(err)
		}
		if b.IncludeChain == nil || !slices.Equal(b.IncludeChain, wantChain) {
			t.Fatalf("%s IncludeChain = %#v, want %#v", alias, b.IncludeChain, wantChain)
		}
	}
}

func TestFilteredHostRecordsFullSchemaAndOrder(t *testing.T) {
	dir := t.TempDir()
	rootPath := filepath.Join(dir, "config")
	workPath := filepath.Join(dir, "work")
	files := map[string]string{
		rootPath: strings.Join([]string{
			"Include work",
			`# sshc: tags=prod,web group="Work Team" desc="Web frontend" auth=password knock=tcp:7000,udp:8000 knock-delay=200ms x-owner=ops`,
			"Host web-1 web-2",
			"  hostname 10.0.1.11",
			"  IdentityFile ~/.ssh/id_a",
			`  IdentityFile "/path with space/id_b"`,
			"  LocalForward 8080 127.0.0.1:80",
			"  UseKeychain yes",
			"  ProxyCommand sshc proxy %n %h %p",
			"  Include missing-cond",
			"# sshc: knock=keyring",
			"Host bare-host *.home",
			"Host *",
			"  User inherited-user",
			"  Port 2200",
			`Match exec "exit 1"`,
			"  Port 9999",
			"",
		}, "\n"),
		workPath: strings.Join([]string{
			"# sshc: tags=prod,db group=data",
			"Host db-main",
			"  HostName db.internal",
			"  User admin",
			"  Port 2222",
			"  Port 2223",
			"",
		}, "\n"),
	}
	for p, body := range files {
		if err := os.WriteFile(p, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}

	tree, err := sc.LoadFile(rootPath, sc.WithSSHDir(dir))
	if err != nil {
		t.Fatal(err)
	}
	cat := Index(tree)
	ctx := Context()

	records := cat.FilteredHostRecords(ctx, Filter{})
	rows := cat.FilteredRows(ctx, Filter{})
	if len(records) != 4 || len(rows) != 4 {
		t.Fatalf("len(records)=%d len(rows)=%d, want 4", len(records), len(rows))
	}
	for i := range records {
		if records[i].Alias != rows[i].Alias {
			t.Fatalf("order mismatch at %d: record=%q row=%q", i, records[i].Alias, rows[i].Alias)
		}
	}

	// 1. db-main in included file: explicit hostname/user/port + include_chain + duplicate Port preserved.
	db := records[0]
	if db.Alias != "db-main" || !slices.Equal(db.Patterns, []string{"db-main"}) ||
		db.HostName == nil || *db.HostName != "db.internal" ||
		db.User == nil || *db.User != "admin" ||
		db.Port == nil || *db.Port != 2222 {
		t.Fatalf("unexpected db-main record: %+v", db)
	}
	if db.Source.File != absCleanPath(workPath) || db.Source.Line != 2 || !slices.Equal(db.Source.IncludeChain, []string{absCleanPath(rootPath)}) {
		t.Fatalf("unexpected db-main source: %+v", db.Source)
	}
	if len(db.Options) != 4 || db.Options[2].Key != "Port" || db.Options[2].Value != "2222" || db.Options[3].Key != "Port" || db.Options[3].Value != "2223" {
		t.Fatalf("duplicate Port not preserved in order: %+v", db.Options)
	}
	if db.Meta.Line == nil || *db.Meta.Line != 1 || db.Meta.Group == nil || *db.Meta.Group != "data" || db.Meta.Desc != nil || db.Meta.Auth != nil || db.Meta.Knock != nil || db.Meta.KnockDelay != nil || db.Meta.Extra == nil || len(db.Meta.Extra) != 0 {
		t.Fatalf("unexpected db-main meta: %+v", db.Meta)
	}

	// 2. web-1: block-local user/port must be nil (NOT inherited from Host *), all options & meta intact.
	web1 := records[1]
	if web1.Alias != "web-1" || !slices.Equal(web1.Patterns, []string{"web-1", "web-2"}) ||
		web1.HostName == nil || *web1.HostName != "10.0.1.11" ||
		web1.User != nil || web1.Port != nil {
		t.Fatalf("web-1 block-local fields mismatch: %+v", web1)
	}
	if web1.Source.File != absCleanPath(rootPath) || web1.Source.Line != 3 || len(web1.Source.IncludeChain) != 0 {
		t.Fatalf("web-1 source mismatch: %+v", web1.Source)
	}
	wantOpts := []HostOption{
		{Key: "HostName", Value: "10.0.1.11", Line: 4, Known: true},
		{Key: "IdentityFile", Value: "~/.ssh/id_a", Line: 5, Known: true},
		{Key: "IdentityFile", Value: `"/path with space/id_b"`, Line: 6, Known: true},
		{Key: "LocalForward", Value: "8080 127.0.0.1:80", Line: 7, Known: true},
		{Key: "UseKeychain", Value: "yes", Line: 8, Known: false},
		{Key: "ProxyCommand", Value: "sshc proxy %n %h %p", Line: 9, Known: true},
	}
	if !reflect.DeepEqual(web1.Options, wantOpts) {
		t.Fatalf("web-1 options =\n%#v\nwant:\n%#v", web1.Options, wantOpts)
	}
	if web1.Meta.Group == nil || *web1.Meta.Group != "Work Team" ||
		web1.Meta.Desc == nil || *web1.Meta.Desc != "Web frontend" ||
		web1.Meta.Auth == nil || *web1.Meta.Auth != "password" ||
		web1.Meta.Knock == nil || web1.Meta.Knock.Store != "config" || !slices.Equal(web1.Meta.Knock.Sequence, []string{"tcp:7000", "udp:8000"}) ||
		web1.Meta.KnockDelay == nil || *web1.Meta.KnockDelay != "200ms" ||
		web1.Meta.Extra["x-owner"] != "ops" || web1.Meta.Line == nil || *web1.Meta.Line != 2 {
		t.Fatalf("web-1 meta mismatch: %+v", web1.Meta)
	}

	// 3. bare-host: empty options slice ([]), null hostname/user/port, keyring knock.
	bare := records[3]
	if bare.Alias != "bare-host" || !slices.Equal(bare.Patterns, []string{"bare-host", "*.home"}) ||
		bare.HostName != nil || bare.User != nil || bare.Port != nil ||
		bare.Options == nil || len(bare.Options) != 0 ||
		bare.Meta.Knock == nil || bare.Meta.Knock.Store != "keyring" || bare.Meta.Knock.Sequence != nil {
		t.Fatalf("bare-host mismatch: %+v", bare)
	}

	// Verify JSON encoding emits [] / {} / null without omitting fixed fields.
	rawJSON, err := json.Marshal(bare)
	if err != nil {
		t.Fatal(err)
	}
	js := string(rawJSON)
	for _, needle := range []string{
		`"hostname":null`, `"user":null`, `"port":null`,
		`"include_chain":[]`, `"tags":[]`, `"group":null`, `"desc":null`, `"auth":null`,
		`"knock":{"store":"keyring","sequence":null}`, `"knock_delay":null`, `"extra":{}`, `"options":[]`,
	} {
		if !strings.Contains(js, needle) {
			t.Fatalf("bare-host JSON missing %s: %s", needle, js)
		}
	}

	// Keyword matching still matches inherited/static values identically to FilteredRows.
	for _, f := range []Filter{
		{Keyword: "inherited-user"},
		{Tags: []string{"PROD"}},
		{Tags: []string{"prod", "db"}, Group: "DATA"},
		{Keyword: "10.0.1.11", Tags: []string{"web"}, Group: "work team"},
	} {
		r1 := cat.FilteredRows(ctx, f)
		r2 := cat.FilteredHostRecords(ctx, f)
		if len(r1) != len(r2) {
			t.Fatalf("filter %+v len mismatch: rows=%d records=%d", f, len(r1), len(r2))
		}
		for i := range r1 {
			if r1[i].Alias != r2[i].Alias {
				t.Fatalf("filter %+v alias mismatch at %d: %q vs %q", f, i, r1[i].Alias, r2[i].Alias)
			}
		}
	}

	var nilCat *Catalog
	if got := nilCat.FilteredHostRecords(ctx, Filter{}); got == nil || len(got) != 0 {
		t.Fatalf("nil catalog FilteredHostRecords = %#v, want empty non-nil slice", got)
	}
}

func TestHostRecordRoundTripReconstructionContract(t *testing.T) {
	dir := t.TempDir()
	srcPath := filepath.Join(dir, "config")
	srcCfg := strings.Join([]string{
		`# sshc: tags=prod,db group=work desc="Primary DB" auth=password knock=tcp:7000,udp:8000 knock-delay=200ms x-owner=ops`,
		"Host db-main",
		"    HostName db.internal",
		"    User admin",
		"    Port 2222",
		"    IdentityFile ~/.ssh/id_a",
		`    IdentityFile "/tmp/my key"`,
		"    UseKeychain yes",
		"    ProxyCommand sshc proxy %n %h %p",
		"# sshc: tags=staging knock=keyring",
		"Host stage-kr",
		"    HostName 10.0.2.10",
		"Host *",
		"    User default-user",
		"    Port 2200",
		"",
	}, "\n")
	if err := os.WriteFile(srcPath, []byte(srcCfg), 0600); err != nil {
		t.Fatal(err)
	}
	tree, err := sc.LoadFile(srcPath, sc.WithSSHDir(dir))
	if err != nil {
		t.Fatal(err)
	}
	orig := Index(tree).FilteredHostRecords(Context(), Filter{})

	// Marshal to JSON and unmarshal like an import json consumer would.
	blob, err := json.Marshal(orig)
	if err != nil {
		t.Fatal(err)
	}
	var decoded []HostRecord
	if err := json.Unmarshal(blob, &decoded); err != nil {
		t.Fatal(err)
	}

	// Reconstruct an ssh_config file from decoded records into a fresh empty config.
	var rebuilt strings.Builder
	for _, h := range decoded {
		var metaParts []string
		if len(h.Meta.Tags) > 0 {
			metaParts = append(metaParts, encodeField("tags", strings.Join(h.Meta.Tags, ",")))
		}
		if h.Meta.Group != nil {
			metaParts = append(metaParts, encodeField("group", *h.Meta.Group))
		}
		if h.Meta.Desc != nil {
			metaParts = append(metaParts, encodeField("desc", *h.Meta.Desc))
		}
		if h.Meta.Auth != nil {
			metaParts = append(metaParts, encodeField("auth", *h.Meta.Auth))
		}
		if h.Meta.Knock != nil {
			if h.Meta.Knock.Store == "keyring" {
				metaParts = append(metaParts, encodeField("knock", "keyring"))
			} else {
				metaParts = append(metaParts, encodeField("knock", strings.Join(h.Meta.Knock.Sequence, ",")))
			}
		}
		if h.Meta.KnockDelay != nil {
			metaParts = append(metaParts, encodeField("knock-delay", *h.Meta.KnockDelay))
		}
		extraKeys := make([]string, 0, len(h.Meta.Extra))
		for k := range h.Meta.Extra {
			extraKeys = append(extraKeys, k)
		}
		sort.Strings(extraKeys)
		for _, k := range extraKeys {
			metaParts = append(metaParts, encodeField(k, h.Meta.Extra[k]))
		}
		if len(metaParts) > 0 {
			rebuilt.WriteString("# sshc: " + strings.Join(metaParts, " ") + "\n")
		}
		rebuilt.WriteString("Host " + h.Alias + "\n")
		for _, opt := range h.Options {
			rebuilt.WriteString("    " + opt.Key + " " + opt.Value + "\n")
		}
	}

	dstDir := t.TempDir()
	dstPath := filepath.Join(dstDir, "config")
	if err := os.WriteFile(dstPath, []byte(rebuilt.String()), 0600); err != nil {
		t.Fatal(err)
	}
	reTree, err := sc.LoadFile(dstPath, sc.WithSSHDir(dstDir))
	if err != nil {
		t.Fatal(err)
	}
	got := Index(reTree).FilteredHostRecords(Context(), Filter{})
	if len(got) != len(orig) {
		t.Fatalf("reconstructed len=%d, want %d", len(got), len(orig))
	}
	for i := range orig {
		a, b := orig[i], got[i]
		// Normalize source & line numbers (new file layout), compare all host data verbatim.
		a.Source = HostSource{}
		b.Source = HostSource{}
		a.Meta.Line = nil
		b.Meta.Line = nil
		for j := range a.Options {
			a.Options[j].Line = 0
		}
		for j := range b.Options {
			b.Options[j].Line = 0
		}
		if !reflect.DeepEqual(a, b) {
			t.Fatalf("round-trip mismatch at %d:\ngot:  %#v\nwant: %#v", i, b, a)
		}
	}
}

func TestCatalogAliasCount(t *testing.T) {
	dir := t.TempDir()
	mainCfg := filepath.Join(dir, "config")
	incCfg := filepath.Join(dir, "extra")
	if err := os.WriteFile(mainCfg, []byte(
		"Host unique-1\n  HostName 10.0.0.1\n"+
			"Host dup-same\n  HostName 10.0.0.2\n"+
			"Host dup-same\n  HostName 10.0.0.3\n"+
			"Host dup-inc dup-inc\n  HostName 10.0.0.4\n"+
			"Host *\n  User ops\n"+
			"Include extra\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(incCfg, []byte(
		"Host dup-inc\n  HostName 10.0.0.5\n"+
			"Host inc-only\n  HostName 10.0.0.6\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}
	tree, err := sc.LoadFile(mainCfg, sc.WithSSHDir(dir))
	if err != nil {
		t.Fatal(err)
	}
	cat := Index(tree)
	for alias, want := range map[string]int{
		"unique-1": 1,
		"inc-only": 1,
		"dup-same": 2,
		"dup-inc":  2,
		"*":        0,
		"missing":  0,
		"":         0,
	} {
		if got := cat.AliasCount(alias); got != want {
			t.Fatalf("AliasCount(%q) = %d, want %d", alias, got, want)
		}
	}
	var nilCat *Catalog
	if got := nilCat.AliasCount("unique-1"); got != 0 {
		t.Fatalf("nil Catalog.AliasCount = %d, want 0", got)
	}
}
