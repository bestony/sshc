package hosts

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	sc "github.com/bestony/sshc/internal/sshconfig"
)

func TestValidateTunnelNameAndSpec(t *testing.T) {
	t.Parallel()

	for _, name := range []string{"db", "web-1", "socks_5", "A0_b-9", "99"} {
		if err := ValidateTunnelName(name); err != nil {
			t.Fatalf("ValidateTunnelName(%q) unexpected error: %v", name, err)
		}
	}
	for _, bad := range []string{"", "-db", "_db", "a.b", "db.", "中文", "a b", "a/b", "a:b", "a\nb"} {
		if err := ValidateTunnelName(bad); !codeIs(err, "invalid_value") {
			t.Fatalf("ValidateTunnelName(%q) expected invalid_value, got %v", bad, err)
		}
	}

	validSpecs := []struct {
		typ  TunnelType
		spec string
	}{
		{TunnelLocal, "5432:localhost:5432"},
		{TunnelLocal, "127.0.0.1:5432:localhost:5432"},
		{TunnelLocal, "*:5432:db.internal:5432"},
		{TunnelLocal, ":5432:db_primary:5432"},
		{TunnelLocal, "[::1]:5432:[::1]:5432"},
		{TunnelLocal, "8080:[2001:db8::1]:80"},
		{TunnelRemote, "8080:localhost:3000"},
		{TunnelRemote, "0.0.0.0:8080:127.0.0.1:3000"},
		{TunnelRemote, "[::]:8080:[::1]:3000"},
		{TunnelRemote, "*:9000:app.internal:9000"},
		{TunnelDynamic, "1080"},
		{TunnelDynamic, "127.0.0.1:1080"},
		{TunnelDynamic, "*:1080"},
		{TunnelDynamic, ":1080"},
		{TunnelDynamic, "[::1]:1080"},
		{TunnelDynamic, "65535"},
		{TunnelDynamic, "1"},
	}
	for _, tc := range validSpecs {
		got, err := ParseTunnelSpec(tc.typ, tc.spec)
		if err != nil || got != tc.spec {
			t.Fatalf("ParseTunnelSpec(%s, %q) = %q, %v", tc.typ, tc.spec, got, err)
		}
	}

	invalidSpecs := []struct {
		typ  TunnelType
		spec string
	}{
		{TunnelType("X"), "5432:localhost:5432"},
		{TunnelLocal, ""},
		{TunnelLocal, "5432"},
		{TunnelLocal, "5432:localhost"},
		{TunnelLocal, "0:localhost:5432"},
		{TunnelLocal, "65536:localhost:5432"},
		{TunnelLocal, "abc:localhost:5432"},
		{TunnelLocal, "5432:localhost:0"},
		{TunnelLocal, "5432:localhost:70000"},
		{TunnelLocal, "+5432:localhost:5432"},
		{TunnelLocal, "-5432:localhost:5432"},
		{TunnelLocal, "5432::5432"},
		{TunnelLocal, "5432:-badhost:5432"},
		{TunnelLocal, "5432:*:5432"},
		{TunnelLocal, "::1:5432:localhost:5432"},
		{TunnelLocal, "[::1:5432:localhost:5432"},
		{TunnelLocal, "[127.0.0.1]:5432:localhost:5432"},
		{TunnelLocal, "[fe80::1%eth0]:5432:localhost:5432"},
		{TunnelLocal, "/tmp/a.sock:/tmp/b.sock"},
		{TunnelLocal, "5432:/var/run/pg.sock"},
		{TunnelLocal, "5432:localhost:5432:extra"},
		{TunnelLocal, "5432:localhost:5432 "},
		{TunnelLocal, "5432:local host:5432"},
		{TunnelLocal, "5432:localhost:5432\n"},
		{TunnelRemote, "8080"},
		{TunnelRemote, "127.0.0.1:8080"},
		{TunnelDynamic, ""},
		{TunnelDynamic, "0"},
		{TunnelDynamic, "65536"},
		{TunnelDynamic, "abc"},
		{TunnelDynamic, "1080:localhost:1080"},
		{TunnelDynamic, "::1:1080"},
		{TunnelDynamic, "/tmp/socks.sock"},
		{TunnelDynamic, "1080 "},
	}
	for _, tc := range invalidSpecs {
		if _, err := ParseTunnelSpec(tc.typ, tc.spec); !codeIs(err, "invalid_value") {
			t.Fatalf("ParseTunnelSpec(%s, %q) expected invalid_value, got %v", tc.typ, tc.spec, err)
		}
	}
}

func TestTunnelMetadataParsingAndCatalogQueries(t *testing.T) {
	cfg := strings.Join([]string{
		"Include child.conf",
		`# sshc: tags=prod tunnel.db=L:5432:localhost:5432 tunnel.web-1=R:127.0.0.1:8080:localhost:3000 tunnel.socks_5=D:[::1]:1080 x.team.owner=ops`,
		"Host prod-db",
		"    HostName 10.0.1.10",
		"# sshc: tunnel.shared=L:6379:localhost:6379",
		"Host web-1 web-2",
		"    HostName 10.0.1.20",
		"# sshc: tunnel.ignored=D:1080",
		"Host *",
		"    ServerAliveInterval 30",
		"",
	}, "\n")
	child := "# sshc: tunnel.inc=L:9000:localhost:9000\nHost inc-host\n    HostName 10.0.2.1\n"
	c := fixture(t, map[string]string{
		"config":     cfg,
		"child.conf": child,
	})
	if len(c.Warnings) != 0 {
		t.Fatalf("unexpected warnings: %+v", c.Warnings)
	}

	b, err := c.Find("prod-db")
	if err != nil {
		t.Fatal(err)
	}
	wantTunnels := []TunnelMeta{
		{Name: "db", Type: TunnelLocal, Spec: "5432:localhost:5432"},
		{Name: "web-1", Type: TunnelRemote, Spec: "127.0.0.1:8080:localhost:3000"},
		{Name: "socks_5", Type: TunnelDynamic, Spec: "[::1]:1080"},
	}
	if !slices.Equal(b.Tunnels, wantTunnels) {
		t.Fatalf("prod-db tunnels = %+v, want %+v", b.Tunnels, wantTunnels)
	}
	if len(b.Extra) != 1 || b.Extra["x.team.owner"] != "ops" {
		t.Fatalf("prod-db extra = %#v, want only x.team.owner=ops", b.Extra)
	}

	// HostRecord exposes tunnels and excludes them from extra; hosts without tunnels get empty slice [].
	recs := c.FilteredHostRecords(Context(), Filter{})
	if len(recs) != 4 {
		t.Fatalf("expected 4 concrete host records, got %d", len(recs))
	}
	if !slices.Equal(recs[1].Meta.Tunnels, wantTunnels) {
		t.Fatalf("record meta.tunnels = %+v, want %+v", recs[1].Meta.Tunnels, wantTunnels)
	}

	// Catalog.Tunnels lists concrete hosts in Include expansion order, expanding multi-alias blocks, excluding Host *.
	entries := c.Tunnels()
	if len(entries) != 6 {
		t.Fatalf("Catalog.Tunnels len = %d, want 6: %+v", len(entries), entries)
	}
	wantOrder := []string{"inc-host:inc", "prod-db:db", "prod-db:web-1", "prod-db:socks_5", "web-1:shared", "web-2:shared"}
	gotOrder := make([]string, len(entries))
	for i, e := range entries {
		gotOrder[i] = e.Alias + ":" + e.Name
	}
	if !slices.Equal(gotOrder, wantOrder) {
		t.Fatalf("Catalog.Tunnels order = %v, want %v", gotOrder, wantOrder)
	}

	// HostTunnelNames returns valid names for unique host and empty for missing/ambiguous.
	if names := c.HostTunnelNames("prod-db"); !slices.Equal(names, []string{"db", "web-1", "socks_5"}) {
		t.Fatalf("HostTunnelNames(prod-db) = %v", names)
	}
	if names := c.HostTunnelNames("missing"); len(names) != 0 {
		t.Fatalf("HostTunnelNames(missing) = %v", names)
	}

	// add --like must NOT copy tunnel.* metadata; cp MUST copy effective # sshc: line verbatim.
	likePlan, err := c.Plan(Request{Command: "add", Alias: "prod-db-2", LikeAlias: "prod-db", LikeSet: true})
	if err != nil {
		t.Fatal(err)
	}
	likeDoc := sc.ParseBytes("config", likePlan.After)
	likeCat := Index(&sc.ConfigTree{Root: likeDoc, Files: []*sc.Document{likeDoc}, Exists: true})
	likeBlk, err := likeCat.Find("prod-db-2")
	if err != nil {
		t.Fatalf("prod-db-2 not found in likePlan.After: %v", err)
	}
	if len(likeBlk.Tunnels) != 0 || !slices.Equal(likeBlk.Tags, []string{"prod"}) {
		t.Fatalf("add --like should copy only tags/group and NOT tunnel.*: tunnels=%+v tags=%v", likeBlk.Tunnels, likeBlk.Tags)
	}
	cpPlan, err := c.Plan(Request{Command: "cp", Alias: "prod-db", Target: "prod-db-copy"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(cpPlan.After), "tunnel.db=L:5432:localhost:5432") != 2 {
		t.Fatalf("cp should preserve tunnel metadata verbatim:\n%s", string(cpPlan.After))
	}
}

func TestInvalidTunnelMetadataProducesSingleWarning(t *testing.T) {
	badLines := []string{
		"# sshc: tunnel.=L:5432:localhost:5432",
		"# sshc: tunnel..db=L:5432:localhost:5432",
		"# sshc: tunnel.a.b=L:5432:localhost:5432",
		"# sshc: tunnel.-bad=D:1080",
		"# sshc: tunnel.db=X:5432:localhost:5432",
		"# sshc: tunnel.db=l:5432:localhost:5432",
		"# sshc: tunnel.db=L:0:localhost:5432",
		"# sshc: tunnel.db=D:1080:localhost:1080",
		"# sshc: tunnel.db=",
		"# sshc: tunnel.db=L:0:localhost:5432 tunnel.web=R:bad",
	}
	for _, line := range badLines {
		cfg := "# sshc: group=earlier\n" + line + "\nHost target\n    HostName 10.0.0.1\n"
		c := fixture(t, map[string]string{"config": cfg})
		b, err := c.Find("target")
		if err != nil {
			t.Fatalf("%s: Find err=%v", line, err)
		}
		if !b.InvalidMeta {
			t.Fatalf("%s: expected InvalidMeta=true", line)
		}
		if len(b.Tunnels) != 0 {
			t.Fatalf("%s: expected no valid tunnels, got %+v", line, b.Tunnels)
		}
		if b.Group != "" {
			t.Fatalf("%s: should not fall back to earlier candidate, got group=%q", line, b.Group)
		}
		invCount := 0
		for _, w := range c.Warnings {
			if w.Code == "invalid_meta" {
				invCount++
			}
		}
		if invCount != 1 {
			t.Fatalf("%s: expected exactly 1 invalid_meta warning, got %d (%+v)", line, invCount, c.Warnings)
		}
		if _, err := c.PlanTunnel(TunnelRequest{Command: "tunnel-add", Alias: "target", Name: "ok", Type: TunnelDynamic, Spec: "1080"}); !codeIs(err, "invalid_meta") {
			t.Fatalf("%s: tunnel-add expected invalid_meta, got %v", line, err)
		}
		if _, err := c.PlanTunnel(TunnelRequest{Command: "tunnel-rm", Alias: "target", Name: "db"}); !codeIs(err, "invalid_meta") {
			t.Fatalf("%s: tunnel-rm expected invalid_meta, got %v", line, err)
		}
	}
}

func TestPlanTunnelLosslessRoundTripUndoAndBackup(t *testing.T) {
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	t.Setenv("XDG_STATE_HOME", stateDir)
	sshDir := filepath.Join(dir, "ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}

	realTarget := filepath.Join(dir, "real_config")
	original := "\ufeff# header\r\n# sshc: tags=prod x.owner=ops\r\n# keep comment\r\nHost prod-db\r\n    HostName 10.0.1.10\r\n    User admin # inline\r\n\r\nHost other\r\n    HostName 10.0.1.99\r\n"
	if err := os.WriteFile(realTarget, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(sshDir, "config")
	linked := false
	if err := os.Symlink(realTarget, cfgPath); err == nil {
		linked = true
	} else if runtime.GOOS == "windows" {
		if err := os.WriteFile(cfgPath, []byte(original), 0o600); err != nil {
			t.Fatal(err)
		}
		realTarget = cfgPath
	} else {
		t.Fatal(err)
	}

	loadCat := func() *Catalog {
		t.Helper()
		tree, err := sc.LoadFile(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		return Index(tree)
	}

	// 1. Add tunnel preset db.
	c := loadCat()
	res, err := c.PlanTunnel(TunnelRequest{
		Command: "tunnel-add",
		Alias:   "prod-db",
		Name:    "db",
		Type:    TunnelLocal,
		Spec:    "5432:localhost:5432",
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Overwritten {
		t.Fatal("expected Overwritten=false on first add")
	}
	want1 := "\ufeff# header\r\n# sshc: tags=prod x.owner=ops tunnel.db=L:5432:localhost:5432\r\n# keep comment\r\nHost prod-db\r\n    HostName 10.0.1.10\r\n    User admin # inline\r\n\r\nHost other\r\n    HostName 10.0.1.99\r\n"
	if string(res.Plan.After) != want1 {
		t.Fatalf("after add:\ngot:  %q\nwant: %q", string(res.Plan.After), want1)
	}
	if err := res.Plan.Capture(); err != nil {
		t.Fatal(err)
	}
	// Dry-run diff does not modify disk or create backups.
	if diff := res.Plan.Diff(); !strings.Contains(diff, "+# sshc: tags=prod x.owner=ops tunnel.db=L:5432:localhost:5432") {
		t.Fatalf("unexpected diff:\n%s", diff)
	}
	if _, err := os.Stat(stateDir); !os.IsNotExist(err) {
		t.Fatalf("dry-run should not create state dir: %v", err)
	}
	if got, _ := os.ReadFile(realTarget); string(got) != original {
		t.Fatal("dry-run modified config")
	}

	res.Plan.Verify = VerifyOptions{Disabled: true}
	backup1, err := res.Plan.Commit()
	if err != nil {
		t.Fatal(err)
	}
	wantBackupDir := filepath.Join(stateDir, "sshc", "backups")
	if resolved, err := filepath.EvalSymlinks(wantBackupDir); err == nil {
		wantBackupDir = resolved
	}
	gotBackup1 := backup1
	if resolved, err := filepath.EvalSymlinks(gotBackup1); err == nil {
		gotBackup1 = resolved
	}
	if !strings.HasPrefix(gotBackup1, wantBackupDir+string(filepath.Separator)) {
		t.Fatalf("backup outside XDG_STATE_HOME/sshc/backups: %s (want under %s)", gotBackup1, wantBackupDir)
	}
	if linked {
		if target, err := os.Readlink(cfgPath); err != nil || target != realTarget {
			t.Fatalf("symlink broken after commit: %q %v", target, err)
		}
	}

	// 2. Duplicate add without --force -> tunnel_exists.
	c = loadCat()
	if _, err := c.PlanTunnel(TunnelRequest{
		Command: "tunnel-add",
		Alias:   "prod-db",
		Name:    "db",
		Type:    TunnelLocal,
		Spec:    "5432:localhost:5432",
	}); !codeIs(err, "tunnel_exists") {
		t.Fatalf("expected tunnel_exists, got %v", err)
	}

	// 3. --force with identical spec -> no-op (changed=false, overwritten=false).
	noop, err := c.PlanTunnel(TunnelRequest{
		Command: "tunnel-add",
		Alias:   "prod-db",
		Name:    "db",
		Type:    TunnelLocal,
		Spec:    "5432:localhost:5432",
		Force:   true,
	})
	if err != nil || noop.Overwritten || !bytes.Equal(noop.Plan.Before, noop.Plan.After) {
		t.Fatalf("expected no-op on identical --force: err=%v overwritten=%v", err, noop.Overwritten)
	}
	if err := noop.Plan.Capture(); err != nil {
		t.Fatal(err)
	}
	if bkp, err := noop.Plan.Commit(); err != nil || bkp != "" {
		t.Fatalf("no-op commit should write nothing: bkp=%q err=%v", bkp, err)
	}

	// 4. --force with new spec -> overwrites in place.
	ov, err := c.PlanTunnel(TunnelRequest{
		Command: "tunnel-add",
		Alias:   "prod-db",
		Name:    "db",
		Type:    TunnelLocal,
		Spec:    "15432:localhost:5432",
		Force:   true,
	})
	if err != nil || !ov.Overwritten {
		t.Fatalf("expected Overwritten=true, got err=%v ov=%+v", err, ov)
	}
	if err := ov.Plan.Capture(); err != nil {
		t.Fatal(err)
	}
	ov.Plan.Verify = VerifyOptions{Disabled: true}
	if _, err := ov.Plan.Commit(); err != nil {
		t.Fatal(err)
	}

	// 5. Undo restores previous tunnel spec, second undo restores original byte-for-byte.
	c = loadCat()
	u1, err := c.UndoPlan()
	if err != nil || u1.Capture() != nil {
		t.Fatalf("undo1 plan/capture: %v", err)
	}
	u1.Verify = VerifyOptions{Disabled: true}
	if _, err := u1.Commit(); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(realTarget); string(got) != want1 {
		t.Fatalf("after undo1:\ngot:  %q\nwant: %q", string(got), want1)
	}

	// 6. Remove db restores original byte-for-byte!
	c = loadCat()
	rmRes, err := c.PlanTunnel(TunnelRequest{Command: "tunnel-rm", Alias: "prod-db", Name: "db"})
	if err != nil || rmRes.Plan.Capture() != nil {
		t.Fatalf("rm plan/capture: %v", err)
	}
	rmRes.Plan.Verify = VerifyOptions{Disabled: true}
	if _, err := rmRes.Plan.Commit(); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(realTarget); string(got) != original {
		t.Fatalf("after tunnel-rm:\ngot:  %q\nwant: %q", string(got), original)
	}

	// 7. Removing again -> tunnel_not_found.
	c = loadCat()
	if _, err := c.PlanTunnel(TunnelRequest{Command: "tunnel-rm", Alias: "prod-db", Name: "db"}); !codeIs(err, "tunnel_not_found") {
		t.Fatalf("expected tunnel_not_found, got %v", err)
	}

	// 8. Concurrent modification detection.
	addAgain, err := c.PlanTunnel(TunnelRequest{Command: "tunnel-add", Alias: "prod-db", Name: "socks", Type: TunnelDynamic, Spec: "1080"})
	if err != nil || addAgain.Plan.Capture() != nil {
		t.Fatalf("plan/capture: %v", err)
	}
	external := original + "# external edit\r\n"
	if err := os.WriteFile(realTarget, []byte(external), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := addAgain.Plan.Commit(); !codeIs(err, "concurrent_modification") {
		t.Fatalf("expected concurrent_modification, got %v", err)
	}
	if got, _ := os.ReadFile(realTarget); string(got) != external {
		t.Fatal("concurrent_modification must preserve external edit")
	}
}

func TestPlanTunnelLastKeyClearAndMultiAliasSplit(t *testing.T) {
	// Removing last metadata key removes effective and shadowed duplicate # sshc: lines, keeping ordinary comments.
	c := fixture(t, map[string]string{
		"config": "# sshc: tags=shadow\r\n# keep\r\n# sshc: tunnel.db=L:5432:localhost:5432\r\nHost solo\r\n    HostName 10.0.0.1\r\n",
	})
	res, err := c.PlanTunnel(TunnelRequest{Command: "tunnel-rm", Alias: "solo", Name: "db"})
	if err != nil {
		t.Fatal(err)
	}
	if string(res.Plan.After) != "# keep\r\nHost solo\r\n    HostName 10.0.0.1\r\n" {
		t.Fatalf("clear last tunnel key:\ngot:  %q", string(res.Plan.After))
	}

	// Shared block protection, --all-aliases, --split on concrete multi-alias, and --split rejected on wildcard/negated.
	sharedCfg := "# sshc: tags=prod tunnel.db=L:5432:localhost:5432\nHost web-1 web-2\n    HostName 10.0.1.1\nHost api api-*\n    HostName 10.0.1.2\n"
	c = fixture(t, map[string]string{"config": sharedCfg})
	if _, err := c.PlanTunnel(TunnelRequest{Command: "tunnel-add", Alias: "web-1", Name: "redis", Type: TunnelLocal, Spec: "6379:localhost:6379"}); !codeIs(err, "multi_alias_block") {
		t.Fatalf("expected multi_alias_block, got %v", err)
	}
	if _, err := c.PlanTunnel(TunnelRequest{Command: "tunnel-add", Alias: "web-1", Name: "redis", Type: TunnelLocal, Spec: "6379:localhost:6379", Split: true, AllAliases: true}); !codeIs(err, "invalid_usage") {
		t.Fatalf("expected invalid_usage for --split + --all-aliases, got %v", err)
	}
	if _, err := c.PlanTunnel(TunnelRequest{Command: "tunnel-add", Alias: "api", Name: "redis", Type: TunnelLocal, Spec: "6379:localhost:6379", Split: true}); !codeIs(err, "invalid_usage") {
		t.Fatalf("expected invalid_usage for --split on wildcard block, got %v", err)
	}

	allRes, err := c.PlanTunnel(TunnelRequest{Command: "tunnel-add", Alias: "web-1", Name: "redis", Type: TunnelLocal, Spec: "6379:localhost:6379", AllAliases: true})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(allRes.Plan.After), "# sshc: tags=prod tunnel.db=L:5432:localhost:5432 tunnel.redis=L:6379:localhost:6379\nHost web-1 web-2\n") {
		t.Fatalf("--all-aliases mismatch:\n%s", string(allRes.Plan.After))
	}

	splitAdd, err := c.PlanTunnel(TunnelRequest{Command: "tunnel-add", Alias: "web-1", Name: "redis", Type: TunnelLocal, Spec: "6379:localhost:6379", Split: true})
	if err != nil {
		t.Fatal(err)
	}
	wantSplitAdd := "# sshc: tags=prod tunnel.db=L:5432:localhost:5432\nHost web-2\n    HostName 10.0.1.1\n# sshc: tags=prod tunnel.db=L:5432:localhost:5432 tunnel.redis=L:6379:localhost:6379\nHost web-1\n    HostName 10.0.1.1\nHost api api-*\n    HostName 10.0.1.2\n"
	if string(splitAdd.Plan.After) != wantSplitAdd {
		t.Fatalf("--split add mismatch:\ngot:\n%q\nwant:\n%q", string(splitAdd.Plan.After), wantSplitAdd)
	}

	splitRm, err := c.PlanTunnel(TunnelRequest{Command: "tunnel-rm", Alias: "web-1", Name: "db", Split: true})
	if err != nil {
		t.Fatal(err)
	}
	wantSplitRm := "# sshc: tags=prod tunnel.db=L:5432:localhost:5432\nHost web-2\n    HostName 10.0.1.1\n# sshc: tags=prod\nHost web-1\n    HostName 10.0.1.1\nHost api api-*\n    HostName 10.0.1.2\n"
	if string(splitRm.Plan.After) != wantSplitRm {
		t.Fatalf("--split rm mismatch:\ngot:\n%q\nwant:\n%q", string(splitRm.Plan.After), wantSplitRm)
	}
}

func FuzzParseTunnelSpec(f *testing.F) {
	seeds := []struct {
		typ  string
		spec string
	}{
		{"L", "5432:localhost:5432"},
		{"L", "127.0.0.1:5432:localhost:5432"},
		{"L", "[::1]:5432:[::1]:5432"},
		{"L", "*:5432:db.internal:5432"},
		{"L", ":5432:localhost:5432"},
		{"R", "8080:localhost:3000"},
		{"D", "1080"},
		{"D", "[::1]:1080"},
		{"L", "/tmp/a.sock:/tmp/b.sock"},
		{"L", "0:localhost:5432"},
		{"D", "1080:localhost:1080"},
		{"X", "5432:localhost:5432"},
	}
	for _, s := range seeds {
		f.Add(s.typ, s.spec)
	}
	f.Fuzz(func(t *testing.T, typ, spec string) {
		got, err := ParseTunnelSpec(TunnelType(typ), spec)
		if err != nil {
			return
		}
		if got != spec {
			t.Fatalf("ParseTunnelSpec(%q, %q) altered spec to %q", typ, spec, got)
		}
		// Any accepted spec must round-trip cleanly through # sshc: metadata encoding and parsing.
		key := TunnelMetaKey("fuzz1")
		val := EncodeTunnelValue(TunnelType(typ), got)
		encoded := encodeField(key, val)
		fields, ok := parseMetadata(metaPrefix + " " + encoded)
		if !ok || len(fields) != 1 {
			t.Fatalf("metadata round-trip failed for %q", encoded)
		}
		tm, err := ParseTunnelMetaField(fields[0].key, fields[0].value)
		if err != nil || tm.Name != "fuzz1" || string(tm.Type) != typ || tm.Spec != got {
			t.Fatalf("ParseTunnelMetaField round-trip mismatch: %+v err=%v", tm, err)
		}
	})
}
