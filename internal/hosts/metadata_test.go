package hosts

import (
	"strings"
	"testing"
)

func TestMetadataFieldRoundTrip(t *testing.T) {
	for _, value := range []string{"prod,web servers", "工作组", "team \"A\"", "a\\b", "\\\"", ""} {
		raw := encodeField("x-owner", value)
		fields, ok := parseMetadata(metaPrefix + " tags=prod " + raw)
		if !ok || len(fields) != 2 || fields[1] != (metaField{"x-owner", value, raw}) {
			t.Fatalf("%q: %+v", raw, fields)
		}
	}
}

func TestMetadataBoundaries(t *testing.T) {
	c := fixture(t, map[string]string{
		"config": "# sshc: group=ignore\nInclude child\nHost root\n # sshc: group=old\n # sshc: tags=prod,db group=team\n # ordinary\nHost nas alias\n# sshc: group=ignore\n \t\nHost blank\n# sshc: group=ignore\nMatch all\nHost match\n# sshc: group=ignore\n User admin\nHost option\n# sshc: group=ignore",
		"child":  "# sshc: group=child\nHost included\n# sshc: group=orphan\n",
	})
	for alias, group := range map[string]string{"nas": "team", "alias": "team", "included": "child", "root": "", "blank": "", "match": "", "option": ""} {
		b, e := c.Find(alias)
		if e != nil || b.Group != group {
			t.Fatalf("%s: %+v %v", alias, b, e)
		}
	}
	if len(c.Warnings) != 1 || c.Warnings[0].Code != "duplicate_meta" || c.Warnings[0].Pos.Line != 4 {
		t.Fatal(c.Warnings)
	}
}

func TestInvalidMetadata(t *testing.T) {
	for _, bad := range []string{"", " broken", " group=a group=b", " group=\"unfinished", " group=\"bad\\q\"", " tags=a,,b", " 1key=x", " tags=\"prod\"extra"} {
		config := "# sshc: group=earlier\n# sshc:" + bad + "\nHost target\n"
		c := fixture(t, map[string]string{"config": config})
		b, e := c.Find("target")
		if e != nil || b.Group != "" || len(b.Tags) != 0 || len(c.Warnings) != 2 || c.Warnings[1].Code != "invalid_meta" || string(b.Doc.Bytes()) != config {
			t.Fatalf("%q: %+v %v", bad, c.Warnings, e)
		}
	}
}

func TestRemoveDuplicateCandidates(t *testing.T) {
	c := fixture(t, map[string]string{"config": "# sshc: group=old\n# keep\n # sshc: group=new\nHost target\n# after\nHost adjacent\n"})
	p, e := c.Plan(Request{Command: "rm", Alias: "target"})
	if e != nil || p.Lines != 3 || string(p.After) != "# keep\n# after\nHost adjacent\n" {
		t.Fatal(p, e)
	}
}

func TestMetaTokenValidationAndNormalization(t *testing.T) {
	for _, valid := range []string{"prod", "Prod.1", "web_2-a", "0", "A.B_C-9"} {
		if !IsValidMetaToken(valid) {
			t.Fatalf("expected valid token %q", valid)
		}
		gotTag, err := NormalizeTag(valid)
		if err != nil || gotTag != strings.ToLower(valid) {
			t.Fatalf("NormalizeTag(%q) = %q, %v", valid, gotTag, err)
		}
		gotGroup, err := ValidateGroupValue(valid)
		if err != nil || gotGroup != valid {
			t.Fatalf("ValidateGroupValue(%q) = %q, %v", valid, gotGroup, err)
		}
	}
	for _, invalid := range []string{"", " ", "two words", "a,b", "team\"A\"", "a\\b", "生产", "工作组", "a\nb", "a\tb", "a/b", "a:b"} {
		if IsValidMetaToken(invalid) {
			t.Fatalf("expected invalid token %q", invalid)
		}
		if _, err := NormalizeTag(invalid); err == nil {
			t.Fatalf("NormalizeTag(%q) expected error", invalid)
		}
		if _, err := ValidateGroupValue(invalid); err == nil {
			t.Fatalf("ValidateGroupValue(%q) expected error", invalid)
		}
	}
	// Read-only filter validators allow legacy hand-written values (spaces, quotes, Unicode, uppercase).
	for _, legacy := range []string{"Work Team", "Prod", "工作组", "team \"A\""} {
		if err := ValidateFilterTag(legacy); err != nil {
			t.Fatalf("ValidateFilterTag(%q) unexpected error: %v", legacy, err)
		}
		if err := ValidateFilterGroup(legacy); err != nil {
			t.Fatalf("ValidateFilterGroup(%q) unexpected error: %v", legacy, err)
		}
	}
	for _, badTag := range []string{"", "   ", "a,b", "a\nb", "a\tb"} {
		if err := ValidateFilterTag(badTag); err == nil {
			t.Fatalf("ValidateFilterTag(%q) expected error", badTag)
		}
	}
	for _, badGroup := range []string{"", "   ", "a\nb", "a\tb"} {
		if err := ValidateFilterGroup(badGroup); err == nil {
			t.Fatalf("ValidateFilterGroup(%q) expected error", badGroup)
		}
	}
}

func TestTagAndGroupLosslessPlans(t *testing.T) {
	// 1. First tag add inserts immediately above Host preserving BOM and CRLF.
	c := fixture(t, map[string]string{"config": "\ufeff# note\r\nHost web-1\r\n    HostName 10.0.0.1\r\n"})
	p, err := c.Plan(Request{Command: "tag", Alias: "web-1", AddTags: []string{"Prod", "web_1.0", "prod"}})
	if err != nil {
		t.Fatal(err)
	}
	want := "\ufeff# note\r\n# sshc: tags=prod,web_1.0\r\nHost web-1\r\n    HostName 10.0.0.1\r\n"
	if string(p.After) != want {
		t.Fatalf("insert tag:\ngot:  %q\nwant: %q", string(p.After), want)
	}

	// 2. Update preserves legacy tags verbatim, other keys, and ordinary comments, while removing case-insensitively.
	src := "# top\r\n# sshc: tags=\"Legacy,Old Tag\" group=\"Work Team\" x-owner=ops\r\n# middle\r\nHost web-1\r\n    Port 22\r\n"
	c = fixture(t, map[string]string{"config": src})
	p, err = c.Plan(Request{Command: "tag", Alias: "web-1", AddTags: []string{"Canary"}, RemoveTags: []string{"old tag"}})
	if err != nil {
		t.Fatal(err)
	}
	want = "# top\r\n# sshc: tags=Legacy,canary group=\"Work Team\" x-owner=ops\r\n# middle\r\nHost web-1\r\n    Port 22\r\n"
	if string(p.After) != want {
		t.Fatalf("update tag:\ngot:  %q\nwant: %q", string(p.After), want)
	}

	// 3. Idempotent no-op when adding existing (case-insensitive) or removing absent tag.
	p, err = c.Plan(Request{Command: "tag", Alias: "web-1", AddTags: []string{"legacy"}, RemoveTags: []string{"missing"}})
	if err != nil || string(p.After) != src {
		t.Fatalf("no-op tag changed file: err=%v after=%q", err, string(p.After))
	}

	// 4. Removing last metadata key clears effective and shadowed duplicate # sshc: lines, keeping ordinary comments.
	dupSrc := "# sshc: tags=shadow\r\n# keep\r\n# sshc: tags=prod\r\nHost web-1\r\n"
	c = fixture(t, map[string]string{"config": dupSrc})
	p, err = c.Plan(Request{Command: "tag", Alias: "web-1", RemoveTags: []string{"PROD"}})
	if err != nil || string(p.After) != "# keep\r\nHost web-1\r\n" {
		t.Fatalf("clear last tag: err=%v after=%q", err, string(p.After))
	}

	// 5. Group set preserves case, --unset clears legacy group and shadowed candidates, no-op stays identical.
	grpSrc := "# sshc: group=old\r\n# note\r\n# sshc: group=\"Work Team\"\r\nHost nas\r\n"
	c = fixture(t, map[string]string{"config": grpSrc})
	p, err = c.Plan(Request{Command: "group", Alias: "nas", UnsetGroup: true})
	if err != nil || string(p.After) != "# note\r\nHost nas\r\n" {
		t.Fatalf("unset legacy group: err=%v after=%q", err, string(p.After))
	}
	c = fixture(t, map[string]string{"config": "# note\r\nHost nas\r\n"})
	p, err = c.Plan(Request{Command: "group", Alias: "nas", Group: "Home_Lab-1", GroupSet: true})
	if err != nil || string(p.After) != "# note\r\n# sshc: group=Home_Lab-1\r\nHost nas\r\n" {
		t.Fatalf("set group: err=%v after=%q", err, string(p.After))
	}
	p, err = c.Plan(Request{Command: "group", Alias: "nas", UnsetGroup: true})
	if err != nil || string(p.After) != string(p.Before) {
		t.Fatalf("no-op unset group: err=%v after=%q", err, string(p.After))
	}

	// 6. Corrupted # sshc: line fails with invalid_meta on write without modifying bytes.
	c = fixture(t, map[string]string{"config": "# sshc: broken\nHost web-1\n"})
	for _, req := range []Request{
		{Command: "tag", Alias: "web-1", AddTags: []string{"prod"}},
		{Command: "group", Alias: "web-1", Group: "work", GroupSet: true},
	} {
		if _, err := c.Plan(req); !codeIs(err, "invalid_meta") {
			t.Fatalf("%s expected invalid_meta, got %v", req.Command, err)
		}
	}
}

func TestReadFullMetadataAndExtraKeys(t *testing.T) {
	cfg := strings.Join([]string{
		`# sshc: tags=prod,db group="Work Team" desc="Primary DB" auth=password knock=tcp:7000,udp:8000 knock-delay=200ms x-owner=ops x-env="tier 1" x-empty=""`,
		"Host db-main",
		"    HostName db.internal",
		"# sshc: knock=keyring",
		"Host kr-host",
		"    HostName 10.0.0.2",
		"# sshc: tags=bad,,item",
		"Host broken-host",
		"    HostName 10.0.0.3",
		"Host plain-host",
		"    HostName 10.0.0.4",
		"",
	}, "\n")
	c := fixture(t, map[string]string{"config": cfg})

	db, err := c.Find("db-main")
	if err != nil {
		t.Fatal(err)
	}
	if db.MetaLine == nil || *db.MetaLine != 1 {
		t.Fatalf("db.MetaLine = %v, want 1", db.MetaLine)
	}
	if db.Group != "Work Team" || db.Desc == nil || *db.Desc != "Primary DB" || db.Auth == nil || *db.Auth != "password" {
		t.Fatalf("db meta scalar mismatch: group=%q desc=%v auth=%v", db.Group, db.Desc, db.Auth)
	}
	if db.Knock == nil || db.Knock.Store != "config" || strings.Join(db.Knock.Sequence, ",") != "tcp:7000,udp:8000" || db.KnockDelay == nil || *db.KnockDelay != "200ms" {
		t.Fatalf("db knock mismatch: %+v %v", db.Knock, db.KnockDelay)
	}
	if len(db.Extra) != 3 || db.Extra["x-owner"] != "ops" || db.Extra["x-env"] != "tier 1" || db.Extra["x-empty"] != "" {
		t.Fatalf("db extra mismatch: %#v", db.Extra)
	}

	kr, err := c.Find("kr-host")
	if err != nil {
		t.Fatal(err)
	}
	if kr.MetaLine == nil || *kr.MetaLine != 4 || kr.Knock == nil || kr.Knock.Store != "keyring" || kr.Knock.Sequence != nil || len(kr.Extra) != 0 {
		t.Fatalf("kr mismatch: line=%v knock=%+v extra=%#v", kr.MetaLine, kr.Knock, kr.Extra)
	}

	broken, err := c.Find("broken-host")
	if err != nil {
		t.Fatal(err)
	}
	if !broken.InvalidMeta || broken.MetaLine != nil || broken.Desc != nil || broken.Auth != nil || broken.Knock != nil || broken.KnockDelay != nil || len(broken.Tags) != 0 || broken.Group != "" || broken.Extra == nil || len(broken.Extra) != 0 {
		t.Fatalf("broken meta should reset all fields: %+v", broken)
	}

	plain, err := c.Find("plain-host")
	if err != nil {
		t.Fatal(err)
	}
	if plain.MetaLine != nil || plain.Desc != nil || plain.Auth != nil || plain.Knock != nil || plain.Extra == nil || len(plain.Extra) != 0 {
		t.Fatalf("plain meta mismatch: %+v", plain)
	}
	if string(db.Doc.Bytes()) != cfg {
		t.Fatal("readMetadata modified document bytes")
	}
}

func TestValidateDescAndRoundTrip(t *testing.T) {
	for _, valid := range []string{"simple", "Primary API node", `生产 "A" \ path`, "node-1 (v2)"} {
		got, err := ValidateDesc(valid)
		if err != nil || got != valid {
			t.Fatalf("ValidateDesc(%q) = %q, %v", valid, got, err)
		}
		raw := encodeField("desc", got)
		fields, ok := parseMetadata(metaPrefix + " " + raw)
		if !ok || len(fields) != 1 || fields[0].key != "desc" || fields[0].value != valid {
			t.Fatalf("desc round-trip failed for %q -> %q (%+v)", valid, raw, fields)
		}
	}
	for _, invalid := range []string{"", "   ", "\t", "line1\nline2", "bad\rdesc", "null\x00byte"} {
		if _, err := ValidateDesc(invalid); !codeIs(err, "invalid_value") {
			t.Fatalf("ValidateDesc(%q) expected invalid_value, got %v", invalid, err)
		}
	}
}

func TestDottedMetadataKeysRoundTripAndRejection(t *testing.T) {
	line := "# sshc: tags=prod tunnel.db=L:5432:localhost:5432 x.team.owner=ops"
	fields, ok := parseMetadata(line)
	if !ok || len(fields) != 3 || fields[1].key != "tunnel.db" || fields[2].key != "x.team.owner" {
		t.Fatalf("dotted key parse failed: ok=%v fields=%+v", ok, fields)
	}
	for _, bad := range []string{
		"# sshc: .leading=x",
		"# sshc: trailing.=x",
		"# sshc: double..dot=x",
		"# sshc: tunnel.=L:5432:localhost:5432",
	} {
		if fields, ok := parseMetadata(bad); ok {
			t.Fatalf("expected parseMetadata(%q) to fail, got %+v", bad, fields)
		}
	}
}
