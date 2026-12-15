package hosts

import "testing"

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
