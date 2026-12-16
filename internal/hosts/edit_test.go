package hosts

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	sc "github.com/bestony/sshc/internal/sshconfig"
)

func TestInspectBlockAndValidation(t *testing.T) {
	c := fixture(t, map[string]string{
		"config": "Include extra\n# sshc: tags=prod,db group=work\nHost web-1 web-2\n    HostName 10.0.1.10\n    Port 22\nHost wild-1 web-*\n    HostName 10.0.1.20\nHost dup\n",
		"extra":  "Host db-main\n    HostName db.internal\n    IdentityFile ~/.ssh/a\n    IdentityFile ~/.ssh/b\n    UnknownOpt keepme\nHost dup\n",
	})

	info, err := c.InspectBlock("web-1")
	if err != nil {
		t.Fatal(err)
	}
	if !info.Shared || !info.Splittable || info.Group != "work" || !slices.Equal(info.Tags, []string{"prod", "db"}) {
		t.Fatalf("unexpected web-1 BlockInfo: %+v", info)
	}
	if len(info.Directives) != 2 || info.Directives[0].CanonicalKey != "HostName" || info.Directives[1].CanonicalKey != "Port" {
		t.Fatalf("unexpected web-1 directives: %+v", info.Directives)
	}

	wild, err := c.InspectBlock("wild-1")
	if err != nil {
		t.Fatal(err)
	}
	if !wild.Shared || wild.Splittable {
		t.Fatalf("expected wild-1 shared=true splittable=false, got %+v", wild)
	}

	db, err := c.InspectBlock("db-main")
	if err != nil {
		t.Fatal(err)
	}
	if db.Shared || db.Splittable || len(db.Directives) != 4 || !db.Directives[3].Unknown {
		t.Fatalf("unexpected db-main BlockInfo: %+v", db)
	}
	if !c.HasAlias("db-main") || c.HasAlias("missing") {
		t.Fatal("HasAlias mismatch")
	}

	if _, err := c.InspectBlock("dup"); !codeIs(err, "ambiguous_host") {
		t.Fatalf("expected ambiguous_host, got %v", err)
	}
	if _, err := c.InspectBlock("missing"); !codeIs(err, "host_not_found") {
		t.Fatalf("expected host_not_found, got %v", err)
	}

	// Validation helpers match CLI rules.
	for _, bad := range []string{"", "-opt", "web*", "a b", "bad#alias", "x\ny", "!neg"} {
		if err := ValidateAlias(bad); !codeIs(err, "invalid_usage") {
			t.Fatalf("ValidateAlias(%q) = %v, want invalid_usage", bad, err)
		}
	}
	if err := ValidateAlias("prod-web-1"); err != nil {
		t.Fatalf("ValidateAlias valid failed: %v", err)
	}
	for _, bad := range []string{"", "a,b", "bad\ntag"} {
		if err := ValidateTag(bad); !codeIs(err, "invalid_value") {
			t.Fatalf("ValidateTag(%q) = %v, want invalid_value", bad, err)
		}
	}
	if err := ValidateTag("prod"); err != nil {
		t.Fatal(err)
	}
	if err := ValidateGroup("Work_Team-1"); err != nil {
		t.Fatal(err)
	}
	if err := ValidateGroup(""); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"work team", "bad\ngroup", "工作组"} {
		if err := ValidateGroup(bad); !codeIs(err, "invalid_value") {
			t.Fatalf("ValidateGroup(%q) = %v, want invalid_value", bad, err)
		}
	}
	if s, err := ValidateSetting(Setting{Key: "serveraliveinterval", Value: "60"}, false, false); err != nil || s.Key != "ServerAliveInterval" {
		t.Fatalf("ValidateSetting canonicalize = %+v, %v", s, err)
	}
	for _, bad := range []Setting{
		{Key: "Host", Value: "x"},
		{Key: "Include", Value: "foo"},
		{Key: "Match", Value: "all"},
		{Key: "NotAKeyword", Value: "1"},
		{Key: "Port", Value: "0"},
		{Key: "Port", Value: "65536"},
		{Key: "Port", Value: "abc"},
		{Key: "User", Value: "root # inline"},
		{Key: "User", Value: "a\nb"},
	} {
		if _, err := ValidateSetting(bad, false, false); err == nil {
			t.Fatalf("expected error for setting %+v", bad)
		}
	}
}

func TestPlanEditAtomicRoundTripAndSplit(t *testing.T) {
	extraBefore := "\ufeff# sshc: tags=prod,db group=work\r\n" +
		"Host db-main\r\n" +
		"  HostName db.internal\r\n" +
		"  User admin\r\n" +
		"  Port 22  # keep comment\r\n" +
		"  IdentityFile ~/.ssh/id_a\r\n" +
		"  IdentityFile ~/.ssh/id_b\r\n" +
		"  Compression yes\r\n" +
		"  # keep indented comment\r\n" +
		"  UnknownOpt raw-val\r\n"
	c := fixture(t, map[string]string{
		"config": "Include extra\n",
		"extra":  extraBefore,
	})
	extraPath := filepath.Join(filepath.Dir(c.Tree.RootPath), "extra")

	info, err := c.InspectBlock("db-main")
	if err != nil {
		t.Fatal(err)
	}
	// Indices: 0=HostName, 1=User, 2=Port, 3=IdentityFile(a), 4=IdentityFile(b), 5=Compression, 6=UnknownOpt
	if len(info.Directives) != 7 {
		t.Fatalf("directives = %+v", info.Directives)
	}

	// 1. No-op edit produces empty diff and zero writes.
	noopPlan, err := c.PlanEdit(EditRequest{
		Alias: "db-main",
		Changes: []DirectiveChange{
			{Index: 2, Op: PatchUpdate, Value: "22"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if noopPlan.Diff() != "" {
		t.Fatalf("expected empty diff for no-op, got:\n%s", noopPlan.Diff())
	}
	if err := noopPlan.Capture(); err != nil {
		t.Fatal(err)
	}
	if backup, err := noopPlan.Commit(); err != nil || backup != "" {
		t.Fatalf("no-op commit wrote backup=%q err=%v", backup, err)
	}

	// 2. Combined update + delete + add in one atomic plan, preserving BOM, CRLF, comments, both IdentityFiles, unknown directive.
	plan, err := c.PlanEdit(EditRequest{
		Alias: "db-main",
		Changes: []DirectiveChange{
			{Index: 2, Op: PatchUpdate, Value: "2223"},
			{Index: 5, Op: PatchDelete},
		},
		Add: []Setting{
			{Key: "serveraliveinterval", Value: "60"},
			{Key: "ForwardAgent", Value: "yes"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	diff := plan.Diff()
	for _, want := range []string{"-  Port 22  # keep comment", "+  Port 2223  # keep comment", "-  Compression yes", "+  ServerAliveInterval 60", "+  ForwardAgent yes"} {
		if !strings.Contains(diff, want) {
			t.Fatalf("diff missing %q:\n%s", want, diff)
		}
	}
	// Preview (without Commit) leaves file untouched.
	diskBefore, _ := os.ReadFile(extraPath)
	if string(diskBefore) != extraBefore {
		t.Fatal("preview modified disk")
	}

	if err := plan.Capture(); err != nil {
		t.Fatal(err)
	}
	plan.Verify = VerifyOptions{Disabled: true}
	backup, err := plan.Commit()
	if err != nil || backup == "" {
		t.Fatalf("commit failed: backup=%q err=%v", backup, err)
	}
	wantAfter := "\ufeff# sshc: tags=prod,db group=work\r\n" +
		"Host db-main\r\n" +
		"  HostName db.internal\r\n" +
		"  User admin\r\n" +
		"  Port 2223  # keep comment\r\n" +
		"  IdentityFile ~/.ssh/id_a\r\n" +
		"  IdentityFile ~/.ssh/id_b\r\n" +
		"  # keep indented comment\r\n" +
		"  UnknownOpt raw-val\r\n" +
		"  ServerAliveInterval 60\r\n" +
		"  ForwardAgent yes\r\n"
	diskAfter, _ := os.ReadFile(extraPath)
	if string(diskAfter) != wantAfter {
		t.Fatalf("after mismatch:\ngot:  %q\nwant: %q", string(diskAfter), wantAfter)
	}

	// Single undo restores byte-for-byte original.
	undo, err := reload(t).UndoPlan()
	if err != nil {
		t.Fatal(err)
	}
	if err := undo.Capture(); err != nil {
		t.Fatal(err)
	}
	undo.Verify = VerifyOptions{Disabled: true}
	if _, err := undo.Commit(); err != nil {
		t.Fatal(err)
	}
	restored, _ := os.ReadFile(extraPath)
	if !bytes.Equal(restored, []byte(extraBefore)) {
		t.Fatalf("undo did not restore byte-for-byte:\ngot:  %q\nwant: %q", string(restored), extraBefore)
	}
}

func TestPlanEditMultiAliasAndEndsInMetadataGuard(t *testing.T) {
	c := fixture(t, map[string]string{
		"config": "# sshc: tags=prod group=work desc=\"web tier\" knock=tcp:7000 auth=password x-id=42\n" +
			"Host web-1 web-2\n" +
			"    HostName 10.0.1.10\n" +
			"    Port 22\n" +
			"Host wild-1 web-*\n" +
			"    HostName 10.0.1.20\n" +
			"Host solo\n" +
			"    # sshc: orphan=1\n" +
			"    Port 22\n" +
			"Host next\n" +
			"    HostName 10.0.1.30\n",
	})

	// Shared without Split/AllAliases fails with multi_alias_block.
	if _, err := c.PlanEdit(EditRequest{
		Alias:   "web-1",
		Changes: []DirectiveChange{{Index: 1, Op: PatchUpdate, Value: "2222"}},
	}); !codeIs(err, "multi_alias_block") {
		t.Fatalf("expected multi_alias_block, got %v", err)
	}

	// Wildcard block rejects Split with invalid_usage.
	if _, err := c.PlanEdit(EditRequest{
		Alias:   "wild-1",
		Split:   true,
		Changes: []DirectiveChange{{Index: 0, Op: PatchUpdate, Value: "10.0.1.21"}},
	}); !codeIs(err, "invalid_usage") {
		t.Fatalf("expected invalid_usage for wildcard split, got %v", err)
	}

	// Concrete multi-alias split copies organizational metadata (tags/group/desc) and active knock metadata, not auth/custom fields.
	splitPlan, err := c.PlanEdit(EditRequest{
		Alias:   "web-1",
		Split:   true,
		Changes: []DirectiveChange{{Index: 1, Op: PatchUpdate, Value: "2222"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	afterSplit := string(splitPlan.After)
	if !strings.Contains(afterSplit, "Host web-2\n    HostName 10.0.1.10\n    Port 22\n") {
		t.Fatalf("split broke remaining alias block:\n%s", afterSplit)
	}
	if !strings.Contains(afterSplit, "# sshc: tags=prod group=work desc=\"web tier\" knock=tcp:7000\nHost web-1\n    HostName 10.0.1.10\n    Port 2222\n") {
		t.Fatalf("split metadata or new block mismatch:\n%s", afterSplit)
	}

	// Deleting last directive of solo before Host next preserves blank separation so orphan # sshc: doesn't attach to Host next.
	soloPlan, err := c.PlanEdit(EditRequest{
		Alias:   "solo",
		Changes: []DirectiveChange{{Index: 0, Op: PatchDelete}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(soloPlan.After), "# sshc: orphan=1\n\nHost next\n") {
		t.Fatalf("endsInMetadata guard failed:\n%s", string(soloPlan.After))
	}
}

func TestAddTargetFileIncludeTreeBackupAndConcurrency(t *testing.T) {
	// 1. Empty HOME allows --file ~/.ssh/config and rejects outside-tree files; undo removes created config.
	emptyHome := t.TempDir()
	t.Setenv("HOME", emptyHome)
	t.Setenv("USERPROFILE", emptyHome)
	t.Setenv("XDG_STATE_HOME", filepath.Join(emptyHome, "state"))

	emptyTree, err := sc.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	emptyCat := Index(emptyTree)

	if _, err := emptyCat.Plan(Request{
		Command:       "add",
		Alias:         "demo",
		TargetFile:    filepath.Join(emptyHome, "outside.conf"),
		TargetFileSet: true,
	}); !codeIs(err, "invalid_value") {
		t.Fatalf("expected invalid_value for outside file on empty HOME, got %v", err)
	}

	pRoot, err := emptyCat.Plan(Request{
		Command:       "add",
		Alias:         "demo",
		TargetFile:    "~/.ssh/config",
		TargetFileSet: true,
		HomeDir:       emptyHome,
		Settings:      []Setting{{Key: "HostName", Value: "10.0.0.1"}},
	})
	if err != nil {
		t.Fatalf("add --file ~/.ssh/config on empty HOME failed: %v", err)
	}
	if err := pRoot.Capture(); err != nil {
		t.Fatal(err)
	}
	if _, err := pRoot.Commit(); err != nil {
		t.Fatal(err)
	}
	rootCfgPath := filepath.Join(emptyHome, ".ssh", "config")
	if _, err := os.Stat(rootCfgPath); err != nil {
		t.Fatalf("expected ~/.ssh/config created: %v", err)
	}
	treeAfterCreate, err := sc.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	undoRoot, err := Index(treeAfterCreate).UndoPlan()
	if err != nil {
		t.Fatal(err)
	}
	if err := undoRoot.Capture(); err != nil {
		t.Fatal(err)
	}
	if _, err := undoRoot.Commit(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(rootCfgPath); !os.IsNotExist(err) {
		t.Fatalf("undo did not delete newly created ~/.ssh/config: %v", err)
	}

	// 2. Include tree with glob new file (missing parent dir), conditional Include, validation errors,
	//    concurrent modification, and backup directory overlap guard.
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))

	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatal(err)
	}
	rootPath := filepath.Join(sshDir, "config")
	rootContent := "Include config.d/*\n" +
		"Host web-1\n" +
		"    HostName 10.0.1.11\n" +
		"    User deploy\n" +
		"Host special\n" +
		"    Include cond.d/*\n"
	if err := os.WriteFile(rootPath, []byte(rootContent), 0600); err != nil {
		t.Fatal(err)
	}
	tree, err := sc.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	cat := Index(tree)

	// Reject empty, whitespace, control char, existing dir, outside tree, dot-hidden file.
	for _, bad := range []string{"", "   ", "bad\npath", sshDir, filepath.Join(home, "outside.conf"), filepath.Join(sshDir, "config.d", ".hidden")} {
		_, err := cat.Plan(Request{Command: "add", Alias: "bad-1", TargetFile: bad, TargetFileSet: true, HomeDir: home})
		if !codeIs(err, "invalid_value") {
			t.Fatalf("TargetFile %q expected invalid_value, got %v", bad, err)
		}
	}

	// New file matching Include config.d/* with missing parent dir creates dir/file and undo deletes it.
	newTarget := filepath.Join(sshDir, "config.d", "apps.conf")
	pNew, err := cat.Plan(Request{
		Command:       "add",
		Alias:         "web-2",
		LikeAlias:     "web-1",
		LikeSet:       true,
		TargetFile:    "~/.ssh/config.d/apps.conf",
		TargetFileSet: true,
		HomeDir:       home,
		Settings:      []Setting{{Key: "HostName", Value: "10.0.1.12"}},
	})
	if err != nil {
		t.Fatalf("add --like --file new glob target: %v", err)
	}
	if pNew.Existed || len(pNew.Warnings) != 0 {
		t.Fatalf("unexpected new file plan: existed=%v warnings=%+v", pNew.Existed, pNew.Warnings)
	}
	if err := pNew.Capture(); err != nil {
		t.Fatal(err)
	}
	if _, err := pNew.Commit(); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(newTarget); err != nil || !strings.Contains(string(got), "Host web-2\n    HostName 10.0.1.12\n    User deploy\n") {
		t.Fatalf("new target mismatch: %q %v", string(got), err)
	}
	// Root file stayed byte-for-byte untouched.
	if gotRoot, _ := os.ReadFile(rootPath); string(gotRoot) != rootContent {
		t.Fatalf("root file modified when writing --file target")
	}

	// Concurrent modification on newly written file triggers concurrent_modification.
	tree2, err := sc.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	pConc, err := Index(tree2).Plan(Request{
		Command:       "add",
		Alias:         "web-3",
		TargetFile:    newTarget,
		TargetFileSet: true,
		HomeDir:       home,
		Settings:      []Setting{{Key: "HostName", Value: "10.0.1.13"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := pConc.Capture(); err != nil {
		t.Fatal(err)
	}
	external := "# external edit\n"
	if err := os.WriteFile(newTarget, []byte(external), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := pConc.Commit(); !codeIs(err, "concurrent_modification") {
		t.Fatalf("expected concurrent_modification, got %v", err)
	}
	if got, _ := os.ReadFile(newTarget); string(got) != external {
		t.Fatalf("external edit overwritten on concurrent_modification")
	}

	// Conditional Include emits conditional_include and co-emits with same_hostname.
	condTarget := filepath.Join(sshDir, "cond.d", "only.conf")
	tree3, err := sc.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	pCond, err := Index(tree3).Plan(Request{
		Command:       "add",
		Alias:         "web-cond",
		LikeAlias:     "web-1",
		LikeSet:       true,
		TargetFile:    condTarget,
		TargetFileSet: true,
		HomeDir:       home,
	})
	if err != nil {
		t.Fatalf("conditional include plan failed: %v", err)
	}
	if len(pCond.Warnings) != 2 || pCond.Warnings[0].Code != "same_hostname" || pCond.Warnings[1].Code != "conditional_include" {
		t.Fatalf("expected same_hostname + conditional_include, got %+v", pCond.Warnings)
	}

	// Backup dir overlapping target file's parent directory (outside ~/.ssh) is rejected with write_failed.
	extDir := filepath.Join(home, "extinc")
	if err := os.MkdirAll(extDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rootPath, []byte("Include "+filepath.ToSlash(extDir)+"/*\nHost web-1\n    HostName 10.0.1.11\n"), 0600); err != nil {
		t.Fatal(err)
	}
	treeExt, err := sc.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	pExt, err := Index(treeExt).Plan(Request{
		Command:       "add",
		Alias:         "ext-host",
		TargetFile:    filepath.Join(extDir, "new.conf"),
		TargetFileSet: true,
		HomeDir:       home,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := pExt.Capture(); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_STATE_HOME", extDir)
	if _, err := pExt.Commit(); !codeIs(err, "write_failed") {
		t.Fatalf("expected write_failed when backup overlaps Include target dir, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(extDir, "new.conf")); !os.IsNotExist(err) {
		t.Fatalf("target file created despite forbidden backup dir")
	}
}
