package hosts

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestPlanMoveLosslessAndInsertionPositions(t *testing.T) {
	t.Run("insert before Host * with prelude and preserve untouched bytes", func(t *testing.T) {
		srcContent := "Include config.d/*\n\n" +
			"# unrelated top comment\n\n" +
			"# note for web-1\n" +
			"# sshc: tags=prod,web group=work\n" +
			"Host web-1\n" +
			"  HostName 10.0.1.10\n" +
			"  Port = 2222  # inline comment\n" +
			"  UnknownOpt keep-me\n\n" +
			"# note for db-1\n" +
			"Host db-1\n" +
			"    HostName 10.0.1.20\n"
		dstContent := "Host existing\n    HostName 10.0.2.1\n\n# default block comment\nHost *\n    ServerAliveInterval 60\n"
		c := fixture(t, map[string]string{
			"config":        srcContent,
			"config.d/work": dstContent,
		})
		workPath := filepath.Join(filepath.Dir(c.Tree.RootPath), "config.d", "work")

		p, err := c.PlanMove(MoveRequest{Alias: "web-1", TargetFile: workPath})
		if err != nil {
			t.Fatalf("PlanMove failed: %v", err)
		}
		if !p.Changed {
			t.Fatal("expected Changed=true")
		}
		if len(p.Warnings) != 0 {
			t.Fatalf("unexpected warnings: %v", p.Warnings)
		}

		wantSrc := "Include config.d/*\n\n" +
			"# unrelated top comment\n\n" +
			"\n" +
			"# note for db-1\n" +
			"Host db-1\n" +
			"    HostName 10.0.1.20\n"
		if string(p.Source.After) != wantSrc {
			t.Fatalf("source after mismatch:\ngot:\n%q\nwant:\n%q", string(p.Source.After), wantSrc)
		}

		wantDst := "Host existing\n    HostName 10.0.2.1\n\n" +
			"# note for web-1\n" +
			"# sshc: tags=prod,web group=work\n" +
			"Host web-1\n" +
			"  HostName 10.0.1.10\n" +
			"  Port = 2222  # inline comment\n" +
			"  UnknownOpt keep-me\n" +
			"# default block comment\n" +
			"Host *\n    ServerAliveInterval 60\n"
		if string(p.Target.After) != wantDst {
			t.Fatalf("target after mismatch:\ngot:\n%q\nwant:\n%q", string(p.Target.After), wantDst)
		}

		wantSrcChanges := []ChangeOp{{Op: "remove_host", Lines: [2]int{5, 10}}}
		wantDstChanges := []ChangeOp{{Op: "add_host", Lines: [2]int{4, 9}}}
		if !slices.Equal(p.Source.Changes, wantSrcChanges) {
			t.Fatalf("source changes = %+v, want %+v", p.Source.Changes, wantSrcChanges)
		}
		if !slices.Equal(p.Target.Changes, wantDstChanges) {
			t.Fatalf("target changes = %+v, want %+v", p.Target.Changes, wantDstChanges)
		}
	})

	t.Run("insert before first Match block when Match precedes Host *", func(t *testing.T) {
		c := fixture(t, map[string]string{
			"config":        "Include config.d/*\nHost web-1\n    HostName 10.0.1.10\n",
			"config.d/work": "Host alpha\n    HostName 10.0.2.1\n# match comment\nMatch host *.corp\n    User ops\nHost *\n    Port 22\n",
		})
		workPath := filepath.Join(filepath.Dir(c.Tree.RootPath), "config.d", "work")
		p, err := c.PlanMove(MoveRequest{Alias: "web-1", TargetFile: workPath})
		if err != nil {
			t.Fatal(err)
		}
		wantDst := "Host alpha\n    HostName 10.0.2.1\nHost web-1\n    HostName 10.0.1.10\n# match comment\nMatch host *.corp\n    User ops\nHost *\n    Port 22\n"
		if string(p.Target.After) != wantDst {
			t.Fatalf("target after:\ngot:  %q\nwant: %q", string(p.Target.After), wantDst)
		}
		wantDstChanges := []ChangeOp{{Op: "add_host", Lines: [2]int{3, 4}}}
		if !slices.Equal(p.Target.Changes, wantDstChanges) {
			t.Fatalf("target changes = %+v, want %+v", p.Target.Changes, wantDstChanges)
		}
	})

	t.Run("append at EOF without Host * or Match and guard orphan metadata and missing EOF newline", func(t *testing.T) {
		c := fixture(t, map[string]string{
			"config":        "Include config.d/*\nHost web-1\n    HostName 10.0.1.10",
			"config.d/work": "Host alpha\n    HostName 10.0.2.1\n# sshc: tags=orphan",
		})
		workPath := filepath.Join(filepath.Dir(c.Tree.RootPath), "config.d", "work")
		p, err := c.PlanMove(MoveRequest{Alias: "web-1", TargetFile: workPath})
		if err != nil {
			t.Fatal(err)
		}
		wantDst := "Host alpha\n    HostName 10.0.2.1\n# sshc: tags=orphan\n\nHost web-1\n    HostName 10.0.1.10"
		if string(p.Target.After) != wantDst {
			t.Fatalf("target after:\ngot:  %q\nwant: %q", string(p.Target.After), wantDst)
		}
		wantDstChanges := []ChangeOp{{Op: "add_host", Lines: [2]int{5, 6}}}
		if !slices.Equal(p.Target.Changes, wantDstChanges) {
			t.Fatalf("target changes = %+v, want %+v", p.Target.Changes, wantDstChanges)
		}
	})

	t.Run("preserve UTF-8 BOM and CRLF/mixed line endings on both files", func(t *testing.T) {
		src := "\xef\xbb\xbf# note\r\n# sshc: tags=prod\r\nHost web-1\r\n    HostName 10.0.1.10\r\nHost keep\n    Port 22\n"
		dst := "\xef\xbb\xbf# defaults\r\nHost *\r\n    ServerAliveInterval 30\r\n"
		c := fixture(t, map[string]string{
			"config":        "Include config.d/*\n",
			"config.d/old":  src,
			"config.d/work": dst,
		})
		workPath := filepath.Join(filepath.Dir(c.Tree.RootPath), "config.d", "work")
		p, err := c.PlanMove(MoveRequest{Alias: "web-1", TargetFile: workPath})
		if err != nil {
			t.Fatal(err)
		}
		wantSrc := "\xef\xbb\xbfHost keep\n    Port 22\n"
		if string(p.Source.After) != wantSrc {
			t.Fatalf("source BOM/CRLF mismatch:\ngot:  %q\nwant: %q", string(p.Source.After), wantSrc)
		}
		wantDst := "\xef\xbb\xbf# note\r\n# sshc: tags=prod\r\nHost web-1\r\n    HostName 10.0.1.10\r\n# defaults\r\nHost *\r\n    ServerAliveInterval 30\r\n"
		if string(p.Target.After) != wantDst {
			t.Fatalf("target BOM/CRLF mismatch:\ngot:  %q\nwant: %q", string(p.Target.After), wantDst)
		}
		if strings.Count(string(p.Target.After), "\xef\xbb\xbf") != 1 {
			t.Fatalf("BOM leaked into middle of target: %q", string(p.Target.After))
		}
	})
}

func TestPlanMoveIncludeTreeMembership(t *testing.T) {
	c := fixture(t, map[string]string{
		"config": strings.Join([]string{
			"Include config.d/*",
			"Include literal.d/missing",
			"Include nested/base",
			"Match host *.corp",
			"    Include cond.d/*",
			"Host web-1",
			"    HostName 10.0.1.10",
		}, "\n") + "\n",
		"nested/base": "Include nested/sub/*\nHost sub-host\n    HostName 10.0.3.1\n",
	})
	sshDir := filepath.Dir(c.Tree.RootPath)

	// 1. Target outside Include tree -> invalid_value with target_not_included detail.
	outside := filepath.Join(t.TempDir(), "unlisted")
	_, err := c.PlanMove(MoveRequest{Alias: "web-1", TargetFile: outside})
	if !codeIs(err, "invalid_value") {
		t.Fatalf("expected invalid_value for outside target, got %v", err)
	}
	if !strings.Contains(err.Error(), "target_not_included:") {
		t.Fatalf("expected target_not_included detail, got %v", err)
	}

	// 2. Hidden dotfile excluded by OpenSSH glob `config.d/*` -> invalid_value.
	dotTarget := filepath.Join(sshDir, "config.d", ".hidden")
	if _, err := c.PlanMove(MoveRequest{Alias: "web-1", TargetFile: dotTarget}); !codeIs(err, "invalid_value") {
		t.Fatalf("expected invalid_value for dotfile under *, got %v", err)
	}

	// 3. Target pointing to an existing directory -> invalid_value.
	dirTarget := filepath.Join(sshDir, "config.d")
	if err := os.MkdirAll(dirTarget, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := c.PlanMove(MoveRequest{Alias: "web-1", TargetFile: dirTarget}); !codeIs(err, "invalid_value") {
		t.Fatalf("expected invalid_value for directory target, got %v", err)
	}

	// 4. Empty --file / empty --from -> invalid_value.
	if _, err := c.PlanMove(MoveRequest{Alias: "web-1", TargetFile: "   "}); !codeIs(err, "invalid_value") {
		t.Fatalf("expected invalid_value for blank --file, got %v", err)
	}
	if _, err := c.PlanMove(MoveRequest{Alias: "web-1", TargetFile: filepath.Join(sshDir, "config.d", "work"), FromSet: true, FromFile: ""}); !codeIs(err, "invalid_value") {
		t.Fatalf("expected invalid_value for empty --from, got %v", err)
	}

	// 5. Non-existent file matching glob `config.d/*` -> allowed, Existed=false.
	newGlob := filepath.Join(sshDir, "config.d", "work")
	p, err := c.PlanMove(MoveRequest{Alias: "web-1", TargetFile: newGlob})
	if err != nil {
		t.Fatalf("new glob target failed: %v", err)
	}
	if p.Target.Existed || !p.Changed || len(p.Warnings) != 0 {
		t.Fatalf("unexpected new glob plan: existed=%v changed=%v warnings=%v", p.Target.Existed, p.Changed, p.Warnings)
	}

	// 6. Non-existent file matching literal `Include literal.d/missing` -> allowed.
	litTarget := filepath.Join(sshDir, "literal.d", "missing")
	p, err = c.PlanMove(MoveRequest{Alias: "web-1", TargetFile: litTarget})
	if err != nil || p.Target.Existed || !p.Changed {
		t.Fatalf("literal missing target failed: plan=%+v err=%v", p, err)
	}

	// 7. Nested Include target `nested/sub/team` -> allowed.
	nestedTarget := filepath.Join(sshDir, "nested", "sub", "team")
	p, err = c.PlanMove(MoveRequest{Alias: "web-1", TargetFile: nestedTarget})
	if err != nil || !p.Changed {
		t.Fatalf("nested target failed: err=%v", err)
	}

	// 8. Move back from included file into root ~/.ssh/config -> allowed.
	p, err = c.PlanMove(MoveRequest{Alias: "sub-host", TargetFile: c.Tree.RootPath})
	if err != nil || !p.Changed || !p.Target.Existed {
		t.Fatalf("move back to root config failed: err=%v", err)
	}

	// 9. Conditional-only Include target -> allowed with conditional_include warning.
	condTarget := filepath.Join(sshDir, "cond.d", "corp")
	p, err = c.PlanMove(MoveRequest{Alias: "web-1", TargetFile: condTarget})
	if err != nil {
		t.Fatalf("conditional target failed: %v", err)
	}
	if !slices.Equal(p.Warnings, []string{"conditional_include"}) {
		t.Fatalf("expected conditional_include warning, got %v", p.Warnings)
	}
}

func TestPlanMoveFromSameFileMultiAliasAndSplit(t *testing.T) {
	c := fixture(t, map[string]string{
		"config": strings.Join([]string{
			"Include config.d/*",
			"# sshc: tags=prod group=work desc=\"web tier\" knock=tcp:7000 knock-delay=200ms auth=password x-owner=ops",
			"# shared comment",
			"Host web-1 web-2",
			"    HostName 10.0.1.10",
			"    ProxyCommand sshc proxy %n %h %p",
			"Host wild-1 web-*",
			"    HostName 10.0.1.20",
			"Host dup",
			"    HostName 10.0.1.30",
		}, "\n") + "\n",
		"config.d/old": strings.Join([]string{
			"Host dup",
			"    HostName 10.0.1.31",
			"Host dup-same",
			"    HostName 10.0.1.40",
			"Host dup-same",
			"    HostName 10.0.1.41",
		}, "\n") + "\n",
		"config.d/work": "Host existing\n    HostName 10.0.2.1\n",
	})
	sshDir := filepath.Dir(c.Tree.RootPath)
	oldPath := filepath.Join(sshDir, "config.d", "old")
	workPath := filepath.Join(sshDir, "config.d", "work")

	// Ambiguous without --from -> ambiguous_host listing both locations.
	if _, err := c.PlanMove(MoveRequest{Alias: "dup", TargetFile: workPath}); !codeIs(err, "ambiguous_host") {
		t.Fatalf("expected ambiguous_host, got %v", err)
	}

	// Disambiguated with --from -> moves only the block in config.d/old.
	p, err := c.PlanMove(MoveRequest{Alias: "dup", FromFile: oldPath, FromSet: true, TargetFile: workPath})
	if err != nil {
		t.Fatalf("disambiguated --from failed: %v", err)
	}
	if p.From != oldPath || !strings.Contains(string(p.Target.After), "10.0.1.31") {
		t.Fatalf("unexpected --from move: from=%s target=%q", p.From, string(p.Target.After))
	}

	// --from pointing to a file that doesn't define alias -> host_not_found.
	if _, err := c.PlanMove(MoveRequest{Alias: "dup", FromFile: workPath, FromSet: true, TargetFile: oldPath}); !codeIs(err, "host_not_found") {
		t.Fatalf("expected host_not_found for wrong --from, got %v", err)
	}

	// Same-file duplicate blocks even with --from -> ambiguous_host.
	if _, err := c.PlanMove(MoveRequest{Alias: "dup-same", FromFile: oldPath, FromSet: true, TargetFile: workPath}); !codeIs(err, "ambiguous_host") {
		t.Fatalf("expected ambiguous_host for intra-file duplicate, got %v", err)
	}

	// Target file already defines same alias (moving dup from old -> config) -> host_exists.
	if _, err := c.PlanMove(MoveRequest{Alias: "dup", FromFile: oldPath, FromSet: true, TargetFile: c.Tree.RootPath}); !codeIs(err, "host_exists") {
		t.Fatalf("expected host_exists, got %v", err)
	}

	// Same-file move -> Changed=false, empty changes, zero diff.
	noop, err := c.PlanMove(MoveRequest{Alias: "existing", TargetFile: workPath})
	if err != nil {
		t.Fatalf("same-file move failed: %v", err)
	}
	if noop.Changed || len(noop.Source.Changes) != 0 || len(noop.Target.Changes) != 0 || noop.CombinedDiff() != "" {
		t.Fatalf("expected no-op same-file plan, got changed=%v src=%+v dst=%+v", noop.Changed, noop.Source.Changes, noop.Target.Changes)
	}

	// Multi-alias without --split -> multi_alias_block.
	if _, err := c.PlanMove(MoveRequest{Alias: "web-1", TargetFile: workPath}); !codeIs(err, "multi_alias_block") {
		t.Fatalf("expected multi_alias_block, got %v", err)
	}

	// Wildcard multi-alias with --split -> invalid_usage.
	if _, err := c.PlanMove(MoveRequest{Alias: "wild-1", TargetFile: workPath, Split: true}); !codeIs(err, "invalid_usage") {
		t.Fatalf("expected invalid_usage for wildcard --split, got %v", err)
	}

	// Concrete multi-alias with --split: source rewrites Host line keeping prelude, target gets org + knock metadata.
	sp, err := c.PlanMove(MoveRequest{Alias: "web-1", TargetFile: workPath, Split: true})
	if err != nil {
		t.Fatalf("concrete --split failed: %v", err)
	}
	srcAfter := string(sp.Source.After)
	if !strings.Contains(srcAfter, "# sshc: tags=prod group=work desc=\"web tier\" knock=tcp:7000 knock-delay=200ms auth=password x-owner=ops\n# shared comment\nHost web-2\n    HostName 10.0.1.10\n") {
		t.Fatalf("split source corrupted:\n%s", srcAfter)
	}
	dstAfter := string(sp.Target.After)
	wantSplitBlock := "# sshc: tags=prod group=work desc=\"web tier\" knock=tcp:7000 knock-delay=200ms\nHost web-1\n    HostName 10.0.1.10\n    ProxyCommand sshc proxy %n %h %p\n"
	if !strings.Contains(dstAfter, wantSplitBlock) {
		t.Fatalf("split target mismatch:\ngot:\n%s\nwant substring:\n%s", dstAfter, wantSplitBlock)
	}
	if strings.Contains(dstAfter, "auth=password") || strings.Contains(dstAfter, "x-owner=ops") || strings.Contains(dstAfter, "# shared comment") {
		t.Fatalf("split target leaked non-split metadata or shared comment:\n%s", dstAfter)
	}
	if !slices.Equal(sp.Source.Changes, []ChangeOp{{Op: "remove_host", Lines: [2]int{4, 4}}}) {
		t.Fatalf("split source changes = %+v", sp.Source.Changes)
	}
	if !slices.Equal(sp.Target.Changes, []ChangeOp{{Op: "add_host", Lines: [2]int{3, 6}}}) {
		t.Fatalf("split target changes = %+v", sp.Target.Changes)
	}
}
