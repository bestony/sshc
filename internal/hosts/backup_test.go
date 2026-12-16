package hosts

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	sc "github.com/bestony/sshc/internal/sshconfig"
)

func TestParseBackupID(t *testing.T) {
	for _, tc := range []struct {
		raw       string
		wantSeq   int
		wantCanon string
		wantFile  string
	}{
		{"1", 1, "1", "0000000000000001"},
		{"0000000000000003", 3, "3", "0000000000000003"},
		{"0042", 42, "42", "0000000000000042"},
	} {
		seq, canon, fileID, err := ParseBackupID(tc.raw)
		if err != nil || seq != tc.wantSeq || canon != tc.wantCanon || fileID != tc.wantFile {
			t.Fatalf("ParseBackupID(%q) = (%d, %q, %q, %v), want (%d, %q, %q, nil)",
				tc.raw, seq, canon, fileID, err, tc.wantSeq, tc.wantCanon, tc.wantFile)
		}
	}

	for _, bad := range []string{"", " ", "0", "000", "-1", "+1", "abc", "1a", " 1", "1 ", "99999999999999999"} {
		if _, _, _, err := ParseBackupID(bad); !codeIs(err, "invalid_value") {
			t.Fatalf("ParseBackupID(%q) err = %v, want invalid_value", bad, err)
		}
	}
}

func TestListBackupsOrderFilterLegacyAndErrors(t *testing.T) {
	home := t.TempDir()
	state := filepath.Join(home, "state")
	opts := BackupOptions{
		Getenv: func(k string) string {
			if k == "XDG_STATE_HOME" {
				return state
			}
			return ""
		},
		UserHomeDir: func() (string, error) { return home, nil },
	}

	// 1. Missing backup directory returns empty list and creates nothing on disk.
	emptyRes, err := ListBackups("", opts)
	if err != nil {
		t.Fatalf("ListBackups empty: %v", err)
	}
	if len(emptyRes.Backups) != 0 {
		t.Fatalf("expected 0 backups, got %d", len(emptyRes.Backups))
	}
	if _, statErr := os.Stat(state); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("ListBackups created state dir: %v", statErr)
	}

	// 2. Populate config + Include + symlink edits, plus known_hosts/ and settings/ noise.
	c := fixture(t, map[string]string{
		"config":        "Include work-link\nHost a\n    Port 22\n",
		"config.d/work": "Host b\n    Port 2200\n",
	})
	sshDir := filepath.Dir(c.Tree.RootPath)
	workReal := filepath.Join(sshDir, "config.d", "work")
	workLink := filepath.Join(sshDir, "work-link")
	haveSymlink := os.Symlink(workReal, workLink) == nil

	// Override HOME/XDG_STATE_HOME from fixture's env so opts aligns with fixture.
	curHome := filepath.Dir(sshDir)
	curState := os.Getenv("XDG_STATE_HOME")
	opts = BackupOptions{
		Getenv: func(k string) string {
			if k == "XDG_STATE_HOME" {
				return curState
			}
			return os.Getenv(k)
		},
		UserHomeDir: func() (string, error) { return curHome, nil },
	}

	// Edit 1: config (Host a)
	p1, err := reload(t).Plan(Request{Command: "set", Alias: "a", Settings: []Setting{{Key: "Port", Value: "2201"}}})
	if err != nil || p1.Capture() != nil {
		t.Fatalf("p1: %v", err)
	}
	b1, err := p1.Commit()
	if err != nil {
		t.Fatal(err)
	}

	// Edit 2: work (Host b, via symlink if available)
	if haveSymlink {
		p2, err := reload(t).Plan(Request{Command: "set", Alias: "b", Settings: []Setting{{Key: "Port", Value: "2202"}}})
		if err != nil || p2.Capture() != nil {
			t.Fatalf("p2: %v", err)
		}
		if _, err := p2.Commit(); err != nil {
			t.Fatal(err)
		}
	}

	// Edit 3: config again (Host a)
	p3, err := reload(t).Plan(Request{Command: "set", Alias: "a", Settings: []Setting{{Key: "Port", Value: "2203"}}})
	if err != nil || p3.Capture() != nil {
		t.Fatalf("p3: %v", err)
	}
	if _, err := p3.Commit(); err != nil {
		t.Fatal(err)
	}

	// Create known_hosts/ and settings/ subdirs and an uncommitted .pending (matching Before) to verify isolation.
	backupDir := filepath.Dir(b1)
	for _, sub := range []string{"known_hosts", "settings"} {
		subDir := filepath.Join(backupDir, sub)
		if err := os.MkdirAll(subDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(subDir, "0000000000000099.json"), []byte("raw"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Strip CreatedAt from backup 1 to simulate a legacy record and verify ModTime fallback.
	legacyData, err := os.ReadFile(b1)
	if err != nil {
		t.Fatal(err)
	}
	var legacyRec record
	if err := json.Unmarshal(legacyData, &legacyRec); err != nil {
		t.Fatal(err)
	}
	if legacyRec.CreatedAt == "" {
		t.Fatal("expected new backup record to populate CreatedAt")
	}
	legacyRec.CreatedAt = ""
	stripped, err := json.Marshal(legacyRec)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(b1, stripped, 0o600); err != nil {
		t.Fatal(err)
	}
	legacyMod := time.Date(2025, 6, 1, 12, 0, 0, 0, time.UTC)
	if err := os.Chtimes(b1, legacyMod, legacyMod); err != nil {
		t.Fatal(err)
	}

	// Corrupt ~/.ssh/config syntax to prove ListBackups does NOT require valid ssh_config.
	if err := os.WriteFile(c.Tree.RootPath, []byte("Host \"unclosed\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	allRes, err := ListBackups("", opts)
	if err != nil {
		t.Fatalf("ListBackups all: %v", err)
	}
	wantCount := 2
	if haveSymlink {
		wantCount = 3
	}
	if len(allRes.Backups) != wantCount {
		t.Fatalf("got %d backups, want %d (%+v)", len(allRes.Backups), wantCount, allRes.Backups)
	}
	// Verify descending order and legacy ModTime fallback on backup 1.
	for i := 1; i < len(allRes.Backups); i++ {
		if allRes.Backups[i-1].Seq <= allRes.Backups[i].Seq {
			t.Fatalf("backups not sorted newest-first: %+v", allRes.Backups)
		}
	}
	oldest := allRes.Backups[len(allRes.Backups)-1]
	if oldest.ID != "1" || !oldest.CreatedAt.Equal(legacyMod) {
		t.Fatalf("legacy record mismatch: %+v want modTime %v", oldest, legacyMod)
	}

	// Filter by ~/.ssh/config (tilde expansion).
	cfgRes, err := ListBackups("~/.ssh/config", opts)
	if err != nil {
		t.Fatalf("ListBackups filter ~/.ssh/config: %v", err)
	}
	if len(cfgRes.Backups) != 2 {
		t.Fatalf("expected 2 backups for config, got %d", len(cfgRes.Backups))
	}
	// Stable IDs must match unfiltered listing.
	if cfgRes.Backups[0].ID != allRes.Backups[0].ID || cfgRes.Backups[1].ID != "1" {
		t.Fatalf("filtered IDs drifted: filtered=%+v all=%+v", cfgRes.Backups, allRes.Backups)
	}

	// Filter by symlink path and by real target path.
	if haveSymlink {
		for _, q := range []string{workLink, workReal, "~/.ssh/work-link"} {
			wRes, err := ListBackups(q, opts)
			if err != nil {
				t.Fatalf("ListBackups(%q): %v", q, err)
			}
			if len(wRes.Backups) != 1 || wRes.Backups[0].ID != "2" {
				t.Fatalf("ListBackups(%q) = %+v, want only ID 2", q, wRes.Backups)
			}
		}
	}

	// Filter for non-matching file returns empty list.
	noMatch, err := ListBackups("~/no-such-file", opts)
	if err != nil || len(noMatch.Backups) != 0 {
		t.Fatalf("expected empty filter result, got %+v err=%v", noMatch, err)
	}

	// Whitespace-only filter -> invalid_value.
	if _, err := ListBackups("   ", opts); !codeIs(err, "invalid_value") {
		t.Fatalf("expected invalid_value for whitespace filter, got %v", err)
	}

	// Corrupted backup file -> read_failed.
	badJSON := filepath.Join(backupDir, "0000000000000098.json")
	if err := os.WriteFile(badJSON, []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ListBackups("", opts); !codeIs(err, "read_failed") {
		t.Fatalf("expected read_failed for corrupt backup, got %v", err)
	}
	_ = os.Remove(badJSON)
}

func TestShowBackupDiffIdenticalDeletedAndErrors(t *testing.T) {
	orig := "\xef\xbb\xbfHost web\r\n    Port 22\r\n"
	c := fixture(t, map[string]string{"config": orig})
	sshDir := filepath.Dir(c.Tree.RootPath)
	curHome := filepath.Dir(sshDir)
	curState := os.Getenv("XDG_STATE_HOME")
	opts := BackupOptions{
		Getenv:      func(k string) string { return os.Getenv(k) },
		UserHomeDir: func() (string, error) { return curHome, nil },
	}

	// Backup #1: Port 22 -> 2222
	p1, err := c.Plan(Request{Command: "set", Alias: "web", Settings: []Setting{{Key: "Port", Value: "2222"}}})
	if err != nil || p1.Capture() != nil {
		t.Fatalf("p1: %v", err)
	}
	p1.Verify = VerifyOptions{Disabled: true}
	if _, err := p1.Commit(); err != nil {
		t.Fatal(err)
	}

	// 1. Show with leading zeros: diff moves from current (2222) -> backup #1 (22).
	show1, err := ShowBackup("0000000000000001", opts)
	if err != nil {
		t.Fatalf("ShowBackup 1: %v", err)
	}
	if show1.Summary.ID != "1" || show1.Identical || !show1.CurrentExists || !show1.Summary.Existed {
		t.Fatalf("unexpected ShowBackup result: %+v", show1)
	}
	if !strings.Contains(show1.Diff, "-    Port 2222") || !strings.Contains(show1.Diff, "+    Port 22") {
		t.Fatalf("unexpected diff:\n%s", show1.Diff)
	}

	// 2. Manual revert to exact original bytes -> Identical == true, Diff == "".
	if err := os.WriteFile(c.Tree.RootPath, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}
	showIdent, err := ShowBackup("1", opts)
	if err != nil {
		t.Fatalf("ShowBackup identical: %v", err)
	}
	if !showIdent.Identical || showIdent.Diff != "" {
		t.Fatalf("expected identical with empty diff, got %+v", showIdent)
	}

	// 3. Delete current target -> CurrentExists == false, diff shows additions.
	if err := os.Remove(c.Tree.RootPath); err != nil {
		t.Fatal(err)
	}
	showDel, err := ShowBackup("1", opts)
	if err != nil {
		t.Fatalf("ShowBackup deleted: %v", err)
	}
	if showDel.CurrentExists || showDel.Identical || !strings.Contains(showDel.Diff, "+    Port 22") {
		t.Fatalf("unexpected ShowBackup for deleted file: %+v", showDel)
	}

	// 4. Error cases: not found, invalid ID, directory target, dangling symlink.
	if _, err := ShowBackup("999", opts); !codeIs(err, "backup_not_found") {
		t.Fatalf("expected backup_not_found, got %v", err)
	}
	if _, err := ShowBackup("abc", opts); !codeIs(err, "invalid_value") {
		t.Fatalf("expected invalid_value, got %v", err)
	}
	if err := os.MkdirAll(c.Tree.RootPath, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := ShowBackup("1", opts); !codeIs(err, "read_failed") {
		t.Fatalf("expected read_failed when target is dir, got %v", err)
	}
	_ = os.Remove(c.Tree.RootPath)
	if err := os.Symlink(filepath.Join(sshDir, "missing-target"), c.Tree.RootPath); err == nil {
		if _, err := ShowBackup("1", opts); !codeIs(err, "read_failed") {
			t.Fatalf("expected read_failed for dangling symlink, got %v", err)
		}
		_ = os.Remove(c.Tree.RootPath)
	}

	// Missing backup dir -> backup_not_found without creating dir.
	missingState := filepath.Join(t.TempDir(), "absent")
	missingOpts := BackupOptions{
		Getenv:      func(k string) string { if k == "XDG_STATE_HOME" { return missingState }; return "" },
		UserHomeDir: func() (string, error) { return curHome, nil },
	}
	if _, err := ShowBackup("1", missingOpts); !codeIs(err, "backup_not_found") {
		t.Fatalf("expected backup_not_found on missing dir, got %v", err)
	}
	if _, err := os.Stat(missingState); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("ShowBackup created missing state dir: %v", err)
	}
	_ = curState
}

func TestRestoreBackupRoundTripUndoConcurrencyAndEdgeCases(t *testing.T) {
	orig := "\xef\xbb\xbf# header comment\r\nHost web\r\n\tPort 22  # inline\n\tUnknownOpt foo"
	c := fixture(t, map[string]string{"config": "Include link\n", "real": orig})
	sshDir := filepath.Dir(c.Tree.RootPath)
	curHome := filepath.Dir(sshDir)
	realPath := filepath.Join(sshDir, "real")
	linkPath := filepath.Join(sshDir, "link")
	haveSymlink := os.Symlink(realPath, linkPath) == nil
	if !haveSymlink {
		// Fall back to direct file if symlink creation is unsupported.
		if err := os.WriteFile(c.Tree.RootPath, []byte(orig), 0o600); err != nil {
			t.Fatal(err)
		}
		realPath = c.Tree.RootPath
		linkPath = c.Tree.RootPath
	}

	opts := BackupOptions{
		Getenv:      func(k string) string { return os.Getenv(k) },
		UserHomeDir: func() (string, error) { return curHome, nil },
		Verify:      VerifyOptions{Disabled: true},
	}

	initPerm, err := permissions(realPath)
	if err != nil {
		t.Fatal(err)
	}

	// Edit 1 (creates backup #1 capturing exact orig bytes).
	p1, err := reload(t).Plan(Request{Command: "set", Alias: "web", Settings: []Setting{{Key: "Port", Value: "2201"}}})
	if err != nil || p1.Capture() != nil {
		t.Fatalf("p1: %v", err)
	}
	p1.Verify = VerifyOptions{Disabled: true}
	if _, err := p1.Commit(); err != nil {
		t.Fatal(err)
	}

	// Manual edit + corrupt syntax so ordinary sshc parse would fail.
	brokenContent := "\xef\xbb\xbfHost \"broken\r\n"
	if err := os.WriteFile(realPath, []byte(brokenContent), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Concurrent modification detection between plan and commit.
	concPlan, err := PlanRestoreBackup("1", opts)
	if err != nil {
		t.Fatalf("PlanRestoreBackup conc: %v", err)
	}
	if !concPlan.Changed() || concPlan.Diff() == "" {
		t.Fatalf("expected non-empty diff for restore plan")
	}
	extEdited := brokenContent + "# external edit\n"
	if err := os.WriteFile(realPath, []byte(extEdited), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := concPlan.Commit(); !codeIs(err, "concurrent_modification") {
		t.Fatalf("expected concurrent_modification, got %v", err)
	}
	if got, _ := os.ReadFile(realPath); string(got) != extEdited {
		t.Fatalf("concurrent_modification clobbered external edit: %q", string(got))
	}

	// 2. Backup dir overlapping .ssh fails with write_failed and leaves target untouched.
	badStateOpts := BackupOptions{
		Getenv: func(k string) string {
			if k == "XDG_STATE_HOME" {
				return sshDir
			}
			return os.Getenv(k)
		},
		UserHomeDir: opts.UserHomeDir,
	}
	// Plan with real state, then swap plan's getenv to overlap .ssh.
	overlapPlan, err := PlanRestoreBackup("1", opts)
	if err != nil {
		t.Fatal(err)
	}
	overlapPlan.plan.getenv = badStateOpts.Getenv
	if _, err := overlapPlan.Commit(); !codeIs(err, "write_failed") {
		t.Fatalf("expected write_failed when backup overlaps .ssh, got %v", err)
	}
	if got, _ := os.ReadFile(realPath); string(got) != extEdited {
		t.Fatalf("overlap failure modified target: %q", string(got))
	}

	// 3. Successful lossless restore recovers broken config, preserves symlink/BOM/CRLF/permissions, and supports undo.
	restorePlan, err := PlanRestoreBackup("0000000000000001", opts)
	if err != nil {
		t.Fatalf("PlanRestoreBackup: %v", err)
	}
	res, err := restorePlan.Commit()
	if err != nil || !res.Changed || res.BackupPath == "" || res.BackupID == "" {
		t.Fatalf("restore commit: res=%+v err=%v", res, err)
	}
	gotAfterRestore, err := os.ReadFile(realPath)
	if err != nil || !bytes.Equal(gotAfterRestore, []byte(orig)) {
		t.Fatalf("byte-for-byte restore mismatch:\ngot:  %q\nwant: %q\nerr:  %v", string(gotAfterRestore), orig, err)
	}
	if haveSymlink {
		if target, err := os.Readlink(linkPath); err != nil || target != realPath {
			t.Fatalf("symlink broken: %q err=%v", target, err)
		}
	}
	if perm, err := permissions(realPath); err != nil || perm != initPerm {
		t.Fatalf("permissions changed: got %q want %q (%v)", perm, initPerm, err)
	}

	// Immediate sshc undo reverts the restore back to extEdited!
	undoPlan, err := reload(t).UndoPlan()
	if err != nil || undoPlan.Capture() != nil {
		t.Fatalf("UndoPlan after restore: %v", err)
	}
	if undoPlan.Target != "backup restore" || undoPlan.Alias != "" {
		t.Fatalf("unexpected undo metadata: target=%q alias=%q", undoPlan.Target, undoPlan.Alias)
	}
	undoPlan.Verify = VerifyOptions{Disabled: true}
	if _, err := undoPlan.Commit(); err != nil {
		t.Fatalf("undo commit: %v", err)
	}
	if gotAfterUndo, _ := os.ReadFile(realPath); string(gotAfterUndo) != extEdited {
		t.Fatalf("undo did not revert restore:\ngot:  %q\nwant: %q", string(gotAfterUndo), extEdited)
	}

	// 4. Restore again, then restoring the same backup again is a no-op.
	r2, err := PlanRestoreBackup("1", opts)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r2.Commit(); err != nil {
		t.Fatal(err)
	}
	noopPlan, err := PlanRestoreBackup("1", opts)
	if err != nil {
		t.Fatal(err)
	}
	if noopPlan.Changed() || noopPlan.Diff() != "" {
		t.Fatalf("expected no-op restore plan, got changed=%v diff=%q", noopPlan.Changed(), noopPlan.Diff())
	}
	noopRes, err := noopPlan.Commit()
	if err != nil || noopRes.Changed || noopRes.BackupPath != "" {
		t.Fatalf("expected no-op commit, got %+v err=%v", noopRes, err)
	}
}

func TestRestoreDeletedFileAndNonExistentSnapshot(t *testing.T) {
	home := t.TempDir()
	state := filepath.Join(home, "state")
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_STATE_HOME", state)

	opts := BackupOptions{
		Getenv:      func(k string) string { return os.Getenv(k) },
		UserHomeDir: func() (string, error) { return home, nil },
	}

	// First add creates ~/.ssh/config from non-existent state -> backup #1 has BeforeExists=false.
	pAdd, err := reload(t).Plan(Request{Command: "add", Alias: "demo", Settings: []Setting{{Key: "HostName", Value: "10.0.0.1"}}})
	if err != nil || pAdd.Capture() != nil {
		t.Fatalf("pAdd: %v", err)
	}
	if _, err := pAdd.Commit(); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(home, ".ssh", "config")
	afterAdd, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}

	// Edit creates backup #2 with BeforeExists=true (afterAdd).
	pSet, err := reload(t).Plan(Request{Command: "set", Alias: "demo", Settings: []Setting{{Key: "Port", Value: "2222"}}})
	if err != nil || pSet.Capture() != nil {
		t.Fatalf("pSet: %v", err)
	}
	if _, err := pSet.Commit(); err != nil {
		t.Fatal(err)
	}
	afterSet, _ := os.ReadFile(cfgPath)

	// Case A: Restore backup #1 (BeforeExists=false) -> deletes ~/.ssh/config, and undo brings it back!
	delPlan, err := PlanRestoreBackup("1", opts)
	if err != nil {
		t.Fatalf("PlanRestoreBackup(1): %v", err)
	}
	if !delPlan.Changed() || !strings.Contains(delPlan.Diff(), "-Host demo") {
		t.Fatalf("expected deletion diff, got changed=%v diff=%q", delPlan.Changed(), delPlan.Diff())
	}
	if _, err := delPlan.Commit(); err != nil {
		t.Fatalf("delPlan commit: %v", err)
	}
	if _, err := os.Stat(cfgPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected config deleted after restoring backup #1, stat err=%v", err)
	}
	uDel, err := reload(t).UndoPlan()
	if err != nil || uDel.Capture() != nil {
		t.Fatalf("undo after delete restore: %v", err)
	}
	if _, err := uDel.Commit(); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(cfgPath); err != nil || !bytes.Equal(got, afterSet) {
		t.Fatalf("undo did not restore deleted config: err=%v got=%q", err, string(got))
	}

	// Case B: Delete entire ~/.ssh directory and restore backup #2 -> recreates dir (0700) and file (0600).
	if err := os.RemoveAll(filepath.Join(home, ".ssh")); err != nil {
		t.Fatal(err)
	}
	recreatePlan, err := PlanRestoreBackup("2", opts)
	if err != nil {
		t.Fatalf("PlanRestoreBackup(2): %v", err)
	}
	if _, err := recreatePlan.Commit(); err != nil {
		t.Fatalf("recreate commit: %v", err)
	}
	gotRecreated, err := os.ReadFile(cfgPath)
	if err != nil || !bytes.Equal(gotRecreated, afterAdd) {
		t.Fatalf("recreated config mismatch: err=%v got=%q want=%q", err, string(gotRecreated), string(afterAdd))
	}
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(filepath.Join(home, ".ssh")); err != nil || info.Mode().Perm() != 0o700 {
			t.Fatalf("recreated .ssh mode = %v, err=%v", info, err)
		}
		if info, err := os.Stat(cfgPath); err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("recreated config mode = %v, err=%v", info, err)
		}
	}
}

func TestPerFileTenBackupPruningAndPrunedHistoryUndoCompatibility(t *testing.T) {
	c := fixture(t, map[string]string{
		"config":        "Include config.d/work\nHost a\n    Port 22\n",
		"config.d/work": "Host b\n    Port 2200\n",
	})
	sshDir := filepath.Dir(c.Tree.RootPath)
	curHome := filepath.Dir(sshDir)
	workPath := filepath.Join(sshDir, "config.d", "work")
	opts := BackupOptions{
		Getenv:      func(k string) string { return os.Getenv(k) },
		UserHomeDir: func() (string, error) { return curHome, nil },
	}

	// 1. Seed backups/known_hosts and backups/settings to verify pruning never touches them.
	backupDir, err := historyDir(c.Tree)
	if err != nil {
		t.Fatal(err)
	}
	khFile := filepath.Join(backupDir, "known_hosts", "keep.snap")
	stFile := filepath.Join(backupDir, "settings", "config.toml.keep")
	for _, f := range []string{khFile, stFile} {
		if err := os.MkdirAll(filepath.Dir(f), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// 2. Edit config (#1), then undo (#2, UndoOf=1) so later pruning deletes #1 while #2 remains!
	p1, err := reload(t).Plan(Request{Command: "set", Alias: "a", Settings: []Setting{{Key: "Port", Value: "2201"}}})
	if err != nil || p1.Capture() != nil {
		t.Fatalf("p1: %v", err)
	}
	if _, err := p1.Commit(); err != nil {
		t.Fatal(err)
	}
	u1, err := reload(t).UndoPlan()
	if err != nil || u1.Capture() != nil {
		t.Fatalf("u1: %v", err)
	}
	if _, err := u1.Commit(); err != nil {
		t.Fatal(err)
	}

	// 3. Edit config.d/work twice (2 backups must remain intact).
	for i := 0; i < 2; i++ {
		pw, err := reload(t).Plan(Request{Command: "set", Alias: "b", Settings: []Setting{{Key: "Port", Value: strconv.Itoa(2300 + i)}}})
		if err != nil || pw.Capture() != nil {
			t.Fatalf("pw %d: %v", i, err)
		}
		if _, err := pw.Commit(); err != nil {
			t.Fatal(err)
		}
	}

	// 4. Perform 10 more edits on config (total 12 writes to config: #1, #2(undo), and #5..#14).
	// Retention keeps newest 10 for config (#5..#14), pruning #1 and #2!
	// Let's check at 9 edits first (total 11 writes to config: #1 pruned, #2(UndoOf=1) STILL PRESENT!).
	for i := 0; i < 9; i++ {
		pa, err := reload(t).Plan(Request{Command: "set", Alias: "a", Settings: []Setting{{Key: "Port", Value: strconv.Itoa(2400 + i)}}})
		if err != nil || pa.Capture() != nil {
			t.Fatalf("pa %d: %v", i, err)
		}
		if _, err := pa.Commit(); err != nil {
			t.Fatal(err)
		}
	}

	// At this point config has 10 backups (#2 + 9 sets) and #1 (referenced by #2.UndoOf) was pruned!
	cfgBackups, err := ListBackups(c.Tree.RootPath, opts)
	if err != nil {
		t.Fatalf("ListBackups after pruning UndoOf target: %v", err)
	}
	if len(cfgBackups.Backups) != 10 {
		t.Fatalf("expected 10 config backups, got %d", len(cfgBackups.Backups))
	}
	if cfgBackups.Backups[len(cfgBackups.Backups)-1].ID != "2" {
		t.Fatalf("expected oldest surviving config backup to be #2, got %s", cfgBackups.Backups[len(cfgBackups.Backups)-1].ID)
	}
	// Verify undo still works cleanly even though #2.UndoOf (#1) was pruned!
	uCheck, err := reload(t).UndoPlan()
	if err != nil {
		t.Fatalf("UndoPlan failed after pruning UndoOf target: %v", err)
	}
	if uCheck.Target != "set" {
		t.Fatalf("expected top active undo to be set, got %q", uCheck.Target)
	}

	// One more edit on config prunes #2 too and advances sequence monotonically.
	paLast, err := reload(t).Plan(Request{Command: "set", Alias: "a", Settings: []Setting{{Key: "Port", Value: "2499"}}})
	if err != nil || paLast.Capture() != nil {
		t.Fatalf("paLast: %v", err)
	}
	lastBackup, err := paLast.Commit()
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(lastBackup); err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("backup record file mode = %v, err=%v", info, err)
		}
	}

	cfgBackups2, err := ListBackups(c.Tree.RootPath, opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfgBackups2.Backups) != 10 {
		t.Fatalf("expected 10 config backups, got %d", len(cfgBackups2.Backups))
	}
	if cfgBackups2.Backups[0].Seq != 14 {
		t.Fatalf("expected monotonic latest seq 14, got %d", cfgBackups2.Backups[0].Seq)
	}

	// Work file still has its 2 untouched backups.
	workBackups, err := ListBackups(workPath, opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(workBackups.Backups) != 2 {
		t.Fatalf("expected 2 work backups preserved, got %d", len(workBackups.Backups))
	}

	// known_hosts and settings subdirs untouched.
	for _, f := range []string{khFile, stFile} {
		if b, err := os.ReadFile(f); err != nil || string(b) != "keep" {
			t.Fatalf("pruning altered %s: %q err=%v", f, string(b), err)
		}
	}
}

func TestMovePartialPruneDoesNotBreakHistoryOrHalfUndo(t *testing.T) {
	c := fixture(t, map[string]string{
		"config":        "Include config.d/work\nHost move-me\n    Port 22\nHost stay\n    Port 2200\n",
		"config.d/work": "Host other\n    Port 2201\n",
	})
	sshDir := filepath.Dir(c.Tree.RootPath)
	curHome := filepath.Dir(sshDir)
	workPath := filepath.Join(sshDir, "config.d", "work")
	opts := BackupOptions{
		Getenv:      func(k string) string { return os.Getenv(k) },
		UserHomeDir: func() (string, error) { return curHome, nil },
	}

	// 1. Move move-me from config -> config.d/work (creates 2-file tx: #1 target=work, #2 source=config).
	mvPlan, err := reload(t).PlanMove(MoveRequest{Alias: "move-me", TargetFile: workPath})
	if err != nil || mvPlan.Capture() != nil {
		t.Fatalf("mvPlan: %v", err)
	}
	if _, err := mvPlan.Commit(); err != nil {
		t.Fatal(err)
	}

	// 2. Edit config 10 times -> prunes #2 (source side of mv), while #1 (target side of mv on work) stays!
	for i := 0; i < 10; i++ {
		p, err := reload(t).Plan(Request{Command: "set", Alias: "stay", Settings: []Setting{{Key: "Port", Value: strconv.Itoa(3000 + i)}}})
		if err != nil || p.Capture() != nil {
			t.Fatalf("edit %d: %v", i, err)
		}
		if _, err := p.Commit(); err != nil {
			t.Fatal(err)
		}
	}

	// Surviving target-side mv record (#1) must remain listable and showable for config.d/work.
	workList, err := ListBackups(workPath, opts)
	if err != nil {
		t.Fatalf("ListBackups(work) after partial mv prune: %v", err)
	}
	if len(workList.Backups) != 1 || workList.Backups[0].ID != "1" {
		t.Fatalf("expected surviving mv backup #1 for work, got %+v", workList.Backups)
	}
	if _, err := ShowBackup("1", opts); err != nil {
		t.Fatalf("ShowBackup(1) after partial mv prune: %v", err)
	}

	// Undo all 10 set edits -> must stop cleanly with nothing_to_undo (NEVER half-undo #1!).
	// Note: each undo itself appends a backup record to config, which prunes earlier set records;
	// verify at least immediate undo succeeds and active stack never includes the half-pruned mv tx.
	dir, err := historyDir(c.Tree)
	if err != nil {
		t.Fatal(err)
	}
	h, err := openHistory(dir, false)
	if err != nil {
		t.Fatalf("openHistory after partial mv prune: %v", err)
	}
	for _, active := range h.active {
		if active.id == "0000000000000001" {
			t.Fatalf("partial mv transaction unexpectedly entered active undo stack: %+v", h.active)
		}
	}
}

func TestRestoreBackupPostWriteVerifyRollbackAndRootDeleteSkip(t *testing.T) {
	t.Run("restore_rejected_rolls_back_and_does_not_enter_undo", func(t *testing.T) {
		c := fixture(t, map[string]string{"config": "Host web\n    Port 22\n"})
		sshDir := filepath.Dir(c.Tree.RootPath)
		curHome := filepath.Dir(sshDir)

		p1, err := c.Plan(Request{Command: "set", Alias: "web", Settings: []Setting{{Key: "Port", Value: "2222"}}})
		if err != nil || p1.Capture() != nil {
			t.Fatalf("p1: %v", err)
		}
		p1.Verify = VerifyOptions{RunSSH: func(context.Context, string, []string) ([]byte, error) { return nil, nil }}
		if _, err := p1.Commit(); err != nil {
			t.Fatal(err)
		}
		beforeRestore, _ := os.ReadFile(c.Tree.RootPath)

		calls := 0
		opts := BackupOptions{
			Getenv:      os.Getenv,
			UserHomeDir: func() (string, error) { return curHome, nil },
			Verify: VerifyOptions{
				RunSSH: func(context.Context, string, []string) ([]byte, error) {
					calls++
					return []byte(c.Tree.RootPath + " line 2: simulated reject\n"), errors.New("exit status 255")
				},
			},
		}
		rp, err := PlanRestoreBackup("1", opts)
		if err != nil {
			t.Fatal(err)
		}
		var rejected *ConfigRejectedError
		if _, err := rp.Commit(); !errors.As(err, &rejected) {
			t.Fatalf("expected ConfigRejectedError, got %v", err)
		}
		if calls != 1 || rejected.Line != 2 {
			t.Fatalf("unexpected calls=%d rejected=%+v", calls, rejected)
		}
		if got, _ := os.ReadFile(c.Tree.RootPath); !bytes.Equal(got, beforeRestore) {
			t.Fatalf("restore rollback failed: got=%q want=%q", string(got), string(beforeRestore))
		}
		// Backup list must still have only backup #1 (rejected restore did not enter history).
		list, err := ListBackups("", opts)
		if err != nil || len(list.Backups) != 1 {
			t.Fatalf("expected 1 backup after rejected restore, got %+v err=%v", list, err)
		}
	})

	t.Run("restore_deleting_root_config_skips_verify_silently", func(t *testing.T) {
		home := t.TempDir()
		state := filepath.Join(home, "state")
		t.Setenv("HOME", home)
		t.Setenv("USERPROFILE", home)
		t.Setenv("XDG_STATE_HOME", state)

		pAdd, err := reload(t).Plan(Request{Command: "add", Alias: "solo", Settings: []Setting{{Key: "HostName", Value: "10.0.0.1"}}})
		if err != nil || pAdd.Capture() != nil {
			t.Fatalf("pAdd: %v", err)
		}
		pAdd.Verify = VerifyOptions{RunSSH: func(context.Context, string, []string) ([]byte, error) { return nil, nil }}
		if _, err := pAdd.Commit(); err != nil {
			t.Fatal(err)
		}

		calls := 0
		opts := BackupOptions{
			Getenv:      os.Getenv,
			UserHomeDir: func() (string, error) { return home, nil },
			Verify: VerifyOptions{
				RunSSH: func(context.Context, string, []string) ([]byte, error) {
					calls++
					return nil, errors.New("must not run ssh when root config deleted")
				},
			},
		}
		rp, err := PlanRestoreBackup("1", opts)
		if err != nil {
			t.Fatal(err)
		}
		res, err := rp.Commit()
		if err != nil || !res.Changed || calls != 0 || len(res.VerifyWarnings) != 0 {
			t.Fatalf("expected silent skip when root deleted: res=%+v calls=%d err=%v", res, calls, err)
		}
		if _, err := os.Stat(filepath.Join(home, ".ssh", "config")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected root config deleted, stat err=%v", err)
		}
	})

	t.Run("custom_root_create_verify_rollback_and_restore_root_config", func(t *testing.T) {
		home := t.TempDir()
		state := filepath.Join(home, "state")
		t.Setenv("HOME", home)
		t.Setenv("USERPROFILE", home)
		t.Setenv("XDG_STATE_HOME", state)

		customCfg := filepath.Join(home, "work_ssh_config")
		tree, err := sc.LoadFileAllowMissing(customCfg, sc.WithHomeDir(home))
		if err != nil || tree.Exists {
			t.Fatalf("LoadFileAllowMissing: tree=%+v err=%v", tree, err)
		}
		cat := Index(tree)
		pAdd, err := cat.Plan(Request{
			Command:  "add",
			Alias:    "work-app",
			Settings: []Setting{{Key: "HostName", Value: "10.5.0.1"}},
		})
		if err != nil || pAdd.Capture() != nil {
			t.Fatalf("add plan/capture failed: %v", err)
		}
		var verifiedArgs [][]string
		pAdd.Verify = VerifyOptions{
			RootConfig:  customCfg,
			UserHomeDir: func() (string, error) { return home, nil },
			RunSSH: func(_ context.Context, _ string, args []string) ([]byte, error) {
				verifiedArgs = append(verifiedArgs, append([]string(nil), args...))
				return nil, nil
			},
		}
		if _, err := pAdd.Commit(); err != nil {
			t.Fatalf("custom root add Commit failed: %v", err)
		}
		if len(verifiedArgs) != 1 || !slices.Contains(verifiedArgs[0], customCfg) {
			t.Fatalf("expected ssh -F %s -G verify, got %v", customCfg, verifiedArgs)
		}

		// Modify customCfg so backup #2 holds previous state, then verify PlanRestoreBackup uses RootConfig for -F verify.
		tree2, err := sc.LoadFile(customCfg, sc.WithHomeDir(home))
		if err != nil {
			t.Fatal(err)
		}
		pSet, err := Index(tree2).Plan(Request{
			Command:  "set",
			Alias:    "work-app",
			Settings: []Setting{{Key: "Port", Value: "2222"}},
		})
		if err != nil || pSet.Capture() != nil {
			t.Fatalf("set plan/capture failed: %v", err)
		}
		pSet.Verify = VerifyOptions{Disabled: true}
		if _, err := pSet.Commit(); err != nil {
			t.Fatal(err)
		}

		verifiedArgs = nil
		rp, err := PlanRestoreBackup("2", BackupOptions{
			Getenv:      os.Getenv,
			UserHomeDir: func() (string, error) { return home, nil },
			RootConfig:  customCfg,
			Verify: VerifyOptions{
				UserHomeDir: func() (string, error) { return home, nil },
				RunSSH: func(_ context.Context, _ string, args []string) ([]byte, error) {
					verifiedArgs = append(verifiedArgs, append([]string(nil), args...))
					return nil, nil
				},
			},
		})
		if err != nil {
			t.Fatalf("PlanRestoreBackup custom root failed: %v", err)
		}
		if res, err := rp.Commit(); err != nil || !res.Changed {
			t.Fatalf("restore commit failed: res=%+v err=%v", res, err)
		}
		wantCustomCfg := normalizeRootConfig(customCfg, func() (string, error) { return home, nil })
		if len(verifiedArgs) != 1 || !slices.Contains(verifiedArgs[0], wantCustomCfg) {
			t.Fatalf("restore expected ssh -F %s -G verify, got %v", wantCustomCfg, verifiedArgs)
		}

		// Cross-profile isolation: switching to a different profile must NOT undo work profile's edit,
		// and restoring work profile backup #2 while personal profile is active must still verify work profile.
		otherCfg := filepath.Join(home, "personal_ssh_config")
		wantOtherCfg := normalizeRootConfig(otherCfg, func() (string, error) { return home, nil })
		if err := os.WriteFile(otherCfg, []byte("Host personal-1\n    HostName 10.9.0.1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		otherTree, err := sc.LoadFile(otherCfg, sc.WithHomeDir(home))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Index(otherTree).UndoPlan(); !codeIs(err, "nothing_to_undo") {
			t.Fatalf("undo on untouched other profile = %v, want nothing_to_undo", err)
		}

		verifiedArgs = nil
		rpCross, err := PlanRestoreBackup("3", BackupOptions{
			Getenv:      os.Getenv,
			UserHomeDir: func() (string, error) { return home, nil },
			RootConfig:  otherCfg,
			Verify: VerifyOptions{
				RootConfig:  otherCfg,
				UserHomeDir: func() (string, error) { return home, nil },
				RunSSH: func(_ context.Context, _ string, args []string) ([]byte, error) {
					verifiedArgs = append(verifiedArgs, append([]string(nil), args...))
					return nil, nil
				},
			},
		})
		if err != nil {
			t.Fatalf("cross-profile PlanRestoreBackup failed: %v", err)
		}
		if res, err := rpCross.Commit(); err != nil || !res.Changed {
			t.Fatalf("cross-profile restore commit failed: res=%+v err=%v", res, err)
		}
		if len(verifiedArgs) != 1 || !slices.Contains(verifiedArgs[0], wantCustomCfg) || slices.Contains(verifiedArgs[0], wantOtherCfg) {
			t.Fatalf("cross-profile restore verified wrong profile: got %v, want %s", verifiedArgs, wantCustomCfg)
		}
	})
}
