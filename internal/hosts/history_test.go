package hosts

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	sc "github.com/bestony/sshc/internal/sshconfig"
)

func prepared(t *testing.T, c *Catalog, cmd string, value string) *Plan {
	t.Helper()
	p, e := c.Plan(Request{Command: cmd, Alias: "host", Settings: []Setting{{"Port", value}}})
	if e == nil {
		e = p.Capture()
	}
	if e != nil {
		t.Fatal(e)
	}
	return p
}
func codeIs(err error, code string) bool {
	var typed *Error
	return errors.As(err, &typed) && typed.Code == code
}
func TestConcurrentCommit(t *testing.T) {
	c := fixture(t, map[string]string{"config": "Host host\n Port 22\n"})
	plans := []*Plan{prepared(t, c, "set", "2222"), prepared(t, c, "set", "2223")}
	start := make(chan struct{})
	results := make(chan error, 2)
	var wg sync.WaitGroup
	for _, p := range plans {
		wg.Add(1)
		go func() { defer wg.Done(); <-start; _, e := p.Commit(); results <- e }()
	}
	close(start)
	wg.Wait()
	close(results)
	wins := 0
	for e := range results {
		if e == nil {
			wins++
		} else if !codeIs(e, "concurrent_modification") {
			t.Fatal(e)
		}
	}
	if wins != 1 {
		t.Fatal(wins)
	}
}
func TestBackupFailure(t *testing.T) {
	c := fixture(t, map[string]string{"config": "Host host\n Port 22\n"})
	for _, base := range []string{filepath.Dir(c.Tree.RootPath), c.Tree.RootPath} {
		t.Setenv("XDG_STATE_HOME", base)
		p := prepared(t, c, "set", "2222")
		_, e := p.Commit()
		if !codeIs(e, "write_failed") {
			t.Fatal(e)
		}
		b, _ := os.ReadFile(p.File)
		if string(b) != string(p.Before) {
			t.Fatal("failed commit changed configuration")
		}
	}
}
func TestPendingRecovery(t *testing.T) {
	c := fixture(t, map[string]string{"config": "Host host\n Port 22\n"})
	p := prepared(t, c, "set", "2222")
	backup, e := p.Commit()
	if e != nil {
		t.Fatal(e)
	}
	pending := strings.TrimSuffix(backup, ".json") + ".pending"
	if e = os.Rename(backup, pending); e != nil {
		t.Fatal(e)
	}
	undo, e := reload(t).UndoPlan()
	if e != nil {
		t.Fatal(e)
	}
	if _, e = os.Stat(pending); e != nil {
		t.Fatal("preview advanced history", e)
	}
	if e = undo.Capture(); e != nil {
		t.Fatal(e)
	}
	undoBackup, e := undo.Commit()
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Rename(undoBackup, strings.TrimSuffix(undoBackup, ".json")+".pending"); e != nil {
		t.Fatal(e)
	}
	if _, e = reload(t).UndoPlan(); !codeIs(e, "nothing_to_undo") {
		t.Fatal(e)
	}
	// Interrupt before replacement. A retry must discard only the uncommitted record.
	next := prepared(t, reload(t), "set", "2223")
	backup, e = next.Commit()
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Rename(backup, strings.TrimSuffix(backup, ".json")+".pending"); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(next.File, next.Before, 0600); e != nil {
		t.Fatal(e)
	}
	retry := prepared(t, reload(t), "set", "2223")
	if _, e = retry.Commit(); e != nil {
		t.Fatal(e)
	}
}
func TestLinkedInclude(t *testing.T) {
	c := fixture(t, map[string]string{"config": "Include work\n", "target": "\xef\xbb\xbf# sshc: tags=prod group=work\r\nHost host\r\n\tpOrT = 22  # keep\nMystery xyz"})
	link := filepath.Join(filepath.Dir(c.Tree.RootPath), "work")
	target := filepath.Join(filepath.Dir(link), "target")
	if e := os.Symlink(target, link); e != nil {
		t.Skipf("symlink unavailable: %v", e)
	}
	initial, e := permissions(target)
	if e != nil {
		t.Fatal(e)
	}
	p := prepared(t, reload(t), "set", "2223")
	p.Verify = VerifyOptions{Disabled: true}
	if _, e = p.Commit(); e != nil {
		t.Fatal(e)
	}
	b, e := os.ReadFile(target)
	if e != nil || string(b) != strings.Replace(string(p.Before), "22", "2223", 1) {
		t.Fatal(string(b), e)
	}
	actual, e := permissions(target)
	if e != nil || actual != initial {
		t.Fatal(actual, initial, e)
	}
	if dst, e := os.Readlink(link); e != nil || dst != target {
		t.Fatal(dst, e)
	}
	p = prepared(t, reload(t), "set", "2224")
	os.Remove(link)
	if e = os.WriteFile(link, p.Before, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = p.Commit(); !codeIs(e, "concurrent_modification") {
		t.Fatal(e)
	}
}

func TestTagAndGroupConcurrentBackupAndSymlink(t *testing.T) {
	orig := "\xef\xbb\xbf# sshc: tags=prod group=work\r\nHost host\r\n\tPort = 22  # keep\r\n"
	c := fixture(t, map[string]string{"config": "Include work\n", "target": orig})
	link := filepath.Join(filepath.Dir(c.Tree.RootPath), "work")
	target := filepath.Join(filepath.Dir(link), "target")
	if e := os.Symlink(target, link); e != nil {
		t.Skipf("symlink unavailable: %v", e)
	}
	initialPerm, e := permissions(target)
	if e != nil {
		t.Fatal(e)
	}

	// Backup directory inside .ssh must fail with write_failed leaving target untouched.
	t.Setenv("XDG_STATE_HOME", filepath.Dir(c.Tree.RootPath))
	badPlan, err := reload(t).Plan(Request{Command: "tag", Alias: "host", AddTags: []string{"canary"}})
	if err != nil || badPlan.Capture() != nil {
		t.Fatalf("plan/capture: %v", err)
	}
	if _, err := badPlan.Commit(); !codeIs(err, "write_failed") {
		t.Fatalf("expected write_failed for backup inside .ssh, got %v", err)
	}
	if got, _ := os.ReadFile(target); string(got) != orig {
		t.Fatalf("failed commit altered target: %q", string(got))
	}

	// Restore isolated state dir and verify tag + group commit preserves symlink, BOM, CRLF, and permissions/ACL.
	stateDir := filepath.Join(t.TempDir(), "state")
	t.Setenv("XDG_STATE_HOME", stateDir)
	tagPlan, err := reload(t).Plan(Request{Command: "tag", Alias: "host", AddTags: []string{"Canary"}})
	if err != nil || tagPlan.Capture() != nil {
		t.Fatalf("tag plan: %v", err)
	}
	tagPlan.Verify = VerifyOptions{Disabled: true}
	backup, err := tagPlan.Commit()
	wantStateDir, canonErr := canonical(filepath.Join(stateDir, "sshc", "backups"))
	if canonErr != nil {
		t.Fatal(canonErr)
	}
	if err != nil || !strings.HasPrefix(backup, wantStateDir) {
		t.Fatalf("tag commit: backup=%q want prefix=%q err=%v", backup, wantStateDir, err)
	}
	got, _ := os.ReadFile(target)
	want := "\xef\xbb\xbf# sshc: tags=prod,canary group=work\r\nHost host\r\n\tPort = 22  # keep\r\n"
	if string(got) != want {
		t.Fatalf("tag symlink result:\ngot:  %q\nwant: %q", string(got), want)
	}
	if dst, err := os.Readlink(link); err != nil || dst != target {
		t.Fatalf("symlink broken: %q %v", dst, err)
	}
	if perm, err := permissions(target); err != nil || perm != initialPerm {
		t.Fatalf("permissions changed: got %q want %q (%v)", perm, initialPerm, err)
	}

	// Concurrent modification before group commit must return concurrent_modification.
	grpPlan, err := reload(t).Plan(Request{Command: "group", Alias: "host", Group: "Ops", GroupSet: true})
	if err != nil || grpPlan.Capture() != nil {
		t.Fatalf("group plan: %v", err)
	}
	if err := os.WriteFile(target, []byte(want+"# external\r\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := grpPlan.Commit(); !codeIs(err, "concurrent_modification") {
		t.Fatalf("expected concurrent_modification, got %v", err)
	}
}

func TestAddFirstConfigCreatesPrivateFileAndUndoRemoves(t *testing.T) {
	home := t.TempDir()
	state := filepath.Join(home, "state")
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_STATE_HOME", state)

	tree, err := sc.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	if tree.Exists {
		t.Fatal("expected missing initial config")
	}
	cat := Index(tree)
	plan, err := cat.Plan(Request{
		Command:  "add",
		Alias:    "first",
		Settings: []Setting{{Key: "HostName", Value: "10.0.0.1"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := plan.Capture(); err != nil {
		t.Fatal(err)
	}
	backup, err := plan.Commit()
	if err != nil || backup == "" {
		t.Fatalf("commit first config failed: backup=%q err=%v", backup, err)
	}

	sshDir := filepath.Join(home, ".ssh")
	cfgPath := filepath.Join(sshDir, "config")
	wantBackupDir, err := canonical(filepath.Join(state, "sshc", "backups"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(backup, wantBackupDir) {
		t.Fatalf("backup outside XDG_STATE_HOME: got %s, want prefix %s", backup, wantBackupDir)
	}
	if runtime.GOOS != "windows" {
		dirInfo, err := os.Stat(sshDir)
		if err != nil || dirInfo.Mode().Perm() != 0700 {
			t.Fatalf(".ssh mode = %v, err=%v", dirInfo, err)
		}
		fileInfo, err := os.Stat(cfgPath)
		if err != nil || fileInfo.Mode().Perm() != 0600 {
			t.Fatalf("config mode = %v, err=%v", fileInfo, err)
		}
	}

	// Undo removes newly created config file cleanly.
	undo, err := reload(t).UndoPlan()
	if err != nil {
		t.Fatal(err)
	}
	if err := undo.Capture(); err != nil {
		t.Fatal(err)
	}
	if _, err := undo.Commit(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(cfgPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected config removed after undo, stat err=%v", err)
	}
}

func TestPostWriteVerifyRollbackAndUndoIsolation(t *testing.T) {
	t.Run("existing_file_rejected_rolls_back_byte_for_byte_and_skips_undo", func(t *testing.T) {
		orig := "# keep\r\nHost web\r\n    HostName 10.0.0.1\r\n    Port 22\r\n"
		c := fixture(t, map[string]string{"config": orig})
		p, err := c.Plan(Request{
			Command:  "set",
			Alias:    "web",
			Settings: []Setting{{Key: "Port", Value: "abc"}},
			Force:    true,
		})
		if err != nil || p.Capture() != nil {
			t.Fatalf("plan/capture: %v", err)
		}
		calls := 0
		p.Verify = VerifyOptions{
			RunSSH: func(_ context.Context, _ string, args []string) ([]byte, error) {
				calls++
				// During verify, the new bytes MUST already be on disk.
				onDisk, _ := os.ReadFile(c.Tree.RootPath)
				if !strings.Contains(string(onDisk), "Port abc") {
					t.Errorf("expected new content on disk during verify, got %q", string(onDisk))
				}
				return []byte(c.Tree.RootPath + " line 4: Bad port 'abc'.\n"), errors.New("exit status 255")
			},
		}
		backup, err := p.Commit()
		var rejected *ConfigRejectedError
		if backup != "" || !errors.As(err, &rejected) {
			t.Fatalf("expected ConfigRejectedError, got backup=%q err=%v", backup, err)
		}
		if calls != 1 || rejected.Line != 4 || rejected.MultiFile || !strings.Contains(rejected.SSHOutput, "Bad port 'abc'") {
			t.Fatalf("unexpected rejected=%+v calls=%d", rejected, calls)
		}

		// File must be byte-for-byte identical to original.
		got, err := os.ReadFile(c.Tree.RootPath)
		if err != nil || string(got) != orig {
			t.Fatalf("file not restored byte-for-byte:\ngot:  %q\nwant: %q\nerr:  %v", string(got), orig, err)
		}
		// Rejected write must NOT enter undo history.
		if _, err := reload(t).UndoPlan(); !codeIs(err, "nothing_to_undo") {
			t.Fatalf("expected nothing_to_undo after rejected write, got %v", err)
		}
	})

	t.Run("newly_created_file_deleted_on_rollback", func(t *testing.T) {
		home := t.TempDir()
		state := filepath.Join(home, "state")
		t.Setenv("HOME", home)
		t.Setenv("USERPROFILE", home)
		t.Setenv("XDG_STATE_HOME", state)

		tree, err := sc.LoadDefault()
		if err != nil {
			t.Fatal(err)
		}
		p, err := Index(tree).Plan(Request{
			Command:  "add",
			Alias:    "badhost",
			Settings: []Setting{{Key: "Port", Value: "abc"}},
			Force:    true,
		})
		if err != nil || p.Capture() != nil {
			t.Fatalf("plan/capture: %v", err)
		}
		p.Verify = VerifyOptions{
			RunSSH: func(context.Context, string, []string) ([]byte, error) {
				return []byte("config line 2: Bad port 'abc'\n"), errors.New("exit status 255")
			},
		}
		if _, err := p.Commit(); err == nil {
			t.Fatal("expected ConfigRejectedError")
		}
		cfgPath := filepath.Join(home, ".ssh", "config")
		if _, err := os.Stat(cfgPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("newly created config was not deleted on rollback: err=%v", err)
		}
		if _, err := reload(t).UndoPlan(); !codeIs(err, "nothing_to_undo") {
			t.Fatalf("expected nothing_to_undo, got %v", err)
		}
	})

	t.Run("deleted_include_file_recreated_on_rollback", func(t *testing.T) {
		c := fixture(t, map[string]string{
			"config": "Include conf.d/*\nHost keep\n    HostName 10.0.0.1\n",
		})
		sshDir := filepath.Dir(c.Tree.RootPath)
		subPath := filepath.Join(sshDir, "conf.d", "extra")

		// Add a host into a brand-new included file so undo will delete it.
		addPlan, err := c.Plan(Request{
			Command:       "add",
			Alias:         "subhost",
			TargetFile:    subPath,
			TargetFileSet: true,
			Settings:      []Setting{{Key: "HostName", Value: "10.0.0.2"}},
		})
		if err != nil || addPlan.Capture() != nil {
			t.Fatalf("add plan/capture: %v", err)
		}
		addPlan.Verify = VerifyOptions{RunSSH: func(context.Context, string, []string) ([]byte, error) { return nil, nil }}
		if _, err := addPlan.Commit(); err != nil {
			t.Fatal(err)
		}
		subBeforeUndo, err := os.ReadFile(subPath)
		if err != nil {
			t.Fatal(err)
		}

		// Undo would delete subPath; reject via ssh -G and confirm subPath is recreated byte-for-byte.
		undoPlan, err := reload(t).UndoPlan()
		if err != nil || undoPlan.Capture() != nil {
			t.Fatalf("undo plan/capture: %v", err)
		}
		if !undoPlan.Delete {
			t.Fatalf("expected Delete=true on undo of newly created include file")
		}
		undoPlan.Verify = VerifyOptions{
			RunSSH: func(context.Context, string, []string) ([]byte, error) {
				if _, statErr := os.Stat(subPath); !errors.Is(statErr, os.ErrNotExist) {
					t.Errorf("expected subPath deleted during verify, statErr=%v", statErr)
				}
				return []byte("config line 1: simulated reject after delete\n"), errors.New("exit status 255")
			},
		}
		var rejected *ConfigRejectedError
		if _, err := undoPlan.Commit(); !errors.As(err, &rejected) {
			t.Fatalf("expected ConfigRejectedError, got %v", err)
		}
		gotSub, err := os.ReadFile(subPath)
		if err != nil || string(gotSub) != string(subBeforeUndo) {
			t.Fatalf("deleted include file not recreated byte-for-byte: got=%q want=%q err=%v", string(gotSub), string(subBeforeUndo), err)
		}
		// Original undo entry must still be on top of the stack.
		uCheck, err := reload(t).UndoPlan()
		if err != nil || uCheck.Alias != "subhost" {
			t.Fatalf("expected original undo entry preserved, got plan=%+v err=%v", uCheck, err)
		}
	})

	t.Run("rollback_failure_preserves_pending_backup_and_returns_paths", func(t *testing.T) {
		orig := "Host web\n    Port 22\n"
		c := fixture(t, map[string]string{"config": orig})
		p, err := c.Plan(Request{
			Command:  "set",
			Alias:    "web",
			Settings: []Setting{{Key: "Port", Value: "abc"}},
			Force:    true,
		})
		if err != nil || p.Capture() != nil {
			t.Fatalf("plan/capture: %v", err)
		}
		p.Verify = VerifyOptions{
			RunSSH: func(context.Context, string, []string) ([]byte, error) {
				return []byte("config line 2: Bad port 'abc'\n"), errors.New("exit status 255")
			},
		}
		origRB := rollbackReplaceFileFn
		t.Cleanup(func() { rollbackReplaceFileFn = origRB })
		rollbackReplaceFileFn = func(temp, dest string, exists bool) error {
			return errors.New("simulated rollback write error")
		}

		var rbFailed *RollbackFailedError
		if _, err := p.Commit(); !errors.As(err, &rbFailed) {
			t.Fatalf("expected RollbackFailedError, got %v", err)
		}
		if len(rbFailed.BackupPaths) != 1 || !strings.HasSuffix(rbFailed.BackupPaths[0], ".pending") {
			t.Fatalf("unexpected BackupPaths: %+v", rbFailed.BackupPaths)
		}
		if _, err := os.Stat(rbFailed.BackupPaths[0]); err != nil {
			t.Fatalf("retained backup path missing on disk: %v", err)
		}
	})

	t.Run("delete_root_config_skips_verify_without_warning_or_ssh_call", func(t *testing.T) {
		home := t.TempDir()
		state := filepath.Join(home, "state")
		t.Setenv("HOME", home)
		t.Setenv("USERPROFILE", home)
		t.Setenv("XDG_STATE_HOME", state)

		tree, err := sc.LoadDefault()
		if err != nil {
			t.Fatal(err)
		}
		addPlan, err := Index(tree).Plan(Request{
			Command:  "add",
			Alias:    "solo",
			Settings: []Setting{{Key: "HostName", Value: "10.0.0.1"}},
		})
		if err != nil || addPlan.Capture() != nil {
			t.Fatalf("add: %v", err)
		}
		addPlan.Verify = VerifyOptions{RunSSH: func(context.Context, string, []string) ([]byte, error) { return nil, nil }}
		if _, err := addPlan.Commit(); err != nil {
			t.Fatal(err)
		}

		undoPlan, err := reload(t).UndoPlan()
		if err != nil || undoPlan.Capture() != nil {
			t.Fatalf("undo: %v", err)
		}
		calls := 0
		undoPlan.Verify = VerifyOptions{
			RunSSH: func(context.Context, string, []string) ([]byte, error) {
				calls++
				return nil, errors.New("must not be called when root config deleted")
			},
		}
		if _, err := undoPlan.Commit(); err != nil {
			t.Fatalf("undo deleting root config failed: %v", err)
		}
		if calls != 0 || len(undoPlan.VerifyWarnings) != 0 {
			t.Fatalf("expected zero ssh calls and zero warnings on root deletion, got calls=%d warns=%+v", calls, undoPlan.VerifyWarnings)
		}
	})

	t.Run("noop_commit_skips_verify", func(t *testing.T) {
		c := fixture(t, map[string]string{"config": "Host web\n    Port 22\n"})
		p, err := c.Plan(Request{Command: "set", Alias: "web", Settings: []Setting{{Key: "Port", Value: "22"}}})
		if err != nil || p.Capture() != nil {
			t.Fatalf("plan/capture: %v", err)
		}
		calls := 0
		p.Verify = VerifyOptions{
			RunSSH: func(context.Context, string, []string) ([]byte, error) {
				calls++
				return nil, nil
			},
		}
		if bkp, err := p.Commit(); err != nil || bkp != "" || calls != 0 || len(p.VerifyWarnings) != 0 {
			t.Fatalf("noop should skip verify: bkp=%q err=%v calls=%d warns=%+v", bkp, err, calls, p.VerifyWarnings)
		}
	})
}

func TestConfigurableBackupKeepPrunesPerFileAndOnLower(t *testing.T) {
	c := fixture(t, map[string]string{
		"config": "Include extra.conf\nHost host\n  HostName example.org\n  Port 22\n",
		"extra.conf": "Host other\n  HostName other.org\n  Port 2200\n",
	})
	rootPath := c.Tree.RootPath
	extraPath := filepath.Join(filepath.Dir(rootPath), "extra.conf")

	// Write 2 times to extra.conf first (kept intact regardless of config's pruning).
	for _, port := range []string{"2201", "2202"} {
		cat := reload(t)
		cat.BackupKeep = 3
		p, err := cat.Plan(Request{Command: "set", Alias: "other", Settings: []Setting{{Key: "Port", Value: port}}})
		if err != nil {
			t.Fatal(err)
		}
		if err := p.Capture(); err != nil {
			t.Fatal(err)
		}
		if _, err := p.Commit(); err != nil {
			t.Fatal(err)
		}
	}

	// Write 5 times to root config with BackupKeep = 3 -> only 3 newest kept for root, 2 kept for extra.conf.
	for i := 1; i <= 5; i++ {
		cat := reload(t)
		cat.BackupKeep = 3
		p, err := cat.Plan(Request{Command: "set", Alias: "host", Settings: []Setting{{Key: "Port", Value: fmt.Sprintf("%d", 2200+i)}}})
		if err != nil {
			t.Fatal(err)
		}
		if err := p.Capture(); err != nil {
			t.Fatal(err)
		}
		if _, err := p.Commit(); err != nil {
			t.Fatal(err)
		}
	}

	rootList, err := ListBackups(rootPath, BackupOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(rootList.Backups) != 3 {
		t.Fatalf("root backups with keep=3 after 5 writes = %d, want 3", len(rootList.Backups))
	}
	// Highest seq should be 7 (2 writes on extra + 5 writes on root), kept IDs 7, 6, 5.
	if rootList.Backups[0].Seq != 7 || rootList.Backups[1].Seq != 6 || rootList.Backups[2].Seq != 5 {
		t.Fatalf("unexpected root backup seqs: %+v", rootList.Backups)
	}
	extraList, err := ListBackups(extraPath, BackupOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(extraList.Backups) != 2 {
		t.Fatalf("extra.conf backups = %d, want 2 untouched", len(extraList.Backups))
	}

	// Lower BackupKeep to 2 -> next write prunes root backups to 2 (seqs 8, 7), extra.conf stays 2.
	cat := reload(t)
	cat.BackupKeep = 2
	p, err := cat.Plan(Request{Command: "set", Alias: "host", Settings: []Setting{{Key: "Port", Value: "2299"}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Capture(); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Commit(); err != nil {
		t.Fatal(err)
	}
	rootList, err = ListBackups(rootPath, BackupOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(rootList.Backups) != 2 || rootList.Backups[0].Seq != 8 || rootList.Backups[1].Seq != 7 {
		t.Fatalf("after lowering keep=2, got %+v, want seqs [8, 7]", rootList.Backups)
	}

	// BackupRestorePlan also honors BackupKeep (keep=1 -> keeps only 1 newest after restore commit).
	rp, err := PlanRestoreBackup("7", BackupOptions{BackupKeep: 1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rp.Commit(); err != nil {
		t.Fatal(err)
	}
	rootList, err = ListBackups(rootPath, BackupOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(rootList.Backups) != 1 || rootList.Backups[0].Seq != 9 {
		t.Fatalf("after PlanRestoreBackup keep=1, got %+v, want single seq 9", rootList.Backups)
	}
}
