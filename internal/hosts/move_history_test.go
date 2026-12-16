package hosts

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestMoveCommitRollbackOnSecondWriteFailure(t *testing.T) {
	t.Run("existing target rolls back byte-for-byte when second write fails", func(t *testing.T) {
		srcBefore := "Include config.d/*\n\n# note for web-1\n# sshc: tags=prod group=work\nHost web-1\n    HostName 10.0.1.10\n\nHost keep\n    HostName 10.0.1.20\n"
		dstBefore := "Host other\n    HostName 10.0.2.1\n\nHost *\n    ServerAliveInterval 60\n"
		c := fixture(t, map[string]string{
			"config":        srcBefore,
			"config.d/work": dstBefore,
		})
		sshDir := filepath.Dir(c.Tree.RootPath)
		workPath := filepath.Join(sshDir, "config.d", "work")

		p, err := c.PlanMove(MoveRequest{Alias: "web-1", TargetFile: workPath})
		if err != nil {
			t.Fatal(err)
		}
		if err := p.Capture(); err != nil {
			t.Fatal(err)
		}

		// Simulate step-2 (source write) failure after step-1 (target write) succeeds.
		origReplace := replaceFileFn
		t.Cleanup(func() { replaceFileFn = origReplace })
		calls := 0
		replaceFileFn = func(temp, dest string, exists bool) error {
			calls++
			if calls == 2 {
				return errors.New("simulated second write failure")
			}
			return origReplace(temp, dest, exists)
		}

		if _, err := p.Commit(); !codeIs(err, "write_failed") {
			t.Fatalf("expected write_failed, got %v", err)
		}
		if calls != 2 {
			t.Fatalf("expected 2 replace calls (target then source), got %d", calls)
		}

		// Both files must be byte-for-byte identical to before the failed move.
		gotSrc, err := os.ReadFile(c.Tree.RootPath)
		if err != nil || string(gotSrc) != srcBefore {
			t.Fatalf("source not restored:\ngot:  %q\nwant: %q\nerr:  %v", string(gotSrc), srcBefore, err)
		}
		gotDst, err := os.ReadFile(workPath)
		if err != nil || string(gotDst) != dstBefore {
			t.Fatalf("target not rolled back:\ngot:  %q\nwant: %q\nerr:  %v", string(gotDst), dstBefore, err)
		}

		// Failed move must not enter undo history.
		if _, err := reload(t).UndoPlan(); !codeIs(err, "nothing_to_undo") {
			t.Fatalf("expected nothing_to_undo after failed mv rollback, got %v", err)
		}
	})

	t.Run("newly created target is deleted on rollback when second write fails", func(t *testing.T) {
		srcBefore := "Include config.d/*\n# sshc: tags=prod\nHost web-1\n    HostName 10.0.1.10\n"
		c := fixture(t, map[string]string{"config": srcBefore})
		sshDir := filepath.Dir(c.Tree.RootPath)
		newTarget := filepath.Join(sshDir, "config.d", "work")

		p, err := c.PlanMove(MoveRequest{Alias: "web-1", TargetFile: newTarget})
		if err != nil {
			t.Fatal(err)
		}
		if err := p.Capture(); err != nil {
			t.Fatal(err)
		}

		origReplace := replaceFileFn
		t.Cleanup(func() { replaceFileFn = origReplace })
		calls := 0
		replaceFileFn = func(temp, dest string, exists bool) error {
			calls++
			if calls == 2 {
				return errors.New("simulated second write failure")
			}
			return origReplace(temp, dest, exists)
		}

		if _, err := p.Commit(); !codeIs(err, "write_failed") {
			t.Fatalf("expected write_failed, got %v", err)
		}

		gotSrc, err := os.ReadFile(c.Tree.RootPath)
		if err != nil || string(gotSrc) != srcBefore {
			t.Fatalf("source altered on failed move: %q (err=%v)", string(gotSrc), err)
		}
		if _, err := os.Stat(newTarget); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("newly created target was not removed on rollback, stat err=%v", err)
		}
		if _, err := reload(t).UndoPlan(); !codeIs(err, "nothing_to_undo") {
			t.Fatalf("expected nothing_to_undo, got %v", err)
		}
	})
}

func TestMoveCommitNewFilePermissionsBackupsAndAtomicUndoChain(t *testing.T) {
	initialCfg := "Include config.d/*\n# note\n# sshc: tags=prod group=work\nHost web-1\n    HostName 10.0.1.10\n    Port 22\n"
	c := fixture(t, map[string]string{"config": initialCfg})
	sshDir := filepath.Dir(c.Tree.RootPath)
	newTarget := filepath.Join(sshDir, "config.d", "work")
	stateDir := os.Getenv("XDG_STATE_HOME")
	wantBackupDir, err := canonical(filepath.Join(stateDir, "sshc", "backups"))
	if err != nil {
		t.Fatal(err)
	}

	// 1. Single-file edit before mv (set Port 2222).
	set1, err := c.Plan(Request{Command: "set", Alias: "web-1", Settings: []Setting{{Key: "Port", Value: "2222"}}})
	if err != nil || set1.Capture() != nil {
		t.Fatalf("set1 plan/capture: %v", err)
	}
	if _, err := set1.Commit(); err != nil {
		t.Fatal(err)
	}
	afterSet1, _ := os.ReadFile(c.Tree.RootPath)

	// 2. Move web-1 into brand-new config.d/work (parent dir config.d does not exist yet).
	mvPlan, err := reload(t).PlanMove(MoveRequest{Alias: "web-1", TargetFile: newTarget})
	if err != nil || mvPlan.Capture() != nil {
		t.Fatalf("mv plan/capture: %v", err)
	}
	res, err := mvPlan.Commit()
	if err != nil {
		t.Fatalf("mv commit failed: %v", err)
	}
	if !res.Changed || res.SourceBackup == "" || res.TargetBackup == "" || res.SourceBackup == res.TargetBackup {
		t.Fatalf("expected two distinct backups, got %+v", res)
	}
	if !strings.HasPrefix(res.SourceBackup, wantBackupDir) || !strings.HasPrefix(res.TargetBackup, wantBackupDir) {
		t.Fatalf("backups outside XDG_STATE_HOME: %+v want prefix %s", res, wantBackupDir)
	}
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(filepath.Dir(newTarget)); err != nil || info.Mode().Perm() != 0o700 {
			t.Fatalf("new parent dir mode = %v, err=%v", info, err)
		}
		if info, err := os.Stat(newTarget); err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("new target file mode = %v, err=%v", info, err)
		}
	}

	// Verify no leftover dot-temp files in .ssh or config.d.
	for _, dir := range []string{sshDir, filepath.Dir(newTarget)} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".sshc-") {
				t.Fatalf("leftover temp file in %s: %s", dir, e.Name())
			}
		}
	}

	// 3. Single-file edit after mv (set Port 2223 in config.d/work).
	set2, err := reload(t).Plan(Request{Command: "set", Alias: "web-1", Settings: []Setting{{Key: "Port", Value: "2223"}}})
	if err != nil || set2.Capture() != nil {
		t.Fatalf("set2 plan/capture: %v", err)
	}
	if _, err := set2.Commit(); err != nil {
		t.Fatal(err)
	}

	// 4. First undo reverts set2 (Port 2223 -> 2222 in config.d/work).
	u1, err := reload(t).UndoPlan()
	if err != nil || u1.Capture() != nil {
		t.Fatalf("u1: %v", err)
	}
	if u1.Target != "set" || len(u1.UndoFiles) != 0 {
		t.Fatalf("expected single-file undo for set2, got %+v", u1)
	}
	if _, err := u1.Commit(); err != nil {
		t.Fatal(err)
	}

	// 5. Second undo atomically reverts mv (restores config to afterSet1 and removes newly created config.d/work).
	u2, err := reload(t).UndoPlan()
	if err != nil || u2.Capture() != nil {
		t.Fatalf("u2: %v", err)
	}
	if u2.Target != "mv" || len(u2.UndoFiles) != 2 {
		t.Fatalf("expected two-file undo for mv, got target=%q len=%d", u2.Target, len(u2.UndoFiles))
	}
	diff := u2.Diff()
	if !strings.Contains(diff, "+Host web-1") || !strings.Contains(diff, "-Host web-1") {
		t.Fatalf("expected combined diff for both files, got:\n%s", diff)
	}

	// Verify simulated failure on undo step-2 rolls back undo step-1 cleanly.
	origRemove := removeFileFn
	removeFileFn = func(name string) error {
		return errors.New("simulated undo step-2 failure")
	}
	if _, err := u2.Commit(); !codeIs(err, "write_failed") {
		removeFileFn = origRemove
		t.Fatalf("expected write_failed on simulated undo step-2 failure, got %v", err)
	}
	removeFileFn = origRemove
	// After failed undo rollback, config.d/work still exists and config is still post-mv.
	if _, err := os.Stat(newTarget); err != nil {
		t.Fatalf("failed undo should have preserved newTarget, err=%v", err)
	}

	// Now run real atomic undo of mv.
	u2Real, err := reload(t).UndoPlan()
	if err != nil || u2Real.Capture() != nil {
		t.Fatalf("u2Real: %v", err)
	}
	if backup, err := u2Real.Commit(); err != nil || backup == "" || len(u2Real.UndoBackups) != 2 {
		t.Fatalf("u2Real commit failed: backup=%q backups=%v err=%v", backup, u2Real.UndoBackups, err)
	}
	if _, err := os.Stat(newTarget); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected newTarget deleted after undo of mv, stat err=%v", err)
	}
	gotCfg, _ := os.ReadFile(c.Tree.RootPath)
	if !bytes.Equal(gotCfg, afterSet1) {
		t.Fatalf("config after undo of mv mismatch:\ngot:  %q\nwant: %q", string(gotCfg), string(afterSet1))
	}

	// 6. Third undo reverts set1 back to initialCfg.
	u3, err := reload(t).UndoPlan()
	if err != nil || u3.Capture() != nil {
		t.Fatalf("u3: %v", err)
	}
	if _, err := u3.Commit(); err != nil {
		t.Fatal(err)
	}
	gotFinal, _ := os.ReadFile(c.Tree.RootPath)
	if string(gotFinal) != initialCfg {
		t.Fatalf("final restored config mismatch:\ngot:  %q\nwant: %q", string(gotFinal), initialCfg)
	}
	if _, err := reload(t).UndoPlan(); !codeIs(err, "nothing_to_undo") {
		t.Fatalf("expected nothing_to_undo after full chain, got %v", err)
	}
}

func TestMoveConcurrentModificationBackupDirSymlinkAndPartialCrashRecovery(t *testing.T) {
	srcOrig := "\xef\xbb\xbf# note\r\n# sshc: tags=prod\r\nHost web-1\r\n    HostName 10.0.1.10\r\nHost keep\r\n    Port 22\r\n"
	dstOrig := "\xef\xbb\xbfHost *\r\n    ServerAliveInterval 60\r\n"
	c := fixture(t, map[string]string{
		"config":   "Include src-link\nInclude dst-link\n",
		"src-real": srcOrig,
		"dst-real": dstOrig,
	})
	sshDir := filepath.Dir(c.Tree.RootPath)
	srcReal := filepath.Join(sshDir, "src-real")
	dstReal := filepath.Join(sshDir, "dst-real")
	srcLink := filepath.Join(sshDir, "src-link")
	dstLink := filepath.Join(sshDir, "dst-link")
	if err := os.Symlink(srcReal, srcLink); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if err := os.Symlink(dstReal, dstLink); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}

	srcPermBefore, err := permissions(srcReal)
	if err != nil {
		t.Fatal(err)
	}
	dstPermBefore, err := permissions(dstReal)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Backup directory inside .ssh must fail with write_failed leaving both files untouched.
	origState := os.Getenv("XDG_STATE_HOME")
	t.Setenv("XDG_STATE_HOME", sshDir)
	badPlan, err := reload(t).PlanMove(MoveRequest{Alias: "web-1", TargetFile: dstLink})
	if err != nil || badPlan.Capture() != nil {
		t.Fatalf("badPlan: %v", err)
	}
	if _, err := badPlan.Commit(); !codeIs(err, "write_failed") {
		t.Fatalf("expected write_failed for backup inside .ssh, got %v", err)
	}
	if got, _ := os.ReadFile(srcReal); string(got) != srcOrig {
		t.Fatal("failed backup dir check altered source")
	}
	if got, _ := os.ReadFile(dstReal); string(got) != dstOrig {
		t.Fatal("failed backup dir check altered target")
	}
	t.Setenv("XDG_STATE_HOME", origState)

	// 2. Concurrent modification of target before commit -> concurrent_modification leaving both external edits intact.
	concPlan, err := reload(t).PlanMove(MoveRequest{Alias: "web-1", TargetFile: dstLink})
	if err != nil || concPlan.Capture() != nil {
		t.Fatalf("concPlan: %v", err)
	}
	if err := os.WriteFile(dstReal, []byte(dstOrig+"# external\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := concPlan.Commit(); !codeIs(err, "concurrent_modification") {
		t.Fatalf("expected concurrent_modification, got %v", err)
	}
	// Restore dstReal for next sub-check.
	if err := os.WriteFile(dstReal, []byte(dstOrig), 0o600); err != nil {
		t.Fatal(err)
	}

	// 3. Successful move preserves both symlinks, BOM, CRLF, and exact permissions/ACLs.
	okPlan, err := reload(t).PlanMove(MoveRequest{Alias: "web-1", TargetFile: dstLink})
	if err != nil || okPlan.Capture() != nil {
		t.Fatalf("okPlan: %v", err)
	}
	okPlan.Verify = VerifyOptions{Disabled: true}
	res, err := okPlan.Commit()
	if err != nil || !res.Changed {
		t.Fatalf("okPlan commit: %+v %v", res, err)
	}
	if linkTarget, err := os.Readlink(srcLink); err != nil || linkTarget != srcReal {
		t.Fatalf("src symlink broken: %q %v", linkTarget, err)
	}
	if linkTarget, err := os.Readlink(dstLink); err != nil || linkTarget != dstReal {
		t.Fatalf("dst symlink broken: %q %v", linkTarget, err)
	}
	if perm, err := permissions(srcReal); err != nil || perm != srcPermBefore {
		t.Fatalf("src perm changed: got %q want %q (%v)", perm, srcPermBefore, err)
	}
	if perm, err := permissions(dstReal); err != nil || perm != dstPermBefore {
		t.Fatalf("dst perm changed: got %q want %q (%v)", perm, dstPermBefore, err)
	}

	// 4. External modification to target after mv makes UndoPlan return concurrent_modification without changing either file.
	afterDst, _ := os.ReadFile(dstReal)
	afterSrc, _ := os.ReadFile(srcReal)
	if err := os.WriteFile(dstReal, append(afterDst, []byte("# edited\r\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := reload(t).UndoPlan(); !codeIs(err, "concurrent_modification") {
		t.Fatalf("expected concurrent_modification when mv target modified externally, got %v", err)
	}
	if got, _ := os.ReadFile(srcReal); !bytes.Equal(got, afterSrc) {
		t.Fatal("UndoPlan mutated source on conflict")
	}

	// 5. Simulate partial-commit crash recovery (.pending pair where target=After, source=Before).
	if err := os.WriteFile(dstReal, afterDst, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(srcReal, []byte(srcOrig), 0o600); err != nil {
		t.Fatal(err)
	}
	tgtPending := strings.TrimSuffix(res.TargetBackup, ".json") + ".pending"
	srcPending := strings.TrimSuffix(res.SourceBackup, ".json") + ".pending"
	if err := os.Rename(res.TargetBackup, tgtPending); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(res.SourceBackup, srcPending); err != nil {
		t.Fatal(err)
	}
	// Read-only UndoPlan must report conflict and not mutate disk.
	if _, err := reload(t).UndoPlan(); !codeIs(err, "concurrent_modification") {
		t.Fatalf("expected concurrent_modification on read-only partial pending check, got %v", err)
	}
	// Next write under lock recovers partial pending by rolling target back to dstOrig and cleaning pendings.
	backupDir := filepath.Dir(tgtPending)
	h, err := openHistory(backupDir, true)
	if err != nil {
		t.Fatalf("openHistory recover failed: %v", err)
	}
	if len(h.active) != 0 {
		t.Fatalf("expected empty active history after partial crash rollback, got %+v", h.active)
	}
	if got, _ := os.ReadFile(dstReal); string(got) != dstOrig {
		t.Fatalf("crash recovery did not roll back target:\ngot:  %q\nwant: %q", string(got), dstOrig)
	}
	if _, err := os.Stat(tgtPending); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected tgtPending removed, err=%v", err)
	}
	if _, err := os.Stat(srcPending); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected srcPending removed, err=%v", err)
	}
}

func TestMoveAndMultiUndoPostWriteVerifyRollback(t *testing.T) {
	t.Run("mv_rejected_rolls_back_both_files_and_deletes_new_target", func(t *testing.T) {
		srcBefore := "Include config.d/*\nHost web-1\n    HostName 10.0.1.10\nHost keep\n    HostName 10.0.1.20\n"
		c := fixture(t, map[string]string{"config": srcBefore})
		sshDir := filepath.Dir(c.Tree.RootPath)
		newTarget := filepath.Join(sshDir, "config.d", "work")

		p, err := c.PlanMove(MoveRequest{Alias: "web-1", TargetFile: newTarget})
		if err != nil || p.Capture() != nil {
			t.Fatalf("plan/capture: %v", err)
		}
		calls := 0
		p.Verify = VerifyOptions{
			RunSSH: func(context.Context, string, []string) ([]byte, error) {
				calls++
				return []byte(newTarget + " line 2: Bad configuration option: bad\n"), errors.New("exit status 255")
			},
		}
		var rejected *ConfigRejectedError
		if _, err := p.Commit(); !errors.As(err, &rejected) {
			t.Fatalf("expected ConfigRejectedError, got %v", err)
		}
		if calls != 1 || !rejected.MultiFile || rejected.Line != 2 {
			t.Fatalf("unexpected rejected=%+v calls=%d", rejected, calls)
		}
		if gotSrc, _ := os.ReadFile(c.Tree.RootPath); string(gotSrc) != srcBefore {
			t.Fatalf("source not restored: got=%q want=%q", string(gotSrc), srcBefore)
		}
		if _, err := os.Stat(newTarget); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("newly created target not deleted on rollback: err=%v", err)
		}
		if _, err := reload(t).UndoPlan(); !codeIs(err, "nothing_to_undo") {
			t.Fatalf("expected nothing_to_undo, got %v", err)
		}
	})

	t.Run("mv_rollback_failure_preserves_both_pending_backups", func(t *testing.T) {
		srcBefore := "Include config.d/*\nHost web-1\n    HostName 10.0.1.10\n"
		dstBefore := "Host other\n    HostName 10.0.2.1\n"
		c := fixture(t, map[string]string{"config": srcBefore, "config.d/work": dstBefore})
		workPath := filepath.Join(filepath.Dir(c.Tree.RootPath), "config.d", "work")

		p, err := c.PlanMove(MoveRequest{Alias: "web-1", TargetFile: workPath})
		if err != nil || p.Capture() != nil {
			t.Fatalf("plan/capture: %v", err)
		}
		p.Verify = VerifyOptions{
			RunSSH: func(context.Context, string, []string) ([]byte, error) {
				return []byte("config line 1: bad\n"), errors.New("exit status 255")
			},
		}
		origRB := rollbackReplaceFileFn
		t.Cleanup(func() { rollbackReplaceFileFn = origRB })
		rollbackReplaceFileFn = func(temp, dest string, exists bool) error {
			return errors.New("simulated mv rollback failure")
		}

		var rbFailed *RollbackFailedError
		if _, err := p.Commit(); !errors.As(err, &rbFailed) {
			t.Fatalf("expected RollbackFailedError, got %v", err)
		}
		if len(rbFailed.BackupPaths) != 2 {
			t.Fatalf("expected 2 preserved backup paths, got %+v", rbFailed.BackupPaths)
		}
		for _, bp := range rbFailed.BackupPaths {
			if _, err := os.Stat(bp); err != nil {
				t.Fatalf("missing retained backup %q: %v", bp, err)
			}
		}
	})

	t.Run("multi_undo_rejected_recreates_deleted_target_and_restores_source", func(t *testing.T) {
		srcBefore := "Include config.d/*\nHost web-1\n    HostName 10.0.1.10\n"
		c := fixture(t, map[string]string{"config": srcBefore})
		newTarget := filepath.Join(filepath.Dir(c.Tree.RootPath), "config.d", "work")

		mv, err := c.PlanMove(MoveRequest{Alias: "web-1", TargetFile: newTarget})
		if err != nil || mv.Capture() != nil {
			t.Fatalf("mv: %v", err)
		}
		mv.Verify = VerifyOptions{RunSSH: func(context.Context, string, []string) ([]byte, error) { return nil, nil }}
		if _, err := mv.Commit(); err != nil {
			t.Fatal(err)
		}
		srcAfterMv, _ := os.ReadFile(c.Tree.RootPath)
		dstAfterMv, _ := os.ReadFile(newTarget)

		u, err := reload(t).UndoPlan()
		if err != nil || u.Capture() != nil {
			t.Fatalf("undo plan: %v", err)
		}
		u.Verify = VerifyOptions{
			RunSSH: func(context.Context, string, []string) ([]byte, error) {
				return []byte("config line 1: reject multi undo\n"), errors.New("exit status 255")
			},
		}
		var rejected *ConfigRejectedError
		if _, err := u.Commit(); !errors.As(err, &rejected) || !rejected.MultiFile {
			t.Fatalf("expected MultiFile ConfigRejectedError, got %v", err)
		}
		if gotSrc, _ := os.ReadFile(c.Tree.RootPath); !bytes.Equal(gotSrc, srcAfterMv) {
			t.Fatalf("multi-undo rollback did not restore source")
		}
		if gotDst, err := os.ReadFile(newTarget); err != nil || !bytes.Equal(gotDst, dstAfterMv) {
			t.Fatalf("multi-undo rollback did not recreate deleted target: err=%v got=%q", err, string(gotDst))
		}
	})
}
