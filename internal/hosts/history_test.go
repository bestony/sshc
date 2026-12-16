package hosts

import (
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
