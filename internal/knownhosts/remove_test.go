package knownhosts

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/bestony/sshc/internal/safewrite"
	sc "github.com/bestony/sshc/internal/sshconfig"
)

func TestPlanRemovePlainHashedMultiHostGlobalAndWildcard(t *testing.T) {
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	sysDir := filepath.Join(home, "etc-ssh")
	stateDir := filepath.Join(home, "state")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(sysDir, 0700); err != nil {
		t.Fatal(err)
	}

	k1 := syntheticEd25519Base64(11)
	k2 := syntheticEd25519Base64(12)
	k3 := syntheticEd25519Base64(13)
	k4 := syntheticEd25519Base64(14)
	hashedDB := syntheticHashedHost("[db.internal]:2222", 21)

	// Contains: UTF-8 BOM, CRLF & LF mixed, comment, malformed line, single plain match,
	// hashed match, comma multi-host line (with tabs & trailing comment), wildcard line, and no EOF newline.
	rawUser := "\xef\xbb\xbf# header comment\r\n" +
		"[db.internal]:2222 ssh-ed25519 " + k1 + " single\r\n" +
		"  malformed-line-keep-me\n" +
		hashedDB + " ssh-ed25519 " + k2 + " hashed\n" +
		"  [db.internal]:2222,[10.0.1.5]:2222\t\tssh-ed25519\t" + k3 + "  # keep peer\r\n" +
		"[*.internal]:2222 ssh-ed25519 " + k4 + " wildcard\n" +
		"stay.example ssh-ed25519 " + k4

	userPath := filepath.Join(sshDir, "known_hosts")
	realTarget := filepath.Join(sshDir, "known_hosts.real")
	if err := os.WriteFile(realTarget, []byte(rawUser), 0640); err != nil {
		t.Fatal(err)
	}
	symlinked := false
	if err := os.Symlink(realTarget, userPath); err == nil {
		symlinked = true
	} else {
		if err := os.WriteFile(userPath, []byte(rawUser), 0640); err != nil {
			t.Fatal(err)
		}
		realTarget = userPath
	}

	globalPath := filepath.Join(sysDir, "ssh_known_hosts")
	rawGlobal := "[db.internal]:2222 ssh-ed25519 " + k1 + " global\n"
	if err := os.WriteFile(globalPath, []byte(rawGlobal), 0644); err != nil {
		t.Fatal(err)
	}

	cfgPath := filepath.Join(sshDir, "config")
	if err := os.WriteFile(cfgPath, []byte("Host db-main\n    HostName db.internal\n    Port 2222\n"), 0600); err != nil {
		t.Fatal(err)
	}

	loadOpts := []sc.LoadOption{sc.WithHomeDir(home), sc.WithSystemSSHDir(sysDir)}
	tree, err := sc.LoadFile(cfgPath, loadOpts...)
	if err != nil {
		t.Fatal(err)
	}
	evalCtx := sc.EvalContext{HomeDir: home}
	opts := Options{
		LoadOptions: loadOpts,
		Getenv: func(k string) string {
			if k == "XDG_STATE_HOME" {
				return stateDir
			}
			return ""
		},
		UserHomeDir: func() (string, error) { return home, nil },
	}

	permBefore, err := safewrite.Permissions(realTarget)
	if err != nil {
		t.Fatal(err)
	}

	plan, err := PlanRemove(tree, evalCtx, "db-main", opts)
	if err != nil {
		t.Fatal(err)
	}
	removed, _, _, _ := plan.Totals()
	if removed != 3 {
		t.Fatalf("expected 3 removed (plain + hashed + multi-host token), got %d", removed)
	}

	// Verify warnings include both global readonly and wildcard preserved.
	hasGlobalWarn, hasWildcardWarn := false, false
	for _, w := range plan.Warnings {
		if w.Code == "global_known_hosts_readonly" {
			hasGlobalWarn = true
		}
		if w.Code == "wildcard_known_host_skipped" {
			hasWildcardWarn = true
		}
	}
	if !hasGlobalWarn || !hasWildcardWarn {
		t.Fatalf("expected global & wildcard warnings, got %+v", plan.Warnings)
	}

	// Dry-run: diff available, disk bytes and backups untouched.
	diff := plan.Diff()
	if diff == "" || !strings.Contains(diff, "-[db.internal]:2222") {
		t.Fatalf("unexpected diff:\n%s", diff)
	}
	if got, _ := os.ReadFile(realTarget); string(got) != rawUser {
		t.Fatal("dry-run mutated known_hosts")
	}
	if _, err := os.Stat(stateDir); !os.IsNotExist(err) {
		t.Fatalf("dry-run unexpectedly created backup dir: %v", err)
	}

	// Commit and verify exact byte-for-byte lossless result, symlink, permissions, backup location.
	res, err := plan.Commit()
	if err != nil {
		t.Fatal(err)
	}
	if !res.Changed || res.Backup == "" {
		t.Fatalf("expected changed with backup, got %+v", res)
	}
	wantBackupRoot, err := safewrite.Canonical(filepath.Join(stateDir, "sshc", "backups", "known_hosts"))
	if err != nil {
		t.Fatal(err)
	}
	if !safewrite.Under(wantBackupRoot, res.Backup) {
		t.Fatalf("backup %q not under %q", res.Backup, wantBackupRoot)
	}
	backupBytes, err := os.ReadFile(res.Backup)
	if err != nil || string(backupBytes) != rawUser {
		t.Fatalf("backup content mismatch: err=%v", err)
	}

	wantAfter := "\xef\xbb\xbf# header comment\r\n" +
		"  malformed-line-keep-me\n" +
		"  [10.0.1.5]:2222\t\tssh-ed25519\t" + k3 + "  # keep peer\r\n" +
		"[*.internal]:2222 ssh-ed25519 " + k4 + " wildcard\n" +
		"stay.example ssh-ed25519 " + k4

	gotAfter, err := os.ReadFile(realTarget)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotAfter) != wantAfter {
		t.Fatalf("byte-level mismatch:\ngot:  %q\nwant: %q", string(gotAfter), wantAfter)
	}

	// Global file completely untouched.
	gotGlobal, _ := os.ReadFile(globalPath)
	if string(gotGlobal) != rawGlobal {
		t.Fatal("global known_hosts was modified")
	}

	// Symlink and permissions/ACL preserved.
	if symlinked {
		if dst, err := os.Readlink(userPath); err != nil || dst != realTarget {
			t.Fatalf("symlink broken: dst=%q err=%v", dst, err)
		}
	}
	permAfter, err := safewrite.Permissions(realTarget)
	if err != nil || permAfter != permBefore {
		t.Fatalf("permissions changed: before=%q after=%q err=%v", permBefore, permAfter, err)
	}

	// No temp files left behind in ~/.ssh.
	entries, _ := os.ReadDir(sshDir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".sshc-") {
			t.Fatalf("leftover temp file in .ssh: %s", e.Name())
		}
	}

	// Verify no backup created inside ~/.ssh.
	canonSSH, _ := safewrite.Canonical(sshDir)
	if safewrite.Under(canonSSH, res.Backup) {
		t.Fatalf("backup %q fell inside ~/.ssh", res.Backup)
	}
	_ = runtime.GOOS
}

func TestPlanRemoveConcurrentModificationAndNoMatches(t *testing.T) {
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	stateDir := filepath.Join(home, "state")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatal(err)
	}
	k1 := syntheticEd25519Base64(30)
	userPath := filepath.Join(sshDir, "known_hosts")
	initial := "web.example ssh-ed25519 " + k1 + "\n"
	if err := os.WriteFile(userPath, []byte(initial), 0600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(sshDir, "config")
	if err := os.WriteFile(cfgPath, []byte("Host web\n    HostName web.example\nHost empty\n    HostName empty.example\n"), 0600); err != nil {
		t.Fatal(err)
	}
	loadOpts := []sc.LoadOption{sc.WithHomeDir(home), sc.WithSystemSSHDir(filepath.Join(home, "no-etc"))}
	tree, err := sc.LoadFile(cfgPath, loadOpts...)
	if err != nil {
		t.Fatal(err)
	}
	opts := Options{
		LoadOptions: loadOpts,
		Getenv: func(k string) string {
			if k == "XDG_STATE_HOME" {
				return stateDir
			}
			return ""
		},
		UserHomeDir: func() (string, error) { return home, nil },
	}

	// No matches -> changed=false, backup empty, zero writes.
	emptyPlan, err := PlanRemove(tree, sc.EvalContext{HomeDir: home}, "empty", opts)
	if err != nil {
		t.Fatal(err)
	}
	if emptyPlan.Changed() {
		t.Fatal("expected no change for unmatched host")
	}
	emptyRes, err := emptyPlan.Commit()
	if err != nil || emptyRes.Changed || emptyRes.Backup != "" {
		t.Fatalf("unexpected empty commit result: %+v err=%v", emptyRes, err)
	}

	// External modification before Commit -> concurrent_modification and external content preserved.
	plan, err := PlanRemove(tree, sc.EvalContext{HomeDir: home}, "web", opts)
	if err != nil {
		t.Fatal(err)
	}
	external := initial + "external.example ssh-ed25519 " + k1 + "\n"
	if err := os.WriteFile(userPath, []byte(external), 0600); err != nil {
		t.Fatal(err)
	}
	_, err = plan.Commit()
	var khErr *Error
	if !errors.As(err, &khErr) || khErr.Code != "concurrent_modification" {
		t.Fatalf("expected concurrent_modification, got %v", err)
	}
	after, _ := os.ReadFile(userPath)
	if !bytes.Equal(after, []byte(external)) {
		t.Fatalf("external edit was overwritten: got %q", string(after))
	}
}

func TestKnownHostsBackupKeepPrunesPerFile(t *testing.T) {
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	stateDir := filepath.Join(home, "state")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatal(err)
	}
	userPath := filepath.Join(sshDir, "known_hosts")
	cfgPath := filepath.Join(sshDir, "config")
	if err := os.WriteFile(cfgPath, []byte("Host web\n    HostName web.example\n"), 0600); err != nil {
		t.Fatal(err)
	}
	loadOpts := []sc.LoadOption{sc.WithHomeDir(home), sc.WithSystemSSHDir(filepath.Join(home, "no-etc"))}
	tree, err := sc.LoadFile(cfgPath, loadOpts...)
	if err != nil {
		t.Fatal(err)
	}
	opts := Options{
		LoadOptions: loadOpts,
		Getenv: func(k string) string {
			if k == "XDG_STATE_HOME" {
				return stateDir
			}
			return ""
		},
		UserHomeDir: func() (string, error) { return home, nil },
	}
	khBackupDir := filepath.Join(stateDir, "sshc", "backups", "known_hosts")
	countBackups := func() int {
		entries, err := os.ReadDir(khBackupDir)
		if err != nil {
			return 0
		}
		n := 0
		for _, e := range entries {
			if !e.IsDir() && !strings.HasPrefix(e.Name(), ".") {
				n++
			}
		}
		return n
	}

	// Write 5 times with BackupKeep = 3 -> keep 3 newest.
	for i := 1; i <= 5; i++ {
		if err := os.WriteFile(userPath, []byte("web.example ssh-ed25519 "+syntheticEd25519Base64(byte(40+i))+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		plan, err := PlanRemove(tree, sc.EvalContext{HomeDir: home}, "web", opts)
		if err != nil {
			t.Fatal(err)
		}
		plan.BackupKeep = 3
		if _, err := plan.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	if got := countBackups(); got != 3 {
		t.Fatalf("known_hosts backups with keep=3 after 5 writes = %d, want 3", got)
	}

	// Lower to BackupKeep = 2 -> next write prunes to 2.
	if err := os.WriteFile(userPath, []byte("web.example ssh-ed25519 "+syntheticEd25519Base64(50)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	plan, err := PlanRemove(tree, sc.EvalContext{HomeDir: home}, "web", opts)
	if err != nil {
		t.Fatal(err)
	}
	plan.BackupKeep = 2
	if _, err := plan.Commit(); err != nil {
		t.Fatal(err)
	}
	if got := countBackups(); got != 2 {
		t.Fatalf("known_hosts backups after lowering keep=2 = %d, want 2", got)
	}
}
