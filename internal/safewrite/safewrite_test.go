package safewrite

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	sc "github.com/bestony/sshc/internal/sshconfig"
)

func TestCanonicalAndSymlinkPreservation(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target.conf")
	link := filepath.Join(dir, "link.conf")
	if err := os.WriteFile(target, []byte("before\n"), 0640); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}

	got, err := Canonical(link)
	if err != nil {
		t.Fatal(err)
	}
	want, err := Canonical(target)
	if err != nil {
		t.Fatal(err)
	}
	if !SamePath(got, want) {
		t.Fatalf("Canonical(link)=%q, want %q", got, want)
	}

	// Non-existent file under an existing symlinked directory still resolves canonically.
	subDir := filepath.Join(dir, "real-sub")
	linkDir := filepath.Join(dir, "link-sub")
	if err := os.Mkdir(subDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(subDir, linkDir); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	nonExist := filepath.Join(linkDir, "known_hosts")
	resolvedNonExist, err := Canonical(nonExist)
	if err != nil {
		t.Fatal(err)
	}
	wantSub, _ := Canonical(filepath.Join(subDir, "known_hosts"))
	if !SamePath(resolvedNonExist, wantSub) {
		t.Fatalf("Canonical(nonExist)=%q, want %q", resolvedNonExist, wantSub)
	}
}

func TestStageDotPrefixPreserveAndReplace(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "known_hosts")
	if err := os.WriteFile(dest, []byte("old\r\n"), 0640); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(dest)
	if err != nil {
		t.Fatal(err)
	}
	permBefore, err := Permissions(dest)
	if err != nil {
		t.Fatal(err)
	}

	temp, err := Stage(dir, []byte("new\r\n"), info, dest)
	if err != nil {
		t.Fatal(err)
	}
	base := filepath.Base(temp)
	if !strings.HasPrefix(base, ".sshc-") {
		t.Fatalf("staged temp file %q must start with '.sshc-' to avoid OpenSSH Include glob", base)
	}
	if err := ReplaceFile(temp, dest, true); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(dest)
	if err != nil || string(got) != "new\r\n" {
		t.Fatalf("replaced content=%q err=%v", string(got), err)
	}
	permAfter, err := Permissions(dest)
	if err != nil || permAfter != permBefore {
		t.Fatalf("permissions changed: before=%q after=%q err=%v", permBefore, permAfter, err)
	}
}

func TestPrivateDirAndPrivateFileUnix(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permission bit assertions")
	}
	dir := filepath.Join(t.TempDir(), "nested", ".ssh")
	if err := EnsurePrivateDir(dir); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0700 {
		t.Fatalf("PrivateDir mode=%o, want 0700", st.Mode().Perm())
	}

	keyPath := filepath.Join(dir, "id_test")
	if err := os.WriteFile(keyPath, []byte("synthetic-key"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := PrivateFile(keyPath); err != nil {
		t.Fatal(err)
	}
	kst, err := os.Stat(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if kst.Mode().Perm() != 0600 {
		t.Fatalf("PrivateFile mode=%o, want 0600", kst.Mode().Perm())
	}

	staged, err := StagePrivate(dir, []byte("brand-new"))
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(staged)
	sst, err := os.Stat(staged)
	if err != nil {
		t.Fatal(err)
	}
	if sst.Mode().Perm() != 0600 {
		t.Fatalf("StagePrivate mode=%o, want 0600", sst.Mode().Perm())
	}
}

func TestValidateBackupDirRejectsSSHAndIncludeOverlap(t *testing.T) {
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	incDir := filepath.Join(home, "custom-inc")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(incDir, 0700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(sshDir, "config")
	incGlob := filepath.ToSlash(filepath.Join(incDir, "*.conf"))
	if err := os.WriteFile(cfgPath, []byte("Include "+incGlob+"\nHost a\n  HostName 10.0.0.1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	tree, err := sc.LoadFile(cfgPath, sc.WithHomeDir(home))
	if err != nil {
		t.Fatal(err)
	}
	homeFn := func() (string, error) { return home, nil }

	// Default XDG_STATE_HOME -> ~/.local/state/sshc/backups succeeds.
	got, err := ValidateBackupDir(tree, func(string) string { return "" }, homeFn)
	if err != nil {
		t.Fatalf("default backup dir failed: %v", err)
	}
	wantDefault, _ := Canonical(filepath.Join(home, ".local", "state", "sshc", "backups"))
	if !SamePath(got, wantDefault) {
		t.Fatalf("default backup dir=%q, want %q", got, wantDefault)
	}

	// Custom valid XDG_STATE_HOME succeeds.
	customState := filepath.Join(home, "my-state")
	got, err = ValidateBackupDir(tree, func(k string) string {
		if k == "XDG_STATE_HOME" {
			return customState
		}
		return ""
	}, homeFn)
	if err != nil {
		t.Fatalf("custom XDG_STATE_HOME failed: %v", err)
	}
	wantCustom, _ := Canonical(filepath.Join(customState, "sshc", "backups"))
	if !SamePath(got, wantCustom) {
		t.Fatalf("custom backup dir=%q, want %q", got, wantCustom)
	}

	// Overlapping ~/.ssh or Include directory must be rejected.
	for _, forbidden := range []string{sshDir, incDir} {
		_, err := ValidateBackupDir(tree, func(k string) string {
			if k == "XDG_STATE_HOME" {
				return forbidden
			}
			return ""
		}, homeFn)
		if err == nil {
			t.Fatalf("expected error when XDG_STATE_HOME=%q overlaps SSH/Include dir", forbidden)
		}
	}
}

func TestValidateBackupDirWithCustomRootInHomeAndSameDirRejection(t *testing.T) {
	home := t.TempDir()
	homeFn := func() (string, error) { return home, nil }

	// Custom config directly in $HOME (~/work_ssh_config) with an Include subdir.
	incDir := filepath.Join(home, "work-inc")
	if err := os.MkdirAll(incDir, 0700); err != nil {
		t.Fatal(err)
	}
	rootCfg := filepath.Join(home, "work_ssh_config")
	if err := os.WriteFile(rootCfg, []byte("Include "+filepath.ToSlash(filepath.Join(incDir, "*.conf"))+"\nHost app\n  HostName 10.0.0.1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	tree, err := sc.LoadFile(rootCfg, sc.WithHomeDir(home))
	if err != nil {
		t.Fatal(err)
	}

	// Default ~/.local/state/sshc/backups MUST succeed even when $HOME is passed in extraForbidden (e.g., mv/import/undo).
	got, err := ValidateBackupDirWithExtra(tree, []string{home, incDir}, func(string) string { return "" }, homeFn)
	if err != nil {
		t.Fatalf("expected default backup dir to succeed for ~/work_ssh_config, got: %v", err)
	}
	wantDefault, _ := Canonical(filepath.Join(home, ".local", "state", "sshc", "backups"))
	if !SamePath(got, wantDefault) {
		t.Fatalf("got %q, want %q", got, wantDefault)
	}

	// Include dir is still strictly rejected via Under.
	if _, err := ValidateBackupDirWithExtra(tree, []string{home}, func(k string) string {
		if k == "XDG_STATE_HOME" {
			return incDir
		}
		return ""
	}, homeFn); err == nil {
		t.Fatalf("expected error when XDG_STATE_HOME overlaps Include dir %q", incDir)
	}

	// Custom config located directly inside the backup directory itself MUST be rejected via SamePath.
	customState := filepath.Join(home, "state")
	backupExact := filepath.Join(customState, "sshc", "backups")
	if err := os.MkdirAll(backupExact, 0700); err != nil {
		t.Fatal(err)
	}
	inBackupCfg := filepath.Join(backupExact, "ssh_config")
	if err := os.WriteFile(inBackupCfg, []byte("Host x\n  HostName 10.0.0.9\n"), 0600); err != nil {
		t.Fatal(err)
	}
	inBackupTree, err := sc.LoadFile(inBackupCfg, sc.WithHomeDir(home))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateBackupDir(inBackupTree, func(k string) string {
		if k == "XDG_STATE_HOME" {
			return customState
		}
		return ""
	}, homeFn); err == nil {
		t.Fatalf("expected error when backup dir equals custom root config dir %q", backupExact)
	}
}

func TestUnifiedDiff(t *testing.T) {
	if got := UnifiedDiff("f", []byte("a\n"), []byte("a\n"), true, false); got != "" {
		t.Fatalf("expected empty diff, got %q", got)
	}
	diff := UnifiedDiff("known_hosts", []byte("a\nb\nc\n"), []byte("a\nc\n"), true, false)
	if !strings.Contains(diff, "--- known_hosts\n+++ known_hosts (after)\n") || !strings.Contains(diff, "-b\n") {
		t.Fatalf("unexpected diff:\n%s", diff)
	}
}

func TestTryLockFile(t *testing.T) {
	dir := t.TempDir()
	lockPath := filepath.Join(dir, ".lock")

	f1, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer f1.Close()

	locked, err := TryLockFile(f1)
	if err != nil || !locked {
		t.Fatalf("first TryLockFile = (%v, %v), want (true, nil)", locked, err)
	}

	f2, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer f2.Close()

	locked2, err := TryLockFile(f2)
	if err != nil || locked2 {
		t.Fatalf("contended TryLockFile = (%v, %v), want (false, nil)", locked2, err)
	}

	if err := f1.Close(); err != nil {
		t.Fatal(err)
	}
	locked3, err := TryLockFile(f2)
	if err != nil || !locked3 {
		t.Fatalf("post-release TryLockFile = (%v, %v), want (true, nil)", locked3, err)
	}
}
