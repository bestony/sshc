package settings

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/bestony/sshc/internal/safewrite"
)

func TestPlanSetCreatePrivateDirAndFileWithoutBackupOrAppData(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	// Plant AppData and Application Support decoys that must never be touched.
	for _, decoy := range []string{
		filepath.Join(home, "AppData", "Roaming", "sshc", "config.toml"),
		filepath.Join(home, "Library", "Application Support", "sshc", "config.toml"),
	} {
		if err := os.MkdirAll(filepath.Dir(decoy), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(decoy, []byte("color = \"always\"\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}

	env := envMap(map[string]string{
		"APPDATA": filepath.Join(home, "AppData", "Roaming"),
	})

	plan, err := PlanSet("color", "never", env, homeFunc(home), CLIOverrides{})
	if err != nil {
		t.Fatalf("PlanSet err = %v", err)
	}
	if !plan.Changed || plan.Old != nil || plan.New != ColorNever || plan.Override != nil {
		t.Fatalf("unexpected plan: %+v", plan)
	}
	// Dry-run / pre-commit must leave ~/.config/sshc and ~/.local/state/sshc untouched.
	if _, err := os.Stat(filepath.Join(home, ".config")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("PlanSet created ~/.config before Commit: %v", err)
	}
	if _, err := os.Stat(filepath.Join(home, ".local")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("PlanSet created ~/.local before Commit: %v", err)
	}
	if diff := plan.Diff(); !strings.Contains(diff, "+color = \"never\"") {
		t.Fatalf("unexpected diff:\n%s", diff)
	}

	res, err := plan.Commit()
	if err != nil {
		t.Fatalf("Commit err = %v", err)
	}
	if !res.Changed || res.Backup != "" {
		t.Fatalf("first-create CommitResult = %+v, want Changed=true Backup=\"\"", res)
	}

	cfgPath := filepath.Join(home, ".config", "sshc", "config.toml")
	got, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "color = \"never\"\n" {
		t.Fatalf("written config.toml = %q, want %q", string(got), "color = \"never\"\n")
	}

	if runtime.GOOS != "windows" {
		dirInfo, err := os.Stat(filepath.Dir(cfgPath))
		if err != nil || dirInfo.Mode().Perm() != 0700 {
			t.Fatalf("config dir mode = %v (err=%v), want 0700", dirInfo.Mode().Perm(), err)
		}
		fileInfo, err := os.Stat(cfgPath)
		if err != nil || fileInfo.Mode().Perm() != 0600 {
			t.Fatalf("config file mode = %v (err=%v), want 0600", fileInfo.Mode().Perm(), err)
		}
	}

	// Ensure no stray config.toml.* backup file was created on initial file creation.
	backupDir := filepath.Join(home, ".local", "state", "sshc", "backups", "settings")
	if entries, err := os.ReadDir(backupDir); err == nil {
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), "config.toml.") {
				t.Fatalf("unexpected backup created for previously nonexistent file: %s", e.Name())
			}
		}
	}

	// Decoys untouched.
	for _, decoy := range []string{
		filepath.Join(home, "AppData", "Roaming", "sshc", "config.toml"),
		filepath.Join(home, "Library", "Application Support", "sshc", "config.toml"),
	} {
		b, err := os.ReadFile(decoy)
		if err != nil || string(b) != "color = \"always\"\n" {
			t.Fatalf("decoy %q changed: %q %v", decoy, string(b), err)
		}
	}
}

func TestPlanSetExistingFileBackupSymlinkModeAndLossless(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	xdgCfg := filepath.Join(home, "xdg-cfg")
	xdgState := filepath.Join(home, "xdg-state")
	cfgDir := filepath.Join(xdgCfg, "sshc")
	if err := os.MkdirAll(cfgDir, 0700); err != nil {
		t.Fatal(err)
	}

	target := filepath.Join(cfgDir, "real-config.toml")
	initial := []byte("\xef\xbb\xbf# top comment\r\n  color = \"auto\"  # keep\r\nunknown = 1\r\n\r\n[future]\r\nflag = true\r\n")
	if err := os.WriteFile(target, initial, 0640); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(cfgDir, "config.toml")
	isSymlink := false
	if err := os.Symlink(target, cfgPath); err == nil {
		isSymlink = true
	} else {
		if err := os.WriteFile(cfgPath, initial, 0640); err != nil {
			t.Fatal(err)
		}
		target = cfgPath
	}
	beforePerms, err := safewrite.Permissions(target)
	if err != nil {
		t.Fatal(err)
	}

	env := envMap(map[string]string{
		"XDG_CONFIG_HOME": xdgCfg,
		"XDG_STATE_HOME":  xdgState,
	})

	plan, err := PlanSet("deprecated", "silent", env, homeFunc(home), CLIOverrides{})
	if err != nil {
		t.Fatalf("PlanSet err = %v", err)
	}
	res, err := plan.Commit()
	if err != nil {
		t.Fatalf("Commit err = %v", err)
	}
	if !res.Changed || res.Backup == "" {
		t.Fatalf("CommitResult = %+v, want Changed=true + non-empty Backup", res)
	}

	wantBackupDir, err := safewrite.Canonical(filepath.Join(xdgState, "sshc", "backups", "settings"))
	if err != nil {
		t.Fatal(err)
	}
	if !safewrite.Under(wantBackupDir, res.Backup) {
		t.Fatalf("backup %q not under %q", res.Backup, wantBackupDir)
	}
	backupBytes, err := os.ReadFile(res.Backup)
	if err != nil || !bytes.Equal(backupBytes, initial) {
		t.Fatalf("backup content mismatch: err=%v got=%q", err, string(backupBytes))
	}

	// Verify exact lossless target bytes.
	wantAfter := []byte("\xef\xbb\xbf# top comment\r\n  color = \"auto\"  # keep\r\nunknown = 1\r\ndeprecated = \"silent\"\r\n\r\n[future]\r\nflag = true\r\n")
	gotAfter, err := os.ReadFile(target)
	if err != nil || !bytes.Equal(gotAfter, wantAfter) {
		t.Fatalf("target mismatch:\ngot:  %q\nwant: %q", string(gotAfter), string(wantAfter))
	}

	// Symlink preserved and permissions preserved.
	if isSymlink {
		gotLink, err := os.Readlink(cfgPath)
		if err != nil || gotLink != target {
			t.Fatalf("symlink broken: link=%q err=%v", gotLink, err)
		}
	}
	afterPerms, err := safewrite.Permissions(target)
	if err != nil || afterPerms != beforePerms {
		t.Fatalf("permissions changed: before=%q after=%q err=%v", beforePerms, afterPerms, err)
	}

	// No stray dot-prefixed temp files left behind in cfgDir.
	entries, err := os.ReadDir(cfgDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".sshc-") {
			t.Fatalf("stray temp file left in cfgDir: %s", e.Name())
		}
	}
}

func TestPlanCommitConcurrentModificationReadAndWriteErrors(t *testing.T) {
	t.Parallel()

	t.Run("concurrent_modification_preserves_external_edit", func(t *testing.T) {
		home := t.TempDir()
		cfgDir := filepath.Join(home, ".config", "sshc")
		if err := os.MkdirAll(cfgDir, 0700); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(cfgDir, "config.toml")
		if err := os.WriteFile(cfgPath, []byte("color = \"auto\"\n"), 0600); err != nil {
			t.Fatal(err)
		}

		plan, err := PlanSet("color", "never", envMap(nil), homeFunc(home), CLIOverrides{})
		if err != nil {
			t.Fatal(err)
		}
		// External writer modifies config.toml before Commit.
		external := []byte("color = \"always\" # external\n")
		if err := os.WriteFile(cfgPath, external, 0600); err != nil {
			t.Fatal(err)
		}

		_, err = plan.Commit()
		var se *Error
		if !errors.As(err, &se) || se.Code != "concurrent_modification" {
			t.Fatalf("Commit err = %v, want concurrent_modification", err)
		}
		got, err := os.ReadFile(cfgPath)
		if err != nil || !bytes.Equal(got, external) {
			t.Fatalf("external edit overwritten: got=%q err=%v", string(got), err)
		}
	})

	t.Run("read_failed_for_missing_home_directory_dangling_symlink_unreadable", func(t *testing.T) {
		_, err := PlanSet("color", "never", envMap(nil), func() (string, error) {
			return "", errors.New("no home")
		}, CLIOverrides{})
		var se *Error
		if !errors.As(err, &se) || se.Code != "read_failed" {
			t.Fatalf("missing home err = %v, want read_failed", err)
		}

		// Directory at config.toml.
		homeDir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(homeDir, ".config", "sshc", "config.toml"), 0700); err != nil {
			t.Fatal(err)
		}
		_, err = PlanSet("color", "never", envMap(nil), homeFunc(homeDir), CLIOverrides{})
		if !errors.As(err, &se) || se.Code != "read_failed" {
			t.Fatalf("directory config err = %v, want read_failed", err)
		}

		// Dangling symlink.
		homeLink := t.TempDir()
		linkDir := filepath.Join(homeLink, ".config", "sshc")
		if err := os.MkdirAll(linkDir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(linkDir, "missing.toml"), filepath.Join(linkDir, "config.toml")); err == nil {
			_, err = PlanUnset("color", envMap(nil), homeFunc(homeLink), CLIOverrides{})
			if !errors.As(err, &se) || se.Code != "read_failed" {
				t.Fatalf("dangling symlink err = %v, want read_failed", err)
			}
		}

		// Unreadable config.toml on Unix.
		if runtime.GOOS != "windows" && os.Geteuid() != 0 {
			homeUnreadable := t.TempDir()
			uDir := filepath.Join(homeUnreadable, ".config", "sshc")
			if err := os.MkdirAll(uDir, 0700); err != nil {
				t.Fatal(err)
			}
			uFile := filepath.Join(uDir, "config.toml")
			if err := os.WriteFile(uFile, []byte("color = \"auto\"\n"), 0000); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(uFile, 0600) })
			_, err = PlanSet("color", "never", envMap(nil), homeFunc(homeUnreadable), CLIOverrides{})
			if !errors.As(err, &se) || se.Code != "read_failed" {
				t.Fatalf("unreadable file err = %v, want read_failed", err)
			}
		}
	})

	t.Run("write_failed_when_backup_dir_overlaps_ssh_or_config_dir", func(t *testing.T) {
		home := t.TempDir()
		sshDir := filepath.Join(home, ".ssh")
		if err := os.MkdirAll(sshDir, 0700); err != nil {
			t.Fatal(err)
		}
		plan, err := PlanSet("color", "never", envMap(map[string]string{
			"XDG_STATE_HOME": sshDir,
		}), homeFunc(home), CLIOverrides{})
		if err != nil {
			t.Fatal(err)
		}
		_, err = plan.Commit()
		var se *Error
		if !errors.As(err, &se) || se.Code != "write_failed" {
			t.Fatalf("backup in ~/.ssh err = %v, want write_failed", err)
		}

		// Also reject XDG_STATE_HOME == XDG_CONFIG_HOME (would place backups inside config dir).
		shared := filepath.Join(home, "shared")
		plan2, err := PlanSet("color", "never", envMap(map[string]string{
			"XDG_CONFIG_HOME": shared,
			"XDG_STATE_HOME":  shared,
		}), homeFunc(home), CLIOverrides{})
		if err != nil {
			t.Fatal(err)
		}
		_, err = plan2.Commit()
		if !errors.As(err, &se) || se.Code != "write_failed" {
			t.Fatalf("backup in config dir err = %v, want write_failed", err)
		}
	})
}

func TestPlanOverrideDetection(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	// NO_COLOR overrides set color always.
	p1, err := PlanSet("color", "always", envMap(map[string]string{"NO_COLOR": "1"}), homeFunc(home), CLIOverrides{})
	if err != nil {
		t.Fatal(err)
	}
	if p1.Override == nil || p1.Override.Source != "NO_COLOR" || p1.Override.SourceType != SourceEnv || p1.Override.Value != ColorNever {
		t.Fatalf("p1.Override = %+v, want NO_COLOR/env/never", p1.Override)
	}

	// --color=always overrides set color never.
	p2, err := PlanSet("color", "never", envMap(nil), homeFunc(home), CLIOverrides{Color: ColorAlways, ColorSet: true})
	if err != nil {
		t.Fatal(err)
	}
	if p2.Override == nil || p2.Override.Source != "--color" || p2.Override.SourceType != SourceFlag || p2.Override.Value != ColorAlways {
		t.Fatalf("p2.Override = %+v, want --color/flag/always", p2.Override)
	}

	// SSHC_DEPRECATED overrides set deprecated error.
	p3, err := PlanSet("deprecated", "error", envMap(map[string]string{"SSHC_DEPRECATED": "silent"}), homeFunc(home), CLIOverrides{})
	if err != nil {
		t.Fatal(err)
	}
	if p3.Override == nil || p3.Override.Source != "SSHC_DEPRECATED" || p3.Override.Value != PolicySilent {
		t.Fatalf("p3.Override = %+v, want SSHC_DEPRECATED/silent", p3.Override)
	}

	// Invalid SSHC_COMPAT is ignored, so config.toml takes effect (no override).
	p4, err := PlanSet("compat", "1", envMap(map[string]string{"SSHC_COMPAT": "bogus"}), homeFunc(home), CLIOverrides{})
	if err != nil {
		t.Fatal(err)
	}
	if p4.Override != nil {
		t.Fatalf("p4.Override = %+v, want nil when env is invalid", p4.Override)
	}

	// Unset with SSHC_COMPAT=1 still reports override.
	p5, err := PlanUnset("compat", envMap(map[string]string{"SSHC_COMPAT": "1"}), homeFunc(home), CLIOverrides{})
	if err != nil {
		t.Fatal(err)
	}
	if p5.Override == nil || p5.Override.Source != "SSHC_COMPAT" || p5.Override.Value != 1 {
		t.Fatalf("p5.Override = %+v, want SSHC_COMPAT/1", p5.Override)
	}
}

func TestPlanSetUnsetBoolSettingsAndStrictRejection(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	// Reject non-strict boolean values before touching disk.
	for _, key := range []string{"verify_write", "allow_exec"} {
		for _, bad := range []string{"yes", "no", "1", "0", "True", "FALSE", ""} {
			_, err := PlanSet(key, bad, envMap(nil), homeFunc(home), CLIOverrides{})
			var se *Error
			if !errors.As(err, &se) || se.Code != "invalid_value" || se.Key != key {
				t.Fatalf("PlanSet(%q, %q) err = %v, want invalid_value", key, bad, err)
			}
		}
	}
	if _, err := os.Stat(filepath.Join(home, ".config")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("invalid PlanSet created ~/.config: %v", err)
	}

	// PlanSet (dry-run equivalent) leaves disk untouched until Commit.
	p1, err := PlanSet("verify_write", "false", envMap(nil), homeFunc(home), CLIOverrides{})
	if err != nil || !p1.Changed || p1.Old != nil || p1.New != false || p1.Override != nil {
		t.Fatalf("PlanSet verify_write=false: plan=%+v err=%v", p1, err)
	}
	if _, err := os.Stat(filepath.Join(home, ".config")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("PlanSet created ~/.config before Commit: %v", err)
	}
	if _, err := p1.Commit(); err != nil {
		t.Fatalf("Commit verify_write=false: %v", err)
	}

	p2, err := PlanSet("allow_exec", "true", envMap(nil), homeFunc(home), CLIOverrides{})
	if err != nil || !p2.Changed || p2.New != true {
		t.Fatalf("PlanSet allow_exec=true: plan=%+v err=%v", p2, err)
	}
	if _, err := p2.Commit(); err != nil {
		t.Fatalf("Commit allow_exec=true: %v", err)
	}

	loaded := Load(envMap(nil), homeFunc(home))
	if loaded.Settings.VerifyWrite != false || loaded.Settings.AllowExec != true {
		t.Fatalf("Load after commits = %+v", loaded.Settings)
	}

	// Unset both and confirm defaults return.
	for _, key := range []string{"verify_write", "allow_exec"} {
		u, err := PlanUnset(key, envMap(nil), homeFunc(home), CLIOverrides{})
		if err != nil || !u.Changed {
			t.Fatalf("PlanUnset(%q): plan=%+v err=%v", key, u, err)
		}
		if _, err := u.Commit(); err != nil {
			t.Fatalf("Commit unset %q: %v", key, err)
		}
	}
	afterUnset := Load(envMap(nil), homeFunc(home))
	if afterUnset.Settings.VerifyWrite != true || afterUnset.Settings.AllowExec != false {
		t.Fatalf("Load after unsets = %+v, want VerifyWrite=true AllowExec=false", afterUnset.Settings)
	}
}

func countSettingsBackups(t *testing.T, backupDir string) int {
	t.Helper()
	entries, err := os.ReadDir(backupDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0
		}
		t.Fatal(err)
	}
	n := 0
	for _, e := range entries {
		if !e.IsDir() && strings.HasPrefix(e.Name(), "config.toml.") {
			n++
		}
	}
	return n
}

func TestSettingsBackupRetentionFollowsBackupSetting(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	env := envMap(nil)
	cfgDir := filepath.Join(home, ".config", "sshc")
	if err := os.MkdirAll(cfgDir, 0700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(cfgDir, "config.toml")
	if err := os.WriteFile(cfgPath, []byte("backup = 3\ncolor = \"auto\"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	backupDir := filepath.Join(home, ".local", "state", "sshc", "backups", "settings")

	// 5 distinct mutations with backup = 3 -> retain only 3 newest backups.
	modes := []string{"never", "always", "auto", "never", "always"}
	for _, m := range modes {
		p, err := PlanSet("color", m, env, homeFunc(home), CLIOverrides{})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := p.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	if got := countSettingsBackups(t, backupDir); got != 3 {
		t.Fatalf("settings backups with backup=3 after 5 writes = %d, want 3", got)
	}

	// Lower backup to 2 via settings set -> this write immediately prunes to 2.
	pLower, err := PlanSet("backup", "2", env, homeFunc(home), CLIOverrides{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pLower.Commit(); err != nil {
		t.Fatal(err)
	}
	if got := countSettingsBackups(t, backupDir); got != 2 {
		t.Fatalf("settings backups after lowering backup to 2 = %d, want 2", got)
	}

	// Invalid backup = "abc" in config.toml falls back to default 10 when writing another key.
	if err := os.WriteFile(cfgPath, []byte("backup = \"abc\"\ncolor = \"auto\"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 12; i++ {
		val := "never"
		if i%2 == 1 {
			val = "always"
		}
		p, err := PlanSet("color", val, env, homeFunc(home), CLIOverrides{})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := p.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	if got := countSettingsBackups(t, backupDir); got != DefaultBackupCount {
		t.Fatalf("settings backups with invalid backup=\"abc\" after 12 writes = %d, want %d", got, DefaultBackupCount)
	}
}

func TestPlanSetUnsetLangLosslessNormalizationAndOverride(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	cfgDir := filepath.Join(home, ".config", "sshc")
	cfgPath := filepath.Join(cfgDir, "config.toml")

	// 1. Dry-run / pre-commit with alias normalizes to canonical "zh-CN" and leaves disk untouched.
	planNew, err := PlanSet("lang", "zh_CN", envMap(map[string]string{"LANG": "en_US.UTF-8"}), homeFunc(home), CLIOverrides{})
	if err != nil {
		t.Fatalf("PlanSet lang alias err = %v", err)
	}
	if !planNew.Changed || planNew.New != LangZHCN || planNew.Old != nil || planNew.Override != nil {
		t.Fatalf("unexpected planNew: %+v", planNew)
	}
	if _, err := os.Stat(cfgDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("PlanSet created config dir before Commit: %v", err)
	}
	if diff := planNew.Diff(); !strings.Contains(diff, "+lang = \"zh-CN\"") {
		t.Fatalf("unexpected diff:\n%s", diff)
	}

	// 2. Lossless round-trip on existing BOM + CRLF + comments + unknown key + [future] table.
	if err := os.MkdirAll(cfgDir, 0700); err != nil {
		t.Fatal(err)
	}
	initial := []byte("\xef\xbb\xbf# header\r\n  lang  =  \"zh_CN\"  # keep\r\nunknown = true\r\n\r\n[future]\r\nx = 1\r\n")
	if err := os.WriteFile(cfgPath, initial, 0600); err != nil {
		t.Fatal(err)
	}

	// Setting equivalent canonical "zh-CN" when file already has alias "zh_CN" is idempotent (Changed=false, zero write).
	planIdem, err := PlanSet("lang", "zh-CN", envMap(map[string]string{"LANG": "en_US.UTF-8"}), homeFunc(home), CLIOverrides{})
	if err != nil {
		t.Fatalf("PlanSet idempotent err = %v", err)
	}
	if planIdem.Changed || planIdem.Old != LangZHCN || planIdem.New != LangZHCN || planIdem.Override != nil {
		t.Fatalf("unexpected idempotent plan: %+v", planIdem)
	}
	resIdem, err := planIdem.Commit()
	if err != nil || resIdem.Changed || resIdem.Backup != "" {
		t.Fatalf("idempotent commit = (%+v, %v)", resIdem, err)
	}
	gotBytes, err := os.ReadFile(cfgPath)
	if err != nil || !bytes.Equal(gotBytes, initial) {
		t.Fatalf("idempotent commit modified file: err=%v got=%q", err, string(gotBytes))
	}

	// Updating to "en_US" writes canonical "en" while keeping BOM, CRLF, indentation, trailing comment, and [future] byte-identical.
	planEN, err := PlanSet("lang", "en_US", envMap(map[string]string{"LC_ALL": "zh_CN.UTF-8", "LANG": "zh_CN.UTF-8"}), homeFunc(home), CLIOverrides{})
	if err != nil {
		t.Fatalf("PlanSet en_US err = %v", err)
	}
	if !planEN.Changed || planEN.Old != LangZHCN || planEN.New != LangEN || planEN.Override != nil {
		t.Fatalf("unexpected planEN (system locale must not trigger override): %+v", planEN)
	}
	resEN, err := planEN.Commit()
	if err != nil || !resEN.Changed || resEN.Backup == "" {
		t.Fatalf("Commit en_US = (%+v, %v)", resEN, err)
	}
	wantEN := []byte("\xef\xbb\xbf# header\r\n  lang  =  \"en\"  # keep\r\nunknown = true\r\n\r\n[future]\r\nx = 1\r\n")
	gotBytes, err = os.ReadFile(cfgPath)
	if err != nil || !bytes.Equal(gotBytes, wantEN) {
		t.Fatalf("lossless update mismatch:\ngot:  %q\nwant: %q", string(gotBytes), string(wantEN))
	}

	// Override detection triggers ONLY for SSHC_LANG and --lang, NOT for LC_ALL/LC_MESSAGES/LANG.
	planEnvOv, err := PlanSet("lang", "zh-Hans", envMap(map[string]string{"SSHC_LANG": "en"}), homeFunc(home), CLIOverrides{})
	if err != nil {
		t.Fatalf("PlanSet with SSHC_LANG err = %v", err)
	}
	if planEnvOv.Override == nil || planEnvOv.Override.Source != "SSHC_LANG" || planEnvOv.Override.SourceType != SourceEnv || planEnvOv.Override.Value != LangEN {
		t.Fatalf("SSHC_LANG override = %+v", planEnvOv.Override)
	}

	planFlagOv, err := PlanSet("lang", "auto", envMap(map[string]string{"SSHC_LANG": "zh-CN"}), homeFunc(home), CLIOverrides{Lang: LangEN, LangSet: true})
	if err != nil {
		t.Fatalf("PlanSet with --lang err = %v", err)
	}
	if planFlagOv.Override == nil || planFlagOv.Override.Source != "--lang" || planFlagOv.Override.SourceType != SourceFlag || planFlagOv.Override.Value != LangEN {
		t.Fatalf("--lang override = %+v", planFlagOv.Override)
	}

	// Unset removes only the lang line and leaves all other bytes verbatim.
	planUnset, err := PlanUnset("lang", envMap(map[string]string{"LANG": "zh_CN.UTF-8"}), homeFunc(home), CLIOverrides{})
	if err != nil {
		t.Fatalf("PlanUnset lang err = %v", err)
	}
	if !planUnset.Changed || planUnset.Old != LangEN || planUnset.New != nil || planUnset.Override != nil {
		t.Fatalf("unexpected planUnset: %+v", planUnset)
	}
	if _, err := planUnset.Commit(); err != nil {
		t.Fatalf("Commit unset err = %v", err)
	}
	wantUnset := []byte("\xef\xbb\xbf# header\r\nunknown = true\r\n\r\n[future]\r\nx = 1\r\n")
	gotBytes, err = os.ReadFile(cfgPath)
	if err != nil || !bytes.Equal(gotBytes, wantUnset) {
		t.Fatalf("lossless unset mismatch:\ngot:  %q\nwant: %q", string(gotBytes), string(wantUnset))
	}

	// Invalid values fail with invalid_value and perform zero writes.
	for _, bad := range []string{"fr", "zh-TW", "ja", "", "   ", "zh-CN "} {
		if _, err := PlanSet("lang", bad, envMap(nil), homeFunc(home), CLIOverrides{}); err == nil {
			t.Fatalf("PlanSet lang %q unexpectedly succeeded", bad)
		} else {
			var se *Error
			if !errors.As(err, &se) || se.Code != "invalid_value" || se.Key != "lang" {
				t.Fatalf("PlanSet lang %q err = %v, want invalid_value", bad, err)
			}
		}
	}
}

func TestPlanSetUnsetOutputLosslessRoundTripAndOverrides(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	env := envMap(nil)

	// 1. Reject invalid output values with invalid_value and zero disk writes.
	for _, bad := range []string{"", "xml", "JSON", "Text", " json ", "true"} {
		_, err := PlanSet("output", bad, env, homeFunc(home), CLIOverrides{})
		var se *Error
		if !errors.As(err, &se) || se.Code != "invalid_value" || se.Key != "output" {
			t.Fatalf("PlanSet(output, %q) err = %v, want invalid_value", bad, err)
		}
	}
	if _, err := os.Stat(filepath.Join(home, ".config")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("invalid PlanSet created ~/.config: %v", err)
	}

	// 2. Dry-run (PlanSet without Commit) produces unified diff with zero disk side effects.
	pDry, err := PlanSet("output", "json", env, homeFunc(home), CLIOverrides{})
	if err != nil || !pDry.Changed || pDry.Old != nil || pDry.New != OutputJSON || pDry.Override != nil || !strings.Contains(pDry.Diff(), "+output = \"json\"") {
		t.Fatalf("PlanSet output json dry: plan=%+v diff=%q err=%v", pDry, pDry.Diff(), err)
	}
	if _, err := os.Stat(filepath.Join(home, ".config")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("PlanSet created ~/.config before Commit: %v", err)
	}

	// 3. Lossless round-trip preserving UTF-8 BOM, CRLF, comments, unknown keys, and [future] table.
	cfgDir := filepath.Join(home, ".config", "sshc")
	if err := os.MkdirAll(cfgDir, 0700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(cfgDir, "config.toml")
	orig := append([]byte{0xEF, 0xBB, 0xBF}, []byte("# header\r\n  color  =  \"auto\"  # keep\r\nunknown_key = true\r\n\r\n[future]\r\nflag = 1\r\n")...)
	if err := os.WriteFile(cfgPath, orig, 0600); err != nil {
		t.Fatal(err)
	}

	// Insert before first table [future].
	pSet, err := PlanSet("output", "json", env, homeFunc(home), CLIOverrides{})
	if err != nil || !pSet.Changed || pSet.Old != nil || pSet.New != OutputJSON {
		t.Fatalf("PlanSet insert output: plan=%+v err=%v", pSet, err)
	}
	resSet, err := pSet.Commit()
	if err != nil || !resSet.Changed || resSet.Backup == "" {
		t.Fatalf("Commit insert output: res=%+v err=%v", resSet, err)
	}
	wantAfterInsert := append([]byte{0xEF, 0xBB, 0xBF}, []byte("# header\r\n  color  =  \"auto\"  # keep\r\nunknown_key = true\r\noutput = \"json\"\r\n\r\n[future]\r\nflag = 1\r\n")...)
	gotAfterInsert, err := os.ReadFile(cfgPath)
	if err != nil || !bytes.Equal(gotAfterInsert, wantAfterInsert) {
		t.Fatalf("after insert output:\ngot:  %q\nwant: %q\nerr=%v", gotAfterInsert, wantAfterInsert, err)
	}

	// Idempotent set does not write or create backup.
	pSame, err := PlanSet("output", "json", env, homeFunc(home), CLIOverrides{})
	if err != nil || pSame.Changed {
		t.Fatalf("idempotent PlanSet output: plan=%+v err=%v", pSame, err)
	}
	resSame, err := pSame.Commit()
	if err != nil || resSame.Changed || resSame.Backup != "" {
		t.Fatalf("idempotent Commit output: res=%+v err=%v", resSame, err)
	}

	// In-place update preserves surrounding bytes verbatim.
	pMod, err := PlanSet("output", "text", env, homeFunc(home), CLIOverrides{})
	if err != nil || !pMod.Changed || pMod.Old != OutputJSON || pMod.New != OutputText {
		t.Fatalf("PlanSet modify output: plan=%+v err=%v", pMod, err)
	}
	if _, err := pMod.Commit(); err != nil {
		t.Fatalf("Commit modify output: %v", err)
	}
	wantAfterMod := append([]byte{0xEF, 0xBB, 0xBF}, []byte("# header\r\n  color  =  \"auto\"  # keep\r\nunknown_key = true\r\noutput = \"text\"\r\n\r\n[future]\r\nflag = 1\r\n")...)
	gotAfterMod, err := os.ReadFile(cfgPath)
	if err != nil || !bytes.Equal(gotAfterMod, wantAfterMod) {
		t.Fatalf("after modify output:\ngot:  %q\nwant: %q", gotAfterMod, wantAfterMod)
	}

	// Unset restores original file byte-for-byte.
	pUnset, err := PlanUnset("output", env, homeFunc(home), CLIOverrides{})
	if err != nil || !pUnset.Changed || pUnset.Old != OutputText || pUnset.New != nil {
		t.Fatalf("PlanUnset output: plan=%+v err=%v", pUnset, err)
	}
	if _, err := pUnset.Commit(); err != nil {
		t.Fatalf("Commit unset output: %v", err)
	}
	gotAfterUnset, err := os.ReadFile(cfgPath)
	if err != nil || !bytes.Equal(gotAfterUnset, orig) {
		t.Fatalf("round-trip mismatch after unset:\ngot:  %q\nwant: %q", gotAfterUnset, orig)
	}

	// 4. Override detection for SSHC_OUTPUT, --json, and --output.
	pEnvOv, err := PlanSet("output", "json", envMap(map[string]string{"SSHC_OUTPUT": "text"}), homeFunc(home), CLIOverrides{})
	if err != nil || pEnvOv.Override == nil || pEnvOv.Override.Source != "SSHC_OUTPUT" || pEnvOv.Override.SourceType != SourceEnv || pEnvOv.Override.Value != OutputText {
		t.Fatalf("SSHC_OUTPUT override = %+v err=%v", pEnvOv.Override, err)
	}
	pJSONOv, err := PlanSet("output", "text", env, homeFunc(home), CLIOverrides{Output: OutputJSON, OutputSource: "--json", OutputSet: true})
	if err != nil || pJSONOv.Override == nil || pJSONOv.Override.Source != "--json" || pJSONOv.Override.SourceType != SourceFlag || pJSONOv.Override.Value != OutputJSON {
		t.Fatalf("--json override = %+v err=%v", pJSONOv.Override, err)
	}
	pOutOv, err := PlanUnset("output", env, homeFunc(home), CLIOverrides{Output: OutputText, OutputSource: "--output", OutputSet: true})
	if err != nil || pOutOv.Override == nil || pOutOv.Override.Source != "--output" || pOutOv.Override.SourceType != SourceFlag || pOutOv.Override.Value != OutputText {
		t.Fatalf("--output override = %+v err=%v", pOutOv.Override, err)
	}
}
