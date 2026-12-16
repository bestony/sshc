package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/bestony/sshc/internal/schema"
	"github.com/bestony/sshc/internal/terminal"
	"github.com/bestony/sshc/internal/ui"
)

type backupFakeTTYReader struct {
	*strings.Reader
	fd uintptr
}

func (r backupFakeTTYReader) Fd() uintptr { return r.fd }

func newBackupProber(tty bool) terminal.Prober {
	return terminal.NewProber(func(fd int) bool { return tty && fd == 777 }, func(uintptr) bool { return false }, nil, nil)
}

func setupBackupCLIEnv(t *testing.T) (home, state, sshDir, cfgPath string) {
	t.Helper()
	home = isolateCleanEnv(t)
	cleanColorEnv(t)
	state = filepath.Join(home, "state")
	t.Setenv("XDG_STATE_HOME", state)
	t.Setenv("SSHC_CONFIG", "")
	t.Setenv("SSHC_LANG", "en")
	sshDir = filepath.Join(home, ".ssh")
	cfgPath = filepath.Join(sshDir, "config")
	return home, state, sshDir, cfgPath
}

func TestBackupGroupHelpUnknownSubcommandAndCrossPlatformNoSSH(t *testing.T) {
	home, state, _, _ := setupBackupCLIEnv(t)
	// Remove ssh from PATH to prove backup works without system ssh.
	t.Setenv("PATH", home)
	// Create decoy Windows AppData / macOS Application Support dirs to ensure they are ignored.
	t.Setenv("APPDATA", filepath.Join(home, "AppData", "Roaming"))
	t.Setenv("LOCALAPPDATA", filepath.Join(home, "AppData", "Local"))
	for _, decoy := range []string{
		filepath.Join(home, "AppData", "Roaming", "sshc", "backups"),
		filepath.Join(home, "AppData", "Local", "sshc", "backups"),
		filepath.Join(home, "Library", "Application Support", "sshc", "backups"),
	} {
		if err := os.MkdirAll(decoy, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(decoy, "0000000000000001.json"), []byte(`{"Version":1,"Command":"set","File":"/decoy","Canonical":"/decoy","BeforeExists":true,"Before":"SG9zdCBkZWNveQo="}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Bare `sshc backup` and `--help` in EN and zh-CN, text and JSON.
	for _, lang := range []string{"en", "zh-CN"} {
		t.Setenv("SSHC_LANG", lang)
		out1, diag1, code1 := invoke("backup")
		out2, diag2, code2 := invoke("backup", "--help")
		if code1 != 0 || diag1 != "" || code2 != 0 || diag2 != "" || out1 != out2 {
			t.Fatalf("backup help (%s): code=(%d,%d) diag=(%q,%q) diff=%v", lang, code1, code2, diag1, diag2, out1 != out2)
		}
		for _, sub := range []string{"ls", "show", "restore"} {
			if !strings.Contains(out1, sub) {
				t.Fatalf("backup help (%s) missing %q:\n%s", lang, sub, out1)
			}
		}

		for _, sub := range []string{"ls", "show", "restore"} {
			sOut, sDiag, sCode := invoke("backup", sub, "--help")
			if sCode != 0 || sDiag != "" || !strings.Contains(sOut, "sshc backup "+sub) {
				t.Fatalf("backup %s --help (%s): code=%d diag=%q out=%q", sub, lang, sCode, sDiag, sOut)
			}
		}

		jOut, jDiag, jCode := invoke("backup", "--help", "--json")
		if jCode != 0 || jDiag != "" || strings.Contains(jOut, "\x1b") {
			t.Fatalf("backup --help --json (%s): code=%d diag=%q out=%q", lang, jCode, jDiag, jOut)
		}
		var env schema.Envelope[schema.CommandHelpData]
		if err := json.Unmarshal([]byte(jOut), &env); err != nil || !env.OK || env.Command != "help" || env.Data == nil || !slices.Equal(env.Data.Commands, []string{"ls", "restore", "show"}) {
			t.Fatalf("backup help json (%s): %q err=%v", lang, jOut, err)
		}
	}

	// Unknown subcommand -> invalid_usage (2), text stderr vs JSON stdout.
	t.Setenv("SSHC_LANG", "en")
	uOut, uDiag, uCode := invoke("backup", "unknown")
	if uCode != 2 || uOut != "" || !strings.Contains(uDiag, "Unknown subcommand") {
		t.Fatalf("unknown subcommand text: code=%d out=%q diag=%q", uCode, uOut, uDiag)
	}
	ujOut, ujDiag, ujCode := invoke("backup", "unknown", "--json", "--color=always")
	if ujCode != 2 || ujDiag != "" || strings.Contains(ujOut, "\x1b") {
		t.Fatalf("unknown subcommand json: code=%d out=%q diag=%q", ujCode, ujOut, ujDiag)
	}
	var errEnv schema.Envelope[struct{}]
	if err := json.Unmarshal([]byte(ujOut), &errEnv); err != nil || errEnv.OK || errEnv.Command != "backup" || errEnv.Error == nil || errEnv.Error.Code != "invalid_usage" {
		t.Fatalf("unknown subcommand envelope: %q err=%v", ujOut, err)
	}

	// Decoy AppData/Application Support backups must never be read, and state dir must not be created.
	lsOut, lsDiag, lsCode := invoke("backup", "ls", "--json")
	if lsCode != 0 || lsDiag != "" {
		t.Fatalf("backup ls empty: code=%d out=%q diag=%q", lsCode, lsOut, lsDiag)
	}
	var lsEnv schema.Envelope[schema.BackupListData]
	if err := json.Unmarshal([]byte(lsOut), &lsEnv); err != nil || !lsEnv.OK || lsEnv.Data == nil || len(lsEnv.Data.Backups) != 0 {
		t.Fatalf("expected 0 backups ignoring decoys, got %q err=%v", lsOut, err)
	}
	if _, err := os.Stat(state); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("backup ls created state dir: %v", err)
	}
}

func TestBackupListShowRestoreAndUndoFlow(t *testing.T) {
	home, state, sshDir, cfgPath := setupBackupCLIEnv(t)
	t.Setenv("PATH", home) // no ssh required

	if err := os.MkdirAll(filepath.Join(sshDir, "config.d"), 0o700); err != nil {
		t.Fatal(err)
	}
	origCfg := "\xef\xbb\xbfInclude config.d/*\r\n# keep comment\r\nHost web-1\r\n    HostName 10.0.0.1\r\n    Port 22\r\n"
	origInc := "Host db-1\n    HostName 10.0.0.2\n    Port 5432\n"
	incPath := filepath.Join(sshDir, "config.d", "db")
	if err := os.WriteFile(cfgPath, []byte(origCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(incPath, []byte(origInc), 0o600); err != nil {
		t.Fatal(err)
	}

	// Perform edits across main config and Include file to create backups #1, #2, #3.
	// Without ssh in PATH, edits still succeed with a verify_skipped warning on stderr.
	for _, args := range [][]string{
		{"set", "web-1", "Port", "2201"},
		{"set", "db-1", "Port", "5433"},
		{"set", "web-1", "Port", "2202"},
	} {
		out, diag, code := invoke(args...)
		if code != 0 || !strings.Contains(diag, "verify_skipped") {
			t.Fatalf("%v failed: code=%d out=%q diag=%q", args, code, out, diag)
		}
	}

	// 1. backup ls (text EN + zh-CN + color degradation + JSON) and file filtering.
	enOut, enDiag, enCode := invoke("backup", "ls")
	if enCode != 0 || enDiag != "" || strings.Contains(enOut, "\x1b") {
		t.Fatalf("backup ls EN: code=%d out=%q diag=%q", enCode, enOut, enDiag)
	}
	for _, want := range []string{"ID", "TIME", "SIZE", "ACTION", "FILE", "set web-1", "set db-1", "~/.ssh/config"} {
		if !strings.Contains(enOut, want) {
			t.Fatalf("backup ls EN missing %q:\n%s", want, enOut)
		}
	}
	zhOut, zhDiag, zhCode := invoke("--lang", "zh-CN", "backup", "ls", "--color=always")
	if zhCode != 0 || zhDiag != "" {
		t.Fatalf("backup ls zh: code=%d out=%q diag=%q", zhCode, zhOut, zhDiag)
	}
	plainZh := ui.StripANSI(zhOut)
	for _, want := range []string{"编号", "时间", "大小", "操作", "文件"} {
		if !strings.Contains(plainZh, want) {
			t.Fatalf("backup ls zh missing %q:\n%s", want, plainZh)
		}
	}

	// JSON unfiltered vs filtered by ~/.ssh/config: stable IDs must match!
	jAllOut, jAllDiag, jAllCode := invoke("backup", "ls", "--json", "--color=always")
	if jAllCode != 0 || jAllDiag != "" || strings.Contains(jAllOut, "\x1b") {
		t.Fatalf("backup ls --json: code=%d out=%q diag=%q", jAllCode, jAllOut, jAllDiag)
	}
	var allEnv schema.Envelope[schema.BackupListData]
	if err := json.Unmarshal([]byte(jAllOut), &allEnv); err != nil || !allEnv.OK || allEnv.Command != "backup ls" || allEnv.Data == nil {
		t.Fatalf("unmarshal backup ls: %q err=%v", jAllOut, err)
	}
	if allEnv.Data.File != nil || len(allEnv.Data.Backups) != 3 {
		t.Fatalf("unexpected all backups: %+v", allEnv.Data)
	}
	if allEnv.Data.Backups[0].ID != "3" || allEnv.Data.Backups[1].ID != "2" || allEnv.Data.Backups[2].ID != "1" {
		t.Fatalf("expected descending IDs [3,2,1], got %+v", allEnv.Data.Backups)
	}

	jFiltOut, jFiltDiag, jFiltCode := invoke("backup", "ls", "~/.ssh/config", "--output", "json")
	if jFiltCode != 0 || jFiltDiag != "" {
		t.Fatalf("backup ls filtered: code=%d out=%q diag=%q", jFiltCode, jFiltOut, jFiltDiag)
	}
	var filtEnv schema.Envelope[schema.BackupListData]
	if err := json.Unmarshal([]byte(jFiltOut), &filtEnv); err != nil || !filtEnv.OK || filtEnv.Data == nil || filtEnv.Data.File == nil {
		t.Fatalf("unmarshal filtered: %q err=%v", jFiltOut, err)
	}
	if len(filtEnv.Data.Backups) != 2 || filtEnv.Data.Backups[0].ID != "3" || filtEnv.Data.Backups[1].ID != "1" {
		t.Fatalf("filtered IDs mismatch: %+v", filtEnv.Data.Backups)
	}

	// 2. backup show <ID> (including leading zeros) in text & JSON.
	showOut, showDiag, showCode := invoke("backup", "show", "0000000000000001")
	if showCode != 0 || showDiag != "" || !strings.Contains(showOut, "Backup #1") || !strings.Contains(showOut, "-    Port 2202") || !strings.Contains(showOut, "+    Port 22") {
		t.Fatalf("backup show text: code=%d diag=%q out=%q", showCode, showDiag, showOut)
	}
	showJOut, showJDiag, showJCode := invoke("backup", "show", "1", "--json")
	if showJCode != 0 || showJDiag != "" {
		t.Fatalf("backup show json: code=%d diag=%q out=%q", showJCode, showJDiag, showJOut)
	}
	var showEnv schema.Envelope[schema.BackupShowData]
	if err := json.Unmarshal([]byte(showJOut), &showEnv); err != nil || !showEnv.OK || showEnv.Command != "backup show" || showEnv.Data == nil {
		t.Fatalf("unmarshal backup show: %q err=%v", showJOut, err)
	}
	if showEnv.Data.ID != "1" || showEnv.Data.Identical || !showEnv.Data.Existed || !showEnv.Data.CurrentExists || !strings.Contains(showEnv.Data.Diff, "+    Port 22") {
		t.Fatalf("unexpected backup show data: %+v", showEnv.Data)
	}

	// 3. backup restore --dry-run skips confirmation even in non-interactive/JSON mode and writes nothing.
	beforeDry, _ := os.ReadFile(cfgPath)
	dryOut, dryDiag, dryCode := invoke("backup", "restore", "1", "--dry-run", "--json")
	if dryCode != 0 || dryDiag != "" {
		t.Fatalf("backup restore --dry-run --json: code=%d diag=%q out=%q", dryCode, dryDiag, dryOut)
	}
	var dryEnv schema.Envelope[schema.BackupRestoreData]
	if err := json.Unmarshal([]byte(dryOut), &dryEnv); err != nil || !dryEnv.OK || dryEnv.Command != "backup restore" || dryEnv.Data == nil {
		t.Fatalf("unmarshal dry-run: %q err=%v", dryOut, err)
	}
	if dryEnv.Data.Changed || !dryEnv.Data.DryRun || dryEnv.Data.Backup != nil || dryEnv.Data.BackupID != nil || dryEnv.Data.Diff == nil || !strings.Contains(*dryEnv.Data.Diff, "+    Port 22") {
		t.Fatalf("unexpected dry-run data: %+v", dryEnv.Data)
	}
	if afterDry, _ := os.ReadFile(cfgPath); !bytes.Equal(beforeDry, afterDry) {
		t.Fatal("--dry-run altered target file")
	}

	// Text --dry-run also prints diff and dry-run notice without prompting.
	dryTxtOut, dryTxtDiag, dryTxtCode := invoke("--lang", "zh-CN", "backup", "restore", "1", "--dry-run")
	if dryTxtCode != 0 || dryTxtDiag != "" || !strings.Contains(dryTxtOut, "预览完成，未写入文件") {
		t.Fatalf("backup restore --dry-run zh: code=%d diag=%q out=%q", dryTxtCode, dryTxtDiag, dryTxtOut)
	}

	// 4. Non-interactive / JSON without --yes -> confirmation_required (1), zero writes.
	noYesOut, noYesDiag, noYesCode := invoke("backup", "restore", "1", "--json")
	if noYesCode != 1 || noYesDiag != "" {
		t.Fatalf("missing --yes json: code=%d diag=%q out=%q", noYesCode, noYesDiag, noYesOut)
	}
	var confEnv schema.Envelope[struct{}]
	if err := json.Unmarshal([]byte(noYesOut), &confEnv); err != nil || confEnv.OK || confEnv.Error == nil || confEnv.Error.Code != "confirmation_required" {
		t.Fatalf("expected confirmation_required, got %q err=%v", noYesOut, err)
	}

	// Non-interactive text without --yes -> confirmation_required (1).
	var nonTTYO, nonTTYE bytes.Buffer
	nonTTYCode := runWithConfig([]string{"backup", "restore", "1"}, &nonTTYO, &nonTTYE, runConfig{
		stdin: backupFakeTTYReader{Reader: strings.NewReader("y\n"), fd: 777},
		streamOpts: ui.StreamOptions{
			Prober: newBackupProber(false),
		},
	})
	if nonTTYCode != 1 || nonTTYO.String() != "" || !strings.Contains(nonTTYE.String(), "--yes") {
		t.Fatalf("non-tty text without --yes: code=%d out=%q err=%q", nonTTYCode, nonTTYO.String(), nonTTYE.String())
	}

	// 5. Interactive TTY cancel (Enter / EOF / "n") -> exit 0, zero writes.
	for _, input := range []string{"\n", "n\n", ""} {
		var outBuf, errBuf bytes.Buffer
		c := runWithConfig([]string{"backup", "restore", "1"}, &outBuf, &errBuf, runConfig{
			stdin: backupFakeTTYReader{Reader: strings.NewReader(input), fd: 777},
			streamOpts: ui.StreamOptions{
				Prober: newBackupProber(true),
			},
		})
		if c != 0 || !strings.Contains(outBuf.String(), "Cancelled") || !strings.Contains(errBuf.String(), "[y/N]") {
			t.Fatalf("interactive cancel (%q): code=%d out=%q err=%q", input, c, outBuf.String(), errBuf.String())
		}
		if cur, _ := os.ReadFile(cfgPath); !bytes.Equal(cur, beforeDry) {
			t.Fatalf("cancel altered config")
		}
	}

	// 6. Concurrent modification injected after confirmation / before commit -> concurrent_modification (1).
	extModified := string(beforeDry) + "# external edit while confirming\r\n"
	var concO, concE bytes.Buffer
	concCode := runWithConfig([]string{"backup", "restore", "1", "--yes", "--json"}, &concO, &concE, runConfig{
		onBeforeBackupRestoreCommit: func() {
			_ = os.WriteFile(cfgPath, []byte(extModified), 0o600)
		},
	})
	if concCode != 1 || concE.String() != "" {
		t.Fatalf("concurrent restore: code=%d out=%q err=%q", concCode, concO.String(), concE.String())
	}
	var concEnv schema.Envelope[struct{}]
	if err := json.Unmarshal(concO.Bytes(), &concEnv); err != nil || concEnv.OK || concEnv.Error == nil || concEnv.Error.Code != "concurrent_modification" {
		t.Fatalf("expected concurrent_modification, got %q err=%v", concO.String(), err)
	}
	if got, _ := os.ReadFile(cfgPath); string(got) != extModified {
		t.Fatalf("concurrent_modification did not preserve external edit: %q", string(got))
	}

	// 7. Interactive TTY confirm "y" restores exact byte-for-byte origCfg (with BOM + CRLF), creates pre-restore backup, and immediate undo reverts to extModified!
	var ttyO, ttyE bytes.Buffer
	ttyCode := runWithConfig([]string{"--lang", "zh-CN", "backup", "restore", "1"}, &ttyO, &ttyE, runConfig{
		stdin: backupFakeTTYReader{Reader: strings.NewReader("y\n"), fd: 777},
		streamOpts: ui.StreamOptions{
			Prober: newBackupProber(true),
		},
	})
	if ttyCode != 0 || !strings.Contains(ttyO.String(), "已从备份 #1 恢复") || !strings.Contains(ttyO.String(), "备份 #4") || !strings.Contains(ttyE.String(), "verify_skipped") {
		t.Fatalf("interactive confirm restore: code=%d out=%q err=%q", ttyCode, ttyO.String(), ttyE.String())
	}
	if got, _ := os.ReadFile(cfgPath); !bytes.Equal(got, []byte(origCfg)) {
		t.Fatalf("restored bytes mismatch:\ngot:  %q\nwant: %q", string(got), origCfg)
	}

	// No-op restore when already identical (even without --yes in JSON mode) -> changed: false, exit 0, no new backup!
	noopOut, noopDiag, noopCode := invoke("backup", "restore", "1", "--json")
	if noopCode != 0 || noopDiag != "" {
		t.Fatalf("noop restore: code=%d diag=%q out=%q", noopCode, noopDiag, noopOut)
	}
	var noopEnv schema.Envelope[schema.BackupRestoreData]
	if err := json.Unmarshal([]byte(noopOut), &noopEnv); err != nil || !noopEnv.OK || noopEnv.Data == nil || noopEnv.Data.Changed || noopEnv.Data.Backup != nil || noopEnv.Data.BackupID != nil || noopEnv.Data.Diff != nil {
		t.Fatalf("unexpected noop restore data: %q err=%v", noopOut, err)
	}

	// Show backup #1 now reports identical!
	showIdentOut, showIdentDiag, showIdentCode := invoke("--lang", "zh-CN", "backup", "show", "1")
	if showIdentCode != 0 || showIdentDiag != "" || !strings.Contains(showIdentOut, "内容完全一致") {
		t.Fatalf("show identical zh: code=%d diag=%q out=%q", showIdentCode, showIdentDiag, showIdentOut)
	}

	// Immediate `sshc undo --json` reverts the restore back to extModified!
	undoOut, undoDiag, undoCode := invoke("undo", "--json")
	if undoCode != 0 || undoDiag != "" {
		t.Fatalf("undo after backup restore: code=%d diag=%q out=%q", undoCode, undoDiag, undoOut)
	}
	var undoEnv schema.Envelope[schema.UndoData]
	if err := json.Unmarshal([]byte(undoOut), &undoEnv); err != nil || !undoEnv.OK || undoEnv.Data == nil || !undoEnv.Data.Changed || undoEnv.Data.Alias != nil {
		t.Fatalf("unexpected undo envelope: %q err=%v", undoOut, err)
	}
	if got, _ := os.ReadFile(cfgPath); string(got) != extModified {
		t.Fatalf("undo did not revert backup restore:\ngot:  %q\nwant: %q", string(got), extModified)
	}

	// 8. JSON `--yes` restore succeeds and returns backup path + backup_id.
	yesOut, yesDiag, yesCode := invoke("backup", "restore", "0000000000000001", "--yes", "--json")
	if yesCode != 0 || yesDiag != "" {
		t.Fatalf("backup restore --yes --json: code=%d diag=%q out=%q", yesCode, yesDiag, yesOut)
	}
	var yesEnv schema.Envelope[schema.BackupRestoreData]
	if err := json.Unmarshal([]byte(yesOut), &yesEnv); err != nil || !yesEnv.OK || yesEnv.Data == nil || !yesEnv.Data.Changed || yesEnv.Data.DryRun || yesEnv.Data.Backup == nil || yesEnv.Data.BackupID == nil || *yesEnv.Data.BackupID != "6" {
		t.Fatalf("unexpected --yes restore envelope: %q err=%v", yesOut, err)
	}
	if len(yesEnv.Warnings) != 1 || yesEnv.Warnings[0].Code != "verify_skipped" {
		t.Fatalf("expected verify_skipped warning without ssh on backup restore --yes --json, got %+v", yesEnv.Warnings)
	}
	if !strings.HasPrefix(*yesEnv.Data.Backup, filepath.Join(state, "sshc", "backups")) {
		// Handle macOS /private symlink prefix safely via EvalSymlinks.
		canonState, _ := filepath.EvalSymlinks(filepath.Join(state, "sshc", "backups"))
		if canonState == "" || !strings.HasPrefix(*yesEnv.Data.Backup, canonState) {
			t.Fatalf("backup path %q not under %q", *yesEnv.Data.Backup, state)
		}
	}
}

func TestBackupErrorsAndConfigRejection(t *testing.T) {
	home, _, sshDir, cfgPath := setupBackupCLIEnv(t)
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, []byte("Host web\n    Port 22\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, code := invoke("set", "web", "Port", "2222"); code != 0 {
		t.Fatalf("setup set failed: %d", code)
	}

	for _, tc := range []struct {
		args     []string
		wantCode int
		wantErr  string
	}{
		{[]string{"backup", "ls", "a", "b", "--json"}, 2, "invalid_usage"},
		{[]string{"backup", "ls", "--bogus", "--json"}, 2, "invalid_usage"},
		{[]string{"backup", "ls", "", "--json"}, 2, "invalid_value"},
		{[]string{"backup", "ls", "   ", "--json"}, 2, "invalid_value"},
		{[]string{"backup", "show", "--json"}, 2, "invalid_usage"},
		{[]string{"backup", "show", "1", "2", "--json"}, 2, "invalid_usage"},
		{[]string{"backup", "show", "", "--json"}, 2, "invalid_value"},
		{[]string{"backup", "show", "0", "--json"}, 2, "invalid_value"},
		{[]string{"backup", "show", "abc", "--json"}, 2, "invalid_value"},
		{[]string{"backup", "show", "999", "--json"}, 1, "backup_not_found"},
		{[]string{"backup", "restore", "--json"}, 2, "invalid_usage"},
		{[]string{"backup", "restore", "1", "2", "--json"}, 2, "invalid_usage"},
		{[]string{"backup", "restore", "", "--yes", "--json"}, 2, "invalid_value"},
		{[]string{"backup", "restore", "0", "--yes", "--json"}, 2, "invalid_value"},
		{[]string{"backup", "restore", "abc", "--yes", "--json"}, 2, "invalid_value"},
		{[]string{"backup", "restore", "999", "--yes", "--json"}, 1, "backup_not_found"},
	} {
		out, diag, code := invoke(tc.args...)
		if code != tc.wantCode || diag != "" {
			t.Fatalf("%v: code=%d want %d diag=%q out=%q", tc.args, code, tc.wantCode, diag, out)
		}
		var env schema.Envelope[struct{}]
		if err := json.Unmarshal([]byte(out), &env); err != nil || env.OK || env.Error == nil || env.Error.Code != tc.wantErr {
			t.Fatalf("%v: got %q want error %q (err=%v)", tc.args, out, tc.wantErr, err)
		}
	}

	// Custom --config and SSHC_CONFIG are supported on backup restore (dry-run & commit).
	out, diag, code := invoke("--config", cfgPath, "backup", "restore", "1", "--dry-run", "--json")
	if code != 0 || diag != "" || !strings.Contains(out, `"dry_run":true`) {
		t.Fatalf("--config backup restore --dry-run: code=%d diag=%q out=%q", code, diag, out)
	}
	t.Setenv("SSHC_CONFIG", cfgPath)
	out, diag, code = invoke("backup", "restore", "1", "--yes", "--no-verify", "--json")
	if code != 0 || diag != "" || !strings.Contains(out, `"changed":true`) {
		t.Fatalf("SSHC_CONFIG backup restore: code=%d diag=%q out=%q", code, diag, out)
	}
	t.Setenv("SSHC_CONFIG", "")

	// Unreadable backup directory -> read_failed (1) on Unix.
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		roState := filepath.Join(home, "ro-state")
		roBackups := filepath.Join(roState, "sshc", "backups")
		if err := os.MkdirAll(roBackups, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(roBackups, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(roBackups, 0o700) })
		t.Setenv("XDG_STATE_HOME", roState)
		rOut, rDiag, rCode := invoke("backup", "ls", "--json")
		if rCode != 1 || rDiag != "" || !strings.Contains(rOut, `"code":"read_failed"`) {
			t.Fatalf("unreadable backup dir: code=%d diag=%q out=%q", rCode, rDiag, rOut)
		}
	}
}
