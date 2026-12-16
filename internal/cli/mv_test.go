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

	"github.com/bestony/sshc/internal/hosts"
	"github.com/bestony/sshc/internal/safewrite"
	"github.com/bestony/sshc/internal/schema"
	"github.com/bestony/sshc/internal/ui"
)

type mvEnvelopeResp struct {
	Schema   string              `json:"schema"`
	Command  string              `json:"command"`
	OK       bool                `json:"ok"`
	Data     *schema.MVData      `json:"data"`
	Error    *schema.ErrorDetail `json:"error"`
	Warnings []WarningItem       `json:"warnings"`
}

func setupMVEnv(t *testing.T, files map[string]string) (home, sshDir, stateDir string) {
	t.Helper()
	home = isolateCleanEnv(t)
	stateDir = filepath.Join(home, "state")
	t.Setenv("XDG_STATE_HOME", stateDir)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "xdg-config"))
	t.Setenv("PATH", home) // ensure system ssh is not needed or invoked
	sshDir = filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for rel, content := range files {
		full := filepath.Join(sshDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return home, sshDir, stateDir
}

func decodeMVEnvelope(t *testing.T, raw string) mvEnvelopeResp {
	t.Helper()
	if strings.Contains(raw, "\x1b") {
		t.Fatalf("JSON output contains ANSI escape sequence: %q", raw)
	}
	var resp mvEnvelopeResp
	if err := json.Unmarshal([]byte(raw), &resp); err != nil {
		t.Fatalf("invalid mv JSON %q: %v", raw, err)
	}
	return resp
}

func TestMVSuccessTextJSONDryRunAndNoop(t *testing.T) {
	srcContent := "Include config.d/*\n\n" +
		"# comment for web-1\n" +
		"# sshc: tags=prod,web group=work\n" +
		"Host web-1\n" +
		"  HostName 10.0.1.10\n" +
		"  Port = 2222  # inline\n" +
		"  UnknownOpt raw\n\n" +
		"Host keep\n" +
		"    HostName 10.0.1.20\n"
	dstContent := "Host other\n    HostName 10.0.2.1\n\n# default\nHost *\n    ServerAliveInterval 60\n"
	_, sshDir, stateDir := setupMVEnv(t, map[string]string{
		"config":        srcContent,
		"config.d/work": dstContent,
	})
	cfgPath := filepath.Join(sshDir, "config")
	workPath := filepath.Join(sshDir, "config.d", "work")

	// 1. --dry-run (text EN + zh-CN and --json with --color=always): zero writes.
	out, diag, code := invoke("mv", "web-1", "--file", workPath, "--dry-run", "--lang", "en")
	if code != 0 || diag != "" || !strings.Contains(out, "-Host web-1") || !strings.Contains(out, "+Host web-1") || !strings.Contains(out, "Dry run, nothing written") {
		t.Fatalf("mv dry-run text en: code=%d out=%q diag=%q", code, out, diag)
	}
	outZH, diagZH, codeZH := invoke("mv", "web-1", "--file", workPath, "--dry-run", "--lang", "zh-CN")
	if codeZH != 0 || diagZH != "" || !strings.Contains(outZH, "预览完成，未写入文件") {
		t.Fatalf("mv dry-run text zh: code=%d out=%q diag=%q", codeZH, outZH, diagZH)
	}
	jOut, jDiag, jCode := invoke("mv", "web-1", "--file", workPath, "--dry-run", "--json", "--color=always")
	if jCode != 0 || jDiag != "" {
		t.Fatalf("mv dry-run json: code=%d out=%q diag=%q", jCode, jOut, jDiag)
	}
	dryEnv := decodeMVEnvelope(t, jOut)
	if dryEnv.Schema != "sshc/v1" || dryEnv.Command != "mv" || !dryEnv.OK || dryEnv.Data == nil ||
		dryEnv.Data.Changed || !dryEnv.Data.DryRun || len(dryEnv.Data.Files) != 2 || len(dryEnv.Warnings) != 0 {
		t.Fatalf("unexpected dry-run envelope: %+v", dryEnv)
	}
	if dryEnv.Data.Files[0].Role != "source" || dryEnv.Data.Files[0].Backup != nil || dryEnv.Data.Files[0].Diff == nil ||
		!slices.Equal(dryEnv.Data.Files[0].Changes, []hosts.ChangeOp{{Op: "remove_host", Lines: [2]int{3, 8}}}) {
		t.Fatalf("unexpected dry-run source entry: %+v", dryEnv.Data.Files[0])
	}
	if dryEnv.Data.Files[1].Role != "target" || dryEnv.Data.Files[1].Backup != nil || dryEnv.Data.Files[1].Diff == nil ||
		!slices.Equal(dryEnv.Data.Files[1].Changes, []hosts.ChangeOp{{Op: "add_host", Lines: [2]int{4, 9}}}) {
		t.Fatalf("unexpected dry-run target entry: %+v", dryEnv.Data.Files[1])
	}
	// Verify dry-run wrote nothing.
	if b, _ := os.ReadFile(cfgPath); string(b) != srcContent {
		t.Fatal("dry-run modified source")
	}
	if b, _ := os.ReadFile(workPath); string(b) != dstContent {
		t.Fatal("dry-run modified target")
	}
	if _, err := os.Stat(stateDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("dry-run created state dir: %v", err)
	}

	// 2. Real commit via --output json.
	jOut, jDiag, jCode = invoke("mv", "web-1", "--file", workPath, "--output", "json")
	if jCode != 0 || jDiag != "" {
		t.Fatalf("mv json commit: code=%d out=%q diag=%q", jCode, jOut, jDiag)
	}
	env := decodeMVEnvelope(t, jOut)
	if env.Schema != "sshc/v1" || env.Command != "mv" || !env.OK || env.Data == nil ||
		!env.Data.Changed || env.Data.DryRun || env.Data.Alias != "web-1" ||
		env.Data.From != cfgPath || env.Data.To != workPath || len(env.Data.Files) != 2 ||
		len(env.Warnings) != 1 || env.Warnings[0].Code != "verify_skipped" {
		t.Fatalf("unexpected commit envelope: %+v", env)
	}
	srcEntry, dstEntry := env.Data.Files[0], env.Data.Files[1]
	if srcEntry.Role != "source" || srcEntry.File != cfgPath || srcEntry.Backup == nil || srcEntry.Diff != nil ||
		!slices.Equal(srcEntry.Changes, []hosts.ChangeOp{{Op: "remove_host", Lines: [2]int{3, 8}}}) {
		t.Fatalf("unexpected source commit entry: %+v", srcEntry)
	}
	if dstEntry.Role != "target" || dstEntry.File != workPath || dstEntry.Backup == nil || dstEntry.Diff != nil ||
		!slices.Equal(dstEntry.Changes, []hosts.ChangeOp{{Op: "add_host", Lines: [2]int{4, 9}}}) {
		t.Fatalf("unexpected target commit entry: %+v", dstEntry)
	}
	wantBackupDir, err := safewrite.Canonical(filepath.Join(stateDir, "sshc", "backups"))
	if err != nil {
		t.Fatal(err)
	}
	if *srcEntry.Backup == *dstEntry.Backup || !strings.HasPrefix(*srcEntry.Backup, wantBackupDir) || !strings.HasPrefix(*dstEntry.Backup, wantBackupDir) {
		t.Fatalf("unexpected backups: src=%q dst=%q wantPrefix=%q", *srcEntry.Backup, *dstEntry.Backup, wantBackupDir)
	}

	// 3. Same-file move -> changed: false, backup: null, changes: [], exit 0.
	workAfter, _ := os.ReadFile(workPath)
	jOut, jDiag, jCode = invoke("mv", "web-1", "--file", workPath, "--json")
	if jCode != 0 || jDiag != "" {
		t.Fatalf("same-file mv json: code=%d out=%q diag=%q", jCode, jOut, jDiag)
	}
	noop := decodeMVEnvelope(t, jOut)
	if !noop.OK || noop.Data == nil || noop.Data.Changed ||
		noop.Data.Files[0].Backup != nil || len(noop.Data.Files[0].Changes) != 0 ||
		noop.Data.Files[1].Backup != nil || len(noop.Data.Files[1].Changes) != 0 {
		t.Fatalf("unexpected same-file noop envelope: %+v", noop)
	}
	if cur, _ := os.ReadFile(workPath); !bytes.Equal(cur, workAfter) {
		t.Fatal("same-file noop modified target")
	}

	// 4. Move to brand-new file matching Include glob in EN and zh-CN text modes (also checking color & new file 0600).
	newFile := filepath.Join(sshDir, "config.d", "prod")
	out, diag, code = invoke("mv", "web-1", "--file", newFile, "--lang", "en")
	if code != 0 || !strings.Contains(diag, "verify_skipped") || !strings.Contains(out, "Moved web-1 from ~/.ssh/config.d/work to ~/.ssh/config.d/prod") {
		t.Fatalf("mv to new file text en: code=%d out=%q diag=%q", code, out, diag)
	}
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(newFile); err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("new file mode = %v err=%v", info, err)
		}
	}
	t.Setenv("NO_COLOR", "")
	outZH, diagZH, codeZH = invoke("mv", "web-1", "--file", cfgPath, "--lang", "zh-CN", "--color=always")
	if codeZH != 0 || !strings.Contains(ui.StripANSI(diagZH), "verify_skipped") || !strings.Contains(outZH, "\x1b") {
		t.Fatalf("mv back to root zh color: code=%d out=%q diag=%q", codeZH, outZH, diagZH)
	}
	if plain := ui.StripANSI(outZH); !strings.Contains(plain, "已将 web-1 从 ~/.ssh/config.d/prod 移至 ~/.ssh/config") {
		t.Fatalf("unexpected zh text: %q", plain)
	}
}

func TestMVIncludeTreeValidationAndConditionalWarning(t *testing.T) {
	home, sshDir, stateDir := setupMVEnv(t, map[string]string{
		"config": strings.Join([]string{
			"Include config.d/*",
			"Match host *.corp",
			"    Include cond.d/*",
			"Host web-1",
			"    HostName 10.0.1.10",
		}, "\n") + "\n",
	})
	cfgPath := filepath.Join(sshDir, "config")
	cfgBefore, _ := os.ReadFile(cfgPath)
	outside := filepath.Join(home, "outside")
	dotFile := filepath.Join(sshDir, "config.d", ".hidden")
	dirTarget := filepath.Join(sshDir, "config.d")
	if err := os.MkdirAll(dirTarget, 0o700); err != nil {
		t.Fatal(err)
	}

	// Target outside Include tree and dotfile under * must fail with invalid_value (2) mentioning sshc include add.
	for _, target := range []string{outside, dotFile} {
		for _, lang := range []string{"en", "zh-CN"} {
			out, diag, code := invoke("mv", "web-1", "--file", target, "--lang", lang)
			if code != 2 || out != "" || !strings.Contains(diag, "sshc include add") {
				t.Fatalf("outside target text (%s %s): code=%d out=%q diag=%q", target, lang, code, out, diag)
			}
			jOut, jDiag, jCode := invoke("mv", "web-1", "--file", target, "--json", "--lang", lang)
			if jCode != 2 || jDiag != "" {
				t.Fatalf("outside target json (%s %s): code=%d out=%q diag=%q", target, lang, jCode, jOut, jDiag)
			}
			env := decodeMVEnvelope(t, jOut)
			if env.OK || env.Command != "mv" || env.Data != nil || env.Error == nil || env.Error.Code != "invalid_value" || !strings.Contains(env.Error.Message, "sshc include add") {
				t.Fatalf("unexpected outside target json: %+v", env)
			}
		}
	}

	// Directory target and empty --file -> invalid_value (2).
	for _, args := range [][]string{
		{"mv", "web-1", "--file", dirTarget, "--json"},
		{"mv", "web-1", "--file", "", "--json"},
		{"mv", "web-1", "--file", filepath.Join(sshDir, "config.d", "work"), "--from", "", "--json"},
	} {
		jOut, jDiag, jCode := invoke(args...)
		if jCode != 2 || jDiag != "" {
			t.Fatalf("%v: code=%d out=%q diag=%q", args, jCode, jOut, jDiag)
		}
		env := decodeMVEnvelope(t, jOut)
		if env.Error == nil || env.Error.Code != "invalid_value" {
			t.Fatalf("%v: expected invalid_value, got %+v", args, env)
		}
	}

	// Verify zero writes after all rejected attempts.
	if b, _ := os.ReadFile(cfgPath); !bytes.Equal(b, cfgBefore) {
		t.Fatal("rejected mv altered config")
	}
	if _, err := os.Stat(outside); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("outside file created: %v", err)
	}
	if _, err := os.Stat(stateDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("state dir created on rejected mv: %v", err)
	}

	// Conditional-only Include target succeeds with conditional_include (+ verify_skipped because PATH has no ssh).
	condTarget := filepath.Join(sshDir, "cond.d", "corp")
	jOut, jDiag, jCode := invoke("mv", "web-1", "--file", condTarget, "--json")
	if jCode != 0 || jDiag != "" {
		t.Fatalf("conditional include json: code=%d out=%q diag=%q", jCode, jOut, jDiag)
	}
	env := decodeMVEnvelope(t, jOut)
	if !env.OK || env.Data == nil || !env.Data.Changed || len(env.Warnings) != 2 || env.Warnings[0].Code != "conditional_include" || env.Warnings[1].Code != "verify_skipped" {
		t.Fatalf("expected conditional_include + verify_skipped warnings, got %+v", env)
	}
}

func TestMVFromSplitErrorsConfigRejectAndMatchExecSafety(t *testing.T) {
	home, sshDir, _ := setupMVEnv(t, map[string]string{
		"config": strings.Join([]string{
			"Include config.d/*",
			"Match exec \"touch " + filepath.Join(t.TempDir(), "should-not-exist") + "\"",
			"    User danger",
			"# sshc: tags=prod group=work",
			"Host web-1 web-2",
			"    HostName 10.0.1.10",
			"Host wild-1 web-*",
			"    HostName 10.0.1.20",
			"Host dup",
			"    HostName 10.0.1.30",
		}, "\n") + "\n",
		"config.d/old":  "Host dup\n    HostName 10.0.1.31\n",
		"config.d/work": "Host existing\n    HostName 10.0.2.1\n",
	})
	oldPath := filepath.Join(sshDir, "config.d", "old")
	workPath := filepath.Join(sshDir, "config.d", "work")

	// Reject missing args, missing --file, unknown flags, wildcard --split -> invalid_usage (2).
	for _, args := range [][]string{
		{"mv", "--file", workPath, "--json"},
		{"mv", "dup", "extra", "--file", workPath, "--json"},
		{"mv", "dup", "--json"},
		{"mv", "dup", "--file", workPath, "--unknown", "--json"},
		{"mv", "wild-1", "--file", workPath, "--split", "--json"},
	} {
		jOut, jDiag, jCode := invoke(args...)
		if jCode != 2 || jDiag != "" {
			t.Fatalf("%v: code=%d out=%q diag=%q", args, jCode, jOut, jDiag)
		}
		env := decodeMVEnvelope(t, jOut)
		if env.OK || env.Command != "mv" || env.Error == nil || env.Error.Code != "invalid_usage" {
			t.Fatalf("%v: expected invalid_usage envelope, got %+v", args, env)
		}
	}

	// Custom --config and SSHC_CONFIG support mv (verify dry-run works without modifying files).
	jOut, jDiag, jCode := invoke("mv", "dup", "--from", oldPath, "--file", workPath, "--config", filepath.Join(sshDir, "config"), "--dry-run", "--json")
	if jCode != 0 || jDiag != "" || !decodeMVEnvelope(t, jOut).OK {
		t.Fatalf("--config mv --dry-run: code=%d out=%q diag=%q", jCode, jOut, jDiag)
	}
	t.Setenv("SSHC_CONFIG", filepath.Join(sshDir, "config"))
	jOut, jDiag, jCode = invoke("mv", "dup", "--from", oldPath, "--file", workPath, "--dry-run", "--json")
	if jCode != 0 || jDiag != "" || !decodeMVEnvelope(t, jOut).OK {
		t.Fatalf("SSHC_CONFIG mv --dry-run: code=%d out=%q diag=%q", jCode, jOut, jDiag)
	}
	t.Setenv("SSHC_CONFIG", "")

	// Error codes with exit 1: host_not_found, ambiguous_host, multi_alias_block, host_exists.
	for _, tc := range []struct {
		args []string
		code string
	}{
		{[]string{"mv", "missing", "--file", workPath, "--json"}, "host_not_found"},
		{[]string{"mv", "dup", "--file", workPath, "--json"}, "ambiguous_host"},
		{[]string{"mv", "web-1", "--file", workPath, "--json"}, "multi_alias_block"},
		{[]string{"mv", "dup", "--from", oldPath, "--file", filepath.Join(sshDir, "config"), "--json"}, "host_exists"},
	} {
		jOut, jDiag, jCode := invoke(tc.args...)
		if jCode != 1 || jDiag != "" {
			t.Fatalf("%v: code=%d out=%q diag=%q", tc.args, jCode, jOut, jDiag)
		}
		env := decodeMVEnvelope(t, jOut)
		if env.OK || env.Error == nil || env.Error.Code != tc.code {
			t.Fatalf("%v: want %s, got %+v", tc.args, tc.code, env)
		}
	}

	// --from disambiguates dup and --split splits web-1 cleanly (also via SSHC_OUTPUT=json).
	t.Setenv("SSHC_OUTPUT", "json")
	jOut, jDiag, jCode = invoke("mv", "dup", "--from", oldPath, "--file", workPath)
	if jCode != 0 || jDiag != "" {
		t.Fatalf("mv --from: code=%d out=%q diag=%q", jCode, jOut, jDiag)
	}
	if env := decodeMVEnvelope(t, jOut); !env.OK || !env.Data.Changed || env.Data.From != oldPath {
		t.Fatalf("mv --from envelope: %+v", env)
	}

	jOut, jDiag, jCode = invoke("mv", "web-1", "--file", workPath, "--split")
	if jCode != 0 || jDiag != "" {
		t.Fatalf("mv --split: code=%d out=%q diag=%q", jCode, jOut, jDiag)
	}
	if env := decodeMVEnvelope(t, jOut); !env.OK || !env.Data.Changed ||
		!slices.Equal(env.Data.Files[0].Changes, []hosts.ChangeOp{{Op: "remove_host", Lines: [2]int{5, 5}}}) {
		t.Fatalf("mv --split envelope: %+v", env)
	}
	_ = home
}

func TestMVAtomicUndoCLI(t *testing.T) {
	srcContent := "Include config.d/*\n# note\n# sshc: tags=prod\nHost web-1\n    HostName 10.0.1.10\n"
	_, sshDir, _ := setupMVEnv(t, map[string]string{"config": srcContent})
	cfgPath := filepath.Join(sshDir, "config")
	newTarget := filepath.Join(sshDir, "config.d", "work")

	// Move web-1 into brand-new config.d/work (PATH has no ssh -> succeeds with verify_skipped warning).
	if out, diag, code := invoke("mv", "web-1", "--file", newTarget); code != 0 || !strings.Contains(diag, "verify_skipped") {
		t.Fatalf("mv failed: code=%d out=%q diag=%q", code, out, diag)
	}

	// undo --dry-run (JSON) shows both files and writes nothing.
	jOut, jDiag, jCode := invoke("undo", "--dry-run", "--json")
	if jCode != 0 || jDiag != "" {
		t.Fatalf("undo dry-run json: code=%d out=%q diag=%q", jCode, jOut, jDiag)
	}
	var dryUndo schema.Envelope[schema.UndoData]
	if err := json.Unmarshal([]byte(jOut), &dryUndo); err != nil {
		t.Fatalf("invalid undo dry-run json %q: %v", jOut, err)
	}
	if dryUndo.Schema != "sshc/v1" || dryUndo.Command != "undo" || !dryUndo.OK || dryUndo.Data == nil ||
		dryUndo.Data.Alias == nil || *dryUndo.Data.Alias != "web-1" || dryUndo.Data.Changed || len(dryUndo.Data.Files) != 2 || dryUndo.Data.Diff == nil || *dryUndo.Data.Diff == "" {
		t.Fatalf("unexpected undo dry-run payload: %+v", dryUndo)
	}
	if _, err := os.Stat(newTarget); err != nil {
		t.Fatalf("undo --dry-run removed target: %v", err)
	}

	// Real undo (JSON) restores source byte-for-byte and deletes newly created target.
	jOut, jDiag, jCode = invoke("undo", "--json")
	if jCode != 0 || jDiag != "" {
		t.Fatalf("undo json: code=%d out=%q diag=%q", jCode, jOut, jDiag)
	}
	var undoResp schema.Envelope[schema.UndoData]
	if err := json.Unmarshal([]byte(jOut), &undoResp); err != nil {
		t.Fatalf("invalid undo json %q: %v", jOut, err)
	}
	if undoResp.Schema != "sshc/v1" || undoResp.Command != "undo" || !undoResp.OK || undoResp.Data == nil ||
		!undoResp.Data.Changed || undoResp.Data.Backup == nil || len(undoResp.Data.Files) != 2 || undoResp.Data.Files[0].Backup == nil || undoResp.Data.Files[1].Backup == nil {
		t.Fatalf("unexpected undo commit payload: %+v", undoResp)
	}
	if got, _ := os.ReadFile(cfgPath); string(got) != srcContent {
		t.Fatalf("source not restored by undo:\ngot:  %q\nwant: %q", string(got), srcContent)
	}
	if _, err := os.Stat(newTarget); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("new target not removed by undo, stat err=%v", err)
	}

	// Move again to an existing target, verify EN & zh-CN text undo output and concurrent modification guard.
	existingTarget := filepath.Join(sshDir, "config.d", "existing")
	if err := os.WriteFile(existingTarget, []byte("Host alpha\n    HostName 10.0.2.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, diag, code := invoke("mv", "web-1", "--file", existingTarget); code != 0 || !strings.Contains(diag, "verify_skipped") {
		t.Fatalf("second mv failed: code=%d out=%q diag=%q", code, out, diag)
	}
	outZH, diagZH, codeZH := invoke("undo", "--lang", "zh-CN")
	if codeZH != 0 || !strings.Contains(diagZH, "verify_skipped") || !strings.Contains(outZH, "已从备份恢复 ~/.ssh/config 与 ~/.ssh/config.d/existing") {
		t.Fatalf("undo text zh: code=%d out=%q diag=%q", codeZH, outZH, diagZH)
	}
	if got, _ := os.ReadFile(existingTarget); string(got) != "Host alpha\n    HostName 10.0.2.1\n" {
		t.Fatalf("existingTarget not restored: %q", string(got))
	}

	// Move once more, mutate target externally -> undo must fail with concurrent_modification (1).
	if out, diag, code := invoke("mv", "web-1", "--file", existingTarget, "--no-verify"); code != 0 || diag != "" {
		t.Fatalf("third mv failed: code=%d out=%q diag=%q", code, out, diag)
	}
	if err := os.WriteFile(existingTarget, []byte("# externally changed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	outErr, diagErr, codeErr := invoke("undo", "--json")
	if codeErr != 1 || diagErr != "" || !strings.Contains(outErr, `"concurrent_modification"`) {
		t.Fatalf("expected concurrent_modification: code=%d out=%q diag=%q", codeErr, outErr, diagErr)
	}
}
