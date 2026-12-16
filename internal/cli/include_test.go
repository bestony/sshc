package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/bestony/sshc/internal/safewrite"
	"github.com/bestony/sshc/internal/schema"
)

type includeJSONChange struct {
	Op       string `json:"op"`
	Pattern  string `json:"pattern"`
	Resolved string `json:"resolved"`
	Line     int    `json:"line"`
}

type includeJSONData struct {
	File    string              `json:"file"`
	Changed bool                `json:"changed"`
	DryRun  bool                `json:"dry_run"`
	Backup  *string             `json:"backup"`
	Diff    *string             `json:"diff"`
	Changes []includeJSONChange `json:"changes"`
}

type includeJSONEnvelope struct {
	Schema   string           `json:"schema"`
	Command  string           `json:"command"`
	OK       bool             `json:"ok"`
	Data     *includeJSONData `json:"data"`
	Error    *schema.ErrorDetail `json:"error"`
	Warnings []WarningItem    `json:"warnings"`
}

func runIncludeCLI(rc runConfig, args ...string) (string, string, int) {
	var out, diag bytes.Buffer
	code := runWithConfig(append([]string{}, args...), &out, &diag, rc)
	return out.String(), diag.String(), code
}

func parseIncludeEnvelope(t *testing.T, raw string) includeJSONEnvelope {
	t.Helper()
	if strings.Contains(raw, "\x1b[") {
		t.Fatalf("JSON output must not contain ANSI escapes: %q", raw)
	}
	var env includeJSONEnvelope
	if err := json.Unmarshal([]byte(raw), &env); err != nil {
		t.Fatalf("invalid JSON %q: %v", raw, err)
	}
	return env
}

func TestIncludeAddTopLosslessFilesAndUndo(t *testing.T) {
	home := isolateCleanEnv(t)
	cleanColorEnv(t)
	t.Setenv("SSHC_CONFIG", "")
	t.Setenv("PATH", "") // Verify zero dependency on system ssh.

	sshDir := filepath.Join(home, ".ssh")
	clientsDir := filepath.Join(sshDir, "config.d", "clients")
	if err := os.MkdirAll(clientsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	clientFile := filepath.Join(clientsDir, "acme.conf")
	if err := os.WriteFile(clientFile, []byte("Host acme-app\n    HostName 10.2.0.10\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	extraFile := filepath.Join(sshDir, "extra.conf")
	if err := os.WriteFile(extraFile, []byte("Host extra-box\n    HostName 10.2.0.20\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	orig := append(
		[]byte{0xEF, 0xBB, 0xBF},
		[]byte(
			"# Main SSH configuration\r\n"+
				"# sshc: tags=prod group=core\r\n"+
				"Host web-1\r\n"+
				"    HostName 10.0.1.11 # inline comment\n"+
				"    UseKeychain yes\r\n"+
				"\r\n"+
				"Match host *.internal\r\n"+
				"    User ops\r\n",
		)...,
	)
	cfgPath := filepath.Join(sshDir, "config")
	if err := os.WriteFile(cfgPath, orig, 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Add relative glob pattern in English text mode (PATH has no ssh -> succeeds with verify_skipped warning).
	t.Setenv("SSHC_LANG", "en")
	out, diag, code := invoke("include", "add", "config.d/clients/*")
	if code != 0 || !strings.Contains(diag, "verify_skipped") {
		t.Fatalf("include add EN: code=%d diag=%q out=%q", code, diag, out)
	}
	if !strings.Contains(out, `Include config.d/clients/*`) || !strings.Contains(out, "~/.ssh/config") || !strings.Contains(out, "line 2") {
		t.Fatalf("unexpected EN output: %q", out)
	}

	wantAfter1 := append(
		[]byte{0xEF, 0xBB, 0xBF},
		[]byte(
			"# Main SSH configuration\r\n"+
				"Include config.d/clients/*\r\n"+
				"# sshc: tags=prod group=core\r\n"+
				"Host web-1\r\n"+
				"    HostName 10.0.1.11 # inline comment\n"+
				"    UseKeychain yes\r\n"+
				"\r\n"+
				"Match host *.internal\r\n"+
				"    User ops\r\n",
		)...,
	)
	got1, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got1, wantAfter1) {
		t.Fatalf("after 1 mismatch:\ngot:  %q\nwant: %q", got1, wantAfter1)
	}

	// 2. Verify sshc files immediately sees the new branch and web-1 metadata is intact.
	filesOut, filesDiag, filesCode := invoke("files")
	if filesCode != 0 || filesDiag != "" || !strings.Contains(filesOut, "Include config.d/clients/*") || !strings.Contains(filesOut, "acme.conf") {
		t.Fatalf("files after include add: code=%d diag=%q out=\n%s", filesCode, filesDiag, filesOut)
	}
	lsOut, lsDiag, lsCode := invoke("ls", "--tag", "prod", "--group", "core")
	if lsCode != 0 || lsDiag != "" || !strings.Contains(lsOut, "web-1") {
		t.Fatalf("web-1 metadata lost after include add: code=%d diag=%q out=\n%s", lsCode, lsDiag, lsOut)
	}

	// 3. Add tilde path in Chinese text mode: ~ is preserved verbatim and placed right after existing top-level Include.
	t.Setenv("SSHC_LANG", "zh-CN")
	out2, diag2, code2 := invoke("include", "add", "~/.ssh/extra.conf")
	if code2 != 0 || !strings.Contains(diag2, "verify_skipped") {
		t.Fatalf("include add ZH: code=%d diag=%q out=%q", code2, diag2, out2)
	}
	if !strings.Contains(out2, `Include ~/.ssh/extra.conf`) || !strings.Contains(out2, "第 3 行") {
		t.Fatalf("unexpected ZH output: %q", out2)
	}
	got2, _ := os.ReadFile(cfgPath)
	if !strings.Contains(string(got2), "Include config.d/clients/*\r\nInclude ~/.ssh/extra.conf\r\n# sshc: tags=prod group=core\r\n") {
		t.Fatalf("expected verbatim tilde on line 3: %q", string(got2))
	}

	// 4. Undo twice restores byte-for-byte original config without trailing space in undo message.
	undoOut1, undoDiag1, undoCode1 := invoke("undo")
	if undoCode1 != 0 || !strings.Contains(undoDiag1, "verify_skipped") || strings.Contains(undoOut1, "include add ）") {
		t.Fatalf("undo 1 ZH: code=%d diag=%q out=%q", undoCode1, undoDiag1, undoOut1)
	}
	if got, _ := os.ReadFile(cfgPath); !bytes.Equal(got, wantAfter1) {
		t.Fatalf("after undo 1 mismatch: %q", got)
	}
	t.Setenv("SSHC_LANG", "en")
	undoOut2, undoDiag2, undoCode2 := invoke("undo")
	if undoCode2 != 0 || !strings.Contains(undoDiag2, "verify_skipped") || strings.HasSuffix(strings.TrimRight(undoOut2, "\r\n"), " ") {
		t.Fatalf("undo 2 EN: code=%d diag=%q out=%q", undoCode2, undoDiag2, undoOut2)
	}
	if got, _ := os.ReadFile(cfgPath); !bytes.Equal(got, orig) {
		t.Fatalf("after undo 2 did not restore byte-for-byte:\ngot:  %q\nwant: %q", got, orig)
	}
}

func TestIncludeAddMissingDefaultCreatesFileAndFileFlagAndSpaces(t *testing.T) {
	home := isolateCleanEnv(t)
	cleanColorEnv(t)
	t.Setenv("SSHC_CONFIG", "")
	t.Setenv("SSHC_LANG", "en")

	sshDir := filepath.Join(home, ".ssh")
	cfgPath := filepath.Join(sshDir, "config")

	// 1. Default ~/.ssh/config missing -> auto-creates ~/.ssh (0700) and ~/.ssh/config (0600), with include_no_match warning.
	out, diag, code := invoke("include", "add", "config.d/*", "--json")
	if code != 0 || diag != "" {
		t.Fatalf("missing default root: code=%d diag=%q out=%q", code, diag, out)
	}
	env := parseIncludeEnvelope(t, out)
	if !env.OK || env.Data == nil || !env.Data.Changed || env.Data.Backup == nil || len(env.Data.Changes) != 1 || env.Data.Changes[0].Line != 1 {
		t.Fatalf("unexpected envelope: %+v", env)
	}
	if len(env.Warnings) != 1 || env.Warnings[0].Code != "include_no_match" {
		t.Fatalf("expected include_no_match warning, got %+v", env.Warnings)
	}
	gotCfg, err := os.ReadFile(cfgPath)
	if err != nil || string(gotCfg) != "Include config.d/*\n" {
		t.Fatalf("created config = %q (err=%v)", gotCfg, err)
	}
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(sshDir); err != nil || info.Mode().Perm() != 0o700 {
			t.Fatalf("~/.ssh perms = %v (err=%v), want 0700", info.Mode().Perm(), err)
		}
		if info, err := os.Stat(cfgPath); err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("~/.ssh/config perms = %v (err=%v), want 0600", info.Mode().Perm(), err)
		}
	}

	// Undo restores ~/.ssh/config back to non-existent.
	_, uDiag, uCode := invoke("undo")
	if uCode != 0 || uDiag != "" {
		t.Fatalf("undo created config: code=%d diag=%q", uCode, uDiag)
	}
	if _, err := os.Stat(cfgPath); !os.IsNotExist(err) {
		t.Fatalf("expected ~/.ssh/config removed by undo, err=%v", err)
	}

	// 2. --file targeting an in-tree sub-file (via ~, relative path, symlink) + spaced Include path.
	if err := os.MkdirAll(filepath.Join(sshDir, "config.d"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(sshDir, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(sshDir, "config.d", "my team"), 0o700); err != nil {
		t.Fatal(err)
	}
	workFile := filepath.Join(sshDir, "config.d", "work")
	moreFile := filepath.Join(sshDir, "sub", "more.conf")
	teamFile := filepath.Join(sshDir, "config.d", "my team", "a.conf")
	if err := os.WriteFile(cfgPath, []byte("Include config.d/work\nHost root-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(workFile, []byte("# work hosts\nHost work-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(moreFile, []byte("Host more-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(teamFile, []byte("Host team-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	outSub, diagSub, codeSub := invoke("include", "add", "sub/more.conf", "--file", "~/.ssh/config.d/work", "--json")
	if codeSub != 0 || diagSub != "" {
		t.Fatalf("--file in-tree: code=%d diag=%q out=%q", codeSub, diagSub, outSub)
	}
	envSub := parseIncludeEnvelope(t, outSub)
	if !envSub.OK || envSub.Data == nil || !envSub.Data.Changed || len(envSub.Warnings) != 0 {
		t.Fatalf("unexpected --file envelope: %+v", envSub)
	}
	gotWork, _ := os.ReadFile(workFile)
	if string(gotWork) != "# work hosts\nInclude sub/more.conf\nHost work-1\n" {
		t.Fatalf("work file = %q", gotWork)
	}
	// Root config untouched when --file points to child.
	if gotRoot, _ := os.ReadFile(cfgPath); string(gotRoot) != "Include config.d/work\nHost root-1\n" {
		t.Fatalf("root config unexpectedly modified: %q", gotRoot)
	}

	// Relative --file (relative to CWD) & symlink --file.
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })
	if err := os.Chdir(filepath.Join(sshDir, "config.d")); err != nil {
		t.Fatal(err)
	}
	outRel, diagRel, codeRel := invoke("include", "add", "config.d/my team/*", "--file", "./work", "--json")
	if codeRel != 0 || diagRel != "" {
		t.Fatalf("relative --file with spaced pattern: code=%d diag=%q out=%q", codeRel, diagRel, outRel)
	}
	envRel := parseIncludeEnvelope(t, outRel)
	if !envRel.OK || envRel.Data == nil || !envRel.Data.Changed || len(envRel.Warnings) != 0 {
		t.Fatalf("unexpected spaced envelope: %+v", envRel)
	}
	gotWork2, _ := os.ReadFile(workFile)
	wantWork2 := "# work hosts\nInclude sub/more.conf\nInclude \"config.d/my team/*\"\nHost work-1\n"
	if string(gotWork2) != wantWork2 {
		t.Fatalf("work file after spaced add:\ngot:  %q\nwant: %q", gotWork2, wantWork2)
	}

	// Symlink pointing to in-tree file works with --file.
	if runtime.GOOS != "windows" {
		linkWork := filepath.Join(home, "work-symlink.conf")
		if err := os.Symlink(workFile, linkWork); err != nil {
			t.Fatal(err)
		}
		outSym, diagSym, codeSym := invoke("include", "add", "sub/more.conf", "--file", linkWork, "--json")
		if codeSym != 0 || diagSym != "" {
			t.Fatalf("symlink --file: code=%d diag=%q out=%q", codeSym, diagSym, outSym)
		}
		envSym := parseIncludeEnvelope(t, outSym)
		if !envSym.OK || envSym.Data == nil || envSym.Data.Changed {
			t.Fatalf("symlink --file idempotent expected changed=false: %+v", envSym)
		}
	}
}

func TestIncludeAddRejectsOutOfTreeFileAndInvalidPatterns(t *testing.T) {
	home := isolateCleanEnv(t)
	cleanColorEnv(t)
	t.Setenv("SSHC_CONFIG", "")

	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(sshDir, "config")
	origCfg := []byte("Host web-1\n")
	if err := os.WriteFile(cfgPath, origCfg, 0o600); err != nil {
		t.Fatal(err)
	}
	outsideFile := filepath.Join(home, "outside.conf")
	if err := os.WriteFile(outsideFile, []byte("Host out\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	missingFile := filepath.Join(sshDir, "nonexistent.conf")

	cases := [][]string{
		{"include", "add", "config.d/*", "--file", outsideFile},
		{"include", "add", "config.d/*", "--file", missingFile},
		{"include", "add", "config.d/*", "--file", ""},
		{"include", "add", ""},
		{"include", "add", "   "},
		{"include", "add", "config.d/a\nb"},
		{"include", "add", "config.d/[unclosed"},
	}

	for _, lang := range []string{"en", "zh-CN"} {
		t.Setenv("SSHC_LANG", lang)
		for _, args := range cases {
			out, diag, code := invoke(args...)
			if code != 2 || out != "" || !strings.Contains(diag, "✗") {
				t.Fatalf("text %s %v: code=%d out=%q diag=%q", lang, args, code, out, diag)
			}

			jOut, jDiag, jCode := invoke(append(append([]string{}, args...), "--json")...)
			if jCode != 2 || jDiag != "" {
				t.Fatalf("json %s %v: code=%d diag=%q out=%q", lang, args, jCode, jDiag, jOut)
			}
			env := parseIncludeEnvelope(t, jOut)
			if env.Schema != "sshc/v1" || env.Command != "include add" || env.OK || env.Data != nil || env.Error == nil || env.Error.Code != "invalid_value" || env.Warnings == nil {
				t.Fatalf("bad json error envelope %v: %+v", args, env)
			}

			oOut, oDiag, oCode := invoke(append(append([]string{}, args...), "--output", "json")...)
			if oCode != 2 || oDiag != "" || oOut != jOut {
				t.Fatalf("--output json mismatch %v: code=%d diag=%q out=%q", args, oCode, oDiag, oOut)
			}
		}
	}

	if got, _ := os.ReadFile(cfgPath); !bytes.Equal(got, origCfg) {
		t.Fatalf("config modified on invalid input: %q", got)
	}
	if _, err := os.Stat(filepath.Join(home, ".local", "state", "sshc")); !os.IsNotExist(err) {
		t.Fatalf("state dir should not exist after failed calls")
	}
}

func TestIncludeAddIdempotencyAndConditionalInclude(t *testing.T) {
	home := isolateCleanEnv(t)
	cleanColorEnv(t)
	t.Setenv("SSHC_CONFIG", "")
	t.Setenv("SSHC_LANG", "en")

	sshDir := filepath.Join(home, ".ssh")
	clientsDir := filepath.Join(sshDir, "config.d", "clients")
	if err := os.MkdirAll(clientsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(clientsDir, "c1.conf"), []byte("Host c1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(sshDir, "config")
	// Starts with ONLY a conditional Include inside Host bastion.
	if err := os.WriteFile(cfgPath, []byte("Host bastion\n    Include config.d/clients/*\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1st run: conditional Include does NOT count as top-level equivalent -> inserts at line 1 (changed: true).
	out1, diag1, code1 := invoke("include", "add", "config.d/clients/*", "--json")
	if code1 != 0 || diag1 != "" {
		t.Fatalf("1st run: code=%d diag=%q out=%q", code1, diag1, out1)
	}
	env1 := parseIncludeEnvelope(t, out1)
	if !env1.OK || env1.Data == nil || !env1.Data.Changed || env1.Data.Backup == nil || len(env1.Data.Changes) != 1 || env1.Data.Changes[0].Line != 1 {
		t.Fatalf("1st run envelope: %+v", env1)
	}
	after1, _ := os.ReadFile(cfgPath)
	info1, _ := os.Stat(cfgPath)

	// 2nd run (and equivalent forms): changed=false, backup=null, changes=[], file unchanged, no extra backup.
	absGlob := filepath.Join(clientsDir, "*")
	equivalents := []string{
		"config.d/clients/*",
		"./config.d/clients/*",
		"~/.ssh/config.d/clients/*",
		absGlob,
	}
	if runtime.GOOS != "windows" {
		linkDir := filepath.Join(sshDir, "clients-link")
		if err := os.Symlink(clientsDir, linkDir); err != nil {
			t.Fatal(err)
		}
		equivalents = append(equivalents, "clients-link/*")
	}

	backupDir := filepath.Join(home, ".local", "state", "sshc", "backups")
	beforeBackups, _ := os.ReadDir(backupDir)

	for _, pat := range equivalents {
		out2, diag2, code2 := invoke("include", "add", pat, "--json")
		if code2 != 0 || diag2 != "" {
			t.Fatalf("2nd run (%q): code=%d diag=%q out=%q", pat, code2, diag2, out2)
		}
		env2 := parseIncludeEnvelope(t, out2)
		if !env2.OK || env2.Data == nil || env2.Data.Changed || env2.Data.Backup != nil || env2.Data.Changes == nil || len(env2.Data.Changes) != 0 {
			t.Fatalf("2nd run (%q) expected no-op: %+v", pat, env2)
		}
	}

	// Text mode no-change message in EN and ZH.
	txtEN, diagEN, codeEN := invoke("include", "add", "config.d/clients/*")
	if codeEN != 0 || diagEN != "" || !strings.Contains(txtEN, "Already included") {
		t.Fatalf("no-op EN text: code=%d diag=%q out=%q", codeEN, diagEN, txtEN)
	}
	t.Setenv("SSHC_LANG", "zh-CN")
	txtZH, diagZH, codeZH := invoke("include", "add", "config.d/clients/*")
	if codeZH != 0 || diagZH != "" || !strings.Contains(txtZH, "无更改") {
		t.Fatalf("no-op ZH text: code=%d diag=%q out=%q", codeZH, diagZH, txtZH)
	}

	after2, _ := os.ReadFile(cfgPath)
	info2, _ := os.Stat(cfgPath)
	if !bytes.Equal(after1, after2) || !info1.ModTime().Equal(info2.ModTime()) {
		t.Fatalf("idempotent runs must not modify file bytes or mtime")
	}
	afterBackups, _ := os.ReadDir(backupDir)
	if len(afterBackups) != len(beforeBackups) {
		t.Fatalf("idempotent runs must not create new backups: before=%d after=%d", len(beforeBackups), len(afterBackups))
	}
	// Multi-arg top-level Include is also recognized as equivalent.
	multiCfg := append([]byte("Include other.conf config.d/clients/*\n"), after2...)
	if err := os.WriteFile(cfgPath, multiCfg, 0o600); err != nil {
		t.Fatal(err)
	}
	outMulti, diagMulti, codeMulti := invoke("include", "add", "./other.conf", "--json")
	if codeMulti != 0 || diagMulti != "" {
		t.Fatalf("multi-arg idempotent: code=%d diag=%q out=%q", codeMulti, diagMulti, outMulti)
	}
	envMulti := parseIncludeEnvelope(t, outMulti)
	if !envMulti.OK || envMulti.Data == nil || envMulti.Data.Changed || len(envMulti.Data.Changes) != 0 {
		t.Fatalf("multi-arg expected no-op: %+v", envMulti)
	}
}

func TestIncludeAddNoMatchWarning(t *testing.T) {
	home := isolateCleanEnv(t)
	cleanColorEnv(t)
	t.Setenv("SSHC_CONFIG", "")

	sshDir := filepath.Join(home, ".ssh")
	hiddenDir := filepath.Join(sshDir, "hidden.d")
	emptyDir := filepath.Join(sshDir, "empty.d")
	if err := os.MkdirAll(hiddenDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(emptyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hiddenDir, ".secret"), []byte("Host hidden\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(sshDir, "config")
	if err := os.WriteFile(cfgPath, []byte("Host web-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Dry-run on missing literal file: warns include_no_match without writing.
	t.Setenv("SSHC_LANG", "en")
	dryOut, dryDiag, dryCode := invoke("include", "add", "missing.conf", "--dry-run")
	if dryCode != 0 || !strings.Contains(dryDiag, "!") || !strings.Contains(dryDiag, "matches no files") || !strings.Contains(dryOut, "Dry run") {
		t.Fatalf("dry-run no_match text: code=%d diag=%q out=%q", dryCode, dryDiag, dryOut)
	}
	if got, _ := os.ReadFile(cfgPath); string(got) != "Host web-1\n" {
		t.Fatalf("dry-run modified config: %q", got)
	}

	// 2. Commit empty glob in JSON mode (ZH): writes file, stderr empty, structured warning include_no_match.
	t.Setenv("SSHC_LANG", "zh-CN")
	jOut, jDiag, jCode := invoke("include", "add", "empty.d/*", "--json")
	if jCode != 0 || jDiag != "" {
		t.Fatalf("empty.d/* json: code=%d diag=%q out=%q", jCode, jDiag, jOut)
	}
	env := parseIncludeEnvelope(t, jOut)
	if !env.OK || env.Data == nil || !env.Data.Changed || len(env.Warnings) != 1 || env.Warnings[0].Code != "include_no_match" || !strings.Contains(env.Warnings[0].Message, "未匹配到任何文件") {
		t.Fatalf("unexpected empty.d/* json envelope: %+v", env)
	}

	// 3. Commit dotfile-only glob in text mode (ZH): writes file and warns on stderr with !.
	hOut, hDiag, hCode := invoke("include", "add", "hidden.d/*")
	if hCode != 0 || !strings.Contains(hDiag, "!") || !strings.Contains(hDiag, "未匹配到任何文件") || !strings.Contains(hOut, "hidden.d/*") {
		t.Fatalf("hidden.d/* text: code=%d diag=%q out=%q", hCode, hDiag, hOut)
	}
	got, _ := os.ReadFile(cfgPath)
	if !strings.Contains(string(got), "Include empty.d/*\nInclude hidden.d/*\nHost web-1\n") {
		t.Fatalf("config after no_match adds: %q", got)
	}
}

func TestIncludeAddBlocksCyclesDepth16AndMatchExec(t *testing.T) {
	home := isolateCleanEnv(t)
	cleanColorEnv(t)
	t.Setenv("SSHC_CONFIG", "")
	t.Setenv("SSHC_LANG", "en")

	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(home, "match-exec-ran")

	// Build a 16-level chain plus a Match exec sentinel that must never run.
	cfgPath := filepath.Join(sshDir, "config")
	origRoot := []byte("Include d1.conf\nMatch exec \"touch " + sentinel + "\"\n    User nope\n")
	if err := os.WriteFile(cfgPath, origRoot, 0o600); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 16; i++ {
		p := filepath.Join(sshDir, "d"+itoa(i)+".conf")
		var content string
		if i < 16 {
			content = "Include d" + itoa(i+1) + ".conf\n"
		} else {
			content = "Host leaf\n"
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(sshDir, "back.conf"), []byte("Include config\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sshDir, "loopA.conf"), []byte("Include loopB.conf\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sshDir, "loopB.conf"), []byte("Include loopA.conf\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sshDir, "extra.conf"), []byte("Host extra\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sshDir, "sub1.conf"), []byte("Include sub2.conf\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sshDir, "sub2.conf"), []byte("Host sub2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Symlink(cfgPath, filepath.Join(sshDir, "self-link.conf")); err != nil {
			t.Fatal(err)
		}
	}

	d16 := filepath.Join(sshDir, "d16.conf")
	d15 := filepath.Join(sshDir, "d15.conf")
	d1 := filepath.Join(sshDir, "d1.conf")
	blocked := [][]string{
		{"include", "add", "config"},
		{"include", "add", "~/.ssh/config"},
		{"include", "add", "*"},
		{"include", "add", "back.conf"},
		{"include", "add", "loopA.conf"},
		{"include", "add", "config", "--file", d1},
		{"include", "add", "extra.conf", "--file", d16}, // depth 17
		{"include", "add", "sub1.conf", "--file", d15},  // d15(15)->sub1(16)->sub2(17)
	}
	if runtime.GOOS != "windows" {
		blocked = append(blocked, []string{"include", "add", "self-link.conf"})
	}

	for _, args := range blocked {
		out, diag, code := invoke(append(append([]string{}, args...), "--json")...)
		if code != 2 || diag != "" {
			t.Fatalf("blocked %v: code=%d diag=%q out=%q", args, code, diag, out)
		}
		env := parseIncludeEnvelope(t, out)
		if env.OK || env.Error == nil || env.Error.Code != "invalid_value" {
			t.Fatalf("blocked %v expected invalid_value, got %+v", args, env)
		}
	}

	if got, _ := os.ReadFile(cfgPath); !bytes.Equal(got, origRoot) {
		t.Fatalf("root config modified on blocked add")
	}
	if _, err := os.Stat(sentinel); !os.IsNotExist(err) {
		t.Fatalf("Match exec sentinel was executed!")
	}
	if _, err := os.Stat(filepath.Join(home, ".local", "state", "sshc")); !os.IsNotExist(err) {
		t.Fatalf("backup/state dir must not be created on blocked add")
	}

	// Brand-new missing default root also blocks self-cycle ("config" and "*").
	freshHome := isolateCleanEnv(t)
	t.Setenv("SSHC_CONFIG", "")
	for _, pat := range []string{"config", "*"} {
		out, diag, code := invoke("include", "add", pat, "--json")
		if code != 2 || diag != "" {
			t.Fatalf("fresh self-cycle %q: code=%d diag=%q out=%q", pat, code, diag, out)
		}
		if env := parseIncludeEnvelope(t, out); env.OK || env.Error == nil || env.Error.Code != "invalid_value" {
			t.Fatalf("fresh self-cycle %q expected invalid_value, got %+v", pat, env)
		}
	}
	if _, err := os.Stat(filepath.Join(freshHome, ".ssh")); !os.IsNotExist(err) {
		t.Fatalf("fresh self-cycle must not create ~/.ssh")
	}
}

func TestIncludeAddSafeWriteSymlinkDryRunConcurrencyAndIOErrors(t *testing.T) {
	home := isolateCleanEnv(t)
	cleanColorEnv(t)
	t.Setenv("SSHC_CONFIG", "")
	t.Setenv("SSHC_LANG", "en")
	stateDir := filepath.Join(home, "custom-state")
	t.Setenv("XDG_STATE_HOME", stateDir)

	sshDir := filepath.Join(home, ".ssh")
	confDir := filepath.Join(sshDir, "config.d")
	if err := os.MkdirAll(confDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(confDir, "app.conf"), []byte("Host app\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	realTarget := filepath.Join(home, "real-ssh-config")
	orig := append([]byte{0xEF, 0xBB, 0xBF}, []byte("# header\r\nHost app-main\r\n    HostName 10.1.1.1\n")...)
	if err := os.WriteFile(realTarget, orig, 0o640); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(realTarget, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cfgPath := filepath.Join(sshDir, "config")
	if runtime.GOOS != "windows" {
		if err := os.Symlink(realTarget, cfgPath); err != nil {
			t.Fatal(err)
		}
	} else {
		if err := os.WriteFile(cfgPath, orig, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// 1. --dry-run outputs unified diff and JSON diff/changes, creates zero files or backups.
	dryOut, dryDiag, dryCode := invoke("include", "add", "config.d/*", "--dry-run", "--json")
	if dryCode != 0 || dryDiag != "" {
		t.Fatalf("dry-run json: code=%d diag=%q out=%q", dryCode, dryDiag, dryOut)
	}
	dryEnv := parseIncludeEnvelope(t, dryOut)
	if !dryEnv.OK || dryEnv.Data == nil || dryEnv.Data.Changed || !dryEnv.Data.DryRun || dryEnv.Data.Backup != nil ||
		dryEnv.Data.Diff == nil || !strings.Contains(*dryEnv.Data.Diff, "+Include config.d/*") ||
		len(dryEnv.Data.Changes) != 1 || dryEnv.Data.Changes[0].Op != "add_include" || dryEnv.Data.Changes[0].Line != 2 {
		t.Fatalf("unexpected dry-run envelope: %+v", dryEnv)
	}
	if _, err := os.Stat(stateDir); !os.IsNotExist(err) {
		t.Fatalf("dry-run must not create state dir")
	}

	// 2. Concurrent external modification between Capture and Commit -> concurrent_modification (exit 1), external edit kept.
	external := append([]byte{0xEF, 0xBB, 0xBF}, []byte("# concurrent edit\r\nHost app-main\r\n    HostName 10.1.1.1\n")...)
	concTarget := cfgPath
	if runtime.GOOS != "windows" {
		concTarget = realTarget
	}
	concOut, concDiag, concCode := runIncludeCLI(runConfig{
		onBeforeIncludeCommit: func() {
			_ = os.WriteFile(concTarget, external, 0o600)
		},
	}, "include", "add", "config.d/*", "--json")
	if concCode != 1 || concDiag != "" {
		t.Fatalf("concurrent_modification: code=%d diag=%q out=%q", concCode, concDiag, concOut)
	}
	concEnv := parseIncludeEnvelope(t, concOut)
	if concEnv.OK || concEnv.Error == nil || concEnv.Error.Code != "concurrent_modification" {
		t.Fatalf("expected concurrent_modification, got %+v", concEnv)
	}
	if got, _ := os.ReadFile(concTarget); !bytes.Equal(got, external) {
		t.Fatalf("external edit not preserved: %q", got)
	}

	// 3. Real commit preserves symlink, BOM, mixed line endings, stores backup strictly under XDG_STATE_HOME/sshc/backups.
	// Fixture has a UTF-8 BOM, so pass --no-verify to test lossless BOM round-trip.
	commitOut, commitDiag, commitCode := invoke("include", "add", "config.d/*", "--no-verify", "--json")
	if commitCode != 0 || commitDiag != "" {
		t.Fatalf("commit json: code=%d diag=%q out=%q", commitCode, commitDiag, commitOut)
	}
	commitEnv := parseIncludeEnvelope(t, commitOut)
	if !commitEnv.OK || commitEnv.Data == nil || !commitEnv.Data.Changed || commitEnv.Data.Backup == nil {
		t.Fatalf("unexpected commit envelope: %+v", commitEnv)
	}
	wantBackupPrefix, err := safewrite.Canonical(filepath.Join(stateDir, "sshc", "backups"))
	if err != nil {
		t.Fatalf("Canonical backup dir: %v", err)
	}
	if !safewrite.Under(wantBackupPrefix, *commitEnv.Data.Backup) {
		t.Fatalf("backup %q not under %q", *commitEnv.Data.Backup, wantBackupPrefix)
	}
	if runtime.GOOS != "windows" {
		linfo, err := os.Lstat(cfgPath)
		if err != nil || linfo.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("symlink was destroyed: mode=%v err=%v", linfo.Mode(), err)
		}
		if tinfo, err := os.Stat(realTarget); err != nil || tinfo.Mode().Perm() != 0o600 {
			t.Fatalf("target permissions changed: mode=%v err=%v", tinfo.Mode().Perm(), err)
		}
	}
	// Ensure no leftover .sshc-* temp files in ~/.ssh or target dir.
	for _, d := range []string{sshDir, filepath.Dir(realTarget)} {
		entries, _ := os.ReadDir(d)
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".sshc-") {
				t.Fatalf("leftover temp file %q in %q", e.Name(), d)
			}
		}
	}

	// 4. Backup overlap with newly added Include directory -> write_failed (exit 1).
	overlapPat := filepath.Join(wantBackupPrefix, "*")
	wOut, wDiag, wCode := invoke("include", "add", overlapPat, "--json")
	if wCode != 1 || wDiag != "" {
		t.Fatalf("backup overlap: code=%d diag=%q out=%q", wCode, wDiag, wOut)
	}
	wEnv := parseIncludeEnvelope(t, wOut)
	if wEnv.OK || wEnv.Error == nil || wEnv.Error.Code != "write_failed" {
		t.Fatalf("expected write_failed on backup overlap, got %+v", wEnv)
	}

	// 5. Unreadable newly matched file & unreadable root config -> read_failed (exit 1) on Unix non-root.
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		secretPath := filepath.Join(sshDir, "secret.conf")
		if err := os.WriteFile(secretPath, []byte("Host secret\n"), 0o000); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(secretPath, 0o600)
		rOut, rDiag, rCode := invoke("include", "add", "secret.conf", "--json")
		if rCode != 1 || rDiag != "" {
			t.Fatalf("unreadable match: code=%d diag=%q out=%q", rCode, rDiag, rOut)
		}
		rEnv := parseIncludeEnvelope(t, rOut)
		if rEnv.OK || rEnv.Error == nil || rEnv.Error.Code != "read_failed" {
			t.Fatalf("expected read_failed on unreadable match, got %+v", rEnv)
		}

		if err := os.Chmod(realTarget, 0o000); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(realTarget, 0o600)
		rrOut, rrDiag, rrCode := invoke("include", "add", "other.conf", "--json")
		if rrCode != 1 || rrDiag != "" {
			t.Fatalf("unreadable root: code=%d diag=%q out=%q", rrCode, rrDiag, rrOut)
		}
		rrEnv := parseIncludeEnvelope(t, rrOut)
		if rrEnv.OK || rrEnv.Error == nil || rrEnv.Error.Code != "read_failed" {
			t.Fatalf("expected read_failed on unreadable root, got %+v", rrEnv)
		}
		_ = os.Chmod(realTarget, 0o600)

		// Unwritable target parent dir -> write_failed (exit 1).
		roParent := filepath.Join(home, "ro-parent")
		if err := os.MkdirAll(roParent, 0o700); err != nil {
			t.Fatal(err)
		}
		roFile := filepath.Join(roParent, "ro.conf")
		if err := os.WriteFile(roFile, []byte("Host ro\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		_ = os.Remove(cfgPath)
		if err := os.Symlink(roFile, cfgPath); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(roParent, 0o500); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(roParent, 0o700)
		roOut, roDiag, roCode := invoke("include", "add", "config.d/*", "--json")
		if roCode != 1 || roDiag != "" {
			t.Fatalf("readonly parent dir: code=%d diag=%q out=%q", roCode, roDiag, roOut)
		}
		roEnv := parseIncludeEnvelope(t, roOut)
		if roEnv.OK || roEnv.Error == nil || roEnv.Error.Code != "write_failed" {
			t.Fatalf("expected write_failed on readonly parent dir, got %+v", roEnv)
		}
	}
}

func TestIncludeJSONEnvelopeSSHCOutputAndUsageAndHelp(t *testing.T) {
	home := isolateCleanEnv(t)
	cleanColorEnv(t)
	t.Setenv("SSHC_CONFIG", "")

	sshDir := filepath.Join(home, ".ssh")
	confDir := filepath.Join(sshDir, "config.d")
	if err := os.MkdirAll(confDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(confDir, "a.conf"), []byte("Host a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(sshDir, "config")
	if err := os.WriteFile(cfgPath, []byte("Host web-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. SSHC_OUTPUT=json with --color=always and CLICOLOR_FORCE=1 still emits colorless single sshc/v1 JSON.
	t.Setenv("SSHC_OUTPUT", "json")
	t.Setenv("CLICOLOR_FORCE", "1")
	out, diag, code := invoke("include", "add", "config.d/*", "--color=always")
	if code != 0 || diag != "" {
		t.Fatalf("SSHC_OUTPUT=json: code=%d diag=%q out=%q", code, diag, out)
	}
	env := parseIncludeEnvelope(t, out)
	if env.Schema != "sshc/v1" || env.Command != "include add" || !env.OK || env.Data == nil ||
		!env.Data.Changed || env.Data.DryRun || env.Data.Backup == nil || env.Data.Diff != nil ||
		len(env.Data.Changes) != 1 || env.Data.Changes[0].Op != "add_include" ||
		env.Data.Changes[0].Pattern != "config.d/*" || !filepath.IsAbs(env.Data.Changes[0].Resolved) ||
		!filepath.IsAbs(env.Data.File) || env.Data.Changes[0].Line != 1 || env.Warnings == nil || len(env.Warnings) != 0 {
		t.Fatalf("unexpected SSHC_OUTPUT=json envelope: %+v", env)
	}
	t.Setenv("SSHC_OUTPUT", "")
	t.Setenv("CLICOLOR_FORCE", "")

	// --output json produces identical structured envelope on idempotent run.
	outOpt, diagOpt, codeOpt := invoke("include", "add", "config.d/*", "--output", "json")
	if codeOpt != 0 || diagOpt != "" {
		t.Fatalf("--output json: code=%d diag=%q out=%q", codeOpt, diagOpt, outOpt)
	}
	envOpt := parseIncludeEnvelope(t, outOpt)
	if !envOpt.OK || envOpt.Command != "include add" || envOpt.Data == nil || envOpt.Data.Changed || len(envOpt.Data.Changes) != 0 {
		t.Fatalf("unexpected --output json envelope: %+v", envOpt)
	}

	// Color degradation: --color=always / CLICOLOR_FORCE=1 emit ANSI on text help; --color=never and NO_COLOR=1 (overriding CLICOLOR_FORCE=1) suppress ANSI.
	coloredHelp, _, coloredCode := invoke("include", "--help", "--color=always")
	if coloredCode != 0 || !strings.Contains(coloredHelp, "\x1b[") {
		t.Fatalf("expected ANSI with --color=always: code=%d out=%q", coloredCode, coloredHelp)
	}
	noColorHelp, _, noColorCode := invoke("include", "--help", "--color=never")
	if noColorCode != 0 || strings.Contains(noColorHelp, "\x1b[") {
		t.Fatalf("unexpected ANSI with --color=never: code=%d out=%q", noColorCode, noColorHelp)
	}
	t.Setenv("CLICOLOR_FORCE", "1")
	t.Setenv("NO_COLOR", "1")
	envNoColorHelp, _, envNoColorCode := invoke("include", "--help")
	if envNoColorCode != 0 || strings.Contains(envNoColorHelp, "\x1b[") {
		t.Fatalf("NO_COLOR=1 must suppress CLICOLOR_FORCE=1 ANSI: code=%d out=%q", envNoColorCode, envNoColorHelp)
	}
	t.Setenv("NO_COLOR", "")
	t.Setenv("CLICOLOR_FORCE", "")

	// 2. Bilingual help for include and include add (text & JSON, color & NO_COLOR).
	for _, tc := range []struct {
		lang string
		want string
	}{
		{"en", "Add an Include directive"},
		{"zh-CN", "目标配置文件（须已在 Include 树中）"},
	} {
		t.Setenv("SSHC_LANG", tc.lang)
		hOut, hDiag, hCode := invoke("include")
		if hCode != 0 || hDiag != "" || !strings.Contains(hOut, "add") {
			t.Fatalf("sshc include (%s): code=%d diag=%q out=%q", tc.lang, hCode, hDiag, hOut)
		}
		hAddOut, hAddDiag, hAddCode := invoke("include", "add", "--help")
		if hAddCode != 0 || hAddDiag != "" || !strings.Contains(hAddOut, "--file") || !strings.Contains(hAddOut, "--dry-run") {
			t.Fatalf("sshc include add --help (%s): code=%d diag=%q out=%q", tc.lang, hAddCode, hAddDiag, hAddOut)
		}
		if tc.lang == "zh-CN" && !strings.Contains(hAddOut, tc.want) {
			t.Fatalf("ZH help missing --file description %q:\n%s", tc.want, hAddOut)
		}
		if tc.lang == "en" && !strings.Contains(hOut, tc.want) {
			t.Fatalf("EN help missing %q:\n%s", tc.want, hOut)
		}
		hjOut, hjDiag, hjCode := invoke("include", "add", "--help", "--json")
		if hjCode != 0 || hjDiag != "" || strings.Contains(hjOut, "\x1b[") || !strings.Contains(hjOut, `"schema":"sshc/v1"`) || !strings.Contains(hjOut, `"--file"`) {
			t.Fatalf("help json (%s): code=%d diag=%q out=%q", tc.lang, hjCode, hjDiag, hjOut)
		}
	}

	// Language precedence: --lang overrides SSHC_LANG.
	t.Setenv("SSHC_LANG", "zh-CN")
	enOverride, _, enCode := invoke("--lang", "en", "include", "--help")
	if enCode != 0 || !strings.Contains(enOverride, "Manage SSH Include directives") {
		t.Fatalf("--lang en override failed: code=%d out=%q", enCode, enOverride)
	}

	// sshc help include works.
	helpInc, helpDiag, helpCode := invoke("help", "include", "--lang", "en")
	if helpCode != 0 || helpDiag != "" || !strings.Contains(helpInc, "Manage SSH Include directives") {
		t.Fatalf("sshc help include: code=%d diag=%q out=%q", helpCode, helpDiag, helpInc)
	}

	// 3. Invalid usage -> invalid_usage (exit 2).
	usageCases := []struct {
		args    []string
		wantCmd string
		envCfg  string
	}{
		{[]string{"include", "unknown"}, "include", ""},
		{[]string{"include", "--unknown"}, "include", ""},
		{[]string{"include", "add"}, "include add", ""},
		{[]string{"include", "add", "a", "b"}, "include add", ""},
		{[]string{"include", "add", "a", "--unknown"}, "include add", ""},
	}

	for _, uc := range usageCases {
		t.Setenv("SSHC_CONFIG", uc.envCfg)
		t.Setenv("SSHC_LANG", "en")
		tOut, tDiag, tCode := invoke(uc.args...)
		if tCode != 2 || tOut != "" || !strings.Contains(tDiag, "✗") {
			t.Fatalf("usage text %v (env=%q): code=%d out=%q diag=%q", uc.args, uc.envCfg, tCode, tOut, tDiag)
		}
		jOut, jDiag, jCode := invoke(append(append([]string{}, uc.args...), "--json")...)
		if jCode != 2 || jDiag != "" {
			t.Fatalf("usage json %v (env=%q): code=%d diag=%q out=%q", uc.args, uc.envCfg, jCode, jDiag, jOut)
		}
		jEnv := parseIncludeEnvelope(t, jOut)
		if jEnv.Schema != "sshc/v1" || jEnv.Command != uc.wantCmd || jEnv.OK || jEnv.Data != nil ||
			jEnv.Error == nil || jEnv.Error.Code != "invalid_usage" || jEnv.Warnings == nil {
			t.Fatalf("usage json envelope %v: %+v", uc.args, jEnv)
		}
	}
	t.Setenv("SSHC_CONFIG", "")

	// 4. Custom --config on include add creates missing custom root config with private permissions.
	customIncCfg := filepath.Join(home, "custom-inc-dir", "ssh_config")
	cOut, cDiag, cCode := invoke("--config", customIncCfg, "include", "add", "other.conf", "--no-verify", "--json")
	if cCode != 0 || cDiag != "" || !strings.Contains(cOut, `"changed":true`) {
		t.Fatalf("custom --config include add: code=%d diag=%q out=%q", cCode, cDiag, cOut)
	}
	if data, err := os.ReadFile(customIncCfg); err != nil || !strings.Contains(string(data), "Include other.conf") {
		t.Fatalf("custom include config missing directive: err=%v data=%q", err, string(data))
	}
	if runtime.GOOS != "windows" {
		if st, err := os.Stat(filepath.Dir(customIncCfg)); err != nil || st.Mode().Perm() != 0700 {
			t.Fatalf("custom inc dir mode = %v (%v), want 0700", st.Mode().Perm(), err)
		}
		if st, err := os.Stat(customIncCfg); err != nil || st.Mode().Perm() != 0600 {
			t.Fatalf("custom inc file mode = %v (%v), want 0600", st.Mode().Perm(), err)
		}
	}
}
