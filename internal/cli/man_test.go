package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/bestony/sshc/internal/manpages"
	"github.com/bestony/sshc/internal/schema"
	"github.com/bestony/sshc/internal/ui"
)

func TestManWriteTextAndJSON(t *testing.T) {
	home := isolateCleanEnv(t)
	t.Setenv("SOURCE_DATE_EPOCH", "1797292800") // 2026-12-15T00:00:00Z
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "xdg-config"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "xdg-state"))
	t.Setenv("SSHC_CONFIG", filepath.Join(home, "private-secret-ssh-config"))

	dir := filepath.Join(home, "share", "man")

	// 1. Text mode (English & Chinese, color / NO_COLOR).
	t.Setenv("SSHC_LANG", "en")
	t.Setenv("NO_COLOR", "1")
	out, diag, code := invoke("man", "--dir", dir)
	if code != 0 || diag != "" || strings.Contains(out, "\x1b") {
		t.Fatalf("man text en: code=%d out=%q diag=%q", code, out, diag)
	}
	if !strings.Contains(out, "Wrote ") || !strings.Contains(out, "man1, man5") {
		t.Fatalf("unexpected EN text output: %q", out)
	}

	// Capture written bytes for idempotency check.
	firstFiles := map[string][]byte{}
	for _, sec := range []string{"man1", "man5"} {
		entries, err := os.ReadDir(filepath.Join(dir, sec))
		if err != nil {
			t.Fatalf("ReadDir %s: %v", sec, err)
		}
		for _, entry := range entries {
			if strings.HasPrefix(entry.Name(), ".") {
				t.Fatalf("leftover dot temp file: %s/%s", sec, entry.Name())
			}
			full := filepath.Join(dir, sec, entry.Name())
			data, err := os.ReadFile(full)
			if err != nil {
				t.Fatalf("ReadFile %s: %v", full, err)
			}
			if bytes.HasPrefix(data, []byte{0xEF, 0xBB, 0xBF}) || bytes.Contains(data, []byte("\r")) {
				t.Fatalf("%s has BOM or CR", full)
			}
			if bytes.Contains(data, []byte("private-secret-ssh-config")) {
				t.Fatalf("%s leaked SSHC_CONFIG", full)
			}
			if issues := manpages.LintRoff(data); len(issues) > 0 {
				t.Errorf("%s failed LintRoff: %v", full, issues)
			}
			firstFiles[full] = data
		}
	}
	if _, ok := firstFiles[filepath.Join(dir, "man1", "sshc-mv.1")]; !ok {
		t.Fatalf("expected generated man1/sshc-mv.1")
	}
	if _, ok := firstFiles[filepath.Join(dir, "man1", "sshc-import.1")]; !ok {
		t.Fatalf("expected generated man1/sshc-import.1")
	}
	importJSONPage, ok := firstFiles[filepath.Join(dir, "man1", "sshc-import-json.1")]
	if !ok {
		t.Fatalf("expected generated man1/sshc-import-json.1")
	}
	importJSONText := string(importJSONPage)
	optStart := strings.Index(importJSONText, ".SH OPTIONS")
	if optStart < 0 {
		t.Fatalf("sshc-import-json.1 missing .SH OPTIONS:\n%s", importJSONText)
	}
	optSection := importJSONText[optStart:]
	if next := strings.Index(optSection[len(".SH OPTIONS"):], "\n.SH "); next >= 0 {
		optSection = optSection[:len(".SH OPTIONS")+next]
	}
	for _, wantTok := range []string{"--file", "--overwrite", "--dry-run"} {
		if !strings.Contains(optSection, wantTok) {
			t.Fatalf("sshc-import-json.1 .SH OPTIONS missing %q:\n%s", wantTok, optSection)
		}
	}
	schemaPage, ok := firstFiles[filepath.Join(dir, "man1", "sshc-schema.1")]
	if !ok {
		t.Fatalf("expected generated man1/sshc-schema.1")
	}
	if !bytes.Contains(schemaPage, []byte("Draft 2020-12")) || !bytes.Contains(schemaPage, []byte("--schema")) {
		t.Fatalf("sshc-schema.1 missing expected content:\n%s", string(schemaPage))
	}
	execPage, ok := firstFiles[filepath.Join(dir, "man1", "sshc-exec.1")]
	if !ok {
		t.Fatalf("expected generated man1/sshc-exec.1")
	}
	for _, wantTok := range []string{"--parallel", "--timeout", "--yes", "--tag", "--group", "BatchMode=yes"} {
		if !bytes.Contains(execPage, []byte(wantTok)) {
			t.Fatalf("sshc-exec.1 missing %q:\n%s", wantTok, string(execPage))
		}
	}
	showPage, ok := firstFiles[filepath.Join(dir, "man1", "sshc-show.1")]
	if !ok {
		t.Fatalf("expected generated man1/sshc-show.1")
	}
	for _, wantTok := range []string{"--no-effective", "--allow-exec"} {
		if !bytes.Contains(showPage, []byte(wantTok)) {
			t.Fatalf("sshc-show.1 missing %q:\n%s", wantTok, string(showPage))
		}
	}
	rootManPage, ok := firstFiles[filepath.Join(dir, "man1", "sshc.1")]
	rootManJoined := strings.Join(strings.Fields(string(rootManPage)), " ")
	if !ok || !bytes.Contains(rootManPage, []byte("--schema")) || !bytes.Contains(rootManPage, []byte(`\fBsshc-schema\fR(1)`)) || !bytes.Contains(rootManPage, []byte(`\fBsshc-exec\fR(1)`)) || !bytes.Contains(rootManPage, []byte(`\fBsshc-completion\fR(1)`)) || !strings.Contains(rootManJoined, "bash, zsh, fish, powershell") {
		t.Fatalf("sshc.1 missing --schema, sshc-schema(1), sshc-exec(1), or four-shell completion summary")
	}
	completionPage, ok := firstFiles[filepath.Join(dir, "man1", "sshc-completion.1")]
	if !ok {
		t.Fatalf("expected generated man1/sshc-completion.1")
	}
	completionJoined := strings.Join(strings.Fields(string(completionPage)), " ")
	for _, wantTok := range []string{"bash, zsh, fish, powershell", "~/.config/fish/completions/sshc.fish", "sshc completion fish | source", "without caching"} {
		if !strings.Contains(completionJoined, wantTok) {
			t.Fatalf("sshc-completion.1 missing %q:\n%s", wantTok, string(completionPage))
		}
	}
	for _, codeTok := range []string{"no_hosts_matched", "config_rejected", "remote_command_failed", "update_check_failed", "unreachable", "secret_store_unavailable", "unlock_failed"} {
		if !bytes.Contains(rootManPage, []byte(codeTok)) {
			t.Fatalf("sshc.1 EXIT STATUS missing %q", codeTok)
		}
	}
	if !bytes.Contains(rootManPage, []byte("version --check")) {
		t.Fatalf("sshc.1 EXIT STATUS missing version --check description")
	}
	versionPage, ok := firstFiles[filepath.Join(dir, "man1", "sshc-version.1")]
	if !ok {
		t.Fatalf("expected generated man1/sshc-version.1")
	}
	if !bytes.Contains(versionPage, []byte("--check")) {
		t.Fatalf("sshc-version.1 missing --check option:\n%s", string(versionPage))
	}
	for _, passTok := range []string{"SSHC_SECRET_STORE", "identity.age", "secrets.age", `\fBsshc-pass\fR(1)`} {
		if !bytes.Contains(rootManPage, []byte(passTok)) {
			t.Fatalf("sshc.1 missing %q", passTok)
		}
	}
	for _, passPageName := range []string{"sshc-pass.1", "sshc-pass-set.1", "sshc-pass-ls.1", "sshc-pass-rm.1"} {
		if _, ok := firstFiles[filepath.Join(dir, "man1", passPageName)]; !ok {
			t.Fatalf("expected generated man1/%s", passPageName)
		}
	}

	// Chinese text with --color=always (colored summary, stripping ANSI keeps copy).
	t.Setenv("NO_COLOR", "")
	t.Setenv("SSHC_LANG", "zh-CN")
	zhOut, zhDiag, zhCode := invoke("man", "--dir", dir, "--color=always")
	if zhCode != 0 || zhDiag != "" || !strings.Contains(zhOut, "\x1b") {
		t.Fatalf("man text zh color: code=%d out=%q diag=%q", zhCode, zhOut, zhDiag)
	}
	if plain := ui.StripANSI(zhOut); !strings.Contains(plain, "已将") || !strings.Contains(plain, "man1、man5") {
		t.Fatalf("unexpected ZH text output: %q", plain)
	}

	// Verify byte-for-byte identical after rewrite and zero leftover temp files.
	for path, want := range firstFiles {
		got, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("rewrite mismatch for %s: err=%v", path, err)
		}
	}

	// 2. JSON mode via --json, --output json, and SSHC_OUTPUT=json (even with --color=always).
	jsonDir := filepath.Join(home, "share", "man-json")
	for _, tc := range []struct {
		name string
		env  map[string]string
		args []string
	}{
		{"flag_json", nil, []string{"man", "--dir", jsonDir, "--json", "--color=always"}},
		{"flag_output_json", nil, []string{"man", "--dir", jsonDir, "--output", "json"}},
		{"env_sshc_output", map[string]string{"SSHC_OUTPUT": "json"}, []string{"man", "--dir", jsonDir}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			jOut, jDiag, jCode := invoke(tc.args...)
			if jCode != 0 || jDiag != "" || strings.Contains(jOut, "\x1b") {
				t.Fatalf("%s: code=%d out=%q diag=%q", tc.name, jCode, jOut, jDiag)
			}
			var payload struct {
				Schema  string `json:"schema"`
				Command string `json:"command"`
				OK      bool   `json:"ok"`
				Data    struct {
					Dir      string   `json:"dir"`
					DryRun   bool     `json:"dry_run"`
					Count    int      `json:"count"`
					Sections []string `json:"sections"`
					Files    []string `json:"files"`
				} `json:"data"`
				Warnings []WarningItem `json:"warnings"`
			}
			if err := json.Unmarshal([]byte(jOut), &payload); err != nil {
				t.Fatalf("invalid JSON %q: %v", jOut, err)
			}
			absWant, _ := filepath.Abs(jsonDir)
			if payload.Schema != "sshc/v1" || payload.Command != "man" || !payload.OK ||
				payload.Data.Dir != absWant || payload.Data.DryRun ||
				payload.Data.Count != len(payload.Data.Files) || payload.Data.Count < 15 ||
				!slices.Equal(payload.Data.Sections, []string{"man1", "man5"}) ||
				payload.Warnings == nil {
				t.Fatalf("unexpected JSON payload: %+v", payload)
			}
			if !slices.IsSorted(payload.Data.Files) {
				t.Fatalf("files not sorted: %v", payload.Data.Files)
			}
			for _, f := range payload.Data.Files {
				if !filepath.IsAbs(f) {
					t.Fatalf("expected absolute path in files, got %q", f)
				}
				if _, err := os.Stat(f); err != nil {
					t.Fatalf("reported file missing on disk: %s (%v)", f, err)
				}
			}
		})
	}

	// Verify ~/.ssh, XDG_CONFIG_HOME, and XDG_STATE_HOME were never created or touched.
	for _, untouched := range []string{
		filepath.Join(home, ".ssh"),
		filepath.Join(home, "xdg-config"),
		filepath.Join(home, "xdg-state"),
		filepath.Join(home, ".config"),
		filepath.Join(home, ".local"),
	} {
		if _, err := os.Stat(untouched); !os.IsNotExist(err) {
			t.Fatalf("unexpected side effect: %s exists (err=%v)", untouched, err)
		}
	}

	// 3. config.toml output = "json" switches `sshc man --dir` output to JSON without leaking into sshc.1 default.
	t.Run("config_toml_output_json_no_default_leak", func(t *testing.T) {
		cfgXDG := t.TempDir()
		cfgDir := filepath.Join(cfgXDG, "sshc")
		if err := os.MkdirAll(cfgDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(cfgDir, "config.toml"), []byte("output = \"json\"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("XDG_CONFIG_HOME", cfgXDG)
		outDir := filepath.Join(t.TempDir(), "man-cfg-json")
		jOut, jDiag, jCode := invoke("man", "--dir", outDir)
		if jCode != 0 || jDiag != "" || strings.Contains(jOut, "\x1b") {
			t.Fatalf("man with config.toml output=json: code=%d diag=%q out=%q", jCode, jDiag, jOut)
		}
		var payload struct {
			Schema  string `json:"schema"`
			Command string `json:"command"`
			OK      bool   `json:"ok"`
		}
		if err := json.Unmarshal([]byte(jOut), &payload); err != nil || payload.Schema != "sshc/v1" || payload.Command != "man" || !payload.OK {
			t.Fatalf("unexpected JSON payload: err=%v payload=%+v raw=%q", err, payload, jOut)
		}
		rootPage, err := os.ReadFile(filepath.Join(outDir, "man1", "sshc.1"))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(rootPage), `--output\fP="text"`) {
			t.Fatalf("sshc.1 leaked config.toml output=json into --output default:\n%s", string(rootPage))
		}
	})
}

func TestManDryRunNoSideEffects(t *testing.T) {
	home := isolateCleanEnv(t)
	newDir := filepath.Join(home, "never-created-man")

	for _, lang := range []string{"en", "zh-CN"} {
		t.Setenv("SSHC_LANG", lang)
		out, diag, code := invoke("man", "--dir", newDir, "--dry-run")
		if code != 0 || diag != "" {
			t.Fatalf("dry-run text (%s): code=%d out=%q diag=%q", lang, code, out, diag)
		}
		if !strings.Contains(out, "sshc.1") || !strings.Contains(out, "sshc-meta.5") {
			t.Fatalf("dry-run text (%s) missing expected filenames: %q", lang, out)
		}
		if _, err := os.Stat(newDir); !os.IsNotExist(err) {
			t.Fatalf("dry-run created directory %s", newDir)
		}
	}

	jOut, jDiag, jCode := invoke("man", "--dir", newDir, "--dry-run", "--json")
	if jCode != 0 || jDiag != "" || strings.Contains(jOut, "\x1b") {
		t.Fatalf("dry-run json: code=%d out=%q diag=%q", jCode, jOut, jDiag)
	}
	var payload struct {
		Schema  string `json:"schema"`
		Command string `json:"command"`
		OK      bool   `json:"ok"`
		Data    struct {
			Dir      string   `json:"dir"`
			DryRun   bool     `json:"dry_run"`
			Count    int      `json:"count"`
			Sections []string `json:"sections"`
			Files    []string `json:"files"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(jOut), &payload); err != nil {
		t.Fatalf("invalid dry-run json: %v (%q)", err, jOut)
	}
	if payload.Schema != "sshc/v1" || payload.Command != "man" || !payload.OK || !payload.Data.DryRun || payload.Data.Count == 0 {
		t.Fatalf("unexpected dry-run payload: %+v", payload)
	}
	if _, err := os.Stat(newDir); !os.IsNotExist(err) {
		t.Fatalf("dry-run json created directory %s", newDir)
	}

	// Pre-existing directory with a sentinel file must remain byte-for-byte untouched.
	existing := filepath.Join(home, "existing-man")
	if err := os.MkdirAll(filepath.Join(existing, "man1"), 0o755); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(existing, "man1", "sshc.1")
	orig := []byte("original-content\r\n")
	if err := os.WriteFile(sentinel, orig, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, diag, code := invoke("man", "--dir", existing, "--dry-run"); code != 0 || diag != "" {
		t.Fatalf("dry-run on existing dir: code=%d diag=%q", code, diag)
	}
	got, err := os.ReadFile(sentinel)
	if err != nil || !bytes.Equal(got, orig) {
		t.Fatalf("dry-run modified existing file: err=%v got=%q", err, string(got))
	}
}

func TestManInvalidUsageAndWriteFailed(t *testing.T) {
	home := isolateCleanEnv(t)
	outsideSentinel := filepath.Join(home, "outside.txt")
	if err := os.WriteFile(outsideSentinel, []byte("keep-me\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Missing --dir, empty --dir, extra positional args, unknown flag -> invalid_usage (2).
	invalidCases := [][]string{
		{"man"},
		{"man", "--dir", ""},
		{"man", "--dir", filepath.Join(home, "d"), "extra"},
		{"man", "--unknown-flag"},
	}
	for _, lang := range []string{"en", "zh-CN"} {
		t.Setenv("SSHC_LANG", lang)
		for _, args := range invalidCases {
			out, diag, code := invoke(args...)
			if code != 2 || out != "" || diag == "" || !strings.Contains(ui.StripANSI(diag), ui.SymbolError) {
				t.Errorf("text invalid %s %v: code=%d out=%q diag=%q", lang, args, code, out, diag)
			}
			jArgs := append(append([]string{}, args...), "--json")
			jOut, jDiag, jCode := invoke(jArgs...)
			if jCode != 2 || jDiag != "" || strings.Contains(jOut, "\x1b") {
				t.Errorf("json invalid %s %v: code=%d out=%q diag=%q", lang, jArgs, jCode, jOut, jDiag)
			}
			var payload struct {
				Schema string `json:"schema"`
				Error  struct {
					Code    string `json:"code"`
					Message string `json:"message"`
				} `json:"error"`
			}
			if err := json.Unmarshal([]byte(jOut), &payload); err != nil ||
				payload.Schema != "sshc/v1" || payload.Error.Code != "invalid_usage" || payload.Error.Message == "" {
				t.Errorf("json invalid payload %s %v: %q err=%v", lang, jArgs, jOut, err)
			}
		}
	}

	// 2. --dir pointing to a regular file -> write_failed (1) on all platforms.
	blockingFile := filepath.Join(home, "not-a-dir")
	if err := os.WriteFile(blockingFile, []byte("plain file"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "zh-CN"} {
		t.Setenv("SSHC_LANG", lang)
		out, diag, code := invoke("man", "--dir", blockingFile)
		if code != 1 || out != "" || diag == "" || !strings.Contains(ui.StripANSI(diag), ui.SymbolError) {
			t.Errorf("write_failed file text (%s): code=%d out=%q diag=%q", lang, code, out, diag)
		}
		jOut, jDiag, jCode := invoke("man", "--dir", blockingFile, "--json")
		if jCode != 1 || jDiag != "" || strings.Contains(jOut, "\x1b") {
			t.Errorf("write_failed file json (%s): code=%d out=%q diag=%q", lang, jCode, jOut, jDiag)
		}
		var payload struct {
			Schema string `json:"schema"`
			Error  struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		if err := json.Unmarshal([]byte(jOut), &payload); err != nil ||
			payload.Schema != "sshc/v1" || payload.Error.Code != "write_failed" || payload.Error.Message == "" {
			t.Errorf("write_failed file payload (%s): %q err=%v", lang, jOut, err)
		}
	}

	// 3. Read-only target directory on Unix -> write_failed (1) and no leftover temp files.
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		roDir := filepath.Join(home, "readonly-man")
		roMan1 := filepath.Join(roDir, "man1")
		if err := os.MkdirAll(roMan1, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(roMan1, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(roMan1, 0o700) })

		jOut, jDiag, jCode := invoke("man", "--dir", roDir, "--json")
		if jCode != 1 || jDiag != "" {
			t.Fatalf("readonly dir json: code=%d out=%q diag=%q", jCode, jOut, jDiag)
		}
		var payload struct {
			Error struct{ Code string } `json:"error"`
		}
		if err := json.Unmarshal([]byte(jOut), &payload); err != nil || payload.Error.Code != "write_failed" {
			t.Fatalf("readonly dir payload: %q err=%v", jOut, err)
		}
		entries, _ := os.ReadDir(filepath.Join(roDir, "man1"))
		if len(entries) != 0 {
			t.Fatalf("leftover files in readonly man1: %v", entries)
		}
	}

	// Verify files outside target directory are untouched.
	got, err := os.ReadFile(outsideSentinel)
	if err != nil || string(got) != "keep-me\n" {
		t.Fatalf("outside file altered: err=%v got=%q", err, string(got))
	}
}

func TestManSubcommandPagesSyncedWithHelp(t *testing.T) {
	home := isolateCleanEnv(t)
	t.Setenv("SSHC_LANG", "en")
	dir := filepath.Join(home, "man-sync")

	// Query visible commands from root structured help.
	helpOut, helpDiag, helpCode := invoke("--json")
	if helpCode != 0 || helpDiag != "" {
		t.Fatalf("root --json: code=%d diag=%q", helpCode, helpDiag)
	}
	var rootHelp struct {
		Commands []string `json:"commands"`
	}
	if err := json.Unmarshal([]byte(helpOut), &rootHelp); err != nil {
		t.Fatalf("unmarshal root help: %v", err)
	}

	if out, diag, code := invoke("man", "--dir", dir); code != 0 || diag != "" {
		t.Fatalf("man --dir: code=%d out=%q diag=%q", code, out, diag)
	}

	// Hidden commands must never have man pages.
	if _, err := os.Stat(filepath.Join(dir, "man1", "sshc-proxy.1")); !os.IsNotExist(err) {
		t.Fatalf("hidden proxy command generated a man page")
	}

	for _, name := range rootHelp.Commands {
		pagePath := filepath.Join(dir, "man1", "sshc-"+name+".1")
		data, err := os.ReadFile(pagePath)
		if err != nil {
			t.Fatalf("missing man page for visible command %q: %v", name, err)
		}
		pageText := string(data)
		if !strings.Contains(pageText, `\fBsshc\fR(1)`) {
			t.Errorf("%s missing SEE ALSO reference to sshc(1)", pagePath)
		}

		// Compare visible flags with `<cmd> --help --json`.
		subOut, subDiag, subCode := invoke(name, "--help", "--json")
		if subCode != 0 || subDiag != "" {
			t.Fatalf("%s --help --json: code=%d diag=%q", name, subCode, subDiag)
		}
		var subHelp struct {
			Name  string   `json:"name"`
			Flags []string `json:"flags"`
		}
		if err := json.Unmarshal([]byte(subOut), &subHelp); err != nil {
			t.Fatalf("%s help json: %v", name, err)
		}
		for _, fl := range subHelp.Flags {
			if strings.HasPrefix(fl, "--") {
				if !strings.Contains(pageText, fl) {
					t.Errorf("%s missing flag %s present in --help", pagePath, fl)
				}
			}
		}
	}

	// Verify sshc-connect.1 documents optional [ALIAS] and local --tag / --group flags,
	// and sshc.1 EXIT STATUS lists cancelled under exit code 1.
	rootManBytes, err := os.ReadFile(filepath.Join(dir, "man1", "sshc.1"))
	if err != nil {
		t.Fatalf("read sshc.1: %v", err)
	}
	if !strings.Contains(string(rootManBytes), "cancelled") {
		t.Errorf("sshc.1 missing cancelled error code in EXIT STATUS")
	}
	if !strings.Contains(string(rootManBytes), "backup_not_found") {
		t.Errorf("sshc.1 missing backup_not_found error code in EXIT STATUS")
	}
	if !strings.Contains(string(rootManBytes), "sshc backup") {
		t.Errorf("sshc.1 missing sshc backup note in FILES")
	}
	for _, want := range []string{"SSH_ASKPASS", "SSH_ASKPASS_REQUIRE", "SSHC_ASKPASS_SESSION", "SSHC_NO_UPDATE_CHECK", "$XDG_STATE_HOME/sshc/askpass/", "$XDG_STATE_HOME/sshc/update-check.json", "$XDG_STATE_HOME/sshc/install.json", `\fBsshc-askpass\fR(1)`, `\fBsshc-code\fR(1)`, "launch_failed", "terminal_not_found", "code_not_found"} {
		if !strings.Contains(string(rootManBytes), want) {
			t.Errorf("sshc.1 missing %q", want)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "man1", "sshc-__askpass.1")); !os.IsNotExist(err) {
		t.Errorf("hidden __askpass must not generate a man page")
	}
	if _, err := os.Stat(filepath.Join(dir, "man1", "sshc-__update-check.1")); !os.IsNotExist(err) {
		t.Errorf("hidden __update-check must not generate a man page")
	}

	// Verify askpass, backup and their nested subcommand man pages exist, match flags, and pass LintRoff.
	for _, sub := range []struct {
		file  string
		wants []string
	}{
		{"sshc-askpass.1", []string{`\fBsshc\fR(1)`, `\fBsshc-askpass-init\fR(1)`}},
		{"sshc-askpass-init.1", []string{`--shell`, `OpenSSH 8.4+`, `\fBsshc-askpass\fR(1)`}},
		{"sshc-backup.1", []string{`\fBsshc\fR(1)`, `\fBsshc-backup-ls\fR(1)`, `\fBsshc-backup-show\fR(1)`, `\fBsshc-backup-restore\fR(1)`}},
		{"sshc-backup-ls.1", []string{`[FILE]`, `\fBsshc-backup\fR(1)`}},
		{"sshc-backup-show.1", []string{`ID`, `\fBsshc-backup\fR(1)`}},
		{"sshc-backup-restore.1", []string{`--yes`, `--dry-run`, `--no-verify`, `\fBsshc-backup\fR(1)`}},
	} {
		p := filepath.Join(dir, "man1", sub.file)
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("missing man page %s: %v", sub.file, err)
		}
		if issues := manpages.LintRoff(b); len(issues) > 0 {
			t.Errorf("%s failed LintRoff: %v", sub.file, issues)
		}
		for _, want := range sub.wants {
			if !strings.Contains(string(b), want) {
				t.Errorf("%s missing %q", sub.file, want)
			}
		}
	}
	connectManBytes, err := os.ReadFile(filepath.Join(dir, "man1", "sshc-connect.1"))
	if err != nil {
		t.Fatalf("read sshc-connect.1: %v", err)
	}
	if issues := manpages.LintRoff(connectManBytes); len(issues) > 0 {
		t.Errorf("sshc-connect.1 failed LintRoff: %v", issues)
	}
	for _, want := range []string{`[ALIAS]`, `--new-window`, `--terminal`, `--tag`, `--group`, `\fBsshc\fR(1)`} {
		if !strings.Contains(string(connectManBytes), want) {
			t.Errorf("sshc-connect.1 missing %q", want)
		}
	}

	codeManBytes, err := os.ReadFile(filepath.Join(dir, "man1", "sshc-code.1"))
	if err != nil {
		t.Fatalf("read sshc-code.1: %v", err)
	}
	if issues := manpages.LintRoff(codeManBytes); len(issues) > 0 {
		t.Errorf("sshc-code.1 failed LintRoff: %v", issues)
	}
	for _, want := range []string{`ALIAS`, `[REMOTE_PATH]`, `VS Code Remote`, `\fBsshc\fR(1)`} {
		if !strings.Contains(string(codeManBytes), want) {
			t.Errorf("sshc-code.1 missing %q", want)
		}
	}

	// Verify include add nested subcommand man page exists, includes its flags, and passes LintRoff.
	incAddPage := filepath.Join(dir, "man1", "sshc-include-add.1")
	incAddBytes, err := os.ReadFile(incAddPage)
	if err != nil {
		t.Fatalf("missing man page sshc-include-add.1: %v", err)
	}
	if issues := manpages.LintRoff(incAddBytes); len(issues) > 0 {
		t.Errorf("sshc-include-add.1 failed LintRoff: %v", issues)
	}
	for _, want := range []string{`--file`, `--dry-run`, `--no-verify`, `\fBsshc-include\fR(1)`} {
		if !strings.Contains(string(incAddBytes), want) {
			t.Errorf("sshc-include-add.1 missing %q", want)
		}
	}

	// Verify settings set / settings unset nested subcommand man pages exist, match flags, and pass LintRoff.
	for _, sub := range []struct {
		file string
		cmd  []string
	}{
		{"sshc-settings-set.1", []string{"settings", "set"}},
		{"sshc-settings-unset.1", []string{"settings", "unset"}},
	} {
		p := filepath.Join(dir, "man1", sub.file)
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("missing man page %s: %v", sub.file, err)
		}
		if issues := manpages.LintRoff(b); len(issues) > 0 {
			t.Errorf("%s failed LintRoff: %v", sub.file, issues)
		}
		for _, want := range []string{`--dry-run`, `\fBsshc\fR(1)`, `\fBsshc-settings\fR(1)`} {
			if !strings.Contains(string(b), want) {
				t.Errorf("%s missing %q", sub.file, want)
			}
		}
		hOut, hDiag, hCode := invoke(append(append([]string(nil), sub.cmd...), "--help", "--json")...)
		if hCode != 0 || hDiag != "" {
			t.Fatalf("%v --help --json: code=%d diag=%q", sub.cmd, hCode, hDiag)
		}
		var subHelp struct {
			Flags []string `json:"flags"`
		}
		if err := json.Unmarshal([]byte(hOut), &subHelp); err != nil {
			t.Fatalf("%v help json: %v", sub.cmd, err)
		}
		for _, fl := range subHelp.Flags {
			if strings.HasPrefix(fl, "--") && !strings.Contains(string(b), fl) {
				t.Errorf("%s missing flag %s present in --help", sub.file, fl)
			}
		}
	}
}

func TestManSafeWithoutSSHAndSymlinkDir(t *testing.T) {
	home := isolateCleanEnv(t)
	t.Setenv("PATH", home) // No ssh in PATH.
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "xdg-cfg"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "xdg-state"))
	t.Setenv("APPDATA", filepath.Join(home, "AppData", "Roaming"))

	// Create readonly symlink ~/.ssh/config with UTF-8 BOM + mixed CRLF/LF.
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	targetCfg := filepath.Join(sshDir, "real-config")
	origBytes := []byte("\xef\xbb\xbfMatch exec \"exit 99\"\r\nHost demo\r\n  HostName 10.0.0.1\n")
	if err := os.WriteFile(targetCfg, origBytes, 0o400); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(targetCfg, 0o600) })
	cfgLink := filepath.Join(sshDir, "config")
	hasSymlink := os.Symlink(targetCfg, cfgLink) == nil

	// Create symlink destination directory when supported.
	realOutDir := filepath.Join(home, "real-man-dir")
	if err := os.MkdirAll(realOutDir, 0o755); err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(home, "man-link")
	dirSymlinked := os.Symlink(realOutDir, outDir) == nil
	if !dirSymlinked {
		outDir = realOutDir
	}

	if out, diag, code := invoke("man", "--dir", outDir); code != 0 || diag != "" {
		t.Fatalf("man without ssh: code=%d out=%q diag=%q", code, out, diag)
	}

	if dirSymlinked {
		info, err := os.Lstat(outDir)
		if err != nil || info.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("--dir symlink was not preserved: info=%v err=%v", info, err)
		}
		if _, err := os.Stat(filepath.Join(realOutDir, "man1", "sshc.1")); err != nil {
			t.Fatalf("man page not written inside symlink target: %v", err)
		}
	}

	// Verify SSH config bytes & symlink untouched.
	gotCfg, err := os.ReadFile(targetCfg)
	if err != nil || !bytes.Equal(gotCfg, origBytes) {
		t.Fatalf("SSH config altered: err=%v", err)
	}
	if hasSymlink {
		if linkDest, err := os.Readlink(cfgLink); err != nil || linkDest != targetCfg {
			t.Fatalf("SSH config symlink altered: %q err=%v", linkDest, err)
		}
	}

	// Verify config/state/AppData directories were not created.
	for _, p := range []string{
		filepath.Join(home, "xdg-cfg"),
		filepath.Join(home, "xdg-state"),
		filepath.Join(home, ".config"),
		filepath.Join(home, ".local"),
		filepath.Join(home, "AppData"),
	} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("unexpected directory created: %s", p)
		}
	}

	// Check `sshc man --help` in EN, ZH, and JSON.
	for _, tc := range []struct {
		lang string
		want string
	}{
		{"en", "Generate man pages"},
		{"zh-CN", "生成 man 手册页"},
	} {
		t.Setenv("SSHC_LANG", tc.lang)
		out, diag, code := invoke("man", "--help")
		if code != 0 || diag != "" || !strings.Contains(out, tc.want) || !strings.Contains(out, "--dir") {
			t.Fatalf("man --help (%s): code=%d out=%q diag=%q", tc.lang, code, out, diag)
		}
	}
	jOut, jDiag, jCode := invoke("man", "--help", "--json")
	var helpJSON schema.Envelope[schema.CommandHelpData]
	if jCode != 0 || jDiag != "" || json.Unmarshal([]byte(jOut), &helpJSON) != nil ||
		helpJSON.Schema != "sshc/v1" || helpJSON.Command != "help" || !helpJSON.OK || helpJSON.Data == nil || helpJSON.Data.Name != "man" ||
		!slices.Contains(helpJSON.Data.Flags, "--dir") || !slices.Contains(helpJSON.Data.Flags, "--dry-run") {
		t.Fatalf("man --help --json: code=%d out=%q diag=%q", jCode, jOut, jDiag)
	}
}

func TestManMandocLintAndManLookup(t *testing.T) {
	home := isolateCleanEnv(t)
	// Even under zh-CN locale, v1 generated man pages must stay in English with deterministic SOURCE_DATE_EPOCH.
	t.Setenv("SSHC_LANG", "zh-CN")
	t.Setenv("SOURCE_DATE_EPOCH", "1797292800") // 2026-12-15

	dir := filepath.Join(home, "lint-man")
	if out, diag, code := invoke("man", "--dir", dir); code != 0 || diag != "" {
		t.Fatalf("man --dir: code=%d out=%q diag=%q", code, out, diag)
	}

	var allPages []string
	for _, sec := range []string{"man1", "man5"} {
		entries, err := os.ReadDir(filepath.Join(dir, sec))
		if err != nil {
			t.Fatalf("ReadDir %s: %v", sec, err)
		}
		for _, entry := range entries {
			full := filepath.Join(dir, sec, entry.Name())
			allPages = append(allPages, full)
			data, err := os.ReadFile(full)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Contains(data, []byte(`"2026-12-15"`)) {
				t.Errorf("%s missing SOURCE_DATE_EPOCH date 2026-12-15", full)
			}
			if issues := manpages.LintRoff(data); len(issues) > 0 {
				t.Errorf("%s failed pure-Go LintRoff: %v", full, issues)
			}
		}
	}

	// Verify sshc(1) stays English even when invoked under zh-CN and carries exact exit codes 0,1,2,3,10,127.
	rootManBytes, err := os.ReadFile(filepath.Join(dir, "man1", "sshc.1"))
	if err != nil {
		t.Fatal(err)
	}
	rootMan := string(rootManBytes)
	for _, token := range []string{
		"Manage SSH configuration",
		"SSHC_CONFIG",
		"SSHC_OUTPUT",
		"$XDG_CONFIG_HOME/sshc/templates.toml",
		"~/.config/sshc/templates.toml",
		`\fB0\fR`,
		`\fB1\fR`,
		`\fB2\fR`,
		`\fB3\fR`,
		`\fB10\fR`,
		`\fB127\fR`,
		"template_not_found",
		"template_exists",
		"template_readonly",
		"unsupported_platform",
		"tunnel_not_found",
		"tunnel_exists",
		"sshc-tunnel",
		"doctor",
		"--strict",
		"invalid_config",
		"ssh_not_found",
		"ssh_keygen_not_found",
		"ssh_keyscan_not_found",
	} {
		if !strings.Contains(rootMan, token) {
			t.Errorf("sshc.1 missing %q", token)
		}
	}
	for _, forbidden := range []string{"usage_error", "host_conflict", "parse_error", "file_changed", "io_error"} {
		if strings.Contains(rootMan, forbidden) {
			t.Errorf("sshc.1 unexpectedly contains legacy error code %q", forbidden)
		}
	}
	if strings.Contains(rootMan, "管理 SSH 配置") {
		t.Errorf("v1 sshc.1 unexpectedly localized to Chinese under SSHC_LANG=zh-CN")
	}
	setManBytes, err := os.ReadFile(filepath.Join(dir, "man1", "sshc-set.1"))
	if err != nil {
		t.Fatal(err)
	}
	setMan := string(setManBytes)
	for _, token := range []string{"--template", "--force"} {
		if !strings.Contains(setMan, token) {
			t.Errorf("sshc-set.1 missing %q", token)
		}
	}
	metaManBytes, err := os.ReadFile(filepath.Join(dir, "man5", "sshc-meta.5"))
	if err != nil {
		t.Fatal(err)
	}
	metaManJoined := strings.Join(strings.Fields(string(metaManBytes)), " ")
	if !strings.Contains(metaManJoined, "templates.toml") || strings.Contains(metaManJoined, "future named templates") {
		t.Errorf("sshc-meta.5 templates wording mismatch: %q", metaManJoined)
	}
	if !strings.Contains(metaManJoined, "sshc settings set") || !strings.Contains(metaManJoined, "sshc settings unset") || strings.Contains(metaManJoined, "read-only in v1") {
		t.Errorf("sshc-meta.5 config.toml wording mismatch: %q", metaManJoined)
	}
	if !strings.Contains(metaManJoined, "tunnel.<name>") || !strings.Contains(metaManJoined, "L:5432:localhost:5432") {
		t.Errorf("sshc-meta.5 missing tunnel.<name> documentation: %q", metaManJoined)
	}
	if !strings.Contains(metaManJoined, "verify_write") || !strings.Contains(metaManJoined, "allow_exec") || !strings.Contains(metaManJoined, "output") || !strings.Contains(metaManJoined, "update_check") || !strings.Contains(metaManJoined, "SSHC_NO_UPDATE_CHECK") || !strings.Contains(metaManJoined, "--no-verify") {
		t.Errorf("sshc-meta.5 missing verify_write / allow_exec / output / update_check documentation: %q", metaManJoined)
	}
	if strings.Contains(metaManJoined, "config, output, lang") {
		t.Errorf("sshc-meta.5 still lists output as unimplemented: %q", metaManJoined)
	}
	if !strings.Contains(rootMan, "--json / --output > SSHC_OUTPUT > config.toml > text") {
		t.Errorf("sshc.1 missing updated SSHC_OUTPUT precedence with config.toml")
	}
	if !strings.Contains(rootMan, `--output\fP="text"`) {
		t.Errorf("sshc.1 --output default must stay text")
	}
	if !strings.Contains(metaManJoined, `\fBlang\fR`) || !strings.Contains(metaManJoined, "config.toml > LC_ALL > LC_MESSAGES > LANG > en") || strings.Contains(metaManJoined, "config, output, lang") {
		t.Errorf("sshc-meta.5 lang documentation mismatch: %q", metaManJoined)
	}
	if !strings.Contains(strings.Join(strings.Fields(rootMan), " "), "config.toml > LC_ALL > LC_MESSAGES > LANG > en") {
		t.Errorf("sshc.1 missing updated SSHC_LANG precedence")
	}
	for _, page := range []string{"sshc-tunnel.1", "sshc-tunnel-add.1", "sshc-tunnel-ls.1", "sshc-tunnel-rm.1"} {
		if _, err := os.Stat(filepath.Join(dir, "man1", page)); err != nil {
			t.Errorf("expected generated man page %s: %v", page, err)
		}
	}
	rootManJoined := strings.Join(strings.Fields(rootMan), " ")
	if !strings.Contains(rootManJoined, "settings set/unset") {
		t.Errorf("sshc.1 missing settings set/unset wording in FILES / EXIT STATUS")
	}
	if !strings.Contains(rootManJoined, "self_lockout") || !strings.Contains(rootManJoined, "unreachable") {
		t.Errorf("sshc.1 EXIT STATUS missing self_lockout/unreachable for key revoke")
	}
	keyRevokeMan, err := os.ReadFile(filepath.Join(dir, "man1", "sshc-key-revoke.1"))
	if err != nil {
		t.Fatalf("missing generated sshc-key-revoke.1: %v", err)
	}
	if !strings.Contains(string(keyRevokeMan), "--force") || !strings.Contains(string(keyRevokeMan), "--yes") {
		t.Errorf("sshc-key-revoke.1 missing expected flags:\n%s", string(keyRevokeMan))
	}
	keyRotateMan, err := os.ReadFile(filepath.Join(dir, "man1", "sshc-key-rotate.1"))
	if err != nil {
		t.Fatalf("missing generated sshc-key-rotate.1: %v", err)
	}
	for _, want := range []string{"--type", "--out", "--no-passphrase", "--yes", "--dry-run", "--split", "--timeout"} {
		if !strings.Contains(string(keyRotateMan), want) {
			t.Errorf("sshc-key-rotate.1 missing flag %q:\n%s", want, string(keyRotateMan))
		}
	}
	if !strings.Contains(rootManJoined, "key rotate") {
		t.Errorf("sshc.1 EXIT STATUS missing key rotate description:\n%s", rootManJoined)
	}
	for _, want := range []string{"unreachable", "key_copy_failed", "test_login_failed"} {
		if !strings.Contains(rootManJoined, want) {
			t.Errorf("sshc.1 EXIT STATUS missing %q:\n%s", want, rootManJoined)
		}
	}
	keyManBytes, err := os.ReadFile(filepath.Join(dir, "man1", "sshc-key.1"))
	if err != nil || !strings.Contains(string(keyManBytes), "ssh-copy-id") {
		t.Errorf("sshc-key.1 missing ssh-copy-id: err=%v", err)
	}
	keyCopyManBytes, err := os.ReadFile(filepath.Join(dir, "man1", "sshc-key-copy.1"))
	if err != nil {
		t.Fatalf("missing sshc-key-copy.1: %v", err)
	}
	keyCopyMan := string(keyCopyManBytes)
	for _, want := range []string{"ssh-copy-id", "--bind", "--no-verify", "--split", "--all-aliases", "--force", "--tag", "--group", "--port", "-p"} {
		if !strings.Contains(keyCopyMan, want) {
			t.Errorf("sshc-key-copy.1 missing %q:\n%s", want, keyCopyMan)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "man1", "sshc-ssh-copy-id.1")); !os.IsNotExist(err) {
		t.Errorf("sshc-ssh-copy-id.1 must not exist")
	}

	// Real mandoc -T lint check (mandatory in CI when SSHC_REQUIRE_MANDOC=1).
	t.Run("mandoc_lint", func(t *testing.T) {
		mandocBin, err := exec.LookPath("mandoc")
		if err != nil {
			if os.Getenv("SSHC_REQUIRE_MANDOC") == "1" {
				t.Fatalf("SSHC_REQUIRE_MANDOC=1 but mandoc not found in PATH: %v", err)
			}
			t.Skipf("mandoc not installed: %v", err)
		}
		for _, page := range allPages {
			cmd := exec.Command(mandocBin, "-T", "lint", page)
			out, err := cmd.CombinedOutput()
			if err != nil || len(bytes.TrimSpace(out)) != 0 {
				t.Errorf("mandoc -T lint %s failed (err=%v):\n%s", page, err, string(out))
			}
		}
	})

	// Real system man lookup using MANPATH=<dir> on Unix when man is installed.
	t.Run("config_toml_lang_zh_keeps_man_pages_english_and_localizes_help", func(t *testing.T) {
		cfgHome := t.TempDir()
		writeConfigTOML(t, cfgHome, "lang = \"zh-CN\"\n")
		cfgManDir := filepath.Join(cfgHome, "man-out")
		env := map[string]string{"LANG": "en_US.UTF-8", "SOURCE_DATE_EPOCH": "1797292800"}

		// man --help and help meta honor config.toml lang = "zh-CN".
		hOut, hDiag, hCode := runSettingsIsolated([]string{"man", "--help"}, cfgHome, env)
		if hCode != 0 || hDiag != "" || !strings.Contains(hOut, "生成 man 手册页") {
			t.Fatalf("man --help with config.toml lang=zh-CN: code=%d out=%q diag=%q", hCode, hOut, hDiag)
		}
		metaOut, metaDiag, metaCode := runSettingsIsolated([]string{"help", "meta"}, cfgHome, env)
		if metaCode != 0 || metaDiag != "" || !strings.Contains(metaOut, "默认界面语言") || !strings.Contains(metaOut, "config.toml > LC_ALL > LC_MESSAGES > LANG > en") || strings.Contains(metaOut, "config, output, lang") {
			t.Fatalf("help meta with config.toml lang=zh-CN: code=%d out=%q diag=%q", metaCode, metaOut, metaDiag)
		}
		// man --dir prints Chinese summary to stdout while writing strictly English v1 man pages.
		mOut, mDiag, mCode := runSettingsIsolated([]string{"man", "--dir", cfgManDir}, cfgHome, env)
		if mCode != 0 || mDiag != "" || !strings.Contains(mOut, "man 手册") {
			t.Fatalf("man --dir with config.toml lang=zh-CN: code=%d out=%q diag=%q", mCode, mOut, mDiag)
		}
		bRoot, err := os.ReadFile(filepath.Join(cfgManDir, "man1", "sshc.1"))
		if err != nil || !strings.Contains(string(bRoot), "Manage SSH configuration") || strings.Contains(string(bRoot), "管理 SSH 配置") {
			t.Fatalf("sshc.1 under config.toml lang=zh-CN not English: err=%v", err)
		}
		bLS, err := os.ReadFile(filepath.Join(cfgManDir, "man1", "sshc-ls.1"))
		if err != nil || !strings.Contains(string(bLS), "List hosts") || strings.Contains(string(bLS), "列出主机") {
			t.Fatalf("sshc-ls.1 under config.toml lang=zh-CN not English: err=%v", err)
		}
	})

	t.Run("man_lookup", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("Windows does not ship Unix man")
		}
		manBin, err := exec.LookPath("man")
		if err != nil {
			t.Skipf("man not installed: %v", err)
		}
		for _, tc := range []struct {
			args []string
			want string
		}{
			{[]string{"-P", "cat", "sshc"}, "EXIT STATUS"},
			{[]string{"-P", "cat", "sshc-askpass"}, "SSH_ASKPASS"},
			{[]string{"-P", "cat", "sshc-askpass-init"}, "--shell"},
			{[]string{"-P", "cat", "sshc-backup"}, "backups"},
			{[]string{"-P", "cat", "sshc-backup-restore"}, "--yes"},
			{[]string{"-P", "cat", "sshc-code"}, "VS Code Remote"},
			{[]string{"-P", "cat", "sshc-completion"}, "~/.config/fish/completions/sshc.fish"},
			{[]string{"-P", "cat", "sshc-connect"}, "--new-window"},
			{[]string{"-P", "cat", "sshc-set"}, "Set host options"},
			{[]string{"-P", "cat", "sshc-settings-set"}, "Set an sshc setting"},
			{[]string{"-P", "cat", "sshc-tunnel"}, "port forwarding"},
			{[]string{"-P", "cat", "sshc-tunnel-add"}, "--local"},
			{[]string{"-P", "cat", "sshc-key-copy"}, "ssh-copy-id"},
			{[]string{"-P", "cat", "5", "sshc-meta"}, "# sshc:"},
		} {
			cmd := exec.Command(manBin, tc.args...)
			cmd.Env = append(os.Environ(), "MANPATH="+dir, "LC_ALL=C")
			out, err := cmd.CombinedOutput()
			plain := stripManOverstrike(ui.StripANSI(string(out)))
			if err != nil || !strings.Contains(plain, tc.want) {
				t.Errorf("man %v failed (err=%v, want %q):\n%s", tc.args, err, tc.want, plain)
			}
		}
	})
}

// stripManOverstrike removes BSD/macOS nroff backspace overstriking (e.g. "E\bEX\bX" -> "EX").
func stripManOverstrike(s string) string {
	var out []rune
	for _, r := range s {
		if r == '\b' {
			if len(out) > 0 {
				out = out[:len(out)-1]
			}
			continue
		}
		out = append(out, r)
	}
	return string(out)
}
