package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/bestony/sshc/internal/hosts"
	"github.com/bestony/sshc/internal/safewrite"
	"github.com/bestony/sshc/internal/schema"
	"github.com/bestony/sshc/internal/ui"
)

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("simulated stdin I/O error") }

func decodeImportJSONEnvelope(t *testing.T, raw string) schema.Envelope[schema.ImportJSONData] {
	t.Helper()
	if strings.Contains(raw, "\x1b") {
		t.Fatalf("import json stdout contained ANSI: %q", raw)
	}
	var env schema.Envelope[schema.ImportJSONData]
	if err := json.Unmarshal([]byte(raw), &env); err != nil {
		t.Fatalf("import json stdout invalid JSON (%v): %q", err, raw)
	}
	if env.Schema != "sshc/v1" || env.Command != "import json" || !env.OK || env.Data == nil || env.Error != nil || env.Warnings == nil {
		t.Fatalf("unexpected import json envelope: %+v (raw=%q)", env, raw)
	}
	return env
}

func isolateImportEnv(t *testing.T) string {
	t.Helper()
	home := isolateCleanEnv(t)
	t.Setenv("SSHC_CONFIG", "")
	return home
}

func invokeWithStdin(stdin string, args ...string) (string, string, int) {
	var out, diag bytes.Buffer
	code := runWithConfig(args, &out, &diag, runConfig{
		stdin: strings.NewReader(stdin),
	})
	return out.String(), diag.String(), code
}

func TestImportGroupHelpAndUnknownSubcommand(t *testing.T) {
	home := isolateImportEnv(t)
	cleanColorEnv(t)
	t.Setenv("PATH", home) // no ssh

	for _, lang := range []string{"en", "zh-CN"} {
		t.Setenv("SSHC_LANG", lang)

		// Help invocations: exit 0, empty stderr, list only `json` subcommand.
		for _, args := range [][]string{
			{"import"},
			{"import", "--help"},
			{"help", "import"},
			{"import", "json", "--help"},
		} {
			out, diag, code := invoke(args...)
			if code != 0 || diag != "" || !strings.Contains(out, "json") {
				t.Fatalf("[%s] %v failed: code=%d diag=%q out=%q", lang, args, code, diag, out)
			}
			jOut, jDiag, jCode := invoke(append(append([]string{}, args...), "--json", "--color=always")...)
			if jCode != 0 || jDiag != "" || strings.Contains(jOut, "\x1b") {
				t.Fatalf("[%s] %v --json failed: code=%d diag=%q out=%q", lang, args, jCode, jDiag, jOut)
			}
			var helpEnv schema.Envelope[schema.CommandHelpData]
			if err := json.Unmarshal([]byte(jOut), &helpEnv); err != nil || !helpEnv.OK || helpEnv.Command != "help" || helpEnv.Data == nil {
				t.Fatalf("[%s] %v --json envelope mismatch: %q err=%v", lang, args, jOut, err)
			}
		}

		// Unknown subcommands (including unimplemented `sce`) fail with invalid_usage (exit 2).
		for _, sub := range []string{"unknown", "sce"} {
			out, diag, code := invoke("import", sub)
			if code != 2 || out != "" || !strings.Contains(ui.StripANSI(diag), ui.SymbolError) {
				t.Fatalf("[%s] import %s text: code=%d out=%q diag=%q", lang, sub, code, out, diag)
			}
			jOut, jDiag, jCode := invoke("import", sub, "--json", "--color=always")
			if jCode != 2 || jDiag != "" || strings.Contains(jOut, "\x1b") {
				t.Fatalf("[%s] import %s json: code=%d out=%q diag=%q", lang, sub, jCode, jOut, jDiag)
			}
			var errEnv schema.Envelope[struct{}]
			if err := json.Unmarshal([]byte(jOut), &errEnv); err != nil || errEnv.Command != "import" || errEnv.OK || errEnv.Data != nil || errEnv.Error == nil || errEnv.Error.Code != "invalid_usage" {
				t.Fatalf("[%s] import %s err env: %+v (%q)", lang, sub, errEnv, jOut)
			}
		}
	}

	// Zero files or directories created in empty HOME.
	if entries, err := os.ReadDir(home); err != nil || len(entries) != 0 {
		t.Fatalf("import help/unknown modified empty home: entries=%v err=%v", entries, err)
	}
}

func TestImportAcceptance1ExportRoundTripStdinAndFile(t *testing.T) {
	cleanColorEnv(t)
	t.Setenv("SSHC_LANG", "en")

	// Prepare source workspace with rich SSH config & recursive Include.
	srcHome := isolateImportEnv(t)
	srcSSH := filepath.Join(srcHome, ".ssh")
	if err := os.MkdirAll(filepath.Join(srcSSH, "conf.d"), 0o700); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(srcHome, "match-exec-ran")
	srcRoot := strings.Join([]string{
		"Include conf.d/*",
		`# sshc: tags=Prod,web group="Work Team" desc="Web \"front\" node" knock=tcp:7000,udp:8000 knock-delay=200ms tunnel.web=R:127.0.0.1:8080:localhost:3000 tunnel.socks=D:1080 x-owner=ops`,
		"Host web-1",
		"    HostName 10.0.1.11",
		"    User deploy",
		"    Port 2222",
		"    IdentityFile ~/.ssh/id_a",
		"    IdentityFile ~/.ssh/id_b",
		"    UseKeychain yes",
		"    ProxyCommand sshc proxy %n %h %p",
		"Host *",
		"    User inherited-user",
		"    Port 2200",
		`Match exec "touch ` + filepath.ToSlash(sentinel) + `"`,
		"    Port 9999",
		"",
	}, "\n")
	srcSub := strings.Join([]string{
		"# sshc: tags=db group=core desc=\"Primary DB\" tunnel.pg=L:5432:localhost:5432",
		"Host db-main",
		"    HostName db.internal",
		"    User postgres",
		"",
	}, "\n")
	if err := os.WriteFile(filepath.Join(srcSSH, "config"), []byte(srcRoot), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcSSH, "conf.d", "db"), []byte(srcSub), 0o600); err != nil {
		t.Fatal(err)
	}

	origExportOut, _, origExportCode := invoke("export", "--json")
	if origExportCode != 0 {
		t.Fatalf("source export failed: %d", origExportCode)
	}
	origEnv := decodeExportEnvelope(t, origExportOut)
	if len(origEnv.Data.Hosts) != 2 {
		t.Fatalf("expected 2 exported hosts, got %d", len(origEnv.Data.Hosts))
	}
	origLSOut, _, origLSCode := invoke("ls", "--json")
	if origLSCode != 0 {
		t.Fatalf("source ls --json failed: %d", origLSCode)
	}

	compareRoundTrip := func(t *testing.T, dstHome string) {
		t.Helper()
		reOut, reDiag, reCode := invoke("export", "--json")
		if reCode != 0 || reDiag != "" {
			t.Fatalf("re-export failed: code=%d diag=%q out=%q", reCode, reDiag, reOut)
		}
		reEnv := decodeExportEnvelope(t, reOut)
		if len(reEnv.Data.Hosts) != len(origEnv.Data.Hosts) {
			t.Fatalf("re-export host count=%d want=%d", len(reEnv.Data.Hosts), len(origEnv.Data.Hosts))
		}
		for i := range origEnv.Data.Hosts {
			want := origEnv.Data.Hosts[i]
			got := reEnv.Data.Hosts[i]
			want.Source = hosts.HostSource{}
			got.Source = hosts.HostSource{}
			want.Meta.Line = nil
			got.Meta.Line = nil
			for j := range want.Options {
				want.Options[j].Line = 0
			}
			for j := range got.Options {
				got.Options[j].Line = 0
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("round-trip host[%d] mismatch:\ngot:  %#v\nwant: %#v", i, got, want)
			}
		}
		if runtime.GOOS != "windows" {
			if st, err := os.Stat(filepath.Join(dstHome, ".ssh")); err != nil || st.Mode().Perm() != 0o700 {
				t.Fatalf(".ssh perm=%v err=%v", st.Mode().Perm(), err)
			}
			if st, err := os.Stat(filepath.Join(dstHome, ".ssh", "config")); err != nil || st.Mode().Perm() != 0o600 {
				t.Fatalf("config perm=%v err=%v", st.Mode().Perm(), err)
			}
		}
	}

	// 1a. Pipe `sshc export | sshc import json -` into a completely empty HOME.
	t.Run("stdin_export_envelope", func(t *testing.T) {
		dstHome := isolateImportEnv(t)
		dstState := filepath.Join(dstHome, "state")
		t.Setenv("XDG_STATE_HOME", dstState)
		t.Setenv("PATH", "")

		out, diag, code := invokeWithStdin(origExportOut, "import", "json", "-", "--json")
		if code != 0 || diag != "" {
			t.Fatalf("import json - failed: code=%d diag=%q out=%q", code, diag, out)
		}
		env := decodeImportJSONEnvelope(t, out)
		if !env.Data.Changed || env.Data.DryRun || env.Data.Backup == nil || !slices.Equal(env.Data.Added, []string{"db-main", "web-1"}) || len(env.Data.Skipped) != 0 || len(env.Data.Overwritten) != 0 {
			t.Fatalf("unexpected import json envelope: %+v", env.Data)
		}
		wantBackupDir, err := safewrite.Canonical(filepath.Join(dstState, "sshc", "backups"))
		if err != nil {
			t.Fatal(err)
		}
		if !safewrite.Under(wantBackupDir, *env.Data.Backup) {
			t.Fatalf("backup %q outside %q", *env.Data.Backup, wantBackupDir)
		}
		compareRoundTrip(t, dstHome)
	})

	// 1b. File import with `ls --json` envelope + UTF-8 BOM.
	t.Run("file_ls_envelope_with_bom", func(t *testing.T) {
		dstHome := isolateImportEnv(t)
		t.Setenv("XDG_STATE_HOME", filepath.Join(dstHome, "state"))
		jsonFile := filepath.Join(dstHome, "ls-export.json")
		bomContent := append([]byte{0xEF, 0xBB, 0xBF}, []byte(origLSOut)...)
		if err := os.WriteFile(jsonFile, bomContent, 0o600); err != nil {
			t.Fatal(err)
		}
		out, diag, code := invoke("import", "json", "~/ls-export.json", "--no-verify")
		if code != 0 || diag != "" || !strings.Contains(out, "Added 2 hosts") {
			t.Fatalf("import json file failed: code=%d diag=%q out=%q", code, diag, out)
		}
		compareRoundTrip(t, dstHome)
	})

	// 1c. Bare host array `[...]` + empty array `[]`.
	t.Run("bare_array_and_empty_list", func(t *testing.T) {
		dstHome := isolateImportEnv(t)
		t.Setenv("XDG_STATE_HOME", filepath.Join(dstHome, "state"))

		// Empty array: exit 0, changed: false, zero files/dirs created.
		eOut, eDiag, eCode := invokeWithStdin("[]", "import", "json", "-", "--json")
		if eCode != 0 || eDiag != "" {
			t.Fatalf("empty import: code=%d diag=%q out=%q", eCode, eDiag, eOut)
		}
		eEnv := decodeImportJSONEnvelope(t, eOut)
		if eEnv.Data.Changed || eEnv.Data.Backup != nil || len(eEnv.Data.Added) != 0 || len(eEnv.Data.Files) != 0 {
			t.Fatalf("empty import data: %+v", eEnv.Data)
		}
		if _, err := os.Stat(filepath.Join(dstHome, ".ssh")); !os.IsNotExist(err) {
			t.Fatalf("empty import created .ssh")
		}

		// Bare host array round-trip.
		bareBytes, err := json.Marshal(origEnv.Data.Hosts)
		if err != nil {
			t.Fatal(err)
		}
		out, diag, code := invokeWithStdin(string(bareBytes), "import", "json", "-", "--no-verify", "--json")
		if code != 0 || diag != "" {
			t.Fatalf("bare array import failed: code=%d diag=%q out=%q", code, diag, out)
		}
		compareRoundTrip(t, dstHome)
	})

	if _, err := os.Stat(sentinel); !os.IsNotExist(err) {
		t.Fatalf("Match exec unexpectedly ran during export/import")
	}
}

func TestImportAcceptance2RepeatedImportSkipsAllChangedFalse(t *testing.T) {
	home := isolateImportEnv(t)
	cleanColorEnv(t)
	stateDir := filepath.Join(home, "state")
	t.Setenv("XDG_STATE_HOME", stateDir)

	jsonFile := filepath.Join(home, "team.json")
	payload := `[
		{"alias":"app-1","hostname":"10.1.0.1","user":"deploy","port":22},
		{"alias":"app-2","hostname":"10.1.0.2","user":"deploy","port":2222}
	]`
	if err := os.WriteFile(jsonFile, []byte(payload), 0o600); err != nil {
		t.Fatal(err)
	}

	// First import: adds both hosts, creates 1 backup.
	t.Setenv("SSHC_LANG", "en")
	out1, diag1, code1 := invoke("import", "json", jsonFile, "--json")
	if code1 != 0 || diag1 != "" {
		t.Fatalf("first import: code=%d diag=%q out=%q", code1, diag1, out1)
	}
	env1 := decodeImportJSONEnvelope(t, out1)
	if !env1.Data.Changed || env1.Data.Backup == nil || !slices.Equal(env1.Data.Added, []string{"app-1", "app-2"}) || len(env1.Data.Skipped) != 0 {
		t.Fatalf("first import data: %+v", env1.Data)
	}

	cfgPath := filepath.Join(home, ".ssh", "config")
	cfgAfterFirst, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	backupsBefore, _ := os.ReadDir(filepath.Join(stateDir, "sshc", "backups"))

	// Second import of same file: all skipped, changed: false, backup: null, zero writes!
	out2, diag2, code2 := invoke("import", "json", jsonFile, "--json")
	if code2 != 0 || diag2 != "" {
		t.Fatalf("second import json: code=%d diag=%q out=%q", code2, diag2, out2)
	}
	env2 := decodeImportJSONEnvelope(t, out2)
	if env2.Data.Changed || env2.Data.Backup != nil || len(env2.Data.Added) != 0 || len(env2.Data.Overwritten) != 0 || !slices.Equal(env2.Data.Skipped, []string{"app-1", "app-2"}) || len(env2.Data.Files) != 0 {
		t.Fatalf("second import data: %+v", env2.Data)
	}

	// Verify EN and ZH text output list all skipped aliases.
	enOut, enDiag, enCode := invoke("import", "json", jsonFile)
	if enCode != 0 || enDiag != "" || !strings.Contains(enOut, "Skipped 2") || !strings.Contains(enOut, "app-1") || !strings.Contains(enOut, "app-2") {
		t.Fatalf("second import EN text: code=%d diag=%q out=%q", enCode, enDiag, enOut)
	}
	t.Setenv("SSHC_LANG", "zh-CN")
	zhOut, zhDiag, zhCode := invoke("import", "json", jsonFile)
	if zhCode != 0 || zhDiag != "" || !strings.Contains(zhOut, "已跳过 2 台") || !strings.Contains(zhOut, "app-1") || !strings.Contains(zhOut, "app-2") {
		t.Fatalf("second import ZH text: code=%d diag=%q out=%q", zhCode, zhDiag, zhOut)
	}

	// Config bytes and backup count remain identical.
	cfgAfterSecond, _ := os.ReadFile(cfgPath)
	if !bytes.Equal(cfgAfterFirst, cfgAfterSecond) {
		t.Fatal("second import altered config bytes")
	}
	backupsAfter, _ := os.ReadDir(filepath.Join(stateDir, "sshc", "backups"))
	if len(backupsAfter) != len(backupsBefore) {
		t.Fatalf("second import created extra backup: before=%d after=%d", len(backupsBefore), len(backupsAfter))
	}
}

func TestImportAcceptance3InvalidHostZeroBytesChanged(t *testing.T) {
	home := isolateImportEnv(t)
	cleanColorEnv(t)
	stateDir := filepath.Join(home, "state")
	t.Setenv("XDG_STATE_HOME", stateDir)

	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(sshDir, "config")
	origBytes := []byte("\xef\xbb\xbf# Keep untouched\r\nHost existing\r\n    HostName 10.0.0.1\r\n")
	if err := os.WriteFile(cfgPath, origBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	invalidPayloads := []struct {
		name string
		raw  string
	}{
		{"invalid_json", `[{"alias":"ok-1"}, {broken`},
		{"trailing_tokens", `[{"alias":"ok-1"}] {"extra":1}`},
		{"envelope_ok_false", `{"schema":"sshc/v1","command":"export","ok":false,"data":null,"error":{"code":"x","message":"y"}}`},
		{"second_host_bad_alias", `[{"alias":"good-1","hostname":"10.0.1.1"},{"alias":"bad-*","hostname":"10.0.1.2"}]`},
		{"control_directive_inject", `[{"alias":"good-1","hostname":"10.0.1.1"},{"alias":"good-2","options":[{"key":"Match","value":"exec id"}]}]`},
		{"bad_port_in_options", `[{"alias":"good-1","hostname":"10.0.1.1"},{"alias":"good-2","options":[{"key":"Port","value":"99999"}]}]`},
		{"duplicate_alias_in_input", `[{"alias":"good-1","hostname":"10.0.1.1"},{"alias":"good-1","hostname":"10.0.1.2"}]`},
		{"bad_tunnel_spec", `[{"alias":"good-1","hostname":"10.0.1.1"},{"alias":"good-2","meta":{"tunnels":[{"name":"db","type":"L","spec":"bad"}]}}]`},
	}

	for _, lang := range []string{"en", "zh-CN"} {
		t.Setenv("SSHC_LANG", lang)
		for _, tc := range invalidPayloads {
			// Text mode
			out, diag, code := invokeWithStdin(tc.raw, "import", "json", "-")
			if code != 2 || out != "" || strings.TrimSpace(diag) == "" {
				t.Fatalf("[%s/%s] text: code=%d out=%q diag=%q", lang, tc.name, code, out, diag)
			}
			// JSON mode
			jOut, jDiag, jCode := invokeWithStdin(tc.raw, "import", "json", "-", "--json")
			if jCode != 2 || jDiag != "" || strings.Contains(jOut, "\x1b") {
				t.Fatalf("[%s/%s] json: code=%d out=%q diag=%q", lang, tc.name, jCode, jOut, jDiag)
			}
			var errEnv schema.Envelope[struct{}]
			if err := json.Unmarshal([]byte(jOut), &errEnv); err != nil || errEnv.Command != "import json" || errEnv.OK || errEnv.Data != nil || errEnv.Error == nil || errEnv.Error.Code != "invalid_value" {
				t.Fatalf("[%s/%s] unexpected err env: %+v (%q)", lang, tc.name, errEnv, jOut)
			}
		}
	}

	// Existing config is byte-for-byte unchanged and zero backups were created.
	gotBytes, err := os.ReadFile(cfgPath)
	if err != nil || !bytes.Equal(gotBytes, origBytes) {
		t.Fatalf("config modified after invalid import: got=%q want=%q", string(gotBytes), string(origBytes))
	}
	if _, err := os.Stat(stateDir); !os.IsNotExist(err) {
		t.Fatalf("invalid import created state dir: %v", err)
	}
}

func TestImportPasswordStrippingAndNoCredentialStore(t *testing.T) {
	home := isolateImportEnv(t)
	cleanColorEnv(t)
	stateDir := filepath.Join(home, "state")
	t.Setenv("XDG_STATE_HOME", stateDir)
	t.Setenv("PATH", "")
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "")

	payload := `[
		{
			"alias": "secret-box",
			"hostname": "10.5.0.1",
			"password": "example-ignored-value",
			"meta": {
				"tags": ["prod"],
				"auth": "password",
				"knock": {"store": "keyring", "sequence": null}
			}
		}
	]`

	// Dry-run emits password_not_imported warning and writes nothing.
	t.Setenv("SSHC_LANG", "en")
	dryOut, dryDiag, dryCode := invokeWithStdin(payload, "import", "json", "-", "--dry-run", "--json")
	if dryCode != 0 || dryDiag != "" {
		t.Fatalf("dry-run secret import: code=%d diag=%q out=%q", dryCode, dryDiag, dryOut)
	}
	dryEnv := decodeImportJSONEnvelope(t, dryOut)
	if dryEnv.Data.Changed || !dryEnv.Data.DryRun || len(dryEnv.Warnings) != 1 || dryEnv.Warnings[0].Code != "password_not_imported" {
		t.Fatalf("dry-run secret env mismatch: %+v", dryEnv)
	}
	if dryEnv.Data.Diff == nil || strings.Contains(*dryEnv.Data.Diff, "auth=password") || strings.Contains(*dryEnv.Data.Diff, "example-ignored-value") || !strings.Contains(*dryEnv.Data.Diff, "knock=keyring") {
		t.Fatalf("dry-run diff mismatch: %v", dryEnv.Data.Diff)
	}

	// Commit in Chinese text mode emits localized warning on stderr, strips auth=password, preserves knock=keyring.
	t.Setenv("SSHC_LANG", "zh-CN")
	out, diag, code := invokeWithStdin(payload, "import", "json", "-")
	if code != 0 || !strings.Contains(diag, "密码未导入") || !strings.Contains(out, "已新增 1 台主机") {
		t.Fatalf("zh commit secret import: code=%d diag=%q out=%q", code, diag, out)
	}
	cfgBytes, err := os.ReadFile(filepath.Join(home, ".ssh", "config"))
	if err != nil {
		t.Fatal(err)
	}
	cfgText := string(cfgBytes)
	if strings.Contains(cfgText, "auth=password") || strings.Contains(cfgText, "example-ignored-value") {
		t.Fatalf("config leaked auth=password or plaintext password:\n%s", cfgText)
	}
	if !strings.Contains(cfgText, "# sshc: tags=prod knock=keyring\n") {
		t.Fatalf("expected tags=prod and knock=keyring in config:\n%s", cfgText)
	}
}

func TestImportTargetFileOverwriteMultiFileAndSingleUndo(t *testing.T) {
	home := isolateImportEnv(t)
	cleanColorEnv(t)
	stateDir := filepath.Join(home, "state")
	t.Setenv("XDG_STATE_HOME", stateDir)
	t.Setenv("SSHC_LANG", "en")

	sshDir := filepath.Join(home, ".ssh")
	confD := filepath.Join(sshDir, "conf.d")
	condD := filepath.Join(sshDir, "cond.d")
	if err := os.MkdirAll(confD, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(condD, 0o700); err != nil {
		t.Fatal(err)
	}

	rootPath := filepath.Join(sshDir, "config")
	subPath := filepath.Join(confD, "work")
	newIncPath := filepath.Join(confD, "team-new")
	condPath := filepath.Join(condD, "cond.conf")

	origRoot := "Include conf.d/*\n# Keep web comment\n# sshc: tags=old\nHost web-1\n    HostName 10.0.0.1\nHost dup-1\n    HostName 10.0.0.5\nHost shared-1 shared-2\n    HostName 10.0.0.6\nHost *\n    Include cond.d/*\n    ServerAliveInterval 30\n"
	origSub := "# Keep db comment\nHost db-1\n    HostName 10.0.0.2\nHost dup-1\n    HostName 10.0.0.7\n"
	if err := os.WriteFile(rootPath, []byte(origRoot), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(subPath, []byte(origSub), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Invalid --file outside Include tree and dot-hidden file -> invalid_value (2) with sshc include add hint.
	for _, badFile := range []string{filepath.Join(home, "outside.conf"), filepath.Join(confD, ".hidden"), confD, ""} {
		jOut, jDiag, jCode := invokeWithStdin(`[{"alias":"n1","hostname":"1.1.1.1"}]`, "import", "json", "-", "--file", badFile, "--json")
		if jCode != 2 || jDiag != "" {
			t.Fatalf("--file %q: code=%d diag=%q out=%q", badFile, jCode, jDiag, jOut)
		}
		var errEnv schema.Envelope[struct{}]
		if err := json.Unmarshal([]byte(jOut), &errEnv); err != nil || errEnv.Error == nil || errEnv.Error.Code != "invalid_value" {
			t.Fatalf("--file %q err env: %+v (%q)", badFile, errEnv, jOut)
		}
		if badFile != "" && badFile != confD && !strings.Contains(errEnv.Error.Message, "sshc include add") {
			t.Fatalf("--file %q missing sshc include add hint: %q", badFile, errEnv.Error.Message)
		}
	}

	// 2. --overwrite on ambiguous_host and multi_alias_block -> exit 1, zero writes even with valid fresh host.
	ambOut, ambDiag, ambCode := invokeWithStdin(`[{"alias":"fresh-1","hostname":"1.1.1.1"},{"alias":"dup-1","hostname":"2.2.2.2"}]`, "import", "json", "-", "--overwrite", "--json")
	if ambCode != 1 || ambDiag != "" || !strings.Contains(ambOut, `"code":"ambiguous_host"`) {
		t.Fatalf("ambiguous overwrite: code=%d diag=%q out=%q", ambCode, ambDiag, ambOut)
	}
	shOut, shDiag, shCode := invokeWithStdin(`[{"alias":"fresh-1","hostname":"1.1.1.1"},{"alias":"shared-1","hostname":"2.2.2.2"}]`, "import", "json", "-", "--overwrite", "--json")
	if shCode != 1 || shDiag != "" || !strings.Contains(shOut, `"code":"multi_alias_block"`) {
		t.Fatalf("shared overwrite: code=%d diag=%q out=%q", shCode, shDiag, shOut)
	}
	if got, _ := os.ReadFile(rootPath); string(got) != origRoot {
		t.Fatal("root modified after rejected overwrite")
	}

	// 3. Conditional Include target emits conditional_include warning and undo deletes newly created file.
	condOut, condDiag, condCode := invokeWithStdin(`[{"alias":"cond-1","hostname":"10.8.0.1"}]`, "import", "json", "-", "--file", condPath, "--json")
	if condCode != 0 || condDiag != "" {
		t.Fatalf("cond import: code=%d diag=%q out=%q", condCode, condDiag, condOut)
	}
	condEnv := decodeImportJSONEnvelope(t, condOut)
	if !condEnv.Data.Changed || len(condEnv.Warnings) != 1 || condEnv.Warnings[0].Code != "conditional_include" {
		t.Fatalf("cond import env: %+v", condEnv)
	}
	if uOut, uDiag, uCode := invoke("undo", "--json"); uCode != 0 || uDiag != "" || !strings.Contains(uOut, `"alias":null`) {
		t.Fatalf("undo single-file import: code=%d diag=%q out=%q", uCode, uDiag, uOut)
	}
	if _, err := os.Stat(condPath); !os.IsNotExist(err) {
		t.Fatalf("undo should delete newly created condPath: %v", err)
	}

	// 4. Multi-file --overwrite (root + sub + new --file) -> dry-run, commit, then single undo reverts all 3 files!
	multiPayload := `[
		{"alias":"web-1","hostname":"10.9.0.1","meta":{"tags":["new-web"]}},
		{"alias":"db-1","hostname":"10.9.0.2","meta":{"tags":["new-db"]}},
		{"alias":"team-1","hostname":"10.9.0.3","meta":{"tags":["team"]}}
	]`
	dryOut, dryDiag, dryCode := invokeWithStdin(multiPayload, "import", "json", "-", "--overwrite", "--file", newIncPath, "--dry-run", "--json")
	if dryCode != 0 || dryDiag != "" {
		t.Fatalf("multi dry-run: code=%d diag=%q out=%q", dryCode, dryDiag, dryOut)
	}
	dryEnv := decodeImportJSONEnvelope(t, dryOut)
	if dryEnv.Data.Changed || !dryEnv.Data.DryRun || len(dryEnv.Data.Files) != 3 || dryEnv.Data.Diff == nil || *dryEnv.Data.Diff == "" {
		t.Fatalf("multi dry-run data: %+v", dryEnv.Data)
	}

	out, diag, code := invokeWithStdin(multiPayload, "import", "json", "-", "--overwrite", "--file", newIncPath, "--json")
	if code != 0 || diag != "" {
		t.Fatalf("multi commit: code=%d diag=%q out=%q", code, diag, out)
	}
	env := decodeImportJSONEnvelope(t, out)
	if !env.Data.Changed || env.Data.Backup == nil || len(env.Data.Files) != 3 ||
		!slices.Equal(env.Data.Overwritten, []string{"web-1", "db-1"}) || !slices.Equal(env.Data.Added, []string{"team-1"}) {
		t.Fatalf("multi commit data: %+v", env.Data)
	}

	// Validate undo --dry-run and undo text/JSON revert all 3 files atomically.
	uDryOut, uDryDiag, uDryCode := invoke("undo", "--dry-run", "--json")
	if uDryCode != 0 || uDryDiag != "" || !strings.Contains(uDryOut, `"files":[`) {
		t.Fatalf("multi undo dry-run: code=%d diag=%q out=%q", uDryCode, uDryDiag, uDryOut)
	}
	t.Setenv("SSHC_LANG", "zh-CN")
	uTextOut, uTextDiag, uTextCode := invoke("undo")
	if uTextCode != 0 || uTextDiag != "" || !strings.Contains(uTextOut, "已从备份恢复") || !strings.Contains(uTextOut, "import json") {
		t.Fatalf("multi undo zh text: code=%d diag=%q out=%q", uTextCode, uTextDiag, uTextOut)
	}
	if got, _ := os.ReadFile(rootPath); string(got) != origRoot {
		t.Fatalf("root not restored by multi undo:\n%s", string(got))
	}
	if got, _ := os.ReadFile(subPath); string(got) != origSub {
		t.Fatalf("sub not restored by multi undo:\n%s", string(got))
	}
	if _, err := os.Stat(newIncPath); !os.IsNotExist(err) {
		t.Fatalf("newIncPath not deleted by multi undo: %v", err)
	}
}

func TestImportErrorsCrossPlatformSymlinkAndConcurrency(t *testing.T) {
	home := isolateImportEnv(t)
	cleanColorEnv(t)
	stateDir := filepath.Join(home, "state")
	t.Setenv("XDG_STATE_HOME", stateDir)
	t.Setenv("PATH", "")
	t.Setenv("SSHC_LANG", "en")

	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	realTarget := filepath.Join(home, "real_ssh_config")
	origBytes := []byte("\xef\xbb\xbfHost base\r\n    HostName 10.0.0.1\r\n")
	if err := os.WriteFile(realTarget, origBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(sshDir, "config")
	linked := false
	if err := os.Symlink(realTarget, cfgPath); err == nil {
		linked = true
	} else if runtime.GOOS == "windows" {
		if err := os.WriteFile(cfgPath, origBytes, 0o600); err != nil {
			t.Fatal(err)
		}
		realTarget = cfgPath
	} else {
		t.Fatal(err)
	}

	// 1. Usage / read / config errors and exit codes.
	dirAsFile := t.TempDir()
	errCases := []struct {
		name     string
		args     []string
		wantExit int
		wantCode string
	}{
		{"missing_arg", []string{"import", "json"}, 2, "invalid_usage"},
		{"extra_arg", []string{"import", "json", "a.json", "b.json"}, 2, "invalid_usage"},
		{"unknown_flag", []string{"import", "json", "a.json", "--bogus"}, 2, "invalid_usage"},
		{"missing_file", []string{"import", "json", filepath.Join(home, "missing.json")}, 1, "read_failed"},
		{"dir_as_file", []string{"import", "json", dirAsFile}, 1, "read_failed"},
		{"empty_file_arg", []string{"import", "json", ""}, 1, "read_failed"},
	}
	for _, tc := range errCases {
		jArgs := append(append([]string{}, tc.args...), "--json")
		jOut, jDiag, jCode := invokeWithStdin(`[]`, jArgs...)
		if jCode != tc.wantExit || jDiag != "" {
			t.Fatalf("%s: code=%d want=%d diag=%q out=%q", tc.name, jCode, tc.wantExit, jDiag, jOut)
		}
		var errEnv schema.Envelope[struct{}]
		if err := json.Unmarshal([]byte(jOut), &errEnv); err != nil || errEnv.Error == nil || errEnv.Error.Code != tc.wantCode {
			t.Fatalf("%s err env: %+v (%q)", tc.name, errEnv, jOut)
		}
	}

	// Custom --config now supports import json (including creating missing target root config).
	customImportCfg := filepath.Join(home, "custom-import-dir", "ssh_config")
	impOut, impDiag, impCode := invokeWithStdin(`[{"alias":"imp-1","hostname":"10.8.0.1"}]`, "--config", customImportCfg, "import", "json", "-", "--no-verify", "--json")
	if impCode != 0 || impDiag != "" || !strings.Contains(impOut, `"changed":true`) {
		t.Fatalf("custom --config import json: code=%d diag=%q out=%q", impCode, impDiag, impOut)
	}
	if data, err := os.ReadFile(customImportCfg); err != nil || !strings.Contains(string(data), "Host imp-1") {
		t.Fatalf("custom import config missing imp-1: err=%v data=%q", err, string(data))
	}

	// Stdin read failure -> read_failed (1).
	var stOut, stDiag bytes.Buffer
	stCode := runWithConfig([]string{"import", "json", "-", "--json"}, &stOut, &stDiag, runConfig{
		stdin: failingReader{},
	})
	if stCode != 1 || stDiag.Len() != 0 || !strings.Contains(stOut.String(), `"code":"read_failed"`) {
		t.Fatalf("stdin read error: code=%d diag=%q out=%q", stCode, stDiag.String(), stOut.String())
	}

	// Unix unreadable input file -> read_failed (1).
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		noRead := filepath.Join(home, "no-read.json")
		if err := os.WriteFile(noRead, []byte(`[]`), 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(noRead, 0o600) })
		out, diag, code := invoke("import", "json", noRead, "--json")
		if code != 1 || diag != "" || !strings.Contains(out, `"code":"read_failed"`) {
			t.Fatalf("unreadable input: code=%d diag=%q out=%q", code, diag, out)
		}
	}

	// SSHC_CONFIG is supported for import json (empty array is a no-op with exit 0).
	t.Setenv("SSHC_CONFIG", realTarget)
	if out, diag, code := invokeWithStdin(`[]`, "import", "json", "-", "--json"); code != 0 || diag != "" || !strings.Contains(out, `"ok":true`) {
		t.Fatalf("SSHC_CONFIG import: code=%d diag=%q out=%q", code, diag, out)
	}
	t.Setenv("SSHC_CONFIG", "")

	// Invalid SSHC_OUTPUT -> exit 3 (invalid_config).
	t.Setenv("SSHC_OUTPUT", "xml")
	if out, diag, code := invokeWithStdin(`[]`, "import", "json", "-", "--json"); code != 3 || diag != "" || !strings.Contains(out, `"code":"invalid_config"`) {
		t.Fatalf("invalid SSHC_OUTPUT import: code=%d diag=%q out=%q", code, diag, out)
	}
	t.Setenv("SSHC_OUTPUT", "")

	// 2. Concurrent modification between Capture and Commit -> concurrent_modification (1), external edit preserved.
	extBytes := append(append([]byte{}, origBytes...), []byte("# external change\r\n")...)
	var cOut, cDiag bytes.Buffer
	cCode := runWithConfig([]string{"import", "json", "-", "--json"}, &cOut, &cDiag, runConfig{
		stdin: strings.NewReader(`[{"alias":"race-1","hostname":"10.7.0.1"}]`),
		onBeforeImportCommit: func() {
			_ = os.WriteFile(realTarget, extBytes, 0o600)
		},
	})
	if cCode != 1 || cDiag.Len() != 0 || !strings.Contains(cOut.String(), `"code":"concurrent_modification"`) {
		t.Fatalf("concurrent import: code=%d diag=%q out=%q", cCode, cDiag.String(), cOut.String())
	}
	if got, _ := os.ReadFile(realTarget); !bytes.Equal(got, extBytes) {
		t.Fatalf("external concurrent edit was lost")
	}

	// 3. Normal commit preserves symlink, BOM, CRLF, and matches JSON Schema Draft 2020-12.
	schRaw, schDiag, schCode := invoke("schema", "import", "json")
	if schCode != 0 || schDiag != "" {
		t.Fatalf("schema import json: code=%d diag=%q", schCode, schDiag)
	}
	sch := compileDraft202012(t, "https://sshc.test/import-json.json", []byte(schRaw))

	okOut, okDiag, okCode := invokeWithStdin(`[{"alias":"win-crlf","hostname":"10.7.0.2"}]`, "import", "json", "-", "--json")
	if okCode != 0 || okDiag != "" {
		t.Fatalf("symlink import: code=%d diag=%q out=%q", okCode, okDiag, okOut)
	}
	validateAgainstSchema(t, "import json symlink", sch, []byte(okOut))
	if linked {
		if target, err := os.Readlink(cfgPath); err != nil || target != realTarget {
			t.Fatalf("symlink replaced or altered: target=%q err=%v", target, err)
		}
	}
	gotFinal, _ := os.ReadFile(realTarget)
	if !bytes.HasPrefix(gotFinal, []byte{0xEF, 0xBB, 0xBF}) || !bytes.Contains(gotFinal, []byte("Host win-crlf\r\n    HostName 10.7.0.2\r\n")) {
		t.Fatalf("BOM or CRLF not preserved:\n%q", string(gotFinal))
	}
}
