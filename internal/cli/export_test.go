package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/bestony/sshc/internal/hosts"
	"github.com/bestony/sshc/internal/schema"
	"github.com/bestony/sshc/internal/ui"
)

type exportEnvelopePayload struct {
	Schema   string              `json:"schema"`
	Command  string              `json:"command"`
	OK       bool                `json:"ok"`
	Data     *schema.ExportData  `json:"data"`
	Error    *schema.ErrorDetail `json:"error"`
	Warnings []WarningItem       `json:"warnings"`
}

func decodeExportEnvelope(t *testing.T, out string) exportEnvelopePayload {
	t.Helper()
	if strings.Contains(out, "\x1b") {
		t.Fatalf("export stdout unexpectedly contained ANSI: %q", out)
	}
	var env exportEnvelopePayload
	if err := json.Unmarshal([]byte(out), &env); err != nil {
		t.Fatalf("export stdout invalid JSON (%v): %q", err, out)
	}
	if env.Schema != "sshc/v1" || env.Command != "export" || !env.OK || env.Data == nil || env.Error != nil || env.Warnings == nil {
		t.Fatalf("unexpected export envelope: %+v (raw=%q)", env, out)
	}
	return env
}

func encodeMetaValue(v string) string {
	if strings.ContainsAny(v, " \t\"\\") {
		r := strings.NewReplacer("\\", "\\\\", "\"", "\\\"")
		return `"` + r.Replace(v) + `"`
	}
	return v
}

func reconstructConfigFromHosts(records []hosts.HostRecord) string {
	var b strings.Builder
	for _, h := range records {
		var metaParts []string
		if len(h.Meta.Tags) > 0 {
			metaParts = append(metaParts, "tags="+encodeMetaValue(strings.Join(h.Meta.Tags, ",")))
		}
		if h.Meta.Group != nil {
			metaParts = append(metaParts, "group="+encodeMetaValue(*h.Meta.Group))
		}
		if h.Meta.Desc != nil {
			metaParts = append(metaParts, "desc="+encodeMetaValue(*h.Meta.Desc))
		}
		if h.Meta.Auth != nil {
			metaParts = append(metaParts, "auth="+encodeMetaValue(*h.Meta.Auth))
		}
		if h.Meta.Knock != nil {
			if h.Meta.Knock.Store == "keyring" {
				metaParts = append(metaParts, "knock=keyring")
			} else {
				metaParts = append(metaParts, "knock="+encodeMetaValue(strings.Join(h.Meta.Knock.Sequence, ",")))
			}
		}
		if h.Meta.KnockDelay != nil {
			metaParts = append(metaParts, "knock-delay="+encodeMetaValue(*h.Meta.KnockDelay))
		}
		extraKeys := make([]string, 0, len(h.Meta.Extra))
		for k := range h.Meta.Extra {
			extraKeys = append(extraKeys, k)
		}
		sort.Strings(extraKeys)
		for _, k := range extraKeys {
			metaParts = append(metaParts, k+"="+encodeMetaValue(h.Meta.Extra[k]))
		}
		if len(metaParts) > 0 {
			b.WriteString("# sshc: " + strings.Join(metaParts, " ") + "\n")
		}
		b.WriteString("Host " + h.Alias + "\n")
		for _, opt := range h.Options {
			b.WriteString("    " + opt.Key + " " + opt.Value + "\n")
		}
	}
	return b.String()
}

func TestExportDefaultAndBilingualSummary(t *testing.T) {
	cleanColorEnv(t)
	home := isolateCleanEnv(t)
	dir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(filepath.Join(dir, "conf.d"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeConfigTOML(t, home, "future_key = 1\n")

	rootCfg := "\ufeffInclude conf.d/work\r\n" +
		`# sshc: tags=prod,web group="Work Team" desc="Web frontend" auth=password knock=tcp:7000,udp:8000 knock-delay=200ms x-owner=ops` + "\r\n" +
		"Host web-1 web-2\r\n" +
		"    HostName 10.0.1.11\r\n" +
		"    IdentityFile ~/.ssh/id_a\r\n" +
		"    IdentityFile ~/.ssh/id_b\r\n" +
		"    UseKeychain yes\r\n" +
		"    ProxyCommand sshc proxy %n %h %p\r\n" +
		"Host nas *.home\r\n" +
		"Host *\r\n" +
		"    User inherited-user\r\n" +
		"    Port 2200\r\n" +
		"Host !old db-*\r\n" +
		`Match exec "exit 1"` + "\r\n" +
		"    Port 9999\r\n"
	workCfg := "Include conf.d/nested\n# sshc: tags=prod,db group=work\nHost db-main\n    HostName db.internal\n    User admin\n    Port 2222\n"
	nestedCfg := "# sshc: tags=canary knock=keyring\nHost canary-1\n    HostName 10.0.9.9\n"

	for rel, body := range map[string]string{
		"config":        rootCfg,
		"conf.d/work":   workCfg,
		"conf.d/nested": nestedCfg,
	} {
		if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(rel)), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	before := homeFiles(t, home)

	// Default invocation without --json emits JSON to stdout and localized summary to stderr.
	t.Setenv("SSHC_LANG", "en")
	for _, args := range [][]string{{"export"}, {"export", "--output", "text"}} {
		out, diag, code := invoke(args...)
		if code != 0 {
			t.Fatalf("%v failed: code=%d out=%q diag=%q", args, code, out, diag)
		}
		if strings.TrimSpace(diag) != "Exported 5 hosts" {
			t.Fatalf("%v stderr = %q, want %q (config.toml warning must not duplicate to stderr)", args, diag, "Exported 5 hosts")
		}
		env := decodeExportEnvelope(t, out)
		if len(env.Data.Hosts) != 5 {
			t.Fatalf("%v host count = %d, want 5", args, len(env.Data.Hosts))
		}
		if len(env.Warnings) != 1 || env.Warnings[0].Code != "unknown_key" {
			t.Fatalf("%v warnings = %+v, want [unknown_key]", args, env.Warnings)
		}
		// Order: canary-1 (nested), db-main (work), web-1, web-2, nas (root).
		gotAliases := []string{}
		for _, h := range env.Data.Hosts {
			gotAliases = append(gotAliases, h.Alias)
		}
		if !slices.Equal(gotAliases, []string{"canary-1", "db-main", "web-1", "web-2", "nas"}) {
			t.Fatalf("export aliases = %v", gotAliases)
		}
		// Nested include_chain has both root and work.
		if !slices.Equal(env.Data.Hosts[0].Source.IncludeChain, []string{filepath.Join(dir, "config"), filepath.Join(dir, "conf.d", "work")}) {
			t.Fatalf("nested include_chain = %+v", env.Data.Hosts[0].Source.IncludeChain)
		}
		// web-1 preserves options order, duplicates, unknown option, ProxyCommand, full meta, and block-local null user/port.
		web1 := env.Data.Hosts[2]
		if web1.User != nil || web1.Port != nil || web1.HostName == nil || *web1.HostName != "10.0.1.11" ||
			len(web1.Options) != 5 || web1.Options[1].Key != "IdentityFile" || web1.Options[2].Key != "IdentityFile" ||
			web1.Options[3].Key != "UseKeychain" || web1.Options[3].Known ||
			web1.Options[4].Key != "ProxyCommand" || web1.Options[4].Value != "sshc proxy %n %h %p" ||
			web1.Meta.Desc == nil || *web1.Meta.Desc != "Web frontend" ||
			web1.Meta.Auth == nil || *web1.Meta.Auth != "password" ||
			web1.Meta.Extra["x-owner"] != "ops" {
			t.Fatalf("unexpected web-1 export record: %+v", web1)
		}
	}

	// Singular EN summary, zero EN summary, and ZH summaries.
	out1, diag1, code1 := invoke("export", "db-main")
	if code1 != 0 || strings.TrimSpace(diag1) != "Exported 1 host" || len(decodeExportEnvelope(t, out1).Data.Hosts) != 1 {
		t.Fatalf("singular EN export: code=%d diag=%q out=%q", code1, diag1, out1)
	}
	out0, diag0, code0 := invoke("export", "no-match")
	if code0 != 0 || strings.TrimSpace(diag0) != "Exported 0 hosts" || len(decodeExportEnvelope(t, out0).Data.Hosts) != 0 {
		t.Fatalf("zero EN export: code=%d diag=%q out=%q", code0, diag0, out0)
	}

	t.Setenv("SSHC_LANG", "zh-CN")
	_, diagZH, codeZH := invoke("export")
	if codeZH != 0 || strings.TrimSpace(diagZH) != "已导出 5 台主机" {
		t.Fatalf("ZH export: code=%d diag=%q", codeZH, diagZH)
	}
	_, diagZH1, codeZH1 := invoke("export", "db-main")
	if codeZH1 != 0 || strings.TrimSpace(diagZH1) != "已导出 1 台主机" {
		t.Fatalf("ZH singular export: code=%d diag=%q", codeZH1, diagZH1)
	}

	// Color policy: --color=always styles stderr summary in default mode, stdout stays colorless; NO_COLOR disables stderr ANSI.
	outCol, diagCol, codeCol := invoke("export", "--color=always")
	if codeCol != 0 || strings.Contains(outCol, "\x1b") || !strings.Contains(diagCol, "\x1b") || strings.TrimSpace(ui.StripANSI(diagCol)) != "已导出 5 台主机" {
		t.Fatalf("export --color=always: code=%d diag=%q out=%q", codeCol, diagCol, outCol)
	}
	t.Setenv("NO_COLOR", "1")
	outNoCol, diagNoCol, codeNoCol := invoke("export")
	if codeNoCol != 0 || strings.Contains(outNoCol, "\x1b") || strings.Contains(diagNoCol, "\x1b") || strings.TrimSpace(diagNoCol) != "已导出 5 台主机" {
		t.Fatalf("export NO_COLOR: code=%d diag=%q", codeNoCol, diagNoCol)
	}

	if !reflect.DeepEqual(before, homeFiles(t, home)) {
		t.Fatal("export modified files or created dirs")
	}
}

func TestExportMatchesLSFilteringAndEmptyStates(t *testing.T) {
	home := isolateCleanEnv(t)
	cleanColorEnv(t)
	t.Setenv("SSHC_LANG", "en")

	// 1. Missing default ~/.ssh/config -> exit 0, empty hosts, config_missing warning, zero dirs created.
	missOut, missDiag, missCode := invoke("export")
	if missCode != 0 || strings.TrimSpace(missDiag) != "Exported 0 hosts" {
		t.Fatalf("missing default config export: code=%d diag=%q out=%q", missCode, missDiag, missOut)
	}
	missEnv := decodeExportEnvelope(t, missOut)
	if len(missEnv.Data.Hosts) != 0 || len(missEnv.Warnings) != 1 || missEnv.Warnings[0].Code != "config_missing" {
		t.Fatalf("missing default config export env: %+v", missEnv)
	}
	missJOut, missJDiag, missJCode := invoke("export", "--json")
	if missJCode != 0 || missJDiag != "" {
		t.Fatalf("missing default config export --json: code=%d diag=%q", missJCode, missJDiag)
	}
	if missJOut != missOut {
		t.Fatalf("export stdout should match export --json stdout:\ndefault: %s\njson:    %s", missOut, missJOut)
	}
	if _, err := os.Stat(filepath.Join(home, ".ssh")); !os.IsNotExist(err) {
		t.Fatalf("export on missing default config created .ssh: %v", err)
	}

	// 2. Existing empty config -> exit 0, empty hosts, no config_missing warning.
	dir := filepath.Join(home, ".ssh")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config"), []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	empOut, empDiag, empCode := invoke("export", "--json")
	if empCode != 0 || empDiag != "" {
		t.Fatalf("empty config export --json: code=%d diag=%q", empCode, empDiag)
	}
	empEnv := decodeExportEnvelope(t, empOut)
	if len(empEnv.Data.Hosts) != 0 || len(empEnv.Warnings) != 0 {
		t.Fatalf("existing empty config should have 0 warnings: %+v", empEnv)
	}

	// 3. Full filtering parity between `export` and `ls --json`.
	rootCfg := strings.Join([]string{
		"Include work",
		`# sshc: tags=Prod,Web group="Work Team" desc="Front" auth=password x-tier=edge`,
		"Host web-1",
		"    HostName edge.example.org",
		"    User deploy",
		"    IdentityFile ~/.ssh/id_1",
		"    IdentityFile ~/.ssh/id_2",
		"    UseKeychain yes",
		"# sshc: tags=prod,canary group=Ops knock=keyring",
		"Host api-1",
		"    HostName 10.0.2.10",
		"Host *",
		"    User global-user",
		"    Port 2200",
		"Match host *.internal",
		"    ForwardAgent yes",
		"",
	}, "\n")
	workCfg := strings.Join([]string{
		"# sshc: tags=PROD,db group=work knock=tcp:7000,udp:8000 knock-delay=200ms",
		"Host db-main",
		"    HostName db.internal",
		"    User admin",
		"    Port 2222",
		"",
	}, "\n")
	for name, body := range map[string]string{"config": rootCfg, "work": workCfg} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	filterCases := [][]string{
		{},
		{"--tag", "prod"},
		{"--tag", "PROD", "--tag", "db"},
		{"--group", "work team"},
		{"ADMIN", "--tag", "prod", "--group", "WORK"},
		{"global-user"},
		{"EDGE.EXAMPLE"},
		{"nonexistent"},
	}
	for _, filterArgs := range filterCases {
		lsEnv := decodeLSEnvelope(t, append([]string{"ls"}, filterArgs...)...)

		// Default export
		exOut, exDiag, exCode := invoke(append([]string{"export"}, filterArgs...)...)
		if exCode != 0 || !strings.Contains(exDiag, "Exported ") {
			t.Fatalf("export %v failed: code=%d diag=%q", filterArgs, exCode, exDiag)
		}
		exEnv := decodeExportEnvelope(t, exOut)
		if !reflect.DeepEqual(exEnv.Data.Hosts, lsEnv.Data.Hosts) {
			t.Fatalf("export vs ls --json mismatch for %v:\nexport: %#v\nls:     %#v", filterArgs, exEnv.Data.Hosts, lsEnv.Data.Hosts)
		}

		// Explicit --json / --output json silences stderr summary.
		for _, modeFlags := range [][]string{{"--json"}, {"--output", "json"}} {
			args := append(append([]string{"export"}, filterArgs...), modeFlags...)
			jOut, jDiag, jCode := invoke(args...)
			if jCode != 0 || jDiag != "" {
				t.Fatalf("%v: code=%d diag=%q", args, jCode, jDiag)
			}
			if jOut != exOut {
				t.Fatalf("%v stdout differs from default export", args)
			}
		}
	}

	// SSHC_OUTPUT=json silences stderr; explicit --output text overrides it back to showing stderr summary.
	t.Setenv("SSHC_OUTPUT", "json")
	if out, diag, code := invoke("export"); code != 0 || diag != "" || len(decodeExportEnvelope(t, out).Data.Hosts) != 3 {
		t.Fatalf("SSHC_OUTPUT=json export: code=%d diag=%q out=%q", code, diag, out)
	}
	if out, diag, code := invoke("export", "--output", "text"); code != 0 || strings.TrimSpace(diag) != "Exported 3 hosts" || len(decodeExportEnvelope(t, out).Data.Hosts) != 3 {
		t.Fatalf("SSHC_OUTPUT=json export --output text: code=%d diag=%q out=%q", code, diag, out)
	}
	t.Setenv("SSHC_OUTPUT", "")

	// --config / SSHC_CONFIG custom file support.
	altCfg := filepath.Join(t.TempDir(), "custom.conf")
	if err := os.WriteFile(altCfg, []byte("# sshc: tags=prod\nHost alt-1\n    HostName 10.9.9.9\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	altOut, altDiag, altCode := invoke("--config", altCfg, "export", "--tag", "prod", "--json")
	if altCode != 0 || altDiag != "" {
		t.Fatalf("--config export: code=%d diag=%q", altCode, altDiag)
	}
	altEnv := decodeExportEnvelope(t, altOut)
	if len(altEnv.Data.Hosts) != 1 || altEnv.Data.Hosts[0].Alias != "alt-1" {
		t.Fatalf("--config export hosts: %+v", altEnv.Data.Hosts)
	}

	// 4. Round-trip reconstruction contract: export -> write into fresh empty config -> ls --json matches original hosts.
	origLS := decodeLSEnvelope(t, "ls")
	exAllOut, _, exAllCode := invoke("export", "--json")
	if exAllCode != 0 {
		t.Fatalf("export all failed: %d", exAllCode)
	}
	exAll := decodeExportEnvelope(t, exAllOut)
	rebuiltCfg := filepath.Join(t.TempDir(), "imported_config")
	if err := os.WriteFile(rebuiltCfg, []byte(reconstructConfigFromHosts(exAll.Data.Hosts)), 0o600); err != nil {
		t.Fatal(err)
	}
	reimportedLS := decodeLSEnvelope(t, "--config", rebuiltCfg, "ls")
	if len(reimportedLS.Data.Hosts) != len(origLS.Data.Hosts) {
		t.Fatalf("round-trip count=%d want=%d", len(reimportedLS.Data.Hosts), len(origLS.Data.Hosts))
	}
	for i := range origLS.Data.Hosts {
		want := origLS.Data.Hosts[i]
		got := reimportedLS.Data.Hosts[i]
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
}

func TestExportBehaviorMetaNoCredentialStore(t *testing.T) {
	home := isolateCleanEnv(t)
	cleanColorEnv(t)
	// Strip PATH and D-Bus / credential env so any external credential lookup would fail.
	t.Setenv("PATH", "")
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "")
	t.Setenv("SSHC_LANG", "en")

	dir := filepath.Join(home, ".ssh")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := strings.Join([]string{
		"# sshc: auth=password knock=keyring",
		"Host secret-host",
		"    HostName 10.1.0.1",
		"    User admin",
		"# sshc: knock=tcp:7000,udp:8000 knock-delay=200ms",
		"Host knock-cfg",
		"    HostName 10.1.0.2",
		"Host plain",
		"    HostName 10.1.0.3",
		"",
	}, "\n")
	if err := os.WriteFile(filepath.Join(dir, "config"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	out, diag, code := invoke("export", "--json")
	if code != 0 || diag != "" {
		t.Fatalf("export with auth/keyring: code=%d diag=%q out=%q", code, diag, out)
	}
	env := decodeExportEnvelope(t, out)
	if len(env.Data.Hosts) != 3 {
		t.Fatalf("expected 3 hosts, got %d", len(env.Data.Hosts))
	}
	h0 := env.Data.Hosts[0]
	if h0.Meta.Auth == nil || *h0.Meta.Auth != "password" ||
		h0.Meta.Knock == nil || h0.Meta.Knock.Store != "keyring" || h0.Meta.Knock.Sequence != nil ||
		h0.Meta.KnockDelay != nil {
		t.Fatalf("secret-host meta mismatch: %+v", h0.Meta)
	}
	h1 := env.Data.Hosts[1]
	if h1.Meta.Auth != nil ||
		h1.Meta.Knock == nil || h1.Meta.Knock.Store != "config" || !slices.Equal(h1.Meta.Knock.Sequence, []string{"tcp:7000", "udp:8000"}) ||
		h1.Meta.KnockDelay == nil || *h1.Meta.KnockDelay != "200ms" {
		t.Fatalf("knock-cfg meta mismatch: %+v", h1.Meta)
	}
	h2 := env.Data.Hosts[2]
	if h2.Meta.Auth != nil || h2.Meta.Knock != nil || h2.Meta.KnockDelay != nil {
		t.Fatalf("plain host should have null behavior meta: %+v", h2.Meta)
	}
}

func TestExportErrorsStreamRoutingAndExitCodes(t *testing.T) {
	home := isolateCleanEnv(t)
	cleanColorEnv(t)
	dir := filepath.Join(home, ".ssh")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config"), []byte("Host ok\n    HostName 10.0.0.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	badSyntax := filepath.Join(t.TempDir(), "bad_syntax")
	if err := os.WriteFile(badSyntax, []byte("Host demo\n    User \"unterminated\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cycleDir := t.TempDir()
	cycleA := filepath.Join(cycleDir, "a")
	cycleB := filepath.Join(cycleDir, "b")
	_ = os.WriteFile(cycleA, []byte("Include "+filepath.ToSlash(cycleB)+"\nHost a\n"), 0o600)
	_ = os.WriteFile(cycleB, []byte("Include "+filepath.ToSlash(cycleA)+"\nHost b\n"), 0o600)

	dirAsFile := t.TempDir()

	cases := []struct {
		name     string
		args     []string
		wantExit int
		wantCode string
	}{
		{"extra_arg", []string{"export", "one", "two"}, 2, "invalid_usage"},
		{"unknown_flag", []string{"export", "--bogus"}, 2, "invalid_usage"},
		{"invalid_output", []string{"export", "--output", "xml"}, 2, "invalid_usage"},
		{"empty_tag", []string{"export", "--tag", ""}, 2, "invalid_value"},
		{"comma_tag", []string{"export", "--tag", "a,b"}, 2, "invalid_value"},
		{"ctrl_tag", []string{"export", "--tag", "a\nb"}, 2, "invalid_value"},
		{"blank_group", []string{"export", "--group", "   "}, 2, "invalid_value"},
		{"ctrl_group", []string{"export", "--group", "a\tb"}, 2, "invalid_value"},
		{"missing_explicit_config", []string{"--config", filepath.Join(home, "missing"), "export"}, 1, "read_failed"},
		{"syntax_error", []string{"--config", badSyntax, "export"}, 1, "read_failed"},
		{"dir_as_config", []string{"--config", dirAsFile, "export"}, 1, "read_failed"},
		{"include_cycle", []string{"--config", cycleA, "export"}, 1, "read_failed"},
	}

	for _, lang := range []string{"en", "zh-CN"} {
		t.Setenv("SSHC_LANG", lang)
		for _, tc := range cases {
			// Default mode: error text goes ONLY to stderr, stdout MUST stay empty (safe for `> file.json`).
			out, diag, code := invoke(tc.args...)
			if code != tc.wantExit || out != "" || strings.TrimSpace(diag) == "" {
				t.Fatalf("[%s/%s] default error routing: code=%d want=%d out=%q diag=%q", lang, tc.name, code, tc.wantExit, out, diag)
			}

			// Explicit --json mode: error envelope goes ONLY to stdout, stderr MUST be empty.
			if tc.name == "invalid_output" {
				// Combine --output xml with --json triggers invalid --output in JSON mode.
				jOut, jDiag, jCode := invoke("export", "--json", "--output", "xml")
				var env exportEnvelopePayload
				if jCode != 2 || jDiag != "" || strings.Contains(jOut, "\x1b") || json.Unmarshal([]byte(jOut), &env) != nil ||
					env.Schema != "sshc/v1" || env.Command != "export" || env.OK || env.Data != nil || env.Error == nil || env.Error.Code != "invalid_usage" {
					t.Fatalf("[%s/%s] json error: code=%d out=%q diag=%q", lang, tc.name, jCode, jOut, jDiag)
				}
				continue
			}
			jArgs := append(append([]string{}, tc.args...), "--json")
			jOut, jDiag, jCode := invoke(jArgs...)
			var env exportEnvelopePayload
			if jCode != tc.wantExit || jDiag != "" || strings.Contains(jOut, "\x1b") || json.Unmarshal([]byte(jOut), &env) != nil {
				t.Fatalf("[%s/%s] json error: code=%d want=%d out=%q diag=%q", lang, tc.name, jCode, tc.wantExit, jOut, jDiag)
			}
			if env.Schema != "sshc/v1" || env.Command != "export" || env.OK || env.Data != nil ||
				env.Error == nil || env.Error.Code != tc.wantCode || env.Error.Message == "" || env.Warnings == nil {
				t.Fatalf("[%s/%s] unexpected json error envelope: %+v (raw=%q)", lang, tc.name, env, jOut)
			}
			if tc.name == "syntax_error" && !strings.Contains(env.Error.Message, ":2") {
				t.Fatalf("[%s/%s] syntax error should include line number: %q", lang, tc.name, env.Error.Message)
			}
		}
	}

	// Unix permission denied -> read_failed (1) on non-root.
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		noRead := filepath.Join(t.TempDir(), "unreadable")
		if err := os.WriteFile(noRead, []byte("Host secret\n"), 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(noRead, 0o600) })

		out, diag, code := invoke("--config", noRead, "export")
		if code != 1 || out != "" || strings.TrimSpace(diag) == "" {
			t.Fatalf("unreadable default export: code=%d out=%q diag=%q", code, out, diag)
		}
		jOut, jDiag, jCode := invoke("--config", noRead, "export", "--json")
		if jCode != 1 || jDiag != "" || !strings.Contains(jOut, `"code":"read_failed"`) {
			t.Fatalf("unreadable json export: code=%d out=%q diag=%q", jCode, jOut, jDiag)
		}
	}

	// Invalid SSHC_OUTPUT -> exit 3 (invalid_config).
	t.Setenv("SSHC_OUTPUT", "xml")
	out3, diag3, code3 := invoke("export")
	if code3 != 3 || out3 != "" || strings.TrimSpace(diag3) == "" {
		t.Fatalf("invalid SSHC_OUTPUT default export: code=%d out=%q diag=%q", code3, out3, diag3)
	}
	jOut3, jDiag3, jCode3 := invoke("export", "--json")
	if jCode3 != 3 || jDiag3 != "" || !strings.Contains(jOut3, `"code":"invalid_config"`) {
		t.Fatalf("invalid SSHC_OUTPUT json export: code=%d out=%q diag=%q", jCode3, jOut3, jDiag3)
	}
}

func TestExportCrossPlatformReadOnlyAndNoSSH(t *testing.T) {
	home := isolateCleanEnv(t)
	cleanColorEnv(t)
	t.Setenv("PATH", "")
	t.Setenv("SSHC_LANG", "en")

	sshDir := filepath.Join(home, ".ssh")
	if err := os.Mkdir(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	realTarget := filepath.Join(home, "real_ssh_config")
	origBytes := []byte("\ufeff# sshc: tags=prod group=core\r\nHost box-1\r\n    HostName 10.0.0.1\r\n    Port 2222\r\nMatch exec \"exit 1\"\n    Port 9999\n")
	if err := os.WriteFile(realTarget, origBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(sshDir, "config")
	if err := os.Symlink(realTarget, cfgPath); err != nil {
		// Windows without symlink privilege falls back to regular file.
		if err := os.WriteFile(cfgPath, origBytes, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	before := homeFiles(t, home)

	out, diag, code := invoke("export")
	if code != 0 || strings.TrimSpace(diag) != "Exported 1 host" {
		t.Fatalf("no-ssh export: code=%d diag=%q out=%q", code, diag, out)
	}
	env := decodeExportEnvelope(t, out)
	if len(env.Data.Hosts) != 1 || env.Data.Hosts[0].Alias != "box-1" || !filepath.IsAbs(env.Data.Hosts[0].Source.File) {
		t.Fatalf("unexpected no-ssh export env: %+v", env)
	}

	// Verify zero config/state dirs created and original bytes untouched.
	for _, mustNotExist := range []string{
		filepath.Join(home, ".config", "sshc"),
		filepath.Join(home, ".local", "state", "sshc"),
	} {
		if _, err := os.Stat(mustNotExist); !os.IsNotExist(err) {
			t.Fatalf("export created unexpected dir %q", mustNotExist)
		}
	}
	if !reflect.DeepEqual(before, homeFiles(t, home)) {
		t.Fatal("export modified files or created dirs")
	}

	// On Unix, over-permissive 0666 emits permission warning to stderr without altering stdout JSON.
	if runtime.GOOS != "windows" {
		if err := os.Chmod(realTarget, 0o666); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(realTarget, 0o600) })

		pOut, pDiag, pCode := invoke("export")
		if pCode != 0 || pOut != out || !strings.Contains(pDiag, "chmod 600") || !strings.Contains(pDiag, "Exported 1 host") {
			t.Fatalf("0666 default export: code=%d diag=%q out=%q", pCode, pDiag, pOut)
		}
		pjOut, pjDiag, pjCode := invoke("export", "--json")
		if pjCode != 0 || pjOut != out || !strings.Contains(pjDiag, "chmod 600") || strings.Contains(pjDiag, "Exported") {
			t.Fatalf("0666 json export: code=%d diag=%q out=%q", pjCode, pjDiag, pjOut)
		}
		// Ensure stdout stayed exact JSON even when stderr had warnings.
		if !json.Valid([]byte(fmt.Sprintf("%s", pOut))) {
			t.Fatalf("0666 export stdout invalid JSON: %q", pOut)
		}
	}
}
