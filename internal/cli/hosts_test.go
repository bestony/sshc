package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/bestony/sshc/internal/hosts"
	"github.com/bestony/sshc/internal/schema"
	"github.com/bestony/sshc/internal/ui"
)

type lsEnvelopePayload struct {
	Schema   string              `json:"schema"`
	Command  string              `json:"command"`
	OK       bool                `json:"ok"`
	Data     *schema.ListData    `json:"data"`
	Error    *schema.ErrorDetail `json:"error"`
	Warnings []WarningItem       `json:"warnings"`
}

func decodeLSEnvelope(t *testing.T, args ...string) lsEnvelopePayload {
	t.Helper()
	out, diag, code := invoke(append(args, "--json")...)
	var env lsEnvelopePayload
	if code != 0 || diag != "" || strings.Contains(out, "\x1b") || json.Unmarshal([]byte(out), &env) != nil {
		t.Fatalf("%v: code=%d out=%q diag=%q", args, code, out, diag)
	}
	if env.Schema != "sshc/v1" || env.Command != "ls" || !env.OK || env.Data == nil || env.Error != nil || env.Warnings == nil {
		t.Fatalf("%v: invalid envelope: %+v (raw=%q)", args, env, out)
	}
	return env
}

func assertLSErrorEnvelope(t *testing.T, wantExit int, wantCode string, args ...string) {
	t.Helper()
	out, diag, code := invoke(append(args, "--output", "json")...)
	var env lsEnvelopePayload
	if code != wantExit || diag != "" || strings.Contains(out, "\x1b") || json.Unmarshal([]byte(out), &env) != nil {
		t.Fatalf("%v: code=%d want=%d out=%q diag=%q", args, code, wantExit, out, diag)
	}
	if env.Schema != "sshc/v1" || env.Command != "ls" || env.OK || env.Data != nil || env.Error == nil || env.Error.Code != wantCode || env.Error.Message == "" || env.Warnings == nil {
		t.Fatalf("%v: unexpected error envelope: %+v (raw=%q)", args, env, out)
	}
}

func TestHostListing(t *testing.T) {
	home := isolateCleanEnv(t)
	dir := filepath.Join(home, ".ssh")
	t.Setenv("SSHC_LANG", "en")
	out, diag, code := invoke("ls", "--json")
	if code != 0 || diag != "" || !strings.Contains(out, `"hosts":[]`) || !strings.Contains(out, `"code":"config_missing"`) {
		t.Fatalf("%d %q %q", code, out, diag)
	}
	// Missing default config guidance in EN and ZH text mode, zero dirs created.
	for _, tc := range []struct {
		lang string
		want string
	}{
		{"en", "sshc add"},
		{"zh-CN", "还没有 ~/.ssh/config，用 sshc add 新增第一个主机"},
	} {
		t.Setenv("SSHC_LANG", tc.lang)
		tOut, tDiag, tCode := invoke("ls")
		if tCode != 0 || tDiag != "" || !strings.Contains(tOut, tc.want) {
			t.Fatalf("ls missing config text (%s): code=%d out=%q diag=%q", tc.lang, tCode, tOut, tDiag)
		}
		// show <alias> still fails with host_not_found (1) and appends missing-config guidance.
		sOut, sDiag, sCode := invoke("show", "missing-host")
		if sCode != 1 || sOut != "" || !strings.Contains(sDiag, tc.want) {
			t.Fatalf("show missing config text (%s): code=%d out=%q diag=%q", tc.lang, sCode, sOut, sDiag)
		}
		sjOut, sjDiag, sjCode := invoke("show", "missing-host", "--json")
		if sjCode != 1 || sjDiag != "" || !strings.Contains(sjOut, `"code":"host_not_found"`) || !strings.Contains(sjOut, tc.want) {
			t.Fatalf("show missing config json (%s): code=%d out=%q diag=%q", tc.lang, sjCode, sjOut, sjDiag)
		}
	}
	// Explicit missing --config returns read_failed (1) with standard ls error envelope, not config_missing.
	assertLSErrorEnvelope(t, 1, "read_failed", "--config", filepath.Join(home, "no-such-file"), "ls")
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("read-only missing config checks created .ssh: %v", err)
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	// Existing empty config (0 hosts) must NOT emit config_missing.
	if err := os.WriteFile(filepath.Join(dir, "config"), []byte(""), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSHC_LANG", "en")
	if eOut, eDiag, eCode := invoke("ls", "--json"); eCode != 0 || eDiag != "" || strings.Contains(eOut, "config_missing") || !strings.Contains(eOut, `"warnings":[]`) {
		t.Fatalf("existing empty config json: code=%d out=%q diag=%q", eCode, eOut, eDiag)
	}
	if eOut, eDiag, eCode := invoke("ls"); eCode != 0 || eDiag != "" || strings.Contains(eOut, "sshc add") || !strings.Contains(eOut, "0 hosts") {
		t.Fatalf("existing empty config text: code=%d out=%q diag=%q", eCode, eOut, eDiag)
	}
	for name, data := range map[string]string{
		"config": "Include work\nInclude work\n  # sshc: tags=prod,web group=work desc=\"Web tier\" auth=password x-owner=ops\n# team\nHost web-1 web-2\n  HostName example.org\n  IdentityFile ~/.ssh/id_a\n  IdentityFile ~/.ssh/id_b\n  UseKeychain yes\nHost nas *.home\nHost *\n  User default-user\n  Port 22\nHost !old db-*\n",
		"work":   "Host db-main\n  User admin\n  Port 2222\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	out, diag, code = invoke("ls")
	if code != 0 || diag != "" || !strings.Contains(out, "4 hosts (2 pattern blocks hidden, use --all)") || !strings.Contains(out, "~/.ssh/work") || !strings.Contains(out, "default-user") {
		t.Fatal(code, out, diag)
	}
	// Default ls --json (without --all): hidden_pattern_blocks=2, patterns=[]
	defaultEnv := decodeLSEnvelope(t, "ls")
	if defaultEnv.Data.HiddenPatternBlocks != 2 || defaultEnv.Data.Patterns == nil || len(defaultEnv.Data.Patterns) != 0 || len(defaultEnv.Data.Hosts) != 4 {
		t.Fatalf("ls --json without --all: %+v", defaultEnv.Data)
	}
	for _, args := range [][]string{{"ls", "--all", "--json"}, {"--output", "json", "ls", "--all"}} {
		out, diag, code = invoke(args...)
		var v lsEnvelopePayload
		if err := json.Unmarshal([]byte(out), &v); err != nil || code != 0 || diag != "" || v.Schema != "sshc/v1" || v.Command != "ls" || !v.OK || v.Data == nil || len(v.Data.Hosts) != 4 || len(v.Data.Patterns) != 2 || v.Data.HiddenPatternBlocks != 0 || len(v.Warnings) != 0 {
			t.Fatal(args, code, out, diag)
		}
		for i, a := range []string{"db-main", "web-1", "web-2", "nas"} {
			if v.Data.Hosts[i].Alias != a {
				t.Fatal(v.Data.Hosts)
			}
		}
		db := v.Data.Hosts[0]
		if db.HostName != nil || db.User == nil || *db.User != "admin" || db.Port == nil || *db.Port != 2222 || db.Meta.Group != nil || len(db.Meta.Tags) != 0 || db.Meta.Line != nil ||
			db.Source.File != filepath.Join(dir, "work") || db.Source.Line != 1 || !slices.Equal(db.Source.IncludeChain, []string{filepath.Join(dir, "config")}) || len(db.Options) != 2 {
			t.Fatalf("unexpected db-main host record: %+v", db)
		}
		web1 := v.Data.Hosts[1]
		if web1.HostName == nil || *web1.HostName != "example.org" || web1.User != nil || web1.Port != nil ||
			!slices.Equal(web1.Patterns, []string{"web-1", "web-2"}) ||
			web1.Meta.Group == nil || *web1.Meta.Group != "work" ||
			web1.Meta.Desc == nil || *web1.Meta.Desc != "Web tier" ||
			web1.Meta.Auth == nil || *web1.Meta.Auth != "password" ||
			web1.Meta.Extra["x-owner"] != "ops" || web1.Meta.Line == nil || *web1.Meta.Line != 3 ||
			strings.Join(web1.Meta.Tags, ",") != "prod,web" ||
			len(web1.Options) != 4 || web1.Options[1].Key != "IdentityFile" || web1.Options[2].Key != "IdentityFile" || web1.Options[3].Key != "UseKeychain" || web1.Options[3].Known {
			t.Fatalf("unexpected web-1 host record: %+v", web1)
		}
		web2 := v.Data.Hosts[2]
		if web2.Meta.Group == nil || *web2.Meta.Group != "work" || strings.Join(web2.Meta.Tags, ",") != "prod,web" {
			t.Fatalf("unexpected web-2 host record: %+v", web2)
		}
		nas := v.Data.Hosts[3]
		if nas.HostName != nil || nas.User != nil || nas.Port != nil || len(nas.Meta.Tags) != 0 || len(nas.Options) != 0 || !slices.Equal(nas.Patterns, []string{"nas", "*.home"}) {
			t.Fatalf("unexpected nas host record: %+v", nas)
		}
	}
	show := cliOK(t, "show", "web-2")
	if show["group"] != "work" || show["line"] != float64(5) {
		t.Fatal(show)
	}
	t.Setenv("SSHC_LANG", "zh-CN")
	out, diag, code = invoke("ls")
	if code != 0 || diag != "" || !strings.Contains(out, "台主机") {
		t.Fatal(out, diag)
	}
}

func TestMetadataWarnings(t *testing.T) {
	home := isolateCleanEnv(t)
	dir := filepath.Join(home, ".ssh")
	if e := os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(dir, "config"), []byte("# sshc: tags=old\n# sshc: tags=a,,b\nHost target\n"), 0600); e != nil {
		t.Fatal(e)
	}
	for lang, word := range map[string]string{"en": "Invalid host metadata", "zh-CN": "无效的主机元数据"} {
		t.Setenv("SSHC_LANG", lang)
		for _, args := range [][]string{{"ls", "--json"}, {"show", "target", "--json"}} {
			out, diag, code := invoke(args...)
			var parsed struct {
				Warnings []WarningItem `json:"warnings"`
			}
			if code != 0 || diag != "" || json.Unmarshal([]byte(out), &parsed) != nil || !strings.Contains(out, "\"tags\":[]") || len(parsed.Warnings) != 2 {
				t.Fatalf("json meta warnings (%s %v): code=%d out=%q diag=%q", lang, args, code, out, diag)
			}
			if parsed.Warnings[0].Code != "duplicate_meta" || !strings.Contains(parsed.Warnings[0].Message, "config:1") ||
				parsed.Warnings[1].Code != "invalid_meta" || !strings.Contains(parsed.Warnings[1].Message, "config:2") || !strings.Contains(parsed.Warnings[1].Message, word) {
				t.Fatalf("unexpected json meta warnings: %+v", parsed.Warnings)
			}
		}
		for _, args := range [][]string{{"ls"}, {"show", "target"}} {
			_, diag, code := invoke(args...)
			if code != 0 || !strings.Contains(diag, "config:1") || !strings.Contains(diag, "duplicate_meta") || !strings.Contains(diag, "config:2") || !strings.Contains(diag, "invalid_meta") || !strings.Contains(diag, word) {
				t.Fatalf("text meta warnings (%s %v): code=%d diag=%q", lang, args, code, diag)
			}
		}
	}
}

func TestListAndShowKnockMetadata(t *testing.T) {
	home := isolateCleanEnv(t)
	dir := filepath.Join(home, ".ssh")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	cfg := strings.Join([]string{
		"# sshc: tags=prod knock=tcp:7000,udp:8000 knock-delay=200ms",
		"Host web-cfg",
		"    HostName 10.0.1.11",
		"    Port 2222",
		"# sshc: tags=prod knock=keyring",
		"Host web-kr",
		"    HostName 10.0.1.12",
		"Host plain",
		"    HostName 10.0.1.13",
		"Host *",
		"    ServerAliveInterval 30",
		"Match exec \"exit 1\"",
		"    Port 9999",
		"",
	}, "\n")
	if err := os.WriteFile(filepath.Join(dir, "config"), []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}

	// ls --json exposes knock and knock_delay under meta without accessing keyring.
	t.Setenv("SSHC_LANG", "en")
	listPayload := decodeLSEnvelope(t, "ls")
	if len(listPayload.Data.Hosts) != 3 || listPayload.Data.HiddenPatternBlocks != 1 {
		t.Fatalf("ls JSON parse: %+v", listPayload)
	}
	if listPayload.Data.Hosts[0].Meta.Knock == nil || listPayload.Data.Hosts[0].Meta.Knock.Store != "config" || strings.Join(listPayload.Data.Hosts[0].Meta.Knock.Sequence, ",") != "tcp:7000,udp:8000" || listPayload.Data.Hosts[0].Meta.KnockDelay == nil || *listPayload.Data.Hosts[0].Meta.KnockDelay != "200ms" {
		t.Fatalf("unexpected web-cfg knock in ls: %+v", listPayload.Data.Hosts[0])
	}
	if listPayload.Data.Hosts[1].Meta.Knock == nil || listPayload.Data.Hosts[1].Meta.Knock.Store != "keyring" || listPayload.Data.Hosts[1].Meta.Knock.Sequence != nil || listPayload.Data.Hosts[1].Meta.KnockDelay != nil {
		t.Fatalf("unexpected web-kr knock in ls: %+v", listPayload.Data.Hosts[1])
	}
	if listPayload.Data.Hosts[2].Meta.Knock != nil || listPayload.Data.Hosts[2].Meta.KnockDelay != nil {
		t.Fatalf("expected null knock on plain host: %+v", listPayload.Data.Hosts[2])
	}

	// show text and JSON for both config and keyring (with static fallback due to Match exec).
	for _, lang := range []string{"en", "zh-CN"} {
		t.Setenv("SSHC_LANG", lang)
		txtCfg, diagCfg, codeCfg := invoke("show", "web-cfg")
		if codeCfg != 0 || diagCfg != "" || !strings.Contains(txtCfg, "tcp:7000,udp:8000") || !strings.Contains(txtCfg, "200ms") {
			t.Fatalf("show web-cfg (%s): %d %q %q", lang, codeCfg, txtCfg, diagCfg)
		}
		txtKr, diagKr, codeKr := invoke("show", "web-kr")
		if codeKr != 0 || diagKr != "" || !strings.Contains(txtKr, "keyring") {
			t.Fatalf("show web-kr (%s): %d %q %q", lang, codeKr, txtKr, diagKr)
		}
	}

	showCfg := cliOK(t, "show", "web-cfg")
	if showCfg["effectiveMode"] != "static" || showCfg["knock_delay"] != "200ms" {
		t.Fatalf("unexpected show web-cfg JSON: %+v", showCfg)
	}
	km, ok := showCfg["knock"].(map[string]any)
	if !ok || km["store"] != "config" {
		t.Fatalf("unexpected show web-cfg knock JSON: %+v", showCfg["knock"])
	}

	showKr := cliOK(t, "show", "web-kr")
	krMap, ok := showKr["knock"].(map[string]any)
	if !ok || krMap["store"] != "keyring" || krMap["sequence"] != nil {
		t.Fatalf("unexpected show web-kr knock JSON: %+v", showKr["knock"])
	}
}

func TestListFilteringAndValidation(t *testing.T) {
	home := isolateCleanEnv(t)
	t.Setenv("SSHC_LANG", "en")
	dir := filepath.Join(home, ".ssh")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	cfgBytes := "\ufeffInclude work\r\n# sshc: tags=A,b,prod group=\"Work Team\"\r\nHost web-1\r\n  HostName edge.example.org\r\n  User deploy\r\n# sshc: tags=a,other group=Work\r\nHost web-2\r\n  HostName 10.0.1.12\r\n  User ops\r\nHost nas *.home\r\nHost *\r\n  Port 22\r\nMatch exec \"exit 1\"\r\n  Port 9999\r\n"
	workBytes := "# sshc: tags=a,B,db group=work\r\nHost db-main\r\n  HostName db.internal\r\n  User admin\r\n  Port 2222\r\n"
	for name, data := range map[string]string{"config": cfgBytes, "work": workBytes} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	before := homeFiles(t, home)

	// Acceptance #2: ls --tag A --tag b performs case-insensitive AND intersection.
	res := decodeLSEnvelope(t, "ls", "--tag", "A", "--tag", "b")
	if len(res.Data.Hosts) != 2 || res.Data.Hosts[0].Alias != "db-main" || res.Data.Hosts[1].Alias != "web-1" {
		t.Fatalf("ls --tag A --tag b = %+v", res.Data)
	}

	// Legacy hand-written spaced group is matched case-insensitively without modifying file.
	res = decodeLSEnvelope(t, "ls", "--group", "work team")
	if len(res.Data.Hosts) != 1 || res.Data.Hosts[0].Alias != "web-1" || res.Data.Hosts[0].Meta.Group == nil || *res.Data.Hosts[0].Meta.Group != "Work Team" {
		t.Fatalf("ls --group work team = %+v", res.Data)
	}

	// Keyword matches alias, HostName, User, and tags; combined conditions require all to match.
	res = decodeLSEnvelope(t, "ls", "ADMIN", "--tag", "a", "--group", "WORK")
	if len(res.Data.Hosts) != 1 || res.Data.Hosts[0].Alias != "db-main" {
		t.Fatalf("ls combined = %+v", res.Data)
	}
	res = decodeLSEnvelope(t, "ls", "DEPLOY")
	if len(res.Data.Hosts) != 1 || res.Data.Hosts[0].Alias != "web-1" {
		t.Fatalf("ls keyword user = %+v", res.Data)
	}
	res = decodeLSEnvelope(t, "ls", "EDGE.EXAMPLE")
	if len(res.Data.Hosts) != 1 || res.Data.Hosts[0].Alias != "web-1" {
		t.Fatalf("ls keyword hostname = %+v", res.Data)
	}
	res = decodeLSEnvelope(t, "ls", "PROD")
	if len(res.Data.Hosts) != 1 || res.Data.Hosts[0].Alias != "web-1" {
		t.Fatalf("ls keyword tag = %+v", res.Data)
	}

	// --all combined with filter still lists all pure pattern blocks untouched.
	res = decodeLSEnvelope(t, "ls", "nonexistent", "--all")
	if len(res.Data.Hosts) != 0 || res.Data.HiddenPatternBlocks != 0 || len(res.Data.Patterns) != 1 {
		t.Fatalf("ls --all empty filter = %+v", res.Data)
	}

	// Invalid arguments, unknown flags, and invalid values return standard ls error envelope.
	assertLSErrorEnvelope(t, 2, "invalid_usage", "ls", "one", "two")
	assertLSErrorEnvelope(t, 2, "invalid_usage", "ls", "--bogus")
	assertLSErrorEnvelope(t, 2, "invalid_value", "ls", "--tag", "")
	assertLSErrorEnvelope(t, 2, "invalid_value", "ls", "--tag", "a,b")
	assertLSErrorEnvelope(t, 2, "invalid_value", "ls", "--group", "   ")
	assertLSErrorEnvelope(t, 2, "invalid_value", "ls", "--group", "a\nb")

	// Syntax error in explicit config returns read_failed (1) with standard ls error envelope.
	badCfg := filepath.Join(t.TempDir(), "bad")
	if err := os.WriteFile(badCfg, []byte("Host demo\n  User \"broken\n"), 0600); err != nil {
		t.Fatal(err)
	}
	assertLSErrorEnvelope(t, 1, "read_failed", "--config", badCfg, "ls")
	var _ hosts.HostRecord

	// Read-only zero side effects (BOM, CRLF untouched, no config/state dirs created).
	if !reflect.DeepEqual(before, homeFiles(t, home)) {
		t.Fatal("ls modified files or created dirs")
	}
}

func TestTagsCommand(t *testing.T) {
	home := isolateCleanEnv(t)
	t.Setenv("SSHC_LANG", "en")

	// Missing root config -> empty tags list, exit 0.
	out, diag, code := invoke("tags")
	if code != 0 || diag != "" || !strings.Contains(out, "No tags") {
		t.Fatalf("empty tags text: %d %q %q", code, out, diag)
	}
	emptyJSON := cliOK(t, "tags")
	if !reflect.DeepEqual(emptyJSON["tags"], []any{}) {
		t.Fatalf("empty tags json: %+v", emptyJSON)
	}

	dir := filepath.Join(home, ".ssh")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	cfg := "\ufeffInclude sub\r\n# sshc: tags=Prod,prod,Web\r\nHost web-1 web-2\r\n# sshc: tags=ignored\r\nHost *\r\n# sshc: tags=dup1\r\n# sshc: tags=alpha\r\nHost extra\r\n"
	sub := "# sshc: tags=PROD,beta\r\nHost db-1\r\n"
	for name, body := range map[string]string{"config": cfg, "sub": sub} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	before := homeFiles(t, home)

	// JSON output: warnings go into envelope warnings array with empty stderr.
	out, diag, code = invoke("tags", "--json")
	if code != 0 || diag != "" || strings.Contains(out, "\x1b") {
		t.Fatalf("tags --json: %d %q %q", code, out, diag)
	}
	var payload schema.Envelope[schema.TagsData]
	if err := json.Unmarshal([]byte(out), &payload); err != nil || payload.Schema != "sshc/v1" || payload.Command != "tags" || !payload.OK || payload.Data == nil || len(payload.Data.Tags) != 4 ||
		len(payload.Warnings) == 0 || payload.Warnings[0].Code != "duplicate_meta" {
		t.Fatalf("tags json decode: err=%v payload=%+v", err, payload)
	}
	// Order: prod(3), web(2), alpha(1), beta(1)
	if payload.Data.Tags[0].Tag != "prod" || payload.Data.Tags[0].Hosts != 3 ||
		payload.Data.Tags[1].Tag != "web" || payload.Data.Tags[1].Hosts != 2 ||
		payload.Data.Tags[2].Tag != "alpha" || payload.Data.Tags[2].Hosts != 1 ||
		payload.Data.Tags[3].Tag != "beta" || payload.Data.Tags[3].Hosts != 1 {
		t.Fatalf("unexpected tags order: %+v", payload.Data.Tags)
	}

	// Bilingual headers (EN / ZH) and color control.
	outEn, _, codeEn := invoke("tags", "--lang", "en", "--color=never")
	if codeEn != 0 || !strings.Contains(outEn, "TAG") || !strings.Contains(outEn, "HOSTS") || strings.Contains(outEn, "\x1b") {
		t.Fatalf("tags en: %d %q", codeEn, outEn)
	}
	outZh, _, codeZh := invoke("tags", "--lang", "zh-CN", "--color=always")
	if codeZh != 0 || !strings.Contains(outZh, "标签") || !strings.Contains(outZh, "主机数") || !strings.Contains(outZh, "\x1b") {
		t.Fatalf("tags zh color: %d %q", codeZh, outZh)
	}

	// Extra positional arg -> invalid_usage (2); custom --config works.
	cliError(t, 2, "invalid_usage", "tags", "extra")
	alt := filepath.Join(t.TempDir(), "alt")
	_ = os.WriteFile(alt, []byte("# sshc: tags=Only\nHost h1\n"), 0600)
	altJSON := cliOK(t, "--config", alt, "tags")
	if len(altJSON["tags"].([]any)) != 1 || altJSON["tags"].([]any)[0].(map[string]any)["tag"] != "only" {
		t.Fatalf("tags --config: %+v", altJSON)
	}

	if !reflect.DeepEqual(before, homeFiles(t, home)) {
		t.Fatal("tags modified files")
	}
}

func TestShowMissingSSHWarningAndWindowsHint(t *testing.T) {
	home := isolateCleanEnv(t)
	cleanColorEnv(t)
	dir := filepath.Join(home, ".ssh")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := "Host db-main\n    HostName 10.0.1.20\n    Port 2222\n"
	if err := os.WriteFile(filepath.Join(dir, "config"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", "")

	for _, tc := range []struct {
		lang    string
		goos    string
		wantSub string
	}{
		{"en", "linux", "System ssh not found in PATH"},
		{"zh-CN", "linux", "在 PATH 中找不到系统 ssh"},
		{"en", "windows", "Optional features"},
		{"zh-CN", "windows", "可选功能"},
	} {
		var out, diag bytes.Buffer
		code := runWithConfig([]string{"show", "db-main"}, &out, &diag, runConfig{
			getenv:      mapEnv(map[string]string{"HOME": home, "USERPROFILE": home, "SSHC_LANG": tc.lang, "NO_COLOR": "1"}),
			userHomeDir: func() (string, error) { return home, nil },
			streamOpts:  ui.StreamOptions{GOOS: tc.goos},
		})
		if code != 0 || !strings.Contains(out.String(), "10.0.1.20") || !strings.Contains(out.String(), "2222") || !strings.Contains(diag.String(), tc.wantSub) {
			t.Fatalf("show missing ssh text (%s/%s): code=%d out=%q diag=%q", tc.lang, tc.goos, code, out.String(), diag.String())
		}

		out.Reset()
		diag.Reset()
		code = runWithConfig([]string{"show", "db-main", "--json"}, &out, &diag, runConfig{
			getenv:      mapEnv(map[string]string{"HOME": home, "USERPROFILE": home, "SSHC_LANG": tc.lang}),
			userHomeDir: func() (string, error) { return home, nil },
			streamOpts:  ui.StreamOptions{GOOS: tc.goos},
		})
		if code != 0 || diag.String() != "" {
			t.Fatalf("show missing ssh json (%s/%s): code=%d out=%q diag=%q", tc.lang, tc.goos, code, out.String(), diag.String())
		}
		var payload schema.Envelope[schema.ShowData]
		if err := json.Unmarshal(out.Bytes(), &payload); err != nil {
			t.Fatalf("unmarshal show json: %v (%q)", err, out.String())
		}
		if payload.Schema != "sshc/v1" || payload.Command != "show" || !payload.OK || payload.Data == nil ||
			payload.Data.EffectiveMode != "static" || payload.Data.Reason != "ssh_not_found" || len(payload.Warnings) != 1 ||
			payload.Warnings[0].Code != "ssh_not_found" || !strings.Contains(payload.Warnings[0].Message, tc.wantSub) {
			t.Fatalf("unexpected show missing ssh json (%s/%s): %+v", tc.lang, tc.goos, payload)
		}
	}
}
