package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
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

func TestShowNoEffective(t *testing.T) {
	home := isolateCleanEnv(t)
	cleanColorEnv(t)
	t.Setenv("PATH", "")

	// Compile live `sshc schema show` validator once.
	rawSchema, sDiag, sCode := invoke("schema", "show")
	if sCode != 0 || sDiag != "" {
		t.Fatalf("sshc schema show: code=%d diag=%q", sCode, sDiag)
	}
	showSch := compileDraft202012(t, "https://sshc.test/show-no-effective.json", []byte(rawSchema))

	dir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	mainCfg := strings.Join([]string{
		"Include work.conf",
		"Host web-*",
		"    User deploy",
		"Host !web-1 web-*",
		"    Port 2299",
		"Host db-*",
		"    User postgres",
		"# sshc: tags=sec knock=keyring",
		"Host web-kr",
		"    HostName 10.0.1.12",
		"Host bare",
		"Match originalhost web-*",
		"    ForwardAgent yes",
		"Match originalhost db-*",
		"    ForwardAgent no",
		"Match host 10.0.1.*",
		"    Compression yes",
		"Match originalhost db-* exec \"exit 1\"",
		"    Port 9001",
		"Match exec \"exit 1\"",
		"    Port 9002",
		"Match canonical host *.internal",
		"    User canon",
		"Match localnetwork 10.0.0.0/8",
		"    User lan",
		"Host *",
		"    ServerAliveInterval 30",
		"",
	}, "\n")
	workCfg := strings.Join([]string{
		"# sshc: tags=prod,web group=core knock=tcp:7000,udp:8000 knock-delay=200ms tunnel.db=L:5432:localhost:5432 tunnel.socks=D:1080",
		"Host web-1",
		"    HostName 10.0.1.11",
		"    Port 2222",
		"    IdentityFile ~/.ssh/id_a",
		"    IdentityFile ~/.ssh/id_b",
		"    UseKeychain yes",
		"    usekeychain no",
		"",
	}, "\n")
	if err := os.WriteFile(filepath.Join(dir, "config"), []byte(mainCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "work.conf"), []byte(workCfg), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Bilingual text mode (NO_COLOR & --color=always)
	for _, tc := range []struct {
		lang          string
		headerOpt     string
		headerInFile  string
		forbiddenEff  string
		forbiddenEst  string
		blocksHeading string
		notEvalLabel  string
		emptyNotice   string
	}{
		{"en", "OPTION", "IN FILE", "EFFECTIVE", "Static estimate", "Applied pattern / Match blocks:", "(not evaluated)", "(no options in this Host block)"},
		{"zh-CN", "选项", "文件值", "生效值", "静态估算", "作用的模式块与 Match 块：", "（未求值）", "（本块未写入选项）"},
	} {
		t.Setenv("SSHC_LANG", tc.lang)
		t.Setenv("NO_COLOR", "1")
		out, diag, code := invoke("show", "web-1", "--no-effective")
		if code != 0 || diag != "" || strings.Contains(out, "\x1b") {
			t.Fatalf("show --no-effective text (%s): code=%d out=%q diag=%q", tc.lang, code, out, diag)
		}
		for _, want := range []string{
			"Host web-1",
			"~/.ssh/work.conf:2",
			"prod,web",
			"core",
			"tcp:7000,udp:8000",
			"200ms",
			"db (-L 5432:localhost:5432)",
			"socks (-D 1080)",
			tc.headerOpt,
			tc.headerInFile,
			"HostName", "10.0.1.11",
			"Port", "2222",
			"IdentityFile", "~/.ssh/id_a", "~/.ssh/id_b",
			"UseKeychain", "yes", "no",
			tc.blocksHeading,
			"Host web-*",
			"Match originalhost web-*",
			"Match host 10.0.1.*",
			`Match exec "exit 1"`,
			tc.notEvalLabel,
			"Match canonical host *.internal",
			"Match localnetwork 10.0.0.0/8",
			"Host *",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("show --no-effective (%s) missing %q in:\n%s", tc.lang, want, out)
			}
		}
		for _, forbidden := range []string{
			tc.forbiddenEff,
			tc.forbiddenEst,
			"ServerAliveInterval",
			"Host !web-1 web-*",
			"Host db-*",
			"Match originalhost db-*",
		} {
			if strings.Contains(out, forbidden) {
				t.Errorf("show --no-effective (%s) unexpectedly contains %q in:\n%s", tc.lang, forbidden, out)
			}
		}
		if strings.Index(out, "~/.ssh/id_a") > strings.Index(out, "~/.ssh/id_b") {
			t.Errorf("IdentityFile order not preserved in (%s):\n%s", tc.lang, out)
		}

		// Forced color enabled in text mode, stripping ANSI keeps all info.
		t.Setenv("NO_COLOR", "")
		colorOut, colorDiag, colorCode := invoke("show", "web-1", "--no-effective", "--color=always")
		if colorCode != 0 || colorDiag != "" || !strings.Contains(colorOut, "\x1b") || ui.StripANSI(colorOut) != out {
			t.Fatalf("show --no-effective color (%s): code=%d diag=%q", tc.lang, colorCode, colorDiag)
		}

		// Empty Host block renders localized empty notice and still lists applied blocks.
		t.Setenv("NO_COLOR", "1")
		bareOut, bareDiag, bareCode := invoke("show", "bare", "--no-effective")
		if bareCode != 0 || bareDiag != "" || !strings.Contains(bareOut, tc.emptyNotice) || !strings.Contains(bareOut, "Host *") {
			t.Fatalf("show bare --no-effective (%s): code=%d out=%q diag=%q", tc.lang, bareCode, bareOut, bareDiag)
		}

		// knock=keyring never accesses keyring and prints keyring label.
		krOut, krDiag, krCode := invoke("show", "web-kr", "--no-effective")
		if krCode != 0 || krDiag != "" || !strings.Contains(krOut, "keyring") {
			t.Fatalf("show web-kr --no-effective (%s): code=%d out=%q diag=%q", tc.lang, krCode, krOut, krDiag)
		}
	}

	// 2. JSON mode via --json, --output json, SSHC_OUTPUT=json (colorless, schema-valid)
	t.Setenv("SSHC_LANG", "en")
	t.Setenv("NO_COLOR", "")
	for _, tc := range []struct {
		name string
		env  map[string]string
		args []string
	}{
		{"flag_json", nil, []string{"show", "web-1", "--no-effective", "--json", "--color=always"}},
		{"flag_output_json", nil, []string{"show", "web-1", "--no-effective", "--output", "json", "--color=always"}},
		{"env_sshc_output", map[string]string{"SSHC_OUTPUT": "json"}, []string{"show", "web-1", "--no-effective"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			out, diag, code := invoke(tc.args...)
			if code != 0 || diag != "" || strings.Contains(out, "\x1b") {
				t.Fatalf("%s: code=%d out=%q diag=%q", tc.name, code, out, diag)
			}
			validateAgainstSchema(t, tc.name, showSch, []byte(out))

			var env schema.Envelope[schema.ShowData]
			if err := json.Unmarshal([]byte(out), &env); err != nil {
				t.Fatalf("%s unmarshal: %v", tc.name, err)
			}
			if env.Schema != "sshc/v1" || env.Command != "show" || !env.OK || env.Data == nil ||
				env.Error != nil || env.Warnings == nil || len(env.Warnings) != 0 {
				t.Fatalf("%s invalid envelope: %+v", tc.name, env)
			}
			d := env.Data
			if d.Alias != "web-1" || d.Line != 2 || d.Group != "core" || !slices.Equal(d.Tags, []string{"prod", "web"}) ||
				d.Knock == nil || d.Knock.Store != "config" || !slices.Equal(d.Knock.Sequence, []string{"tcp:7000", "udp:8000"}) ||
				d.KnockDelay == nil || *d.KnockDelay != "200ms" || len(d.Tunnels) != 2 ||
				d.EffectiveMode != "static" || d.Reason != "no_effective" {
				t.Fatalf("%s unexpected ShowData: %+v", tc.name, d)
			}
			if len(d.Options) != 4 {
				t.Fatalf("%s expected 4 file options, got %d: %+v", tc.name, len(d.Options), d.Options)
			}
			wantOpts := map[string][]string{
				"HostName":     {"10.0.1.11"},
				"IdentityFile": {"~/.ssh/id_a", "~/.ssh/id_b"},
				"Port":         {"2222"},
				"UseKeychain":  {"yes", "no"},
			}
			for _, opt := range d.Options {
				wantVals, ok := wantOpts[opt.Key]
				if !ok || !slices.Equal(opt.InFile, wantVals) || opt.Effective == nil || len(opt.Effective) != 0 || opt.Sources == nil || len(opt.Sources) != 0 {
					t.Fatalf("%s unexpected option %+v", tc.name, opt)
				}
			}
		})
	}

	// Empty options block & knock=keyring JSON both validate against `sshc schema show`.
	for _, alias := range []string{"bare", "web-kr"} {
		out, diag, code := invoke("show", alias, "--no-effective", "--json")
		if code != 0 || diag != "" {
			t.Fatalf("show %s --no-effective --json: code=%d out=%q diag=%q", alias, code, out, diag)
		}
		validateAgainstSchema(t, "show "+alias+" --no-effective --json", showSch, []byte(out))
		var env schema.Envelope[schema.ShowData]
		if err := json.Unmarshal([]byte(out), &env); err != nil {
			t.Fatal(err)
		}
		if env.Data.EffectiveMode != "static" || env.Data.Reason != "no_effective" || len(env.Warnings) != 0 {
			t.Fatalf("show %s unexpected envelope: %+v", alias, env)
		}
		if alias == "bare" && (env.Data.Options == nil || len(env.Data.Options) != 0) {
			t.Fatalf("bare expected empty options array, got %+v", env.Data.Options)
		}
		if alias == "web-kr" && (env.Data.Knock == nil || env.Data.Knock.Store != "keyring" || env.Data.Knock.Sequence != nil) {
			t.Fatalf("web-kr unexpected knock: %+v", env.Data.Knock)
		}
	}

	// Custom --config and SSHC_CONFIG work with --no-effective.
	alt := filepath.Join(t.TempDir(), "alt_config")
	if err := os.WriteFile(alt, []byte("Host custom-box\n  HostName 192.0.2.10\nHost *\n  Port 2200\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		env  string
		args []string
	}{
		{"", []string{"--config", alt, "show", "custom-box", "--no-effective", "--json"}},
		{alt, []string{"show", "custom-box", "--no-effective", "--json"}},
	} {
		t.Setenv("SSHC_CONFIG", tc.env)
		out, diag, code := invoke(tc.args...)
		if code != 0 || diag != "" {
			t.Fatalf("custom config (%q %v): code=%d out=%q diag=%q", tc.env, tc.args, code, out, diag)
		}
		validateAgainstSchema(t, "custom config show --no-effective", showSch, []byte(out))
		if !strings.Contains(out, `"reason":"no_effective"`) || !strings.Contains(out, `"192.0.2.10"`) {
			t.Fatalf("custom config unexpected output: %s", out)
		}
	}
}

func TestShowNoEffectiveWithoutSSHAndMatchExec(t *testing.T) {
	home := isolateCleanEnv(t)
	cleanColorEnv(t)

	rawSchema, sDiag, sCode := invoke("schema", "show")
	if sCode != 0 || sDiag != "" {
		t.Fatalf("sshc schema show: code=%d diag=%q", sCode, sDiag)
	}
	showSch := compileDraft202012(t, "https://sshc.test/show-no-effective-no-ssh.json", []byte(rawSchema))

	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(t.TempDir(), "match-exec-ran")
	execCmd := fmt.Sprintf("touch %s", filepath.ToSlash(marker))
	if runtime.GOOS == "windows" {
		execCmd = fmt.Sprintf("cmd /c echo ran > %s", marker)
	}
	target := filepath.Join(sshDir, "target-config")
	raw := []byte("\xef\xbb\xbfHost db-main\r\n  HostName 10.0.2.20\n  Port 2222\r\nMatch exec \"" + execCmd + "\"\r\n  Port 9999\r\nHost *\n  ServerAliveInterval 30\r\n")
	if err := os.WriteFile(target, raw, 0o400); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(target, 0o600) })

	cfgPath := filepath.Join(sshDir, "config")
	linked := false
	if err := os.Symlink(target, cfgPath); err == nil {
		linked = true
	} else if runtime.GOOS == "windows" {
		if err := os.WriteFile(cfgPath, raw, 0o400); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(cfgPath, 0o600) })
	} else {
		t.Fatal(err)
	}

	isolatedTmp := t.TempDir()
	xdgCfg := filepath.Join(home, "xdg-cfg")
	xdgState := filepath.Join(home, "xdg-state")
	t.Setenv("PATH", "")
	t.Setenv("TMPDIR", isolatedTmp)
	t.Setenv("TEMP", isolatedTmp)
	t.Setenv("TMP", isolatedTmp)
	t.Setenv("XDG_CONFIG_HOME", xdgCfg)
	t.Setenv("XDG_STATE_HOME", xdgState)

	for _, goos := range []string{"linux", "darwin", "windows"} {
		for _, lang := range []string{"en", "zh-CN"} {
			var out, diag bytes.Buffer
			code := runWithConfig([]string{"show", "db-main", "--no-effective"}, &out, &diag, runConfig{
				getenv: mapEnv(map[string]string{
					"HOME": home, "USERPROFILE": home, "PATH": "", "SSHC_LANG": lang,
					"NO_COLOR": "1", "XDG_CONFIG_HOME": xdgCfg, "XDG_STATE_HOME": xdgState,
				}),
				userHomeDir: func() (string, error) { return home, nil },
				streamOpts:  ui.StreamOptions{GOOS: goos},
			})
			if code != 0 || diag.String() != "" || !strings.Contains(out.String(), "10.0.2.20") || !strings.Contains(out.String(), "2222") {
				t.Fatalf("text (%s/%s): code=%d out=%q diag=%q", goos, lang, code, out.String(), diag.String())
			}

			out.Reset()
			diag.Reset()
			code = runWithConfig([]string{"show", "db-main", "--no-effective", "--json"}, &out, &diag, runConfig{
				getenv: mapEnv(map[string]string{
					"HOME": home, "USERPROFILE": home, "PATH": "", "SSHC_LANG": lang,
					"XDG_CONFIG_HOME": xdgCfg, "XDG_STATE_HOME": xdgState,
				}),
				userHomeDir: func() (string, error) { return home, nil },
				streamOpts:  ui.StreamOptions{GOOS: goos},
			})
			if code != 0 || diag.String() != "" {
				t.Fatalf("json (%s/%s): code=%d out=%q diag=%q", goos, lang, code, out.String(), diag.String())
			}
			validateAgainstSchema(t, fmt.Sprintf("no-ssh json (%s/%s)", goos, lang), showSch, out.Bytes())
			var env schema.Envelope[schema.ShowData]
			if err := json.Unmarshal(out.Bytes(), &env); err != nil {
				t.Fatalf("unmarshal (%s/%s): %v", goos, lang, err)
			}
			if env.Data.EffectiveMode != "static" || env.Data.Reason != "no_effective" || env.Warnings == nil || len(env.Warnings) != 0 {
				t.Fatalf("unexpected json (%s/%s): %+v", goos, lang, env)
			}
		}
	}

	// Match exec command must never have run.
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("Match exec marker unexpectedly exists: %v", err)
	}
	// No temp snapshot directories created.
	if entries, err := os.ReadDir(isolatedTmp); err != nil || len(entries) != 0 {
		t.Fatalf("unexpected temp snapshot artifacts: entries=%v err=%v", entries, err)
	}
	// Original file bytes (including BOM and CRLF/LF) and symlink preserved.
	got, err := os.ReadFile(target)
	if err != nil || !bytes.Equal(got, raw) {
		t.Fatalf("target config modified: err=%v", err)
	}
	if linked {
		if linkTarget, err := os.Readlink(cfgPath); err != nil || linkTarget != target {
			t.Fatalf("symlink target changed: %q %v", linkTarget, err)
		}
	}
	// No XDG config or state directories created.
	for _, p := range []string{xdgCfg, xdgState} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("unexpected dir created: %s (%v)", p, err)
		}
	}
}

func TestShowNoEffectiveErrorsAndHelp(t *testing.T) {
	home := isolateCleanEnv(t)
	cleanColorEnv(t)
	t.Setenv("PATH", "")

	showSchemaRaw, sDiag, sCode := invoke("schema", "show")
	if sCode != 0 || sDiag != "" {
		t.Fatalf("sshc schema show: code=%d diag=%q", sCode, sDiag)
	}
	showSch := compileDraft202012(t, "https://sshc.test/show-no-effective-errors.json", []byte(showSchemaRaw))

	helpSchemaRaw, hDiag, hCode := invoke("schema", "help")
	if hCode != 0 || hDiag != "" {
		t.Fatalf("sshc schema help: code=%d diag=%q", hCode, hDiag)
	}
	helpSch := compileDraft202012(t, "https://sshc.test/show-help.json", []byte(helpSchemaRaw))

	// 1. Missing default ~/.ssh/config: host_not_found (1) with missing-config guidance, zero dirs created;
	//    mutual exclusion --no-effective + --allow-exec still returns invalid_usage (2) even without config.
	for _, tc := range []struct {
		lang string
		hint string
	}{
		{"en", "sshc add"},
		{"zh-CN", "还没有 ~/.ssh/config，用 sshc add 新增第一个主机"},
	} {
		t.Setenv("SSHC_LANG", tc.lang)
		t.Setenv("NO_COLOR", "1")
		out, diag, code := invoke("show", "missing-host", "--no-effective")
		if code != 1 || out != "" || !strings.Contains(diag, tc.hint) {
			t.Fatalf("missing config text (%s): code=%d out=%q diag=%q", tc.lang, code, out, diag)
		}
		jOut, jDiag, jCode := invoke("show", "missing-host", "--no-effective", "--json")
		if jCode != 1 || jDiag != "" || !strings.Contains(jOut, `"code":"host_not_found"`) || !strings.Contains(jOut, tc.hint) {
			t.Fatalf("missing config json (%s): code=%d out=%q diag=%q", tc.lang, jCode, jOut, jDiag)
		}
		validateAgainstSchema(t, "missing config json "+tc.lang, showSch, []byte(jOut))

		// Mutual exclusion without config
		mOut, mDiag, mCode := invoke("show", "missing-host", "--no-effective", "--allow-exec", "--json")
		if mCode != 2 || mDiag != "" || !strings.Contains(mOut, `"code":"invalid_usage"`) {
			t.Fatalf("mutex missing config (%s): code=%d out=%q diag=%q", tc.lang, mCode, mOut, mDiag)
		}
		validateAgainstSchema(t, "mutex missing config "+tc.lang, showSch, []byte(mOut))
	}
	if _, err := os.Stat(filepath.Join(home, ".ssh")); !os.IsNotExist(err) {
		t.Fatalf("read-only show --no-effective created .ssh: %v", err)
	}

	// 2. Populate config with normal host, pattern-only host, and duplicate/ambiguous host.
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := strings.Join([]string{
		"Host web-1",
		"  HostName 10.0.0.1",
		"Host prod-*",
		"  User ops",
		"Host dup-host",
		"  HostName 10.0.0.2",
		"Host dup-host",
		"  HostName 10.0.0.3",
		"",
	}, "\n")
	if err := os.WriteFile(filepath.Join(sshDir, "config"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	// Mutual exclusion in both orders, EN & ZH, text & JSON variants (including SSHC_OUTPUT=json and --color=always).
	for _, baseArgs := range [][]string{
		{"show", "web-1", "--no-effective", "--allow-exec"},
		{"show", "web-1", "--allow-exec", "--no-effective"},
	} {
		enMsg, zhMsg := "", ""
		for _, lang := range []string{"en", "zh-CN"} {
			t.Setenv("SSHC_LANG", lang)
			t.Setenv("NO_COLOR", "1")
			out, diag, code := invoke(baseArgs...)
			if code != 2 || out != "" || diag == "" || !strings.Contains(diag, "--no-effective") || !strings.Contains(diag, "--allow-exec") {
				t.Fatalf("mutex text (%s %v): code=%d out=%q diag=%q", lang, baseArgs, code, out, diag)
			}

			for _, jv := range []struct {
				env  string
				args []string
			}{
				{"", append(append([]string{}, baseArgs...), "--json", "--color=always")},
				{"", append(append([]string{}, baseArgs...), "--output", "json", "--color=always")},
				{"json", baseArgs},
			} {
				t.Setenv("SSHC_OUTPUT", jv.env)
				jOut, jDiag, jCode := invoke(jv.args...)
				if jCode != 2 || jDiag != "" || strings.Contains(jOut, "\x1b") {
					t.Fatalf("mutex json (%s %v env=%q): code=%d out=%q diag=%q", lang, jv.args, jv.env, jCode, jOut, jDiag)
				}
				validateAgainstSchema(t, "mutex json "+lang, showSch, []byte(jOut))
				var env schema.Envelope[struct{}]
				if err := json.Unmarshal([]byte(jOut), &env); err != nil {
					t.Fatal(err)
				}
				if env.Command != "show" || env.OK || env.Data != nil || env.Error == nil || env.Error.Code != "invalid_usage" {
					t.Fatalf("mutex unexpected envelope: %+v", env)
				}
				if lang == "en" {
					enMsg = env.Error.Message
				} else {
					zhMsg = env.Error.Message
				}
			}
			t.Setenv("SSHC_OUTPUT", "")
		}
		if enMsg == "" || zhMsg == "" || enMsg == zhMsg {
			t.Fatalf("mutex message not localized: en=%q zh=%q", enMsg, zhMsg)
		}
	}

	// Usage, lookup, ambiguity, and read errors with --no-effective.
	t.Setenv("SSHC_LANG", "en")
	for _, tc := range []struct {
		wantExit int
		wantCode string
		wantSub  string
		args     []string
	}{
		{2, "invalid_usage", "", []string{"show", "--no-effective"}},
		{2, "invalid_usage", "", []string{"show", "web-1", "extra", "--no-effective"}},
		{2, "invalid_usage", "", []string{"show", "web-1", "--no-effective", "--bogus"}},
		{2, "invalid_usage", "", []string{"show", "-bad", "--no-effective"}},
		{2, "invalid_usage", "", []string{"show", "--no-effective", "--", "-bad"}},
		{1, "host_not_found", "", []string{"show", "nope", "--no-effective"}},
		{1, "host_not_found", "", []string{"show", "prod-1", "--no-effective"}},
		{1, "ambiguous_host", ":5", []string{"show", "dup-host", "--no-effective"}},
		{1, "read_failed", "", []string{"--config", filepath.Join(home, "no-such-file"), "show", "web-1", "--no-effective"}},
	} {
		// Text mode
		tOut, tDiag, tCode := invoke(tc.args...)
		if tCode != tc.wantExit || tOut != "" || tDiag == "" || (tc.wantSub != "" && !strings.Contains(tDiag, tc.wantSub)) {
			t.Fatalf("error text %v: code=%d want=%d out=%q diag=%q", tc.args, tCode, tc.wantExit, tOut, tDiag)
		}
		// JSON mode (place --json before args so `--` separators stay intact)
		jArgs := append([]string{"--json"}, tc.args...)
		jOut, jDiag, jCode := invoke(jArgs...)
		if jCode != tc.wantExit || jDiag != "" || strings.Contains(jOut, "\x1b") {
			t.Fatalf("error json %v: code=%d want=%d out=%q diag=%q", jArgs, jCode, tc.wantExit, jOut, jDiag)
		}
		validateAgainstSchema(t, "error json "+strings.Join(tc.args, " "), showSch, []byte(jOut))
		var env schema.Envelope[struct{}]
		if err := json.Unmarshal([]byte(jOut), &env); err != nil {
			t.Fatal(err)
		}
		if env.Command != "show" || env.OK || env.Data != nil || env.Error == nil || env.Error.Code != tc.wantCode {
			t.Fatalf("error json %v unexpected envelope: %+v", jArgs, env)
		}
		if tc.wantSub != "" && !strings.Contains(env.Error.Message, tc.wantSub) {
			t.Fatalf("error json %v message %q missing %q", jArgs, env.Error.Message, tc.wantSub)
		}
	}

	// 3. Bilingual help (text & JSON) includes --no-effective.
	for _, tc := range []struct {
		lang string
		want string
	}{
		{"en", "Show only options written in config files without running ssh"},
		{"zh-CN", "仅查看配置文件中写入的选项，不调用 ssh"},
	} {
		t.Setenv("SSHC_LANG", tc.lang)
		t.Setenv("NO_COLOR", "1")
		h1, d1, c1 := invoke("show", "--help")
		h2, d2, c2 := invoke("help", "show")
		if c1 != 0 || d1 != "" || c2 != 0 || d2 != "" || h1 != h2 || !strings.Contains(h1, "--no-effective") || !strings.Contains(h1, tc.want) {
			t.Fatalf("show help (%s): codes=(%d,%d) diags=(%q,%q) h1=%q", tc.lang, c1, c2, d1, d2, h1)
		}
		hjOut, hjDiag, hjCode := invoke("help", "show", "--json")
		if hjCode != 0 || hjDiag != "" {
			t.Fatalf("help show --json (%s): code=%d diag=%q out=%q", tc.lang, hjCode, hjDiag, hjOut)
		}
		validateAgainstSchema(t, "help show --json "+tc.lang, helpSch, []byte(hjOut))
		var helpEnv schema.Envelope[schema.CommandHelpData]
		if err := json.Unmarshal([]byte(hjOut), &helpEnv); err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(helpEnv.Data.Flags, "--no-effective") {
			t.Fatalf("help show --json missing --no-effective flag: %+v", helpEnv.Data.Flags)
		}
	}

	// 4. Completion works without ssh in PATH.
	compFlagsOut, _, compFlagsCode := invoke("__complete", "show", "--")
	if compFlagsCode != 0 {
		t.Fatalf("__complete show --: code=%d out=%q", compFlagsCode, compFlagsOut)
	}
	flagItems, _ := parseCompletionOutput(t, compFlagsOut)
	if !slices.Contains(completionNames(flagItems), "--no-effective") {
		t.Fatalf("__complete show -- missing --no-effective: %v", flagItems)
	}
	compAliasOut, _, compAliasCode := invoke("__complete", "show", "--no-effective", "")
	if compAliasCode != 0 {
		t.Fatalf("__complete show --no-effective: code=%d out=%q", compAliasCode, compAliasOut)
	}
	aliasItems, aliasDir := parseCompletionOutput(t, compAliasOut)
	if aliasDir != 4 || !slices.Contains(completionNames(aliasItems), "web-1") {
		t.Fatalf("__complete show --no-effective unexpected: items=%v dir=%d", aliasItems, aliasDir)
	}
}

func TestShowAllowExecSettingAndNoEffectiveIsolation(t *testing.T) {
	home := t.TempDir()
	xdgCfg := filepath.Join(home, "xdg-cfg")
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(xdgCfg, "sshc"), 0700); err != nil {
		t.Fatal(err)
	}
	cfgContent := "Host web-1\n    HostName 10.0.0.1\n\nMatch host web-1 exec \"true\"\n    User from-exec\n"
	if err := os.WriteFile(filepath.Join(sshDir, "config"), []byte(cfgContent), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_CONFIG_HOME", xdgCfg)
	t.Setenv("NO_COLOR", "1")

	invoke := func(args ...string) (string, string, int) {
		var out, diag bytes.Buffer
		code := Run(args, &out, &diag)
		return out.String(), diag.String(), code
	}

	// 1. Default (allow_exec=false): show blocks Match exec and falls back to static/match_exec.
	jOut, jDiag, jCode := invoke("show", "web-1", "--json")
	if jCode != 0 || jDiag != "" {
		t.Fatalf("show default: code=%d diag=%q out=%q", jCode, jDiag, jOut)
	}
	var env1 schema.Envelope[schema.ShowData]
	if err := json.Unmarshal([]byte(jOut), &env1); err != nil {
		t.Fatal(err)
	}
	if env1.Data.EffectiveMode != "static" || env1.Data.Reason != "match_exec" {
		t.Fatalf("default allow_exec=false: mode=%q reason=%q, want static/match_exec", env1.Data.EffectiveMode, env1.Data.Reason)
	}

	// 2. config.toml sets allow_exec = true -> show allows OpenSSH Match exec evaluation (no longer blocked by match_exec).
	if err := os.WriteFile(filepath.Join(xdgCfg, "sshc", "config.toml"), []byte("allow_exec = true\n"), 0600); err != nil {
		t.Fatal(err)
	}
	jOut2, jDiag2, jCode2 := invoke("show", "web-1", "--json")
	if jCode2 != 0 || jDiag2 != "" {
		t.Fatalf("show with allow_exec=true: code=%d diag=%q out=%q", jCode2, jDiag2, jOut2)
	}
	var env2 schema.Envelope[schema.ShowData]
	if err := json.Unmarshal([]byte(jOut2), &env2); err != nil {
		t.Fatal(err)
	}
	if env2.Data.Reason == "match_exec" {
		t.Fatalf("allow_exec=true should not be blocked by match_exec: %+v", env2.Data)
	}
	if _, err := exec.LookPath("ssh"); err == nil && env2.Data.EffectiveMode != "openssh" {
		t.Fatalf("expected openssh mode with allow_exec=true when ssh is installed, got %+v", env2.Data)
	}

	// 3. Even when config.toml has allow_exec = true, --no-effective MUST still skip ssh -G without error or warning!
	for _, lang := range []string{"en", "zh-CN"} {
		t.Setenv("SSHC_LANG", lang)
		outNE, diagNE, codeNE := invoke("show", "web-1", "--no-effective", "--json")
		if codeNE != 0 || diagNE != "" {
			t.Fatalf("show --no-effective (%s) with allow_exec=true: code=%d diag=%q out=%q", lang, codeNE, diagNE, outNE)
		}
		var envNE schema.Envelope[schema.ShowData]
		if err := json.Unmarshal([]byte(outNE), &envNE); err != nil {
			t.Fatal(err)
		}
		if envNE.Data.EffectiveMode != "static" || envNE.Data.Reason != "no_effective" {
			t.Fatalf("show --no-effective (%s): mode=%q reason=%q", lang, envNE.Data.EffectiveMode, envNE.Data.Reason)
		}

		// Explicit CLI --allow-exec with --no-effective is still rejected with invalid_usage (exit 2).
		outBad, _, codeBad := invoke("show", "web-1", "--no-effective", "--allow-exec", "--json")
		if codeBad != 2 {
			t.Fatalf("show --no-effective --allow-exec (%s): code=%d, want 2 (out=%q)", lang, codeBad, outBad)
		}
		var envBad schema.Envelope[struct{}]
		if err := json.Unmarshal([]byte(outBad), &envBad); err != nil {
			t.Fatal(err)
		}
		if envBad.OK || envBad.Error == nil || envBad.Error.Code != "invalid_usage" {
			t.Fatalf("expected invalid_usage envelope, got %+v", envBad)
		}
	}
}

func TestShowConfiguredSSHAndMissingSettingAttribution(t *testing.T) {
	home := isolateCleanEnv(t)
	cleanColorEnv(t)
	cfgDir := filepath.Join(home, "xdg-cfg")
	t.Setenv("XDG_CONFIG_HOME", cfgDir)
	sshcDir := filepath.Join(cfgDir, "sshc")
	if err := os.MkdirAll(sshcDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sshDir, "config"), []byte("Host db-main\n    HostName 10.0.1.20\n    Port 2222\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Build a tiny fake ssh binary that outputs custom -G lines.
	srcDir := t.TempDir()
	srcFile := filepath.Join(srcDir, "main.go")
	if err := os.WriteFile(srcFile, []byte("package main\nimport \"fmt\"\nfunc main() {\n\tfmt.Println(\"hostname 10.9.9.9\")\n\tfmt.Println(\"port 2299\")\n\tfmt.Println(\"user fakeuser\")\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	suffix := ""
	if runtime.GOOS == "windows" {
		suffix = ".exe"
	}
	fakeSSH := filepath.Join(srcDir, "fake-ssh-show"+suffix)
	if b, err := exec.Command("go", "build", "-o", fakeSSH, srcFile).CombinedOutput(); err != nil {
		t.Fatalf("build fake ssh: %v %s", err, b)
	}

	t.Setenv("PATH", "")
	configToml := filepath.Join(sshcDir, "config.toml")
	if err := os.WriteFile(configToml, []byte("ssh = "+jsonStringLiteral(fakeSSH)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Custom ssh in config.toml is called by show even with empty PATH.
	out, diag, code := invoke("--lang", "en", "show", "db-main", "--json")
	if code != 0 || diag != "" {
		t.Fatalf("show custom ssh: code=%d out=%q diag=%q", code, out, diag)
	}
	var payload schema.Envelope[schema.ShowData]
	if err := json.Unmarshal([]byte(out), &payload); err != nil || !payload.OK || payload.Data == nil || payload.Data.EffectiveMode != "openssh" || len(payload.Warnings) != 0 {
		t.Fatalf("unexpected show custom ssh json: %+v err=%v", payload, err)
	}

	// 2. Missing custom ssh degrades gracefully (exit 0, effectiveMode=static, reason=ssh_not_found)
	//    and names config.toml's ssh setting in EN and ZH, both text and JSON.
	missingSSH := filepath.Join(home, "missing-show-ssh")
	if err := os.WriteFile(configToml, []byte("ssh = "+jsonStringLiteral(missingSSH)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "zh-CN"} {
		out, diag, code = invoke("--lang", lang, "show", "db-main")
		if code != 0 || !strings.Contains(out, "10.0.1.20") || !strings.Contains(diag, missingSSH) || !strings.Contains(diag, "ssh") || !strings.Contains(diag, "config.toml") || !strings.Contains(out, missingSSH) {
			t.Fatalf("show missing custom ssh text (%s): code=%d out=%q diag=%q", lang, code, out, diag)
		}
		out, diag, code = invoke("--lang", lang, "show", "db-main", "--json")
		if code != 0 || diag != "" {
			t.Fatalf("show missing custom ssh json (%s): code=%d out=%q diag=%q", lang, code, out, diag)
		}
		var env schema.Envelope[schema.ShowData]
		if err := json.Unmarshal([]byte(out), &env); err != nil || !env.OK || env.Data == nil ||
			env.Data.EffectiveMode != "static" || env.Data.Reason != "ssh_not_found" ||
			len(env.Warnings) != 1 || env.Warnings[0].Code != "ssh_not_found" ||
			!strings.Contains(env.Warnings[0].Message, missingSSH) || !strings.Contains(env.Warnings[0].Message, "config.toml") {
			t.Fatalf("unexpected show missing custom ssh json (%s): %+v (err=%v)", lang, env, err)
		}
	}
}

func TestShowJumpChainTextJSONBilingualAndReadOnly(t *testing.T) {
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	confDir := filepath.Join(sshDir, "conf.d")
	if err := os.MkdirAll(confDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(sshDir, "config")
	// Use UTF-8 BOM + CRLF in included file to verify cross-platform read-only invariance.
	rootCfg := strings.Join([]string{
		"Include conf.d/*.conf",
		"Host web-1",
		"  HostName 10.10.0.5",
		"  ProxyJump bastion",
		"Host app-1",
		"  HostName 10.20.0.8",
		"  ProxyJump gw,mid",
		"Host mid",
		"  ProxyJump ignored",
		"Host direct-addr",
		"  ProxyJump ops@edge.example.com:2222",
		"Host missing-jump",
		"  ProxyJump missing-hop",
		"Host loop-a",
		"  ProxyJump loop-b",
		"Host loop-b",
		"  ProxyJump loop-a",
		"Host plain",
		"  HostName 10.0.0.1",
		"  ProxyJump none",
		"",
	}, "\r\n")
	incCfg := "\xef\xbb\xbf" + strings.Join([]string{
		"Host bastion",
		"  ProxyJump edge",
		"Host edge",
		"  HostName 203.0.113.10",
		"Host gw",
		"  ProxyJump outer",
		"Host outer",
		"  HostName 203.0.113.20",
		"",
	}, "\r\n")
	incPath := filepath.Join(confDir, "jumps.conf")
	if err := os.WriteFile(cfgPath, []byte(rootCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(incPath, []byte(incCfg), 0o600); err != nil {
		t.Fatal(err)
	}

	xdgCfg := filepath.Join(home, "xdg-cfg")
	xdgState := filepath.Join(home, "xdg-state")
	invoke := func(args ...string) (string, string, int) {
		var out, diag bytes.Buffer
		env := map[string]string{
			"HOME":            home,
			"USERPROFILE":     home,
			"XDG_CONFIG_HOME": xdgCfg,
			"XDG_STATE_HOME":  xdgState,
			"NO_COLOR":        "1",
		}
		code := runWithConfig(args, &out, &diag, runConfig{
			getenv:      mapEnv(env),
			userHomeDir: func() (string, error) { return home, nil },
			lookPath:    func(string) (string, error) { return "", exec.ErrNotFound },
		})
		return out.String(), diag.String(), code
	}

	// 1. Nested chain in EN and ZH, both default and --no-effective.
	for _, extra := range [][]string{{}, {"--no-effective"}} {
		enArgs := append([]string{"--lang", "en", "show", "web-1"}, extra...)
		out, _, code := invoke(enArgs...)
		if code != 0 || !strings.Contains(out, "jump chain: web-1 → bastion → edge") {
			t.Fatalf("EN show web-1 (%v): code=%d out=%q", extra, code, out)
		}
		zhArgs := append([]string{"--lang", "zh-CN", "show", "web-1"}, extra...)
		out, _, code = invoke(zhArgs...)
		if code != 0 || !strings.Contains(out, "跳板链：web-1 → bastion → edge") {
			t.Fatalf("ZH show web-1 (%v): code=%d out=%q", extra, code, out)
		}
	}

	// 2. JSON jump_chain for nested, comma, direct address, missing, cyclic, and no-jump hosts.
	jsonCases := []struct {
		alias string
		want  []string
	}{
		{"web-1", []string{"web-1", "bastion", "edge"}},
		{"app-1", []string{"app-1", "mid", "gw", "outer"}},
		{"direct-addr", []string{"direct-addr", "ops@edge.example.com:2222"}},
		{"missing-jump", []string{"missing-jump", "missing-hop"}},
		{"loop-a", []string{"loop-a", "loop-b", "loop-a"}},
		{"plain", []string{}},
	}
	for _, tc := range jsonCases {
		out, diag, code := invoke("--lang", "en", "show", tc.alias, "--no-effective", "--json")
		if code != 0 || diag != "" || strings.Contains(out, "\x1b") {
			t.Fatalf("show %s --no-effective --json: code=%d diag=%q out=%q", tc.alias, code, diag, out)
		}
		var env schema.Envelope[schema.ShowData]
		if err := json.Unmarshal([]byte(out), &env); err != nil || !env.OK || env.Data == nil {
			t.Fatalf("show %s invalid json: err=%v out=%q", tc.alias, err, out)
		}
		if env.Data.JumpChain == nil || !slices.Equal(env.Data.JumpChain, tc.want) {
			t.Fatalf("show %s jump_chain = %#v, want %#v", tc.alias, env.Data.JumpChain, tc.want)
		}
	}

	// 3. Cycle text annotation in EN and ZH; no-jump omits line; exit code remains 0.
	outEN, _, codeEN := invoke("--lang", "en", "show", "loop-a", "--no-effective")
	if codeEN != 0 || !strings.Contains(outEN, "jump chain: loop-a → loop-b → loop-a (cycle)") {
		t.Fatalf("EN cycle text: code=%d out=%q", codeEN, outEN)
	}
	outZH, _, codeZH := invoke("--lang", "zh-CN", "show", "loop-a", "--no-effective")
	if codeZH != 0 || !strings.Contains(outZH, "跳板链：loop-a → loop-b → loop-a（成环）") {
		t.Fatalf("ZH cycle text: code=%d out=%q", codeZH, outZH)
	}
	outPlain, _, codePlain := invoke("--lang", "en", "show", "plain", "--no-effective")
	if codePlain != 0 || strings.Contains(outPlain, "jump chain:") {
		t.Fatalf("plain host should omit jump chain line: code=%d out=%q", codePlain, outPlain)
	}

	// 4. Read-only invariance: original bytes (BOM + CRLF) untouched and no XDG dirs created.
	gotRoot, err := os.ReadFile(cfgPath)
	if err != nil || string(gotRoot) != rootCfg {
		t.Fatalf("root config modified: err=%v", err)
	}
	gotInc, err := os.ReadFile(incPath)
	if err != nil || string(gotInc) != incCfg {
		t.Fatalf("included config modified: err=%v", err)
	}
	for _, p := range []string{xdgCfg, xdgState} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("read-only show created %s", p)
		}
	}
}
