package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestHostListing(t *testing.T) {
	home := isolateCleanEnv(t)
	dir := filepath.Join(home, ".ssh")
	t.Setenv("SSHC_LANG", "en")
	out, diag, code := invoke("ls", "--json")
	if code != 0 || diag != "" || !strings.Contains(out, `"hosts":[]`) {
		t.Fatalf("%d %q %q", code, out, diag)
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]string{
		"config": "Include work\nInclude work\n  # sshc: tags=prod,web group=work\n# team\nHost web-1 web-2\n  HostName example.org\nHost nas *.home\nHost *\n  Port 22\nHost !old db-*\n",
		"work":   "Host db-main\n  User admin\n  Port 2222\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	out, diag, code = invoke("ls")
	if code != 0 || diag != "" || !strings.Contains(out, "4 hosts (2 pattern blocks hidden, use --all)") || !strings.Contains(out, "~/.ssh/work") {
		t.Fatal(code, out, diag)
	}
	for _, args := range [][]string{{"ls", "--all", "--json"}, {"--output", "json", "ls", "--all"}} {
		out, diag, code = invoke(args...)
		var v struct {
			Schema string
			Hosts  []struct {
				Alias, Hostname, User, Group, File string
				Port                               int
				Tags                               []string
			}
			HiddenPatternBlocks int
			Patterns            [][]string
		}
		if err := json.Unmarshal([]byte(out), &v); err != nil || code != 0 || diag != "" || v.Schema != "sshc/v1" || len(v.Hosts) != 4 || len(v.Patterns) != 2 || v.HiddenPatternBlocks != 0 {
			t.Fatal(args, code, out, diag)
		}
		for i, a := range []string{"db-main", "web-1", "web-2", "nas"} {
			if v.Hosts[i].Alias != a {
				t.Fatal(v.Hosts)
			}
		}
		if v.Hosts[1].Hostname != "example.org" || v.Hosts[1].Group != "work" || v.Hosts[2].Group != "work" || v.Hosts[0].Group != "" || strings.Join(v.Hosts[1].Tags, ",") != "prod,web" || strings.Join(v.Hosts[2].Tags, ",") != "prod,web" || len(v.Hosts[3].Tags) != 0 || v.Hosts[0].Port != 2222 || v.Hosts[0].User != "admin" || v.Hosts[3].Port != 22 {
			t.Fatal(v.Hosts)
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
			if code != 0 || !json.Valid([]byte(out)) || !strings.Contains(out, "\"tags\":[]") || !strings.Contains(diag, "config:1") || !strings.Contains(diag, "duplicate_meta") || !strings.Contains(diag, "config:2") || !strings.Contains(diag, "invalid_meta") || !strings.Contains(diag, word) {
				t.Fatal(code, out, diag)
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

	// ls --json exposes knock and knock_delay without accessing keyring.
	t.Setenv("SSHC_LANG", "en")
	out, diag, code := invoke("ls", "--json")
	if code != 0 || diag != "" {
		t.Fatalf("ls --json: %d %q %q", code, out, diag)
	}
	var listPayload struct {
		Schema string `json:"schema"`
		Hosts  []struct {
			Alias string `json:"alias"`
			Knock *struct {
				Store    string   `json:"store"`
				Sequence []string `json:"sequence"`
			} `json:"knock"`
			KnockDelay *string `json:"knock_delay"`
		} `json:"hosts"`
		HiddenPatternBlocks int `json:"hiddenPatternBlocks"`
	}
	if err := json.Unmarshal([]byte(out), &listPayload); err != nil || len(listPayload.Hosts) != 3 || listPayload.HiddenPatternBlocks != 1 {
		t.Fatalf("ls JSON parse: err=%v out=%s", err, out)
	}
	if listPayload.Hosts[0].Knock == nil || listPayload.Hosts[0].Knock.Store != "config" || strings.Join(listPayload.Hosts[0].Knock.Sequence, ",") != "tcp:7000,udp:8000" || listPayload.Hosts[0].KnockDelay == nil || *listPayload.Hosts[0].KnockDelay != "200ms" {
		t.Fatalf("unexpected web-cfg knock in ls: %+v", listPayload.Hosts[0])
	}
	if listPayload.Hosts[1].Knock == nil || listPayload.Hosts[1].Knock.Store != "keyring" || listPayload.Hosts[1].Knock.Sequence != nil || listPayload.Hosts[1].KnockDelay != nil {
		t.Fatalf("unexpected web-kr knock in ls: %+v", listPayload.Hosts[1])
	}
	if listPayload.Hosts[2].Knock != nil || listPayload.Hosts[2].KnockDelay != nil {
		t.Fatalf("expected null knock on plain host: %+v", listPayload.Hosts[2])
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
	res := cliOK(t, "ls", "--tag", "A", "--tag", "b")
	hostsArr := res["hosts"].([]any)
	if len(hostsArr) != 2 || hostsArr[0].(map[string]any)["alias"] != "db-main" || hostsArr[1].(map[string]any)["alias"] != "web-1" {
		t.Fatalf("ls --tag A --tag b = %+v", res)
	}

	// Legacy hand-written spaced group is matched case-insensitively without modifying file.
	res = cliOK(t, "ls", "--group", "work team")
	hostsArr = res["hosts"].([]any)
	if len(hostsArr) != 1 || hostsArr[0].(map[string]any)["alias"] != "web-1" || hostsArr[0].(map[string]any)["group"] != "Work Team" {
		t.Fatalf("ls --group work team = %+v", res)
	}

	// Keyword matches alias, HostName, User, and tags; combined conditions require all to match.
	res = cliOK(t, "ls", "ADMIN", "--tag", "a", "--group", "WORK")
	hostsArr = res["hosts"].([]any)
	if len(hostsArr) != 1 || hostsArr[0].(map[string]any)["alias"] != "db-main" {
		t.Fatalf("ls combined = %+v", res)
	}
	res = cliOK(t, "ls", "DEPLOY")
	if len(res["hosts"].([]any)) != 1 || res["hosts"].([]any)[0].(map[string]any)["alias"] != "web-1" {
		t.Fatalf("ls keyword user = %+v", res)
	}
	res = cliOK(t, "ls", "EDGE.EXAMPLE")
	if len(res["hosts"].([]any)) != 1 || res["hosts"].([]any)[0].(map[string]any)["alias"] != "web-1" {
		t.Fatalf("ls keyword hostname = %+v", res)
	}
	res = cliOK(t, "ls", "PROD")
	if len(res["hosts"].([]any)) != 1 || res["hosts"].([]any)[0].(map[string]any)["alias"] != "web-1" {
		t.Fatalf("ls keyword tag = %+v", res)
	}

	// --all combined with filter still lists all pure pattern blocks untouched.
	res = cliOK(t, "ls", "nonexistent", "--all")
	if len(res["hosts"].([]any)) != 0 || res["hiddenPatternBlocks"] != float64(0) || len(res["patterns"].([]any)) != 1 {
		t.Fatalf("ls --all empty filter = %+v", res)
	}

	// Invalid arguments & values.
	cliError(t, 2, "invalid_usage", "ls", "one", "two")
	cliError(t, 2, "invalid_value", "ls", "--tag", "")
	cliError(t, 2, "invalid_value", "ls", "--tag", "a,b")
	cliError(t, 2, "invalid_value", "ls", "--group", "   ")
	cliError(t, 2, "invalid_value", "ls", "--group", "a\nb")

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

	// JSON output: warnings go to stderr without breaking JSON on stdout.
	out, diag, code = invoke("tags", "--json")
	if code != 0 || !strings.Contains(diag, "duplicate_meta") || strings.Contains(out, "\x1b") {
		t.Fatalf("tags --json: %d %q %q", code, out, diag)
	}
	var payload struct {
		Schema string `json:"schema"`
		Tags   []struct {
			Tag   string `json:"tag"`
			Hosts int    `json:"hosts"`
		} `json:"tags"`
	}
	if err := json.Unmarshal([]byte(out), &payload); err != nil || payload.Schema != "sshc/v1" || len(payload.Tags) != 4 {
		t.Fatalf("tags json decode: err=%v payload=%+v", err, payload)
	}
	// Order: prod(3), web(2), alpha(1), beta(1)
	if payload.Tags[0].Tag != "prod" || payload.Tags[0].Hosts != 3 ||
		payload.Tags[1].Tag != "web" || payload.Tags[1].Hosts != 2 ||
		payload.Tags[2].Tag != "alpha" || payload.Tags[2].Hosts != 1 ||
		payload.Tags[3].Tag != "beta" || payload.Tags[3].Hosts != 1 {
		t.Fatalf("unexpected tags order: %+v", payload.Tags)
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
