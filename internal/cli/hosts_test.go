package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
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
				Alias, Hostname, User, File string
				Port                        int
				Tags                        []string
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
		if v.Hosts[1].Hostname != "example.org" || strings.Join(v.Hosts[1].Tags, ",") != "prod,web" || strings.Join(v.Hosts[2].Tags, ",") != "prod,web" || len(v.Hosts[3].Tags) != 0 || v.Hosts[0].Port != 2222 || v.Hosts[0].User != "admin" || v.Hosts[3].Port != 22 {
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
