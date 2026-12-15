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
		"config": "Include work\nInclude work\nHost web-1 web-2\n  HostName example.org\n  # sshc: tags=prod,web\nHost nas *.home\nHost *\n  Port 22\nHost !old db-*\n",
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
		if v.Hosts[1].Hostname != "example.org" || len(v.Hosts[1].Tags) != 2 || v.Hosts[0].Port != 2222 || v.Hosts[0].User != "admin" || v.Hosts[3].Port != 22 {
			t.Fatal(v.Hosts)
		}
	}
	t.Setenv("SSHC_LANG", "zh-CN")
	out, diag, code = invoke("ls")
	if code != 0 || diag != "" || !strings.Contains(out, "台主机") {
		t.Fatal(out, diag)
	}
}
