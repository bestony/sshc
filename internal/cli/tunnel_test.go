package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/bestony/sshc/internal/schema"
	"github.com/bestony/sshc/internal/ui"
)

func TestTunnelAddListRemoveShowExportAndUndo(t *testing.T) {
	home := isolateCleanEnv(t)
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	stateDir := filepath.Join(home, ".local", "state")
	t.Setenv("XDG_STATE_HOME", stateDir)

	realCfg := filepath.Join(home, "real_ssh_config")
	incCfg := filepath.Join(sshDir, "extra.conf")
	origMain := "\ufeffInclude extra.conf\r\n# header note\r\n# sshc: tags=prod x.owner=ops\r\n# keep comment\r\nHost prod-db\r\n    HostName 10.0.1.10\r\n    User admin\r\n\r\nHost *\r\n    ServerAliveInterval 30\r\n"
	origInc := "Host app-1\n    HostName 10.0.2.1\n"
	if err := os.WriteFile(realCfg, []byte(origMain), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(incCfg, []byte(origInc), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(sshDir, "config")
	linked := false
	if err := os.Symlink(realCfg, cfgPath); err == nil {
		linked = true
	} else if runtime.GOOS == "windows" {
		if err := os.WriteFile(cfgPath, []byte(origMain), 0o600); err != nil {
			t.Fatal(err)
		}
		realCfg = cfgPath
	} else {
		t.Fatal(err)
	}

	// Empty PATH proves tunnel add/ls/rm work without system ssh.
	t.Setenv("PATH", t.TempDir())

	// 1. Dry-run add has zero side effects (no config edit, no state dir).
	out, diag, code := invoke("tunnel", "add", "prod-db", "db", "-L", "5432:localhost:5432", "--dry-run", "--json")
	if code != 0 || diag != "" || strings.Contains(out, "\x1b") {
		t.Fatalf("dry-run add: code=%d out=%q diag=%q", code, out, diag)
	}
	var addEnv schema.Envelope[schema.TunnelAddData]
	if err := json.Unmarshal([]byte(out), &addEnv); err != nil || !addEnv.OK || addEnv.Command != "tunnel add" ||
		addEnv.Data == nil || addEnv.Data.Changed || !addEnv.Data.DryRun || addEnv.Data.Backup != nil ||
		addEnv.Data.Diff == nil || !strings.Contains(*addEnv.Data.Diff, "tunnel.db=L:5432:localhost:5432") {
		t.Fatalf("unexpected dry-run json: %q err=%v", out, err)
	}
	if got, _ := os.ReadFile(realCfg); string(got) != origMain {
		t.Fatal("dry-run modified config file")
	}
	if _, err := os.Stat(filepath.Join(stateDir, "sshc", "backups")); !os.IsNotExist(err) {
		t.Fatalf("dry-run created backup dir: %v", err)
	}

	// 2. Add -L, -R, -D presets (also test Include host and IPv6).
	out, diag, code = invoke("tunnel", "add", "prod-db", "db", "-L", "5432:localhost:5432", "--json")
	if code != 0 || diag != "" {
		t.Fatalf("add db: code=%d out=%q diag=%q", code, out, diag)
	}
	wantBackupDir := filepath.Join(stateDir, "sshc", "backups")
	if resolved, err := filepath.EvalSymlinks(wantBackupDir); err == nil {
		wantBackupDir = resolved
	}
	if err := json.Unmarshal([]byte(out), &addEnv); err != nil || !addEnv.OK || !addEnv.Data.Changed ||
		addEnv.Data.Overwritten || addEnv.Data.Backup == nil {
		t.Fatalf("unexpected add db json: %q err=%v", out, err)
	}
	gotBackup := *addEnv.Data.Backup
	if resolved, err := filepath.EvalSymlinks(gotBackup); err == nil {
		gotBackup = resolved
	}
	if !strings.HasPrefix(gotBackup, wantBackupDir+string(filepath.Separator)) {
		t.Fatalf("backup %q outside %q", gotBackup, wantBackupDir)
	}
	if linked {
		if target, err := os.Readlink(cfgPath); err != nil || target != realCfg {
			t.Fatalf("symlink broken: %q %v", target, err)
		}
	}
	// Plain Host directives untouched (no LocalForward written).
	if got, _ := os.ReadFile(realCfg); strings.Contains(string(got), "LocalForward") || !strings.Contains(string(got), "# sshc: tags=prod x.owner=ops tunnel.db=L:5432:localhost:5432\r\n") {
		t.Fatalf("unexpected config after add db:\n%q", string(got))
	}

	// Add -R, -D, IPv6 in text mode (EN and ZH); PATH has no ssh so verify_skipped warns on stderr.
	t.Setenv("SSHC_LANG", "zh-CN")
	out, diag, code = invoke("tunnel", "add", "prod-db", "web", "-R", "127.0.0.1:8080:localhost:3000")
	if code != 0 || !strings.Contains(diag, "verify_skipped") || !strings.Contains(out, "已为 prod-db 添加隧道预设 web") {
		t.Fatalf("add web zh: code=%d out=%q diag=%q", code, out, diag)
	}
	t.Setenv("SSHC_LANG", "en")
	out, diag, code = invoke("tunnel", "add", "prod-db", "socks", "-D", "[::1]:1080")
	if code != 0 || !strings.Contains(diag, "verify_skipped") || !strings.Contains(out, "Added tunnel socks (-D [::1]:1080)") {
		t.Fatalf("add socks en: code=%d out=%q diag=%q", code, out, diag)
	}
	out, diag, code = invoke("tunnel", "add", "app-1", "metrics", "--local", "9090:localhost:9090", "--json")
	if code != 0 || diag != "" {
		t.Fatalf("add include host tunnel: code=%d out=%q diag=%q", code, out, diag)
	}

	// 3. Duplicate without --force -> tunnel_exists (1).
	out, diag, code = invoke("tunnel", "add", "prod-db", "db", "-L", "15432:localhost:5432", "--json")
	var errEnv schema.Envelope[struct{}]
	if code != 1 || diag != "" || json.Unmarshal([]byte(out), &errEnv) != nil || errEnv.OK || errEnv.Command != "tunnel add" || errEnv.Error == nil || errEnv.Error.Code != "tunnel_exists" {
		t.Fatalf("expected tunnel_exists: code=%d out=%q diag=%q", code, out, diag)
	}

	// 4. --force with identical spec -> no-op (changed=false, overwritten=false, backup=null).
	out, diag, code = invoke("tunnel", "add", "prod-db", "db", "-L", "5432:localhost:5432", "--force", "--json")
	if code != 0 || diag != "" || json.Unmarshal([]byte(out), &addEnv) != nil || !addEnv.OK || addEnv.Data.Changed || addEnv.Data.Overwritten || addEnv.Data.Backup != nil {
		t.Fatalf("expected no-op --force: code=%d out=%q diag=%q", code, out, diag)
	}

	// 5. --force with new spec -> overwritten=true, changed=true.
	out, diag, code = invoke("tunnel", "add", "prod-db", "db", "-L", "15432:localhost:5432", "--force", "--json")
	if code != 0 || diag != "" || json.Unmarshal([]byte(out), &addEnv) != nil || !addEnv.OK || !addEnv.Data.Changed || !addEnv.Data.Overwritten || addEnv.Data.Backup == nil {
		t.Fatalf("expected overwrite --force: code=%d out=%q diag=%q", code, out, diag)
	}

	// 6. tunnel ls (all and single host, text EN/ZH + JSON).
	out, diag, code = invoke("tunnel", "ls", "--json")
	var lsEnv schema.Envelope[schema.TunnelListData]
	if code != 0 || diag != "" || json.Unmarshal([]byte(out), &lsEnv) != nil || !lsEnv.OK || lsEnv.Command != "tunnel ls" ||
		lsEnv.Data == nil || lsEnv.Data.Alias != nil || len(lsEnv.Data.Tunnels) != 4 {
		t.Fatalf("tunnel ls all json: code=%d out=%q diag=%q", code, out, diag)
	}
	if lsEnv.Data.Tunnels[0].Alias != "app-1" || lsEnv.Data.Tunnels[0].Name != "metrics" ||
		lsEnv.Data.Tunnels[1].Alias != "prod-db" || lsEnv.Data.Tunnels[1].Spec != "15432:localhost:5432" {
		t.Fatalf("unexpected tunnel ls order: %+v", lsEnv.Data.Tunnels)
	}

	out, diag, code = invoke("tunnel", "ls", "prod-db", "--output", "json")
	if code != 0 || diag != "" || json.Unmarshal([]byte(out), &lsEnv) != nil || !lsEnv.OK ||
		lsEnv.Data.Alias == nil || *lsEnv.Data.Alias != "prod-db" || len(lsEnv.Data.Tunnels) != 3 {
		t.Fatalf("tunnel ls prod-db json: code=%d out=%q diag=%q", code, out, diag)
	}

	t.Setenv("SSHC_LANG", "zh-CN")
	t.Setenv("NO_COLOR", "1")
	out, diag, code = invoke("tunnel", "ls")
	if code != 0 || diag != "" || strings.Contains(out, "\x1b") || !strings.Contains(out, "别名") || !strings.Contains(out, "转发规则") || !strings.Contains(out, "15432:localhost:5432") {
		t.Fatalf("tunnel ls zh text: code=%d out=%q diag=%q", code, out, diag)
	}

	// 7. ls --json, export, and show expose first-class `tunnels` (and not duplicated in extra).
	t.Setenv("SSHC_LANG", "en")
	out, diag, code = invoke("ls", "--json")
	var hostLsEnv schema.Envelope[schema.ListData]
	if code != 0 || diag != "" || json.Unmarshal([]byte(out), &hostLsEnv) != nil || len(hostLsEnv.Data.Hosts) != 2 {
		t.Fatalf("ls --json: code=%d out=%q diag=%q", code, out, diag)
	}
	prodRec := hostLsEnv.Data.Hosts[1]
	if prodRec.Alias != "prod-db" || len(prodRec.Meta.Tunnels) != 3 || prodRec.Meta.Extra["tunnel.db"] != "" || prodRec.Meta.Extra["x.owner"] != "ops" {
		t.Fatalf("ls meta.tunnels mismatch: %+v", prodRec.Meta)
	}

	out, diag, code = invoke("export", "--json")
	var expEnv schema.Envelope[schema.ExportData]
	if code != 0 || diag != "" || json.Unmarshal([]byte(out), &expEnv) != nil || !reflect.DeepEqual(expEnv.Data.Hosts, hostLsEnv.Data.Hosts) {
		t.Fatalf("export --json mismatch: code=%d out=%q diag=%q", code, out, diag)
	}

	out, diag, code = invoke("show", "prod-db", "--json")
	var showEnv schema.Envelope[schema.ShowData]
	if code != 0 || diag != "" || json.Unmarshal([]byte(out), &showEnv) != nil || len(showEnv.Data.Tunnels) != 3 {
		t.Fatalf("show --json tunnels mismatch: code=%d out=%q diag=%q", code, out, diag)
	}
	out, diag, code = invoke("show", "prod-db")
	if code != 0 || !strings.Contains(out, "tunnels: db (-L 15432:localhost:5432), web (-R 127.0.0.1:8080:localhost:3000), socks (-D [::1]:1080)") {
		t.Fatalf("show text tunnels mismatch: code=%d out=%q diag=%q", code, out, diag)
	}

	// 8. tunnel rm (--dry-run + commit + undo + tunnel_not_found).
	out, diag, code = invoke("tunnel", "rm", "prod-db", "db", "--dry-run", "--json")
	var rmEnv schema.Envelope[schema.TunnelRemoveData]
	if code != 0 || diag != "" || json.Unmarshal([]byte(out), &rmEnv) != nil || !rmEnv.OK || rmEnv.Command != "tunnel rm" || rmEnv.Data.Changed || !rmEnv.Data.DryRun || rmEnv.Data.Diff == nil {
		t.Fatalf("tunnel rm dry-run: code=%d out=%q diag=%q", code, out, diag)
	}

	for _, name := range []string{"db", "web", "socks"} {
		out, diag, code = invoke("tunnel", "rm", "prod-db", name, "--json")
		if code != 0 || diag != "" || json.Unmarshal([]byte(out), &rmEnv) != nil || !rmEnv.OK || !rmEnv.Data.Changed || rmEnv.Data.Backup == nil {
			t.Fatalf("tunnel rm %s: code=%d out=%q diag=%q", name, code, out, diag)
		}
	}
	if got, _ := os.ReadFile(realCfg); string(got) != origMain {
		t.Fatalf("after removing all tunnels, main config did not round-trip byte-for-byte:\ngot:  %q\nwant: %q", string(got), origMain)
	}

	// Removing again -> tunnel_not_found (1).
	out, diag, code = invoke("tunnel", "rm", "prod-db", "db", "--json")
	if code != 1 || diag != "" || json.Unmarshal([]byte(out), &errEnv) != nil || errEnv.Error == nil || errEnv.Error.Code != "tunnel_not_found" {
		t.Fatalf("expected tunnel_not_found: code=%d out=%q diag=%q", code, out, diag)
	}

	// Undo restores socks tunnel immediately.
	out, diag, code = invoke("undo", "--json")
	if code != 0 || diag != "" {
		t.Fatalf("undo after tunnel rm: code=%d out=%q diag=%q", code, out, diag)
	}
	out, diag, code = invoke("tunnel", "ls", "prod-db", "--json")
	if code != 0 || diag != "" || json.Unmarshal([]byte(out), &lsEnv) != nil || len(lsEnv.Data.Tunnels) != 1 || lsEnv.Data.Tunnels[0].Name != "socks" {
		t.Fatalf("undo did not restore socks: code=%d out=%q diag=%q", code, out, diag)
	}
}

func TestTunnelValidationErrorsAndMissingConfig(t *testing.T) {
	home := isolateCleanEnv(t)

	// 1. Missing default ~/.ssh/config:
	// `tunnel ls` exits 0 with config_missing warning and creates no directories.
	out, diag, code := invoke("tunnel", "ls", "--json")
	var lsEnv schema.Envelope[schema.TunnelListData]
	if code != 0 || diag != "" || json.Unmarshal([]byte(out), &lsEnv) != nil || !lsEnv.OK ||
		len(lsEnv.Data.Tunnels) != 0 || len(lsEnv.Warnings) == 0 || lsEnv.Warnings[0].Code != "config_missing" {
		t.Fatalf("tunnel ls missing default config: code=%d out=%q diag=%q", code, out, diag)
	}
	// `tunnel ls demo` exits 1 with host_not_found and sshc add hint.
	out, diag, code = invoke("tunnel", "ls", "demo", "--json")
	var errEnv schema.Envelope[struct{}]
	if code != 1 || diag != "" || json.Unmarshal([]byte(out), &errEnv) != nil || errEnv.Error == nil || errEnv.Error.Code != "host_not_found" || !strings.Contains(errEnv.Error.Message, "sshc add") {
		t.Fatalf("tunnel ls demo missing default config: code=%d out=%q diag=%q", code, out, diag)
	}
	if _, err := os.Stat(filepath.Join(home, ".ssh")); !os.IsNotExist(err) {
		t.Fatal("tunnel ls unexpectedly created ~/.ssh")
	}

	// 2. Setup config with shared block, wildcard block, duplicate host, and broken meta.
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(sshDir, "config")
	content := strings.Join([]string{
		"Host web-1 web-2",
		"    HostName 10.0.1.1",
		"Host api api-*",
		"    HostName 10.0.1.2",
		"Host dup",
		"    HostName 10.0.1.3",
		"Host dup",
		"    HostName 10.0.1.4",
		"# sshc: tunnel.db=X:5432:localhost:5432",
		"Host badmeta",
		"    HostName 10.0.1.5",
		"Host clean",
		"    HostName 10.0.1.6",
		"",
	}, "\n")
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		args     []string
		wantExit int
		wantCode string
	}{
		// Missing / multiple / repeated forwarding flags -> invalid_usage (2)
		{[]string{"tunnel", "add", "clean", "db"}, 2, "invalid_usage"},
		{[]string{"tunnel", "add", "clean", "db", "-L", "5432:localhost:5432", "-R", "8080:localhost:80"}, 2, "invalid_usage"},
		{[]string{"tunnel", "add", "clean", "db", "-L", "5432:localhost:5432", "-L", "6379:localhost:6379"}, 2, "invalid_usage"},
		{[]string{"tunnel", "add", "clean"}, 2, "invalid_usage"},
		{[]string{"tunnel", "add", "clean", "db", "extra", "-D", "1080"}, 2, "invalid_usage"},
		{[]string{"tunnel", "add", "clean", "db", "-D", "1080", "--split", "--all-aliases"}, 2, "invalid_usage"},
		{[]string{"tunnel", "rm", "clean"}, 2, "invalid_usage"},
		{[]string{"tunnel", "ls", "clean", "extra"}, 2, "invalid_usage"},
		{[]string{"tunnel", "add", "api", "db", "-D", "1080", "--split"}, 2, "invalid_usage"},
		// Invalid tunnel name / forwarding spec -> invalid_value (2)
		{[]string{"tunnel", "add", "clean", "a.b", "-D", "1080"}, 2, "invalid_value"},
		{[]string{"tunnel", "add", "clean", "中文", "-D", "1080"}, 2, "invalid_value"},
		{[]string{"tunnel", "add", "clean", "db", "-L", "5432"}, 2, "invalid_value"},
		{[]string{"tunnel", "add", "clean", "db", "-L", "0:localhost:5432"}, 2, "invalid_value"},
		{[]string{"tunnel", "add", "clean", "db", "-L", "70000:localhost:5432"}, 2, "invalid_value"},
		{[]string{"tunnel", "add", "clean", "db", "-L", "/tmp/a.sock:/tmp/b.sock"}, 2, "invalid_value"},
		{[]string{"tunnel", "add", "clean", "db", "-R", "8080"}, 2, "invalid_value"},
		{[]string{"tunnel", "add", "clean", "db", "-D", "1080:localhost:1080"}, 2, "invalid_value"},
		{[]string{"tunnel", "add", "clean", "db", "-D", "0"}, 2, "invalid_value"},
		{[]string{"tunnel", "rm", "clean", "a.b"}, 2, "invalid_value"},
		// Execution errors (exit 1)
		{[]string{"tunnel", "add", "missing", "db", "-D", "1080"}, 1, "host_not_found"},
		{[]string{"tunnel", "add", "dup", "db", "-D", "1080"}, 1, "ambiguous_host"},
		{[]string{"tunnel", "add", "badmeta", "ok", "-D", "1080"}, 1, "invalid_meta"},
		{[]string{"tunnel", "add", "web-1", "db", "-D", "1080"}, 1, "multi_alias_block"},
		{[]string{"tunnel", "rm", "missing", "db"}, 1, "host_not_found"},
		{[]string{"tunnel", "rm", "dup", "db"}, 1, "ambiguous_host"},
		{[]string{"tunnel", "rm", "badmeta", "db"}, 1, "invalid_meta"},
		{[]string{"tunnel", "rm", "web-1", "db"}, 1, "multi_alias_block"},
		{[]string{"tunnel", "rm", "clean", "db"}, 1, "tunnel_not_found"},
		{[]string{"tunnel", "ls", "missing"}, 1, "host_not_found"},
		{[]string{"tunnel", "ls", "dup"}, 1, "ambiguous_host"},
	}

	for _, tc := range cases {
		jArgs := append(append([]string{}, tc.args...), "--json")
		out, diag, code := invoke(jArgs...)
		if code != tc.wantExit || diag != "" || strings.Contains(out, "\x1b") {
			t.Fatalf("%v: code=%d (want %d) out=%q diag=%q", jArgs, code, tc.wantExit, out, diag)
		}
		var env schema.Envelope[struct{}]
		if err := json.Unmarshal([]byte(out), &env); err != nil || env.OK || env.Data != nil || env.Error == nil || env.Error.Code != tc.wantCode {
			t.Fatalf("%v: unexpected json error %q (want %s)", jArgs, out, tc.wantCode)
		}
	}

	// Custom --config and SSHC_CONFIG support tunnel add/rm (--dry-run preserves file).
	out, diag, code = invoke("--config", cfgPath, "tunnel", "add", "clean", "db", "-D", "1080", "--dry-run", "--json")
	if code != 0 || diag != "" || !strings.Contains(out, `"ok":true`) {
		t.Fatalf("--config on tunnel add --dry-run: code=%d out=%q diag=%q", code, out, diag)
	}
	t.Setenv("SSHC_CONFIG", cfgPath)
	out, diag, code = invoke("tunnel", "add", "clean", "db", "-D", "1080", "--dry-run", "--json")
	if code != 0 || diag != "" || !strings.Contains(out, `"ok":true`) {
		t.Fatalf("SSHC_CONFIG on tunnel add --dry-run: code=%d out=%q diag=%q", code, out, diag)
	}
	t.Setenv("SSHC_CONFIG", "")

	// tunnel ls tolerates invalid_meta and emits warning (JSON top-level warnings, text stderr).
	out, diag, code = invoke("tunnel", "ls", "--json")
	if code != 0 || diag != "" || json.Unmarshal([]byte(out), &lsEnv) != nil || len(lsEnv.Warnings) != 1 || lsEnv.Warnings[0].Code != "invalid_meta" {
		t.Fatalf("tunnel ls invalid_meta tolerance: code=%d out=%q diag=%q", code, out, diag)
	}
	if got, _ := os.ReadFile(cfgPath); string(got) != content {
		t.Fatal("failed commands modified config file")
	}
}

func TestTunnelStartExecutionSignalsJSONRejectionAndMissingSSH(t *testing.T) {
	// Build fake ssh and sshc binaries BEFORE isolateCleanEnv changes HOME (so Go uses the real GOMODCACHE).
	binDir := t.TempDir()
	suffix := ""
	if runtime.GOOS == "windows" {
		suffix = ".exe"
	}
	fakeSSH := filepath.Join(binDir, "ssh"+suffix)
	if out, err := exec.Command("go", "build", "-o", fakeSSH, "./testdata/fake_ssh.go").CombinedOutput(); err != nil {
		t.Fatalf("build fake_ssh: %v %s", err, out)
	}
	sshcBin := filepath.Join(binDir, "sshc"+suffix)
	if runtime.GOOS != "windows" {
		if out, err := exec.Command("go", "build", "-o", sshcBin, "../../cmd/sshc").CombinedOutput(); err != nil {
			t.Fatalf("build sshc: %v %s", err, out)
		}
	}

	home := isolateCleanEnv(t)
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(home, "custom ssh config")
	cfgBody := strings.Join([]string{
		"# sshc: tunnel.db=L:5432:localhost:5432 tunnel.web=R:127.0.0.1:8080:localhost:3000 tunnel.socks=D:1080",
		"Host prod-db",
		"    HostName 10.0.1.10",
		"# sshc: tunnel.bad=X:123",
		"Host bad-meta",
		"    HostName 10.0.1.11",
		"",
	}, "\n")
	if err := os.WriteFile(cfgPath, []byte(cfgBody), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sshDir, "config"), []byte(cfgBody), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. JSON mode rejected before -- (including --json, --output json, SSHC_OUTPUT=json).
	for _, tc := range []struct {
		env  string
		args []string
	}{
		{"", []string{"tunnel", "--json", "prod-db", "db"}},
		{"", []string{"tunnel", "prod-db", "db", "--output", "json"}},
		{"json", []string{"tunnel", "prod-db", "db"}},
	} {
		t.Setenv("SSHC_OUTPUT", tc.env)
		out, diag, code := invoke(tc.args...)
		var env schema.Envelope[struct{}]
		if code != 2 || diag != "" || strings.Contains(out, "\x1b") ||
			json.Unmarshal([]byte(out), &env) != nil || env.OK || env.Command != "tunnel" || env.Error == nil || env.Error.Code != "invalid_usage" {
			t.Fatalf("json rejection (%s %v): code=%d out=%q diag=%q", tc.env, tc.args, code, out, diag)
		}
	}
	t.Setenv("SSHC_OUTPUT", "")

	// 2. Missing ssh in PATH -> ssh_not_found (exit 127), including Windows hint check.
	t.Setenv("PATH", t.TempDir())
	out, diag, code := invoke("tunnel", "prod-db", "db")
	if code != 127 || out != "" || diag == "" {
		t.Fatalf("missing ssh: code=%d out=%q diag=%q", code, out, diag)
	}
	var winOut, winErr bytes.Buffer
	winCode := runWithConfig([]string{"tunnel", "prod-db", "db"}, &winOut, &winErr, runConfig{
		getenv:      mapEnv(map[string]string{"SSHC_LANG": "zh-CN", "PATH": t.TempDir()}),
		userHomeDir: func() (string, error) { return home, nil },
		streamOpts:  ui.StreamOptions{GOOS: "windows"},
	})
	if winCode != 127 || !strings.Contains(winErr.String(), "可选功能") {
		t.Fatalf("missing ssh windows zh hint: code=%d err=%q", winCode, winErr.String())
	}

	// 3. Invalid usage / value / missing preset / invalid_meta never launch ssh.
	t.Setenv("PATH", binDir)
	for _, tc := range []struct {
		args     []string
		wantExit int
	}{
		{[]string{"tunnel"}, 2},
		{[]string{"tunnel", "prod-db"}, 2},
		{[]string{"tunnel", "prod-db", "db", "extra"}, 2},
		{[]string{"tunnel", "prod-db", "a.b"}, 2},
		{[]string{"tunnel", "prod-db", "missing"}, 1},
		{[]string{"tunnel", "missing-host", "db"}, 1},
		{[]string{"tunnel", "bad-meta", "bad"}, 1},
	} {
		out, diag, code := invoke(tc.args...)
		if code != tc.wantExit || out != "" || diag == "" {
			t.Fatalf("%v: code=%d (want %d) out=%q diag=%q", tc.args, code, tc.wantExit, out, diag)
		}
	}

	// 4. Launch -L, -R, -D with -- passthrough (including --json, empty string, spaces),
	//    spaced --config + SSHC_CONFIG env injection, and verbatim exit codes (0, 7, 255).
	t.Setenv("ECHO_SSHC_CONFIG", "1")
	for _, tc := range []struct {
		exitCode string
		args     []string
		wantArgs []string
		wantEnv  string
	}{
		{
			"0",
			[]string{"tunnel", "prod-db", "db"},
			[]string{"-N", "-L", "5432:localhost:5432", "prod-db"},
			"SSHC_CONFIG=\n",
		},
		{
			"7",
			[]string{"--config", cfgPath, "tunnel", "prod-db", "web", "--", "-v", "-o", "ExitOnForwardFailure=yes"},
			[]string{"-F", cfgPath, "-N", "-R", "127.0.0.1:8080:localhost:3000", "prod-db", "-v", "-o", "ExitOnForwardFailure=yes"},
			"SSHC_CONFIG=" + cfgPath + "\n",
		},
		{
			"255",
			[]string{"tunnel", "prod-db", "socks", "--", "--json", "", "a b"},
			[]string{"-N", "-D", "1080", "prod-db", "--json", "", "a b"},
			"SSHC_CONFIG=\n",
		},
	} {
		t.Setenv("SSH_EXIT", tc.exitCode)
		out, diag, code := invoke(tc.args...)
		wantExit := 0
		if tc.exitCode == "7" {
			wantExit = 7
		} else if tc.exitCode == "255" {
			wantExit = 255
		}
		if code != wantExit {
			t.Fatalf("%v: code=%d want %d (out=%q diag=%q)", tc.args, code, wantExit, out, diag)
		}
		var gotArgs []string
		if err := json.Unmarshal([]byte(out), &gotArgs); err != nil || !slices.Equal(gotArgs, tc.wantArgs) {
			t.Fatalf("%v: gotArgs=%q want=%q err=%v", tc.args, gotArgs, tc.wantArgs, err)
		}
		if diag != tc.wantEnv {
			t.Fatalf("%v: diag=%q want=%q", tc.args, diag, tc.wantEnv)
		}
	}
	if os.Getenv("SSHC_CONFIG") != "" {
		t.Fatalf("ConfigEnvHook polluted parent SSHC_CONFIG=%q", os.Getenv("SSHC_CONFIG"))
	}

	// 5. Unix signal forwarding (SIGTERM -> child terminated, exit 128+SIGTERM) & SIGINT wait.
	if runtime.GOOS != "windows" {
		readyFile := filepath.Join(t.TempDir(), "ready")
		cmd := exec.Command(sshcBin, "--config", cfgPath, "tunnel", "prod-db", "db")
		cmd.Env = append(os.Environ(),
			"HOME="+home,
			"PATH="+binDir,
			"SSH_WAIT_INTERRUPT="+readyFile,
		)
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(5 * time.Second)
		for {
			if _, err := os.Stat(readyFile); err == nil {
				break
			}
			if time.Now().After(deadline) {
				_ = cmd.Process.Kill()
				t.Fatal("fake ssh did not become ready")
			}
			time.Sleep(20 * time.Millisecond)
		}
		if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
			t.Fatal(err)
		}
		err := cmd.Wait()
		var exitErr *exec.ExitError
		if err == nil || !os.IsTimeout(err) && (cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 128+int(syscall.SIGTERM)) {
			_ = exitErr
			t.Fatalf("SIGTERM expected exit %d, got err=%v code=%d", 128+int(syscall.SIGTERM), err, cmd.ProcessState.ExitCode())
		}
	}
}

func TestTunnelConfiguredSSHAndMissingDiagnostic(t *testing.T) {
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
	if err := os.WriteFile(filepath.Join(sshDir, "config"), []byte("# sshc: tunnel.db=L:5432:localhost:5432\nHost prod-db\n  HostName 10.0.1.10\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	suffix := ""
	if runtime.GOOS == "windows" {
		suffix = ".exe"
	}
	fakeSSH := filepath.Join(t.TempDir(), "my-tunnel-ssh"+suffix)
	build := exec.Command("go", "build", "-o", fakeSSH, "./testdata/fake_ssh.go")
	if b, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build fake_ssh: %v %s", err, b)
	}

	// Custom ssh runs with empty PATH.
	t.Setenv("PATH", "")
	configToml := filepath.Join(sshcDir, "config.toml")
	if err := os.WriteFile(configToml, []byte("ssh = "+jsonStringLiteral(fakeSSH)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, diag, code := invoke("--lang", "en", "tunnel", "prod-db", "db")
	if code != 0 || diag != "" {
		t.Fatalf("tunnel custom ssh: code=%d out=%q diag=%q", code, out, diag)
	}
	var gotArgs []string
	if err := json.Unmarshal([]byte(out), &gotArgs); err != nil || !slices.Equal(gotArgs, []string{"-N", "-L", "5432:localhost:5432", "prod-db"}) {
		t.Fatalf("tunnel custom ssh args = %q (err=%v)", out, err)
	}

	// Missing custom ssh exits 127 naming config.toml's ssh setting in EN and ZH.
	missingSSH := filepath.Join(home, "missing-tunnel-ssh")
	if err := os.WriteFile(configToml, []byte("ssh = "+jsonStringLiteral(missingSSH)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		lang string
	}{
		{"en"},
		{"zh-CN"},
	} {
		out, diag, code = invoke("--lang", tc.lang, "tunnel", "prod-db", "db")
		if code != 127 || out != "" || !strings.Contains(diag, missingSSH) || !strings.Contains(diag, "ssh") || !strings.Contains(diag, "config.toml") {
			t.Fatalf("tunnel missing custom ssh (%s): code=%d out=%q diag=%q", tc.lang, code, out, diag)
		}
	}
}

func jsonStringLiteral(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func TestTunnelForegroundIgnoresConfigTOMLOutputJSON(t *testing.T) {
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
	if err := os.WriteFile(filepath.Join(sshDir, "config"), []byte("# sshc: tunnel.db=L:5432:localhost:5432\nHost prod-db\n  HostName 10.0.1.10\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	suffix := ""
	if runtime.GOOS == "windows" {
		suffix = ".exe"
	}
	fakeSSH := filepath.Join(t.TempDir(), "fake-tunnel-out-ssh"+suffix)
	if b, err := exec.Command("go", "build", "-o", fakeSSH, "./testdata/fake_ssh.go").CombinedOutput(); err != nil {
		t.Fatalf("build fake_ssh: %v %s", err, b)
	}
	if err := os.WriteFile(filepath.Join(sshcDir, "config.toml"), []byte("output = \"json\"\nssh = "+jsonStringLiteral(fakeSSH)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Foreground tunnel runs normally (and passes through -- --json) without reporting JSON incompatibility.
	out, diag, code := invoke("--lang", "en", "tunnel", "prod-db", "db", "--", "--json")
	if code != 0 || diag != "" {
		t.Fatalf("tunnel with config.toml output=json: code=%d out=%q diag=%q", code, out, diag)
	}
	var gotArgs []string
	if err := json.Unmarshal([]byte(out), &gotArgs); err != nil || !slices.Equal(gotArgs, []string{"-N", "-L", "5432:localhost:5432", "prod-db", "--json"}) {
		t.Fatalf("tunnel args = %q (err=%v)", out, err)
	}

	// 2. Foreground tunnel errors stay text on stderr (do not emit JSON or "does not support JSON").
	missOut, missDiag, missCode := invoke("--lang", "en", "tunnel", "prod-db", "missing")
	if missCode != 1 || missOut != "" || missDiag == "" || strings.Contains(missDiag, "JSON") {
		t.Fatalf("tunnel missing preset with config.toml output=json: code=%d out=%q diag=%q", missCode, missOut, missDiag)
	}
	noArgOut, noArgDiag, noArgCode := invoke("--lang", "en", "tunnel")
	if noArgCode != 2 || noArgOut != "" || noArgDiag == "" || strings.Contains(noArgDiag, "JSON") {
		t.Fatalf("tunnel 0-arg with config.toml output=json: code=%d out=%q diag=%q", noArgCode, noArgOut, noArgDiag)
	}

	// 3. JSON-capable subcommands (`tunnel ls`, and `tunnel add` even when -L precedes `add`) DO follow config.toml output = "json".
	lsOut, lsDiag, lsCode := invoke("--lang", "en", "tunnel", "ls")
	var lsEnv schema.Envelope[schema.TunnelListData]
	if lsCode != 0 || lsDiag != "" || json.Unmarshal([]byte(lsOut), &lsEnv) != nil || lsEnv.Command != "tunnel ls" || !lsEnv.OK || lsEnv.Data == nil || len(lsEnv.Data.Tunnels) != 1 {
		t.Fatalf("tunnel ls with config.toml output=json: code=%d diag=%q out=%q", lsCode, lsDiag, lsOut)
	}
	addOut, addDiag, addCode := invoke("--lang", "en", "tunnel", "-L", "5433:localhost:5433", "add", "prod-db", "db2", "--dry-run")
	var addEnv schema.Envelope[schema.TunnelAddData]
	if addCode != 0 || addDiag != "" || json.Unmarshal([]byte(addOut), &addEnv) != nil || addEnv.Command != "tunnel add" || !addEnv.OK || addEnv.Data == nil || !addEnv.Data.DryRun {
		t.Fatalf("tunnel -L ... add with config.toml output=json: code=%d diag=%q out=%q", addCode, addDiag, addOut)
	}

	// 4. Explicit --json, --output json, or SSHC_OUTPUT=json still rejects foreground tunnel with invalid_usage (exit 2),
	//    and --output text overrides SSHC_OUTPUT=json.
	for _, tc := range []struct {
		name string
		args []string
		env  string
	}{
		{"flag_json", []string{"--lang", "en", "tunnel", "prod-db", "db", "--json"}, ""},
		{"flag_output_json", []string{"--lang", "en", "--output", "json", "tunnel", "prod-db", "db"}, ""},
		{"env_sshc_output_json", []string{"--lang", "en", "tunnel", "prod-db", "db"}, "json"},
	} {
		t.Setenv("SSHC_OUTPUT", tc.env)
		jOut, jDiag, jCode := invoke(tc.args...)
		var payload schema.Envelope[struct{}]
		if jCode != 2 || jDiag != "" || json.Unmarshal([]byte(jOut), &payload) != nil || payload.Command != "tunnel" || payload.OK || payload.Error == nil || payload.Error.Code != "invalid_usage" {
			t.Fatalf("%s: code=%d diag=%q out=%q", tc.name, jCode, jDiag, jOut)
		}
	}
	t.Setenv("SSHC_OUTPUT", "json")
	ovOut, ovDiag, ovCode := invoke("--lang", "en", "--output", "text", "tunnel", "prod-db", "db")
	if ovCode != 0 || ovDiag != "" {
		t.Fatalf("SSHC_OUTPUT=json + --output text tunnel: code=%d out=%q diag=%q", ovCode, ovOut, ovDiag)
	}
}
