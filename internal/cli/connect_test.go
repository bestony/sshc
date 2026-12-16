package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/bestony/sshc/internal/hosts"
	"github.com/bestony/sshc/internal/schema"
	"github.com/bestony/sshc/internal/ui"
	"github.com/rogpeppe/go-internal/testscript"
)

func TestConnectionScripts(t *testing.T) {
	bin := t.TempDir()
	suffix := ""
	if runtime.GOOS == "windows" {
		suffix = ".exe"
	}
	for name, src := range map[string]string{"ssh": "./testdata/fake_ssh.go", "sshc": "../../cmd/sshc"} {
		cmd := exec.Command("go", "build", "-o", filepath.Join(bin, name+suffix), src)
		if b, e := cmd.CombinedOutput(); e != nil {
			t.Fatalf("build %s: %v %s", name, e, b)
		}
	}
	testscript.Run(t, testscript.Params{Dir: "testdata/connect", Setup: func(env *testscript.Env) error {
		hardenTestscriptSSH(env.WorkDir)
		env.Setenv("PATH", bin)
		env.Setenv("SSHC", filepath.Join(bin, "sshc"+suffix))
		env.Setenv("HOME", env.WorkDir)
		env.Setenv("USERPROFILE", env.WorkDir)
		env.Setenv("XDG_CONFIG_HOME", filepath.Join(env.WorkDir, "xdg"))
		env.Setenv("SSHC_LANG", "en")
		return nil
	}})
}

func hardenTestscriptSSH(workDir string) {
	if runtime.GOOS == "windows" {
		return
	}
	_ = filepath.WalkDir(workDir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			_ = os.Chmod(p, 0o700)
		} else if d.Type().IsRegular() {
			_ = os.Chmod(p, 0o600)
		}
		return nil
	})
}
func TestConnectionFailures(t *testing.T) {
	home := isolateCleanEnv(t)
	dir := filepath.Join(home, ".ssh")
	if e := os.MkdirAll(dir, 0700); e != nil {
		t.Fatal(e)
	}
	cfg := filepath.Join(dir, "config")
	inc := filepath.Join(dir, "inc")
	for _, tc := range []struct {
		body, child, code string
		status            int
		detail            string
	}{
		{"Host *\n", "", "host_not_found", 1, "demo"},
		{"Host demo\nHost demo\n", "", "ambiguous_host", 1, ":2"},
		{"Host demo\nInclude inc\n", "Host demo\n", "ambiguous_host", 1, "inc:1"},
		{"Host demo\n  User \"broken\n", "", "read_failed", 1, ":2"},
	} {
		os.WriteFile(cfg, []byte(tc.body), 0600)
		os.WriteFile(inc, []byte(tc.child), 0600)
		for _, args := range [][]string{{"cmd", "demo", "--json"}, {"cmd", "demo", "--expand", "--output", "json"}, {"connect", "demo"}} {
			out, diag, status := invoke(args...)
			if status != tc.status || !strings.Contains(out+diag, tc.detail) {
				t.Fatalf("%v: %d %q %q", args, status, out, diag)
			}
			if args[0] == "cmd" {
				var v schema.Envelope[struct{}]
				if json.Unmarshal([]byte(out), &v) != nil || v.Schema != "sshc/v1" || v.Command != "cmd" || v.OK || v.Error == nil || v.Error.Code != tc.code || diag != "" {
					t.Fatal(out, diag)
				}
			}
		}
	}
}
func TestCustomConfigWriteGuard(t *testing.T) {
	home := isolateCleanEnv(t)
	cfg := filepath.Join(home, "custom cfg")
	os.WriteFile(cfg, []byte("Host demo\n"), 0600)
	for _, source := range []string{"flag", "env"} {
		for _, sub := range []string{"add", "set", "unset", "rm", "cp", "rename", "undo"} {
			args := []string{sub, "--dry-run", "--json"}
			if source == "flag" {
				args = append(args, "--config", cfg)
			} else {
				t.Setenv("SSHC_CONFIG", cfg)
			}
			out, diag, status := invoke(args...)
			if status != 2 || diag != "" || !strings.Contains(out, "read-only") {
				t.Fatalf("%v: %d %s %s", args, status, out, diag)
			}
		}
	}
	if b, _ := os.ReadFile(cfg); string(b) != "Host demo\n" {
		t.Fatalf("mutated %q", b)
	}
	if _, e := os.Stat(filepath.Join(home, ".ssh")); !os.IsNotExist(e) {
		t.Fatal(e)
	}
}

func TestConnectionUsage(t *testing.T) {
	isolateCleanEnv(t)
	for _, cmd := range []string{"cmd", "connect"} {
		for _, args := range [][]string{{}, {"-evil"}, {"a", "b"}} {
			args = append([]string{"--lang", "zh-CN", "--json", cmd}, args...)
			out, diag, status := invoke(args...)
			if diag != "" || status != 2 || !strings.Contains(out, "invalid_usage") || !strings.Contains(out, "连接") {
				t.Fatalf("%v: %d %s %s", args, status, out, diag)
			}
		}
	}
}

func TestConnectMissingSSH(t *testing.T) {
	home := isolateCleanEnv(t)
	cfg := filepath.Join(home, "config")
	if err := os.WriteFile(cfg, []byte("Host db\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", "")
	out, diag, status := invoke("--lang", "en", "--config", cfg, "connect", "db")
	if status != 127 || out != "" || !strings.Contains(diag, "System ssh not found in PATH") {
		t.Fatalf("status=%d stdout=%q stderr=%q", status, out, diag)
	}
	// Verify Windows Optional features hint copy in both EN and ZH.
	for _, tc := range []struct {
		lang string
		want string
	}{
		{"en", "Optional features"},
		{"zh-CN", "可选功能"},
	} {
		var wOut, wDiag bytes.Buffer
		wCode := runWithConfig([]string{"--lang", tc.lang, "--config", cfg, "connect", "db"}, &wOut, &wDiag, runConfig{
			getenv:      mapEnv(map[string]string{"HOME": home, "USERPROFILE": home, "NO_COLOR": "1"}),
			userHomeDir: func() (string, error) { return home, nil },
			streamOpts:  ui.StreamOptions{GOOS: "windows"},
		})
		if wCode != 127 || wOut.String() != "" || !strings.Contains(wDiag.String(), tc.want) {
			t.Fatalf("windows connect missing ssh (%s): code=%d out=%q diag=%q", tc.lang, wCode, wOut.String(), wDiag.String())
		}
	}
}

func TestEditCommandsWithoutSSHLosslessAndDryRun(t *testing.T) {
	home := isolateCleanEnv(t)
	cleanColorEnv(t)
	stateDir := filepath.Join(home, "state")
	t.Setenv("XDG_STATE_HOME", stateDir)
	t.Setenv("PATH", "")
	t.Setenv("SSHC_LANG", "en")

	sshDir := filepath.Join(home, ".ssh")
	if err := os.Mkdir(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(sshDir, "real-config")
	orig := []byte("\xef\xbb\xbf# preserve me\r\nHost web-1\r\n    HostName 10.0.0.10 # inline\r\n    Port 2200\n")
	if err := os.WriteFile(target, orig, 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(sshDir, "config")
	linked := false
	if err := os.Symlink(target, cfgPath); err == nil {
		linked = true
	} else if runtime.GOOS == "windows" {
		if err := os.WriteFile(cfgPath, orig, 0o600); err != nil {
			t.Fatal(err)
		}
		target = cfgPath
	} else {
		t.Fatal(err)
	}
	beforePerm := configPermissions(t, target)

	// 1. --dry-run produces diff and writes zero files/backups.
	outDry, diagDry, codeDry := invoke("add", "app-1", "--hostname", "10.0.0.20", "--dry-run")
	if codeDry != 0 || diagDry != "" || !strings.Contains(outDry, "+Host app-1") {
		t.Fatalf("add --dry-run without ssh: code=%d out=%q diag=%q", codeDry, outDry, diagDry)
	}
	outSetDry, diagSetDry, codeSetDry := invoke("set", "web-1", "Port", "2222", "--dry-run")
	if codeSetDry != 0 || diagSetDry != "" || !strings.Contains(outSetDry, "+    Port 2222") {
		t.Fatalf("set --dry-run without ssh: code=%d out=%q diag=%q", codeSetDry, outSetDry, diagSetDry)
	}
	if got, _ := os.ReadFile(target); !bytes.Equal(got, orig) {
		t.Fatalf("dry-run modified config bytes")
	}
	if _, err := os.Stat(filepath.Join(stateDir, "sshc", "backups")); !os.IsNotExist(err) {
		t.Fatalf("dry-run created backup dir: %v", err)
	}

	// 2. add and set succeed without ssh, keep BOM/CRLF/trailing comments/symlink/permissions, backup only under XDG_STATE_HOME.
	outAdd, diagAdd, codeAdd := invoke("add", "app-1", "--hostname", "10.0.0.20", "--json")
	if codeAdd != 0 || diagAdd != "" || !strings.Contains(outAdd, `"changed":true`) {
		t.Fatalf("add without ssh: code=%d out=%q diag=%q", codeAdd, outAdd, diagAdd)
	}
	outSet, diagSet, codeSet := invoke("set", "web-1", "Port", "2222", "--json")
	if codeSet != 0 || diagSet != "" || !strings.Contains(outSet, `"changed":true`) {
		t.Fatalf("set without ssh: code=%d out=%q diag=%q", codeSet, outSet, diagSet)
	}
	after, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(after, []byte("\xef\xbb\xbf# preserve me\r\nHost web-1\r\n    HostName 10.0.0.10 # inline\r\n    Port 2222\n")) {
		t.Fatalf("lossless prefix broken:\n%q", string(after))
	}
	if configPermissions(t, target) != beforePerm {
		t.Fatalf("permissions changed after edit without ssh")
	}
	if linked {
		if linkTarget, err := os.Readlink(cfgPath); err != nil || linkTarget != target {
			t.Fatalf("symlink broken: %q %v", linkTarget, err)
		}
	}
	// Ensure no backup or dot temp files left inside ~/.ssh.
	entries, err := os.ReadDir(sshDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, ent := range entries {
		if strings.HasPrefix(ent.Name(), ".") || strings.Contains(ent.Name(), "backup") {
			t.Fatalf("unexpected temp/backup artifact inside .ssh: %s", ent.Name())
		}
	}

	// 3. Undo twice restores exact original bytes byte-for-byte.
	if _, diag, code := invoke("undo"); code != 0 || diag != "" {
		t.Fatalf("first undo failed: code=%d diag=%q", code, diag)
	}
	if _, diag, code := invoke("undo"); code != 0 || diag != "" {
		t.Fatalf("second undo failed: code=%d diag=%q", code, diag)
	}
	if restored, _ := os.ReadFile(target); !bytes.Equal(restored, orig) {
		t.Fatalf("round-trip undo mismatch:\nwant=%q\ngot =%q", string(orig), string(restored))
	}

	// 4. External concurrent modification is rejected with concurrent_modification without overwriting external edit.
	cat, err := loadCatalogRaw(&options{userHomeDir: func() (string, error) { return home, nil }})
	if err != nil {
		t.Fatal(err)
	}
	plan, err := cat.Plan(hosts.Request{Command: "set", Alias: "web-1", Settings: []hosts.Setting{{Key: "Port", Value: "2233"}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := plan.Capture(); err != nil {
		t.Fatal(err)
	}
	external := append(append([]byte(nil), orig...), []byte("# external change\n")...)
	if err := os.WriteFile(target, external, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := plan.Commit(); err == nil || !strings.Contains(err.Error(), "concurrent_modification") {
		t.Fatalf("expected concurrent_modification, got %v", err)
	}
	if got, _ := os.ReadFile(target); !bytes.Equal(got, external) {
		t.Fatalf("external change was overwritten")
	}
}

func TestChildExitCodes(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix executable fixture")
	}
	home := isolateCleanEnv(t)
	path := filepath.Join(home, "ssh")
	if e := os.WriteFile(path, []byte("#!/bin/sh\nexit \"$SSH_EXIT\"\n"), 0700); e != nil {
		t.Fatal(e)
	}
	cfg := filepath.Join(home, "config")
	os.WriteFile(cfg, []byte("Host db\n"), 0600)
	t.Setenv("PATH", home)
	for _, status := range []int{3, 7, 255} {
		t.Setenv("SSH_EXIT", strconv.Itoa(status))
		out, diag, got := invoke("--config", cfg, "connect", "db")
		if got != status || out != "" || diag != "" {
			t.Fatalf("%d: %d %q %q", status, got, out, diag)
		}
	}
}

func TestConnectionLocale(t *testing.T) {
	isolateCleanEnv(t)
	t.Setenv("LANG", "en_US")
	t.Setenv("SSHC_LANG", "zh-CN")
	t.Setenv("NO_COLOR", "1")
	for _, tc := range []struct {
		args    []string
		message string
	}{{[]string{"cmd", "missing"}, "找不到主机"}, {[]string{"cmd", "--lang", "en", "missing"}, "Host not found"}} {
		out, diag, status := invoke(tc.args...)
		if status != 1 || out != "" || !strings.Contains(diag, tc.message) || strings.Contains(diag, "\x1b") {
			t.Fatal(status, out, diag)
		}
		out, diag, status = invoke(append(tc.args, "--json")...)
		if status != 1 || diag != "" || !strings.Contains(out, tc.message) || !strings.Contains(out, "host_not_found") {
			t.Fatal(status, out, diag)
		}
	}
}
