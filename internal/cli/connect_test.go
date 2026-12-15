package cli

import (
	"encoding/json"
	"github.com/rogpeppe/go-internal/testscript"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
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
		env.Setenv("PATH", bin)
		env.Setenv("SSHC", filepath.Join(bin, "sshc"+suffix))
		env.Setenv("HOME", env.WorkDir)
		env.Setenv("USERPROFILE", env.WorkDir)
		env.Setenv("XDG_CONFIG_HOME", filepath.Join(env.WorkDir, "xdg"))
		env.Setenv("SSHC_LANG", "en")
		return nil
	}})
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
				var v errorPayload
				if json.Unmarshal([]byte(out), &v) != nil || v.Error.Code != tc.code || diag != "" {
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
