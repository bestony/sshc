package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/bestony/sshc/internal/askpass"
	"github.com/bestony/sshc/internal/hosts"
	"github.com/bestony/sshc/internal/schema"
	"github.com/bestony/sshc/internal/terminal"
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
func TestCustomConfigWriteSupport(t *testing.T) {
	home := isolateCleanEnv(t)
	cleanColorEnv(t)
	t.Setenv("XDG_CONFIG_HOME", "")

	// Custom config supports add/set/unset/cp/rename/rm/undo via --config, SSHC_CONFIG, and config.toml;
	// dry-run performs zero writes, and add creates missing parent dirs (0700) and file (0600).
	for _, source := range []string{"flag", "env", "file"} {
		t.Run(source, func(t *testing.T) {
			subHome := t.TempDir()
			t.Setenv("HOME", subHome)
			t.Setenv("USERPROFILE", subHome)
			t.Setenv("XDG_CONFIG_HOME", "")
			t.Setenv("XDG_STATE_HOME", filepath.Join(subHome, "state"))
			t.Setenv("SSHC_CONFIG", "")

			cfg := filepath.Join(subHome, "work dir", "custom cfg")
			var extra []string
			switch source {
			case "flag":
				extra = []string{"--config", cfg}
			case "env":
				t.Setenv("SSHC_CONFIG", cfg)
			case "file":
				cfgDir := filepath.Join(subHome, ".config", "sshc")
				if err := os.MkdirAll(cfgDir, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(cfgDir, "config.toml"), []byte("config = \"~/work dir/custom cfg\"\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}

			// Missing custom config: read-only / non-creating write fails with read_failed (1) without creating file.
			outSetMiss, diagSetMiss, codeSetMiss := invoke(append([]string{"set", "demo", "Port", "2222", "--json"}, extra...)...)
			if codeSetMiss != 1 || diagSetMiss != "" || !strings.Contains(outSetMiss, `"read_failed"`) {
				t.Fatalf("missing custom config set: code=%d out=%q diag=%q", codeSetMiss, outSetMiss, diagSetMiss)
			}
			if _, err := os.Stat(cfg); !os.IsNotExist(err) {
				t.Fatalf("failed set created %s", cfg)
			}

			// add --dry-run previews without creating file or parent dir.
			outDry, diagDry, codeDry := invoke(append([]string{"add", "demo", "--hostname", "10.0.0.1", "--dry-run", "--json"}, extra...)...)
			if codeDry != 0 || diagDry != "" || !strings.Contains(outDry, `"changed":false`) {
				t.Fatalf("add --dry-run: code=%d out=%q diag=%q", codeDry, outDry, diagDry)
			}
			if _, err := os.Stat(filepath.Dir(cfg)); !os.IsNotExist(err) {
				t.Fatalf("add --dry-run created parent dir")
			}

			// add creates missing custom config with 0700 dir / 0600 file and never creates ~/.ssh.
			outAdd, diagAdd, codeAdd := invoke(append([]string{"add", "demo", "--hostname", "10.0.0.1", "--no-verify", "--json"}, extra...)...)
			if codeAdd != 0 || diagAdd != "" || !strings.Contains(outAdd, `"changed":true`) {
				t.Fatalf("add: code=%d out=%q diag=%q", codeAdd, outAdd, diagAdd)
			}
			if runtime.GOOS != "windows" {
				if st, err := os.Stat(filepath.Dir(cfg)); err != nil || st.Mode().Perm() != 0700 {
					t.Fatalf("dir mode = %v (%v), want 0700", st.Mode().Perm(), err)
				}
				if st, err := os.Stat(cfg); err != nil || st.Mode().Perm() != 0600 {
					t.Fatalf("file mode = %v (%v), want 0600", st.Mode().Perm(), err)
				}
			}
			if _, err := os.Stat(filepath.Join(subHome, ".ssh")); !os.IsNotExist(err) {
				t.Fatalf("custom config add unexpectedly created ~/.ssh")
			}

			// set, cp, rename, unset, rm, undo all work on custom config.
			for _, step := range [][]string{
				{"set", "demo", "Port", "2222", "--no-verify", "--json"},
				{"cp", "demo", "demo2", "--no-verify", "--json"},
				{"rename", "demo2", "demo3", "--no-verify", "--json"},
				{"unset", "demo", "Port", "--no-verify", "--json"},
				{"rm", "demo3", "--yes", "--no-verify", "--json"},
				{"undo", "--no-verify", "--json"},
			} {
				o, d, c := invoke(append(step, extra...)...)
				if c != 0 || d != "" || !strings.Contains(o, `"ok":true`) {
					t.Fatalf("step %v: code=%d out=%q diag=%q", step, c, o, d)
				}
			}
		})
	}
	_ = home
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
	if codeAdd != 0 || diagAdd != "" || !strings.Contains(outAdd, `"changed":true`) || !strings.Contains(outAdd, `"code":"verify_skipped"`) {
		t.Fatalf("add without ssh: code=%d out=%q diag=%q", codeAdd, outAdd, diagAdd)
	}
	outSet, diagSet, codeSet := invoke("set", "web-1", "Port", "2222", "--json")
	if codeSet != 0 || diagSet != "" || !strings.Contains(outSet, `"changed":true`) || !strings.Contains(outSet, `"code":"verify_skipped"`) {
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

	// 3. Undo twice restores exact original bytes byte-for-byte (with verify_skipped warning when ssh is absent).
	if _, diag, code := invoke("undo"); code != 0 || !strings.Contains(diag, "verify_skipped") {
		t.Fatalf("first undo failed: code=%d diag=%q", code, diag)
	}
	if _, diag, code := invoke("undo"); code != 0 || !strings.Contains(diag, "verify_skipped") {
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

type fakeFDReader struct {
	io.Reader
	fd uintptr
}

func (f fakeFDReader) Fd() uintptr { return f.fd }

type fakeFDWriter struct {
	bytes.Buffer
	fd uintptr
}

func (f *fakeFDWriter) Fd() uintptr { return f.fd }

func TestInteractiveConnectNonTTYNoBlockAndValidation(t *testing.T) {
	home := isolateCleanEnv(t)
	cleanColorEnv(t)
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sshDir, "config"), []byte("# sshc: tags=prod group=work\nHost web-1\n  HostName 10.0.0.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Open pipe stdin (never written or closed until call returns) must fail immediately with exit 2 without blocking.
	pr, pw := io.Pipe()
	defer pw.Close()
	defer pr.Close()

	done := make(chan struct{})
	var outBuf, errBuf bytes.Buffer
	var code int
	go func() {
		defer close(done)
		code = runWithConfig([]string{"--lang", "en", "connect"}, &outBuf, &errBuf, runConfig{
			stdin:       pr,
			getenv:      mapEnv(map[string]string{"HOME": home, "USERPROFILE": home, "NO_COLOR": "1"}),
			userHomeDir: func() (string, error) { return home, nil },
		})
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("alias-less connect blocked waiting on non-TTY stdin")
	}
	if code != 2 || outBuf.String() != "" || !strings.Contains(errBuf.String(), "terminal") || strings.Contains(errBuf.String(), "\x1b") {
		t.Fatalf("non-TTY stdin: code=%d out=%q err=%q", code, outBuf.String(), errBuf.String())
	}

	// 2. Non-TTY stdout (even when stdin is TTY) must fail immediately with exit 2 in both EN and zh-CN.
	ttyIn := fakeFDReader{Reader: pr, fd: 101}
	nonTTYOut := &fakeFDWriter{fd: 102}
	proberInOnly := terminal.NewProber(func(fd int) bool { return fd == 101 }, func(uintptr) bool { return false }, nil, nil)
	for _, tc := range []struct {
		lang string
		want string
	}{
		{"en", "stdin and stdout"},
		{"zh-CN", "stdin 和 stdout"},
	} {
		nonTTYOut.Reset()
		var diag bytes.Buffer
		c := runWithConfig([]string{"--lang", tc.lang, "connect", "--tag", "prod", "--", "-L", "8080:localhost:80"}, nonTTYOut, &diag, runConfig{
			stdin:       ttyIn,
			getenv:      mapEnv(map[string]string{"HOME": home, "USERPROFILE": home, "NO_COLOR": "1"}),
			userHomeDir: func() (string, error) { return home, nil },
			streamOpts:  ui.StreamOptions{Prober: proberInOnly},
		})
		if c != 2 || nonTTYOut.String() != "" || !strings.Contains(diag.String(), tc.want) || strings.Contains(diag.String(), "\x1b") {
			t.Fatalf("non-TTY stdout (%s): code=%d out=%q diag=%q", tc.lang, c, nonTTYOut.String(), diag.String())
		}
	}

	// 3. Windows Git Bash (mintty)/Cygwin returns invalid_usage (2) with winpty/native terminal hint.
	proberMintty := terminal.NewProber(func(int) bool { return false }, func(uintptr) bool { return true }, nil, nil)
	for _, tc := range []struct {
		lang string
		want string
	}{
		{"en", "winpty"},
		{"zh-CN", "winpty"},
	} {
		var wOut, wDiag bytes.Buffer
		c := runWithConfig([]string{"--lang", tc.lang, "connect"}, &wOut, &wDiag, runConfig{
			stdin:       fakeFDReader{Reader: pr, fd: 101},
			getenv:      mapEnv(map[string]string{"HOME": home, "USERPROFILE": home, "NO_COLOR": "1"}),
			userHomeDir: func() (string, error) { return home, nil },
			streamOpts:  ui.StreamOptions{Prober: proberMintty, GOOS: "windows"},
		})
		if c != 2 || wOut.String() != "" || !strings.Contains(wDiag.String(), tc.want) {
			t.Fatalf("mintty (%s): code=%d out=%q diag=%q", tc.lang, c, wOut.String(), wDiag.String())
		}
	}

	// 4. JSON output modes (--json, --output json, SSHC_OUTPUT=json) reject alias-less connect with invalid_usage (2) to stdout.
	bothTTY := terminal.NewProber(func(int) bool { return true }, func(uintptr) bool { return false }, nil, nil)
	for _, tc := range []struct {
		name string
		args []string
		env  map[string]string
	}{
		{"flag --json", []string{"--lang", "en", "connect", "--json"}, nil},
		{"flag --output json", []string{"--lang", "zh-CN", "--output", "json", "connect", "--tag", "prod"}, nil},
		{"env SSHC_OUTPUT=json", []string{"--lang", "en", "connect"}, map[string]string{"SSHC_OUTPUT": "json"}},
	} {
		env := map[string]string{"HOME": home, "USERPROFILE": home}
		for k, v := range tc.env {
			env[k] = v
		}
		ttyOut := &fakeFDWriter{fd: 102}
		var diag bytes.Buffer
		c := runWithConfig(tc.args, ttyOut, &diag, runConfig{
			stdin:       fakeFDReader{Reader: pr, fd: 101},
			getenv:      mapEnv(env),
			userHomeDir: func() (string, error) { return home, nil },
			streamOpts:  ui.StreamOptions{Prober: bothTTY},
		})
		if c != 2 || diag.String() != "" || strings.Contains(ttyOut.String(), "\x1b") {
			t.Fatalf("%s: code=%d out=%q diag=%q", tc.name, c, ttyOut.String(), diag.String())
		}
		var payload schema.Envelope[struct{}]
		if err := json.Unmarshal(ttyOut.Bytes(), &payload); err != nil || payload.Schema != "sshc/v1" || payload.OK || payload.Error == nil || payload.Error.Code != "invalid_usage" {
			t.Fatalf("%s: unexpected JSON payload %q err=%v", tc.name, ttyOut.String(), err)
		}
	}

	// 5. Explicit alias combined with --tag or --group returns invalid_usage (2).
	for _, args := range [][]string{
		{"--lang", "en", "connect", "web-1", "--tag", "prod"},
		{"--lang", "zh-CN", "connect", "web-1", "--group", "work"},
	} {
		out, diag, c := invoke(args...)
		if c != 2 || out != "" || diag == "" {
			t.Fatalf("%v: code=%d out=%q diag=%q", args, c, out, diag)
		}
	}

	// 6. Invalid --tag / --group values return invalid_value (2).
	for _, args := range [][]string{
		{"--lang", "en", "connect", "--tag", ""},
		{"--lang", "en", "connect", "--tag", "   "},
		{"--lang", "en", "connect", "--tag", "a,b"},
		{"--lang", "en", "connect", "--tag", "bad\nline"},
		{"--lang", "zh-CN", "connect", "--group", ""},
		{"--lang", "zh-CN", "connect", "--group", "bad\x00group"},
	} {
		out, diag, c := invoke(args...)
		if c != 2 || out != "" || diag == "" {
			t.Fatalf("%v: code=%d out=%q diag=%q", args, c, out, diag)
		}
	}

	// 7. connect --help documents optional [ALIAS] and --tag / --group in both EN and zh-CN and JSON.
	for _, tc := range []struct {
		args []string
		want []string
	}{
		{[]string{"--lang", "en", "connect", "--help"}, []string{"connect [ALIAS]", "--tag", "--group"}},
		{[]string{"--lang", "zh-CN", "connect", "--help"}, []string{"connect [ALIAS]", "--tag", "--group", "预筛选"}},
		{[]string{"--lang", "en", "connect", "--help", "--json"}, []string{`"name":"connect"`, `"--tag"`, `"--group"`}},
	} {
		out, diag, c := invoke(tc.args...)
		if c != 0 || diag != "" {
			t.Fatalf("%v: code=%d diag=%q out=%q", tc.args, c, diag, out)
		}
		for _, needle := range tc.want {
			if !strings.Contains(out, needle) {
				t.Fatalf("%v missing %q in:\n%s", tc.args, needle, out)
			}
		}
	}
}

func TestInteractiveConnectZeroHostsEmptyFilterAndReadErrors(t *testing.T) {
	bothTTY := terminal.NewProber(func(int) bool { return true }, func(uintptr) bool { return false }, nil, nil)
	pr, pw := io.Pipe()
	defer pw.Close()
	defer pr.Close()

	runTTY := func(home string, args ...string) (string, string, int) {
		ttyOut := &fakeFDWriter{fd: 102}
		var diag bytes.Buffer
		c := runWithConfig(args, ttyOut, &diag, runConfig{
			stdin:       fakeFDReader{Reader: pr, fd: 101},
			getenv:      mapEnv(map[string]string{"HOME": home, "USERPROFILE": home, "NO_COLOR": "1", "XDG_CONFIG_HOME": filepath.Join(home, "xdg-cfg"), "XDG_STATE_HOME": filepath.Join(home, "xdg-state")}),
			userHomeDir: func() (string, error) { return home, nil },
			streamOpts:  ui.StreamOptions{Prober: bothTTY},
		})
		return ttyOut.String(), diag.String(), c
	}

	// 1. Missing default ~/.ssh/config -> host_not_found (1), hints sshc add, creates zero files/dirs.
	emptyHome := t.TempDir()
	for _, tc := range []struct {
		lang string
		want string
	}{
		{"en", "sshc add"},
		{"zh-CN", "sshc add"},
	} {
		out, diag, c := runTTY(emptyHome, "--lang", tc.lang, "connect")
		if c != 1 || out != "" || !strings.Contains(diag, tc.want) || strings.Contains(diag, "\x1b") {
			t.Fatalf("missing default config (%s): code=%d out=%q diag=%q", tc.lang, c, out, diag)
		}
	}
	if entries, err := os.ReadDir(emptyHome); err != nil || len(entries) != 0 {
		t.Fatalf("empty home mutated: entries=%v err=%v", entries, err)
	}

	// 2. Config with only Host * pattern block -> host_not_found (1) and hints sshc add.
	patHome := t.TempDir()
	if err := os.MkdirAll(filepath.Join(patHome, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(patHome, ".ssh", "config"), []byte("Host *\n  User ops\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "zh-CN"} {
		out, diag, c := runTTY(patHome, "--lang", lang, "connect")
		if c != 1 || out != "" || !strings.Contains(diag, "sshc add") {
			t.Fatalf("pattern-only config (%s): code=%d out=%q diag=%q", lang, c, out, diag)
		}
	}

	// 3. Hosts exist, but --tag / --group filter matches 0 hosts -> host_not_found (1).
	cfgHome := t.TempDir()
	if err := os.MkdirAll(filepath.Join(cfgHome, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgHome, ".ssh", "config"), []byte("# sshc: tags=prod group=work\nHost web-1\n  HostName 10.0.0.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		lang string
		args []string
		want string
	}{
		{"en", []string{"connect", "--tag", "nope"}, "--tag/--group"},
		{"zh-CN", []string{"connect", "--group", "nope"}, "--tag/--group"},
	} {
		out, diag, c := runTTY(cfgHome, append([]string{"--lang", tc.lang}, tc.args...)...)
		if c != 1 || out != "" || !strings.Contains(diag, tc.want) {
			t.Fatalf("empty pre-filter (%s): code=%d out=%q diag=%q", tc.lang, c, out, diag)
		}
	}

	// 4. Config syntax error or explicit missing --config -> read_failed (1) before picker opens.
	badCfg := filepath.Join(cfgHome, "broken")
	if err := os.WriteFile(badCfg, []byte("Host bad\n  User \"unterminated\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{badCfg, filepath.Join(cfgHome, "missing")} {
		out, diag, c := runTTY(cfgHome, "--lang", "en", "--config", path, "connect")
		if c != 1 || out != "" || !strings.Contains(diag, "Cannot access SSH client or configuration") {
			t.Fatalf("bad config %s: code=%d out=%q diag=%q", path, c, out, diag)
		}
	}
}

func TestConnectAskpassEnvInjectionAndOldOpenSSHWarning(t *testing.T) {
	home := isolateCleanEnv(t)
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(sshDir, "config")
	cfg := "# sshc: auth=password\nHost pw-box\n  HostName 10.1.2.3\n  User admin\n\n" +
		"Host key-box\n  HostName 10.1.2.4\n  User deploy\n"
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	binDir := t.TempDir()
	suffix := ""
	if runtime.GOOS == "windows" {
		suffix = ".exe"
	}
	build := exec.Command("go", "build", "-o", filepath.Join(binDir, "ssh"+suffix), "./testdata/fake_ssh.go")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build fake_ssh: %v\n%s", err, string(out))
	}
	t.Setenv("PATH", binDir)
	t.Setenv("ECHO_ASKPASS_ENV", "1")
	t.Setenv("ECHO_SSHC_CONFIG", "1")
	t.Setenv("SSH_ASKPASS", "/old/askpass")
	t.Setenv("SSH_ASKPASS_REQUIRE", "never")
	t.Setenv("SSHC_ASKPASS_SESSION", "")

	fakeSelf := filepath.Join(binDir, "sshc-self"+suffix)

	// 1. OpenSSH 9.6 + auth=password -> injects SSH_ASKPASS, SSH_ASKPASS_REQUIRE=force, unique SSHC_ASKPASS_SESSION, parent env untouched.
	var out1, err1 bytes.Buffer
	code1 := runWithConfig([]string{"--config", cfgPath, "connect", "pw-box"}, &out1, &err1, runConfig{
		userHomeDir:       func() (string, error) { return home, nil },
		askpassExecutable: func() (string, error) { return fakeSelf, nil },
		detectSSHVersion: func(context.Context) (hosts.OpenSSHVersion, bool) {
			return hosts.OpenSSHVersion{Major: 9, Minor: 6}, true
		},
	})
	if code1 != 0 {
		t.Fatalf("connect pw-box 9.6 failed: code=%d out=%q err=%q", code1, out1.String(), err1.String())
	}
	if !strings.Contains(err1.String(), "SSH_ASKPASS="+fakeSelf) ||
		!strings.Contains(err1.String(), "SSH_ASKPASS_REQUIRE="+askpass.RequireValue) ||
		!strings.Contains(err1.String(), "SSHC_CONFIG="+cfgPath) {
		t.Fatalf("expected injected askpass env, got stderr=%q", err1.String())
	}
	if strings.Contains(err1.String(), "SSHC_ASKPASS_SESSION=\n") {
		t.Fatalf("expected non-empty SSHC_ASKPASS_SESSION, got stderr=%q", err1.String())
	}
	if os.Getenv("SSH_ASKPASS") != "/old/askpass" || os.Getenv("SSH_ASKPASS_REQUIRE") != "never" {
		t.Fatal("parent process environment was mutated")
	}

	// 2. OpenSSH 8.1 + auth=password -> emits bilingual ssh_too_old warning and does NOT inject askpass env.
	for _, tc := range []struct {
		lang string
		want string
	}{
		{"en", "OpenSSH 8.1 is older than 8.4"},
		{"zh-CN", "本机 OpenSSH 8.1 低于 8.4"},
	} {
		var outOld, errOld bytes.Buffer
		t.Setenv("SSH_ASKPASS", "")
		t.Setenv("SSH_ASKPASS_REQUIRE", "")
		codeOld := runWithConfig([]string{"--lang", tc.lang, "connect", "pw-box"}, &outOld, &errOld, runConfig{
			userHomeDir:       func() (string, error) { return home, nil },
			askpassExecutable: func() (string, error) { return fakeSelf, nil },
			detectSSHVersion: func(context.Context) (hosts.OpenSSHVersion, bool) {
				return hosts.OpenSSHVersion{Major: 8, Minor: 1}, true
			},
		})
		if codeOld != 0 {
			t.Fatalf("connect pw-box 8.1 (%s) failed: code=%d err=%q", tc.lang, codeOld, errOld.String())
		}
		if !strings.Contains(errOld.String(), tc.want) || !strings.Contains(errOld.String(), "ssh_too_old") {
			t.Fatalf("missing ssh_too_old warning (%s): %q", tc.lang, errOld.String())
		}
		if !strings.Contains(errOld.String(), "SSH_ASKPASS=\nSSH_ASKPASS_REQUIRE=\nSSHC_ASKPASS_SESSION=\n") {
			t.Fatalf("old OpenSSH must not inject askpass env (%s): %q", tc.lang, errOld.String())
		}
	}

	// 3. Non-auth=password host on OpenSSH 8.1 -> no injection and no warning.
	t.Setenv("SSH_ASKPASS", "")
	t.Setenv("SSH_ASKPASS_REQUIRE", "")
	var outKey, errKey bytes.Buffer
	codeKey := runWithConfig([]string{"--lang", "en", "connect", "key-box"}, &outKey, &errKey, runConfig{
		userHomeDir:       func() (string, error) { return home, nil },
		askpassExecutable: func() (string, error) { return fakeSelf, nil },
		detectSSHVersion: func(context.Context) (hosts.OpenSSHVersion, bool) {
			return hosts.OpenSSHVersion{Major: 8, Minor: 1}, true
		},
	})
	if codeKey != 0 {
		t.Fatalf("connect key-box 8.1 failed: code=%d err=%q", codeKey, errKey.String())
	}
	if strings.Contains(errKey.String(), "ssh_too_old") || !strings.Contains(errKey.String(), "SSH_ASKPASS=\nSSH_ASKPASS_REQUIRE=\nSSHC_ASKPASS_SESSION=\n") {
		t.Fatalf("key-box should not warn or inject askpass env: %q", errKey.String())
	}
}

func TestConnectAndCmdWithConfiguredSSH(t *testing.T) {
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
	if err := os.WriteFile(filepath.Join(sshDir, "config"), []byte("Host db\n  HostName db.internal\n  Port 2222\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Build fake ssh into a spaced directory under home so ~/ expansion & space quoting are tested.
	binDir := filepath.Join(home, "my tools")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	suffix := ""
	if runtime.GOOS == "windows" {
		suffix = ".exe"
	}
	fakeSSH := filepath.Join(binDir, "custom-ssh"+suffix)
	build := exec.Command("go", "build", "-o", fakeSSH, "./testdata/fake_ssh.go")
	if b, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build fake_ssh: %v %s", err, b)
	}

	// Empty PATH proves connect uses config.toml's custom ssh path rather than PATH.
	t.Setenv("PATH", "")
	configToml := filepath.Join(sshcDir, "config.toml")
	tildeVal := "~/my tools/custom-ssh" + suffix
	if err := os.WriteFile(configToml, []byte("ssh = "+strconv.Quote(tildeVal)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. connect invokes configured custom ssh.
	out, diag, code := invoke("--lang", "en", "connect", "db", "--", "-v")
	if code != 0 || diag != "" {
		t.Fatalf("connect custom ssh: code=%d out=%q diag=%q", code, out, diag)
	}
	var gotArgs []string
	if err := json.Unmarshal([]byte(out), &gotArgs); err != nil || len(gotArgs) != 2 || gotArgs[0] != "db" || gotArgs[1] != "-v" {
		t.Fatalf("connect custom ssh args = %q (err=%v)", out, err)
	}

	// 2. cmd & cmd --expand render the expanded custom ssh path in text & JSON.
	for _, args := range [][]string{{"cmd", "db", "--json"}, {"cmd", "db", "--expand", "--json"}} {
		out, diag, code = invoke(args...)
		if code != 0 || diag != "" {
			t.Fatalf("%v: code=%d out=%q diag=%q", args, code, out, diag)
		}
		var env schema.Envelope[schema.CmdData]
		if err := json.Unmarshal([]byte(out), &env); err != nil || !env.OK || env.Data == nil || len(env.Data.Argv) == 0 || env.Data.Argv[0] != fakeSSH {
			t.Fatalf("%v: argv[0]=%v want %q (raw=%q err=%v)", args, env.Data, fakeSSH, out, err)
		}
		if !strings.Contains(env.Data.Command, fakeSSH) {
			t.Fatalf("%v: command=%q missing %q", args, env.Data.Command, fakeSSH)
		}
	}

	// 3. Missing configured ssh returns exit 127 naming config.toml's ssh setting in EN and ZH.
	missingPath := filepath.Join(home, "no-such-ssh")
	if err := os.WriteFile(configToml, []byte("ssh = "+strconv.Quote(missingPath)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		lang  string
		wants []string
	}{
		{"en", []string{missingPath, "ssh", "config.toml"}},
		{"zh-CN", []string{missingPath, "ssh", "config.toml"}},
	} {
		out, diag, code = invoke("--lang", tc.lang, "connect", "db")
		if code != 127 || out != "" {
			t.Fatalf("connect missing custom ssh (%s): code=%d out=%q diag=%q", tc.lang, code, out, diag)
		}
		for _, want := range tc.wants {
			if !strings.Contains(diag, want) {
				t.Fatalf("connect missing custom ssh (%s) diag=%q missing %q", tc.lang, diag, want)
			}
		}
	}

	// 4. Invalid ssh type in config.toml warns and falls back to default PATH ssh.
	if err := os.WriteFile(configToml, []byte("ssh = 123\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, diag, code = invoke("--lang", "en", "connect", "db")
	if code != 127 || out != "" || !strings.Contains(diag, "config.toml") || !strings.Contains(diag, "System ssh not found in PATH") {
		t.Fatalf("invalid ssh fallback: code=%d out=%q diag=%q", code, out, diag)
	}
}

func TestConnectIgnoresConfigTOMLOutputJSON(t *testing.T) {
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
	if err := os.WriteFile(filepath.Join(sshDir, "config"), []byte("Host web\n  HostName 10.0.1.20\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	suffix := ""
	if runtime.GOOS == "windows" {
		suffix = ".exe"
	}
	fakeSSH := filepath.Join(t.TempDir(), "fake-connect-ssh"+suffix)
	if b, err := exec.Command("go", "build", "-o", fakeSSH, "./testdata/fake_ssh.go").CombinedOutput(); err != nil {
		t.Fatalf("build fake_ssh: %v %s", err, b)
	}
	configToml := filepath.Join(sshcDir, "config.toml")
	if err := os.WriteFile(configToml, []byte("output = \"json\"\ncolor = \"always\"\nssh = "+strconv.Quote(fakeSSH)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Acceptance 3: `sshc connect web` (and `-- --json` passthrough) succeeds without "unsupported JSON".
	out, diag, code := invoke("--lang", "en", "connect", "web")
	if code != 0 || diag != "" {
		t.Fatalf("connect web with config.toml output=json: code=%d out=%q diag=%q", code, out, diag)
	}
	var gotArgs []string
	if err := json.Unmarshal([]byte(out), &gotArgs); err != nil || len(gotArgs) != 1 || gotArgs[0] != "web" {
		t.Fatalf("connect web args = %q (err=%v)", out, err)
	}

	outPass, diagPass, codePass := invoke("--lang", "zh-CN", "connect", "web", "--", "--json")
	if codePass != 0 || diagPass != "" {
		t.Fatalf("connect web -- --json with config.toml output=json: code=%d out=%q diag=%q", codePass, outPass, diagPass)
	}
	if err := json.Unmarshal([]byte(outPass), &gotArgs); err != nil || len(gotArgs) != 2 || gotArgs[0] != "web" || gotArgs[1] != "--json" {
		t.Fatalf("connect web -- --json args = %q (err=%v)", outPass, err)
	}

	// Connect errors (missing host, non-TTY alias-less connect, unknown flag) stay text on stderr (with color policy intact).
	missOut, missDiag, missCode := invoke("--lang", "en", "connect", "missing")
	if missCode != 1 || missOut != "" || missDiag == "" || !strings.Contains(missDiag, "\x1b[") {
		t.Fatalf("connect missing with config.toml output=json+color=always: code=%d out=%q diag=%q", missCode, missOut, missDiag)
	}
	pickerOut, pickerDiag, pickerCode := invoke("--lang", "en", "connect")
	if pickerCode != 2 || pickerOut != "" || pickerDiag == "" || strings.Contains(pickerDiag, "JSON") {
		t.Fatalf("non-tty alias-less connect with config.toml output=json: code=%d out=%q diag=%q", pickerCode, pickerOut, pickerDiag)
	}
	badFlagOut, badFlagDiag, badFlagCode := invoke("--lang", "en", "connect", "--bogus")
	if badFlagCode != 2 || badFlagOut != "" || badFlagDiag == "" {
		t.Fatalf("connect --bogus with config.toml output=json: code=%d out=%q diag=%q", badFlagCode, badFlagOut, badFlagDiag)
	}

	// Explicit --json, --output json, or SSHC_OUTPUT=json still rejects connect with invalid_usage (exit 2) JSON on stdout.
	for _, tc := range []struct {
		name string
		args []string
		env  string
	}{
		{"flag_json", []string{"--lang", "en", "connect", "web", "--json"}, ""},
		{"flag_output_json", []string{"--lang", "en", "--output", "json", "connect", "web"}, ""},
		{"env_sshc_output_json", []string{"--lang", "en", "connect", "web"}, "json"},
	} {
		t.Setenv("SSHC_OUTPUT", tc.env)
		jOut, jDiag, jCode := invoke(tc.args...)
		var payload schema.Envelope[struct{}]
		if jCode != 2 || jDiag != "" || strings.Contains(jOut, "\x1b") ||
			json.Unmarshal([]byte(jOut), &payload) != nil || payload.Schema != "sshc/v1" || payload.OK || payload.Error == nil || payload.Error.Code != "invalid_usage" {
			t.Fatalf("%s: code=%d diag=%q out=%q", tc.name, jCode, jDiag, jOut)
		}
	}

	// --output text overrides SSHC_OUTPUT=json and restores normal connect.
	t.Setenv("SSHC_OUTPUT", "json")
	ovOut, ovDiag, ovCode := invoke("--lang", "en", "--output", "text", "connect", "web")
	if ovCode != 0 || ovDiag != "" {
		t.Fatalf("SSHC_OUTPUT=json with --output text connect web: code=%d out=%q diag=%q", ovCode, ovOut, ovDiag)
	}
}
