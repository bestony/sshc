package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bestony/sshc/internal/hosts"
	"github.com/bestony/sshc/internal/schema"
)

const fakeVerifySSHSource = `package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

type invocation struct {
	Args []string ` + "`json:\"args\"`" + `
}

func main() {
	if logPath := os.Getenv("FAKE_SSH_LOG"); logPath != "" {
		f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err == nil {
			_ = json.NewEncoder(f).Encode(invocation{Args: os.Args[1:]})
			_ = f.Close()
		}
	}

	switch os.Getenv("FAKE_SSH_MODE") {
	case "reject":
		if msg := os.Getenv("FAKE_SSH_STDERR"); msg != "" {
			fmt.Fprint(os.Stderr, msg)
		} else {
			fmt.Fprintln(os.Stderr, "config line 1: Bad configuration option: bad")
		}
		os.Exit(255)
	case "sleep":
		ms := 5000
		if raw := os.Getenv("FAKE_SSH_SLEEP_MS"); raw != "" {
			if v, err := strconv.Atoi(raw); err == nil && v > 0 {
				ms = v
			}
		}
		time.Sleep(time.Duration(ms) * time.Millisecond)
		os.Exit(0)
	case "sabotage_target_dir":
		if target := os.Getenv("FAKE_SSH_SABOTAGE_PATH"); target != "" {
			_ = os.Remove(target)
			_ = os.MkdirAll(target, 0o700)
			_ = os.WriteFile(filepath.Join(target, "blocker.txt"), []byte("block rollback"), 0o600)
		}
		if msg := os.Getenv("FAKE_SSH_STDERR"); msg != "" {
			fmt.Fprint(os.Stderr, msg)
		} else {
			fmt.Fprintln(os.Stderr, "config line 2: Bad configuration option: sabotaged")
		}
		os.Exit(255)
	default:
		os.Exit(0)
	}
}
`

type fakeSSHInvocation struct {
	Args []string `json:"args"`
}

func buildFakeVerifySSH(t *testing.T) (binDir string, binPath string) {
	t.Helper()
	srcDir := t.TempDir()
	srcFile := filepath.Join(srcDir, "main.go")
	if err := os.WriteFile(srcFile, []byte(fakeVerifySSHSource), 0o600); err != nil {
		t.Fatalf("write fake ssh source: %v", err)
	}
	binDir = t.TempDir()
	binName := "ssh"
	if runtime.GOOS == "windows" {
		binName = "ssh.exe"
	}
	binPath = filepath.Join(binDir, binName)
	cmd := exec.Command("go", "build", "-o", binPath, srcFile)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build fake ssh: %v\n%s", err, string(out))
	}
	return binDir, binPath
}

func readFakeSSHLog(t *testing.T, logPath string) []fakeSSHInvocation {
	t.Helper()
	raw, err := os.ReadFile(logPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatalf("read fake ssh log %s: %v", logPath, err)
	}
	var calls []fakeSSHInvocation
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var inv fakeSSHInvocation
		if err := json.Unmarshal([]byte(line), &inv); err != nil {
			t.Fatalf("decode fake ssh log line %q: %v", line, err)
		}
		calls = append(calls, inv)
	}
	return calls
}

func runSubprocessSSHC(t *testing.T, bin string, home string, extraEnv map[string]string, args ...string) (stdout, stderr string, exitCode int) {
	t.Helper()
	overrides := map[string]string{
		"HOME":            home,
		"USERPROFILE":     home,
		"XDG_CONFIG_HOME": filepath.Join(home, "xdg-config"),
		"XDG_STATE_HOME":  filepath.Join(home, "xdg-state"),
		"SSHC_LANG":       "en",
	}
	for k, v := range extraEnv {
		overrides[k] = v
	}

	env := isolatedSubprocessEnv(t, overrides)
	if p, ok := extraEnv["PATH"]; ok {
		env = replaceOrAppendEnv(env, "PATH", p)
	}

	cmd := exec.Command(bin, args...)
	cmd.Env = env
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err := cmd.Run()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			exitCode = ee.ExitCode()
		} else {
			t.Fatalf("run %s %v: %v", bin, args, err)
		}
	}
	return outBuf.String(), errBuf.String(), exitCode
}

func replaceOrAppendEnv(env []string, key, value string) []string {
	prefix := strings.ToUpper(key) + "="
	out := make([]string, 0, len(env)+1)
	for _, kv := range env {
		if len(kv) >= len(prefix) && strings.EqualFold(kv[:len(prefix)], prefix) {
			continue
		}
		out = append(out, kv)
	}
	out = append(out, key+"="+value)
	return out
}

func writeSSHFile(t *testing.T, path, content string) []byte {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	b := []byte(content)
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	return b
}

func TestPostWriteSSHVerifyE2E(t *testing.T) {
	if hosts.VerifyTimeout != 5*time.Second {
		t.Fatalf("hosts.VerifyTimeout = %v, want 5s", hosts.VerifyTimeout)
	}

	sshcBin := e2eBinary(t)
	fakeBinDir, fakeBinPath := buildFakeVerifySSH(t)

	// (1) set --force writing ssh-rejected option: byte-for-byte identical rollback, not in undo, exit 1, config_rejected with ssh stderr + line + restored notice.
	t.Run("1_set_force_rejected_real_and_fake_ssh", func(t *testing.T) {
		runRejectCase := func(t *testing.T, label string, pathEnv string, extraEnv map[string]string) {
			t.Helper()
			home := t.TempDir()
			cfgPath := filepath.Join(home, ".ssh", "config")
			// Use CRLF and user comments to verify byte-for-byte preservation on rollback.
			orig := writeSSHFile(t, cfgPath, "# top comment\r\nHost web\r\n    HostName 10.0.0.1\r\n    Port 22\r\n")

			baseEnv := map[string]string{"PATH": pathEnv}
			for k, v := range extraEnv {
				baseEnv[k] = v
			}

			// EN text mode
			baseEnv["SSHC_LANG"] = "en"
			out, diag, code := runSubprocessSSHC(t, sshcBin, home, baseEnv, "set", "web", "Port", "abc", "--force")
			if code != 1 || out != "" {
				t.Fatalf("%s EN text: code=%d out=%q diag=%q", label, code, out, diag)
			}
			if !strings.Contains(diag, "restored") || !strings.Contains(diag, "4") || !strings.Contains(strings.ToLower(diag), "abc") {
				t.Fatalf("%s EN text missing restored/line/ssh stderr: %q", label, diag)
			}
			got, err := os.ReadFile(cfgPath)
			if err != nil || !bytes.Equal(got, orig) {
				t.Fatalf("%s EN rollback not byte-for-byte identical: err=%v\ngot:  %q\nwant: %q", label, err, got, orig)
			}

			// ZH text mode
			baseEnv["SSHC_LANG"] = "zh-CN"
			out, diag, code = runSubprocessSSHC(t, sshcBin, home, baseEnv, "set", "web", "Port", "abc", "--force")
			if code != 1 || out != "" {
				t.Fatalf("%s ZH text: code=%d out=%q diag=%q", label, code, out, diag)
			}
			if !strings.Contains(diag, "已自动恢复") || !strings.Contains(diag, "4") || !strings.Contains(strings.ToLower(diag), "abc") {
				t.Fatalf("%s ZH text missing restored/line/ssh stderr: %q", label, diag)
			}

			// JSON mode
			baseEnv["SSHC_LANG"] = "en"
			jOut, jDiag, jCode := runSubprocessSSHC(t, sshcBin, home, baseEnv, "set", "web", "Port", "abc", "--force", "--json")
			if jCode != 1 || jDiag != "" {
				t.Fatalf("%s JSON: code=%d out=%q diag=%q", label, jCode, jOut, jDiag)
			}
			var env schema.Envelope[struct{}]
			if err := json.Unmarshal([]byte(jOut), &env); err != nil {
				t.Fatalf("%s decode JSON: %v (%q)", label, err, jOut)
			}
			if env.OK || env.Data != nil || env.Error == nil || env.Error.Code != "config_rejected" {
				t.Fatalf("%s unexpected JSON error envelope: %+v", label, env)
			}
			if !strings.Contains(env.Error.Message, "restored") || !strings.Contains(env.Error.Message, "4") || !strings.Contains(strings.ToLower(env.Error.Message), "abc") {
				t.Fatalf("%s JSON error message missing details: %q", label, env.Error.Message)
			}

			// Rejected writes must NEVER enter undo history.
			undoOut, undoDiag, undoCode := runSubprocessSSHC(t, sshcBin, home, baseEnv, "undo", "--json")
			if undoCode != 1 || undoDiag != "" {
				t.Fatalf("%s undo after rejected writes: code=%d out=%q diag=%q", label, undoCode, undoOut, undoDiag)
			}
			var undoEnv schema.Envelope[struct{}]
			if err := json.Unmarshal([]byte(undoOut), &undoEnv); err != nil || undoEnv.Error == nil || undoEnv.Error.Code != "nothing_to_undo" {
				t.Fatalf("%s expected nothing_to_undo, got %q (err=%v)", label, undoOut, err)
			}

			// File remains byte-for-byte identical.
			got, err = os.ReadFile(cfgPath)
			if err != nil || !bytes.Equal(got, orig) {
				t.Fatalf("%s final file mismatch: err=%v\ngot:  %q\nwant: %q", label, err, got, orig)
			}
		}

		// Deterministic fake ssh subtest (runs on all platforms).
		t.Run("fake_ssh", func(t *testing.T) {
			runRejectCase(t, "fake_ssh", fakeBinDir, map[string]string{
				"FAKE_SSH_MODE":   "reject",
				"FAKE_SSH_STDERR": "config line 4: Bad port 'abc'.\r\n",
			})
		})

		// Real OpenSSH subtest when system `ssh` is available.
		t.Run("real_openssh", func(t *testing.T) {
			realSSH, err := exec.LookPath("ssh")
			if err != nil {
				t.Skipf("real ssh not installed: %v", err)
			}
			runRejectCase(t, "real_openssh", filepath.Dir(realSSH), nil)
		})
	})

	// (2) Normal writes (single-file and two-file mv) invoke ssh ONLY ONCE extra with exact probe args.
	t.Run("2_normal_single_and_two_file_writes_invoke_ssh_once", func(t *testing.T) {
		home := t.TempDir()
		rootCfg := filepath.Join(home, ".ssh", "config")
		childCfg := filepath.Join(home, ".ssh", "conf.d", "work.conf")
		writeSSHFile(t, rootCfg, "Include conf.d/*.conf\n\nHost web\n    HostName 10.0.0.1\n    Port 22\n")
		writeSSHFile(t, childCfg, "Host db\n    HostName 10.0.0.2\n")

		assertSingleSSHCall := func(t *testing.T, label string, args ...string) {
			t.Helper()
			logPath := filepath.Join(t.TempDir(), "ssh.log")
			out, diag, code := runSubprocessSSHC(t, sshcBin, home, map[string]string{
				"PATH":          fakeBinDir,
				"FAKE_SSH_MODE": "ok",
				"FAKE_SSH_LOG":  logPath,
			}, args...)
			if code != 0 || diag != "" {
				t.Fatalf("%s (%v): code=%d out=%q diag=%q", label, args, code, out, diag)
			}
			calls := readFakeSSHLog(t, logPath)
			if len(calls) != 1 {
				t.Fatalf("%s (%v): ssh invocation count = %d, want 1 (%+v)", label, args, len(calls), calls)
			}
			wantArgs := []string{"-F", rootCfg, "-G", hosts.VerifyProbeHost}
			if !slices.Equal(calls[0].Args, wantArgs) {
				t.Fatalf("%s (%v): ssh args = %v, want %v", label, args, calls[0].Args, wantArgs)
			}
		}

		assertSingleSSHCall(t, "single_add", "add", "app", "--hostname", "10.0.0.3", "--port", "2222")
		assertSingleSSHCall(t, "single_set", "set", "app", "User", "deploy")
		assertSingleSSHCall(t, "two_file_mv", "mv", "app", "--file", childCfg)
		assertSingleSSHCall(t, "two_file_undo", "undo")
	})

	// (3) Missing ssh: add and other write commands exit 0 with verify_skipped warning (EN/ZH/JSON),
	// while connect/exec/tunnel still exit 127.
	t.Run("3_missing_ssh_writes_warn_while_connect_exec_tunnel_exit_127", func(t *testing.T) {
		home := t.TempDir()
		emptyPathDir := t.TempDir()
		rootCfg := filepath.Join(home, ".ssh", "config")
		writeSSHFile(t, rootCfg, "# sshc: tunnel.db=L:5432:localhost:5432\nHost base\n    HostName 10.0.0.1\n")

		// EN text add -> exit 0, verify_skipped on stderr.
		out, diag, code := runSubprocessSSHC(t, sshcBin, home, map[string]string{
			"PATH":      emptyPathDir,
			"SSHC_LANG": "en",
		}, "add", "web-en", "--hostname", "10.0.0.2")
		if code != 0 || !strings.Contains(diag, "verify_skipped") || out == "" {
			t.Fatalf("add EN without ssh: code=%d out=%q diag=%q", code, out, diag)
		}

		// ZH text set -> exit 0, verify_skipped in Chinese on stderr.
		out, diag, code = runSubprocessSSHC(t, sshcBin, home, map[string]string{
			"PATH":      emptyPathDir,
			"SSHC_LANG": "zh-CN",
		}, "set", "web-en", "Port", "2202")
		if code != 0 || !strings.Contains(diag, "verify_skipped") || !strings.Contains(diag, "已跳过写后校验") {
			t.Fatalf("set ZH without ssh: code=%d out=%q diag=%q", code, out, diag)
		}

		// JSON add -> exit 0, empty stderr, verify_skipped in top-level warnings.
		jOut, jDiag, jCode := runSubprocessSSHC(t, sshcBin, home, map[string]string{
			"PATH":      emptyPathDir,
			"SSHC_LANG": "en",
		}, "add", "web-json", "--hostname", "10.0.0.3", "--json")
		if jCode != 0 || jDiag != "" {
			t.Fatalf("add JSON without ssh: code=%d out=%q diag=%q", jCode, jOut, jDiag)
		}
		var addEnv schema.Envelope[schema.EditData]
		if err := json.Unmarshal([]byte(jOut), &addEnv); err != nil {
			t.Fatalf("decode add JSON: %v (%q)", err, jOut)
		}
		if !addEnv.OK || addEnv.Data == nil || !addEnv.Data.Changed || len(addEnv.Warnings) != 1 || addEnv.Warnings[0].Code != "verify_skipped" {
			t.Fatalf("unexpected add JSON envelope without ssh: %+v", addEnv)
		}

		// connect, exec, and tunnel still fail with exit 127 when ssh is missing.
		for _, tc := range []struct {
			name string
			args []string
		}{
			{"connect", []string{"connect", "base"}},
			{"exec", []string{"exec", "base", "--json", "--", "hostname"}},
			{"tunnel", []string{"tunnel", "base", "db"}},
		} {
			_, _, c := runSubprocessSSHC(t, sshcBin, home, map[string]string{
				"PATH":      emptyPathDir,
				"SSHC_LANG": "en",
			}, tc.args...)
			if c != 127 {
				t.Fatalf("%s without ssh: exit code = %d, want 127", tc.name, c)
			}
		}
	})

	// (4) Match exec gate: zero subprocesses + verify_skipped without allow_exec; runs once when allow_exec = true.
	t.Run("4_match_exec_gate_and_allow_exec_setting", func(t *testing.T) {
		home := t.TempDir()
		rootCfg := filepath.Join(home, ".ssh", "config")
		extraInc := filepath.Join(home, ".ssh", "inc-exec.conf")
		writeSSHFile(t, rootCfg, "Host web\n    HostName 10.0.0.1\n")
		writeSSHFile(t, extraInc, "Match exec \"touch should-never-run\"\n    User danger\n")

		// Even when Match exec is newly introduced via `include add`, post-write tree inspection catches it BEFORE launching ssh.
		logPath := filepath.Join(t.TempDir(), "ssh-match.log")
		jOut, jDiag, jCode := runSubprocessSSHC(t, sshcBin, home, map[string]string{
			"PATH":          fakeBinDir,
			"FAKE_SSH_MODE": "ok",
			"FAKE_SSH_LOG":  logPath,
			"SSHC_LANG":     "en",
		}, "include", "add", "inc-exec.conf", "--json")
		if jCode != 0 || jDiag != "" {
			t.Fatalf("include add Match exec: code=%d out=%q diag=%q", jCode, jOut, jDiag)
		}
		var incEnv schema.Envelope[schema.IncludeAddData]
		if err := json.Unmarshal([]byte(jOut), &incEnv); err != nil {
			t.Fatalf("decode include add JSON: %v (%q)", err, jOut)
		}
		if !incEnv.OK || len(incEnv.Warnings) != 1 || incEnv.Warnings[0].Code != "verify_skipped" {
			t.Fatalf("expected verify_skipped on newly included Match exec, got %+v", incEnv)
		}
		if calls := readFakeSSHLog(t, logPath); len(calls) != 0 {
			t.Fatalf("ssh was unexpectedly launched with Match exec and allow_exec=false: %+v", calls)
		}

		// Enable allow_exec = true via `sshc settings set allow_exec true`.
		setOut, setDiag, setCode := runSubprocessSSHC(t, sshcBin, home, map[string]string{
			"PATH":      fakeBinDir,
			"SSHC_LANG": "en",
		}, "settings", "set", "allow_exec", "true")
		if setCode != 0 || setDiag != "" {
			t.Fatalf("settings set allow_exec true: code=%d out=%q diag=%q", setCode, setOut, setDiag)
		}

		// Now subsequent write executes ssh -G once with zero warnings.
		logPath2 := filepath.Join(t.TempDir(), "ssh-allow.log")
		out, diag, code := runSubprocessSSHC(t, sshcBin, home, map[string]string{
			"PATH":          fakeBinDir,
			"FAKE_SSH_MODE": "ok",
			"FAKE_SSH_LOG":  logPath2,
			"SSHC_LANG":     "en",
		}, "add", "allowed-host", "--hostname", "10.0.0.8")
		if code != 0 || diag != "" {
			t.Fatalf("add with allow_exec=true: code=%d out=%q diag=%q", code, out, diag)
		}
		if calls := readFakeSSHLog(t, logPath2); len(calls) != 1 {
			t.Fatalf("expected 1 ssh call with allow_exec=true, got %d (%+v)", len(calls), calls)
		}
	})

	// (5) ssh -G timeout: keeps write, exits 0, emits verify_skipped, enters undo history.
	t.Run("5_ssh_timeout_keeps_write_warns_and_enters_undo", func(t *testing.T) {
		home := t.TempDir()
		cfgPath := filepath.Join(home, ".ssh", "config")
		orig := writeSSHFile(t, cfgPath, "Host web\n    HostName 10.0.0.1\n")

		t.Setenv("FAKE_SSH_MODE", "sleep")
		t.Setenv("FAKE_SSH_SLEEP_MS", "5000")
		t.Setenv("FAKE_SSH_LOG", "")

		envMap := map[string]string{
			"HOME":            home,
			"USERPROFILE":     home,
			"XDG_CONFIG_HOME": filepath.Join(home, "xdg-config"),
			"XDG_STATE_HOME":  filepath.Join(home, "xdg-state"),
			"SSHC_LANG":       "en",
		}

		var outBuf, errBuf bytes.Buffer
		code := runWithConfig([]string{"add", "slow-host", "--hostname", "10.0.0.9", "--json"}, &outBuf, &errBuf, runConfig{
			getenv:        mapEnv(envMap),
			userHomeDir:   func() (string, error) { return home, nil },
			verifyTimeout: 150 * time.Millisecond,
			verifyLookPath: func(bin string) (string, error) {
				return fakeBinPath, nil
			},
		})
		if code != 0 || errBuf.Len() != 0 {
			t.Fatalf("timeout add JSON: code=%d out=%q err=%q", code, outBuf.String(), errBuf.String())
		}
		var env schema.Envelope[schema.EditData]
		if err := json.Unmarshal(outBuf.Bytes(), &env); err != nil {
			t.Fatalf("decode timeout add JSON: %v (%q)", err, outBuf.String())
		}
		if !env.OK || env.Data == nil || !env.Data.Changed || len(env.Warnings) != 1 || env.Warnings[0].Code != "verify_skipped" {
			t.Fatalf("unexpected timeout add envelope: %+v", env)
		}

		// Write was NOT rolled back.
		after, err := os.ReadFile(cfgPath)
		if err != nil || !strings.Contains(string(after), "Host slow-host") {
			t.Fatalf("timeout write unexpectedly rolled back: err=%v content=%q", err, string(after))
		}

		// Write entered undo history and can be undone back to original bytes.
		var undoOut, undoErr bytes.Buffer
		undoCode := runWithConfig([]string{"undo", "--no-verify"}, &undoOut, &undoErr, runConfig{
			getenv:      mapEnv(envMap),
			userHomeDir: func() (string, error) { return home, nil },
		})
		if undoCode != 0 || undoErr.Len() != 0 {
			t.Fatalf("undo after timeout write: code=%d out=%q err=%q", undoCode, undoOut.String(), undoErr.String())
		}
		restored, err := os.ReadFile(cfgPath)
		if err != nil || !bytes.Equal(restored, orig) {
			t.Fatalf("undo did not restore original file: err=%v got=%q want=%q", err, restored, orig)
		}
	})

	// (6) Two-file mv rejected by ssh -G: restores BOTH existing files byte-for-byte, deletes newly created target, never enters undo.
	t.Run("6_mv_two_file_rejected_restores_both_and_skips_undo", func(t *testing.T) {
		t.Run("existing_target", func(t *testing.T) {
			home := t.TempDir()
			rootCfg := filepath.Join(home, ".ssh", "config")
			childCfg := filepath.Join(home, ".ssh", "conf.d", "work.conf")
			origRoot := writeSSHFile(t, rootCfg, "Include conf.d/*.conf\n\nHost web\n    HostName 10.0.0.1\n")
			origChild := writeSSHFile(t, childCfg, "Host db\n    HostName 10.0.0.2\n")

			jOut, jDiag, jCode := runSubprocessSSHC(t, sshcBin, home, map[string]string{
				"PATH":            fakeBinDir,
				"FAKE_SSH_MODE":   "reject",
				"FAKE_SSH_STDERR": childCfg + ": line 5: Bad configuration option: badopt\n",
				"SSHC_LANG":       "en",
			}, "mv", "web", "--file", childCfg, "--json")
			if jCode != 1 || jDiag != "" {
				t.Fatalf("mv rejected JSON: code=%d out=%q diag=%q", jCode, jOut, jDiag)
			}
			var env schema.Envelope[struct{}]
			if err := json.Unmarshal([]byte(jOut), &env); err != nil || env.OK || env.Error == nil || env.Error.Code != "config_rejected" {
				t.Fatalf("mv rejected unexpected envelope: %q err=%v", jOut, err)
			}
			if !strings.Contains(env.Error.Message, "restored") || !strings.Contains(env.Error.Message, "5") || !strings.Contains(env.Error.Message, "badopt") {
				t.Fatalf("mv rejected message missing details: %q", env.Error.Message)
			}

			gotRoot, _ := os.ReadFile(rootCfg)
			gotChild, _ := os.ReadFile(childCfg)
			if !bytes.Equal(gotRoot, origRoot) || !bytes.Equal(gotChild, origChild) {
				t.Fatalf("mv rollback mismatch:\nroot got=%q want=%q\nchild got=%q want=%q", gotRoot, origRoot, gotChild, origChild)
			}

			undoOut, _, undoCode := runSubprocessSSHC(t, sshcBin, home, map[string]string{"PATH": fakeBinDir}, "undo", "--json")
			var undoEnv schema.Envelope[struct{}]
			if undoCode != 1 || json.Unmarshal([]byte(undoOut), &undoEnv) != nil || undoEnv.Error == nil || undoEnv.Error.Code != "nothing_to_undo" {
				t.Fatalf("rejected mv entered undo: code=%d out=%q", undoCode, undoOut)
			}
		})

		t.Run("new_target_deleted_on_rollback", func(t *testing.T) {
			home := t.TempDir()
			rootCfg := filepath.Join(home, ".ssh", "config")
			newChild := filepath.Join(home, ".ssh", "conf.d", "brand-new.conf")
			if err := os.MkdirAll(filepath.Dir(newChild), 0o700); err != nil {
				t.Fatal(err)
			}
			origRoot := writeSSHFile(t, rootCfg, "Include conf.d/*.conf\n\nHost web\n    HostName 10.0.0.1\n")

			_, diag, code := runSubprocessSSHC(t, sshcBin, home, map[string]string{
				"PATH":            fakeBinDir,
				"FAKE_SSH_MODE":   "reject",
				"FAKE_SSH_STDERR": newChild + ": line 2: Bad configuration option: badnew\n",
				"SSHC_LANG":       "zh-CN",
			}, "mv", "web", "--file", newChild)
			if code != 1 || !strings.Contains(diag, "已自动恢复") || !strings.Contains(diag, "2") {
				t.Fatalf("mv new target rejected ZH: code=%d diag=%q", code, diag)
			}
			gotRoot, _ := os.ReadFile(rootCfg)
			if !bytes.Equal(gotRoot, origRoot) {
				t.Fatalf("source root not restored: got=%q want=%q", gotRoot, origRoot)
			}
			if _, err := os.Stat(newChild); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("newly created target %s was not deleted on rollback: err=%v", newChild, err)
			}
		})
	})

	// (7) Rollback failure returns write_failed (exit 1) and reports retained backup path(s) on disk.
	t.Run("7_rollback_failure_returns_write_failed_with_retained_backup", func(t *testing.T) {
		home := t.TempDir()
		rootCfg := filepath.Join(home, ".ssh", "config")
		orig := writeSSHFile(t, rootCfg, "Host web\n    HostName 10.0.0.1\n    Port 22\n")

		jOut, jDiag, jCode := runSubprocessSSHC(t, sshcBin, home, map[string]string{
			"PATH":                   fakeBinDir,
			"FAKE_SSH_MODE":          "sabotage_target_dir",
			"FAKE_SSH_SABOTAGE_PATH": rootCfg,
			"FAKE_SSH_STDERR":        rootCfg + " line 3: Bad port 'abc'.\n",
			"SSHC_LANG":              "en",
		}, "set", "web", "Port", "abc", "--force", "--json")
		if jCode != 1 || jDiag != "" {
			t.Fatalf("rollback failure JSON: code=%d out=%q diag=%q", jCode, jOut, jDiag)
		}
		var env schema.Envelope[struct{}]
		if err := json.Unmarshal([]byte(jOut), &env); err != nil {
			t.Fatalf("decode rollback failure JSON: %v (%q)", err, jOut)
		}
		if env.OK || env.Data != nil || env.Error == nil || env.Error.Code != "write_failed" {
			t.Fatalf("expected write_failed envelope, got %+v", env)
		}

		// Locate retained .pending backup under xdg-state/sshc/backups and confirm it appears in the error message and holds original bytes.
		backupDir := filepath.Join(home, "xdg-state", "sshc", "backups")
		entries, err := os.ReadDir(backupDir)
		if err != nil {
			t.Fatalf("read backup dir %s: %v", backupDir, err)
		}
		var retainedPath string
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ".pending") {
				p := filepath.Join(backupDir, e.Name())
				canonP := p
				if resolved, rErr := filepath.EvalSymlinks(p); rErr == nil {
					canonP = resolved
				}
				if strings.Contains(env.Error.Message, p) || strings.Contains(env.Error.Message, canonP) {
					retainedPath = p
					break
				}
			}
		}
		if retainedPath == "" {
			t.Fatalf("write_failed message %q did not include a retained .pending backup path from %s (entries=%v)", env.Error.Message, backupDir, entries)
		}
		rawRec, err := os.ReadFile(retainedPath)
		if err != nil {
			t.Fatalf("read retained backup %s: %v", retainedPath, err)
		}
		var bakRec struct {
			Before []byte `json:"Before"`
		}
		if err := json.Unmarshal(rawRec, &bakRec); err != nil || !bytes.Equal(bakRec.Before, orig) {
			t.Fatalf("retained backup %s mismatch: err=%v got=%q want=%q", retainedPath, err, bakRec.Before, orig)
		}
	})

	// (8) Silent skips: --dry-run, --no-verify, verify_write = false, no-op write, and deleting root ~/.ssh/config
	// invoke zero ssh calls and emit zero verify_skipped warnings.
	t.Run("8_silent_skips_zero_ssh_and_zero_warnings", func(t *testing.T) {
		home := t.TempDir()
		rootCfg := filepath.Join(home, ".ssh", "config")
		childCfg := filepath.Join(home, ".ssh", "conf.d", "extra.conf")

		runSilent := func(t *testing.T, label string, args ...string) {
			t.Helper()
			logPath := filepath.Join(t.TempDir(), "silent.log")
			out, diag, code := runSubprocessSSHC(t, sshcBin, home, map[string]string{
				"PATH":          fakeBinDir,
				"FAKE_SSH_MODE": "reject", // Would fail loudly if ssh were ever called!
				"FAKE_SSH_LOG":  logPath,
				"SSHC_LANG":     "en",
			}, args...)
			if code != 0 || diag != "" {
				t.Fatalf("%s (%v): code=%d out=%q diag=%q", label, args, code, out, diag)
			}
			if strings.Contains(out, "verify_skipped") {
				t.Fatalf("%s (%v) unexpectedly emitted verify_skipped: %q", label, args, out)
			}
			if calls := readFakeSSHLog(t, logPath); len(calls) != 0 {
				t.Fatalf("%s (%v) unexpectedly invoked ssh %d times: %+v", label, args, len(calls), calls)
			}
		}

		// 8a. Add from absent root ~/.ssh/config using --no-verify (creates root config).
		runSilent(t, "add_no_verify_create_root", "add", "web", "--hostname", "10.0.0.1", "--port", "22", "--no-verify")

		// 8b. Undo that deletes root ~/.ssh/config (even WITHOUT --no-verify!) must skip silently with zero ssh calls.
		runSilent(t, "undo_deletes_root_config", "undo")
		if _, err := os.Stat(rootCfg); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected root config deleted by undo, stat err=%v", err)
		}

		// Prepare root + included file for remaining silent cases.
		writeSSHFile(t, rootCfg, "Include conf.d/*.conf\n\nHost web\n    HostName 10.0.0.1\n    Port 22\n")
		writeSSHFile(t, childCfg, "Host db\n    HostName 10.0.0.2\n")

		// 8c. --dry-run on add, set, mv.
		runSilent(t, "add_dry_run", "add", "tmp", "--hostname", "10.0.0.5", "--dry-run", "--json")
		runSilent(t, "set_dry_run", "set", "web", "Port", "abc", "--force", "--dry-run", "--json")
		runSilent(t, "mv_dry_run", "mv", "web", "--file", childCfg, "--dry-run", "--json")

		// 8d. No-op write (changed: false) even without --no-verify.
		runSilent(t, "set_noop", "set", "web", "Port", "22", "--json")

		// 8e. --no-verify skips verification even for invalid Port abc.
		runSilent(t, "set_force_no_verify", "set", "web", "Port", "abc", "--force", "--no-verify")

		// 8f. verify_write = false in config.toml disables verification without passing --no-verify.
		if out, diag, code := runSubprocessSSHC(t, sshcBin, home, map[string]string{
			"PATH": fakeBinDir,
		}, "settings", "set", "verify_write", "false"); code != 0 || diag != "" {
			t.Fatalf("settings set verify_write false: code=%d out=%q diag=%q", code, out, diag)
		}
		runSilent(t, "add_with_verify_write_false", "add", "noverify-host", "--hostname", "10.0.0.7", "--json")
		runSilent(t, "mv_with_verify_write_false", "mv", "noverify-host", "--file", childCfg, "--json")
	})

	// (9) Custom `ssh` setting in config.toml is honored by post-write verification even when PATH is empty.
	t.Run("9_custom_ssh_setting_honored_by_post_write_verify", func(t *testing.T) {
		home := t.TempDir()
		rootCfg := filepath.Join(home, ".ssh", "config")
		writeSSHFile(t, rootCfg, "Host base\n    HostName 10.0.0.1\n")

		if out, diag, code := runSubprocessSSHC(t, sshcBin, home, map[string]string{
			"PATH":      "",
			"SSHC_LANG": "en",
		}, "settings", "set", "ssh", fakeBinPath); code != 0 || diag != "" {
			t.Fatalf("settings set ssh: code=%d out=%q diag=%q", code, out, diag)
		}

		logPath := filepath.Join(t.TempDir(), "custom-ssh.log")
		out, diag, code := runSubprocessSSHC(t, sshcBin, home, map[string]string{
			"PATH":          "",
			"FAKE_SSH_MODE": "ok",
			"FAKE_SSH_LOG":  logPath,
			"SSHC_LANG":     "en",
		}, "add", "custom-ssh-host", "--hostname", "10.0.0.9")
		if code != 0 || diag != "" {
			t.Fatalf("add with custom ssh setting: code=%d out=%q diag=%q", code, out, diag)
		}
		calls := readFakeSSHLog(t, logPath)
		if len(calls) != 1 {
			t.Fatalf("expected exactly 1 custom ssh invocation, got %d (%+v)", len(calls), calls)
		}
		wantArgs := []string{"-F", rootCfg, "-G", hosts.VerifyProbeHost}
		if !slices.Equal(calls[0].Args, wantArgs) {
			t.Fatalf("custom ssh args = %v, want %v", calls[0].Args, wantArgs)
		}
	})
}
