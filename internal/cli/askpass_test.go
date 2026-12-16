package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bestony/sshc/internal/askpass"
	"github.com/bestony/sshc/internal/hosts"
	"github.com/bestony/sshc/internal/schema"
	"github.com/bestony/sshc/internal/terminal"
	"github.com/bestony/sshc/internal/ui"
)

func TestAskpassInitTextJSONHelpErrorsAndVersionWarning(t *testing.T) {
	home := isolateCleanEnv(t)
	cleanColorEnv(t)
	fakeExe := filepath.Join(home, "my tools", "sshc")

	run := func(env map[string]string, rc runConfig, args ...string) (string, string, int) {
		var out, errBuf bytes.Buffer
		if rc.userHomeDir == nil {
			rc.userHomeDir = func() (string, error) { return home, nil }
		}
		if rc.askpassExecutable == nil {
			rc.askpassExecutable = func() (string, error) { return fakeExe, nil }
		}
		if rc.detectSSHVersion == nil {
			rc.detectSSHVersion = func(context.Context) (hosts.OpenSSHVersion, bool) {
				return hosts.OpenSSHVersion{Major: 9, Minor: 6}, true
			}
		}
		if env != nil {
			rc.getenv = mapEnv(env)
		}
		code := runWithConfig(args, &out, &errBuf, rc)
		return out.String(), errBuf.String(), code
	}

	// 1. All four shells in text mode (pure 2 lines, no ANSI even with --color=always).
	for _, tc := range []struct {
		shell string
		want1 string
		want2 string
	}{
		{"bash", "export SSH_ASKPASS='" + fakeExe + "'", "export SSH_ASKPASS_REQUIRE='force'"},
		{"zsh", "export SSH_ASKPASS='" + fakeExe + "'", "export SSH_ASKPASS_REQUIRE='force'"},
		{"fish", "set -gx SSH_ASKPASS '" + strings.ReplaceAll(fakeExe, `\`, `\\`) + "'", "set -gx SSH_ASKPASS_REQUIRE 'force'"},
		{"powershell", "$env:SSH_ASKPASS = '" + fakeExe + "'", "$env:SSH_ASKPASS_REQUIRE = 'force'"},
	} {
		out, diag, code := run(map[string]string{"SSHC_LANG": "en"}, runConfig{}, "askpass", "init", "--shell", tc.shell, "--color=always")
		if code != 0 || diag != "" {
			t.Fatalf("shell=%s: code=%d diag=%q out=%q", tc.shell, code, diag, out)
		}
		if strings.Contains(out, "\x1b") {
			t.Fatalf("shell=%s leaked ANSI: %q", tc.shell, out)
		}
		lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
		if len(lines) != 2 || lines[0] != tc.want1 || lines[1] != tc.want2 {
			t.Fatalf("shell=%s lines=%#v, want [%q, %q]", tc.shell, lines, tc.want1, tc.want2)
		}
	}

	// 2. Auto-detect shell from parent process and platform fallback.
	outAutoFish, diag, code := run(map[string]string{"SSHC_LANG": "en"}, runConfig{
		askpassInspector: askpass.ProcessInspectorFunc(func() askpass.ParentInfo {
			return askpass.ParentInfo{PID: 10, Name: "fish"}
		}),
	}, "askpass", "init")
	if code != 0 || diag != "" || !strings.HasPrefix(outAutoFish, "set -gx SSH_ASKPASS ") {
		t.Fatalf("auto fish failed: code=%d diag=%q out=%q", code, diag, outAutoFish)
	}
	outAutoWin, diag, code := run(map[string]string{"SSHC_LANG": "en"}, runConfig{
		askpassInspector: askpass.ProcessInspectorFunc(func() askpass.ParentInfo {
			return askpass.ParentInfo{PID: 10, Name: "unknown"}
		}),
		streamOpts: ui.StreamOptions{GOOS: "windows"},
	}, "askpass", "init")
	if code != 0 || diag != "" || !strings.HasPrefix(outAutoWin, "$env:SSH_ASKPASS = ") {
		t.Fatalf("auto windows fallback failed: code=%d diag=%q out=%q", code, diag, outAutoWin)
	}

	// 3. JSON output (--json, --output json, SSHC_OUTPUT=json).
	for _, args := range [][]string{
		{"askpass", "init", "--shell", "zsh", "--json"},
		{"askpass", "init", "--shell", "zsh", "--output", "json"},
	} {
		out, diag, code := run(map[string]string{"SSHC_LANG": "en"}, runConfig{}, args...)
		if code != 0 || diag != "" {
			t.Fatalf("%v: code=%d diag=%q out=%q", args, code, diag, out)
		}
		var env schema.Envelope[schema.AskpassInitData]
		if err := json.Unmarshal([]byte(out), &env); err != nil {
			t.Fatalf("unmarshal %v: %v (%q)", args, err, out)
		}
		if env.Schema != "sshc/v1" || env.Command != "askpass init" || !env.OK || env.Data == nil {
			t.Fatalf("unexpected envelope: %+v", env)
		}
		if env.Data.Shell != "zsh" || env.Data.Executable != fakeExe ||
			env.Data.Env.SSHAskpass != fakeExe || env.Data.Env.SSHAskpassRequire != "force" ||
			len(env.Data.Lines) != 2 || len(env.Warnings) != 0 {
			t.Fatalf("unexpected data/warnings: %+v %+v", env.Data, env.Warnings)
		}
	}
	outEnvJSON, diagEnvJSON, codeEnvJSON := run(map[string]string{"SSHC_OUTPUT": "json", "SSHC_LANG": "en"}, runConfig{}, "askpass", "init", "--shell", "fish")
	if codeEnvJSON != 0 || diagEnvJSON != "" || !strings.Contains(outEnvJSON, `"command":"askpass init"`) {
		t.Fatalf("SSHC_OUTPUT=json failed: code=%d diag=%q out=%q", codeEnvJSON, diagEnvJSON, outEnvJSON)
	}

	// 4. OpenSSH < 8.4 emits ssh_too_old warning and exits 0 (both text and JSON, EN and ZH).
	oldRC := runConfig{
		detectSSHVersion: func(context.Context) (hosts.OpenSSHVersion, bool) {
			return hosts.OpenSSHVersion{Major: 8, Minor: 1}, true
		},
	}
	for _, tc := range []struct {
		lang string
		want string
	}{
		{"en", "OpenSSH 8.1 is older than 8.4"},
		{"zh-CN", "本机 OpenSSH 8.1 低于 8.4"},
	} {
		out, diag, code := run(map[string]string{"SSHC_LANG": tc.lang}, oldRC, "askpass", "init", "--shell", "bash")
		if code != 0 || !strings.Contains(diag, tc.want) || !strings.Contains(diag, "!") {
			t.Fatalf("old ssh text (%s): code=%d diag=%q out=%q", tc.lang, code, diag, out)
		}
		if len(strings.Split(strings.TrimSuffix(out, "\n"), "\n")) != 2 {
			t.Fatalf("old ssh text stdout must still be 2 env lines: %q", out)
		}

		outJ, diagJ, codeJ := run(map[string]string{"SSHC_LANG": tc.lang}, oldRC, "askpass", "init", "--shell", "powershell", "--json")
		if codeJ != 0 || diagJ != "" {
			t.Fatalf("old ssh json (%s): code=%d diag=%q out=%q", tc.lang, codeJ, diagJ, outJ)
		}
		var env schema.Envelope[schema.AskpassInitData]
		if err := json.Unmarshal([]byte(outJ), &env); err != nil {
			t.Fatalf("unmarshal old ssh json: %v", err)
		}
		if !env.OK || len(env.Warnings) != 1 || env.Warnings[0].Code != "ssh_too_old" || !strings.Contains(env.Warnings[0].Message, tc.want) {
			t.Fatalf("old ssh json warnings (%s): %+v", tc.lang, env.Warnings)
		}
	}

	// 5. Missing ssh (detect returns false) does NOT fail and does NOT emit ssh_too_old.
	noSSHRC := runConfig{
		detectSSHVersion: func(context.Context) (hosts.OpenSSHVersion, bool) {
			return hosts.OpenSSHVersion{}, false
		},
	}
	outNoSSH, diagNoSSH, codeNoSSH := run(map[string]string{"SSHC_LANG": "en"}, noSSHRC, "askpass", "init", "--shell", "bash")
	if codeNoSSH != 0 || diagNoSSH != "" || !strings.Contains(outNoSSH, "export SSH_ASKPASS=") {
		t.Fatalf("no ssh env: code=%d diag=%q out=%q", codeNoSSH, diagNoSSH, outNoSSH)
	}

	// 6. Invalid --shell values -> invalid_value (exit 2), extra args / unknown subcommand -> invalid_usage (exit 2).
	for _, bad := range []string{"cmd", "Bash", ""} {
		out, diag, code := run(map[string]string{"SSHC_LANG": "en"}, runConfig{}, "askpass", "init", "--shell", bad)
		if code != 2 || out != "" || !strings.Contains(diag, "bash, zsh, fish, powershell") {
			t.Fatalf("bad --shell %q text: code=%d out=%q diag=%q", bad, code, out, diag)
		}
		outJ, diagJ, codeJ := run(map[string]string{"SSHC_LANG": "zh-CN"}, runConfig{}, "askpass", "init", "--shell", bad, "--json")
		if codeJ != 2 || diagJ != "" {
			t.Fatalf("bad --shell %q json: code=%d diag=%q out=%q", bad, codeJ, diagJ, outJ)
		}
		var env schema.Envelope[struct{}]
		if err := json.Unmarshal([]byte(outJ), &env); err != nil || env.OK || env.Error == nil || env.Error.Code != "invalid_value" || env.Command != "askpass init" {
			t.Fatalf("bad --shell %q envelope: %+v", bad, env)
		}
	}
	for _, badArgs := range [][]string{
		{"askpass", "init", "extra"},
		{"askpass", "unknown"},
		{"askpass", "init", "--bogus"},
	} {
		outJ, diagJ, codeJ := run(map[string]string{"SSHC_LANG": "en"}, runConfig{}, append(badArgs, "--json")...)
		if codeJ != 2 || diagJ != "" {
			t.Fatalf("%v: code=%d diag=%q out=%q", badArgs, codeJ, diagJ, outJ)
		}
		var env schema.Envelope[struct{}]
		if err := json.Unmarshal([]byte(outJ), &env); err != nil || env.OK || env.Error == nil || env.Error.Code != "invalid_usage" {
			t.Fatalf("%v envelope: %+v", badArgs, env)
		}
	}

	// 7. Bare `sshc askpass` and help (EN & ZH) do not expose hidden __askpass.
	for _, lang := range []string{"en", "zh-CN"} {
		out, diag, code := run(map[string]string{"SSHC_LANG": lang}, runConfig{}, "askpass")
		if code != 0 || diag != "" || !strings.Contains(out, "init") || strings.Contains(out, "__askpass") {
			t.Fatalf("bare askpass (%s): code=%d diag=%q out=%q", lang, code, diag, out)
		}
	}

	// 8. Zero filesystem side effects in home (no ~/.ssh, ~/.config/sshc, ~/.local/state/sshc, or shell rc created).
	if entries, err := os.ReadDir(home); err != nil || len(entries) != 0 {
		t.Fatalf("askpass init created unexpected files in home: %v (%v)", entries, err)
	}
}

func TestAskpassHiddenCommandAndCallbackRouting(t *testing.T) {
	home := isolateCleanEnv(t)
	cleanColorEnv(t)
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(sshDir, "config")
	if err := os.WriteFile(cfgPath, []byte("# sshc: auth=password\nHost demo\n  HostName 10.9.8.7\n  User alice\n  Port 2222\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stateBase := filepath.Join(home, "state")
	fakeSelf := filepath.Join(home, "bin", "sshc")

	baseEnv := map[string]string{
		"HOME":                      home,
		"XDG_STATE_HOME":            stateBase,
		"SSHC_LANG":                 "en",
		askpass.EnvAskpass:          fakeSelf,
		askpass.EnvAskpassRequire:   askpass.RequireValue,
		askpass.EnvAskpassSession:   "cb-session-1",
	}

	// 1. Direct OpenSSH callback (`args = [prompt]`, parent is ssh, stdout non-TTY) routes to askpass and auto-fills once.
	now := time.Date(2026, 12, 16, 15, 0, 0, 0, time.UTC)
	stateStore := askpass.StateStore{Now: func() time.Time { return now }, TTL: askpass.MarkerTTL}
	rc := runConfig{
		getenv:            mapEnv(baseEnv),
		userHomeDir:       func() (string, error) { return home, nil },
		askpassExecutable: func() (string, error) { return fakeSelf, nil },
		detectSSHVersion:  func(context.Context) (hosts.OpenSSHVersion, bool) { return hosts.OpenSSHVersion{Major: 9, Minor: 6}, true },
		askpassInspector:  askpass.ProcessInspectorFunc(func() askpass.ParentInfo { return askpass.ParentInfo{PID: 4242, Name: "ssh", StartID: "99"} }),
		askpassStateStore: &stateStore,
		askpassSecretReader: askpass.SecretReaderFunc(func(_ context.Context, acct string) ([]byte, error) {
			if acct == "alice@10.9.8.7:2222" {
				return []byte("top-secret-pw"), nil
			}
			return nil, askpass.ErrSecretNotFound
		}),
		askpassPrompter: askpass.TerminalPrompterFunc(func(prompt string, kind askpass.PromptKind) ([]byte, error) {
			return nil, &terminal.TTYRequiredError{Reason: terminal.ReasonNotTTY}
		}),
	}

	var out1, err1 bytes.Buffer
	code1 := runWithConfig([]string{"alice@10.9.8.7's password: "}, &out1, &err1, rc)
	if code1 != 0 || out1.String() != "top-secret-pw\n" || err1.String() != "" {
		t.Fatalf("1st callback: code=%d out=%q err=%q", code1, out1.String(), err1.String())
	}

	// 2nd callback with same session and no TTY refuses with exit 1 and empty stdout.
	var out2, err2 bytes.Buffer
	code2 := runWithConfig([]string{"alice@10.9.8.7's password: "}, &out2, &err2, rc)
	if code2 != 1 || out2.String() != "" || err2.String() == "" {
		t.Fatalf("2nd callback without TTY: code=%d out=%q err=%q", code2, out2.String(), err2.String())
	}

	// 2. Normal unknown subcommand in interactive shell (parent is bash, even with SSH_ASKPASS exported!) still returns invalid_usage (2).
	bashRC := rc
	bashRC.askpassInspector = askpass.ProcessInspectorFunc(func() askpass.ParentInfo { return askpass.ParentInfo{PID: 100, Name: "bash"} })
	var outUnk, errUnk bytes.Buffer
	codeUnk := runWithConfig([]string{"unknown-command"}, &outUnk, &errUnk, bashRC)
	if codeUnk != 2 || outUnk.String() != "" || !strings.Contains(errUnk.String(), "unknown-command") {
		t.Fatalf("unknown-command with SSH_ASKPASS exported: code=%d out=%q err=%q", codeUnk, outUnk.String(), errUnk.String())
	}

	// 3. Explicit hidden __askpass validation: missing args, extra args, and --json rejected with exit 2 and empty stdout.
	for _, badArgs := range [][]string{
		{"__askpass"},
		{"__askpass", "p1", "p2"},
		{"__askpass", "--json", "alice@10.9.8.7's password: "},
		{"--output", "json", "__askpass", "alice@10.9.8.7's password: "},
	} {
		var o, e bytes.Buffer
		c := runWithConfig(badArgs, &o, &e, rc)
		if c != 2 || o.String() != "" || !strings.Contains(e.String(), "invalid_usage") {
			t.Fatalf("%v: code=%d out=%q err=%q", badArgs, c, o.String(), e.String())
		}
	}

	// 4. Explicit __askpass ignores SSHC_OUTPUT=json environment variable and answers normally for fresh session.
	envWithJSON := map[string]string{}
	for k, v := range baseEnv {
		envWithJSON[k] = v
	}
	envWithJSON["SSHC_OUTPUT"] = "json"
	envWithJSON[askpass.EnvAskpassSession] = "fresh-session-2"
	rcJSONEnv := rc
	rcJSONEnv.getenv = mapEnv(envWithJSON)
	var outFresh, errFresh bytes.Buffer
	codeFresh := runWithConfig([]string{"__askpass", "alice@10.9.8.7's password: "}, &outFresh, &errFresh, rcJSONEnv)
	if codeFresh != 0 || outFresh.String() != "top-secret-pw\n" || errFresh.String() != "" {
		t.Fatalf("__askpass with SSHC_OUTPUT=json: code=%d out=%q err=%q", codeFresh, outFresh.String(), errFresh.String())
	}
}
