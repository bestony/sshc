package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/bestony/sshc/internal/sshagent"
	"github.com/bestony/sshc/internal/terminal"
	"github.com/bestony/sshc/internal/ui"
)

func runAgentCLI(
	args []string,
	home, stateDir string,
	env map[string]string,
	listOpts sshagent.ListOptions,
) (string, string, int) {
	var out, diag bytes.Buffer
	mergedEnv := map[string]string{
		"XDG_STATE_HOME":  stateDir,
		"XDG_CONFIG_HOME": filepath.Join(home, ".config"),
	}
	for k, v := range env {
		mergedEnv[k] = v
	}
	nonTTY := terminal.NewProber(func(int) bool { return false }, func(uintptr) bool { return false }, nil, nil)
	code := runWithConfig(args, &out, &diag, runConfig{
		getenv:        mapEnv(mergedEnv),
		userHomeDir:   func() (string, error) { return home, nil },
		streamOpts:    ui.StreamOptions{Prober: nonTTY, GOOS: "linux"},
		agentListOpts: listOpts,
	})
	return out.String(), diag.String(), code
}

func TestAgentCLILsAndUseBilingualColorJSONAndExitCodes(t *testing.T) {
	home := t.TempDir()
	stateDir := filepath.Join(home, "state")
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_STATE_HOME", stateDir)

	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(sshDir, "config")
	if err := os.WriteFile(cfgPath, []byte("Host web-1\n    HostName 10.0.0.1\nHost a b\n    HostName 10.0.0.2\n"), 0600); err != nil {
		t.Fatal(err)
	}

	two := 2
	zero := 0
	mockOpts := sshagent.ListOptions{
		TargetOS: "darwin",
		Getenv: func(k string) string {
			if k == "SSH_AUTH_SOCK" {
				return "/tmp/sys.sock"
			}
			return ""
		},
		ProbeEndpoint: func(path string, _ time.Duration) sshagent.ProbeOutcome {
			if strings.Contains(path, "1password") {
				return sshagent.ProbeOutcome{Status: sshagent.StatusRunning, Keys: &two}
			}
			return sshagent.ProbeOutcome{Status: sshagent.StatusRunning, Keys: &zero}
		},
	}

	// 1. agent ls in EN, ZH, and JSON with --color=always (must be ANSI-free).
	outEN, diagEN, code := runAgentCLI([]string{"--lang", "en", "agent", "ls"}, home, stateDir, nil, mockOpts)
	if code != 0 || diagEN != "" || !strings.Contains(outEN, "AGENT") || !strings.Contains(outEN, "running, 2 keys") || strings.Contains(outEN, "\x1b") {
		t.Fatalf("agent ls en: code=%d out=%q diag=%q", code, outEN, diagEN)
	}
	outZH, diagZH, code := runAgentCLI([]string{"--lang", "zh-CN", "agent", "ls"}, home, stateDir, nil, mockOpts)
	if code != 0 || diagZH != "" || !strings.Contains(outZH, "代理") || !strings.Contains(outZH, "运行中，2 把密钥") {
		t.Fatalf("agent ls zh: code=%d out=%q diag=%q", code, outZH, diagZH)
	}
	outJSON, diagJSON, code := runAgentCLI([]string{"--output", "json", "--color=always", "agent", "ls"}, home, stateDir, map[string]string{"CLICOLOR_FORCE": "1"}, mockOpts)
	if code != 0 || diagJSON != "" || strings.Contains(outJSON, "\x1b") {
		t.Fatalf("agent ls json: code=%d out=%q diag=%q", code, outJSON, diagJSON)
	}
	var lsEnv struct {
		Schema  string              `json:"schema"`
		Command string              `json:"command"`
		OK      bool                `json:"ok"`
		Data    sshagent.ListResult `json:"data"`
	}
	if err := json.Unmarshal([]byte(outJSON), &lsEnv); err != nil || lsEnv.Schema != "sshc/v1" || lsEnv.Command != "agent ls" || !lsEnv.OK || len(lsEnv.Data.Agents) != 2 {
		t.Fatalf("bad agent ls JSON: %v %s", err, outJSON)
	}

	// Extra arg on agent ls -> invalid_usage (exit 2).
	outExtra, diagExtra, code := runAgentCLI([]string{"--json", "agent", "ls", "extra"}, home, stateDir, nil, mockOpts)
	if code != 2 || diagExtra != "" || !strings.Contains(outExtra, `"invalid_usage"`) {
		t.Fatalf("agent ls extra arg: code=%d out=%q diag=%q", code, outExtra, diagExtra)
	}

	// 2. agent use 1password --host web-1 --dry-run and real commit in JSON & text.
	outDry, _, code := runAgentCLI([]string{"--json", "agent", "use", "1password", "--host", "web-1", "--dry-run"}, home, stateDir, nil, mockOpts)
	if code != 0 || !strings.Contains(outDry, `"dry_run":true`) || !strings.Contains(outDry, `"backup":null`) {
		t.Fatalf("agent use dry-run: code=%d out=%q", code, outDry)
	}
	outUse, diagUse, code := runAgentCLI([]string{"--json", "agent", "use", "1password", "--host", "web-1"}, home, stateDir, nil, mockOpts)
	if code != 0 || diagUse != "" || !strings.Contains(outUse, `"command":"agent use"`) || !strings.Contains(outUse, `"changed":true`) || !strings.Contains(outUse, `"scope":"host"`) {
		t.Fatalf("agent use host: code=%d out=%q diag=%q", code, outUse, diagUse)
	}

	// 3. agent use 1password --global in Windows mode emits shared-pipe warning & succeeds.
	winOpts := sshagent.ListOptions{
		TargetOS: "windows",
		ProbeEndpoint: func(string, time.Duration) sshagent.ProbeOutcome {
			return sshagent.ProbeOutcome{Status: sshagent.StatusRunning, Keys: &two}
		},
		WinSSHAgentRunning: func() (bool, error) { return false, nil },
	}
	outWin, diagWin, code := runAgentCLI([]string{"--json", "--lang", "zh-CN", "agent", "use", "1password", "--global"}, home, stateDir, nil, winOpts)
	if code != 0 || diagWin != "" || !strings.Contains(outWin, `"scope":"global"`) || !strings.Contains(outWin, "命名管道") {
		t.Fatalf("agent use win global: code=%d out=%q diag=%q", code, outWin, diagWin)
	}

	// 4. Error exit codes: invalid agent (2), missing --host/--global (2), host_not_found (1), multi_alias_block (1).
	errCases := []struct {
		args     []string
		wantCode int
		wantErr  string
	}{
		{[]string{"--json", "agent", "use", "gpg", "--global"}, 2, "invalid_value"},
		{[]string{"--json", "agent", "use", "1password"}, 2, "invalid_usage"},
		{[]string{"--json", "agent", "use", "1password", "--host", "web-1", "--global"}, 2, "invalid_usage"},
		{[]string{"--json", "agent", "use", "1password", "--host", "missing"}, 1, "host_not_found"},
		{[]string{"--json", "agent", "use", "1password", "--host", "a"}, 1, "multi_alias_block"},
	}
	for _, tc := range errCases {
		out, diag, code := runAgentCLI(tc.args, home, stateDir, nil, mockOpts)
		if code != tc.wantCode || diag != "" || !strings.Contains(out, `"`+tc.wantErr+`"`) {
			t.Errorf("args=%v: got code=%d out=%q diag=%q, want code=%d err=%q", tc.args, code, out, diag, tc.wantCode, tc.wantErr)
		}
	}

	// 5. Custom --config on agent use --global creates missing custom root config with private permissions.
	customCfg := filepath.Join(home, "custom-agent-dir", "ssh_config")
	outCustom, diagCustom, codeCustom := runAgentCLI([]string{"--json", "--config", customCfg, "agent", "use", "1password", "--global", "--no-verify"}, home, stateDir, nil, mockOpts)
	if codeCustom != 0 || diagCustom != "" || !strings.Contains(outCustom, `"changed":true`) {
		t.Fatalf("custom --config agent use --global: code=%d out=%q diag=%q", codeCustom, outCustom, diagCustom)
	}
	if data, err := os.ReadFile(customCfg); err != nil || !strings.Contains(string(data), "IdentityAgent") {
		t.Fatalf("custom agent config not written: err=%v data=%q", err, string(data))
	}
	if runtime.GOOS != "windows" {
		if st, err := os.Stat(filepath.Dir(customCfg)); err != nil || st.Mode().Perm() != 0700 {
			t.Fatalf("custom agent dir mode = %v (%v), want 0700", st.Mode().Perm(), err)
		}
		if st, err := os.Stat(customCfg); err != nil || st.Mode().Perm() != 0600 {
			t.Fatalf("custom agent file mode = %v (%v), want 0600", st.Mode().Perm(), err)
		}
	}
}

func TestAgentCLIUnifiedErrorAndExitCodes(t *testing.T) {
	home := t.TempDir()
	stateDir := filepath.Join(home, "state")
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_STATE_HOME", stateDir)

	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(sshDir, "config")
	cfgBody := strings.Join([]string{
		"Host web-1",
		"    HostName 10.0.0.1",
		"Host dup",
		"    HostName 10.0.0.2",
		"Host dup",
		"    HostName 10.0.0.3",
		"Host c c-*",
		"    HostName 10.0.0.4",
		"",
	}, "\n")
	if err := os.WriteFile(cfgPath, []byte(cfgBody), 0600); err != nil {
		t.Fatal(err)
	}

	mockOpts := sshagent.ListOptions{
		TargetOS: "linux",
		ProbeEndpoint: func(string, time.Duration) sshagent.ProbeOutcome {
			return sshagent.ProbeOutcome{Status: sshagent.StatusNotRunning}
		},
	}

	// 1. agent ls preserves AgentInfo.Status == "permission_denied" (exit 0, not a CLI error.code).
	permOpts := sshagent.ListOptions{
		TargetOS: "linux",
		Getenv: func(k string) string {
			if k == "SSH_AUTH_SOCK" {
				return "/tmp/restricted.sock"
			}
			return ""
		},
		ProbeEndpoint: func(path string, _ time.Duration) sshagent.ProbeOutcome {
			if strings.Contains(path, "restricted") {
				return sshagent.ProbeOutcome{Status: sshagent.StatusPermissionDenied, ErrMsg: "permission denied"}
			}
			return sshagent.ProbeOutcome{Status: sshagent.StatusNotRunning}
		},
	}
	outPerm, diagPerm, codePerm := runAgentCLI([]string{"--json", "agent", "ls"}, home, stateDir, nil, permOpts)
	if codePerm != 0 || diagPerm != "" || !strings.Contains(outPerm, `"status":"permission_denied"`) {
		t.Fatalf("agent ls permission_denied status: code=%d out=%q diag=%q", codePerm, outPerm, diagPerm)
	}

	// 2. host_not_found (1), ambiguous_host (1), invalid_usage (2), invalid_value (2).
	cases := []struct {
		name     string
		args     []string
		wantCode string
		wantExit int
	}{
		{"host_not_found", []string{"agent", "use", "1password", "--host", "missing"}, "host_not_found", 1},
		{"ambiguous_host", []string{"agent", "use", "1password", "--host", "dup"}, "ambiguous_host", 1},
		{"unknown_subcmd", []string{"agent", "bogus"}, "invalid_usage", 2},
		{"use_missing_arg", []string{"agent", "use"}, "invalid_usage", 2},
		{"use_unknown_flag", []string{"agent", "use", "--nope"}, "invalid_usage", 2},
		{"use_global_split", []string{"agent", "use", "1password", "--global", "--split"}, "invalid_usage", 2},
		{"use_wildcard_split", []string{"agent", "use", "1password", "--host", "c", "--split"}, "invalid_usage", 2},
		{"use_bad_agent", []string{"agent", "use", "gpg", "--global"}, "invalid_value", 2},
	}
	for _, tc := range cases {
		for _, lang := range []string{"en", "zh-CN"} {
			jArgs := append([]string{"--json", "--lang", lang}, tc.args...)
			out, diag, code := runAgentCLI(jArgs, home, stateDir, nil, mockOpts)
			if code != tc.wantExit || diag != "" || !strings.Contains(out, `"code":"`+tc.wantCode+`"`) {
				t.Fatalf("%s (%s json): code=%d want=%d out=%q diag=%q", tc.name, lang, code, tc.wantExit, out, diag)
			}
			tArgs := append([]string{"--lang", lang}, tc.args...)
			_, tDiag, tCode := runAgentCLI(tArgs, home, stateDir, nil, mockOpts)
			if tCode != tc.wantExit || tDiag == "" {
				t.Fatalf("%s (%s text): code=%d want=%d diag=%q", tc.name, lang, tCode, tc.wantExit, tDiag)
			}
		}
	}

	// 3. Concurrent modification during agent use -> concurrent_modification (exit 1) & external edit preserved.
	external := cfgBody + "# concurrent edit\n"
	mutated := false
	concOpts := sshagent.ListOptions{
		TargetOS: "linux",
		ProbeEndpoint: func(string, time.Duration) sshagent.ProbeOutcome {
			if !mutated {
				mutated = true
				_ = os.WriteFile(cfgPath, []byte(external), 0600)
			}
			return sshagent.ProbeOutcome{Status: sshagent.StatusNotRunning}
		},
	}
	outConc, diagConc, codeConc := runAgentCLI([]string{"--json", "--lang", "zh-CN", "agent", "use", "1password", "--host", "web-1"}, home, stateDir, nil, concOpts)
	if codeConc != 1 || diagConc != "" || !strings.Contains(outConc, `"code":"concurrent_modification"`) {
		t.Fatalf("agent use concurrent_modification: code=%d out=%q diag=%q", codeConc, outConc, diagConc)
	}
	if got, _ := os.ReadFile(cfgPath); string(got) != external {
		t.Fatalf("external ssh_config edit lost: got=%q", string(got))
	}

	// 4. Read failure: syntax error (read_failed, exit 1, file & line number in message) and directory as config.
	badHome := t.TempDir()
	badSSH := filepath.Join(badHome, ".ssh")
	if err := os.MkdirAll(badSSH, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(badSSH, "config"), []byte("Host \"broken\n    HostName 10.0.0.1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "zh-CN"} {
		outSyn, diagSyn, codeSyn := runAgentCLI([]string{"--json", "--lang", lang, "agent", "use", "1password", "--global"}, badHome, stateDir, nil, mockOpts)
		if codeSyn != 1 || diagSyn != "" || !strings.Contains(outSyn, `"code":"read_failed"`) || !strings.Contains(outSyn, "config:1:") {
			t.Fatalf("agent use syntax read_failed (%s): code=%d out=%q diag=%q", lang, codeSyn, outSyn, diagSyn)
		}
	}
	dirHome := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dirHome, ".ssh", "config"), 0700); err != nil {
		t.Fatal(err)
	}
	outDir, diagDir, codeDir := runAgentCLI([]string{"--json", "agent", "use", "1password", "--global"}, dirHome, stateDir, nil, mockOpts)
	if codeDir != 1 || diagDir != "" || !strings.Contains(outDir, `"code":"read_failed"`) {
		t.Fatalf("agent use dir read_failed: code=%d out=%q diag=%q", codeDir, outDir, diagDir)
	}

	// 5. Write failure: state backup path blocked by regular file -> write_failed (exit 1).
	blockingState := filepath.Join(home, "state-as-file")
	if err := os.WriteFile(blockingState, []byte("not-a-dir"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_STATE_HOME", blockingState)
	outWF, diagWF, codeWF := runAgentCLI([]string{"--json", "agent", "use", "1password", "--host", "web-1"}, home, blockingState, nil, mockOpts)
	if codeWF != 1 || diagWF != "" || !strings.Contains(outWF, `"code":"write_failed"`) {
		t.Fatalf("agent use write_failed: code=%d out=%q diag=%q", codeWF, outWF, diagWF)
	}
}
