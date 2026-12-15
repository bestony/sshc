package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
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

	// Extra arg on agent ls -> usage_error (exit 2).
	outExtra, diagExtra, code := runAgentCLI([]string{"--json", "agent", "ls", "extra"}, home, stateDir, nil, mockOpts)
	if code != 2 || diagExtra != "" || !strings.Contains(outExtra, `"usage_error"`) {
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

	// 4. Error exit codes: invalid agent (4), missing --host/--global (2), host_not_found (3), multi_alias_block (5), --config (2).
	errCases := []struct {
		args     []string
		wantCode int
		wantErr  string
	}{
		{[]string{"--json", "agent", "use", "gpg", "--global"}, 4, "invalid_value"},
		{[]string{"--json", "agent", "use", "1password"}, 2, "usage_error"},
		{[]string{"--json", "agent", "use", "1password", "--host", "web-1", "--global"}, 2, "usage_error"},
		{[]string{"--json", "agent", "use", "1password", "--host", "missing"}, 3, "host_not_found"},
		{[]string{"--json", "agent", "use", "1password", "--host", "a"}, 5, "multi_alias_block"},
		{[]string{"--json", "--config", cfgPath, "agent", "use", "1password", "--global"}, 2, "usage_error"},
	}
	for _, tc := range errCases {
		out, diag, code := runAgentCLI(tc.args, home, stateDir, nil, mockOpts)
		if code != tc.wantCode || diag != "" || !strings.Contains(out, `"`+tc.wantErr+`"`) {
			t.Errorf("args=%v: got code=%d out=%q diag=%q, want code=%d err=%q", tc.args, code, out, diag, tc.wantCode, tc.wantErr)
		}
	}
}
