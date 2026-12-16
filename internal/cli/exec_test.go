package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/bestony/sshc/internal/hostexec"
	"github.com/bestony/sshc/internal/schema"
	"github.com/bestony/sshc/internal/terminal"
	"github.com/bestony/sshc/internal/ui"
)

// TestExecHelperSSH serves as a deterministic cross-platform fake `ssh` binary for CLI tests.
func TestExecHelperSSH(t *testing.T) {
	if os.Getenv("SSHC_CLI_EXEC_HELPER") != "1" {
		return
	}
	args := os.Args[1:]
	if idx := slices.Index(args, "--"); idx >= 0 {
		args = args[idx+1:]
	}
	alias := ""
	var remoteCmd []string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "-F", "-o":
			i++
		case "-T", "-n":
		default:
			alias = args[i]
			remoteCmd = args[i+1:]
			i = len(args)
		}
	}

	switch os.Getenv("EXEC_HELPER_MODE") {
	case "inspect":
		_ = json.NewEncoder(os.Stdout).Encode(map[string]any{
			"args":        args,
			"alias":       alias,
			"remote_cmd":  remoteCmd,
			"sshc_config": os.Getenv("SSHC_CONFIG"),
		})
		os.Exit(0)

	case "three_one_unreachable":
		switch alias {
		case "web-1":
			fmt.Fprint(os.Stdout, "w1-line1\r\nw1-partial")
			fmt.Fprint(os.Stderr, "w1-warn\n")
			os.Exit(0)
		case "web-2", "db-1":
			fmt.Fprint(os.Stderr, "ssh: connect to host 10.0.0.2 port 22: Connection refused\n")
			os.Exit(255)
		case "web-3":
			fmt.Fprint(os.Stdout, "w3-line1\nw3-line2\n")
			os.Exit(0)
		default:
			fmt.Fprintf(os.Stdout, "ok %s\n", alias)
			os.Exit(0)
		}

	case "all_ok":
		fmt.Fprintf(os.Stdout, "hello %s\n", alias)
		os.Exit(0)

	case "all_remote_fail":
		fmt.Fprintf(os.Stderr, "cmd failed on %s\n", alias)
		os.Exit(3)

	case "all_unreachable":
		fmt.Fprintf(os.Stderr, "ssh: connect to host %s: Connection refused\n", alias)
		os.Exit(255)

	case "timeout_mix":
		if alias == "web-2" {
			time.Sleep(10 * time.Second)
			os.Exit(0)
		}
		fmt.Fprintf(os.Stdout, "fast %s\n", alias)
		os.Exit(0)

	case "parallel_limit":
		dir := os.Getenv("EXEC_HELPER_LOCK_DIR")
		marker := filepath.Join(dir, fmt.Sprintf("%s-%d", alias, os.Getpid()))
		_ = os.WriteFile(marker, []byte("1"), 0o600)
		time.Sleep(120 * time.Millisecond)
		entries, _ := os.ReadDir(dir)
		fmt.Fprintf(os.Stdout, "%d\n", len(entries))
		_ = os.Remove(marker)
		os.Exit(0)
	}
	os.Exit(0)
}

func makeExecHelperRC(t *testing.T, home, mode string, envOverrides map[string]string, prober *terminal.Prober, stdin io.Reader) runConfig {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	envMap := map[string]string{
		"HOME":            home,
		"USERPROFILE":     home,
		"XDG_CONFIG_HOME": filepath.Join(home, ".config"),
		"XDG_STATE_HOME":  filepath.Join(home, ".local", "state"),
		"SSHC_LANG":       "en",
	}
	for k, v := range envOverrides {
		envMap[k] = v
	}
	baseEnv := append(os.Environ(), "SSHC_CLI_EXEC_HELPER=1", "EXEC_HELPER_MODE="+mode)
	if lockDir := envMap["EXEC_HELPER_LOCK_DIR"]; lockDir != "" {
		baseEnv = append(baseEnv, "EXEC_HELPER_LOCK_DIR="+lockDir)
	}
	effProber := terminal.NewProber(func(int) bool { return false }, func(uintptr) bool { return false }, nil, nil)
	if prober != nil {
		effProber = *prober
	}
	return runConfig{
		stdin:       stdin,
		getenv:      mapEnv(envMap),
		userHomeDir: func() (string, error) { return home, nil },
		streamOpts:  ui.StreamOptions{Prober: effProber, GOOS: runtime.GOOS},
		lookPath: func(bin string) (string, error) {
			if bin == "ssh" {
				return exe, nil
			}
			return "", exec.ErrNotFound
		},
		execBaseEnv: baseEnv,
		execBuildCommand: func(ctx context.Context, path string, args, env []string) *exec.Cmd {
			full := append([]string{"-test.run=^TestExecHelperSSH$", "--"}, args...)
			cmd := exec.CommandContext(ctx, path, full...)
			cmd.Env = env
			return cmd
		},
	}
}

func writeExecFixtureConfig(t *testing.T, home string) (rootCfg, incCfg string) {
	t.Helper()
	sshDir := filepath.Join(home, ".ssh")
	confDir := filepath.Join(sshDir, "config.d")
	if err := os.MkdirAll(confDir, 0o700); err != nil {
		t.Fatal(err)
	}
	rootCfg = filepath.Join(sshDir, "config")
	incCfg = filepath.Join(confDir, "prod.conf")
	rootContent := "Include config.d/*.conf\n" +
		"# sshc: tags=Prod,web group=\"Work Team\"\n" +
		"Host web-1\n" +
		"    HostName 10.0.0.1\n" +
		"# sshc: tags=prod,WEB group=\"work team\"\n" +
		"Host web-2\n" +
		"    HostName 10.0.0.2\n" +
		"# sshc: tags=staging group=qa\n" +
		"Host stage-1\n" +
		"    HostName 10.0.0.9\n" +
		"Host *\n" +
		"    User default\n"
	incContent := "# sshc: tags=prod,web group=\"Work Team\"\n" +
		"Host web-3\n" +
		"    HostName 10.0.0.3\n"
	if err := os.WriteFile(rootCfg, []byte(rootContent), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(incCfg, []byte(incContent), 0o600); err != nil {
		t.Fatal(err)
	}
	return rootCfg, incCfg
}

type execFakeTTYReader struct {
	io.Reader
	fd uintptr
}

func (f execFakeTTYReader) Fd() uintptr { return f.fd }

type execJSONEnvelope struct {
	Schema   string              `json:"schema"`
	Command  string              `json:"command"`
	OK       bool                `json:"ok"`
	Data     *schema.ExecData    `json:"data"`
	Error    *schema.ErrorDetail `json:"error"`
	Warnings []WarningItem       `json:"warnings"`
}

func decodeExecJSON(t *testing.T, raw string) execJSONEnvelope {
	t.Helper()
	if strings.Contains(raw, "\x1b") {
		t.Fatalf("JSON output contains ANSI escape sequence: %q", raw)
	}
	var env execJSONEnvelope
	if err := json.Unmarshal([]byte(raw), &env); err != nil {
		t.Fatalf("invalid JSON %q: %v", raw, err)
	}
	return env
}

func TestExecThreeHostsOneUnreachableAcceptance(t *testing.T) {
	home := t.TempDir()
	writeExecFixtureConfig(t, home)

	// 1. Text mode: 2 reachable hosts output complete prefixed lines (stdout/stderr split), 1 unreachable -> exit 1.
	t.Run("text_mode", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		rc := makeExecHelperRC(t, home, "three_one_unreachable", nil, nil, strings.NewReader(""))
		code := runWithConfig([]string{"exec", "web-1", "web-2", "web-3", "--yes", "--", "uname", "-a"}, &out, &errBuf, rc)
		if code != 1 {
			t.Fatalf("exit code = %d, want 1; out=%q err=%q", code, out.String(), errBuf.String())
		}
		outLines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
		for _, wantLine := range []string{"[web-1] w1-line1", "[web-1] w1-partial", "[web-3] w3-line1", "[web-3] w3-line2"} {
			if !slices.Contains(outLines, wantLine) {
				t.Errorf("stdout missing %q; got %q", wantLine, out.String())
			}
		}
		if strings.Contains(out.String(), "\r") {
			t.Errorf("text stdout should strip trailing CR, got %q", out.String())
		}
		if !strings.Contains(errBuf.String(), "[web-1] w1-warn\n") {
			t.Errorf("stderr missing web-1 stderr line: %q", errBuf.String())
		}
		if !strings.Contains(errBuf.String(), "[web-2] ssh: connect to host 10.0.0.2") {
			t.Errorf("stderr missing web-2 connection error line: %q", errBuf.String())
		}
		if !strings.Contains(errBuf.String(), "1 of 3 host(s) failed") {
			t.Errorf("stderr missing failure summary: %q", errBuf.String())
		}
	})

	// 2. JSON mode (--json, --output json, SSHC_OUTPUT=json, even with --color=always / CLICOLOR_FORCE=1).
	for _, tc := range []struct {
		name string
		args []string
		env  map[string]string
	}{
		{"flag_json_en", []string{"exec", "web-1", "web-2", "web-3", "--yes", "--json", "--color=always", "--", "uname", "-a"}, map[string]string{"CLICOLOR_FORCE": "1"}},
		{"output_json_zh", []string{"exec", "web-1", "web-2", "web-3", "--yes", "--output", "json", "--lang", "zh-CN", "--", "uname", "-a"}, nil},
		{"env_json", []string{"exec", "web-1", "web-2", "web-3", "--yes", "--", "uname", "-a"}, map[string]string{"SSHC_OUTPUT": "json"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, errBuf bytes.Buffer
			rc := makeExecHelperRC(t, home, "three_one_unreachable", tc.env, nil, strings.NewReader(""))
			code := runWithConfig(tc.args, &out, &errBuf, rc)
			if code != 1 {
				t.Fatalf("exit code = %d, want 1; out=%q err=%q", code, out.String(), errBuf.String())
			}
			if errBuf.Len() != 0 {
				t.Fatalf("expected empty stderr in JSON mode, got %q", errBuf.String())
			}
			env := decodeExecJSON(t, out.String())
			if env.Schema != schema.EnvelopeV1 || env.Command != "exec" || env.OK {
				t.Fatalf("unexpected envelope header: %+v", env)
			}
			if env.Error == nil || env.Error.Code != "remote_command_failed" {
				t.Fatalf("error = %+v, want remote_command_failed", env.Error)
			}
			if tc.name == "output_json_zh" && !strings.Contains(env.Error.Message, "执行失败") {
				t.Fatalf("expected zh-CN error message, got %q", env.Error.Message)
			}
			if env.Data == nil || len(env.Data.Results) != 3 {
				t.Fatalf("expected 3 results in JSON data, got %+v", env.Data)
			}
			if !slices.Equal(env.Data.Command, []string{"uname", "-a"}) {
				t.Fatalf("data.command = %v", env.Data.Command)
			}
			if env.Data.Summary != (hostexec.Summary{Total: 3, Succeeded: 2, Failed: 1, Unreachable: 1, TimedOut: 0}) {
				t.Fatalf("summary = %+v", env.Data.Summary)
			}
			// Strict input order preserved.
			if env.Data.Results[0].Alias != "web-1" || env.Data.Results[1].Alias != "web-2" || env.Data.Results[2].Alias != "web-3" {
				t.Fatalf("unexpected result order: %+v", env.Data.Results)
			}
			// Raw CRLF preserved in JSON stdout.
			if env.Data.Results[0].Stdout != "w1-line1\r\nw1-partial" || env.Data.Results[0].Stderr != "w1-warn\n" {
				t.Fatalf("web-1 captured streams mismatch: %+v", env.Data.Results[0])
			}
			if env.Data.Results[1].Status != hostexec.StatusUnreachable || env.Data.Results[1].ExitCode == nil || *env.Data.Results[1].ExitCode != 255 {
				t.Fatalf("web-2 result mismatch: %+v", env.Data.Results[1])
			}
			if env.Data.Results[2].Status != hostexec.StatusOK || env.Data.Results[2].Stdout != "w3-line1\nw3-line2\n" {
				t.Fatalf("web-3 result mismatch: %+v", env.Data.Results[2])
			}
		})
	}
}

func TestExecAllSucceededRemoteFailedAndAllUnreachable(t *testing.T) {
	home := t.TempDir()
	writeExecFixtureConfig(t, home)

	// All OK -> exit 0, ok: true, error omitted.
	{
		var out, errBuf bytes.Buffer
		rc := makeExecHelperRC(t, home, "all_ok", nil, nil, strings.NewReader(""))
		code := runWithConfig([]string{"exec", "--tag", "PROD", "--tag", "web", "--group", "work team", "--yes", "--json", "--", "hostname"}, &out, &errBuf, rc)
		if code != 0 || errBuf.Len() != 0 {
			t.Fatalf("all ok: code=%d err=%q out=%q", code, errBuf.String(), out.String())
		}
		env := decodeExecJSON(t, out.String())
		if !env.OK || env.Error != nil || env.Data == nil || len(env.Data.Results) != 3 || env.Data.Summary.Succeeded != 3 {
			t.Fatalf("all ok envelope mismatch: %+v", env)
		}
		// Include order: web-3 (from Include at line 1) then web-1, web-2.
		gotAliases := []string{env.Data.Results[0].Alias, env.Data.Results[1].Alias, env.Data.Results[2].Alias}
		if !slices.Equal(gotAliases, []string{"web-3", "web-1", "web-2"}) {
			t.Fatalf("filter order = %v, want [web-3 web-1 web-2]", gotAliases)
		}
	}

	// All connected but remote command exited non-zero -> remote_command_failed (1), NOT unreachable (10).
	{
		var out, errBuf bytes.Buffer
		rc := makeExecHelperRC(t, home, "all_remote_fail", nil, nil, strings.NewReader(""))
		code := runWithConfig([]string{"exec", "web-1", "web-2", "--yes", "--json", "--", "false"}, &out, &errBuf, rc)
		if code != 1 || errBuf.Len() != 0 {
			t.Fatalf("all remote fail: code=%d err=%q", code, errBuf.String())
		}
		env := decodeExecJSON(t, out.String())
		if env.OK || env.Error == nil || env.Error.Code != "remote_command_failed" || env.Data == nil || len(env.Data.Results) != 2 {
			t.Fatalf("all remote fail envelope mismatch: %+v", env)
		}
	}

	// All hosts unreachable (255) -> unreachable (10), ok: false + full data.results.
	for _, jsonMode := range []bool{false, true} {
		var out, errBuf bytes.Buffer
		rc := makeExecHelperRC(t, home, "all_unreachable", nil, nil, strings.NewReader(""))
		args := []string{"exec", "web-1", "web-2", "--yes", "--", "hostname"}
		if jsonMode {
			args = []string{"exec", "web-1", "web-2", "--yes", "--json", "--", "hostname"}
		}
		code := runWithConfig(args, &out, &errBuf, rc)
		if code != 10 {
			t.Fatalf("all unreachable (json=%v): code=%d, want 10; out=%q err=%q", jsonMode, code, out.String(), errBuf.String())
		}
		if jsonMode {
			if errBuf.Len() != 0 {
				t.Fatalf("expected empty stderr in JSON mode, got %q", errBuf.String())
			}
			env := decodeExecJSON(t, out.String())
			if env.OK || env.Error == nil || env.Error.Code != "unreachable" || env.Data == nil || env.Data.Summary.Unreachable != 2 || len(env.Data.Results) != 2 {
				t.Fatalf("all unreachable JSON mismatch: %+v", env)
			}
		} else {
			if !strings.Contains(errBuf.String(), "[web-1]") || !strings.Contains(errBuf.String(), "All 2 host(s) unreachable") {
				t.Fatalf("all unreachable text stderr mismatch: %q", errBuf.String())
			}
		}
	}
}

func TestExecSelectionValidationAndErrors(t *testing.T) {
	home := t.TempDir()
	rootCfg, _ := writeExecFixtureConfig(t, home)

	// Append duplicate alias to test explicit ambiguous_host and filter duplicate_alias dedup.
	dupExtra := "\n# sshc: tags=dup\nHost dup-1\n    HostName 10.0.9.1\n# sshc: tags=dup\nHost dup-1\n    HostName 10.0.9.2\n"
	existing, _ := os.ReadFile(rootCfg)
	if err := os.WriteFile(rootCfg, append(existing, []byte(dupExtra)...), 0o600); err != nil {
		t.Fatal(err)
	}

	// Verify `--` passthrough of --json, -l, empty arg, and space arg + explicit alias dedup.
	{
		var out, errBuf bytes.Buffer
		rc := makeExecHelperRC(t, home, "inspect", nil, nil, strings.NewReader(""))
		code := runWithConfig([]string{"exec", "web-1", "web-1", "--", "echo", "--json", "-l", "", "a b"}, &out, &errBuf, rc)
		if code != 0 || errBuf.Len() != 0 {
			t.Fatalf("dash passthrough failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
		}
		// Must execute only once (deduped) and NOT enter JSON mode despite `--json` after `--`.
		lines := strings.Split(strings.TrimSpace(out.String()), "\n")
		if len(lines) != 1 || !strings.HasPrefix(lines[0], "[web-1] ") {
			t.Fatalf("expected 1 prefixed line, got %#v", lines)
		}
		var payload struct {
			RemoteCmd []string `json:"remote_cmd"`
		}
		if err := json.Unmarshal([]byte(strings.TrimPrefix(lines[0], "[web-1] ")), &payload); err != nil {
			t.Fatalf("parse inspect line: %v", err)
		}
		wantCmd := []string{"echo", "--json", "-l", "", "a b"}
		if !slices.Equal(payload.RemoteCmd, wantCmd) {
			t.Fatalf("remote_cmd = %#v, want %#v", payload.RemoteCmd, wantCmd)
		}
	}

	// Filter mode encountering duplicate alias executes once with duplicate_alias warning.
	{
		var out, errBuf bytes.Buffer
		rc := makeExecHelperRC(t, home, "all_ok", nil, nil, strings.NewReader(""))
		code := runWithConfig([]string{"exec", "--tag", "dup", "--json", "--", "hostname"}, &out, &errBuf, rc)
		if code != 0 || errBuf.Len() != 0 {
			t.Fatalf("dup filter: code=%d err=%q out=%q", code, errBuf.String(), out.String())
		}
		env := decodeExecJSON(t, out.String())
		if len(env.Data.Results) != 1 || env.Data.Results[0].Alias != "dup-1" {
			t.Fatalf("expected deduped 1 result for dup-1, got %+v", env.Data.Results)
		}
		if len(env.Warnings) != 1 || env.Warnings[0].Code != "duplicate_alias" {
			t.Fatalf("expected duplicate_alias warning, got %+v", env.Warnings)
		}
	}

	errCases := []struct {
		name     string
		args     []string
		wantCode int
		wantErr  string
	}{
		{"missing_selector", []string{"exec", "--json", "--", "uptime"}, 2, "invalid_usage"},
		{"mix_alias_tag", []string{"exec", "web-1", "--tag", "prod", "--json", "--", "uptime"}, 2, "invalid_usage"},
		{"mix_alias_group", []string{"exec", "web-1", "--group", "qa", "--json", "--", "uptime"}, 2, "invalid_usage"},
		{"missing_dash", []string{"exec", "web-1", "uptime", "--json"}, 2, "invalid_usage"},
		{"empty_command", []string{"exec", "web-1", "--json", "--"}, 2, "invalid_usage"},
		{"blank_single_command", []string{"exec", "web-1", "--json", "--", "   "}, 2, "invalid_usage"},
		{"parallel_zero", []string{"exec", "web-1", "--parallel", "0", "--json", "--", "uptime"}, 2, "invalid_value"},
		{"parallel_neg", []string{"exec", "web-1", "--parallel", "-2", "--json", "--", "uptime"}, 2, "invalid_value"},
		{"parallel_nan", []string{"exec", "web-1", "--parallel", "abc", "--json", "--", "uptime"}, 2, "invalid_value"},
		{"timeout_zero", []string{"exec", "web-1", "--timeout", "0s", "--json", "--", "uptime"}, 2, "invalid_value"},
		{"timeout_neg", []string{"exec", "web-1", "--timeout", "-5s", "--json", "--", "uptime"}, 2, "invalid_value"},
		{"timeout_bad", []string{"exec", "web-1", "--timeout", "bad", "--json", "--", "uptime"}, 2, "invalid_value"},
		{"empty_tag", []string{"exec", "--tag", "", "--json", "--", "uptime"}, 2, "invalid_value"},
		{"comma_tag", []string{"exec", "--tag", "a,b", "--json", "--", "uptime"}, 2, "invalid_value"},
		{"blank_group", []string{"exec", "--group", "   ", "--json", "--", "uptime"}, 2, "invalid_value"},
		{"no_hosts_matched", []string{"exec", "--tag", "nonexistent", "--json", "--", "uptime"}, 1, "no_hosts_matched"},
		{"host_not_found", []string{"exec", "missing-host", "--json", "--", "uptime"}, 1, "host_not_found"},
		{"pattern_only_host", []string{"exec", "*", "--json", "--", "uptime"}, 1, "host_not_found"},
		{"ambiguous_host", []string{"exec", "dup-1", "--json", "--", "uptime"}, 1, "ambiguous_host"},
	}

	for _, tc := range errCases {
		t.Run(tc.name, func(t *testing.T) {
			var out, errBuf bytes.Buffer
			rc := makeExecHelperRC(t, home, "all_ok", nil, nil, strings.NewReader(""))
			rc.lookPath = func(string) (string, error) {
				t.Fatalf("ssh must not be looked up on validation/selection error")
				return "", nil
			}
			code := runWithConfig(tc.args, &out, &errBuf, rc)
			if code != tc.wantCode {
				t.Fatalf("code = %d, want %d; out=%q err=%q", code, tc.wantCode, out.String(), errBuf.String())
			}
			if errBuf.Len() != 0 {
				t.Fatalf("expected empty stderr in JSON mode, got %q", errBuf.String())
			}
			env := decodeExecJSON(t, out.String())
			if env.OK || env.Data != nil || env.Error == nil || env.Error.Code != tc.wantErr {
				t.Fatalf("envelope = %+v, want error.code=%q with data=null", env, tc.wantErr)
			}
		})
	}

	// Default ~/.ssh/config missing: filter -> no_hosts_matched (1) with sshc add hint; explicit -> host_not_found (1) with sshc add hint.
	emptyHome := t.TempDir()
	for _, tc := range []struct {
		args     []string
		wantCode string
	}{
		{[]string{"exec", "--tag", "prod", "--json", "--", "uptime"}, "no_hosts_matched"},
		{[]string{"exec", "web-1", "--json", "--", "uptime"}, "host_not_found"},
	} {
		var out, errBuf bytes.Buffer
		rc := makeExecHelperRC(t, emptyHome, "all_ok", nil, nil, strings.NewReader(""))
		code := runWithConfig(tc.args, &out, &errBuf, rc)
		if code != 1 {
			t.Fatalf("missing default config %v: code=%d, want 1", tc.args, code)
		}
		env := decodeExecJSON(t, out.String())
		if env.Error == nil || env.Error.Code != tc.wantCode || !strings.Contains(env.Error.Message, "sshc add") {
			t.Fatalf("missing default config %v: error=%+v", tc.args, env.Error)
		}
	}
}

func TestExecMultiHostConfirmationRules(t *testing.T) {
	home := t.TempDir()
	writeExecFixtureConfig(t, home)

	ttyProber := terminal.NewProber(func(int) bool { return true }, func(uintptr) bool { return false }, nil, nil)
	minttyProber := terminal.NewProber(func(int) bool { return false }, func(uintptr) bool { return true }, nil, nil)
	nonTTYProber := terminal.NewProber(func(int) bool { return false }, func(uintptr) bool { return false }, nil, nil)

	// 1. Single host (explicit or filter matching 1 host) skips confirmation even with open blocking pipe!
	for _, args := range [][]string{
		{"exec", "web-1", "--", "hostname"},
		{"exec", "--tag", "staging", "--", "hostname"},
		{"exec", "web-1", "web-2", "--yes", "--", "hostname"},
	} {
		pr, pw := io.Pipe()
		defer pw.Close()
		defer pr.Close()
		var out, errBuf bytes.Buffer
		rc := makeExecHelperRC(t, home, "all_ok", nil, &nonTTYProber, pr)
		code := runWithConfig(args, &out, &errBuf, rc)
		if code != 0 {
			t.Fatalf("skip confirm %v: code=%d out=%q err=%q", args, code, out.String(), errBuf.String())
		}
	}

	// 2. Non-interactive text mode with open pipe (no data) or pipe containing "y\n" must immediately fail confirmation_required (1).
	for _, tc := range []struct {
		name  string
		stdin func() (io.Reader, func())
	}{
		{
			name: "open_blocking_pipe",
			stdin: func() (io.Reader, func()) {
				pr, pw := io.Pipe()
				return pr, func() { _ = pw.Close(); _ = pr.Close() }
			},
		},
		{
			name: "piped_yes",
			stdin: func() (io.Reader, func()) {
				return strings.NewReader("y\n"), func() {}
			},
		},
	} {
		t.Run("noninteractive_text_"+tc.name, func(t *testing.T) {
			r, cleanup := tc.stdin()
			defer cleanup()
			var out, errBuf bytes.Buffer
			rc := makeExecHelperRC(t, home, "all_ok", nil, &nonTTYProber, r)
			rc.lookPath = func(string) (string, error) {
				t.Fatalf("ssh must not be looked up when confirmation is required")
				return "", nil
			}
			code := runWithConfig([]string{"exec", "web-1", "web-2", "--", "hostname"}, &out, &errBuf, rc)
			if code != 1 || out.Len() != 0 || !strings.Contains(errBuf.String(), "--yes") {
				t.Fatalf("code=%d out=%q err=%q", code, out.String(), errBuf.String())
			}
		})
	}

	// 3. JSON mode without --yes on >1 hosts fails confirmation_required (1) even when stdin IS a TTY.
	t.Run("json_mode_even_on_tty", func(t *testing.T) {
		pr, pw := io.Pipe()
		defer pw.Close()
		defer pr.Close()
		var out, errBuf bytes.Buffer
		rc := makeExecHelperRC(t, home, "all_ok", nil, &ttyProber, execFakeTTYReader{Reader: pr, fd: 0})
		code := runWithConfig([]string{"exec", "web-1", "web-2", "--json", "--", "hostname"}, &out, &errBuf, rc)
		if code != 1 || errBuf.Len() != 0 {
			t.Fatalf("code=%d err=%q out=%q", code, errBuf.String(), out.String())
		}
		env := decodeExecJSON(t, out.String())
		if env.OK || env.Data != nil || env.Error == nil || env.Error.Code != "confirmation_required" {
			t.Fatalf("unexpected envelope: %+v", env)
		}
	})

	// 4. Interactive TTY & mintty confirm with y/YES proceeds; Enter/n/EOF cancels with exit 0.
	for _, tc := range []struct {
		name      string
		prober    *terminal.Prober
		input     string
		lang      string
		expectRun bool
	}{
		{"tty_y", &ttyProber, "y\n", "en", true},
		{"mintty_YES_zh", &minttyProber, "YES\n", "zh-CN", true},
		{"tty_enter_cancel", &ttyProber, "\n", "en", false},
		{"tty_n_cancel_zh", &ttyProber, "n\n", "zh-CN", false},
		{"tty_eof_cancel", &ttyProber, "", "en", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, errBuf bytes.Buffer
			rc := makeExecHelperRC(t, home, "all_ok", map[string]string{"SSHC_LANG": tc.lang}, tc.prober, execFakeTTYReader{Reader: strings.NewReader(tc.input), fd: 0})
			if !tc.expectRun {
				rc.lookPath = func(string) (string, error) {
					t.Fatalf("ssh must not be invoked when user declines confirmation")
					return "", nil
				}
			}
			code := runWithConfig([]string{"exec", "web-1", "web-2", "--", "uptime"}, &out, &errBuf, rc)
			if code != 0 {
				t.Fatalf("code=%d out=%q err=%q", code, out.String(), errBuf.String())
			}
			if !strings.Contains(errBuf.String(), "web-1") || !strings.Contains(errBuf.String(), "web-2") || !strings.Contains(errBuf.String(), "uptime") || !strings.Contains(errBuf.String(), "[y/N]") {
				t.Fatalf("confirmation prompt missing hosts/command: %q", errBuf.String())
			}
			if tc.expectRun {
				if !strings.Contains(out.String(), "[web-1] hello web-1") || !strings.Contains(out.String(), "[web-2] hello web-2") {
					t.Fatalf("expected execution output after confirm, got %q", out.String())
				}
			} else {
				wantCancel := "Cancelled"
				if tc.lang == "zh-CN" {
					wantCancel = "已取消"
				}
				if strings.TrimSpace(out.String()) != wantCancel {
					t.Fatalf("cancel stdout = %q, want %q", out.String(), wantCancel)
				}
			}
		})
	}
}

func TestExecParallelTimeoutConfigPropagationAndMissingSSH(t *testing.T) {
	home := t.TempDir()
	writeExecFixtureConfig(t, home)

	// 1. Explicit --config with spaces propagates -F and SSHC_CONFIG without mutating parent env.
	t.Run("explicit_config_with_spaces", func(t *testing.T) {
		spacedDir := filepath.Join(home, "dir with spaces")
		if err := os.MkdirAll(spacedDir, 0o700); err != nil {
			t.Fatal(err)
		}
		spacedCfg := filepath.Join(spacedDir, "my ssh config")
		if err := os.WriteFile(spacedCfg, []byte("Host custom-1\n    HostName 10.1.1.1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		var out, errBuf bytes.Buffer
		rc := makeExecHelperRC(t, home, "inspect", nil, nil, strings.NewReader(""))
		code := runWithConfig([]string{"--config", spacedCfg, "exec", "custom-1", "--json", "--", "id"}, &out, &errBuf, rc)
		if code != 0 || errBuf.Len() != 0 {
			t.Fatalf("code=%d err=%q out=%q", code, errBuf.String(), out.String())
		}
		env := decodeExecJSON(t, out.String())
		var got struct {
			Args       []string `json:"args"`
			SSHCConfig string   `json:"sshc_config"`
		}
		if err := json.Unmarshal([]byte(env.Data.Results[0].Stdout), &got); err != nil {
			t.Fatalf("unmarshal inspect: %v", err)
		}
		wantArgs := []string{"-F", spacedCfg, "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=29", "custom-1", "id"}
		if !slices.Equal(got.Args, wantArgs) {
			t.Fatalf("ssh args = %#v, want %#v", got.Args, wantArgs)
		}
		absCfg, _ := filepath.Abs(spacedCfg)
		if got.SSHCConfig != absCfg {
			t.Fatalf("SSHC_CONFIG = %q, want %q", got.SSHCConfig, absCfg)
		}
	})

	// 2. --parallel 2 caps concurrency.
	t.Run("parallel_limit", func(t *testing.T) {
		lockDir := t.TempDir()
		var out, errBuf bytes.Buffer
		rc := makeExecHelperRC(t, home, "parallel_limit", map[string]string{"EXEC_HELPER_LOCK_DIR": lockDir}, nil, strings.NewReader(""))
		code := runWithConfig([]string{"exec", "web-1", "web-2", "web-3", "--parallel", "2", "--yes", "--json", "--", "work"}, &out, &errBuf, rc)
		if code != 0 || errBuf.Len() != 0 {
			t.Fatalf("code=%d err=%q out=%q", code, errBuf.String(), out.String())
		}
		env := decodeExecJSON(t, out.String())
		for _, r := range env.Data.Results {
			n, err := strconv.Atoi(strings.TrimSpace(r.Stdout))
			if err != nil || n > 2 {
				t.Fatalf("host %s observed concurrency %q (err=%v), exceeds 2", r.Alias, r.Stdout, err)
			}
		}
	})

	// 3. Per-host --timeout isolates hanging host while fast hosts succeed.
	t.Run("per_host_timeout", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		rc := makeExecHelperRC(t, home, "timeout_mix", nil, nil, strings.NewReader(""))
		code := runWithConfig([]string{"exec", "web-1", "web-2", "--timeout", "1500ms", "--yes", "--json", "--", "sleep"}, &out, &errBuf, rc)
		if code != 1 || errBuf.Len() != 0 {
			t.Fatalf("timeout code=%d err=%q out=%q", code, errBuf.String(), out.String())
		}
		env := decodeExecJSON(t, out.String())
		if env.Error == nil || env.Error.Code != "remote_command_failed" {
			t.Fatalf("unexpected error: %+v", env.Error)
		}
		if env.Data.Results[0].Status != hostexec.StatusOK || env.Data.Results[1].Status != hostexec.StatusTimeout || !env.Data.Results[1].TimedOut || env.Data.Results[1].ExitCode != nil {
			t.Fatalf("unexpected timeout results: %+v", env.Data.Results)
		}
	})

	// 4. Missing system ssh returns ssh_not_found (127), with Windows Optional features hint.
	for _, goos := range []string{"linux", "windows"} {
		for _, jsonMode := range []bool{false, true} {
			t.Run(fmt.Sprintf("ssh_not_found_%s_json_%v", goos, jsonMode), func(t *testing.T) {
				var out, errBuf bytes.Buffer
				rc := makeExecHelperRC(t, home, "all_ok", nil, nil, strings.NewReader(""))
				rc.streamOpts.GOOS = goos
				rc.lookPath = func(string) (string, error) { return "", exec.ErrNotFound }
				args := []string{"exec", "web-1", "--", "hostname"}
				if jsonMode {
					args = []string{"exec", "web-1", "--json", "--", "hostname"}
				}
				code := runWithConfig(args, &out, &errBuf, rc)
				if code != 127 {
					t.Fatalf("code=%d, want 127; out=%q err=%q", code, out.String(), errBuf.String())
				}
				msg := errBuf.String()
				if jsonMode {
					if errBuf.Len() != 0 {
						t.Fatalf("expected empty stderr in JSON mode, got %q", errBuf.String())
					}
					env := decodeExecJSON(t, out.String())
					if env.OK || env.Data != nil || env.Error == nil || env.Error.Code != "ssh_not_found" {
						t.Fatalf("unexpected JSON error: %+v", env)
					}
					msg = env.Error.Message
				}
				if goos == "windows" && !strings.Contains(msg, "Optional features") {
					t.Fatalf("expected Windows Optional features hint, got %q", msg)
				}
			})
		}
	}
}

func TestExecColorBilingualHelpAndReadOnlyContract(t *testing.T) {
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(home, "match-exec-ran")
	rawCfg := []byte("\xef\xbb\xbf# sshc: tags=prod\r\nHost web-1\r\n    HostName 10.0.0.1\r\nMatch exec \"touch " + marker + "\"\r\n    User evil\r\n")
	realCfg := filepath.Join(sshDir, "real_config")
	if err := os.WriteFile(realCfg, rawCfg, 0o600); err != nil {
		t.Fatal(err)
	}
	linkCfg := filepath.Join(sshDir, "config")
	if err := os.Symlink(realCfg, linkCfg); err != nil {
		// Fall back to direct file if platform restricts symlinks.
		if err2 := os.WriteFile(linkCfg, rawCfg, 0o600); err2 != nil {
			t.Fatal(err2)
		}
	}

	// 1. Read-only execution: BOM/CRLF/symlink untouched, Match exec never triggered, no app dirs created.
	{
		var out, errBuf bytes.Buffer
		rc := makeExecHelperRC(t, home, "all_ok", nil, nil, strings.NewReader(""))
		code := runWithConfig([]string{"exec", "web-1", "--color=always", "--", "hostname"}, &out, &errBuf, rc)
		if code != 0 || errBuf.Len() != 0 {
			t.Fatalf("code=%d err=%q out=%q", code, errBuf.String(), out.String())
		}
		if !strings.Contains(out.String(), "\x1b[") || !strings.Contains(out.String(), "hello web-1") {
			t.Fatalf("expected colored prefix with intact payload, got %q", out.String())
		}
		// Verify NO_COLOR disables ANSI.
		out.Reset()
		errBuf.Reset()
		rcNoColor := makeExecHelperRC(t, home, "all_ok", map[string]string{"NO_COLOR": "1"}, nil, strings.NewReader(""))
		code = runWithConfig([]string{"exec", "web-1", "--", "hostname"}, &out, &errBuf, rcNoColor)
		if code != 0 || strings.Contains(out.String(), "\x1b") || out.String() != "[web-1] hello web-1\n" {
			t.Fatalf("NO_COLOR output mismatch: code=%d out=%q", code, out.String())
		}
		// Match exec must never have run.
		if _, err := os.Stat(marker); !os.IsNotExist(err) {
			t.Fatalf("Match exec unexpectedly ran")
		}
		// Config bytes must remain byte-for-byte identical.
		gotBytes, err := os.ReadFile(realCfg)
		if err != nil || !bytes.Equal(gotBytes, rawCfg) {
			t.Fatalf("config bytes were modified")
		}
		for _, dir := range []string{filepath.Join(home, ".config", "sshc"), filepath.Join(home, ".local", "state", "sshc")} {
			if _, err := os.Stat(dir); !os.IsNotExist(err) {
				t.Fatalf("exec unexpectedly created %s", dir)
			}
		}
	}

	// 2. Bilingual help (en & zh-CN, text & JSON).
	for _, tc := range []struct {
		lang string
		want string
	}{
		{"en", "Run a non-interactive command"},
		{"zh-CN", "在多台主机上并发执行非交互远端命令"},
	} {
		var out, errBuf bytes.Buffer
		rc := makeExecHelperRC(t, home, "all_ok", map[string]string{"SSHC_LANG": tc.lang}, nil, strings.NewReader(""))
		code := runWithConfig([]string{"exec", "--help"}, &out, &errBuf, rc)
		if code != 0 || errBuf.Len() != 0 || !strings.Contains(out.String(), tc.want) || !strings.Contains(out.String(), "--parallel") {
			t.Fatalf("exec --help (%s): code=%d err=%q out=%q", tc.lang, code, errBuf.String(), out.String())
		}

		out.Reset()
		errBuf.Reset()
		code = runWithConfig([]string{"help", "exec", "--json"}, &out, &errBuf, rc)
		if code != 0 || errBuf.Len() != 0 || !strings.Contains(out.String(), `"command":"help"`) || !strings.Contains(out.String(), `"--parallel"`) {
			t.Fatalf("help exec --json (%s): code=%d err=%q out=%q", tc.lang, code, errBuf.String(), out.String())
		}
	}

	// 3. Config read errors (missing explicit --config, syntax error) -> read_failed (1).
	t.Run("read_failed_missing_explicit_config", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		rc := makeExecHelperRC(t, home, "all_ok", nil, nil, strings.NewReader(""))
		code := runWithConfig([]string{"--config", filepath.Join(home, "does-not-exist"), "exec", "web-1", "--json", "--", "hostname"}, &out, &errBuf, rc)
		if code != 1 || errBuf.Len() != 0 {
			t.Fatalf("code=%d err=%q out=%q", code, errBuf.String(), out.String())
		}
		env := decodeExecJSON(t, out.String())
		if env.OK || env.Data != nil || env.Error == nil || env.Error.Code != "read_failed" {
			t.Fatalf("unexpected read_failed envelope: %+v", env)
		}
	})

	t.Run("read_failed_syntax_error", func(t *testing.T) {
		badCfg := filepath.Join(home, "bad_config")
		if err := os.WriteFile(badCfg, []byte("Host web-1\n    HostName \"unterminated\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		var out, errBuf bytes.Buffer
		rc := makeExecHelperRC(t, home, "all_ok", nil, nil, strings.NewReader(""))
		code := runWithConfig([]string{"--config", badCfg, "exec", "web-1", "--json", "--", "hostname"}, &out, &errBuf, rc)
		if code != 1 || errBuf.Len() != 0 {
			t.Fatalf("code=%d err=%q out=%q", code, errBuf.String(), out.String())
		}
		env := decodeExecJSON(t, out.String())
		if env.OK || env.Data != nil || env.Error == nil || env.Error.Code != "read_failed" {
			t.Fatalf("unexpected syntax read_failed envelope: %+v", env)
		}
	})

	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		t.Run("read_failed_permission_denied", func(t *testing.T) {
			noRead := filepath.Join(home, "no_read_config")
			if err := os.WriteFile(noRead, []byte("Host web-1\n    HostName 10.0.0.1\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(noRead, 0o000); err != nil {
				t.Fatal(err)
			}
			defer func() { _ = os.Chmod(noRead, 0o600) }()
			var out, errBuf bytes.Buffer
			rc := makeExecHelperRC(t, home, "all_ok", nil, nil, strings.NewReader(""))
			code := runWithConfig([]string{"--config", noRead, "exec", "web-1", "--json", "--", "hostname"}, &out, &errBuf, rc)
			if code != 1 || errBuf.Len() != 0 {
				t.Fatalf("code=%d err=%q out=%q", code, errBuf.String(), out.String())
			}
			env := decodeExecJSON(t, out.String())
			if env.OK || env.Data != nil || env.Error == nil || env.Error.Code != "read_failed" {
				t.Fatalf("unexpected permission read_failed envelope: %+v", env)
			}
		})
	}
}

func TestExecConfiguredSSHAndConfirmRMUnaffected(t *testing.T) {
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
	if err := os.WriteFile(filepath.Join(sshDir, "config"), []byte("Host web-1\n  HostName 10.0.0.1\nHost web-2\n  HostName 10.0.0.2\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	srcDir := t.TempDir()
	srcFile := filepath.Join(srcDir, "main.go")
	if err := os.WriteFile(srcFile, []byte("package main\nimport (\"fmt\"; \"os\"; \"strings\")\nfunc main() {\n\tfmt.Println(\"EXEC_CUSTOM:\" + strings.Join(os.Args[1:], \" \"))\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	suffix := ""
	if runtime.GOOS == "windows" {
		suffix = ".exe"
	}
	fakeSSH := filepath.Join(srcDir, "custom-exec-ssh"+suffix)
	if b, err := exec.Command("go", "build", "-o", fakeSSH, srcFile).CombinedOutput(); err != nil {
		t.Fatalf("build fake ssh: %v %s", err, b)
	}

	t.Setenv("PATH", "")
	configToml := filepath.Join(sshcDir, "config.toml")
	if err := os.WriteFile(configToml, []byte("ssh = "+jsonStringLiteral(fakeSSH)+"\nconfirm_rm = false\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Single-host exec invokes custom ssh even with empty PATH.
	out, diag, code := invoke("--lang", "en", "exec", "web-1", "--json", "--", "hostname")
	if code != 0 || diag != "" {
		t.Fatalf("exec custom ssh: code=%d out=%q diag=%q", code, out, diag)
	}
	env := decodeExecJSON(t, out)
	if !env.OK || env.Data == nil || len(env.Data.Results) != 1 || !strings.Contains(env.Data.Results[0].Stdout, "EXEC_CUSTOM:") {
		t.Fatalf("unexpected exec custom ssh result: %+v", env)
	}

	// 2. confirm_rm = false does NOT skip multi-host exec confirmation (interactive TTY prompts and cancels on N; non-interactive returns confirmation_required).
	ttyProber := terminal.NewProber(func(int) bool { return true }, func(uintptr) bool { return false }, nil, nil)
	var ttyOut, ttyErr bytes.Buffer
	ttyCode := runWithConfig([]string{"--lang", "en", "exec", "web-1", "web-2", "--", "hostname"}, &ttyOut, &ttyErr, runConfig{
		stdin:       fakeFDReader{Reader: strings.NewReader("n\n"), fd: 301},
		getenv:      mapEnv(map[string]string{"HOME": home, "USERPROFILE": home, "XDG_CONFIG_HOME": cfgDir, "NO_COLOR": "1"}),
		userHomeDir: func() (string, error) { return home, nil },
		streamOpts:  ui.StreamOptions{Prober: ttyProber},
	})
	if ttyCode != 0 || !strings.Contains(ttyOut.String(), "Cancelled") || !strings.Contains(ttyErr.String(), "Proceed? [y/N]") {
		t.Fatalf("confirm_rm=false should NOT skip exec multi-host prompt: code=%d out=%q err=%q", ttyCode, ttyOut.String(), ttyErr.String())
	}

	// 3. Missing custom ssh returns exit 127 naming config.toml's ssh setting in EN and ZH (text & JSON).
	missingSSH := filepath.Join(home, "no-such-exec-ssh")
	if err := os.WriteFile(configToml, []byte("ssh = "+jsonStringLiteral(missingSSH)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "zh-CN"} {
		out, diag, code = invoke("--lang", lang, "exec", "web-1", "--", "hostname")
		if code != 127 || out != "" || !strings.Contains(diag, missingSSH) || !strings.Contains(diag, "ssh") || !strings.Contains(diag, "config.toml") {
			t.Fatalf("exec missing custom ssh text (%s): code=%d out=%q diag=%q", lang, code, out, diag)
		}
		out, diag, code = invoke("--lang", lang, "exec", "web-1", "--json", "--", "hostname")
		if code != 127 || diag != "" {
			t.Fatalf("exec missing custom ssh json (%s): code=%d out=%q diag=%q", lang, code, out, diag)
		}
		env = decodeExecJSON(t, out)
		if env.OK || env.Error == nil || env.Error.Code != "ssh_not_found" || !strings.Contains(env.Error.Message, missingSSH) || !strings.Contains(env.Error.Message, "config.toml") {
			t.Fatalf("unexpected exec missing custom ssh json (%s): %+v", lang, env)
		}
	}
}
