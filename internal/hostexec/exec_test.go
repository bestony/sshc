package hostexec

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bestony/sshc/internal/settings"
)

// TestHelperSSHProcess acts as a deterministic cross-platform fake ssh executable when
// invoked with SSHC_TEST_FAKE_SSH=1.
func TestHelperSSHProcess(t *testing.T) {
	if os.Getenv("SSHC_TEST_FAKE_SSH") != "1" {
		return
	}
	// Strip test flags up to "--".
	args := os.Args[1:]
	if idx := slices.Index(args, "--"); idx >= 0 {
		args = args[idx+1:]
	}
	// Locate alias (first arg after -F <cfg> / -T / -o <opt>).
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

	mode := os.Getenv("FAKE_MODE")
	switch mode {
	case "inspect":
		payload := map[string]any{
			"args":        args,
			"alias":       alias,
			"remote_cmd":  remoteCmd,
			"sshc_config": os.Getenv("SSHC_CONFIG"),
		}
		_ = json.NewEncoder(os.Stdout).Encode(payload)
		os.Exit(0)

	case "three_one_unreachable":
		switch alias {
		case "web-1":
			fmt.Fprint(os.Stdout, "line-1\r\nline-2-no-nl")
			fmt.Fprint(os.Stderr, "warn-1\n")
			os.Exit(0)
		case "web-2":
			fmt.Fprint(os.Stderr, "ssh: connect to host 10.0.0.2 port 22: Connection refused\n")
			os.Exit(255)
		case "web-3":
			// Include a >64 KiB line to verify no bufio.Scanner truncation limit.
			longLine := strings.Repeat("A", 80*1024)
			fmt.Fprintf(os.Stdout, "%s\nok-3\n", longLine)
			os.Exit(0)
		}

	case "all_unreachable":
		fmt.Fprintf(os.Stderr, "ssh: connect to host %s: Connection refused\n", alias)
		os.Exit(255)

	case "remote_exit":
		if alias == "bad-1" {
			fmt.Fprint(os.Stdout, "partial\n")
			fmt.Fprint(os.Stderr, "boom\n")
			os.Exit(3)
		}
		fmt.Fprintf(os.Stdout, "ok %s\n", alias)
		os.Exit(0)

	case "timeout_mix":
		if alias == "slow-1" {
			fmt.Fprint(os.Stdout, "starting slow\n")
			time.Sleep(10 * time.Second)
			os.Exit(0)
		}
		fmt.Fprintf(os.Stdout, "fast %s\n", alias)
		os.Exit(0)

	case "parallel_limit":
		dir := os.Getenv("FAKE_LOCK_DIR")
		marker := filepath.Join(dir, fmt.Sprintf("%s-%d", alias, os.Getpid()))
		_ = os.WriteFile(marker, []byte("1"), 0o600)
		time.Sleep(120 * time.Millisecond)
		// Count active markers while holding slot.
		entries, _ := os.ReadDir(dir)
		fmt.Fprintf(os.Stdout, "%d\n", len(entries))
		_ = os.Remove(marker)
		os.Exit(0)
	}
	os.Exit(0)
}

func fakeSSHOptions(t *testing.T, mode string, extraEnv ...string) Options {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	baseEnv := append(os.Environ(), "SSHC_TEST_FAKE_SSH=1", "FAKE_MODE="+mode)
	baseEnv = append(baseEnv, extraEnv...)
	return Options{
		Command: []string{"uname", "-a"},
		LookPath: func(string) (string, error) {
			return exe, nil
		},
		BaseEnv: baseEnv,
		BuildCommand: func(ctx context.Context, path string, args, env []string) *exec.Cmd {
			fullArgs := append([]string{"-test.run=^TestHelperSSHProcess$", "--"}, args...)
			cmd := exec.CommandContext(ctx, path, fullArgs...)
			cmd.Env = env
			return cmd
		},
	}
}

func TestConnectTimeoutSeconds(t *testing.T) {
	cases := []struct {
		in   time.Duration
		want int
	}{
		{30 * time.Second, 29},
		{3 * time.Second, 2},
		{2 * time.Second, 1},
		{1500 * time.Millisecond, 1},
		{500 * time.Millisecond, 1},
	}
	for _, tc := range cases {
		if got := ConnectTimeoutSeconds(tc.in); got != tc.want {
			t.Errorf("ConnectTimeoutSeconds(%s) = %d, want %d", tc.in, got, tc.want)
		}
	}
}

func TestBuildSSHArgsAndEnvPropagation(t *testing.T) {
	cfgDir := t.TempDir()
	cfgPath := filepath.Join(cfgDir, "my config")
	opts := fakeSSHOptions(t, "inspect")
	opts.ConfigPath = cfgPath
	opts.Timeout = 10 * time.Second
	opts.Command = []string{"echo", "--json", "", "hello world"}

	res, err := Run(context.Background(), []Target{{Alias: "web-1"}}, opts)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.ExitCode != 0 || res.ErrorCode != "" {
		t.Fatalf("unexpected result: exit=%d errCode=%q results=%+v", res.ExitCode, res.ErrorCode, res.Results)
	}

	var got struct {
		Args       []string `json:"args"`
		Alias      string   `json:"alias"`
		RemoteCmd  []string `json:"remote_cmd"`
		SSHCConfig string   `json:"sshc_config"`
	}
	if err := json.Unmarshal([]byte(res.Results[0].Stdout), &got); err != nil {
		t.Fatalf("unmarshal inspect output %q: %v", res.Results[0].Stdout, err)
	}
	wantArgs := []string{
		"-F", cfgPath,
		"-T",
		"-o", "BatchMode=yes",
		"-o", "ConnectTimeout=9",
		"web-1",
		"echo", "--json", "", "hello world",
	}
	if !slices.Equal(got.Args, wantArgs) {
		t.Fatalf("ssh args = %#v, want %#v", got.Args, wantArgs)
	}
	absCfg, _ := filepath.Abs(cfgPath)
	if got.SSHCConfig != absCfg {
		t.Fatalf("child SSHC_CONFIG = %q, want %q", got.SSHCConfig, absCfg)
	}
	// Parent environment must remain untouched.
	if os.Getenv("SSHC_CONFIG") == absCfg {
		t.Fatalf("parent SSHC_CONFIG was mutated")
	}
}

func TestRunThreeHostsOneUnreachableStreamingAndOrder(t *testing.T) {
	var events []LineEvent
	var activeCallback atomic.Int32
	var concurrentCallback atomic.Bool

	opts := fakeSSHOptions(t, "three_one_unreachable")
	opts.Parallel = 3
	opts.OnLine = func(ev LineEvent) {
		if activeCallback.Add(1) > 1 {
			concurrentCallback.Store(true)
		}
		events = append(events, ev)
		activeCallback.Add(-1)
	}

	targets := []Target{{Alias: "web-1"}, {Alias: "web-2"}, {Alias: "web-3"}}
	res, err := Run(context.Background(), targets, opts)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if concurrentCallback.Load() {
		t.Fatalf("OnLine callback was invoked concurrently without serialization")
	}
	if res.ExitCode != 1 || res.ErrorCode != "remote_command_failed" {
		t.Fatalf("ExitCode=%d ErrorCode=%q, want 1 / remote_command_failed", res.ExitCode, res.ErrorCode)
	}
	if res.Summary != (Summary{Total: 3, Succeeded: 2, Failed: 1, Unreachable: 1, TimedOut: 0}) {
		t.Fatalf("Summary = %+v", res.Summary)
	}
	// Results must strictly preserve input order.
	if res.Results[0].Alias != "web-1" || res.Results[1].Alias != "web-2" || res.Results[2].Alias != "web-3" {
		t.Fatalf("unexpected result order: %+v", res.Results)
	}
	// Raw CRLF preserved in JSON stdout, while streaming stripped \r.
	if res.Results[0].Stdout != "line-1\r\nline-2-no-nl" {
		t.Fatalf("web-1 raw stdout = %q", res.Results[0].Stdout)
	}
	if res.Results[0].Status != StatusOK || res.Results[0].ExitCode == nil || *res.Results[0].ExitCode != 0 || res.Results[0].Error != nil {
		t.Fatalf("web-1 unexpected result: %+v", res.Results[0])
	}
	if res.Results[1].Status != StatusUnreachable || res.Results[1].ExitCode == nil || *res.Results[1].ExitCode != 255 || res.Results[1].Error == nil {
		t.Fatalf("web-2 unexpected result: %+v", res.Results[1])
	}
	wantLong := strings.Repeat("A", 80*1024)
	if res.Results[2].Stdout != wantLong+"\nok-3\n" {
		t.Fatalf("web-3 long stdout len=%d, want %d", len(res.Results[2].Stdout), len(wantLong)+6)
	}

	// Verify streamed lines by host and stream.
	byKey := map[string][]string{}
	for _, ev := range events {
		k := ev.Alias + ":" + string(ev.Stream)
		byKey[k] = append(byKey[k], ev.Line)
	}
	if !slices.Equal(byKey["web-1:stdout"], []string{"line-1", "line-2-no-nl"}) {
		t.Fatalf("web-1 streamed stdout = %#v", byKey["web-1:stdout"])
	}
	if !slices.Equal(byKey["web-1:stderr"], []string{"warn-1"}) {
		t.Fatalf("web-1 streamed stderr = %#v", byKey["web-1:stderr"])
	}
	if !slices.Equal(byKey["web-3:stdout"], []string{wantLong, "ok-3"}) {
		t.Fatalf("web-3 streamed stdout len=%d", len(byKey["web-3:stdout"]))
	}
}

func TestRunAllUnreachableReturnsExit10(t *testing.T) {
	opts := fakeSSHOptions(t, "all_unreachable")
	res, err := Run(context.Background(), []Target{{Alias: "h1"}, {Alias: "h2"}, {Alias: "h3"}}, opts)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.ExitCode != ExitUnreachable || res.ErrorCode != "unreachable" {
		t.Fatalf("ExitCode=%d ErrorCode=%q, want 10 / unreachable", res.ExitCode, res.ErrorCode)
	}
	if res.Summary != (Summary{Total: 3, Succeeded: 0, Failed: 3, Unreachable: 3, TimedOut: 0}) {
		t.Fatalf("Summary = %+v", res.Summary)
	}
}

func TestRunRemoteNonZeroReturnsRemoteCommandFailed(t *testing.T) {
	opts := fakeSSHOptions(t, "remote_exit")
	res, err := Run(context.Background(), []Target{{Alias: "ok-1"}, {Alias: "bad-1"}}, opts)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.ExitCode != 1 || res.ErrorCode != "remote_command_failed" {
		t.Fatalf("ExitCode=%d ErrorCode=%q, want 1 / remote_command_failed", res.ExitCode, res.ErrorCode)
	}
	if res.Results[1].Status != StatusFailed || res.Results[1].ExitCode == nil || *res.Results[1].ExitCode != 3 {
		t.Fatalf("bad-1 result = %+v", res.Results[1])
	}
}

func TestRunPerHostTimeoutIsolatesSlowHost(t *testing.T) {
	opts := fakeSSHOptions(t, "timeout_mix")
	opts.Timeout = 1500 * time.Millisecond
	opts.Parallel = 2

	start := time.Now()
	res, err := Run(context.Background(), []Target{{Alias: "slow-1"}, {Alias: "fast-1"}}, opts)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if elapsed > 6*time.Second {
		t.Fatalf("timeout took too long: %s", elapsed)
	}
	if res.ExitCode != 1 || res.ErrorCode != "remote_command_failed" {
		t.Fatalf("ExitCode=%d ErrorCode=%q", res.ExitCode, res.ErrorCode)
	}
	if res.Results[0].Status != StatusTimeout || !res.Results[0].TimedOut || res.Results[0].ExitCode != nil {
		t.Fatalf("slow-1 result = %+v", res.Results[0])
	}
	if res.Results[1].Status != StatusOK || res.Results[1].Stdout != "fast fast-1\n" {
		t.Fatalf("fast-1 result = %+v", res.Results[1])
	}
	if res.Summary != (Summary{Total: 2, Succeeded: 1, Failed: 1, Unreachable: 0, TimedOut: 1}) {
		t.Fatalf("Summary = %+v", res.Summary)
	}
}

func TestRunRespectsParallelLimit(t *testing.T) {
	lockDir := t.TempDir()
	opts := fakeSSHOptions(t, "parallel_limit", "FAKE_LOCK_DIR="+lockDir)
	opts.Parallel = 2
	opts.Timeout = 5 * time.Second

	targets := []Target{{Alias: "h1"}, {Alias: "h2"}, {Alias: "h3"}, {Alias: "h4"}, {Alias: "h5"}}
	res, err := Run(context.Background(), targets, opts)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("ExitCode=%d results=%+v", res.ExitCode, res.Results)
	}
	for _, r := range res.Results {
		n, err := strconv.Atoi(strings.TrimSpace(r.Stdout))
		if err != nil {
			t.Fatalf("parse concurrency count %q: %v", r.Stdout, err)
		}
		if n > 2 {
			t.Fatalf("observed %d concurrent ssh processes, exceeds --parallel 2", n)
		}
	}
}

func TestRunMissingSSHReturnsSSHNotFound(t *testing.T) {
	opts := Options{
		Command: []string{"hostname"},
		LookPath: func(string) (string, error) {
			return "", exec.ErrNotFound
		},
	}
	_, err := Run(context.Background(), []Target{{Alias: "web-1"}}, opts)
	var he *Error
	if !errors.As(err, &he) || he.Code != "ssh_not_found" {
		t.Fatalf("expected ssh_not_found error, got %v", err)
	}
}

func TestRunWithConfiguredSSHSpecAndMissingPath(t *testing.T) {
	binDir := t.TempDir()
	srcFile := filepath.Join(binDir, "main.go")
	if err := os.WriteFile(srcFile, []byte("package main\nimport (\"fmt\"; \"os\"; \"strings\")\nfunc main() {\n\tfmt.Println(\"CUSTOM_EXEC:\" + strings.Join(os.Args[1:], \"|\"))\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	suffix := ""
	if runtime.GOOS == "windows" {
		suffix = ".exe"
	}
	fakeSSH := filepath.Join(binDir, "custom-exec-ssh"+suffix)
	if out, err := exec.Command("go", "build", "-o", fakeSSH, srcFile).CombinedOutput(); err != nil {
		t.Fatalf("build fake ssh: %v %s", err, out)
	}

	t.Setenv("PATH", "")
	res, err := Run(context.Background(), []Target{{Alias: "web-1"}}, Options{
		Command: []string{"uname"},
		SSH:     settings.SSHSpec{Value: fakeSSH, Source: "/cfg/config.toml", SourceType: settings.SourceFile},
	})
	if err != nil || res.ExitCode != 0 || len(res.Results) != 1 || !strings.Contains(res.Results[0].Stdout, "CUSTOM_EXEC:") {
		t.Fatalf("Run custom SSHSpec: err=%v res=%+v", err, res)
	}

	_, err = Run(context.Background(), []Target{{Alias: "web-1"}}, Options{
		Command: []string{"uname"},
		SSH:     settings.SSHSpec{Value: filepath.Join(binDir, "missing-ssh"), Source: "/cfg/config.toml", SourceType: settings.SourceFile},
	})
	var he *Error
	var nfe *settings.SSHNotFoundError
	if !errors.As(err, &he) || he.Code != "ssh_not_found" || !errors.As(err, &nfe) || !nfe.Spec.FromConfig() {
		t.Fatalf("expected ssh_not_found wrapping SSHNotFoundError, got %v", err)
	}
}

func TestMergeEnvCaseSensitivity(t *testing.T) {
	base := []string{"PATH=/bin", "sshc_config=/old"}
	got := mergeEnv(base, []string{"SSHC_CONFIG=/new"})
	count := 0
	for _, kv := range got {
		if strings.EqualFold(strings.SplitN(kv, "=", 2)[0], "SSHC_CONFIG") {
			count++
		}
	}
	if runtime.GOOS == "windows" {
		if count != 1 {
			t.Fatalf("windows mergeEnv expected 1 SSHC_CONFIG entry, got %v", got)
		}
	} else {
		if count != 2 {
			t.Fatalf("unix mergeEnv expected case-sensitive keys, got %v", got)
		}
	}
}
