// Package hostexec provides bounded concurrent, non-interactive remote command execution
// over system OpenSSH, decoupled from CLI and TUI layers so future GUIs can reuse it directly.
package hostexec

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bestony/sshc/internal/settings"
)

const (
	// DefaultParallel is the default maximum number of concurrent ssh subprocesses.
	DefaultParallel = 8
	// DefaultTimeout is the default per-host total execution timeout.
	DefaultTimeout = 30 * time.Second
	// ExitUnreachable is the exit code returned when all target hosts are unreachable.
	ExitUnreachable = 10
)

// Status classifies the execution outcome of a single target host.
type Status string

const (
	StatusOK          Status = "ok"
	StatusFailed      Status = "failed"
	StatusUnreachable Status = "unreachable"
	StatusTimeout     Status = "timeout"
)

// StreamKind identifies whether a streamed output line originated from remote stdout or stderr.
type StreamKind string

const (
	StreamStdout StreamKind = "stdout"
	StreamStderr StreamKind = "stderr"
)

// LineEvent represents one complete line emitted in real time by a target host.
type LineEvent struct {
	Alias  string
	Stream StreamKind
	Line   string
}

// Target identifies one concrete SSH host alias to execute against.
type Target struct {
	Alias string
}

// Error reports a pre-execution failure such as missing system ssh.
type Error struct {
	Code   string
	Detail string
	Err    error
}

func (e *Error) Error() string {
	if e.Detail == "" {
		return e.Code
	}
	return e.Code + ": " + e.Detail
}

func (e *Error) Unwrap() error { return e.Err }

// Options configures a concurrent remote command execution batch.
type Options struct {
	ConfigPath   string
	Command      []string
	Parallel     int
	Timeout      time.Duration
	SSH          settings.SSHSpec
	SSHBinary    string
	LookPath     func(string) (string, error)
	UserHomeDir  func() (string, error)
	BaseEnv      []string
	OnLine       func(LineEvent)
	BuildCommand func(ctx context.Context, path string, args, env []string) *exec.Cmd
}

// Result captures the JSON-serializable execution result for a single target host.
type Result struct {
	Alias      string  `json:"alias"`
	Status     Status  `json:"status"`
	ExitCode   *int    `json:"exit_code"`
	Stdout     string  `json:"stdout"`
	Stderr     string  `json:"stderr"`
	DurationMS int64   `json:"duration_ms"`
	TimedOut   bool    `json:"timed_out"`
	Error      *string `json:"error"`
}

// Summary aggregates per-host outcomes across a RunResult.
type Summary struct {
	Total       int `json:"total"`
	Succeeded   int `json:"succeeded"`
	Failed      int `json:"failed"`
	Unreachable int `json:"unreachable"`
	TimedOut    int `json:"timed_out"`
}

// RunResult holds ordered per-host results, summary counts, and the overall failure classification.
type RunResult struct {
	Command   []string
	Results   []Result
	Summary   Summary
	ErrorCode string
	ExitCode  int
}

// ConnectTimeoutSeconds computes the integer OpenSSH ConnectTimeout (in seconds)
// paired with a per-host total timeout so blackholed TCP connects cleanly exit 255
// before the outer context kills ssh.
func ConnectTimeoutSeconds(timeout time.Duration) int {
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	if timeout >= 2*time.Second {
		return int(timeout/time.Second) - 1
	}
	return 1
}

// BuildSSHArgs builds OpenSSH 8.1+ compatible non-interactive invocation arguments.
func BuildSSHArgs(alias, configPath string, timeout time.Duration, command []string) []string {
	args := make([]string, 0, len(command)+8)
	if configPath != "" {
		args = append(args, "-F", configPath)
	}
	args = append(args,
		"-T",
		"-o", "BatchMode=yes",
		"-o", "ConnectTimeout="+strconv.Itoa(ConnectTimeoutSeconds(timeout)),
		alias,
	)
	args = append(args, command...)
	return args
}

// Run executes opts.Command across targets concurrently using system ssh.
// Per-host failures never abort remaining hosts; results always preserve target order.
func Run(ctx context.Context, targets []Target, opts Options) (*RunResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	parallel := opts.Parallel
	if parallel <= 0 {
		parallel = DefaultParallel
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	spec := opts.SSH
	if spec.Value == "" {
		if opts.SSHBinary != "" {
			spec = settings.SSHSpec{Value: opts.SSHBinary, Source: "default", SourceType: settings.SourceDefault}
		} else {
			spec = settings.DefaultSSHSpec()
		}
	}
	sshPath, err := settings.ResolveSSH(spec, settings.ResolveSSHOptions{
		LookPath:    opts.LookPath,
		UserHomeDir: opts.UserHomeDir,
	})
	if err != nil {
		var nfe *settings.SSHNotFoundError
		if errors.As(err, &nfe) {
			return nil, &Error{Code: "ssh_not_found", Detail: nfe.Spec.Normalized().Value, Err: nfe}
		}
		return nil, &Error{Code: "read_failed", Detail: err.Error(), Err: err}
	}

	var childEnv []string
	if opts.ConfigPath != "" {
		base := opts.BaseEnv
		if base == nil {
			base = os.Environ()
		}
		absCfg := opts.ConfigPath
		if abs, absErr := filepath.Abs(opts.ConfigPath); absErr == nil {
			absCfg = abs
		}
		childEnv = mergeEnv(base, []string{"SSHC_CONFIG=" + absCfg})
	} else if opts.BaseEnv != nil {
		childEnv = append([]string(nil), opts.BaseEnv...)
	}

	results := make([]Result, len(targets))
	if len(targets) == 0 {
		return &RunResult{
			Command:  append([]string(nil), opts.Command...),
			Results:  results,
			Summary:  Summary{},
			ExitCode: 0,
		}, nil
	}

	workers := min(parallel, len(targets))
	jobs := make(chan int)

	var lineMu sync.Mutex
	var emitLine func(LineEvent)
	if opts.OnLine != nil {
		emitLine = func(ev LineEvent) {
			lineMu.Lock()
			defer lineMu.Unlock()
			opts.OnLine(ev)
		}
	}

	var wg sync.WaitGroup
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			for idx := range jobs {
				results[idx] = runOne(ctx, targets[idx], sshPath, opts, timeout, childEnv, emitLine)
			}
		}()
	}

	for i := range targets {
		jobs <- i
	}
	close(jobs)
	wg.Wait()

	summary := Summarize(results)
	out := &RunResult{
		Command: append([]string(nil), opts.Command...),
		Results: results,
		Summary: summary,
	}
	switch {
	case summary.Failed == 0:
		out.ExitCode = 0
	case summary.Total > 0 && summary.Unreachable == summary.Total:
		out.ErrorCode = "unreachable"
		out.ExitCode = ExitUnreachable
	default:
		out.ErrorCode = "remote_command_failed"
		out.ExitCode = 1
	}
	return out, nil
}

// Summarize aggregates per-host results into Summary counts.
func Summarize(results []Result) Summary {
	s := Summary{Total: len(results)}
	for _, r := range results {
		switch r.Status {
		case StatusOK:
			s.Succeeded++
		case StatusUnreachable:
			s.Failed++
			s.Unreachable++
		case StatusTimeout:
			s.Failed++
			s.TimedOut++
		default:
			s.Failed++
		}
	}
	return s
}

func runOne(
	parentCtx context.Context,
	target Target,
	sshPath string,
	opts Options,
	timeout time.Duration,
	childEnv []string,
	emitLine func(LineEvent),
) Result {
	hostCtx, cancel := context.WithTimeout(parentCtx, timeout)
	defer cancel()

	args := BuildSSHArgs(target.Alias, opts.ConfigPath, timeout, opts.Command)
	var cmd *exec.Cmd
	if opts.BuildCommand != nil {
		cmd = opts.BuildCommand(hostCtx, sshPath, args, childEnv)
	} else {
		cmd = exec.CommandContext(hostCtx, sshPath, args...)
		if childEnv != nil {
			cmd.Env = childEnv
		}
	}
	// Isolate child stdin from parent stdin so parallel ssh invocations never block or compete.
	cmd.Stdin = nil
	stdoutW := &lineCapturingWriter{alias: target.Alias, stream: StreamStdout, emit: emitLine}
	stderrW := &lineCapturingWriter{alias: target.Alias, stream: StreamStderr, emit: emitLine}
	cmd.Stdout = stdoutW
	cmd.Stderr = stderrW
	procGuard := configureProcessTree(cmd)

	start := time.Now()
	if err := cmd.Start(); err != nil {
		dur := time.Since(start).Milliseconds()
		msg := err.Error()
		return Result{
			Alias:      target.Alias,
			Status:     StatusUnreachable,
			DurationMS: dur,
			Error:      &msg,
		}
	}
	cleanupProc := procGuard.afterStart(cmd)
	defer cleanupProc()

	waitErr := cmd.Wait()
	dur := time.Since(start).Milliseconds()
	stdoutW.Flush()
	stderrW.Flush()

	stdoutStr := stdoutW.String()
	stderrStr := stderrW.String()

	if waitErr == nil || (errors.Is(waitErr, exec.ErrWaitDelay) && !errors.Is(hostCtx.Err(), context.DeadlineExceeded) && cmd.ProcessState != nil && cmd.ProcessState.ExitCode() == 0) {
		zero := 0
		return Result{
			Alias:      target.Alias,
			Status:     StatusOK,
			ExitCode:   &zero,
			Stdout:     stdoutStr,
			Stderr:     stderrStr,
			DurationMS: dur,
			TimedOut:   false,
			Error:      nil,
		}
	}

	if errors.Is(hostCtx.Err(), context.DeadlineExceeded) {
		msg := fmt.Sprintf("command timed out after %s", timeout)
		return Result{
			Alias:      target.Alias,
			Status:     StatusTimeout,
			ExitCode:   nil,
			Stdout:     stdoutStr,
			Stderr:     stderrStr,
			DurationMS: dur,
			TimedOut:   true,
			Error:      &msg,
		}
	}

	if code, ok := processExitCode(cmd.ProcessState); ok {
		if code == 255 {
			msg := firstNonEmptyLine(stderrStr)
			if msg == "" {
				msg = "ssh connection failed (exit status 255)"
			}
			return Result{
				Alias:      target.Alias,
				Status:     StatusUnreachable,
				ExitCode:   &code,
				Stdout:     stdoutStr,
				Stderr:     stderrStr,
				DurationMS: dur,
				TimedOut:   false,
				Error:      &msg,
			}
		}
		msg := fmt.Sprintf("remote command exited with status %d", code)
		return Result{
			Alias:      target.Alias,
			Status:     StatusFailed,
			ExitCode:   &code,
			Stdout:     stdoutStr,
			Stderr:     stderrStr,
			DurationMS: dur,
			TimedOut:   false,
			Error:      &msg,
		}
	}

	msg := waitErr.Error()
	return Result{
		Alias:      target.Alias,
		Status:     StatusUnreachable,
		ExitCode:   nil,
		Stdout:     stdoutStr,
		Stderr:     stderrStr,
		DurationMS: dur,
		TimedOut:   false,
		Error:      &msg,
	}
}

// lineCapturingWriter captures raw bytes losslessly while streaming complete
// newline-delimited lines (with optional trailing CR stripped) to emit.
type lineCapturingWriter struct {
	mu      sync.Mutex
	raw     bytes.Buffer
	lineBuf bytes.Buffer
	alias   string
	stream  StreamKind
	emit    func(LineEvent)
}

func (w *lineCapturingWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	w.mu.Lock()
	_, _ = w.raw.Write(p)
	if w.emit == nil {
		w.mu.Unlock()
		return len(p), nil
	}
	var ready []string
	rest := p
	for len(rest) > 0 {
		idx := bytes.IndexByte(rest, '\n')
		if idx < 0 {
			_, _ = w.lineBuf.Write(rest)
			break
		}
		_, _ = w.lineBuf.Write(rest[:idx])
		line := bytes.TrimSuffix(w.lineBuf.Bytes(), []byte{'\r'})
		ready = append(ready, string(line))
		w.lineBuf.Reset()
		rest = rest[idx+1:]
	}
	w.mu.Unlock()

	for _, line := range ready {
		w.emit(LineEvent{Alias: w.alias, Stream: w.stream, Line: line})
	}
	return len(p), nil
}

func (w *lineCapturingWriter) Flush() {
	if w.emit == nil {
		return
	}
	w.mu.Lock()
	var line string
	hasLine := false
	if w.lineBuf.Len() > 0 {
		trimmed := bytes.TrimSuffix(w.lineBuf.Bytes(), []byte{'\r'})
		line = string(trimmed)
		w.lineBuf.Reset()
		hasLine = true
	}
	w.mu.Unlock()
	if hasLine {
		w.emit(LineEvent{Alias: w.alias, Stream: w.stream, Line: line})
	}
}

func (w *lineCapturingWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.raw.String()
}

func firstNonEmptyLine(s string) string {
	for _, line := range strings.Split(s, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func mergeEnv(base, overrides []string) []string {
	merged := append([]string(nil), base...)
	for _, kv := range overrides {
		key, _, hasEq := strings.Cut(kv, "=")
		if !hasEq {
			merged = append(merged, kv)
			continue
		}
		replaced := false
		for i, existing := range merged {
			ek, _, ok := strings.Cut(existing, "=")
			if !ok {
				continue
			}
			same := ek == key
			if runtime.GOOS == "windows" {
				same = strings.EqualFold(ek, key)
			}
			if same {
				merged[i] = kv
				replaced = true
				break
			}
		}
		if !replaced {
			merged = append(merged, kv)
		}
	}
	return merged
}
