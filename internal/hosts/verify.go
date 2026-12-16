package hosts

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	sc "github.com/bestony/sshc/internal/sshconfig"
)

const (
	// VerifyProbeHost is a reserved RFC 2606 hostname passed to `ssh -F <config> -G <probe>`
	// so OpenSSH parses the entire configuration tree without opening any network connection.
	VerifyProbeHost = "sshc-verify-probe.invalid"
	// VerifyTimeout bounds a single post-write `ssh -G` verification run.
	VerifyTimeout = 5 * time.Second
)

// VerifySkipReason classifies why post-write `ssh -G` verification was skipped with a warning.
type VerifySkipReason string

const (
	VerifySkipNone        VerifySkipReason = ""
	VerifySkipSSHNotFound VerifySkipReason = "ssh_not_found"
	VerifySkipMatchExec   VerifySkipReason = "match_exec"
	VerifySkipTimeout     VerifySkipReason = "timeout"
)

// VerifyOptions controls post-write `ssh -G` verification on ssh_config commits.
// The zero value enables verification with safe defaults (allow_exec=false, timeout=5s).
type VerifyOptions struct {
	Disabled    bool // true disables post-write verification (--no-verify or verify_write = false)
	AllowExec   bool // true permits invoking ssh -G when config tree contains Match exec
	RootConfig  string
	SSHBinary   string // defaults to "ssh"
	Timeout     time.Duration
	LookPath    func(string) (string, error)
	UserHomeDir func() (string, error)
	RunSSH      func(ctx context.Context, bin string, args []string) (stderr []byte, err error)
}

// VerifyWarning represents a non-fatal warning emitted when post-write verification is skipped.
type VerifyWarning struct {
	Code    string           // always "verify_skipped"
	Reason  VerifySkipReason // "ssh_not_found" | "match_exec" | "timeout"
	SSHBin  string
	Timeout time.Duration
}

// ConfigRejectedError is returned when post-write `ssh -G` rejects the written ssh_config
// and sshc successfully rolled back the modified file(s) to their pre-write state.
type ConfigRejectedError struct {
	RootConfig string
	SSHOutput  string
	Line       int
	MultiFile  bool
	KeyPath    string
	RemoteDone bool
}

func (e *ConfigRejectedError) Error() string {
	if e == nil {
		return ""
	}
	if e.SSHOutput != "" {
		return fmt.Sprintf("config_rejected: %s", e.SSHOutput)
	}
	return "config_rejected"
}

// RollbackFailedError is returned when post-write `ssh -G` rejects the written ssh_config
// and automatic rollback itself fails; backup files are preserved on disk and listed in BackupPaths.
type RollbackFailedError struct {
	SSHOutput   string
	RollbackErr error
	BackupPaths []string
}

func (e *RollbackFailedError) Error() string {
	if e == nil {
		return ""
	}
	return fmt.Sprintf("write_failed: rollback failed (%v); backups: %s", e.RollbackErr, strings.Join(e.BackupPaths, ", "))
}

func (e *RollbackFailedError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.RollbackErr
}

var (
	sshLineColonRE = regexp.MustCompile(`(?i)\bline\s+(\d+)\s*:`)
	sshLinePlainRE = regexp.MustCompile(`(?i)\bline\s+(\d+)\b`)
)

func extractSSHLineNumber(output string) int {
	if m := sshLineColonRE.FindStringSubmatch(output); len(m) == 2 {
		if n, err := strconv.Atoi(m[1]); err == nil && n > 0 {
			return n
		}
	}
	if m := sshLinePlainRE.FindStringSubmatch(output); len(m) == 2 {
		if n, err := strconv.Atoi(m[1]); err == nil && n > 0 {
			return n
		}
	}
	return 0
}

func normalizeSSHStderr(stderr []byte, runErr error) string {
	text := strings.ReplaceAll(string(stderr), "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	text = strings.TrimSpace(text)
	if text == "" && runErr != nil {
		text = strings.TrimSpace(runErr.Error())
	}
	return text
}

func resolveVerifyRootConfig(opts VerifyOptions, tree, fallbackTree *sc.ConfigTree, fallbackHome func() (string, error)) string {
	homeFn := opts.UserHomeDir
	if homeFn == nil {
		homeFn = fallbackHome
	}
	if homeFn == nil {
		homeFn = os.UserHomeDir
	}
	if raw := strings.TrimSpace(opts.RootConfig); raw != "" {
		if expanded, err := expandUserPath(raw, homeFn); err == nil {
			return filepath.Clean(expanded)
		}
		return filepath.Clean(raw)
	}
	if tree != nil && tree.RootPath != "" {
		return filepath.Clean(tree.RootPath)
	}
	if fallbackTree != nil && fallbackTree.RootPath != "" {
		return filepath.Clean(fallbackTree.RootPath)
	}
	if home, err := homeFn(); err == nil && home != "" {
		return filepath.Join(home, ".ssh", "config")
	}
	return ""
}

func hasPotentialMatchExec(rootPath string, loadOpts []sc.LoadOption) bool {
	postTree, _ := sc.LoadFile(rootPath, loadOpts...)
	if postTree == nil {
		return false
	}
	if postTree.HasMatchExec {
		return true
	}
	for _, doc := range postTree.Files {
		for _, dir := range doc.AllDirectives() {
			if dir.CanonicalKey == "Match" || strings.EqualFold(dir.RawKeyword, "Match") {
				if strings.Contains(strings.ToLower(dir.RawValue), "exec") {
					return true
				}
			}
		}
	}
	return false
}

func resolveSSHExecutable(opts VerifyOptions) (binLabel, resolved string, ok bool) {
	raw := strings.TrimSpace(opts.SSHBinary)
	if raw == "" {
		raw = "ssh"
	}
	binLabel = raw
	expanded := raw
	if raw == "~" || strings.HasPrefix(raw, "~/") || strings.HasPrefix(raw, `~\`) {
		homeFn := opts.UserHomeDir
		if homeFn == nil {
			homeFn = os.UserHomeDir
		}
		home, err := homeFn()
		if err != nil || home == "" {
			return binLabel, "", false
		}
		if raw == "~" {
			expanded = home
		} else {
			rest := filepath.FromSlash(strings.ReplaceAll(raw[2:], `\`, "/"))
			expanded = filepath.Join(home, rest)
		}
	}

	if opts.RunSSH != nil && opts.LookPath == nil {
		if info, err := os.Stat(expanded); err == nil && info.IsDir() {
			return binLabel, "", false
		}
		return binLabel, expanded, true
	}

	lookPath := opts.LookPath
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	found, err := lookPath(expanded)
	if err != nil || strings.TrimSpace(found) == "" {
		return binLabel, "", false
	}
	if info, statErr := os.Stat(found); statErr == nil {
		if info.IsDir() {
			return binLabel, "", false
		}
	} else if opts.RunSSH == nil {
		return binLabel, "", false
	}
	return binLabel, found, true
}

func defaultRunSSH(ctx context.Context, bin string, args []string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Stdin = strings.NewReader("")
	cmd.Stdout = io.Discard
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	cmd.WaitDelay = time.Second
	err := cmd.Run()
	return stderr.Bytes(), err
}

func verifyPostWrite(ctx context.Context, rootPath string, loadOpts []sc.LoadOption, opts VerifyOptions) ([]VerifyWarning, error) {
	if opts.Disabled {
		return nil, nil
	}
	if strings.TrimSpace(rootPath) == "" {
		return nil, nil
	}
	// If the write removed the root config (e.g., undo or backup restore of a newly created
	// ~/.ssh/config), skip verification silently without emitting verify_skipped.
	if _, err := os.Stat(rootPath); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}

	// Re-read the on-disk config tree after the write and block ssh invocation whenever
	// Match exec is present (or conservatively ambiguous) unless AllowExec is explicitly true.
	if !opts.AllowExec && hasPotentialMatchExec(rootPath, loadOpts) {
		return []VerifyWarning{{
			Code:   "verify_skipped",
			Reason: VerifySkipMatchExec,
		}}, nil
	}

	binLabel, resolvedBin, ok := resolveSSHExecutable(opts)
	if !ok {
		return []VerifyWarning{{
			Code:   "verify_skipped",
			Reason: VerifySkipSSHNotFound,
			SSHBin: binLabel,
		}}, nil
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = VerifyTimeout
	}
	if ctx == nil {
		ctx = context.Background()
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	runner := opts.RunSSH
	if runner == nil {
		runner = defaultRunSSH
	}
	args := []string{"-F", rootPath, "-G", VerifyProbeHost}
	stderr, err := runner(runCtx, resolvedBin, args)
	if err == nil {
		return nil, nil
	}
	if errors.Is(runCtx.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
		return []VerifyWarning{{
			Code:    "verify_skipped",
			Reason:  VerifySkipTimeout,
			SSHBin:  binLabel,
			Timeout: timeout,
		}}, nil
	}
	if errors.Is(err, exec.ErrNotFound) || errors.Is(err, os.ErrNotExist) {
		return []VerifyWarning{{
			Code:   "verify_skipped",
			Reason: VerifySkipSSHNotFound,
			SSHBin: binLabel,
		}}, nil
	}

	out := normalizeSSHStderr(stderr, err)
	return nil, &ConfigRejectedError{
		RootConfig: rootPath,
		SSHOutput:  out,
		Line:       extractSSHLineNumber(out),
	}
}
