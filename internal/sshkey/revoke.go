package sshkey

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/bestony/sshc/internal/hosts"
	"github.com/bestony/sshc/internal/settings"
	sc "github.com/bestony/sshc/internal/sshconfig"
	"github.com/bestony/sshc/internal/terminal"
)

// DefaultRevokeTimeout is the default ConnectTimeout used by key revoke.
const DefaultRevokeTimeout = DefaultCopyTimeout

// remoteRevokeCmd executes a two-phase stdin/stdout protocol on a POSIX remote shell:
//  1. Prints SSHC_REVOKE_READY and waits for an action line ("REVOKE" or "ABORT").
//  2. On non-REVOKE, exits cleanly without touching ~/.ssh/authorized_keys.
//  3. On REVOKE, reads target key type and base64 key content from stdin (never shell-interpolated),
//     filters ~/.ssh/authorized_keys via POSIX awk preserving all other lines/comments/blank lines,
//     writes a leading-dot temp file in ~/.ssh with 0600 permissions, and atomically replaces it
//     only when at least one matching entry was removed.
const remoteRevokeCmd = `sh -c '
printf "SSHC_REVOKE_READY\n"
IFS= read -r action || exit 0
if [ "$action" != "REVOKE" ]; then
  printf "SSHC_REVOKE_ABORTED\n"
  exit 0
fi
IFS= read -r target_type || exit 1
IFS= read -r target_blob || exit 1
ak="$HOME/.ssh/authorized_keys"
if [ ! -e "$ak" ]; then
  printf "SSHC_REVOKE_ABSENT\n"
  exit 0
fi
if [ ! -f "$ak" ] || [ ! -r "$ak" ]; then
  printf "cannot read authorized_keys\n" >&2
  exit 1
fi
umask 077
tmp="$HOME/.ssh/.authorized_keys.sshc.$$"
trap '\''rm -f "$tmp"'\'' EXIT HUP INT TERM
: > "$tmp" && chmod 600 "$tmp" || exit 1
removed=$(awk -v kt="$target_type" -v kb="$target_blob" -v out="$tmp" '\''
function is_ws(c) { return c == " " || c == "\t" }
function ltrim(s,    i, n) {
  n = length(s)
  for (i = 1; i <= n && is_ws(substr(s, i, 1)); i++) {}
  return substr(s, i)
}
function next_tok(s,    i, n) {
  n = length(s)
  for (i = 1; i <= n && !is_ws(substr(s, i, 1)); i++) {}
  return substr(s, 1, i - 1)
}
function after_tok(s, tok) {
  return ltrim(substr(s, length(tok) + 1))
}
function skip_opts(s,    i, n, in_q, esc, c) {
  n = length(s)
  in_q = 0; esc = 0
  for (i = 1; i <= n; i++) {
    c = substr(s, i, 1)
    if (esc) { esc = 0; continue }
    if (in_q && c == "\\") { esc = 1; continue }
    if (c == "\"") { in_q = !in_q; continue }
    if (!in_q && is_ws(c)) { return ltrim(substr(s, i)) }
  }
  return ""
}
BEGIN { removed = 0 }
{
  raw = $0
  s = raw
  if (length(s) > 0 && substr(s, length(s), 1) == "\r") {
    s = substr(s, 1, length(s) - 1)
  }
  s = ltrim(s)
  matched = 0
  if (s != "" && substr(s, 1, 1) != "#") {
    t1 = next_tok(s)
    if (t1 == kt) {
      t2 = next_tok(after_tok(s, t1))
      if (t2 == kb) matched = 1
    } else {
      rest = skip_opts(s)
      if (rest != "") {
        k1 = next_tok(rest)
        if (k1 == kt) {
          k2 = next_tok(after_tok(rest, k1))
          if (k2 == kb) matched = 1
        }
      }
    }
  }
  if (matched) {
    removed++
  } else {
    print raw > out
  }
}
END {
  if (close(out) != 0) exit 1
  print removed
}
'\'' "$ak") || exit 1
if [ "${removed:-0}" -eq 0 ]; then
  rm -f "$tmp"
  printf "SSHC_REVOKE_ABSENT\n"
  exit 0
fi
chmod 600 "$tmp" && mv -f "$tmp" "$ak" && printf "SSHC_REVOKE_REMOVED %s\n" "$removed"
'`

// RevokeStatus enumerates per-host outcomes of sshc key revoke.
type RevokeStatus string

const (
	RevokeStatusRevoked       RevokeStatus = "revoked"
	RevokeStatusAlreadyAbsent RevokeStatus = "already_absent"
	RevokeStatusDryRun        RevokeStatus = "dry_run"
	RevokeStatusBlocked       RevokeStatus = "blocked"
	RevokeStatusUnreachable   RevokeStatus = "unreachable"
	RevokeStatusFailed        RevokeStatus = "failed"
)

// RevokeTarget describes one resolved host and validated public key scheduled for revocation.
type RevokeTarget struct {
	Alias         string
	Host          string
	User          string
	Port          int
	PublicKey     *PublicKeyInfo
	MatchAffected bool
}

// RevokeWarning captures a non-fatal structured warning produced during planning or execution.
type RevokeWarning struct {
	Code   string // no_matching_hosts | duplicate_alias | self_lockout_forced
	Alias  string
	Detail string
}

// RevokePlan holds resolved targets and planning warnings prior to confirmation or execution.
type RevokePlan struct {
	Targets  []RevokeTarget
	Warnings []RevokeWarning
}

// RevokePlanRequest configures target selection and public key resolution for key revoke.
type RevokePlanRequest struct {
	Alias       string
	Tags        []string
	KeyPath     string
	KeyPathSet  bool
	UserHomeDir func() (string, error)
}

// RevokeSessionResult captures the raw outcome of a single two-phase SSH revoke session.
type RevokeSessionResult struct {
	ReadyReached      bool
	UsedForConnection bool
	Aborted           bool
	Removed           int
	AlreadyAbsent     bool
	Stderr            string
	Err               error
}

// RevokeSessionRunner executes one two-phase SSH revoke invocation for a target host.
type RevokeSessionRunner func(ctx context.Context, args []string, target RevokeTarget, force bool) RevokeSessionResult

// RevokeExecRequest configures remote execution over a resolved RevokePlan.
type RevokeExecRequest struct {
	ConfigPath     string
	IdentityFile   string // Optional private key path; when set, forces pubkey auth exclusively with this key.
	ForceBatchMode bool   // Optional flag to enforce BatchMode=yes even when stdin is a terminal.
	Force          bool
	DryRun         bool
	Timeout        time.Duration
	JSONMode       bool
	Stdin          io.Reader
	Prober         terminal.Prober
	SSH            settings.SSHSpec
	LookPath       func(string) (string, error)
	UserHomeDir    func() (string, error)
	RunSession     RevokeSessionRunner
}

// RevokeHostResult reports the per-host outcome of key revoke in JSON and text output.
type RevokeHostResult struct {
	Alias             string       `json:"alias"`
	Host              string       `json:"host"`
	User              string       `json:"user"`
	Port              int          `json:"port"`
	PublicKeyPath     string       `json:"public_key_path"`
	Fingerprint       string       `json:"fingerprint"`
	Status            RevokeStatus `json:"status"`
	Changed           bool         `json:"changed"`
	Removed           int          `json:"removed"`
	AlreadyAbsent     bool         `json:"already_absent"`
	UsedForConnection bool         `json:"used_for_connection"`
	ErrorCode         *string      `json:"error_code"`
	Error             *string      `json:"error"`
}

// RevokeSummary aggregates per-host outcome counts.
type RevokeSummary struct {
	Total         int `json:"total"`
	Revoked       int `json:"revoked"`
	AlreadyAbsent int `json:"already_absent"`
	DryRun        int `json:"dry_run"`
	Blocked       int `json:"blocked"`
	Unreachable   int `json:"unreachable"`
	Failed        int `json:"failed"`
}

// RevokeResult is the unified data payload for `sshc key revoke --json`.
type RevokeResult struct {
	Changed  bool               `json:"changed"`
	DryRun   bool               `json:"dry_run"`
	Results  []RevokeHostResult `json:"results"`
	Summary  RevokeSummary      `json:"summary"`
	Warnings []RevokeWarning    `json:"-"`
}

// PlanRevoke statically resolves target host(s) and public key(s) for key revoke
// without invoking ssh, ssh -G, or executing Match exec directives.
func PlanRevoke(tree *sc.ConfigTree, evalCtx sc.EvalContext, req RevokePlanRequest) (*RevokePlan, error) {
	if err := validateTree(tree); err != nil {
		return nil, err
	}

	hasAlias := req.Alias != ""
	hasTags := len(req.Tags) > 0
	if hasAlias == hasTags {
		return nil, &Error{Code: "invalid_usage", Detail: "provide either ALIAS or --tag"}
	}
	if hasAlias {
		if strings.TrimSpace(req.Alias) == "" || strings.HasPrefix(req.Alias, "-") || strings.IndexFunc(req.Alias, unicode.IsControl) >= 0 {
			return nil, &Error{Code: "invalid_usage", Detail: req.Alias}
		}
	}
	for _, tag := range req.Tags {
		trimmed := strings.TrimSpace(tag)
		if trimmed == "" || strings.Contains(tag, ",") || strings.IndexFunc(tag, unicode.IsControl) >= 0 {
			return nil, &Error{Code: "invalid_value", Detail: fmt.Sprintf("--tag %q", tag)}
		}
	}
	if req.KeyPathSet && strings.TrimSpace(req.KeyPath) == "" {
		return nil, &Error{Code: "invalid_value", Detail: `--key ""`}
	}
	if req.KeyPath != "" && strings.TrimSpace(req.KeyPath) == "" {
		return nil, &Error{Code: "invalid_value", Detail: fmt.Sprintf("--key %q", req.KeyPath)}
	}

	homeFn := req.UserHomeDir
	if homeFn == nil {
		homeFn = os.UserHomeDir
	}
	home, err := homeFn()
	if err != nil {
		return nil, &Error{Code: "read_failed", Detail: err.Error(), Err: err}
	}
	if evalCtx.HomeDir == "" {
		evalCtx.HomeDir = home
	}

	cat := hosts.Index(tree)
	var aliases []string
	var warnings []RevokeWarning

	if hasAlias {
		if _, findErr := cat.Find(req.Alias); findErr != nil {
			return nil, mapHostErr(findErr, "read_failed")
		}
		aliases = []string{req.Alias}
	}

	var explicitPub *PublicKeyInfo
	if strings.TrimSpace(req.KeyPath) != "" {
		pubPath := filepath.Clean(expandUserPath(req.KeyPath, home))
		info, parseErr := ParsePublicKeyFile(pubPath)
		if parseErr != nil {
			return nil, parseErr
		}
		explicitPub = info
	}

	if hasTags {
		entries := cat.FilterEntries(hosts.Filter{Tags: req.Tags})
		if len(entries) == 0 {
			return &RevokePlan{
				Targets:  []RevokeTarget{},
				Warnings: []RevokeWarning{{Code: "no_matching_hosts"}},
			}, nil
		}

		blocksByAlias := make(map[string][]*hosts.Block, len(cat.Entries))
		for _, e := range cat.Entries {
			blocksByAlias[e.Alias] = append(blocksByAlias[e.Alias], e.Block)
		}

		seen := make(map[string]bool, len(entries))
		for _, e := range entries {
			if seen[e.Alias] {
				continue
			}
			seen[e.Alias] = true
			if blocks := blocksByAlias[e.Alias]; len(blocks) > 1 {
				places := make([]string, 0, len(blocks))
				for _, b := range blocks {
					places = append(places, fmt.Sprintf("%s:%d", b.Doc.Path, b.Section.Header.Pos().Line))
				}
				warnings = append(warnings, RevokeWarning{
					Code:   "duplicate_alias",
					Alias:  e.Alias,
					Detail: strings.Join(places, ", "),
				})
			}
			aliases = append(aliases, e.Alias)
		}
	}

	targets := make([]RevokeTarget, 0, len(aliases))
	for _, alias := range aliases {
		resolved := tree.Resolve(alias, evalCtx)
		host := resolved.EffectiveHost
		if host == "" {
			host = alias
		}
		user := evalCtx.LocalUser
		if v, ok := resolved.Get("User"); ok && strings.TrimSpace(v.Expanded) != "" {
			user = strings.TrimSpace(v.Expanded)
		}
		port := 22
		if v, ok := resolved.Get("Port"); ok && strings.TrimSpace(v.Expanded) != "" {
			n, portErr := hosts.ResolvePort(strings.TrimSpace(v.Expanded))
			if portErr != nil {
				return nil, &Error{Code: "invalid_value", Detail: fmt.Sprintf("%s Port=%s", alias, strings.TrimSpace(v.Expanded))}
			}
			port = n
		}

		pubInfo := explicitPub
		if pubInfo == nil {
			resolvedPub, _, keyErr := resolveCopyKey(resolved, home, alias, "")
			if keyErr != nil {
				return nil, keyErr
			}
			pubInfo = resolvedPub
		}

		targets = append(targets, RevokeTarget{
			Alias:         alias,
			Host:          host,
			User:          user,
			Port:          port,
			PublicKey:     pubInfo,
			MatchAffected: len(resolved.SkippedDynamic) > 0 || len(resolved.MatchedMatches) > 0,
		})
	}

	return &RevokePlan{
		Targets:  targets,
		Warnings: warnings,
	}, nil
}

// ExecuteRevoke executes a resolved RevokePlan across all planned hosts sequentially,
// continuing past per-host failures so callers receive a complete summary.
func ExecuteRevoke(ctx context.Context, plan *RevokePlan, req RevokeExecRequest) (*RevokeResult, error) {
	timeout := req.Timeout
	if timeout == 0 {
		timeout = DefaultRevokeTimeout
	}
	if timeout < 0 {
		return nil, &Error{Code: "invalid_value", Detail: "--timeout"}
	}

	res := &RevokeResult{
		Changed: false,
		DryRun:  req.DryRun,
		Results: make([]RevokeHostResult, 0),
	}
	if plan == nil {
		return res, nil
	}
	if len(plan.Warnings) > 0 {
		res.Warnings = append(res.Warnings, plan.Warnings...)
	}
	if len(plan.Targets) == 0 {
		return res, nil
	}

	if req.DryRun {
		for _, tgt := range plan.Targets {
			res.Results = append(res.Results, RevokeHostResult{
				Alias:         tgt.Alias,
				Host:          tgt.Host,
				User:          tgt.User,
				Port:          tgt.Port,
				PublicKeyPath: tgt.PublicKey.Path,
				Fingerprint:   tgt.PublicKey.FingerprintSHA256,
				Status:        RevokeStatusDryRun,
				Changed:       false,
				Removed:       0,
				AlreadyAbsent: false,
			})
		}
		res.Summary = summarizeRevoke(res.Results)
		return res, nil
	}

	runner := req.RunSession
	if runner == nil {
		sshPath, err := settings.ResolveSSH(req.SSH, settings.ResolveSSHOptions{
			LookPath:    req.LookPath,
			UserHomeDir: req.UserHomeDir,
		})
		if err != nil {
			var nfe *settings.SSHNotFoundError
			if errors.As(err, &nfe) {
				return nil, &Error{Code: "ssh_not_found", Detail: nfe.Spec.Normalized().Value, Err: nfe}
			}
			return nil, &Error{Code: "read_failed", Detail: err.Error(), Err: err}
		}
		runner = func(ctx context.Context, args []string, target RevokeTarget, force bool) RevokeSessionResult {
			return runRevokeProcess(ctx, sshPath, req.ConfigPath, args, target, force)
		}
	}

	secs := int(math.Ceil(timeout.Seconds()))
	if secs < 1 {
		secs = 1
	}
	nonInteractive := req.ForceBatchMode || req.JSONMode || !(req.Prober.IsTerminal(req.Stdin) || req.Prober.IsCygwinTerminal(req.Stdin))

	for _, tgt := range plan.Targets {
		args := buildRevokeSSHArgs(req.ConfigPath, req.IdentityFile, secs, nonInteractive, tgt.Alias)
		sess := runner(ctx, args, tgt, req.Force)
		if errors.Is(sess.Err, exec.ErrNotFound) {
			return nil, &Error{Code: "ssh_not_found", Detail: "ssh", Err: sess.Err}
		}

		item := RevokeHostResult{
			Alias:             tgt.Alias,
			Host:              tgt.Host,
			User:              tgt.User,
			Port:              tgt.Port,
			PublicKeyPath:     tgt.PublicKey.Path,
			Fingerprint:       tgt.PublicKey.FingerprintSHA256,
			UsedForConnection: sess.UsedForConnection,
		}

		switch {
		case sess.Aborted && sess.UsedForConnection:
			code := "self_lockout"
			msg := "revoking the key used for this SSH connection may lock you out (pass --force to proceed)"
			item.Status = RevokeStatusBlocked
			item.ErrorCode = &code
			item.Error = &msg
		case !sess.ReadyReached:
			code := classifySSHRevokeError(sess.Stderr, sess.Err)
			detail := extractSSHDiagnostic(sess.Stderr, sess.Err)
			if code == "unreachable" {
				item.Status = RevokeStatusUnreachable
			} else {
				item.Status = RevokeStatusFailed
			}
			item.ErrorCode = &code
			item.Error = &detail
		case sess.Err != nil:
			code := "key_revoke_failed"
			detail := extractSSHDiagnostic(sess.Stderr, sess.Err)
			item.Status = RevokeStatusFailed
			item.ErrorCode = &code
			item.Error = &detail
		case sess.AlreadyAbsent:
			item.Status = RevokeStatusAlreadyAbsent
			item.Changed = false
			item.Removed = 0
			item.AlreadyAbsent = true
		case sess.Removed > 0:
			item.Status = RevokeStatusRevoked
			item.Changed = true
			item.Removed = sess.Removed
			item.AlreadyAbsent = false
			res.Changed = true
			if sess.UsedForConnection && req.Force {
				res.Warnings = append(res.Warnings, RevokeWarning{
					Code:   "self_lockout_forced",
					Alias:  tgt.Alias,
					Detail: tgt.PublicKey.FingerprintSHA256,
				})
			}
		default:
			code := "key_revoke_failed"
			detail := extractSSHDiagnostic(sess.Stderr, errors.New("unexpected remote response during key revoke"))
			item.Status = RevokeStatusFailed
			item.ErrorCode = &code
			item.Error = &detail
		}

		res.Results = append(res.Results, item)
	}

	res.Summary = summarizeRevoke(res.Results)
	return res, nil
}

// buildRevokeSSHArgs constructs OpenSSH 8.1+ compatible ssh arguments that expose
// target authentication key fingerprints without reusing ControlMaster sockets.
// When identityFile is non-empty, restricts authentication strictly to that public key.
func buildRevokeSSHArgs(configPath, identityFile string, timeoutSecs int, nonInteractive bool, alias string) []string {
	args := make([]string, 0, 28)
	if configPath != "" {
		args = append(args, "-F", configPath)
	}
	args = append(args,
		"-o", "LogLevel=DEBUG1",
		"-o", "FingerprintHash=sha256",
		"-o", "ControlMaster=no",
		"-o", "ControlPath=none",
		"-o", "ControlPersist=no",
		"-o", fmt.Sprintf("ConnectTimeout=%d", timeoutSecs),
	)
	if nonInteractive {
		args = append(args, "-o", "BatchMode=yes")
	}
	if strings.TrimSpace(identityFile) != "" {
		args = append(args,
			"-o", "IdentitiesOnly=yes",
			"-o", "PubkeyAuthentication=yes",
			"-o", "PasswordAuthentication=no",
			"-o", "KbdInteractiveAuthentication=no",
			"-i", identityFile,
		)
	}
	args = append(args, "--", alias, remoteRevokeCmd)
	return args
}

func summarizeRevoke(results []RevokeHostResult) RevokeSummary {
	s := RevokeSummary{Total: len(results)}
	for _, r := range results {
		switch r.Status {
		case RevokeStatusRevoked:
			s.Revoked++
		case RevokeStatusAlreadyAbsent:
			s.AlreadyAbsent++
		case RevokeStatusDryRun:
			s.DryRun++
		case RevokeStatusBlocked:
			s.Blocked++
		case RevokeStatusUnreachable:
			s.Unreachable++
		case RevokeStatusFailed:
			s.Failed++
		}
	}
	return s
}

func defaultRunRevokeSession(ctx context.Context, args []string, target RevokeTarget, force bool) RevokeSessionResult {
	bin, err := settings.ResolveSSH(settings.DefaultSSHSpec(), settings.ResolveSSHOptions{})
	if err != nil {
		return RevokeSessionResult{Err: err}
	}
	return runRevokeProcess(ctx, bin, "", args, target, force)
}

const (
	maxRevokeStderrBytes = 64 * 1024
	authReadyWaitLimit   = 100 * time.Millisecond
)

func runRevokeProcess(ctx context.Context, bin, configPath string, args []string, target RevokeTarget, force bool) RevokeSessionResult {
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = sshProcessEnv(os.Environ(), configPath, runtime.GOOS)
	stdinPipe, err := cmd.StdinPipe()
	if err != nil {
		return RevokeSessionResult{Err: err}
	}
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdinPipe.Close()
		return RevokeSessionResult{Err: err}
	}
	stderrPipe, err := cmd.StderrPipe()
	if err != nil {
		_ = stdinPipe.Close()
		return RevokeSessionResult{Err: err}
	}

	if err := cmd.Start(); err != nil {
		_ = stdinPipe.Close()
		return RevokeSessionResult{Err: err}
	}

	tracker := newSSHAuthTracker()
	var stderrBuf bytes.Buffer
	stderrDone := make(chan struct{})
	go func() {
		defer close(stderrDone)
		defer tracker.markAuthDone()
		reader := bufio.NewReader(stderrPipe)
		for {
			line, readErr := reader.ReadString('\n')
			if line != "" {
				tracker.feedLine(line)
				if stderrBuf.Len() < maxRevokeStderrBytes {
					rem := maxRevokeStderrBytes - stderrBuf.Len()
					if len(line) > rem {
						stderrBuf.WriteString(line[:rem])
					} else {
						stderrBuf.WriteString(line)
					}
				}
			}
			if readErr != nil {
				return
			}
		}
	}()

	var res RevokeSessionResult
	outReader := bufio.NewReader(stdoutPipe)
	stdinClosed := false
	closeStdin := func() {
		if !stdinClosed {
			stdinClosed = true
			_ = stdinPipe.Close()
		}
	}

	// Phase 1: wait for SSHC_REVOKE_READY from remote shell.
	for {
		line, readErr := outReader.ReadString('\n')
		trimmed := strings.TrimSpace(line)
		if trimmed == "SSHC_REVOKE_READY" {
			res.ReadyReached = true
			break
		}
		if readErr != nil {
			break
		}
	}

	if !res.ReadyReached {
		closeStdin()
		<-stderrDone
		res.Stderr = stderrBuf.String()
		res.Err = cmd.Wait()
		if res.Err == nil {
			res.Err = errors.New("remote revoke handshake did not start")
		}
		return res
	}

	// Wait until stderr reader has observed OpenSSH's "Sending command:" line (or EOF / bounded fallback),
	// ensuring all auth debug1 lines produced before exec have been processed race-free.
	tracker.waitAuthDone(ctx, authReadyWaitLimit)
	usedForConn := tracker.matchesPublicKey(target.PublicKey)
	res.UsedForConnection = usedForConn

	// Phase 2: send ABORT (self-lockout without --force) or REVOKE + key type + key base64.
	if usedForConn && !force {
		_, _ = io.WriteString(stdinPipe, "ABORT\n")
		closeStdin()
		for {
			line, readErr := outReader.ReadString('\n')
			if strings.TrimSpace(line) == "SSHC_REVOKE_ABORTED" {
				res.Aborted = true
			}
			if readErr != nil {
				break
			}
		}
		res.Aborted = true
		<-stderrDone
		res.Stderr = stderrBuf.String()
		_ = cmd.Wait()
		return res
	}

	_, writeErr := io.WriteString(stdinPipe, fmt.Sprintf("REVOKE\n%s\n%s\n", target.PublicKey.KeyType, target.PublicKey.KeyBase64))
	closeStdin()

	for {
		line, readErr := outReader.ReadString('\n')
		trimmed := strings.TrimSpace(line)
		switch {
		case trimmed == "SSHC_REVOKE_ABSENT":
			res.AlreadyAbsent = true
		case strings.HasPrefix(trimmed, "SSHC_REVOKE_REMOVED "):
			nStr := strings.TrimSpace(strings.TrimPrefix(trimmed, "SSHC_REVOKE_REMOVED "))
			if n, convErr := strconv.Atoi(nStr); convErr == nil && n > 0 {
				res.Removed = n
			}
		}
		if readErr != nil {
			break
		}
	}

	<-stderrDone
	res.Stderr = stderrBuf.String()
	waitErr := cmd.Wait()
	if waitErr != nil {
		res.Err = waitErr
	} else if writeErr != nil && !res.AlreadyAbsent && res.Removed == 0 {
		res.Err = writeErr
	}
	return res
}

// sshAuthTracker parses OpenSSH LogLevel=DEBUG1 stderr lines across OpenSSH 8.1+ (Windows/macOS/Linux)
// to determine the final authentication method and accepted public key fingerprint for the target host.
type sshAuthTracker struct {
	mu             sync.Mutex
	pendingFP      string
	lastAuthMethod string
	lastAuthFP     string
	authDoneCh     chan struct{}
	doneOnce       sync.Once
}

func newSSHAuthTracker() *sshAuthTracker {
	return &sshAuthTracker{
		authDoneCh: make(chan struct{}),
	}
}

func (t *sshAuthTracker) markAuthDone() {
	t.doneOnce.Do(func() {
		close(t.authDoneCh)
	})
}

func (t *sshAuthTracker) waitAuthDone(ctx context.Context, limit time.Duration) {
	select {
	case <-t.authDoneCh:
		return
	default:
	}
	timer := time.NewTimer(limit)
	defer timer.Stop()
	select {
	case <-t.authDoneCh:
	case <-timer.C:
	case <-ctx.Done():
	}
}

func (t *sshAuthTracker) feedLine(line string) {
	s := strings.TrimSpace(strings.TrimRight(line, "\r\n"))
	if s == "" {
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	if idx := strings.Index(s, "Server accepts key:"); idx >= 0 {
		if fp := extractFingerprintToken(s[idx+len("Server accepts key:"):]); fp != "" {
			t.pendingFP = fp
		}
		return
	}

	// OpenSSH 8.7+: Authenticated to host ([ip]:port) using "publickey".
	if strings.Contains(s, "Authenticated to ") {
		if _, after, ok := strings.Cut(s, `using "`); ok {
			if method, _, ok2 := strings.Cut(after, `"`); ok2 {
				t.recordAuthLocked(method)
				return
			}
		}
	}

	// OpenSSH 8.1 - 8.6: debug1: Authentication succeeded (publickey).
	if _, after, ok := strings.Cut(s, "Authentication succeeded ("); ok {
		if method, _, ok2 := strings.Cut(after, ")"); ok2 {
			t.recordAuthLocked(method)
			return
		}
	}

	// Emitted by OpenSSH 8.1+ after authentication succeeds and right before sending exec request.
	if strings.Contains(s, "Sending command:") {
		t.markAuthDone()
	}
}

func (t *sshAuthTracker) recordAuthLocked(method string) {
	m := strings.ToLower(strings.TrimSpace(method))
	t.lastAuthMethod = m
	if m == "publickey" {
		t.lastAuthFP = t.pendingFP
	} else {
		t.lastAuthFP = ""
	}
	t.pendingFP = ""
}

func (t *sshAuthTracker) matchesPublicKey(pub *PublicKeyInfo) bool {
	if pub == nil {
		return false
	}
	t.mu.Lock()
	method := t.lastAuthMethod
	fp := t.lastAuthFP
	t.mu.Unlock()

	if method != "publickey" || fp == "" {
		return false
	}
	if pub.FingerprintSHA256 != "" && normalizeSHA256FP(fp) == normalizeSHA256FP(pub.FingerprintSHA256) {
		return true
	}
	if pub.FingerprintMD5 != "" && strings.EqualFold(fp, pub.FingerprintMD5) {
		return true
	}
	return false
}

func extractFingerprintToken(rest string) string {
	for _, field := range strings.Fields(rest) {
		tok := strings.TrimRight(field, ",.;)")
		if strings.HasPrefix(tok, "SHA256:") || strings.HasPrefix(tok, "MD5:") {
			return tok
		}
	}
	return ""
}

func normalizeSHA256FP(fp string) string {
	if strings.HasPrefix(fp, "SHA256:") {
		return "SHA256:" + strings.TrimRight(strings.TrimPrefix(fp, "SHA256:"), "=")
	}
	return fp
}

// classifySSHRevokeError distinguishes unreachable hosts (exit 10) from authentication,
// host key verification, or remote execution failures (exit 1).
func classifySSHRevokeError(stderr string, runErr error) string {
	lower := strings.ToLower(stderr)

	// Explicitly check auth & host-key verification failures first so reachable hosts that
	// reject credentials never get misclassified as unreachable.
	for _, authNeedle := range []string{
		"permission denied",
		"authentication failed",
		"too many authentication failures",
		"no more authentication methods",
		"host key verification failed",
		"remote host identification has changed",
	} {
		if strings.Contains(lower, authNeedle) {
			return "key_revoke_failed"
		}
	}

	if errors.Is(runErr, context.DeadlineExceeded) {
		return "unreachable"
	}

	for _, unreachNeedle := range []string{
		"could not resolve hostname",
		"name or service not known",
		"nodename nor servname provided",
		"temporary failure in name resolution",
		"no such host is known",
		"connection refused",
		"connection timed out",
		"operation timed out",
		"no route to host",
		"network is unreachable",
		"host is unreachable",
		"network is down",
		"connection reset by peer",
		"connection closed by",
		"kex_exchange_identification",
		"ssh_exchange_identification",
		"banner exchange",
		"software caused connection abort",
		"broken pipe",
		"stdio forwarding failed",
		"connect failed",
	} {
		if strings.Contains(lower, unreachNeedle) {
			return "unreachable"
		}
	}

	return "key_revoke_failed"
}

// extractSSHDiagnostic filters noisy OpenSSH debug1/2/3 trace lines out of stderr so user-facing
// error messages highlight the actionable failure reason.
func extractSSHDiagnostic(stderr string, runErr error) string {
	var clean []string
	var lastNonEmpty string
	for _, raw := range strings.Split(strings.ReplaceAll(stderr, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		lastNonEmpty = line
		if strings.HasPrefix(line, "debug1:") ||
			strings.HasPrefix(line, "debug2:") ||
			strings.HasPrefix(line, "debug3:") ||
			strings.HasPrefix(line, "OpenSSH_") ||
			strings.HasPrefix(line, "Authenticated to ") {
			continue
		}
		clean = append(clean, line)
	}
	if len(clean) > 0 {
		return strings.Join(clean, "; ")
	}
	if runErr != nil {
		return runErr.Error()
	}
	return lastNonEmpty
}
