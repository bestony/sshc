package sshkey

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/bestony/sshc/internal/hosts"
	sc "github.com/bestony/sshc/internal/sshconfig"
	"github.com/bestony/sshc/internal/terminal"
)

// DefaultCopyTimeout is the default ConnectTimeout used by key copy.
const DefaultCopyTimeout = 15 * time.Second

const remoteAuthorizeCmd = `sh -c 'umask 077 && mkdir -p "$HOME/.ssh" && chmod 700 "$HOME/.ssh" && touch "$HOME/.ssh/authorized_keys" && chmod 600 "$HOME/.ssh/authorized_keys" && IFS= read -r key && set -- $key && pair="$1 $2" && if grep -Fq -- "$pair" "$HOME/.ssh/authorized_keys"; then printf "SSHC_KEY_PRESENT\n"; else if [ -s "$HOME/.ssh/authorized_keys" ] && [ "$(tail -c 1 "$HOME/.ssh/authorized_keys" | wc -l)" -eq 0 ]; then printf "\n" >> "$HOME/.ssh/authorized_keys"; fi; printf "%s\n" "$key" >> "$HOME/.ssh/authorized_keys" && printf "SSHC_KEY_ADDED\n"; fi'`

// CopyRequest configures sshc key copy execution.
type CopyRequest struct {
	Alias       string
	ConfigPath  string
	KeyPath     string
	DryRun      bool
	Timeout     time.Duration
	JSONMode    bool
	Stdin       io.Reader
	Stderr      io.Writer
	Prober      terminal.Prober
	UserHomeDir func() (string, error)
	RunSSH      func(ctx context.Context, args []string, stdin io.Reader, interactiveStderr io.Writer) (stdout []byte, stderr []byte, err error)
}

// CopyResult reports the outcome of public key installation and verification login.
type CopyResult struct {
	Alias          string `json:"alias"`
	Host           string `json:"host"`
	User           string `json:"user"`
	Port           int    `json:"port"`
	PublicKeyPath  string `json:"public_key_path"`
	Fingerprint    string `json:"fingerprint"`
	Installed      bool   `json:"installed"`
	AlreadyPresent bool   `json:"already_present"`
	TestLogin      string `json:"test_login"` // "ok", "skipped", or "failed"
	DryRun         bool   `json:"dry_run"`
}

// Copy installs a validated OpenSSH public key into the remote ~/.ssh/authorized_keys
// using system ssh (idempotently) and verifies login via non-interactive pubkey auth.
func Copy(ctx context.Context, tree *sc.ConfigTree, evalCtx sc.EvalContext, req CopyRequest) (*CopyResult, error) {
	if err := validateTree(tree); err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.Alias) == "" || strings.HasPrefix(req.Alias, "-") {
		return nil, &Error{Code: "invalid_usage", Detail: req.Alias}
	}

	timeout := req.Timeout
	if timeout == 0 {
		timeout = DefaultCopyTimeout
	}
	if timeout < 0 {
		return nil, &Error{Code: "invalid_value", Detail: "--timeout"}
	}

	cat := hosts.Index(tree)
	if _, err := cat.Find(req.Alias); err != nil {
		return nil, mapHostErr(err, "read_failed")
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

	resolved := tree.Resolve(req.Alias, evalCtx)
	host := resolved.EffectiveHost
	if host == "" {
		host = req.Alias
	}
	user := evalCtx.LocalUser
	if v, ok := resolved.Get("User"); ok && strings.TrimSpace(v.Expanded) != "" {
		user = strings.TrimSpace(v.Expanded)
	}
	port := 22
	if v, ok := resolved.Get("Port"); ok && strings.TrimSpace(v.Expanded) != "" {
		n, parseErr := strconv.Atoi(strings.TrimSpace(v.Expanded))
		if parseErr != nil || n < 1 || n > 65535 {
			return nil, &Error{Code: "invalid_value", Detail: "Port " + v.Expanded}
		}
		port = n
	}

	pubInfo, identityPath, err := resolveCopyKey(resolved, home, req.Alias, req.KeyPath)
	if err != nil {
		return nil, err
	}

	res := &CopyResult{
		Alias:         req.Alias,
		Host:          host,
		User:          user,
		Port:          port,
		PublicKeyPath: pubInfo.Path,
		Fingerprint:   pubInfo.FingerprintSHA256,
		TestLogin:     "skipped",
		DryRun:        req.DryRun,
	}

	if req.DryRun {
		return res, nil
	}

	runner := req.RunSSH
	if runner == nil {
		if _, err := exec.LookPath("ssh"); err != nil {
			if errors.Is(err, exec.ErrNotFound) {
				return nil, &Error{Code: "ssh_not_found", Detail: "ssh", Err: err}
			}
			return nil, &Error{Code: "read_failed", Detail: err.Error(), Err: err}
		}
		runner = defaultRunSSH
	}

	secs := int(math.Ceil(timeout.Seconds()))
	if secs < 1 {
		secs = 1
	}
	nonInteractive := req.JSONMode || !(req.Prober.IsTerminal(req.Stdin) || req.Prober.IsCygwinTerminal(req.Stdin))

	// Step 1: Install public key idempotently via stdin (no shell interpolation of public key comment).
	installArgs := make([]string, 0, 12)
	if req.ConfigPath != "" {
		installArgs = append(installArgs, "-F", req.ConfigPath)
	}
	installArgs = append(installArgs, "-o", fmt.Sprintf("ConnectTimeout=%d", secs))
	if nonInteractive {
		installArgs = append(installArgs, "-o", "BatchMode=yes")
	}
	installArgs = append(installArgs, "--", req.Alias, remoteAuthorizeCmd)

	var passthroughErr io.Writer
	if !nonInteractive {
		passthroughErr = req.Stderr
	}
	stdoutBytes, stderrBytes, runErr := runner(ctx, installArgs, strings.NewReader(pubInfo.Line+"\n"), passthroughErr)
	if runErr != nil {
		var ke *Error
		if errors.As(runErr, &ke) {
			return nil, ke
		}
		if errors.Is(runErr, exec.ErrNotFound) {
			return nil, &Error{Code: "ssh_not_found", Detail: "ssh", Err: runErr}
		}
		detail := strings.TrimSpace(string(stderrBytes))
		if detail == "" {
			detail = runErr.Error()
		}
		return nil, &Error{Code: "key_copy_failed", Detail: detail, Err: runErr}
	}

	outText := string(stdoutBytes)
	switch {
	case strings.Contains(outText, "SSHC_KEY_PRESENT"):
		res.AlreadyPresent = true
		res.Installed = false
	case strings.Contains(outText, "SSHC_KEY_ADDED"):
		res.Installed = true
		res.AlreadyPresent = false
	default:
		// If remote command exited 0 without expected marker, treat as installed.
		res.Installed = true
	}

	// Step 2: Non-interactive verification login using strictly this key (OpenSSH 8.1+ compatible).
	testArgs := make([]string, 0, 18)
	if req.ConfigPath != "" {
		testArgs = append(testArgs, "-F", req.ConfigPath)
	}
	testArgs = append(testArgs,
		"-o", "BatchMode=yes",
		"-o", "IdentitiesOnly=yes",
		"-o", "PasswordAuthentication=no",
		"-o", "KbdInteractiveAuthentication=no",
		"-o", "PubkeyAuthentication=yes",
		"-o", fmt.Sprintf("ConnectTimeout=%d", secs),
		"-i", identityPath,
		"--", req.Alias, "true",
	)
	_, testErrBytes, testErr := runner(ctx, testArgs, strings.NewReader(""), nil)
	if testErr != nil {
		res.TestLogin = "failed"
		detail := strings.TrimSpace(string(testErrBytes))
		if detail == "" {
			detail = testErr.Error()
		}
		return res, &Error{Code: "test_login_failed", Detail: detail, KeyPath: pubInfo.Path, Err: testErr}
	}

	res.TestLogin = "ok"
	return res, nil
}

func resolveCopyKey(resolved *sc.ResolvedConfig, home, alias, explicitKey string) (*PublicKeyInfo, string, error) {
	if strings.TrimSpace(explicitKey) != "" {
		pubPath := filepath.Clean(expandUserPath(explicitKey, home))
		info, err := ParsePublicKeyFile(pubPath)
		if err != nil {
			return nil, "", err
		}
		return info, identityForPubKey(pubPath), nil
	}

	var candidates []string
	for _, v := range resolved.GetAll("IdentityFile") {
		if v.IsNone {
			continue
		}
		raw := strings.TrimSpace(v.Expanded)
		if raw == "" {
			raw = strings.TrimSpace(v.RawValue)
		}
		if raw == "" || strings.EqualFold(raw, "none") {
			continue
		}
		expanded := filepath.Clean(expandUserPath(raw, home))
		if strings.HasSuffix(expanded, ".pub") {
			candidates = append(candidates, expanded)
		} else {
			candidates = append(candidates, expanded+".pub")
		}
	}

	for _, cand := range candidates {
		if _, err := os.Stat(cand); err == nil {
			info, parseErr := ParsePublicKeyFile(cand)
			if parseErr != nil {
				return nil, "", parseErr
			}
			return info, identityForPubKey(cand), nil
		}
	}

	return nil, "", &Error{Code: "key_not_found", Detail: alias}
}

func identityForPubKey(pubPath string) string {
	if strings.HasSuffix(pubPath, ".pub") {
		priv := strings.TrimSuffix(pubPath, ".pub")
		if _, err := os.Stat(priv); err == nil {
			return priv
		}
	}
	return pubPath
}

func defaultRunSSH(ctx context.Context, args []string, stdin io.Reader, interactiveStderr io.Writer) ([]byte, []byte, error) {
	bin, err := exec.LookPath("ssh")
	if err != nil {
		return nil, nil, err
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Stdin = stdin
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	if interactiveStderr != nil {
		cmd.Stderr = io.MultiWriter(interactiveStderr, &errBuf)
	} else {
		cmd.Stderr = &errBuf
	}
	err = cmd.Run()
	return outBuf.Bytes(), errBuf.Bytes(), err
}
