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
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/bestony/sshc/internal/hosts"
	"github.com/bestony/sshc/internal/settings"
	sc "github.com/bestony/sshc/internal/sshconfig"
	"github.com/bestony/sshc/internal/terminal"
)

// DefaultCopyTimeout is the default ConnectTimeout used by key copy.
const DefaultCopyTimeout = 15 * time.Second

// KeySource values reported in CopyResult.KeySource and CopyBatchItem.KeySource.
const (
	KeySourceFlag    = "flag"
	KeySourceConfig  = "config"
	KeySourceDefault = "default"
)

// RemoteWindowsUnsupportedDetail marks a key_copy_failed error caused by a remote Windows server.
const RemoteWindowsUnsupportedDetail = "remote_windows_unsupported"

// DefaultPublicKeyNames lists default SSH public keys searched in OpenSSH preference order
// when a host has no effective IdentityFile configured.
var DefaultPublicKeyNames = []string{
	"id_ed25519.pub",
	"id_ecdsa.pub",
	"id_rsa.pub",
}

const remoteAuthorizeCmd = `sh -c 'case "$(uname -s 2>/dev/null)" in MINGW*|MSYS*|CYGWIN*|Windows_NT*) printf "SSHC_REMOTE_WINDOWS\n"; exit 1;; esac; umask 077 && mkdir -p "$HOME/.ssh" && chmod 700 "$HOME/.ssh" && touch "$HOME/.ssh/authorized_keys" && chmod 600 "$HOME/.ssh/authorized_keys" && IFS= read -r key && set -- $key && pair="$1 $2" && if grep -Fq -- "$pair" "$HOME/.ssh/authorized_keys"; then printf "SSHC_KEY_PRESENT\n"; else if [ -s "$HOME/.ssh/authorized_keys" ] && [ "$(tail -c 1 "$HOME/.ssh/authorized_keys" | wc -l)" -eq 0 ]; then printf "\n" >> "$HOME/.ssh/authorized_keys"; fi; printf "%s\n" "$key" >> "$HOME/.ssh/authorized_keys" && printf "SSHC_KEY_ADDED\n"; fi'`

// CopyRequest configures single-target sshc key copy execution.
type CopyRequest struct {
	Alias       string // Configured host alias (kept for backwards compatibility with callers).
	Target      string // Raw target argument (configured alias or ad-hoc user@host; falls back to Alias).
	ConfigPath  string
	KeyPath     string
	Port        int // Optional TCP port override (0 = unset; 1..65535).
	Bind        bool
	Split       bool
	AllAliases  bool
	Force       bool
	DryRun      bool
	Timeout     time.Duration
	JSONMode    bool
	Stdin       io.Reader
	Stderr      io.Writer
	Prober      terminal.Prober
	UserHomeDir func() (string, error)
	BackupKeep  int
	SSH         settings.SSHSpec
	LookPath    func(string) (string, error)
	RunSSH      func(ctx context.Context, args []string, stdin io.Reader, interactiveStderr io.Writer) (stdout []byte, stderr []byte, err error)
	Verify      hosts.VerifyOptions
}

// CopyResult reports the outcome of public key installation, verification login, and optional binding.
type CopyResult struct {
	Alias          string                `json:"alias"`
	Target         string                `json:"target,omitempty"`
	Host           string                `json:"host"`
	User           string                `json:"user"`
	Port           int                   `json:"port"`
	PublicKeyPath  string                `json:"public_key_path"`
	KeySource      string                `json:"key_source"` // "flag", "config", or "default"
	Fingerprint    string                `json:"fingerprint"`
	Installed      bool                  `json:"installed"`
	AlreadyPresent bool                  `json:"already_present"`
	TestLogin      string                `json:"test_login"` // "ok", "skipped", or "failed"
	DryRun         bool                  `json:"dry_run"`
	Bound          bool                  `json:"bound"`
	BindChanged    bool                  `json:"bind_changed"`
	Backup         *string               `json:"backup"`
	Diff           string                `json:"diff,omitempty"`
	VerifyWarnings []hosts.VerifyWarning `json:"-"`
}

// CopyBatchRequest configures batch sshc key copy execution selected by --tag and/or --group.
type CopyBatchRequest struct {
	Tags              []string
	Group             string
	ConfigPath        string
	KeyPath           string
	Port              int
	Bind              bool
	Split             bool
	AllAliases        bool
	Force             bool
	DryRun            bool
	Timeout           time.Duration
	JSONMode          bool
	Stdin             io.Reader
	Stderr            io.Writer
	Prober            terminal.Prober
	UserHomeDir       func() (string, error)
	BackupKeep        int
	SSH               settings.SSHSpec
	LookPath          func(string) (string, error)
	ReloadTree        func() (*sc.ConfigTree, error)
	RunSSH            func(ctx context.Context, args []string, stdin io.Reader, interactiveStderr io.Writer) (stdout []byte, stderr []byte, err error)
	Verify            hosts.VerifyOptions
	FormatError       func(err *Error) string
	FormatVerifyError func(err error) (code string, message string, ok bool)
}

// CopyBatchError reports the structured failure for one host in a batch key copy run.
type CopyBatchError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// CopyBatchItem reports the per-host outcome of a batch key copy run.
type CopyBatchItem struct {
	Alias          string          `json:"alias"`
	Host           string          `json:"host"`
	User           string          `json:"user"`
	Port           int             `json:"port"`
	OK             bool            `json:"ok"`
	PublicKeyPath  string          `json:"public_key_path"`
	KeySource      string          `json:"key_source"`
	Fingerprint    string          `json:"fingerprint"`
	Installed      bool            `json:"installed"`
	AlreadyPresent bool            `json:"already_present"`
	TestLogin      string          `json:"test_login"`
	DryRun         bool            `json:"dry_run"`
	Bound          bool            `json:"bound"`
	BindChanged    bool            `json:"bind_changed"`
	Backup         *string         `json:"backup"`
	Diff           string          `json:"diff,omitempty"`
	Error          *CopyBatchError `json:"error,omitempty"`
}

// CopyBatchSummary aggregates counts across all hosts processed in a batch key copy run.
type CopyBatchSummary struct {
	Total       int `json:"total"`
	Succeeded   int `json:"succeeded"`
	Failed      int `json:"failed"`
	Unreachable int `json:"unreachable"`
}

// CopyBatchResult reports all per-host results and summary counts for batch key copy.
type CopyBatchResult struct {
	Results        []CopyBatchItem       `json:"results"`
	Summary        CopyBatchSummary      `json:"summary"`
	VerifyWarnings []hosts.VerifyWarning `json:"-"`
}

// Copy installs a validated OpenSSH public key into the remote ~/.ssh/authorized_keys
// using system ssh (idempotently), verifies login via non-interactive pubkey auth,
// and optionally binds IdentityFile to the configured host when req.Bind is true.
func Copy(ctx context.Context, tree *sc.ConfigTree, evalCtx sc.EvalContext, req CopyRequest) (*CopyResult, error) {
	if err := validateTree(tree); err != nil {
		return nil, err
	}

	rawTarget := req.Target
	if rawTarget == "" {
		rawTarget = req.Alias
	}
	if strings.TrimSpace(rawTarget) == "" || strings.HasPrefix(rawTarget, "-") {
		return nil, &Error{Code: "invalid_usage", Detail: rawTarget}
	}

	timeout := req.Timeout
	if timeout == 0 {
		timeout = DefaultCopyTimeout
	}
	if timeout < 0 {
		return nil, &Error{Code: "invalid_value", Detail: "--timeout"}
	}
	if req.Port < 0 || req.Port > 65535 {
		return nil, &Error{Code: "invalid_value", Detail: "--port"}
	}
	if (req.Split || req.AllAliases || req.Force) && !req.Bind {
		return nil, &Error{Code: "invalid_usage", Detail: "--split / --all-aliases / --force require --bind"}
	}
	if req.Split && req.AllAliases {
		return nil, &Error{Code: "invalid_usage", Detail: "--split / --all-aliases"}
	}
	if req.Bind && req.ConfigPath != "" {
		return nil, &Error{Code: "invalid_usage", Detail: "--config cannot be combined with --bind"}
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

	var (
		cat          *hosts.Catalog
		block        *hosts.Block
		isAdHoc      bool
		adHocUser    string
		adHocHost    string
		sshTarget    string
		resultAlias  string
		resultTarget string
	)

	if tree != nil {
		cat = hosts.Index(tree)
		cat.BackupKeep = req.BackupKeep
		b, findErr := cat.Find(rawTarget)
		if findErr == nil {
			block = b
			sshTarget = rawTarget
			resultAlias = rawTarget
		} else {
			mapped := mapHostErr(findErr, "read_failed")
			if mapped.Code != "host_not_found" {
				return nil, mapped
			}
		}
	}

	if block == nil {
		if !strings.Contains(rawTarget, "@") {
			return nil, &Error{Code: "host_not_found", Detail: rawTarget}
		}
		u, h, parseErr := parseAdHocTarget(rawTarget)
		if parseErr != nil {
			return nil, parseErr
		}
		if req.Bind {
			return nil, &Error{Code: "invalid_usage", Detail: "--bind is not supported for non-configured user@host targets"}
		}
		isAdHoc = true
		adHocUser = u
		adHocHost = h
		sshTarget = rawTarget
		resultAlias = ""
		resultTarget = rawTarget
	}

	var resolved *sc.ResolvedConfig
	if isAdHoc {
		adHocEval := evalCtx
		adHocEval.User = adHocUser
		if tree != nil {
			resolved = tree.Resolve(adHocHost, adHocEval)
		}
	} else {
		resolved = tree.Resolve(resultAlias, evalCtx)
	}

	host := adHocHost
	if !isAdHoc {
		host = resolved.EffectiveHost
		if host == "" {
			host = resultAlias
		}
	}

	user := evalCtx.LocalUser
	if isAdHoc {
		user = adHocUser
	} else if resolved != nil {
		if v, ok := resolved.Get("User"); ok && strings.TrimSpace(v.Expanded) != "" {
			user = strings.TrimSpace(v.Expanded)
		}
	}

	port := 22
	if req.Port > 0 {
		port = req.Port
	} else if resolved != nil {
		if v, ok := resolved.Get("Port"); ok && strings.TrimSpace(v.Expanded) != "" {
			n, parseErr := strconv.Atoi(strings.TrimSpace(v.Expanded))
			if parseErr != nil || n < 1 || n > 65535 {
				return nil, &Error{Code: "invalid_value", Detail: "Port " + v.Expanded}
			}
			port = n
		}
	}

	pubInfo, identityPath, keySource, err := resolveCopyKeyWithDefault(resolved, home, rawTarget, req.KeyPath)
	if err != nil {
		return nil, err
	}

	var bindPlan *hosts.Plan
	if req.Bind {
		bindVal := formatBindIdentityValue(block, identityPath, home)
		plan, _, planErr := cat.PlanKeyBindingForCommand("key copy", resultAlias, bindVal, req.Split, req.AllAliases, req.Force)
		if planErr != nil {
			return nil, mapHostErr(planErr, "read_failed")
		}
		if capErr := plan.Capture(); capErr != nil {
			return nil, mapHostErr(capErr, "read_failed")
		}
		bindPlan = plan
	}

	res := &CopyResult{
		Alias:         resultAlias,
		Target:        resultTarget,
		Host:          host,
		User:          user,
		Port:          port,
		PublicKeyPath: pubInfo.Path,
		KeySource:     keySource,
		Fingerprint:   pubInfo.FingerprintSHA256,
		TestLogin:     "skipped",
		DryRun:        req.DryRun,
	}

	if req.DryRun {
		if bindPlan != nil {
			res.Diff = bindPlan.Diff()
		}
		return res, nil
	}

	runner := req.RunSSH
	if runner == nil {
		sshPath, err := settings.ResolveSSH(req.SSH, settings.ResolveSSHOptions{
			LookPath:    req.LookPath,
			UserHomeDir: homeFn,
		})
		if err != nil {
			var nfe *settings.SSHNotFoundError
			if errors.As(err, &nfe) {
				return nil, &Error{Code: "ssh_not_found", Detail: nfe.Spec.Normalized().Value, Err: nfe}
			}
			return nil, &Error{Code: "read_failed", Detail: err.Error(), Err: err}
		}
		runner = defaultRunSSHWithBinary(sshPath, req.ConfigPath)
	}

	secs := int(math.Ceil(timeout.Seconds()))
	if secs < 1 {
		secs = 1
	}
	nonInteractive := req.JSONMode || !(req.Prober.IsTerminal(req.Stdin) || req.Prober.IsCygwinTerminal(req.Stdin))

	// Step 1: Install public key idempotently via stdin (no shell interpolation of public key comment).
	installArgs := make([]string, 0, 14)
	if req.ConfigPath != "" {
		installArgs = append(installArgs, "-F", req.ConfigPath)
	}
	if req.Port > 0 {
		installArgs = append(installArgs, "-p", strconv.Itoa(req.Port))
	}
	installArgs = append(installArgs, "-o", fmt.Sprintf("ConnectTimeout=%d", secs))
	if nonInteractive {
		installArgs = append(installArgs, "-o", "BatchMode=yes")
	}
	installArgs = append(installArgs, "--", sshTarget, remoteAuthorizeCmd)

	var passthroughErr io.Writer
	if !nonInteractive {
		passthroughErr = req.Stderr
	}
	stdoutBytes, stderrBytes, runErr := runner(ctx, installArgs, strings.NewReader(pubInfo.Line+"\n"), passthroughErr)
	outText := string(stdoutBytes)
	errText := string(stderrBytes)
	if runErr != nil {
		var ke *Error
		if errors.As(runErr, &ke) {
			return nil, ke
		}
		if errors.Is(runErr, exec.ErrNotFound) {
			return nil, &Error{Code: "ssh_not_found", Detail: "ssh", Err: runErr}
		}
		if isRemoteWindows(outText, errText, runErr) {
			return nil, &Error{Code: "key_copy_failed", Detail: RemoteWindowsUnsupportedDetail, KeyPath: pubInfo.Path, Err: runErr}
		}
		detail := strings.TrimSpace(errText)
		if detail == "" {
			detail = runErr.Error()
		}
		if isSSHUnreachable(errText, runErr) {
			return nil, &Error{Code: "unreachable", Detail: detail, KeyPath: pubInfo.Path, Err: runErr}
		}
		return nil, &Error{Code: "key_copy_failed", Detail: detail, KeyPath: pubInfo.Path, Err: runErr}
	}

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
	testArgs := make([]string, 0, 20)
	if req.ConfigPath != "" {
		testArgs = append(testArgs, "-F", req.ConfigPath)
	}
	if req.Port > 0 {
		testArgs = append(testArgs, "-p", strconv.Itoa(req.Port))
	}
	testArgs = append(testArgs,
		"-o", "BatchMode=yes",
		"-o", "IdentitiesOnly=yes",
		"-o", "PasswordAuthentication=no",
		"-o", "KbdInteractiveAuthentication=no",
		"-o", "PubkeyAuthentication=yes",
		"-o", fmt.Sprintf("ConnectTimeout=%d", secs),
		"-i", identityPath,
		"--", sshTarget, "true",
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

	if bindPlan != nil {
		bindPlan.Verify = req.Verify
		backup, commitErr := bindPlan.Commit()
		if commitErr != nil {
			var rejected *hosts.ConfigRejectedError
			if errors.As(commitErr, &rejected) {
				rejected.RemoteDone = true
				return res, rejected
			}
			var rbFailed *hosts.RollbackFailedError
			if errors.As(commitErr, &rbFailed) {
				return res, rbFailed
			}
			mapped := mapHostErr(commitErr, "write_failed")
			if mapped.Code == "concurrent_modification" {
				mapped.KeyPath = pubInfo.Path
			}
			return res, mapped
		}
		res.Bound = true
		res.VerifyWarnings = bindPlan.VerifyWarnings
		if backup != "" {
			res.BindChanged = true
			res.Backup = &backup
		}
	}

	return res, nil
}

// CopyBatch installs public keys sequentially across all concrete hosts matching the
// requested --tag (case-insensitive AND) and --group (case-insensitive) filter.
// Individual host failures are recorded in the corresponding CopyBatchItem without
// stopping remaining hosts.
func CopyBatch(ctx context.Context, tree *sc.ConfigTree, evalCtx sc.EvalContext, req CopyBatchRequest) (*CopyBatchResult, error) {
	if err := validateTree(tree); err != nil {
		return nil, err
	}
	if len(req.Tags) == 0 && strings.TrimSpace(req.Group) == "" {
		return nil, &Error{Code: "invalid_usage", Detail: "--tag or --group required"}
	}
	for _, tag := range req.Tags {
		if err := hosts.ValidateFilterTag(tag); err != nil {
			return nil, mapHostErr(err, "invalid_value")
		}
	}
	if req.Group != "" {
		if err := hosts.ValidateFilterGroup(req.Group); err != nil {
			return nil, mapHostErr(err, "invalid_value")
		}
	}

	timeout := req.Timeout
	if timeout == 0 {
		timeout = DefaultCopyTimeout
	}
	if timeout < 0 {
		return nil, &Error{Code: "invalid_value", Detail: "--timeout"}
	}
	if req.Port < 0 || req.Port > 65535 {
		return nil, &Error{Code: "invalid_value", Detail: "--port"}
	}
	if (req.Split || req.AllAliases || req.Force) && !req.Bind {
		return nil, &Error{Code: "invalid_usage", Detail: "--split / --all-aliases / --force require --bind"}
	}
	if req.Split && req.AllAliases {
		return nil, &Error{Code: "invalid_usage", Detail: "--split / --all-aliases"}
	}
	if req.Bind && req.ConfigPath != "" {
		return nil, &Error{Code: "invalid_usage", Detail: "--config cannot be combined with --bind"}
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
	matched := cat.FilterEntries(hosts.Filter{Tags: req.Tags, Group: req.Group})
	if len(matched) == 0 {
		return nil, &Error{Code: "host_not_found", Detail: "no_matching_hosts"}
	}

	// Preserve configuration order while deduplicating aliases (duplicate definitions are
	// reported once as ambiguous_host during per-host execution).
	aliases := make([]string, 0, len(matched))
	seen := make(map[string]bool, len(matched))
	for _, entry := range matched {
		if seen[entry.Alias] {
			continue
		}
		seen[entry.Alias] = true
		aliases = append(aliases, entry.Alias)
	}

	// Fail fast with ssh_not_found (127) before running any host when ssh is missing.
	if !req.DryRun && req.RunSSH == nil {
		if _, err := settings.ResolveSSH(req.SSH, settings.ResolveSSHOptions{
			LookPath:    req.LookPath,
			UserHomeDir: homeFn,
		}); err != nil {
			var nfe *settings.SSHNotFoundError
			if errors.As(err, &nfe) {
				return nil, &Error{Code: "ssh_not_found", Detail: nfe.Spec.Normalized().Value, Err: nfe}
			}
			return nil, &Error{Code: "read_failed", Detail: err.Error(), Err: err}
		}
	}

	formatErr := func(ke *Error) string {
		if req.FormatError != nil {
			if msg := strings.TrimSpace(req.FormatError(ke)); msg != "" {
				return msg
			}
		}
		return ke.Error()
	}

	curTree := tree
	items := make([]CopyBatchItem, 0, len(aliases))
	summary := CopyBatchSummary{Total: len(aliases)}
	var batchVerifyWarns []hosts.VerifyWarning
	seenVerifyReason := make(map[hosts.VerifySkipReason]bool)

	for _, alias := range aliases {
		fallbackHost, fallbackUser, fallbackPort := resolveDisplayEndpoint(curTree, evalCtx, alias, req.Port)
		singleRes, copyErr := Copy(ctx, curTree, evalCtx, CopyRequest{
			Alias:       alias,
			Target:      alias,
			ConfigPath:  req.ConfigPath,
			KeyPath:     req.KeyPath,
			Port:        req.Port,
			Bind:        req.Bind,
			Split:       req.Split,
			AllAliases:  req.AllAliases,
			Force:       req.Force,
			DryRun:      req.DryRun,
			Timeout:     timeout,
			JSONMode:    req.JSONMode,
			Stdin:       req.Stdin,
			Stderr:      req.Stderr,
			Prober:      req.Prober,
			UserHomeDir: homeFn,
			BackupKeep:  req.BackupKeep,
			SSH:         req.SSH,
			LookPath:    req.LookPath,
			RunSSH:      req.RunSSH,
			Verify:      req.Verify,
		})
		if copyErr != nil {
			var (
				errCode string
				errMsg  string
			)
			if req.FormatVerifyError != nil {
				if c, m, ok := req.FormatVerifyError(copyErr); ok {
					errCode, errMsg = c, m
				}
			}
			if errCode == "" {
				var rejected *hosts.ConfigRejectedError
				var rbFailed *hosts.RollbackFailedError
				switch {
				case errors.As(copyErr, &rejected):
					errCode = "config_rejected"
					errMsg = rejected.Error()
				case errors.As(copyErr, &rbFailed):
					errCode = "write_failed"
					errMsg = rbFailed.Error()
				default:
					ke := mapHostErr(copyErr, "key_copy_failed")
					if ke.Code == "ssh_not_found" {
						return nil, ke
					}
					errCode = ke.Code
					errMsg = formatErr(ke)
				}
			}
			item := CopyBatchItem{
				Alias:     alias,
				Host:      fallbackHost,
				User:      fallbackUser,
				Port:      fallbackPort,
				OK:        false,
				TestLogin: "skipped",
				DryRun:    req.DryRun,
				Error: &CopyBatchError{
					Code:    errCode,
					Message: errMsg,
				},
			}
			if singleRes != nil {
				item.Host = singleRes.Host
				item.User = singleRes.User
				item.Port = singleRes.Port
				item.PublicKeyPath = singleRes.PublicKeyPath
				item.KeySource = singleRes.KeySource
				item.Fingerprint = singleRes.Fingerprint
				item.Installed = singleRes.Installed
				item.AlreadyPresent = singleRes.AlreadyPresent
				item.TestLogin = singleRes.TestLogin
				item.DryRun = singleRes.DryRun
				item.Bound = singleRes.Bound
				item.BindChanged = singleRes.BindChanged
				item.Backup = singleRes.Backup
				item.Diff = singleRes.Diff
			}
			items = append(items, item)
			summary.Failed++
			if errCode == "unreachable" {
				summary.Unreachable++
			}
			continue
		}

		for _, vw := range singleRes.VerifyWarnings {
			if !seenVerifyReason[vw.Reason] {
				seenVerifyReason[vw.Reason] = true
				batchVerifyWarns = append(batchVerifyWarns, vw)
			}
		}

		items = append(items, CopyBatchItem{
			Alias:          singleRes.Alias,
			Host:           singleRes.Host,
			User:           singleRes.User,
			Port:           singleRes.Port,
			OK:             true,
			PublicKeyPath:  singleRes.PublicKeyPath,
			KeySource:      singleRes.KeySource,
			Fingerprint:    singleRes.Fingerprint,
			Installed:      singleRes.Installed,
			AlreadyPresent: singleRes.AlreadyPresent,
			TestLogin:      singleRes.TestLogin,
			DryRun:         singleRes.DryRun,
			Bound:          singleRes.Bound,
			BindChanged:    singleRes.BindChanged,
			Backup:         singleRes.Backup,
			Diff:           singleRes.Diff,
		})
		summary.Succeeded++

		// Reload config tree after a successful --bind write so subsequent hosts
		// in the same batch do not trigger false concurrent_modification errors.
		if req.Bind && !req.DryRun && singleRes.BindChanged {
			var (
				reloaded  *sc.ConfigTree
				reloadErr error
			)
			if req.ReloadTree != nil {
				reloaded, reloadErr = req.ReloadTree()
			} else if curTree != nil && curTree.RootPath != "" {
				reloaded, reloadErr = sc.LoadFile(curTree.RootPath, sc.WithHomeDir(home))
			} else {
				reloaded, reloadErr = sc.LoadDefault(sc.WithHomeDir(home))
			}
			if reloadErr == nil && reloaded != nil {
				curTree = reloaded
			}
		}
	}

	return &CopyBatchResult{
		Results:        items,
		Summary:        summary,
		VerifyWarnings: batchVerifyWarns,
	}, nil
}

func resolveDisplayEndpoint(tree *sc.ConfigTree, evalCtx sc.EvalContext, alias string, portOverride int) (host, user string, port int) {
	host = alias
	user = evalCtx.LocalUser
	port = 22
	if tree != nil {
		resolved := tree.Resolve(alias, evalCtx)
		if resolved.EffectiveHost != "" {
			host = resolved.EffectiveHost
		}
		if v, ok := resolved.Get("User"); ok && strings.TrimSpace(v.Expanded) != "" {
			user = strings.TrimSpace(v.Expanded)
		}
		if v, ok := resolved.Get("Port"); ok && strings.TrimSpace(v.Expanded) != "" {
			if n, err := strconv.Atoi(strings.TrimSpace(v.Expanded)); err == nil && n >= 1 && n <= 65535 {
				port = n
			}
		}
	}
	if portOverride > 0 {
		port = portOverride
	}
	return host, user, port
}

func parseAdHocTarget(raw string) (user, host string, err error) {
	if strings.IndexFunc(raw, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
		return "", "", &Error{Code: "invalid_value", Detail: raw}
	}
	idx := strings.LastIndex(raw, "@")
	if idx <= 0 || idx >= len(raw)-1 {
		return "", "", &Error{Code: "invalid_value", Detail: raw}
	}
	user = raw[:idx]
	host = raw[idx+1:]
	if strings.HasPrefix(user, "-") || strings.HasPrefix(host, "-") {
		return "", "", &Error{Code: "invalid_value", Detail: raw}
	}
	return user, host, nil
}

// resolveCopyKey resolves an explicit --key or configured IdentityFile public key without
// falling back to ~/.ssh/id_* defaults (reused by key revoke).
func resolveCopyKey(resolved *sc.ResolvedConfig, home, target, explicitKey string) (*PublicKeyInfo, string, error) {
	info, idPath, _, err := resolveCopyKeyInternal(resolved, home, target, explicitKey, false)
	return info, idPath, err
}

func resolveCopyKeyWithDefault(resolved *sc.ResolvedConfig, home, target, explicitKey string) (*PublicKeyInfo, string, string, error) {
	return resolveCopyKeyInternal(resolved, home, target, explicitKey, true)
}

func resolveCopyKeyInternal(resolved *sc.ResolvedConfig, home, target, explicitKey string, allowDefaultFallback bool) (*PublicKeyInfo, string, string, error) {
	if strings.TrimSpace(explicitKey) != "" {
		pubPath := filepath.Clean(expandUserPath(explicitKey, home))
		info, err := ParsePublicKeyFile(pubPath)
		if err != nil {
			return nil, "", "", err
		}
		return info, identityForPubKey(pubPath), KeySourceFlag, nil
	}

	var candidates []string
	hasConfigured := false
	hasNone := false
	if resolved != nil {
		for _, v := range resolved.GetAll("IdentityFile") {
			if v.IsNone {
				hasNone = true
				continue
			}
			raw := strings.TrimSpace(v.Expanded)
			if raw == "" {
				raw = strings.TrimSpace(v.RawValue)
			}
			if raw == "" {
				continue
			}
			if strings.EqualFold(raw, "none") {
				hasNone = true
				continue
			}
			hasConfigured = true
			expanded := filepath.Clean(expandUserPath(raw, home))
			if strings.HasSuffix(expanded, ".pub") {
				candidates = append(candidates, expanded)
			} else {
				candidates = append(candidates, expanded+".pub")
			}
		}
	}

	if hasConfigured {
		for _, cand := range candidates {
			if _, err := os.Stat(cand); err == nil {
				info, parseErr := ParsePublicKeyFile(cand)
				if parseErr != nil {
					return nil, "", "", parseErr
				}
				return info, identityForPubKey(cand), KeySourceConfig, nil
			} else if !errors.Is(err, os.ErrNotExist) {
				return nil, "", "", &Error{Code: "read_failed", Detail: cand, Err: err}
			}
		}
		return nil, "", "", &Error{Code: "key_not_found", Detail: target}
	}

	if hasNone || !allowDefaultFallback {
		return nil, "", "", &Error{Code: "key_not_found", Detail: target}
	}

	// No IdentityFile configured: fall back to OpenSSH default public keys in preference order.
	sshDir := filepath.Join(home, ".ssh")
	for _, name := range DefaultPublicKeyNames {
		cand := filepath.Join(sshDir, name)
		if _, err := os.Stat(cand); err == nil {
			info, parseErr := ParsePublicKeyFile(cand)
			if parseErr != nil {
				return nil, "", "", parseErr
			}
			return info, identityForPubKey(cand), KeySourceDefault, nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, "", "", &Error{Code: "read_failed", Detail: cand, Err: err}
		}
	}

	return nil, "", "", &Error{Code: "key_not_found", Detail: target}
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

func formatBindIdentityValue(block *hosts.Block, identityPath, home string) string {
	cleanTarget := filepath.Clean(identityPath)
	// Preserve existing exact IdentityFile spelling when the block already binds the same key file.
	if block != nil {
		rec := hosts.HostRecordForEntry(hosts.Entry{Block: block})
		var existing []string
		for _, opt := range rec.Options {
			if strings.EqualFold(opt.Key, "IdentityFile") {
				existing = append(existing, opt.Value)
			}
		}
		if len(existing) == 1 {
			unq := strings.TrimSpace(existing[0])
			if len(unq) >= 2 && unq[0] == '"' && unq[len(unq)-1] == '"' {
				unq = unq[1 : len(unq)-1]
			}
			expanded := filepath.Clean(expandUserPath(unq, home))
			if sameCleanPath(expanded, cleanTarget) {
				return unq
			}
		}
	}

	if home != "" {
		sshDir := filepath.Clean(filepath.Join(home, ".ssh"))
		if rel, err := filepath.Rel(sshDir, cleanTarget); err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return "~/.ssh/" + filepath.ToSlash(rel)
		}
	}
	return cleanTarget
}

func sameCleanPath(a, b string) bool {
	if runtime.GOOS == "windows" {
		return strings.EqualFold(filepath.Clean(a), filepath.Clean(b))
	}
	return filepath.Clean(a) == filepath.Clean(b)
}

func isRemoteWindows(stdoutText, stderrText string, runErr error) bool {
	if strings.Contains(stdoutText, "SSHC_REMOTE_WINDOWS") {
		return true
	}
	if isSSHAuthOrHostKeyError(stderrText) || isSSHUnreachable(stderrText, runErr) {
		return false
	}
	lower := strings.ToLower(stderrText)
	windowsShellMarkers := []string{
		"is not recognized as an internal or external command",
		"operable program or batch file",
		"不是内部或外部命令",
		"也不是可运行的程序",
		"批处理文件",
		"is not recognized as the name of a cmdlet",
		"commandnotfoundexception",
		"fullyqualifiederrorid",
		"识别为 cmdlet",
	}
	for _, marker := range windowsShellMarkers {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	if strings.Contains(lower, "无法将") && strings.Contains(lower, "cmdlet") {
		return true
	}
	var exitErr *exec.ExitError
	if errors.As(runErr, &exitErr) && exitErr.ExitCode() == 9009 && strings.Contains(lower, "sh") {
		return true
	}
	return false
}

func isSSHAuthOrHostKeyError(stderrText string) bool {
	lower := strings.ToLower(stderrText)
	authMarkers := []string{
		"permission denied",
		"host key verification failed",
		"remote host identification has changed",
		"too many authentication failures",
		"authentication failed",
		"no more authentication methods",
		"disconnected: too many authentication",
	}
	for _, marker := range authMarkers {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func isSSHUnreachable(stderrText string, runErr error) bool {
	if errors.Is(runErr, context.DeadlineExceeded) {
		return true
	}
	if isSSHAuthOrHostKeyError(stderrText) {
		return false
	}
	lower := strings.ToLower(stderrText)
	unreachableMarkers := []string{
		"ssh: connect to host",
		"could not resolve hostname",
		"name or service not known",
		"temporary failure in name resolution",
		"nodename nor servname provided",
		"no address associated with hostname",
		"connection refused",
		"connection timed out",
		"operation timed out",
		"no route to host",
		"network is unreachable",
		"host is unreachable",
		"connection reset by peer",
		"kex_exchange_identification",
		"ssh_exchange_identification",
		"stdio forwarding failed",
	}
	for _, marker := range unreachableMarkers {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	if strings.Contains(lower, "banner exchange:") &&
		(strings.Contains(lower, "timed out") || strings.Contains(lower, "connection closed") || strings.Contains(lower, "connection reset")) {
		return true
	}
	if strings.Contains(lower, "connect_to ") && strings.Contains(lower, "failed") {
		return true
	}
	return false
}

func defaultRunSSHWithBinary(bin, configPath string) func(ctx context.Context, args []string, stdin io.Reader, interactiveStderr io.Writer) ([]byte, []byte, error) {
	return func(ctx context.Context, args []string, stdin io.Reader, interactiveStderr io.Writer) ([]byte, []byte, error) {
		cmd := exec.CommandContext(ctx, bin, args...)
		cmd.Env = sshProcessEnv(os.Environ(), configPath, runtime.GOOS)
		cmd.Stdin = stdin
		var outBuf, errBuf bytes.Buffer
		cmd.Stdout = &outBuf
		if interactiveStderr != nil {
			cmd.Stderr = io.MultiWriter(interactiveStderr, &errBuf)
		} else {
			cmd.Stderr = &errBuf
		}
		err := cmd.Run()
		return outBuf.Bytes(), errBuf.Bytes(), err
	}
}

func defaultRunSSHWithConfig(configPath string) func(ctx context.Context, args []string, stdin io.Reader, interactiveStderr io.Writer) ([]byte, []byte, error) {
	return func(ctx context.Context, args []string, stdin io.Reader, interactiveStderr io.Writer) ([]byte, []byte, error) {
		bin, err := settings.ResolveSSH(settings.DefaultSSHSpec(), settings.ResolveSSHOptions{})
		if err != nil {
			return nil, nil, err
		}
		return defaultRunSSHWithBinary(bin, configPath)(ctx, args, stdin, interactiveStderr)
	}
}

func sshProcessEnv(base []string, configPath, goos string) []string {
	out := make([]string, 0, len(base)+3)
	var lcAll string
	hasLCCType := false
	for _, kv := range base {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			out = append(out, kv)
			continue
		}
		if configPath != "" && strings.EqualFold(k, "SSHC_CONFIG") {
			continue
		}
		if goos != "windows" {
			switch k {
			case "LC_ALL":
				lcAll = v
				continue
			case "LC_MESSAGES":
				continue
			case "LC_CTYPE":
				hasLCCType = true
			}
		}
		out = append(out, kv)
	}
	if configPath != "" {
		out = append(out, "SSHC_CONFIG="+configPath)
	}
	if goos != "windows" {
		if lcAll != "" && !hasLCCType {
			out = append(out, "LC_CTYPE="+lcAll)
		}
		out = append(out, "LC_MESSAGES=C")
	}
	return out
}
