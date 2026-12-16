package sshkey

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unicode"

	"github.com/bestony/sshc/internal/hosts"
	"github.com/bestony/sshc/internal/settings"
	sc "github.com/bestony/sshc/internal/sshconfig"
	"github.com/bestony/sshc/internal/terminal"
)

// DefaultRotateTimeout is the default ConnectTimeout used by key rotate.
const DefaultRotateTimeout = DefaultCopyTimeout

// RotateStep identifies one ordered step in the four-step key rotation pipeline.
type RotateStep string

const (
	RotateStepGen    RotateStep = "gen"
	RotateStepCopy   RotateStep = "copy"
	RotateStepConfig RotateStep = "config"
	RotateStepRevoke RotateStep = "revoke"
)

// RotateStepState reports the execution status of one rotation step.
type RotateStepState struct {
	Step   RotateStep `json:"step"`
	Status string     `json:"status"` // "ok" | "failed" | "skipped" | "dry_run"
}

// RotatePlanRequest configures static planning for sshc key rotate.
type RotatePlanRequest struct {
	Alias        string
	Type         string // ed25519 (default), rsa, ecdsa
	Out          string // optional output private key path; defaults to ~/.ssh/id_<alias>_<YYYYMMDD>
	OutSet       bool
	NoPassphrase bool
	Split        bool
	TargetOS     string
	UserHomeDir  func() (string, error)
	BackupKeep   int
	Now          func() time.Time
}

// RotatePlan holds the statically resolved rotation plan prior to confirmation or execution.
type RotatePlan struct {
	Alias            string
	Host             string
	User             string
	Port             int
	HomeDir          string
	ConfigFile       string
	KeyType          string
	CustomOut        bool
	PassphraseMode   string // "interactive" | "empty"
	NewConfigValue   string // IdentityFile value to write into ssh_config
	NewKeyPath       string // absolute disk path of new private key
	NewPublicKeyPath string // absolute disk path of new .pub key
	OldKeyPath       *string
	OldPublicKey     *PublicKeyInfo
	OtherHosts       []string
	Split            bool
	ConfigPlan       *hosts.Plan
}

// RotateExecRequest configures execution over a resolved RotatePlan.
type RotateExecRequest struct {
	ConfigPath           string
	NoPassphrase         bool
	DryRun               bool
	Timeout              time.Duration
	JSONMode             bool
	Stdin                io.Reader
	Stderr               io.Writer
	Prober               terminal.Prober
	SSH                  settings.SSHSpec
	LookPath             func(string) (string, error)
	UserHomeDir          func() (string, error)
	RunKeygen            func(ctx context.Context, args []string, interactive bool, stdin io.Reader, stderr io.Writer) ([]byte, error)
	RunSSH               func(ctx context.Context, args []string, stdin io.Reader, interactiveStderr io.Writer) ([]byte, []byte, error)
	RunRevokeSession     RevokeSessionRunner
	OnBeforeConfigCommit func()
	Verify               hosts.VerifyOptions
}

// RotateResult is the presentation-independent result payload for sshc key rotate.
type RotateResult struct {
	Alias               string            `json:"alias"`
	Host                string            `json:"host"`
	User                string            `json:"user"`
	Port                int               `json:"port"`
	File                string            `json:"file"`
	KeyType             string            `json:"key_type"`
	PassphraseMode      string            `json:"passphrase_mode"`
	NewKeyPath          string            `json:"new_key_path"`
	NewPublicKeyPath    string            `json:"new_public_key_path"`
	NewFingerprint      *string           `json:"new_fingerprint"`
	OldKeyPath          *string           `json:"old_key_path"`
	OldPublicKeyPath    string            `json:"old_public_key_path"`
	OldFingerprint      string            `json:"old_fingerprint"`
	OtherHosts          []string          `json:"other_hosts"`
	Changed             bool              `json:"changed"`
	DryRun              bool              `json:"dry_run"`
	NewKeyGenerated     bool              `json:"new_key_generated"`
	NewKeyInstalled     bool              `json:"new_key_installed"`
	TestLogin           string            `json:"test_login"` // "ok" | "failed" | "skipped"
	ConfigUpdated       bool              `json:"config_updated"`
	OldKeyRevoked       bool              `json:"old_key_revoked"`
	OldKeyAlreadyAbsent bool              `json:"old_key_already_absent"`
	RevokedLines        int               `json:"revoked_lines"`
	Backup              *string           `json:"backup"`
	Diff                string            `json:"diff,omitempty"`
	Steps               []RotateStepState `json:"steps"`
	StoppedAt           *RotateStep       `json:"stopped_at"`
	ContinueHint        *string               `json:"continue_hint"`
	ContinueCommands    []string              `json:"continue_commands"`
	VerifyWarnings      []hosts.VerifyWarning `json:"-"`
}

// PlanRotate statically validates inputs, resolves the host's existing IdentityFile public key,
// checks for other hosts sharing the old key without invoking ssh -G or Match exec, verifies
// the new key path does not already exist, and captures a lossless ssh_config edit plan.
func PlanRotate(tree *sc.ConfigTree, evalCtx sc.EvalContext, req RotatePlanRequest) (*RotatePlan, error) {
	if err := validateTree(tree); err != nil {
		return nil, err
	}
	if err := hosts.ValidateAlias(req.Alias); err != nil {
		return nil, mapHostErr(err, "invalid_usage")
	}

	keyType := strings.ToLower(strings.TrimSpace(req.Type))
	if keyType == "" {
		keyType = "ed25519"
	}
	switch keyType {
	case "ed25519", "rsa", "ecdsa":
	default:
		return nil, &Error{Code: "invalid_value", Detail: fmt.Sprintf("--type %q (expected ed25519, rsa, or ecdsa)", req.Type)}
	}

	if req.OutSet && strings.TrimSpace(req.Out) == "" {
		return nil, &Error{Code: "invalid_value", Detail: `--out ""`}
	}
	if req.Out != "" && strings.TrimSpace(req.Out) == "" {
		return nil, &Error{Code: "invalid_value", Detail: fmt.Sprintf("--out %q", req.Out)}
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

	targetOS := req.TargetOS
	if targetOS == "" {
		targetOS = runtime.GOOS
	}

	nowFn := req.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	var (
		configVal string
		diskOut   string
		customOut bool
	)
	if strings.TrimSpace(req.Out) == "" {
		dateStr := nowFn().Format("20060102")
		name := "id_" + req.Alias + "_" + dateStr
		configVal = "~/.ssh/" + name
		diskOut = filepath.Join(home, ".ssh", name)
	} else {
		rawOut := strings.TrimSpace(req.Out)
		if strings.IndexFunc(rawOut, unicode.IsControl) >= 0 {
			return nil, &Error{Code: "invalid_value", Detail: "--out"}
		}
		customOut = true
		diskOut = filepath.Clean(expandUserPath(rawOut, home))
		if !filepath.IsAbs(diskOut) {
			abs, absErr := filepath.Abs(diskOut)
			if absErr != nil {
				return nil, &Error{Code: "read_failed", Detail: absErr.Error(), Err: absErr}
			}
			diskOut = abs
		}
		if strings.HasPrefix(rawOut, "~/") || strings.HasPrefix(rawOut, `~\`) {
			configVal = rawOut
		} else {
			configVal = diskOut
		}
	}

	cat := hosts.Index(tree)
	cat.BackupKeep = req.BackupKeep
	if _, findErr := cat.Find(req.Alias); findErr != nil {
		return nil, mapHostErr(findErr, "read_failed")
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
		n, portErr := hosts.ResolvePort(strings.TrimSpace(v.Expanded))
		if portErr != nil {
			return nil, &Error{Code: "invalid_value", Detail: fmt.Sprintf("%s Port=%s", req.Alias, strings.TrimSpace(v.Expanded))}
		}
		port = n
	}

	oldPub, oldIdentity, keyErr := resolveCopyKey(resolved, home, req.Alias, "")
	if keyErr != nil {
		return nil, keyErr
	}
	var oldKeyPath *string
	if oldIdentity != "" && oldIdentity != oldPub.Path {
		p := oldIdentity
		oldKeyPath = &p
	}

	// Plan ssh_config binding with force=true (rotate intentionally replaces IdentityFile)
	// while enforcing multi_alias_block and invalid --split safeguards before any disk writes.
	cfgPlan, _, planErr := cat.PlanKeyBindingForCommand("key rotate", req.Alias, configVal, req.Split, false, true)
	if planErr != nil {
		return nil, mapHostErr(planErr, "read_failed")
	}
	if capErr := cfgPlan.Capture(); capErr != nil {
		return nil, mapHostErr(capErr, "read_failed")
	}

	pubOut := diskOut + ".pub"
	for _, p := range []string{diskOut, pubOut} {
		if _, statErr := os.Lstat(p); statErr == nil {
			return nil, &Error{Code: "file_exists", Detail: p}
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return nil, &Error{Code: "read_failed", Detail: statErr.Error(), Err: statErr}
		}
	}

	passMode := "interactive"
	if req.NoPassphrase {
		passMode = "empty"
	}

	otherHosts := findOtherHostsUsingKey(tree, evalCtx, home, targetOS, req.Alias, oldPub, oldKeyPath)

	return &RotatePlan{
		Alias:            req.Alias,
		Host:             host,
		User:             user,
		Port:             port,
		HomeDir:          home,
		ConfigFile:       cfgPlan.File,
		KeyType:          keyType,
		CustomOut:        customOut,
		PassphraseMode:   passMode,
		NewConfigValue:   configVal,
		NewKeyPath:       diskOut,
		NewPublicKeyPath: pubOut,
		OldKeyPath:       oldKeyPath,
		OldPublicKey:     oldPub,
		OtherHosts:       otherHosts,
		Split:            req.Split,
		ConfigPlan:       cfgPlan,
	}, nil
}

// ExecuteRotate runs the four-step lock-out-safe rotation pipeline:
//  1. gen    - generate new key pair via ssh-keygen (without modifying ssh_config)
//  2. copy   - install new public key via existing config and verify login strictly with the new key
//  3. config - losslessly replace the host's IdentityFile with safe backup
//  4. revoke - connect strictly with the new key and atomically revoke the old public key
//
// On any step failure, execution stops immediately without reverting prior steps and returns
// both the partial RotateResult (with StoppedAt populated) and the underlying structured Error.
func ExecuteRotate(ctx context.Context, plan *RotatePlan, req RotateExecRequest) (*RotateResult, error) {
	if plan == nil || plan.OldPublicKey == nil || plan.ConfigPlan == nil {
		return nil, &Error{Code: "invalid_usage", Detail: "rotation plan is incomplete"}
	}

	timeout := req.Timeout
	if timeout == 0 {
		timeout = DefaultRotateTimeout
	}
	if timeout < 0 {
		return nil, &Error{Code: "invalid_value", Detail: "--timeout"}
	}

	otherHosts := make([]string, len(plan.OtherHosts))
	copy(otherHosts, plan.OtherHosts)

	res := &RotateResult{
		Alias:            plan.Alias,
		Host:             plan.Host,
		User:             plan.User,
		Port:             plan.Port,
		File:             plan.ConfigFile,
		KeyType:          plan.KeyType,
		PassphraseMode:   plan.PassphraseMode,
		NewKeyPath:       plan.NewKeyPath,
		NewPublicKeyPath: plan.NewPublicKeyPath,
		OldKeyPath:       plan.OldKeyPath,
		OldPublicKeyPath: plan.OldPublicKey.Path,
		OldFingerprint:   plan.OldPublicKey.FingerprintSHA256,
		OtherHosts:       otherHosts,
		TestLogin:        "skipped",
		DryRun:           req.DryRun,
		Steps: []RotateStepState{
			{Step: RotateStepGen, Status: "skipped"},
			{Step: RotateStepCopy, Status: "skipped"},
			{Step: RotateStepConfig, Status: "skipped"},
			{Step: RotateStepRevoke, Status: "skipped"},
		},
		ContinueCommands: []string{},
	}

	if req.DryRun {
		for i := range res.Steps {
			res.Steps[i].Status = "dry_run"
		}
		res.Diff = plan.ConfigPlan.Diff()
		return res, nil
	}

	stopAt := func(step RotateStep, stepIdx int, ke *Error) (*RotateResult, error) {
		res.Steps[stepIdx].Status = "failed"
		s := step
		res.StoppedAt = &s
		res.ContinueCommands = buildRotateContinueCommands(plan, res, step, req.ConfigPath)
		hint := defaultRotateContinueHint(plan, res, step)
		res.ContinueHint = &hint
		return res, ke
	}

	// Step 1: gen (generate new key pair only; ssh_config stays untouched).
	newPub, genErr := generateKeyPair(ctx, plan.NewKeyPath, plan.KeyType, req.NoPassphrase, req.Stdin, req.Stderr, req.LookPath, req.RunKeygen)
	if genErr != nil {
		return stopAt(RotateStepGen, 0, mapHostErr(genErr, "keygen_failed"))
	}
	newFP := newPub.FingerprintSHA256
	res.NewFingerprint = &newFP
	res.NewKeyGenerated = true
	res.Changed = true
	res.Steps[0].Status = "ok"

	// Step 2: copy (install new pubkey with existing config, then test-login strictly with new key).
	homeFn := req.UserHomeDir
	if homeFn == nil {
		homeFn = os.UserHomeDir
	}
	sshRunner := req.RunSSH
	if sshRunner == nil {
		sshPath, err := settings.ResolveSSH(req.SSH, settings.ResolveSSHOptions{
			LookPath:    req.LookPath,
			UserHomeDir: homeFn,
		})
		if err != nil {
			var nfe *settings.SSHNotFoundError
			if errors.As(err, &nfe) {
				return stopAt(RotateStepCopy, 1, &Error{Code: "ssh_not_found", Detail: nfe.Spec.Normalized().Value, Err: nfe})
			}
			return stopAt(RotateStepCopy, 1, &Error{Code: "read_failed", Detail: err.Error(), Err: err})
		}
		sshRunner = defaultRunSSHWithBinary(sshPath, req.ConfigPath)
	}

	secs := int(math.Ceil(timeout.Seconds()))
	if secs < 1 {
		secs = 1
	}
	nonInteractive := req.JSONMode || !(req.Prober.IsTerminal(req.Stdin) || req.Prober.IsCygwinTerminal(req.Stdin))

	installArgs := make([]string, 0, 12)
	if req.ConfigPath != "" {
		installArgs = append(installArgs, "-F", req.ConfigPath)
	}
	installArgs = append(installArgs, "-o", fmt.Sprintf("ConnectTimeout=%d", secs))
	if nonInteractive {
		installArgs = append(installArgs, "-o", "BatchMode=yes")
	}
	installArgs = append(installArgs, "--", plan.Alias, remoteAuthorizeCmd)

	var installStderr io.Writer
	if !nonInteractive {
		installStderr = req.Stderr
	}
	outBytes, errBytes, copyErr := sshRunner(ctx, installArgs, strings.NewReader(newPub.Line+"\n"), installStderr)
	if copyErr != nil {
		var ke *Error
		if errors.As(copyErr, &ke) {
			return stopAt(RotateStepCopy, 1, ke)
		}
		if errors.Is(copyErr, exec.ErrNotFound) {
			return stopAt(RotateStepCopy, 1, &Error{Code: "ssh_not_found", Detail: "ssh", Err: copyErr})
		}
		outText := string(outBytes)
		errText := string(errBytes)
		if isRemoteWindows(outText, errText, copyErr) {
			return stopAt(RotateStepCopy, 1, &Error{Code: "key_copy_failed", Detail: RemoteWindowsUnsupportedDetail, KeyPath: plan.NewPublicKeyPath, Err: copyErr})
		}
		detail := strings.TrimSpace(errText)
		if detail == "" {
			detail = copyErr.Error()
		}
		if isSSHUnreachable(errText, copyErr) {
			return stopAt(RotateStepCopy, 1, &Error{Code: "unreachable", Detail: detail, KeyPath: plan.NewPublicKeyPath, Err: copyErr})
		}
		return stopAt(RotateStepCopy, 1, &Error{Code: "key_copy_failed", Detail: detail, KeyPath: plan.NewPublicKeyPath, Err: copyErr})
	}
	res.NewKeyInstalled = true

	// Verification login: force fresh connection (bypass ControlMaster) strictly with the new key,
	// and inspect OpenSSH DEBUG1 auth logs so a silent fallback to an old ssh_config IdentityFile
	// can never be mistaken for new-key acceptance.
	testBatch := nonInteractive || req.NoPassphrase
	testArgs := make([]string, 0, 32)
	if req.ConfigPath != "" {
		testArgs = append(testArgs, "-F", req.ConfigPath)
	}
	if testBatch {
		testArgs = append(testArgs, "-o", "BatchMode=yes")
	}
	testArgs = append(testArgs,
		"-o", "LogLevel=DEBUG1",
		"-o", "FingerprintHash=sha256",
		"-o", "IdentitiesOnly=yes",
		"-o", "PasswordAuthentication=no",
		"-o", "KbdInteractiveAuthentication=no",
		"-o", "PubkeyAuthentication=yes",
		"-o", "ControlMaster=no",
		"-o", "ControlPath=none",
		"-o", "ControlPersist=no",
		"-o", fmt.Sprintf("ConnectTimeout=%d", secs),
		"-i", plan.NewKeyPath,
		"--", plan.Alias, "true",
	)
	_, testErrBytes, testErr := sshRunner(ctx, testArgs, strings.NewReader(""), nil)
	if testErr != nil {
		res.TestLogin = "failed"
		var ke *Error
		if errors.As(testErr, &ke) {
			return stopAt(RotateStepCopy, 1, ke)
		}
		if errors.Is(testErr, exec.ErrNotFound) {
			return stopAt(RotateStepCopy, 1, &Error{Code: "ssh_not_found", Detail: "ssh", Err: testErr})
		}
		detail := extractSSHDiagnostic(string(testErrBytes), testErr)
		return stopAt(RotateStepCopy, 1, &Error{Code: "test_login_failed", Detail: detail, KeyPath: plan.NewPublicKeyPath, Err: testErr})
	}
	if len(testErrBytes) > 0 {
		tracker := newSSHAuthTracker()
		for _, line := range strings.Split(strings.ReplaceAll(string(testErrBytes), "\r\n", "\n"), "\n") {
			tracker.feedLine(line)
		}
		tracker.mu.Lock()
		authMethod := tracker.lastAuthMethod
		authFP := tracker.lastAuthFP
		tracker.mu.Unlock()
		if authMethod != "" && !tracker.matchesPublicKey(newPub) {
			res.TestLogin = "failed"
			detail := fmt.Sprintf("SSH authenticated using %s (%s) instead of the new key %s", authMethod, authFP, newPub.FingerprintSHA256)
			return stopAt(RotateStepCopy, 1, &Error{Code: "test_login_failed", Detail: detail, KeyPath: plan.NewPublicKeyPath})
		}
	}
	res.TestLogin = "ok"
	res.Steps[1].Status = "ok"

	// Step 3: config (losslessly update host IdentityFile with concurrent modification check).
	if req.OnBeforeConfigCommit != nil {
		req.OnBeforeConfigCommit()
	}
	plan.ConfigPlan.Verify = req.Verify
	backup, commitErr := plan.ConfigPlan.Commit()
	if commitErr != nil {
		var rejected *hosts.ConfigRejectedError
		if errors.As(commitErr, &rejected) {
			rejected.KeyPath = plan.NewKeyPath
			rejected.RemoteDone = res.NewKeyInstalled
			res.Steps[2].Status = "failed"
			s := RotateStepConfig
			res.StoppedAt = &s
			res.ContinueCommands = buildRotateContinueCommands(plan, res, RotateStepConfig, req.ConfigPath)
			hint := defaultRotateContinueHint(plan, res, RotateStepConfig)
			res.ContinueHint = &hint
			return res, rejected
		}
		var rbFailed *hosts.RollbackFailedError
		if errors.As(commitErr, &rbFailed) {
			res.Steps[2].Status = "failed"
			s := RotateStepConfig
			res.StoppedAt = &s
			res.ContinueCommands = buildRotateContinueCommands(plan, res, RotateStepConfig, req.ConfigPath)
			hint := defaultRotateContinueHint(plan, res, RotateStepConfig)
			res.ContinueHint = &hint
			return res, rbFailed
		}
		mapped := mapHostErr(commitErr, "write_failed")
		if mapped.Code == "concurrent_modification" {
			mapped.KeyPath = plan.NewKeyPath
		}
		return stopAt(RotateStepConfig, 2, mapped)
	}
	res.VerifyWarnings = plan.ConfigPlan.VerifyWarnings
	res.ConfigUpdated = true
	if backup != "" {
		b := backup
		res.Backup = &b
	}
	res.Steps[2].Status = "ok"

	// Step 4: revoke (connect strictly with the new key and atomically remove the old public key).
	revokePlan := &RevokePlan{
		Targets: []RevokeTarget{{
			Alias:     plan.Alias,
			Host:      plan.Host,
			User:      plan.User,
			Port:      plan.Port,
			PublicKey: plan.OldPublicKey,
		}},
	}
	revokeRes, revokeErr := ExecuteRevoke(ctx, revokePlan, RevokeExecRequest{
		ConfigPath:     req.ConfigPath,
		IdentityFile:   plan.NewKeyPath,
		ForceBatchMode: req.NoPassphrase,
		Force:          false,
		DryRun:         false,
		Timeout:        timeout,
		JSONMode:       req.JSONMode,
		Stdin:          req.Stdin,
		Prober:         req.Prober,
		SSH:            req.SSH,
		LookPath:       req.LookPath,
		UserHomeDir:    homeFn,
		RunSession:     req.RunRevokeSession,
	})
	if revokeErr != nil {
		return stopAt(RotateStepRevoke, 3, mapHostErr(revokeErr, "key_revoke_failed"))
	}
	if revokeRes == nil || len(revokeRes.Results) == 0 {
		return stopAt(RotateStepRevoke, 3, &Error{Code: "key_revoke_failed", Detail: "missing revoke result"})
	}

	item := revokeRes.Results[0]
	switch item.Status {
	case RevokeStatusRevoked:
		res.OldKeyRevoked = true
		res.OldKeyAlreadyAbsent = false
		res.RevokedLines = item.Removed
		res.Steps[3].Status = "ok"
	case RevokeStatusAlreadyAbsent:
		res.OldKeyRevoked = false
		res.OldKeyAlreadyAbsent = true
		res.RevokedLines = 0
		res.Steps[3].Status = "ok"
	case RevokeStatusBlocked:
		return stopAt(RotateStepRevoke, 3, &Error{
			Code:    "self_lockout",
			Detail:  derefString(item.Error),
			KeyPath: plan.OldPublicKey.Path,
		})
	case RevokeStatusUnreachable:
		return stopAt(RotateStepRevoke, 3, &Error{
			Code:    "unreachable",
			Detail:  derefString(item.Error),
			KeyPath: plan.OldPublicKey.Path,
		})
	default:
		return stopAt(RotateStepRevoke, 3, &Error{
			Code:    "key_revoke_failed",
			Detail:  derefString(item.Error),
			KeyPath: plan.OldPublicKey.Path,
		})
	}

	return res, nil
}

// findOtherHostsUsingKey statically resolves IdentityFile usage across all other concrete hosts
// in tree (without ssh -G or Match exec) and returns deduplicated aliases in config order that
// reference the same old key by path, .pub pair, symlink target, or SHA256 fingerprint.
func findOtherHostsUsingKey(
	tree *sc.ConfigTree,
	evalCtx sc.EvalContext,
	homeDir, targetOS, currentAlias string,
	oldPub *PublicKeyInfo,
	oldKeyPath *string,
) []string {
	if tree == nil || oldPub == nil {
		return []string{}
	}

	oldPathKeys := make(map[string]bool, 6)
	oldRealKeys := make(map[string]bool, 6)
	addOldCandidate := func(p string) {
		if p == "" {
			return
		}
		abs := absCleanForOS(p, targetOS)
		base := stripPubSuffix(abs)
		for _, cand := range []string{abs, base} {
			if cand == "" {
				continue
			}
			oldPathKeys[normalizePathKey(cand, targetOS)] = true
			if resolved, err := filepath.EvalSymlinks(cand); err == nil && resolved != "" {
				rAbs := absCleanForOS(resolved, targetOS)
				oldRealKeys[normalizePathKey(rAbs, targetOS)] = true
				oldRealKeys[normalizePathKey(stripPubSuffix(rAbs), targetOS)] = true
			}
		}
	}
	addOldCandidate(oldPub.Path)
	if oldKeyPath != nil {
		addOldCandidate(*oldKeyPath)
	}

	matchesOld := func(expanded string) bool {
		abs := absCleanForOS(expanded, targetOS)
		if abs == "" {
			return false
		}
		base := stripPubSuffix(abs)
		for _, cand := range []string{abs, base} {
			if oldPathKeys[normalizePathKey(cand, targetOS)] {
				return true
			}
			if resolved, err := filepath.EvalSymlinks(cand); err == nil && resolved != "" {
				rAbs := absCleanForOS(resolved, targetOS)
				if oldRealKeys[normalizePathKey(rAbs, targetOS)] || oldRealKeys[normalizePathKey(stripPubSuffix(rAbs), targetOS)] {
					return true
				}
			}
		}
		if oldPub.FingerprintSHA256 != "" {
			pubCand := abs
			if !hasPubSuffix(pubCand, targetOS) {
				pubCand = abs + ".pub"
			}
			if parsed, err := ParsePublicKeyFile(pubCand); err == nil && parsed.FingerprintSHA256 == oldPub.FingerprintSHA256 {
				return true
			}
		}
		return false
	}

	cat := hosts.Index(tree)
	idSpec, _ := sc.LookupEffectiveDirective("IdentityFile")
	seenAlias := make(map[string]bool, len(cat.Entries))
	otherHosts := []string{}

	for _, entry := range cat.Entries {
		alias := entry.Alias
		if alias == "" || alias == currentAlias || seenAlias[alias] {
			continue
		}
		seenAlias[alias] = true

		res := tree.Resolve(alias, evalCtx)
		tokCtx := tokenContextFromResolved(res, evalCtx)
		for _, ov := range res.GetAll("IdentityFile") {
			rawVal := strings.TrimSpace(ov.RawValue)
			if ov.IsNone || rawVal == "" || strings.EqualFold(rawVal, "none") {
				continue
			}
			if hasUnresolvedEnvInRaw(rawVal, evalCtx.Env) {
				continue
			}
			if hasUnresolvedPercentInRaw(rawVal, idSpec.TokenMask, tokCtx, true) {
				continue
			}
			expanded := expandIdentityFilePath(ov.Expanded, homeDir, targetOS)
			if expanded == "" {
				continue
			}
			if matchesOld(expanded) {
				otherHosts = append(otherHosts, alias)
				break
			}
		}
	}

	return otherHosts
}

func abbreviateHomePath(p, home string) string {
	if p == "" || home == "" {
		return p
	}
	cleanHome := filepath.Clean(home)
	cleanPath := filepath.Clean(p)
	if cleanPath == cleanHome {
		return "~"
	}
	rel, err := filepath.Rel(cleanHome, cleanPath)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return p
	}
	return "~/" + filepath.ToSlash(rel)
}

func isSafeUnquotedCLIArg(s string) bool {
	if s == "" {
		return false
	}
	for i, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '_', r == '@', r == '+', r == '.', r == '/', r == ':', r == '=', r == '-':
		case r == '~' && i == 0 && (len(s) == 1 || s[1] == '/'):
		default:
			return false
		}
	}
	return true
}

func quoteCLIArg(s string) string {
	if isSafeUnquotedCLIArg(s) {
		return s
	}
	if runtime.GOOS == "windows" {
		return "'" + strings.ReplaceAll(s, "'", "''") + "'"
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func buildRotateContinueCommands(plan *RotatePlan, res *RotateResult, step RotateStep, configPath string) []string {
	alias := quoteCLIArg(plan.Alias)
	newKey := quoteCLIArg(abbreviateHomePath(plan.NewKeyPath, plan.HomeDir))
	newPub := quoteCLIArg(abbreviateHomePath(plan.NewPublicKeyPath, plan.HomeDir))
	newCfgVal := quoteCLIArg(plan.NewConfigValue)
	oldPub := quoteCLIArg(abbreviateHomePath(plan.OldPublicKey.Path, plan.HomeDir))

	sshcCfgPrefix := ""
	sshCfgPrefix := ""
	if configPath != "" {
		quotedCfg := quoteCLIArg(configPath)
		sshcCfgPrefix = "--config " + quotedCfg + " "
		sshCfgPrefix = "-F " + quotedCfg + " "
	}

	splitSuffix := ""
	if plan.Split {
		splitSuffix = " --split"
	}

	switch step {
	case RotateStepGen:
		cmd := fmt.Sprintf("sshc %skey rotate %s", sshcCfgPrefix, alias)
		if plan.KeyType != "" && plan.KeyType != "ed25519" {
			cmd += " --type " + plan.KeyType
		}
		if plan.CustomOut {
			cmd += " --out " + newCfgVal
		}
		if plan.PassphraseMode == "empty" {
			cmd += " --no-passphrase"
		}
		cmd += splitSuffix
		return []string{cmd}

	case RotateStepCopy:
		if res.NewKeyInstalled {
			return []string{
				fmt.Sprintf("ssh %s-i %s -o IdentitiesOnly=yes %s", sshCfgPrefix, newKey, alias),
				fmt.Sprintf("sshc %sset %s IdentityFile %s%s", sshcCfgPrefix, alias, newCfgVal, splitSuffix),
				fmt.Sprintf("sshc %skey revoke %s --key %s", sshcCfgPrefix, alias, oldPub),
			}
		}
		return []string{
			fmt.Sprintf("sshc %skey copy %s --key %s --bind --force%s", sshcCfgPrefix, alias, newPub, splitSuffix),
			fmt.Sprintf("sshc %skey revoke %s --key %s", sshcCfgPrefix, alias, oldPub),
		}

	case RotateStepConfig:
		return []string{
			fmt.Sprintf("sshc %sset %s IdentityFile %s%s", sshcCfgPrefix, alias, newCfgVal, splitSuffix),
			fmt.Sprintf("sshc %skey revoke %s --key %s", sshcCfgPrefix, alias, oldPub),
		}

	case RotateStepRevoke:
		return []string{
			fmt.Sprintf("sshc %skey revoke %s --key %s", sshcCfgPrefix, alias, oldPub),
		}

	default:
		return []string{}
	}
}

func defaultRotateContinueHint(plan *RotatePlan, res *RotateResult, step RotateStep) string {
	switch step {
	case RotateStepGen:
		return "Stopped at step gen. No remote changes or ssh_config edits were made; your old key still works. Fix the ssh-keygen/permission issue and re-run the command."
	case RotateStepCopy:
		if res.NewKeyInstalled {
			return fmt.Sprintf("Stopped at step copy (verification login failed). The new key is kept at %s and was appended remotely, but ssh_config was not modified and your old key still works. Diagnose why the new key was rejected, then update IdentityFile and revoke the old key.", abbreviateHomePath(plan.NewKeyPath, plan.HomeDir))
		}
		return fmt.Sprintf("Stopped at step copy. The new key is kept at %s, ssh_config was not modified, and your old key still works. Once the host is reachable, install/bind the new key and revoke the old key.", abbreviateHomePath(plan.NewKeyPath, plan.HomeDir))
	case RotateStepConfig:
		return fmt.Sprintf("Stopped at step config. The new key at %s is installed and verified remotely, ssh_config was not modified, and your old key still works. Resolve the local config issue, then update IdentityFile and revoke the old key.", abbreviateHomePath(plan.NewKeyPath, plan.HomeDir))
	case RotateStepRevoke:
		return "Stopped at step revoke. The new key is installed and verified, ssh_config now points to the new key, and both old and new keys remain authorized remotely. Run sshc key revoke to remove the old public key."
	default:
		return ""
	}
}
