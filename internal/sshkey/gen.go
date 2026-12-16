package sshkey

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/bestony/sshc/internal/hosts"
	"github.com/bestony/sshc/internal/safewrite"
	sc "github.com/bestony/sshc/internal/sshconfig"
	"github.com/bestony/sshc/internal/terminal"
)

// GenRequest configures sshc key gen execution.
type GenRequest struct {
	Alias        string
	Type         string // ed25519 (default), rsa, ecdsa
	Out          string // optional output path; defaults to ~/.ssh/id_<alias>
	NoPassphrase bool
	DryRun       bool
	Split        bool
	AllAliases   bool
	Force        bool
	JSONMode     bool
	Stdin        io.Reader
	Stderr       io.Writer
	Prober       terminal.Prober
	UserHomeDir  func() (string, error)
	BackupKeep   int
	RunKeygen    func(ctx context.Context, args []string, interactive bool, stdin io.Reader, stderr io.Writer) ([]byte, error)
	Verify       hosts.VerifyOptions
}

// GenResult reports the planned or completed outcome of key generation and host binding.
type GenResult struct {
	Alias          string                `json:"alias"`
	File           string                `json:"file"`
	KeyPath        string                `json:"key_path"`
	PublicKeyPath  string                `json:"public_key_path"`
	KeyType        string                `json:"key_type"`
	Fingerprint    *string               `json:"fingerprint"`
	PassphraseMode string                `json:"passphrase_mode"`
	Changed        bool                  `json:"changed"`
	DryRun         bool                  `json:"dry_run"`
	Backup         *string               `json:"backup"`
	Diff           string                `json:"diff"`
	VerifyWarnings []hosts.VerifyWarning `json:"-"`
}

// Generate validates inputs, plans the lossless ssh_config IdentityFile binding, invokes
// system ssh-keygen (unless DryRun), enforces private key permissions, and commits ssh_config.
func Generate(ctx context.Context, tree *sc.ConfigTree, req GenRequest) (*GenResult, error) {
	if err := validateTree(tree); err != nil {
		return nil, err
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

	homeFn := req.UserHomeDir
	if homeFn == nil {
		homeFn = os.UserHomeDir
	}
	home, err := homeFn()
	if err != nil {
		return nil, &Error{Code: "read_failed", Detail: err.Error(), Err: err}
	}

	var configVal, diskOut string
	if strings.TrimSpace(req.Out) == "" {
		configVal = "~/.ssh/id_" + req.Alias
		diskOut = filepath.Join(home, ".ssh", "id_"+req.Alias)
	} else {
		rawOut := strings.TrimSpace(req.Out)
		if strings.IndexFunc(rawOut, unicode.IsControl) >= 0 {
			return nil, &Error{Code: "invalid_value", Detail: "--out"}
		}
		diskOut = filepath.Clean(expandUserPath(rawOut, home))
		if !filepath.IsAbs(diskOut) {
			abs, err := filepath.Abs(diskOut)
			if err != nil {
				return nil, &Error{Code: "read_failed", Detail: err.Error(), Err: err}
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
	plan, _, err := cat.PlanKeyBinding(req.Alias, configVal, req.Split, req.AllAliases, req.Force)
	if err != nil {
		return nil, mapHostErr(err, "read_failed")
	}
	if err := plan.Capture(); err != nil {
		return nil, mapHostErr(err, "read_failed")
	}

	pubPath := diskOut + ".pub"
	for _, p := range []string{diskOut, pubPath} {
		if _, statErr := os.Lstat(p); statErr == nil {
			return nil, &Error{Code: "file_exists", Detail: p}
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return nil, &Error{Code: "read_failed", Detail: statErr.Error(), Err: statErr}
		}
	}

	passMode := "interactive"
	if req.NoPassphrase {
		passMode = "empty"
	} else {
		if req.JSONMode {
			return nil, &Error{Code: "tty_required", Detail: "not_tty"}
		}
		prober := req.Prober
		if !prober.IsTerminal(req.Stdin) {
			if prober.IsCygwinTerminal(req.Stdin) {
				return nil, &Error{Code: "tty_required", Detail: "mintty"}
			}
			return nil, &Error{Code: "tty_required", Detail: "not_tty"}
		}
	}

	if req.DryRun {
		return &GenResult{
			Alias:          req.Alias,
			File:           plan.File,
			KeyPath:        diskOut,
			PublicKeyPath:  pubPath,
			KeyType:        keyType,
			Fingerprint:    nil,
			PassphraseMode: passMode,
			Changed:        false,
			DryRun:         true,
			Backup:         nil,
			Diff:           plan.Diff(),
		}, nil
	}

	pubInfo, err := generateKeyPair(ctx, diskOut, keyType, req.NoPassphrase, req.Stdin, req.Stderr, nil, req.RunKeygen)
	if err != nil {
		return nil, err
	}

	plan.Verify = req.Verify
	backup, commitErr := plan.Commit()
	if commitErr != nil {
		var rejected *hosts.ConfigRejectedError
		if errors.As(commitErr, &rejected) {
			rejected.KeyPath = diskOut
			return nil, rejected
		}
		var rbFailed *hosts.RollbackFailedError
		if errors.As(commitErr, &rbFailed) {
			return nil, rbFailed
		}
		mapped := mapHostErr(commitErr, "write_failed")
		if mapped.Code == "concurrent_modification" {
			// Preserve the newly generated key pair on disk and return its path to the user.
			mapped.KeyPath = diskOut
		}
		return nil, mapped
	}

	fp := pubInfo.FingerprintSHA256
	var backupPtr *string
	changed := backup != ""
	if backup != "" {
		backupPtr = &backup
	}
	return &GenResult{
		Alias:          req.Alias,
		File:           plan.File,
		KeyPath:        diskOut,
		PublicKeyPath:  pubPath,
		KeyType:        keyType,
		Fingerprint:    &fp,
		PassphraseMode: passMode,
		Changed:        changed,
		DryRun:         false,
		Backup:         backupPtr,
		Diff:           "",
		VerifyWarnings: plan.VerifyWarnings,
	}, nil
}

// generateKeyPair invokes system ssh-keygen (or an injected runner), enforces private directory
// and private key permissions (Unix 0700/0600, Windows current-user ACL), and parses the resulting .pub file.
func generateKeyPair(
	ctx context.Context,
	diskOut, keyType string,
	noPassphrase bool,
	stdin io.Reader,
	stderr io.Writer,
	lookPath func(string) (string, error),
	runner func(ctx context.Context, args []string, interactive bool, stdin io.Reader, stderr io.Writer) ([]byte, error),
) (*PublicKeyInfo, error) {
	if runner == nil {
		lp := lookPath
		if lp == nil {
			lp = exec.LookPath
		}
		if _, err := lp("ssh-keygen"); err != nil {
			if errors.Is(err, exec.ErrNotFound) {
				return nil, &Error{Code: "ssh_keygen_not_found", Detail: "ssh-keygen", Err: err}
			}
			return nil, &Error{Code: "read_failed", Detail: err.Error(), Err: err}
		}
		runner = defaultRunKeygen
	}

	parentDir := filepath.Dir(diskOut)
	if _, statErr := os.Stat(parentDir); errors.Is(statErr, os.ErrNotExist) {
		if err := safewrite.EnsurePrivateDir(parentDir); err != nil {
			return nil, mapHostErr(err, "write_failed")
		}
	}

	args := []string{"-t", keyType}
	if keyType == "rsa" {
		args = append(args, "-b", "4096")
	}
	args = append(args, "-f", diskOut)
	if noPassphrase {
		args = append(args, "-N", "")
	}

	stderrBytes, runErr := runner(ctx, args, !noPassphrase, stdin, stderr)
	if runErr != nil {
		var ke *Error
		if errors.As(runErr, &ke) {
			return nil, ke
		}
		if errors.Is(runErr, exec.ErrNotFound) {
			return nil, &Error{Code: "ssh_keygen_not_found", Detail: "ssh-keygen", Err: runErr}
		}
		detail := strings.TrimSpace(string(stderrBytes))
		if detail == "" {
			detail = runErr.Error()
		}
		return nil, &Error{Code: "keygen_failed", Detail: detail, Err: runErr}
	}

	if err := safewrite.PrivateFile(diskOut); err != nil {
		return nil, mapHostErr(err, "write_failed")
	}

	pubPath := diskOut + ".pub"
	pubInfo, err := ParsePublicKeyFile(pubPath)
	if err != nil {
		return nil, err
	}
	return pubInfo, nil
}

func defaultRunKeygen(ctx context.Context, args []string, interactive bool, stdin io.Reader, stderr io.Writer) ([]byte, error) {
	bin, err := exec.LookPath("ssh-keygen")
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	if interactive {
		if stdin != nil {
			cmd.Stdin = stdin
		} else {
			cmd.Stdin = os.Stdin
		}
		if stderr != nil {
			cmd.Stderr = stderr
		} else {
			cmd.Stderr = os.Stderr
		}
	} else {
		cmd.Stderr = &errBuf
	}
	err = cmd.Run()
	return errBuf.Bytes(), err
}
