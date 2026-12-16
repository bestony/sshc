package secrets

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// PassRunner abstracts external `pass` CLI invocations for deterministic testing.
type PassRunner interface {
	LookPath(file string) (string, error)
	Run(ctx context.Context, bin string, args []string, stdin []byte, env []string) (stdout, stderr []byte, err error)
}

type execPassRunner struct{}

func (execPassRunner) LookPath(file string) (string, error) {
	return exec.LookPath(file)
}

func (execPassRunner) Run(ctx context.Context, bin string, args []string, stdin []byte, env []string) ([]byte, []byte, error) {
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.WaitDelay = 2 * time.Second
	if len(env) > 0 {
		cmd.Env = env
	}
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err := cmd.Run()
	return outBuf.Bytes(), errBuf.Bytes(), err
}

type passStore struct {
	goos        string
	getenv      func(string) string
	userHomeDir func() (string, error)
	runner      PassRunner
}

func newPassStore(goos string, getenv func(string) string, userHomeDir func() (string, error), runner PassRunner) *passStore {
	if runner == nil {
		runner = execPassRunner{}
	}
	return &passStore{
		goos:        goos,
		getenv:      getenv,
		userHomeDir: userHomeDir,
		runner:      runner,
	}
}

func (p *passStore) Kind() BackendKind { return BackendPass }

func (p *passStore) Location() string { return "pass" }

func (p *passStore) storeDir() (string, error) {
	if dir := p.getenv("PASSWORD_STORE_DIR"); dir != "" {
		return filepath.Abs(dir)
	}
	home, err := p.userHomeDir()
	if err != nil || home == "" {
		if err != nil {
			return "", err
		}
		return "", errors.New("empty home directory")
	}
	return filepath.Abs(filepath.Join(home, ".password-store"))
}

func (p *passStore) commandEnv(storeDir string) []string {
	env := os.Environ()
	out := make([]string, 0, len(env)+1)
	replaced := false
	for _, kv := range env {
		if strings.HasPrefix(kv, "PASSWORD_STORE_DIR=") {
			out = append(out, "PASSWORD_STORE_DIR="+storeDir)
			replaced = true
		} else {
			out = append(out, kv)
		}
	}
	if !replaced {
		out = append(out, "PASSWORD_STORE_DIR="+storeDir)
	}
	return out
}

func (p *passStore) CheckAvailable() error {
	if p.goos == "windows" {
		return &Error{
			Code:   "secret_store_unavailable",
			Detail: "pass backend is not supported on Windows because NTFS filenames cannot contain ':' in user@hostname:port; use keyring or file",
		}
	}
	if _, err := p.runner.LookPath("pass"); err != nil {
		return &Error{Code: "secret_store_unavailable", Detail: "pass executable not found in PATH", Err: err}
	}
	dir, err := p.storeDir()
	if err != nil {
		return &Error{Code: "secret_store_unavailable", Detail: err.Error(), Err: err}
	}
	gpgID := filepath.Join(dir, ".gpg-id")
	info, err := os.Stat(gpgID)
	if err != nil || info.IsDir() {
		return &Error{Code: "secret_store_unavailable", Detail: fmt.Sprintf("pass store not initialized (%s missing)", gpgID), Err: err}
	}
	return nil
}

func (p *passStore) entryName(account string) string {
	return ServiceName + "/" + account
}

func (p *passStore) Set(account string, secret []byte) error {
	if err := ValidateAccount(account); err != nil {
		return err
	}
	if len(secret) == 0 {
		return &Error{Code: "invalid_value", Detail: "password cannot be empty"}
	}
	bin, err := p.runner.LookPath("pass")
	if err != nil {
		return &Error{Code: "secret_store_unavailable", Detail: "pass executable not found in PATH", Err: err}
	}
	dir, err := p.storeDir()
	if err != nil {
		return &Error{Code: "secret_store_unavailable", Detail: err.Error(), Err: err}
	}

	input := make([]byte, len(secret)+1)
	copy(input, secret)
	input[len(secret)] = '\n'
	defer clear(input)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, stderr, err := p.runner.Run(ctx, bin, []string{"insert", "-m", "-f", p.entryName(account)}, input, p.commandEnv(dir))
	if err != nil {
		detail := strings.TrimSpace(string(stderr))
		if detail == "" {
			detail = err.Error()
		}
		return &Error{Code: "write_failed", Detail: detail, Err: err}
	}
	return nil
}

func (p *passStore) Get(account string) ([]byte, error) {
	if err := ValidateAccount(account); err != nil {
		return nil, err
	}
	bin, err := p.runner.LookPath("pass")
	if err != nil {
		return nil, &Error{Code: "secret_store_unavailable", Detail: "pass executable not found in PATH", Err: err}
	}
	dir, err := p.storeDir()
	if err != nil {
		return nil, &Error{Code: "secret_store_unavailable", Detail: err.Error(), Err: err}
	}
	gpgFile := filepath.Join(dir, ServiceName, account+".gpg")
	if _, statErr := os.Stat(gpgFile); errors.Is(statErr, os.ErrNotExist) {
		return nil, ErrNotFound
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	stdout, stderr, err := p.runner.Run(ctx, bin, []string{"show", p.entryName(account)}, nil, p.commandEnv(dir))
	if err != nil {
		detail := strings.TrimSpace(string(stderr))
		if strings.Contains(strings.ToLower(detail), "is not in the password store") {
			return nil, ErrNotFound
		}
		if detail == "" {
			detail = err.Error()
		}
		return nil, &Error{Code: "read_failed", Detail: detail, Err: err}
	}
	line := stdout
	if idx := bytes.IndexByte(line, '\n'); idx >= 0 {
		line = line[:idx]
	}
	line = bytes.TrimSuffix(line, []byte("\r"))
	out := append([]byte(nil), line...)
	clear(stdout)
	return out, nil
}

func (p *passStore) Delete(account string) (bool, error) {
	if err := ValidateAccount(account); err != nil {
		return false, err
	}
	bin, err := p.runner.LookPath("pass")
	if err != nil {
		return false, &Error{Code: "secret_store_unavailable", Detail: "pass executable not found in PATH", Err: err}
	}
	dir, err := p.storeDir()
	if err != nil {
		return false, &Error{Code: "secret_store_unavailable", Detail: err.Error(), Err: err}
	}
	gpgFile := filepath.Join(dir, ServiceName, account+".gpg")
	if _, statErr := os.Stat(gpgFile); errors.Is(statErr, os.ErrNotExist) {
		return false, nil
	} else if statErr != nil {
		return false, &Error{Code: "read_failed", Detail: statErr.Error(), Err: statErr}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, stderr, err := p.runner.Run(ctx, bin, []string{"rm", "-f", p.entryName(account)}, nil, p.commandEnv(dir))
	if err != nil {
		detail := strings.TrimSpace(string(stderr))
		if detail == "" {
			detail = err.Error()
		}
		return false, &Error{Code: "write_failed", Detail: detail, Err: err}
	}
	return true, nil
}

func (p *passStore) List() ([]EntryMeta, error) {
	if err := p.CheckAvailable(); err != nil {
		return nil, err
	}
	dir, err := p.storeDir()
	if err != nil {
		return nil, &Error{Code: "secret_store_unavailable", Detail: err.Error(), Err: err}
	}
	nsDir := filepath.Join(dir, ServiceName)
	entries, err := os.ReadDir(nsDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []EntryMeta{}, nil
		}
		return nil, &Error{Code: "read_failed", Detail: err.Error(), Err: err}
	}

	var accounts []string
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if !strings.HasSuffix(name, ".gpg") {
			continue
		}
		acct := strings.TrimSuffix(name, ".gpg")
		if ValidateAccount(acct) != nil {
			continue
		}
		accounts = append(accounts, acct)
	}
	sort.Strings(accounts)

	out := make([]EntryMeta, 0, len(accounts))
	for _, acct := range accounts {
		out = append(out, EntryMeta{
			Account:  acct,
			Store:    BackendPass,
			Location: fmt.Sprintf("pass (%s/%s)", ServiceName, acct),
		})
	}
	return out, nil
}
