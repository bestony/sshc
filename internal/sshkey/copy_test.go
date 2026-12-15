package sshkey

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	sc "github.com/bestony/sshc/internal/sshconfig"
	"github.com/bestony/sshc/internal/terminal"
)

func TestCopyIdempotentInstallDryRunBatchModeAndErrors(t *testing.T) {
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatal(err)
	}

	privPath := filepath.Join(sshDir, "id_db-main")
	pubPath := privPath + ".pub"
	pubLine := synthEd25519PubLine(77, "admin@work")
	if err := os.WriteFile(privPath, []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nsynth\n-----END OPENSSH PRIVATE KEY-----\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pubPath, []byte(pubLine), 0644); err != nil {
		t.Fatal(err)
	}

	cfgPath := filepath.Join(sshDir, "config")
	cfg := "Host db-main\n    HostName db.internal\n    User admin\n    Port 2222\n    IdentityFile ~/.ssh/id_db-main\n" +
		"Host no-key\n    HostName nokey.internal\n"
	if err := os.WriteFile(cfgPath, []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}

	tree, err := sc.LoadFile(cfgPath, sc.WithHomeDir(home))
	if err != nil {
		t.Fatal(err)
	}
	evalCtx := sc.EvalContext{HomeDir: home, LocalUser: "dev"}
	nonTTY := terminal.NewProber(func(int) bool { return false }, func(uintptr) bool { return false }, nil, nil)
	tty := terminal.NewProber(func(fd int) bool { return fd == 600 }, func(uintptr) bool { return false }, nil, nil)

	// 1. Dry-run never invokes ssh and returns test_login=skipped.
	dryRes, err := Copy(context.Background(), tree, evalCtx, CopyRequest{
		Alias:       "db-main",
		ConfigPath:  cfgPath,
		DryRun:      true,
		UserHomeDir: func() (string, error) { return home, nil },
		RunSSH: func(context.Context, []string, io.Reader, io.Writer) ([]byte, []byte, error) {
			t.Fatal("ssh must not be called in dry-run")
			return nil, nil, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !dryRes.DryRun || dryRes.TestLogin != "skipped" || dryRes.Host != "db.internal" || dryRes.User != "admin" || dryRes.Port != 2222 || !strings.HasPrefix(dryRes.Fingerprint, "SHA256:") {
		t.Fatalf("unexpected dry-run CopyResult: %+v", dryRes)
	}

	// 2. Non-interactive/JSON mode enables BatchMode=yes, sends pubkey on stdin, and verifies test login.
	var calls [][]string
	var sentStdin string
	res, err := Copy(context.Background(), tree, evalCtx, CopyRequest{
		Alias:       "db-main",
		ConfigPath:  cfgPath,
		Timeout:     10 * time.Second,
		JSONMode:    true,
		Prober:      nonTTY,
		UserHomeDir: func() (string, error) { return home, nil },
		RunSSH: func(_ context.Context, args []string, stdin io.Reader, _ io.Writer) ([]byte, []byte, error) {
			calls = append(calls, slices.Clone(args))
			if len(calls) == 1 {
				b, _ := io.ReadAll(stdin)
				sentStdin = string(b)
				return []byte("SSHC_KEY_ADDED\n"), nil, nil
			}
			return nil, nil, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(calls) != 2 || !res.Installed || res.AlreadyPresent || res.TestLogin != "ok" {
		t.Fatalf("unexpected install result: calls=%d res=%+v", len(calls), res)
	}
	if strings.TrimSpace(sentStdin) != strings.TrimSpace(pubLine) {
		t.Fatalf("stdin key mismatch: got=%q want=%q", sentStdin, pubLine)
	}
	if !slices.Contains(calls[0], "BatchMode=yes") || !slices.Contains(calls[0], "ConnectTimeout=10") || !slices.Contains(calls[0], cfgPath) {
		t.Fatalf("install args missing BatchMode/ConnectTimeout/-F: %v", calls[0])
	}
	if !slices.Contains(calls[1], "IdentitiesOnly=yes") || !slices.Contains(calls[1], "PasswordAuthentication=no") || !slices.Contains(calls[1], privPath) {
		t.Fatalf("test login args invalid: %v", calls[1])
	}

	// 3. Repeated copy reports already_present=true, installed=false; interactive TTY omits BatchMode on step 1.
	calls = nil
	res2, err := Copy(context.Background(), tree, evalCtx, CopyRequest{
		Alias:       "db-main",
		Stdin:       &fakeFDReader{Reader: strings.NewReader(""), fd: 600},
		Prober:      tty,
		UserHomeDir: func() (string, error) { return home, nil },
		RunSSH: func(_ context.Context, args []string, _ io.Reader, _ io.Writer) ([]byte, []byte, error) {
			calls = append(calls, slices.Clone(args))
			if len(calls) == 1 {
				return []byte("SSHC_KEY_PRESENT\n"), nil, nil
			}
			return nil, nil, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res2.Installed || !res2.AlreadyPresent || res2.TestLogin != "ok" {
		t.Fatalf("expected already_present=true, got %+v", res2)
	}
	if slices.Contains(calls[0], "BatchMode=yes") {
		t.Fatalf("interactive step 1 must NOT force BatchMode=yes: %v", calls[0])
	}
	if !slices.Contains(calls[1], "BatchMode=yes") {
		t.Fatalf("test login step 2 MUST force BatchMode=yes: %v", calls[1])
	}

	// 4. Test login failure after successful install -> test_login_failed with Installed=true.
	callNum := 0
	failRes, err := Copy(context.Background(), tree, evalCtx, CopyRequest{
		Alias:       "db-main",
		JSONMode:    true,
		Prober:      nonTTY,
		UserHomeDir: func() (string, error) { return home, nil },
		RunSSH: func(_ context.Context, _ []string, _ io.Reader, _ io.Writer) ([]byte, []byte, error) {
			callNum++
			if callNum == 1 {
				return []byte("SSHC_KEY_ADDED\n"), nil, nil
			}
			return nil, []byte("Permission denied (publickey)."), errors.New("exit status 255")
		},
	})
	var ke *Error
	if !errors.As(err, &ke) || ke.Code != "test_login_failed" || failRes == nil || !failRes.Installed || failRes.TestLogin != "failed" {
		t.Fatalf("expected test_login_failed with Installed=true, got res=%+v err=%v", failRes, err)
	}

	// 5. Missing public key -> key_not_found; passing private key to --key -> invalid_value.
	_, err = Copy(context.Background(), tree, evalCtx, CopyRequest{
		Alias: "no-key", DryRun: true, UserHomeDir: func() (string, error) { return home, nil },
	})
	if !errors.As(err, &ke) || ke.Code != "key_not_found" {
		t.Fatalf("expected key_not_found, got %v", err)
	}
	_, err = Copy(context.Background(), tree, evalCtx, CopyRequest{
		Alias: "db-main", KeyPath: privPath, DryRun: true, UserHomeDir: func() (string, error) { return home, nil },
	})
	if !errors.As(err, &ke) || ke.Code != "invalid_value" {
		t.Fatalf("expected invalid_value when passing private key, got %v", err)
	}
}
