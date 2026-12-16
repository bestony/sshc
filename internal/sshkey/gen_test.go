package sshkey

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/bestony/sshc/internal/hosts"
	"github.com/bestony/sshc/internal/safewrite"
	sc "github.com/bestony/sshc/internal/sshconfig"
	"github.com/bestony/sshc/internal/terminal"
)

func synthEd25519PubLine(seed byte, comment string) string {
	keyType := []byte("ssh-ed25519")
	pub := make([]byte, 32)
	for i := range pub {
		pub[i] = seed + byte(i)
	}
	buf := make([]byte, 0, 4+len(keyType)+4+len(pub))
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(keyType)))
	buf = append(buf, keyType...)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(pub)))
	buf = append(buf, pub...)
	line := "ssh-ed25519 " + base64.StdEncoding.EncodeToString(buf)
	if comment != "" {
		line += " " + comment
	}
	return line + "\n"
}

type fakeFDReader struct {
	*strings.Reader
	fd uintptr
}

func (f *fakeFDReader) Fd() uintptr { return f.fd }

func fakeKeygenWriter(seed byte, onArgs func([]string, bool)) func(context.Context, []string, bool, io.Reader, io.Writer) ([]byte, error) {
	return func(_ context.Context, args []string, interactive bool, _ io.Reader, _ io.Writer) ([]byte, error) {
		if onArgs != nil {
			onArgs(args, interactive)
		}
		var outPath string
		for i := 0; i < len(args)-1; i++ {
			if args[i] == "-f" {
				outPath = args[i+1]
				break
			}
		}
		// Intentionally write with loose permissions (0644) so Generate must tighten to 0600.
		if err := os.WriteFile(outPath, []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nsynthetic\n-----END OPENSSH PRIVATE KEY-----\n"), 0644); err != nil {
			return nil, err
		}
		if err := os.WriteFile(outPath+".pub", []byte(synthEd25519PubLine(seed, "test@local")), 0644); err != nil {
			return nil, err
		}
		return nil, nil
	}
}

func setupGenEnv(t *testing.T, configBody string) (home, cfgPath, stateDir string) {
	t.Helper()
	home = t.TempDir()
	stateDir = filepath.Join(home, "state")
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_STATE_HOME", stateDir)

	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatal(err)
	}
	cfgPath = filepath.Join(sshDir, "config")
	if err := os.WriteFile(cfgPath, []byte(configBody), 0600); err != nil {
		t.Fatal(err)
	}
	return home, cfgPath, stateDir
}

func TestGenerateNoPassphraseInteractiveSpacesAndLossless(t *testing.T) {
	raw := "\xef\xbb\xbf# top\r\nHost db-main\r\n    HostName db.internal\r\n    Port 2222 # keep\r\n"
	home, cfgPath, stateDir := setupGenEnv(t, raw)

	tree, err := sc.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}

	// 1. Dry-run must NOT call ssh-keygen or touch disk/backups.
	called := false
	dryRes, err := Generate(context.Background(), tree, GenRequest{
		Alias:        "db-main",
		Type:         "ed25519",
		NoPassphrase: true,
		DryRun:       true,
		JSONMode:     true,
		UserHomeDir:  func() (string, error) { return home, nil },
		RunKeygen: func(context.Context, []string, bool, io.Reader, io.Writer) ([]byte, error) {
			called = true
			return nil, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if called || !dryRes.DryRun || dryRes.Changed || dryRes.Backup != nil || !strings.Contains(dryRes.Diff, "+    IdentityFile ~/.ssh/id_db-main") {
		t.Fatalf("unexpected dry-run result: called=%v res=%+v", called, dryRes)
	}
	if got, _ := os.ReadFile(cfgPath); string(got) != raw {
		t.Fatal("dry-run modified ssh_config")
	}
	if _, err := os.Stat(stateDir); !os.IsNotExist(err) {
		t.Fatalf("dry-run created backup dir: %v", err)
	}

	// 2. Non-interactive --no-passphrase RSA with spaces in --out path.
	var gotArgs []string
	var gotInteractive bool
	spaceOut := filepath.Join(home, "my keys", "id_db_rsa")
	res, err := Generate(context.Background(), tree, GenRequest{
		Alias:        "db-main",
		Type:         "rsa",
		Out:          spaceOut,
		NoPassphrase: true,
		JSONMode:     true,
		UserHomeDir:  func() (string, error) { return home, nil },
		Verify:       hosts.VerifyOptions{Disabled: true},
		RunKeygen: fakeKeygenWriter(5, func(args []string, interactive bool) {
			gotArgs = slices.Clone(args)
			gotInteractive = interactive
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	if gotInteractive || !slices.Equal(gotArgs, []string{"-t", "rsa", "-b", "4096", "-f", spaceOut, "-N", ""}) {
		t.Fatalf("unexpected ssh-keygen invocation: interactive=%v args=%v", gotInteractive, gotArgs)
	}
	if !res.Changed || res.PassphraseMode != "empty" || res.Fingerprint == nil || !strings.HasPrefix(*res.Fingerprint, "SHA256:") || res.Backup == nil {
		t.Fatalf("unexpected GenResult: %+v", res)
	}
	wantBackupRoot, err := safewrite.Canonical(filepath.Join(stateDir, "sshc", "backups"))
	if err != nil {
		t.Fatal(err)
	}
	if !safewrite.Under(wantBackupRoot, *res.Backup) {
		t.Fatalf("backup %q outside %q", *res.Backup, wantBackupRoot)
	}
	if runtime.GOOS != "windows" {
		st, err := os.Stat(spaceOut)
		if err != nil || st.Mode().Perm() != 0600 {
			t.Fatalf("private key mode=%v err=%v, want 0600", st, err)
		}
	}
	gotCfg, _ := os.ReadFile(cfgPath)
	wantCfg := raw + `    IdentityFile "` + spaceOut + "\"\r\n"
	if string(gotCfg) != wantCfg {
		t.Fatalf("lossless config mismatch:\ngot:  %q\nwant: %q", string(gotCfg), wantCfg)
	}

	// 3. Interactive mode on real TTY (no -N flag passed to ssh-keygen) with --force replacing IdentityFile.
	tree2, err := sc.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	ttyIn := &fakeFDReader{Reader: strings.NewReader(""), fd: 500}
	ttyProber := terminal.NewProber(func(fd int) bool { return fd == 500 }, func(uintptr) bool { return false }, nil, nil)
	resInt, err := Generate(context.Background(), tree2, GenRequest{
		Alias:       "db-main",
		Type:        "ed25519",
		Force:       true,
		Stdin:       ttyIn,
		Prober:      ttyProber,
		UserHomeDir: func() (string, error) { return home, nil },
		Verify:      hosts.VerifyOptions{Disabled: true},
		RunKeygen: fakeKeygenWriter(6, func(args []string, interactive bool) {
			gotArgs = slices.Clone(args)
			gotInteractive = interactive
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	if !gotInteractive || slices.Contains(gotArgs, "-N") || resInt.PassphraseMode != "interactive" {
		t.Fatalf("expected interactive mode without -N: interactive=%v args=%v res=%+v", gotInteractive, gotArgs, resInt)
	}
}

func TestGenerateSafeguardsAndConcurrentModification(t *testing.T) {
	raw := "Host db-main\n    HostName db.internal\n    IdentityFile ~/.ssh/id_existing\n\nHost web-1 web-2\n    HostName 10.0.0.1\n\nHost app-1 app-*\n    User deploy\n"
	home, cfgPath, _ := setupGenEnv(t, raw)

	tree, err := sc.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}

	neverRun := func(context.Context, []string, bool, io.Reader, io.Writer) ([]byte, error) {
		t.Fatal("ssh-keygen must NOT be invoked when pre-flight checks fail")
		return nil, nil
	}
	nonTTY := terminal.NewProber(func(int) bool { return false }, func(uintptr) bool { return false }, nil, nil)
	mintty := terminal.NewProber(func(int) bool { return false }, func(fd uintptr) bool { return fd == 777 }, nil, nil)

	// 1. Existing IdentityFile without --force -> identity_conflict.
	_, err = Generate(context.Background(), tree, GenRequest{
		Alias: "db-main", NoPassphrase: true, RunKeygen: neverRun, UserHomeDir: func() (string, error) { return home, nil },
	})
	var ke *Error
	if !errors.As(err, &ke) || ke.Code != "identity_conflict" {
		t.Fatalf("expected identity_conflict, got %v", err)
	}

	// 2. Multi-alias block without flags -> multi_alias_block; wildcard --split -> invalid_usage.
	_, err = Generate(context.Background(), tree, GenRequest{
		Alias: "web-1", NoPassphrase: true, RunKeygen: neverRun, UserHomeDir: func() (string, error) { return home, nil },
	})
	if !errors.As(err, &ke) || ke.Code != "multi_alias_block" {
		t.Fatalf("expected multi_alias_block, got %v", err)
	}
	_, err = Generate(context.Background(), tree, GenRequest{
		Alias: "app-1", Split: true, NoPassphrase: true, RunKeygen: neverRun, UserHomeDir: func() (string, error) { return home, nil },
	})
	if !errors.As(err, &ke) || ke.Code != "invalid_usage" {
		t.Fatalf("expected invalid_usage for wildcard --split, got %v", err)
	}

	// 3. Existing target key file -> file_exists (even with --force).
	existingKey := filepath.Join(home, ".ssh", "id_db-main")
	if err := os.WriteFile(existingKey, []byte("existing"), 0600); err != nil {
		t.Fatal(err)
	}
	_, err = Generate(context.Background(), tree, GenRequest{
		Alias: "db-main", Force: true, NoPassphrase: true, RunKeygen: neverRun, UserHomeDir: func() (string, error) { return home, nil },
	})
	if !errors.As(err, &ke) || ke.Code != "file_exists" {
		t.Fatalf("expected file_exists, got %v", err)
	}

	// 4. Non-TTY, --json, and Windows mintty without --no-passphrase -> tty_required.
	_, err = Generate(context.Background(), tree, GenRequest{
		Alias: "web-1", Split: true, JSONMode: true, Prober: nonTTY, RunKeygen: neverRun, UserHomeDir: func() (string, error) { return home, nil },
	})
	if !errors.As(err, &ke) || ke.Code != "tty_required" {
		t.Fatalf("expected tty_required for JSON without --no-passphrase, got %v", err)
	}
	_, err = Generate(context.Background(), tree, GenRequest{
		Alias: "web-1", Split: true, Stdin: &fakeFDReader{Reader: strings.NewReader(""), fd: 777}, Prober: mintty, RunKeygen: neverRun, UserHomeDir: func() (string, error) { return home, nil },
	})
	if !errors.As(err, &ke) || ke.Code != "tty_required" || ke.Detail != "mintty" {
		t.Fatalf("expected tty_required(mintty), got %v", err)
	}

	// 5. Invalid --type -> invalid_value.
	_, err = Generate(context.Background(), tree, GenRequest{
		Alias: "web-1", Split: true, Type: "dsa", NoPassphrase: true, RunKeygen: neverRun, UserHomeDir: func() (string, error) { return home, nil },
	})
	if !errors.As(err, &ke) || ke.Code != "invalid_value" {
		t.Fatalf("expected invalid_value for --type dsa, got %v", err)
	}

	// 6. Concurrent ssh_config modification during ssh-keygen -> concurrent_modification AND key pair preserved on disk!
	concOut := filepath.Join(home, ".ssh", "id_conc")
	_, err = Generate(context.Background(), tree, GenRequest{
		Alias: "web-1", Split: true, Out: concOut, NoPassphrase: true, UserHomeDir: func() (string, error) { return home, nil },
		RunKeygen: func(ctx context.Context, args []string, interactive bool, stdin io.Reader, stderr io.Writer) ([]byte, error) {
			if _, e := fakeKeygenWriter(9, nil)(ctx, args, interactive, stdin, stderr); e != nil {
				return nil, e
			}
			// Simulate external edit while ssh-keygen was running.
			if e := os.WriteFile(cfgPath, []byte(raw+"# external\n"), 0600); e != nil {
				return nil, e
			}
			return nil, nil
		},
	})
	if !errors.As(err, &ke) || ke.Code != "concurrent_modification" || ke.KeyPath != concOut {
		t.Fatalf("expected concurrent_modification with KeyPath=%q, got %+v", concOut, err)
	}
	if _, statErr := os.Stat(concOut); statErr != nil {
		t.Fatalf("generated private key should be preserved on concurrent_modification: %v", statErr)
	}

	// 7. Post-write ssh -G rejection -> ConfigRejectedError with KeyPath set, key pair preserved, config rolled back!
	rawV := "Host web-1\n    HostName 10.0.0.1\n"
	vHome, vCfg, _ := setupGenEnv(t, rawV)
	vTree, err := sc.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	vOut := filepath.Join(vHome, ".ssh", "id_v_reject")
	_, err = Generate(context.Background(), vTree, GenRequest{
		Alias:        "web-1",
		Out:          vOut,
		NoPassphrase: true,
		UserHomeDir:  func() (string, error) { return vHome, nil },
		RunKeygen:    fakeKeygenWriter(10, nil),
		Verify: hosts.VerifyOptions{
			RunSSH: func(context.Context, string, []string) ([]byte, error) {
				return []byte(vCfg + " line 3: simulated reject\n"), errors.New("exit status 255")
			},
		},
	})
	var rejected *hosts.ConfigRejectedError
	if !errors.As(err, &rejected) || rejected.KeyPath != vOut || rejected.Line != 3 {
		t.Fatalf("expected ConfigRejectedError with KeyPath=%q line=3, got %v", vOut, err)
	}
	if _, statErr := os.Stat(vOut); statErr != nil {
		t.Fatalf("generated private key should be retained on config_rejected: %v", statErr)
	}
	if got, _ := os.ReadFile(vCfg); string(got) != rawV {
		t.Fatalf("config not rolled back after key gen config_rejected: got=%q want=%q", string(got), rawV)
	}
}
