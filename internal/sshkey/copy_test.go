package sshkey

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bestony/sshc/internal/hosts"
	"github.com/bestony/sshc/internal/settings"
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

func TestCopyDefaultKeyOrderAndExplicitMissingIdentityFile(t *testing.T) {
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatal(err)
	}

	cfgPath := filepath.Join(sshDir, "config")
	cfgBytes := []byte("Host plain\n    HostName 10.0.0.10\n    User ops\n" +
		"Host explicit-missing\n    HostName 10.0.0.11\n    IdentityFile ~/.ssh/id_nonexistent\n" +
		"Host explicit-none\n    HostName 10.0.0.12\n    IdentityFile none\n")
	if err := os.WriteFile(cfgPath, cfgBytes, 0600); err != nil {
		t.Fatal(err)
	}

	edPub := filepath.Join(sshDir, "id_ed25519.pub")
	ecPub := filepath.Join(sshDir, "id_ecdsa.pub")
	rsaPub := filepath.Join(sshDir, "id_rsa.pub")
	writePair := func(pub string, seed byte) {
		t.Helper()
		priv := strings.TrimSuffix(pub, ".pub")
		if err := os.WriteFile(priv, []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nsynth\n-----END OPENSSH PRIVATE KEY-----\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(pub, []byte(synthEd25519PubLine(seed, filepath.Base(pub))), 0644); err != nil {
			t.Fatal(err)
		}
	}
	writePair(edPub, 11)
	writePair(ecPub, 12)
	writePair(rsaPub, 13)

	tree, err := sc.LoadFile(cfgPath, sc.WithHomeDir(home))
	if err != nil {
		t.Fatal(err)
	}
	evalCtx := sc.EvalContext{HomeDir: home, LocalUser: "dev"}
	nonTTY := terminal.NewProber(func(int) bool { return false }, func(uintptr) bool { return false }, nil, nil)
	okSSH := func(_ context.Context, args []string, _ io.Reader, _ io.Writer) ([]byte, []byte, error) {
		if slices.Contains(args, "true") {
			return nil, nil, nil
		}
		return []byte("SSHC_KEY_ADDED\n"), nil, nil
	}

	// 1. All three defaults exist -> selects id_ed25519.pub and does not modify ssh_config.
	res, err := Copy(context.Background(), tree, evalCtx, CopyRequest{
		Target: "plain", JSONMode: true, Prober: nonTTY,
		UserHomeDir: func() (string, error) { return home, nil }, RunSSH: okSSH,
	})
	if err != nil {
		t.Fatalf("default ed25519 copy failed: %v", err)
	}
	if res.PublicKeyPath != edPub || res.KeySource != KeySourceDefault || res.Bound || res.BindChanged || res.Backup != nil {
		t.Fatalf("unexpected ed25519 default result: %+v", res)
	}
	if got, _ := os.ReadFile(cfgPath); !bytes.Equal(got, cfgBytes) {
		t.Fatalf("default key copy without --bind must not modify ssh_config")
	}

	// 2. Explicit missing IdentityFile or IdentityFile none MUST NOT fall back to id_ed25519.pub.
	for _, alias := range []string{"explicit-missing", "explicit-none"} {
		_, err := Copy(context.Background(), tree, evalCtx, CopyRequest{
			Target: alias, DryRun: true, UserHomeDir: func() (string, error) { return home, nil },
		})
		var ke *Error
		if !errors.As(err, &ke) || ke.Code != "key_not_found" {
			t.Fatalf("%s expected key_not_found without fallback, got %v", alias, err)
		}
	}

	// 3. Remove id_ed25519.pub -> selects id_ecdsa.pub.
	_ = os.Remove(edPub)
	res2, err := Copy(context.Background(), tree, evalCtx, CopyRequest{
		Target: "plain", DryRun: true, UserHomeDir: func() (string, error) { return home, nil },
	})
	if err != nil || res2.PublicKeyPath != ecPub || res2.KeySource != KeySourceDefault {
		t.Fatalf("expected id_ecdsa.pub fallback, got res=%+v err=%v", res2, err)
	}

	// 4. Remove id_ecdsa.pub -> selects id_rsa.pub.
	_ = os.Remove(ecPub)
	res3, err := Copy(context.Background(), tree, evalCtx, CopyRequest{
		Target: "plain", DryRun: true, UserHomeDir: func() (string, error) { return home, nil },
	})
	if err != nil || res3.PublicKeyPath != rsaPub || res3.KeySource != KeySourceDefault {
		t.Fatalf("expected id_rsa.pub fallback, got res=%+v err=%v", res3, err)
	}

	// 5. Remove id_rsa.pub -> key_not_found.
	_ = os.Remove(rsaPub)
	_, err = Copy(context.Background(), tree, evalCtx, CopyRequest{
		Target: "plain", DryRun: true, UserHomeDir: func() (string, error) { return home, nil },
	})
	var ke *Error
	if !errors.As(err, &ke) || ke.Code != "key_not_found" {
		t.Fatalf("expected key_not_found when no default keys exist, got %v", err)
	}
}

func TestCopyBindLosslessDryRunConflictsAndConcurrentModification(t *testing.T) {
	home := t.TempDir()
	if resolved, err := filepath.EvalSymlinks(home); err == nil {
		home = resolved
	}
	stateDir := filepath.Join(home, "state")
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_STATE_HOME", stateDir)

	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatal(err)
	}

	edPriv := filepath.Join(sshDir, "id_ed25519")
	edPub := edPriv + ".pub"
	if err := os.WriteFile(edPriv, []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nsynth\n-----END OPENSSH PRIVATE KEY-----\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(edPub, []byte(synthEd25519PubLine(21, "ed@bind")), 0644); err != nil {
		t.Fatal(err)
	}

	// Space-containing pub-only key (no private key on disk).
	spaceDir := filepath.Join(home, "my keys")
	if err := os.MkdirAll(spaceDir, 0700); err != nil {
		t.Fatal(err)
	}
	spacePub := filepath.Join(spaceDir, "agent only.pub")
	if err := os.WriteFile(spacePub, []byte(synthEd25519PubLine(22, "agent@bind")), 0644); err != nil {
		t.Fatal(err)
	}

	// Real config with UTF-8 BOM, CRLF, trailing comment, unknown keyword, multi-alias, and wildcard block.
	realCfg := filepath.Join(home, "real_ssh_config")
	cfgLink := filepath.Join(sshDir, "config")
	orig := "\ufeff# header comment\r\n" +
		"Host plain\r\n" +
		"    HostName 10.0.0.1 # keep trailing\r\n" +
		"    XCustomDirective keep-me\r\n" +
		"Host shared-a shared-b\r\n" +
		"    HostName 10.0.0.2\r\n" +
		"Host wild-1 wild-*\r\n" +
		"    HostName 10.0.0.3\r\n" +
		"Host has-key\r\n" +
		"    HostName 10.0.0.4\r\n" +
		"    IdentityFile ~/.ssh/id_other\r\n"
	if err := os.WriteFile(realCfg, []byte(orig), 0600); err != nil {
		t.Fatal(err)
	}
	useCfg := realCfg
	if runtime.GOOS != "windows" {
		if err := os.Symlink(realCfg, cfgLink); err != nil {
			t.Fatal(err)
		}
		useCfg = cfgLink
	} else {
		if err := os.WriteFile(cfgLink, []byte(orig), 0600); err != nil {
			t.Fatal(err)
		}
		useCfg = cfgLink
		realCfg = cfgLink
	}

	loadTree := func() *sc.ConfigTree {
		t.Helper()
		tr, err := sc.LoadFile(useCfg, sc.WithHomeDir(home))
		if err != nil {
			t.Fatal(err)
		}
		return tr
	}
	evalCtx := sc.EvalContext{HomeDir: home, LocalUser: "dev"}
	nonTTY := terminal.NewProber(func(int) bool { return false }, func(uintptr) bool { return false }, nil, nil)
	okSSH := func(_ context.Context, args []string, _ io.Reader, _ io.Writer) ([]byte, []byte, error) {
		if slices.Contains(args, "true") {
			return nil, nil, nil
		}
		return []byte("SSHC_KEY_ADDED\n"), nil, nil
	}
	neverSSH := func(context.Context, []string, io.Reader, io.Writer) ([]byte, []byte, error) {
		t.Fatal("ssh must not be called")
		return nil, nil, nil
	}

	// 1. --bind --dry-run produces diff with zero ssh calls, zero file changes, zero backups.
	dryRes, err := Copy(context.Background(), loadTree(), evalCtx, CopyRequest{
		Target: "plain", Bind: true, DryRun: true,
		UserHomeDir: func() (string, error) { return home, nil }, RunSSH: neverSSH,
	})
	if err != nil {
		t.Fatalf("--bind --dry-run failed: %v", err)
	}
	if dryRes.Bound || dryRes.BindChanged || dryRes.Backup != nil || !strings.Contains(dryRes.Diff, "IdentityFile ~/.ssh/id_ed25519") {
		t.Fatalf("unexpected --bind --dry-run result: %+v", dryRes)
	}
	if got, _ := os.ReadFile(realCfg); string(got) != orig {
		t.Fatalf("--bind --dry-run modified config file")
	}
	if _, err := os.Stat(stateDir); !os.IsNotExist(err) {
		t.Fatalf("--bind --dry-run created state dir")
	}

	// 2. Pre-SSH rejections: multi_alias_block, wildcard --split, identity_conflict, --force without --bind.
	var ke *Error
	for _, tc := range []struct {
		name string
		req  CopyRequest
		code string
	}{
		{"multi_alias_block", CopyRequest{Target: "shared-a", Bind: true, RunSSH: neverSSH}, "multi_alias_block"},
		{"wildcard_split", CopyRequest{Target: "wild-1", Bind: true, Split: true, RunSSH: neverSSH}, "invalid_usage"},
		{"split_and_all", CopyRequest{Target: "shared-a", Bind: true, Split: true, AllAliases: true, RunSSH: neverSSH}, "invalid_usage"},
		{"identity_conflict", CopyRequest{Target: "has-key", KeyPath: edPub, Bind: true, RunSSH: neverSSH}, "identity_conflict"},
		{"force_without_bind", CopyRequest{Target: "plain", Force: true, RunSSH: neverSSH}, "invalid_usage"},
	} {
		tc.req.UserHomeDir = func() (string, error) { return home, nil }
		_, err := Copy(context.Background(), loadTree(), evalCtx, tc.req)
		if !errors.As(err, &ke) || ke.Code != tc.code {
			t.Fatalf("%s: expected %s, got %v", tc.name, tc.code, err)
		}
	}

	// 3. Remote failure (test_login_failed) leaves config untouched and creates no backup.
	failLoginStep := 0
	_, err = Copy(context.Background(), loadTree(), evalCtx, CopyRequest{
		Target: "plain", Bind: true, JSONMode: true, Prober: nonTTY,
		UserHomeDir: func() (string, error) { return home, nil },
		RunSSH: func(_ context.Context, _ []string, _ io.Reader, _ io.Writer) ([]byte, []byte, error) {
			failLoginStep++
			if failLoginStep == 1 {
				return []byte("SSHC_KEY_ADDED\n"), nil, nil
			}
			return nil, []byte("Permission denied (publickey)."), errors.New("exit status 255")
		},
	})
	if !errors.As(err, &ke) || ke.Code != "test_login_failed" {
		t.Fatalf("expected test_login_failed, got %v", err)
	}
	if got, _ := os.ReadFile(realCfg); string(got) != orig {
		t.Fatalf("test_login_failed with --bind must not modify ssh_config")
	}

	// 4. --bind succeeds: lossless BOM + CRLF + comment + unknown directive + symlink preserved; backup strictly under stateDir.
	bindRes, err := Copy(context.Background(), loadTree(), evalCtx, CopyRequest{
		Target: "plain", Bind: true, JSONMode: true, Prober: nonTTY,
		UserHomeDir: func() (string, error) { return home, nil }, RunSSH: okSSH,
		Verify: hosts.VerifyOptions{Disabled: true},
	})
	if err != nil {
		t.Fatalf("--bind failed: %v", err)
	}
	if !bindRes.Bound || !bindRes.BindChanged || bindRes.Backup == nil || !strings.HasPrefix(*bindRes.Backup, stateDir) {
		t.Fatalf("unexpected --bind result: %+v", bindRes)
	}
	afterBind, err := os.ReadFile(realCfg)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(afterBind, []byte{0xEF, 0xBB, 0xBF}) ||
		!strings.Contains(string(afterBind), "HostName 10.0.0.1 # keep trailing\r\n") ||
		!strings.Contains(string(afterBind), "XCustomDirective keep-me\r\n") ||
		!strings.Contains(string(afterBind), "    IdentityFile ~/.ssh/id_ed25519\r\n") {
		t.Fatalf("lossless invariants broken after --bind:\n%q", string(afterBind))
	}
	if runtime.GOOS != "windows" {
		if fi, err := os.Lstat(cfgLink); err != nil || fi.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("symlink broken after --bind: err=%v mode=%v", err, fi.Mode())
		}
	}
	// Ensure no backup or leftover dot temp file inside ~/.ssh.
	entries, _ := os.ReadDir(sshDir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".") || strings.Contains(e.Name(), "backup") {
			t.Fatalf("unexpected file inside ~/.ssh: %s", e.Name())
		}
	}

	// 5. Repeat --bind on same key is idempotent no-op (Bound=true, BindChanged=false, Backup=nil).
	repeatRes, err := Copy(context.Background(), loadTree(), evalCtx, CopyRequest{
		Target: "plain", Bind: true, JSONMode: true, Prober: nonTTY,
		UserHomeDir: func() (string, error) { return home, nil }, RunSSH: okSSH,
	})
	if err != nil || !repeatRes.Bound || repeatRes.BindChanged || repeatRes.Backup != nil {
		t.Fatalf("repeat --bind should be no-op, got res=%+v err=%v", repeatRes, err)
	}

	// 6. --bind --force with space-containing pub-only key quotes path in ssh_config.
	forceRes, err := Copy(context.Background(), loadTree(), evalCtx, CopyRequest{
		Target: "has-key", KeyPath: spacePub, Bind: true, Force: true, JSONMode: true, Prober: nonTTY,
		UserHomeDir: func() (string, error) { return home, nil }, RunSSH: okSSH,
		Verify: hosts.VerifyOptions{Disabled: true},
	})
	if err != nil || !forceRes.Bound || !forceRes.BindChanged {
		t.Fatalf("--bind --force failed: res=%+v err=%v", forceRes, err)
	}
	afterForce, _ := os.ReadFile(realCfg)
	if !strings.Contains(string(afterForce), `IdentityFile "`+spacePub+`"`) {
		t.Fatalf("expected quoted IdentityFile for path with spaces:\n%s", string(afterForce))
	}

	// 7. Concurrent external edit during ssh step -> concurrent_modification with KeyPath set and external edit preserved.
	externalBody := string(afterForce) + "# external edit\r\n"
	concStep := 0
	_, err = Copy(context.Background(), loadTree(), evalCtx, CopyRequest{
		Target: "shared-a", Bind: true, Split: true, JSONMode: true, Prober: nonTTY,
		UserHomeDir: func() (string, error) { return home, nil },
		RunSSH: func(_ context.Context, _ []string, _ io.Reader, _ io.Writer) ([]byte, []byte, error) {
			concStep++
			if concStep == 1 {
				if werr := os.WriteFile(realCfg, []byte(externalBody), 0600); werr != nil {
					return nil, nil, werr
				}
				return []byte("SSHC_KEY_ADDED\n"), nil, nil
			}
			return nil, nil, nil
		},
	})
	if !errors.As(err, &ke) || ke.Code != "concurrent_modification" || ke.KeyPath != edPub {
		t.Fatalf("expected concurrent_modification with KeyPath=%q, got %v", edPub, err)
	}
	if got, _ := os.ReadFile(realCfg); string(got) != externalBody {
		t.Fatalf("external edit was overwritten")
	}

	// 8. Post-write verify rejection on --bind rolls back ssh_config and sets RemoteDone=true.
	cleanHome := t.TempDir()
	cleanState := filepath.Join(cleanHome, "state")
	t.Setenv("HOME", cleanHome)
	t.Setenv("USERPROFILE", cleanHome)
	t.Setenv("XDG_STATE_HOME", cleanState)
	cleanSSH := filepath.Join(cleanHome, ".ssh")
	if err := os.MkdirAll(cleanSSH, 0700); err != nil {
		t.Fatal(err)
	}
	cleanOrig := "Host web-1\n    HostName 10.0.0.1\n"
	cleanCfg := filepath.Join(cleanSSH, "config")
	if err := os.WriteFile(cleanCfg, []byte(cleanOrig), 0600); err != nil {
		t.Fatal(err)
	}
	cleanPub := filepath.Join(cleanSSH, "id_ed25519.pub")
	if err := os.WriteFile(strings.TrimSuffix(cleanPub, ".pub"), []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nsynth\n-----END OPENSSH PRIVATE KEY-----\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cleanPub, []byte(synthEd25519PubLine(33, "web-1")), 0644); err != nil {
		t.Fatal(err)
	}
	cleanTree, err := sc.LoadFile(cleanCfg, sc.WithHomeDir(cleanHome))
	if err != nil {
		t.Fatal(err)
	}
	_, err = Copy(context.Background(), cleanTree, sc.EvalContext{HomeDir: cleanHome, LocalUser: "dev"}, CopyRequest{
		Target:      "web-1",
		Bind:        true,
		JSONMode:    true,
		Prober:      nonTTY,
		UserHomeDir: func() (string, error) { return cleanHome, nil },
		RunSSH:      okSSH,
		Verify: hosts.VerifyOptions{
			RunSSH: func(context.Context, string, []string) ([]byte, error) {
				return []byte(cleanCfg + " line 3: simulated reject\n"), errors.New("exit status 255")
			},
		},
	})
	var rejected *hosts.ConfigRejectedError
	if !errors.As(err, &rejected) || !rejected.RemoteDone || rejected.Line != 3 {
		t.Fatalf("expected ConfigRejectedError with RemoteDone=true line=3, got %v", err)
	}
	if got, _ := os.ReadFile(cleanCfg); string(got) != cleanOrig {
		t.Fatalf("key copy --bind did not roll back config: got=%q want=%q", string(got), cleanOrig)
	}
}

func TestCopyAdHocUserAtHostAndPort(t *testing.T) {
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatal(err)
	}
	edPriv := filepath.Join(sshDir, "id_ed25519")
	edPub := edPriv + ".pub"
	if err := os.WriteFile(edPriv, []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nsynth\n-----END OPENSSH PRIVATE KEY-----\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(edPub, []byte(synthEd25519PubLine(31, "adhoc@test")), 0644); err != nil {
		t.Fatal(err)
	}

	// 1. No ~/.ssh/config at all: ad-hoc user@host -p 2222 works and never creates ~/.ssh/config.
	emptyTree, err := sc.LoadDefault(sc.WithHomeDir(home))
	if err != nil {
		t.Fatal(err)
	}
	evalCtx := sc.EvalContext{HomeDir: home, LocalUser: "dev"}
	nonTTY := terminal.NewProber(func(int) bool { return false }, func(uintptr) bool { return false }, nil, nil)
	var calls [][]string
	res, err := Copy(context.Background(), emptyTree, evalCtx, CopyRequest{
		Target: "alice@10.0.0.5", Port: 2222, JSONMode: true, Prober: nonTTY,
		UserHomeDir: func() (string, error) { return home, nil },
		RunSSH: func(_ context.Context, args []string, _ io.Reader, _ io.Writer) ([]byte, []byte, error) {
			calls = append(calls, slices.Clone(args))
			if len(calls) == 1 {
				return []byte("SSHC_KEY_ADDED\n"), nil, nil
			}
			return nil, nil, nil
		},
	})
	if err != nil {
		t.Fatalf("ad-hoc copy failed: %v", err)
	}
	if res.Alias != "" || res.Target != "alice@10.0.0.5" || res.User != "alice" || res.Host != "10.0.0.5" || res.Port != 2222 || res.KeySource != KeySourceDefault {
		t.Fatalf("unexpected ad-hoc result: %+v", res)
	}
	if len(calls) != 2 || !slices.Contains(calls[0], "-p") || !slices.Contains(calls[0], "2222") || !slices.Contains(calls[0], "alice@10.0.0.5") ||
		!slices.Contains(calls[1], "-p") || !slices.Contains(calls[1], "2222") || !slices.Contains(calls[1], "alice@10.0.0.5") {
		t.Fatalf("expected -p 2222 and alice@10.0.0.5 on both ssh calls, got %v", calls)
	}
	if _, err := os.Stat(filepath.Join(sshDir, "config")); !os.IsNotExist(err) {
		t.Fatalf("ad-hoc copy must not create ~/.ssh/config")
	}

	// 2. Username containing @ splits on last @.
	resAt, err := Copy(context.Background(), emptyTree, evalCtx, CopyRequest{
		Target: "alice@corp@10.0.0.6", DryRun: true, UserHomeDir: func() (string, error) { return home, nil },
	})
	if err != nil || resAt.User != "alice@corp" || resAt.Host != "10.0.0.6" {
		t.Fatalf("multi-@ parse mismatch: res=%+v err=%v", resAt, err)
	}

	// 3. Invalid ad-hoc targets, --bind on ad-hoc, invalid port, and non-@ missing alias.
	var ke *Error
	for _, tc := range []struct {
		target string
		port   int
		bind   bool
		code   string
	}{
		{"@10.0.0.5", 0, false, "invalid_value"},
		{"alice@", 0, false, "invalid_value"},
		{"alice@10.0.0.5 bad", 0, false, "invalid_value"},
		{"alice@10.0.0.5", 0, true, "invalid_usage"},
		{"alice@10.0.0.5", 70000, false, "invalid_value"},
		{"unknown-alias", 0, false, "host_not_found"},
	} {
		_, err := Copy(context.Background(), emptyTree, evalCtx, CopyRequest{
			Target: tc.target, Port: tc.port, Bind: tc.bind, DryRun: true,
			UserHomeDir: func() (string, error) { return home, nil },
		})
		if !errors.As(err, &ke) || ke.Code != tc.code {
			t.Fatalf("target=%q port=%d bind=%v: expected %s, got %v", tc.target, tc.port, tc.bind, tc.code, err)
		}
	}

	// 4. Configured alias literally containing @ takes precedence over ad-hoc mode.
	cfgPath := filepath.Join(sshDir, "config")
	if err := os.WriteFile(cfgPath, []byte("Host alice@bastion\n    HostName 10.9.9.9\n    User jump\n    Port 2200\n"), 0600); err != nil {
		t.Fatal(err)
	}
	treeWithAt, err := sc.LoadFile(cfgPath, sc.WithHomeDir(home))
	if err != nil {
		t.Fatal(err)
	}
	aliasRes, err := Copy(context.Background(), treeWithAt, evalCtx, CopyRequest{
		Target: "alice@bastion", DryRun: true, UserHomeDir: func() (string, error) { return home, nil },
	})
	if err != nil || aliasRes.Alias != "alice@bastion" || aliasRes.Host != "10.9.9.9" || aliasRes.User != "jump" || aliasRes.Port != 2200 {
		t.Fatalf("configured alias with @ should win over ad-hoc: res=%+v err=%v", aliasRes, err)
	}
}

func TestCopyRemoteWindowsAndUnreachableClassification(t *testing.T) {
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatal(err)
	}
	edPub := filepath.Join(sshDir, "id_ed25519.pub")
	if err := os.WriteFile(edPub, []byte(synthEd25519PubLine(41, "win@test")), 0644); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(sshDir, "config")
	if err := os.WriteFile(cfgPath, []byte("Host srv\n    HostName 10.0.0.8\n"), 0600); err != nil {
		t.Fatal(err)
	}
	tree, err := sc.LoadFile(cfgPath, sc.WithHomeDir(home))
	if err != nil {
		t.Fatal(err)
	}
	evalCtx := sc.EvalContext{HomeDir: home, LocalUser: "dev"}
	nonTTY := terminal.NewProber(func(int) bool { return false }, func(uintptr) bool { return false }, nil, nil)

	// 1. Remote Windows shell signatures stop before step 2 test login and return RemoteWindowsUnsupportedDetail.
	winCases := []struct {
		name   string
		stdout string
		stderr string
	}{
		{"cmd_en", "", "'sh' is not recognized as an internal or external command,\r\noperable program or batch file.\r\n"},
		{"cmd_zh", "", "'sh' 不是内部或外部命令，也不是可运行的程序\r\n或批处理文件。\r\n"},
		{"ps_en", "", "sh : The term 'sh' is not recognized as the name of a cmdlet, function, script file, or operable program.\r\nCommandNotFoundException\r\n"},
		{"ps_zh", "", "sh : 无法将“sh”项识别为 cmdlet、函数、脚本文件或可运行程序的名称。\r\n"},
		{"msys_marker", "SSHC_REMOTE_WINDOWS\n", ""},
	}
	for _, tc := range winCases {
		calls := 0
		_, err := Copy(context.Background(), tree, evalCtx, CopyRequest{
			Target: "srv", JSONMode: true, Prober: nonTTY,
			UserHomeDir: func() (string, error) { return home, nil },
			RunSSH: func(_ context.Context, _ []string, _ io.Reader, _ io.Writer) ([]byte, []byte, error) {
				calls++
				return []byte(tc.stdout), []byte(tc.stderr), errors.New("exit status 1")
			},
		})
		var ke *Error
		if !errors.As(err, &ke) || ke.Code != "key_copy_failed" || ke.Detail != RemoteWindowsUnsupportedDetail || calls != 1 {
			t.Fatalf("%s: expected key_copy_failed/%s with 1 call, got calls=%d err=%v", tc.name, RemoteWindowsUnsupportedDetail, calls, err)
		}
	}

	// 2. Unreachable vs auth failure classification.
	for _, msg := range []string{
		"ssh: connect to host 10.0.0.8 port 22: Connection refused",
		"ssh: Could not resolve hostname bad.invalid: Name or service not known",
		"ssh: connect to host 10.0.0.8 port 22: Connection timed out",
		"ssh: connect to host 10.0.0.8 port 22: No route to host",
		"kex_exchange_identification: Connection closed by remote host",
		"ssh_exchange_identification: Connection closed by remote host",
	} {
		_, err := Copy(context.Background(), tree, evalCtx, CopyRequest{
			Target: "srv", JSONMode: true, Prober: nonTTY,
			UserHomeDir: func() (string, error) { return home, nil },
			RunSSH: func(_ context.Context, _ []string, _ io.Reader, _ io.Writer) ([]byte, []byte, error) {
				return nil, []byte(msg), errors.New("exit status 255")
			},
		})
		var ke *Error
		if !errors.As(err, &ke) || ke.Code != "unreachable" {
			t.Fatalf("msg=%q expected unreachable, got %v", msg, err)
		}
	}
	_, err = Copy(context.Background(), tree, evalCtx, CopyRequest{
		Target: "srv", JSONMode: true, Prober: nonTTY,
		UserHomeDir: func() (string, error) { return home, nil },
		RunSSH: func(_ context.Context, _ []string, _ io.Reader, _ io.Writer) ([]byte, []byte, error) {
			return nil, nil, context.DeadlineExceeded
		},
	})
	var ke *Error
	if !errors.As(err, &ke) || ke.Code != "unreachable" {
		t.Fatalf("DeadlineExceeded expected unreachable, got %v", err)
	}

	for _, authMsg := range []string{
		"Permission denied (publickey,password).",
		"Host key verification failed.",
	} {
		_, err := Copy(context.Background(), tree, evalCtx, CopyRequest{
			Target: "srv", JSONMode: true, Prober: nonTTY,
			UserHomeDir: func() (string, error) { return home, nil },
			RunSSH: func(_ context.Context, _ []string, _ io.Reader, _ io.Writer) ([]byte, []byte, error) {
				return nil, []byte(authMsg), errors.New("exit status 255")
			},
		})
		if !errors.As(err, &ke) || ke.Code != "key_copy_failed" {
			t.Fatalf("authMsg=%q expected key_copy_failed (not unreachable), got %v", authMsg, err)
		}
	}

	// 3. Verify sshProcessEnv isolates LC_MESSAGES=C on Unix and injects SSHC_CONFIG.
	unixEnv := sshProcessEnv([]string{"PATH=/usr/bin", "LC_ALL=zh_CN.UTF-8"}, "/custom/cfg", "linux")
	if !slices.Contains(unixEnv, "SSHC_CONFIG=/custom/cfg") || !slices.Contains(unixEnv, "LC_MESSAGES=C") || !slices.Contains(unixEnv, "LC_CTYPE=zh_CN.UTF-8") {
		t.Fatalf("unexpected unix sshProcessEnv: %v", unixEnv)
	}
	for _, kv := range unixEnv {
		if strings.HasPrefix(kv, "LC_ALL=") {
			t.Fatalf("LC_ALL should be stripped on unix: %v", unixEnv)
		}
	}
}

func TestCopyBatchSequentialFaultToleranceAndBind(t *testing.T) {
	home := t.TempDir()
	stateDir := filepath.Join(home, "state")
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_STATE_HOME", stateDir)

	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatal(err)
	}
	edPriv := filepath.Join(sshDir, "id_ed25519")
	edPub := edPriv + ".pub"
	if err := os.WriteFile(edPriv, []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nsynth\n-----END OPENSSH PRIVATE KEY-----\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(edPub, []byte(synthEd25519PubLine(51, "batch@test")), 0644); err != nil {
		t.Fatal(err)
	}

	incPath := filepath.Join(sshDir, "prod.conf")
	if err := os.WriteFile(incPath, []byte(strings.Join([]string{
		"# sshc: tags=prod,web group=work",
		"Host ok-2",
		"    HostName 10.0.1.2",
		"    User ops",
		"# sshc: tags=prod group=work",
		"Host dup-host",
		"    HostName 10.0.1.9",
	}, "\n")+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(sshDir, "config")
	if err := os.WriteFile(cfgPath, []byte(strings.Join([]string{
		"Include prod.conf",
		"# sshc: tags=prod,web group=work",
		"Host ok-1",
		"    HostName 10.0.1.1",
		"    User ops",
		"# sshc: tags=prod group=work",
		"Host down-1",
		"    HostName 10.0.1.3",
		"# sshc: tags=prod group=work",
		"Host win-1",
		"    HostName 10.0.1.4",
		"# sshc: tags=prod group=work",
		"Host dup-host",
		"    HostName 10.0.1.8",
	}, "\n")+"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	loadTree := func() *sc.ConfigTree {
		t.Helper()
		tr, err := sc.LoadFile(cfgPath, sc.WithHomeDir(home))
		if err != nil {
			t.Fatal(err)
		}
		return tr
	}
	evalCtx := sc.EvalContext{HomeDir: home, LocalUser: "dev"}
	nonTTY := terminal.NewProber(func(int) bool { return false }, func(uintptr) bool { return false }, nil, nil)

	// 1. Missing ssh fails upfront with ssh_not_found before attempting any host.
	_, err := CopyBatch(context.Background(), loadTree(), evalCtx, CopyBatchRequest{
		Tags: []string{"prod"}, UserHomeDir: func() (string, error) { return home, nil },
		LookPath: func(string) (string, error) { return "", exec.ErrNotFound },
	})
	var ke *Error
	if !errors.As(err, &ke) || ke.Code != "ssh_not_found" {
		t.Fatalf("expected upfront ssh_not_found, got %v", err)
	}

	// 2. No matching hosts -> host_not_found.
	_, err = CopyBatch(context.Background(), loadTree(), evalCtx, CopyBatchRequest{
		Tags: []string{"does-not-exist"}, DryRun: true, UserHomeDir: func() (string, error) { return home, nil },
	})
	if !errors.As(err, &ke) || ke.Code != "host_not_found" {
		t.Fatalf("expected host_not_found for empty match, got %v", err)
	}

	// 3. Batch fault tolerance: down-1 (unreachable), win-1 (remote Windows), dup-host (ambiguous_host) do not stop ok-1 and ok-2.
	var order []string
	batchRes, err := CopyBatch(context.Background(), loadTree(), evalCtx, CopyBatchRequest{
		Tags: []string{"PROD"}, Group: "WORK", JSONMode: true, Prober: nonTTY,
		UserHomeDir: func() (string, error) { return home, nil },
		RunSSH: func(_ context.Context, args []string, _ io.Reader, _ io.Writer) ([]byte, []byte, error) {
			if slices.Contains(args, "true") {
				return nil, nil, nil
			}
			for _, host := range []string{"ok-1", "ok-2", "down-1", "win-1"} {
				if slices.Contains(args, host) {
					order = append(order, host)
					switch host {
					case "down-1":
						return nil, []byte("ssh: connect to host 10.0.1.3 port 22: Connection refused"), errors.New("exit status 255")
					case "win-1":
						return nil, []byte("'sh' is not recognized as an internal or external command"), errors.New("exit status 1")
					default:
						return []byte("SSHC_KEY_ADDED\n"), nil, nil
					}
				}
			}
			return nil, nil, errors.New("unexpected target")
		},
	})
	if err != nil {
		t.Fatalf("CopyBatch unexpected top-level err: %v", err)
	}
	if batchRes.Summary.Total != 5 || batchRes.Summary.Succeeded != 2 || batchRes.Summary.Failed != 3 || batchRes.Summary.Unreachable != 1 {
		t.Fatalf("unexpected batch summary: %+v", batchRes.Summary)
	}
	byAlias := map[string]CopyBatchItem{}
	for _, item := range batchRes.Results {
		byAlias[item.Alias] = item
	}
	if !byAlias["ok-1"].OK || !byAlias["ok-2"].OK {
		t.Fatalf("expected ok-1 and ok-2 to succeed: %+v %+v", byAlias["ok-1"], byAlias["ok-2"])
	}
	if byAlias["down-1"].OK || byAlias["down-1"].Error == nil || byAlias["down-1"].Error.Code != "unreachable" {
		t.Fatalf("expected down-1 unreachable: %+v", byAlias["down-1"])
	}
	if byAlias["win-1"].OK || byAlias["win-1"].Error == nil || byAlias["win-1"].Error.Code != "key_copy_failed" {
		t.Fatalf("expected win-1 key_copy_failed: %+v", byAlias["win-1"])
	}
	if byAlias["dup-host"].OK || byAlias["dup-host"].Error == nil || byAlias["dup-host"].Error.Code != "ambiguous_host" {
		t.Fatalf("expected dup-host ambiguous_host: %+v", byAlias["dup-host"])
	}
	if len(order) != 4 {
		t.Fatalf("expected 4 ssh attempts (excluding ambiguous dup-host), got %v", order)
	}

	// 4. Sequential batch --bind across two hosts (ok-1 in root, ok-2 in Include) succeeds without false concurrent_modification.
	bindBatchRes, err := CopyBatch(context.Background(), loadTree(), evalCtx, CopyBatchRequest{
		Tags: []string{"prod", "web"}, Bind: true, JSONMode: true, Prober: nonTTY,
		UserHomeDir: func() (string, error) { return home, nil },
		RunSSH: func(_ context.Context, args []string, _ io.Reader, _ io.Writer) ([]byte, []byte, error) {
			if slices.Contains(args, "true") {
				return nil, nil, nil
			}
			return []byte("SSHC_KEY_ADDED\n"), nil, nil
		},
	})
	if err != nil || bindBatchRes.Summary.Total != 2 || bindBatchRes.Summary.Succeeded != 2 || bindBatchRes.Summary.Failed != 0 {
		t.Fatalf("batch --bind failed: res=%+v err=%v", bindBatchRes, err)
	}
	for _, it := range bindBatchRes.Results {
		if !it.Bound || !it.BindChanged || it.Backup == nil {
			t.Fatalf("expected bound item, got %+v", it)
		}
	}
	rootAfter, _ := os.ReadFile(cfgPath)
	incAfter, _ := os.ReadFile(incPath)
	if !strings.Contains(string(rootAfter), "IdentityFile ~/.ssh/id_ed25519") || !strings.Contains(string(incAfter), "IdentityFile ~/.ssh/id_ed25519") {
		t.Fatalf("expected IdentityFile bound in both root and Include files:\nroot:\n%s\ninc:\n%s", string(rootAfter), string(incAfter))
	}
}

func TestCopyAndCopyBatchConfiguredMissingSSHWrapsSource(t *testing.T) {
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	priv := filepath.Join(sshDir, "id_ed25519")
	pub := priv + ".pub"
	if err := os.WriteFile(priv, []byte("PRIVATE"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pub, []byte(synthEd25519PubLine(91, "u@h")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(sshDir, "config")
	if err := os.WriteFile(cfgPath, []byte("# sshc: tags=prod\nHost web-1\n  HostName 10.0.0.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tree, err := sc.LoadFile(cfgPath, sc.WithHomeDir(home))
	if err != nil {
		t.Fatal(err)
	}
	evalCtx := sc.EvalContext{HomeDir: home, LocalUser: "dev"}
	missingSpec := settings.SSHSpec{Value: filepath.Join(home, "missing-copy-ssh"), Source: "/cfg/config.toml", SourceType: settings.SourceFile}

	_, err = Copy(context.Background(), tree, evalCtx, CopyRequest{
		Alias:       "web-1",
		UserHomeDir: func() (string, error) { return home, nil },
		SSH:         missingSpec,
	})
	var ke *Error
	var nfe *settings.SSHNotFoundError
	if !errors.As(err, &ke) || ke.Code != "ssh_not_found" || !errors.As(err, &nfe) || !nfe.Spec.FromConfig() {
		t.Fatalf("Copy missing custom ssh: got %v", err)
	}

	_, err = CopyBatch(context.Background(), tree, evalCtx, CopyBatchRequest{
		Tags:        []string{"prod"},
		UserHomeDir: func() (string, error) { return home, nil },
		SSH:         missingSpec,
	})
	if !errors.As(err, &ke) || ke.Code != "ssh_not_found" || !errors.As(err, &nfe) || !nfe.Spec.FromConfig() {
		t.Fatalf("CopyBatch missing custom ssh: got %v", err)
	}
}

func TestCopyBatchBindAndRotateWithCustomConfigPropagateDashF(t *testing.T) {
	home := t.TempDir()
	stateDir := filepath.Join(home, "state")
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_STATE_HOME", stateDir)

	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	priv := filepath.Join(sshDir, "id_ed25519")
	pub := priv + ".pub"
	if err := os.WriteFile(priv, []byte("PRIVATE"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pub, []byte(synthEd25519PubLine(93, "u@h")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	customCfg := filepath.Join(home, "work_ssh_config")
	if err := os.WriteFile(customCfg, []byte("# sshc: tags=prod\nHost app-1\n    HostName 10.1.0.1\n\n# sshc: tags=prod\nHost app-2\n    HostName 10.1.0.2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tree, err := sc.LoadFile(customCfg, sc.WithHomeDir(home))
	if err != nil {
		t.Fatal(err)
	}
	evalCtx := sc.EvalContext{HomeDir: home, LocalUser: "dev"}
	nonTTY := terminal.NewProber(func(int) bool { return false }, func(uintptr) bool { return false }, nil, nil)

	var seenArgs [][]string
	okSSH := func(_ context.Context, args []string, _ io.Reader, _ io.Writer) ([]byte, []byte, error) {
		seenArgs = append(seenArgs, append([]string(nil), args...))
		if slices.Contains(args, "true") {
			return nil, nil, nil
		}
		return []byte("SSHC_KEY_ADDED\n"), nil, nil
	}

	batchRes, err := CopyBatch(context.Background(), tree, evalCtx, CopyBatchRequest{
		Tags:        []string{"prod"},
		ConfigPath:  customCfg,
		Bind:        true,
		JSONMode:    true,
		Prober:      nonTTY,
		UserHomeDir: func() (string, error) { return home, nil },
		RunSSH:      okSSH,
		Verify:      hosts.VerifyOptions{Disabled: true},
	})
	if err != nil {
		t.Fatalf("CopyBatch custom config --bind failed: %v", err)
	}
	if batchRes.Summary.Succeeded != 2 || batchRes.Summary.Failed != 0 {
		t.Fatalf("unexpected batch summary: %+v results=%+v", batchRes.Summary, batchRes.Results)
	}
	for i, args := range seenArgs {
		idx := slices.Index(args, "-F")
		if idx < 0 || idx+1 >= len(args) || args[idx+1] != customCfg {
			t.Fatalf("ssh call[%d] missing -F %s: %v", i, customCfg, args)
		}
	}
	updated, err := os.ReadFile(customCfg)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(updated), "IdentityFile ~/.ssh/id_ed25519") != 2 {
		t.Fatalf("expected both hosts bound in custom config:\n%s", string(updated))
	}

	// Now verify ExecuteRotate passes -F customCfg to install, test-login, and revoke.
	treeAfter, err := sc.LoadFile(customCfg, sc.WithHomeDir(home))
	if err != nil {
		t.Fatal(err)
	}
	rotPlan, err := PlanRotate(treeAfter, evalCtx, RotatePlanRequest{
		Alias:        "app-1",
		Out:          filepath.Join(sshDir, "id_app1_rot"),
		OutSet:       true,
		NoPassphrase: true,
		UserHomeDir:  func() (string, error) { return home, nil },
	})
	if err != nil {
		t.Fatalf("PlanRotate custom config failed: %v", err)
	}
	var rotSSHArgs [][]string
	var rotRevokeArgs [][]string
	newPubLine := synthEd25519PubLine(94, "rot@h")
	rotRes, err := ExecuteRotate(context.Background(), rotPlan, RotateExecRequest{
		ConfigPath:   customCfg,
		NoPassphrase: true,
		JSONMode:     true,
		Prober:       nonTTY,
		UserHomeDir:  func() (string, error) { return home, nil },
		RunKeygen: func(_ context.Context, args []string, _ bool, _ io.Reader, _ io.Writer) ([]byte, error) {
			fIdx := slices.Index(args, "-f")
			outPath := args[fIdx+1]
			if err := os.WriteFile(outPath, []byte("NEW-PRIV"), 0o600); err != nil {
				return nil, err
			}
			if err := os.WriteFile(outPath+".pub", []byte(newPubLine+"\n"), 0o644); err != nil {
				return nil, err
			}
			return nil, nil
		},
		RunSSH: func(_ context.Context, args []string, _ io.Reader, _ io.Writer) ([]byte, []byte, error) {
			rotSSHArgs = append(rotSSHArgs, append([]string(nil), args...))
			if slices.Contains(args, "true") {
				return nil, nil, nil
			}
			return []byte("SSHC_KEY_ADDED\n"), nil, nil
		},
		RunRevokeSession: func(_ context.Context, args []string, _ RevokeTarget, _ bool) RevokeSessionResult {
			rotRevokeArgs = append(rotRevokeArgs, append([]string(nil), args...))
			return RevokeSessionResult{ReadyReached: true, Removed: 1}
		},
		Verify: hosts.VerifyOptions{Disabled: true},
	})
	if err != nil || !rotRes.ConfigUpdated || !rotRes.OldKeyRevoked {
		t.Fatalf("ExecuteRotate custom config failed: res=%+v err=%v", rotRes, err)
	}
	if len(rotSSHArgs) != 2 || len(rotRevokeArgs) != 1 {
		t.Fatalf("unexpected rotate ssh/revoke call counts: ssh=%d revoke=%d", len(rotSSHArgs), len(rotRevokeArgs))
	}
	for _, call := range append(rotSSHArgs, rotRevokeArgs...) {
		idx := slices.Index(call, "-F")
		if idx < 0 || idx+1 >= len(call) || call[idx+1] != customCfg {
			t.Fatalf("rotate ssh/revoke call missing -F %s: %v", customCfg, call)
		}
	}

	// Recovery commands on failed custom-config rotation must preserve --config / -F.
	failPlan := &RotatePlan{
		Alias:            "app-1",
		HomeDir:          home,
		NewKeyPath:       filepath.Join(sshDir, "id_app1_fail"),
		NewPublicKeyPath: filepath.Join(sshDir, "id_app1_fail.pub"),
		NewConfigValue:   "~/.ssh/id_app1_fail",
		OldPublicKey:     &PublicKeyInfo{Path: pub},
	}
	copyFailCmds := buildRotateContinueCommands(failPlan, &RotateResult{NewKeyInstalled: true}, RotateStepCopy, customCfg)
	if len(copyFailCmds) != 3 || !strings.Contains(copyFailCmds[0], "-F "+quoteCLIArg(customCfg)) ||
		!strings.Contains(copyFailCmds[1], "--config "+quoteCLIArg(customCfg)) ||
		!strings.Contains(copyFailCmds[2], "--config "+quoteCLIArg(customCfg)) {
		t.Fatalf("rotate recovery commands lost custom config: %v", copyFailCmds)
	}
	// Shell metacharacters in paths must be safely single-quoted against command substitution.
	trickyCfg := filepath.Join(home, "cfg$(id) `uname`")
	trickyCmds := buildRotateContinueCommands(failPlan, &RotateResult{NewKeyInstalled: true}, RotateStepCopy, trickyCfg)
	if !strings.Contains(trickyCmds[0], "'"+trickyCfg+"'") || strings.Contains(trickyCmds[0], `"`+trickyCfg+`"`) {
		t.Fatalf("tricky custom config not safely single-quoted: %v", trickyCmds)
	}
}
