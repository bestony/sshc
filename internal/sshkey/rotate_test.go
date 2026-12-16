package sshkey

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bestony/sshc/internal/hosts"
	"github.com/bestony/sshc/internal/safewrite"
	sc "github.com/bestony/sshc/internal/sshconfig"
	"github.com/bestony/sshc/internal/terminal"
)

func writeSynthKeyPair(t *testing.T, privPath string, seed byte, comment string) (privBytes, pubBytes []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(privPath), 0700); err != nil {
		t.Fatal(err)
	}
	privBytes = []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nsynth-key-" + string([]byte{'a' + (seed % 26)}) + "\n-----END OPENSSH PRIVATE KEY-----\n")
	pubBytes = []byte(synthEd25519PubLine(seed, comment) + "\n")
	if err := os.WriteFile(privPath, privBytes, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(privPath+".pub", pubBytes, 0644); err != nil {
		t.Fatal(err)
	}
	return privBytes, pubBytes
}

func fixedRotateNow() time.Time {
	return time.Date(2026, 12, 16, 15, 4, 5, 0, time.UTC)
}

func TestPlanRotateDefaultsCustomSharedHostsAndErrors(t *testing.T) {
	home, cfgPath, stateDir := setupGenEnv(t, "")
	sshDir := filepath.Join(home, ".ssh")
	incDir := filepath.Join(sshDir, "conf.d")
	if err := os.MkdirAll(incDir, 0700); err != nil {
		t.Fatal(err)
	}
	_ = stateDir

	oldMainPriv := filepath.Join(sshDir, "id_old_main")
	writeSynthKeyPair(t, oldMainPriv, 1, "old@main")

	sharedPriv := filepath.Join(sshDir, "id_shared")
	writeSynthKeyPair(t, sharedPriv, 2, "shared@corp")

	pubOnlyPath := filepath.Join(sshDir, "id_pubonly.pub")
	if err := os.WriteFile(pubOnlyPath, []byte(synthEd25519PubLine(3, "pubonly@test")+"\n"), 0644); err != nil {
		t.Fatal(err)
	}

	corruptPub := filepath.Join(sshDir, "id_corrupt.pub")
	if err := os.WriteFile(corruptPub, []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nnot-a-pub\n"), 0600); err != nil {
		t.Fatal(err)
	}

	existingTarget := filepath.Join(sshDir, "id_taken")
	writeSynthKeyPair(t, existingTarget, 4, "taken@test")

	symlinkRef := filepath.Join(sshDir, "id_shared_link")
	symlinkCreated := false
	if runtime.GOOS != "windows" {
		if err := os.Symlink(sharedPriv, symlinkRef); err == nil {
			symlinkCreated = true
		}
	}

	incFile := filepath.Join(incDir, "extra.conf")
	incBody := "Host web-inc\n    HostName 10.0.1.9\n    IdentityFile ~/.ssh/id_shared.pub\n"
	if symlinkCreated {
		incBody += "\nHost web-link\n    HostName 10.0.1.10\n    IdentityFile ~/.ssh/id_shared_link\n"
	}
	if err := os.WriteFile(incFile, []byte(incBody), 0600); err != nil {
		t.Fatal(err)
	}

	cfgBody := strings.Join([]string{
		"Include conf.d/*.conf",
		"",
		"Match exec \"exit 99\"",
		"    IdentityFile ~/.ssh/id_never_exec",
		"",
		"Host db-main",
		"    HostName 10.0.0.5",
		"    User deploy",
		"    Port 2222",
		"    IdentityFile ~/.ssh/id_old_main",
		"",
		"Host web-1",
		"    HostName 10.0.1.1",
		"    IdentityFile ~/.ssh/id_shared",
		"",
		"Host web-2",
		"    HostName 10.0.1.2",
		"",
		"# sshc: tags=prod group=ops desc=\"shared pair\"",
		"Host multi-1 multi-2",
		"    HostName 10.0.2.1",
		"    IdentityFile ~/.ssh/id_shared",
		"",
		"Host wild-1 wild-*",
		"    HostName 10.0.2.9",
		"    IdentityFile ~/.ssh/id_old_main",
		"",
		"Host pubonly-host",
		"    HostName 10.0.3.1",
		"    IdentityFile ~/.ssh/id_pubonly.pub",
		"",
		"Host corrupt-key-host",
		"    HostName 10.0.4.3",
		"    IdentityFile ~/.ssh/id_corrupt",
		"",
		"Host bad-port-host",
		"    HostName 10.0.4.4",
		"    Port 70000",
		"    IdentityFile ~/.ssh/id_old_main",
		"",
		"Host dup-host",
		"    HostName 10.0.5.1",
		"    IdentityFile ~/.ssh/id_old_main",
		"",
		"Host dup-host",
		"    HostName 10.0.5.2",
		"    IdentityFile ~/.ssh/id_old_main",
		"",
		"Host *",
		"    IdentityFile ~/.ssh/id_shared",
		"",
	}, "\n")
	if err := os.WriteFile(cfgPath, []byte(cfgBody), 0600); err != nil {
		t.Fatal(err)
	}

	tree, err := sc.LoadFile(cfgPath, sc.WithHomeDir(home))
	if err != nil {
		t.Fatal(err)
	}
	evalCtx := sc.EvalContext{HomeDir: home, LocalUser: "alice"}
	homeFn := func() (string, error) { return home, nil }

	// 1. Default date naming and ed25519 type.
	plan, err := PlanRotate(tree, evalCtx, RotatePlanRequest{
		Alias:        "db-main",
		NoPassphrase: true,
		UserHomeDir:  homeFn,
		Now:          fixedRotateNow,
	})
	if err != nil {
		t.Fatalf("PlanRotate db-main failed: %v", err)
	}
	wantKey := filepath.Join(sshDir, "id_db-main_20261216")
	if plan.NewKeyPath != wantKey || plan.NewPublicKeyPath != wantKey+".pub" {
		t.Fatalf("new paths = (%q, %q), want (%q, %q)", plan.NewKeyPath, plan.NewPublicKeyPath, wantKey, wantKey+".pub")
	}
	if plan.NewConfigValue != "~/.ssh/id_db-main_20261216" || plan.KeyType != "ed25519" || plan.PassphraseMode != "empty" {
		t.Fatalf("unexpected plan defaults: %+v", plan)
	}
	if plan.Host != "10.0.0.5" || plan.User != "deploy" || plan.Port != 2222 {
		t.Fatalf("unexpected endpoint: %s@%s:%d", plan.User, plan.Host, plan.Port)
	}
	if plan.OldKeyPath == nil || *plan.OldKeyPath != oldMainPriv || plan.OldPublicKey.Path != oldMainPriv+".pub" {
		t.Fatalf("unexpected old key: priv=%v pub=%s", plan.OldKeyPath, plan.OldPublicKey.Path)
	}
	// db-main shares id_old_main with wild-1 and dup-host.
	if !slices.Contains(plan.OtherHosts, "wild-1") || !slices.Contains(plan.OtherHosts, "dup-host") || slices.Contains(plan.OtherHosts, "db-main") {
		t.Fatalf("unexpected other_hosts for db-main: %v", plan.OtherHosts)
	}

	// 2. Shared key detection across Include, .pub ref, symlink, Host * inheritance, and multi-alias block.
	webPlan, err := PlanRotate(tree, evalCtx, RotatePlanRequest{
		Alias:       "web-1",
		Type:        "rsa",
		Out:         filepath.Join(home, "custom keys", "id_web_custom"),
		OutSet:      true,
		UserHomeDir: homeFn,
		Now:         fixedRotateNow,
	})
	if err != nil {
		t.Fatalf("PlanRotate web-1 failed: %v", err)
	}
	if webPlan.KeyType != "rsa" || webPlan.PassphraseMode != "interactive" || !webPlan.CustomOut {
		t.Fatalf("unexpected custom plan: %+v", webPlan)
	}
	if !strings.Contains(webPlan.ConfigPlan.Diff(), `IdentityFile "`+filepath.Join(home, "custom keys", "id_web_custom")+`"`) {
		t.Fatalf("expected quoted spaced path in diff:\n%s", webPlan.ConfigPlan.Diff())
	}
	for _, wantOther := range []string{"web-inc", "web-2", "multi-1", "multi-2"} {
		if !slices.Contains(webPlan.OtherHosts, wantOther) {
			t.Fatalf("expected %q in other_hosts, got %v", wantOther, webPlan.OtherHosts)
		}
	}
	if symlinkCreated && !slices.Contains(webPlan.OtherHosts, "web-link") {
		t.Fatalf("expected symlinked host web-link in other_hosts, got %v", webPlan.OtherHosts)
	}
	if slices.Contains(webPlan.OtherHosts, "web-1") {
		t.Fatalf("other_hosts must exclude current alias: %v", webPlan.OtherHosts)
	}

	// 3. Multi-alias block requires --split; with --split works and lists sibling in other_hosts.
	if _, err := PlanRotate(tree, evalCtx, RotatePlanRequest{Alias: "multi-1", UserHomeDir: homeFn, Now: fixedRotateNow}); !hasErrCode(err, "multi_alias_block") {
		t.Fatalf("expected multi_alias_block, got %v", err)
	}
	splitPlan, err := PlanRotate(tree, evalCtx, RotatePlanRequest{Alias: "multi-1", Split: true, UserHomeDir: homeFn, Now: fixedRotateNow})
	if err != nil {
		t.Fatalf("PlanRotate multi-1 --split failed: %v", err)
	}
	if !slices.Contains(splitPlan.OtherHosts, "multi-2") {
		t.Fatalf("expected multi-2 in splitPlan.OtherHosts, got %v", splitPlan.OtherHosts)
	}

	// 4. Pub-only host sets OldKeyPath to nil.
	pubOnlyPlan, err := PlanRotate(tree, evalCtx, RotatePlanRequest{Alias: "pubonly-host", UserHomeDir: homeFn, Now: fixedRotateNow})
	if err != nil {
		t.Fatalf("PlanRotate pubonly-host failed: %v", err)
	}
	if pubOnlyPlan.OldKeyPath != nil || pubOnlyPlan.OldPublicKey.Path != pubOnlyPath {
		t.Fatalf("expected nil OldKeyPath for pub-only host, got %v / %s", pubOnlyPlan.OldKeyPath, pubOnlyPlan.OldPublicKey.Path)
	}

	// 5. Preflight error matrix.
	errCases := []struct {
		name     string
		req      RotatePlanRequest
		wantCode string
	}{
		{"empty alias", RotatePlanRequest{Alias: "", UserHomeDir: homeFn, Now: fixedRotateNow}, "invalid_usage"},
		{"flag alias", RotatePlanRequest{Alias: "-bad", UserHomeDir: homeFn, Now: fixedRotateNow}, "invalid_usage"},
		{"wildcard alias", RotatePlanRequest{Alias: "web-*", UserHomeDir: homeFn, Now: fixedRotateNow}, "invalid_usage"},
		{"invalid type", RotatePlanRequest{Alias: "db-main", Type: "dsa", UserHomeDir: homeFn, Now: fixedRotateNow}, "invalid_value"},
		{"empty explicit out", RotatePlanRequest{Alias: "db-main", Out: "", OutSet: true, UserHomeDir: homeFn, Now: fixedRotateNow}, "invalid_value"},
		{"control char out", RotatePlanRequest{Alias: "db-main", Out: "bad\npath", OutSet: true, UserHomeDir: homeFn, Now: fixedRotateNow}, "invalid_value"},
		{"missing host", RotatePlanRequest{Alias: "ghost", UserHomeDir: homeFn, Now: fixedRotateNow}, "host_not_found"},
		{"ambiguous host", RotatePlanRequest{Alias: "dup-host", UserHomeDir: homeFn, Now: fixedRotateNow}, "ambiguous_host"},
		{"wildcard block split", RotatePlanRequest{Alias: "wild-1", Split: true, UserHomeDir: homeFn, Now: fixedRotateNow}, "invalid_usage"},
		{"corrupt pub file", RotatePlanRequest{Alias: "corrupt-key-host", UserHomeDir: homeFn, Now: fixedRotateNow}, "invalid_value"},
		{"invalid port", RotatePlanRequest{Alias: "bad-port-host", UserHomeDir: homeFn, Now: fixedRotateNow}, "invalid_value"},
		{"file exists", RotatePlanRequest{Alias: "db-main", Out: existingTarget, OutSet: true, UserHomeDir: homeFn, Now: fixedRotateNow}, "file_exists"},
	}
	for _, tc := range errCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := PlanRotate(tree, evalCtx, tc.req); !hasErrCode(err, tc.wantCode) {
				t.Fatalf("got err=%v, want code=%q", err, tc.wantCode)
			}
		})
	}

	// 6. Hosts without a valid configured IdentityFile (plain, IdentityFile none, missing .pub) must fail with key_not_found
	// without silently guessing default ~/.ssh/id_ed25519.pub.
	cfg2Body := strings.Join([]string{
		"Host plain",
		"    HostName 10.0.9.1",
		"",
		"Host no-key-host",
		"    HostName 10.0.9.2",
		"    IdentityFile none",
		"",
		"Host missing-key-host",
		"    HostName 10.0.9.3",
		"    IdentityFile ~/.ssh/does_not_exist",
		"",
	}, "\n")
	home2, cfg2, _ := setupGenEnv(t, cfg2Body)
	writeSynthKeyPair(t, filepath.Join(home2, ".ssh", "id_ed25519"), 9, "default@ssh")
	tree2, err := sc.LoadFile(cfg2, sc.WithHomeDir(home2))
	if err != nil {
		t.Fatal(err)
	}
	for _, alias := range []string{"plain", "no-key-host", "missing-key-host"} {
		t.Run("no_key_"+alias, func(t *testing.T) {
			if _, err := PlanRotate(tree2, sc.EvalContext{HomeDir: home2, LocalUser: "alice"}, RotatePlanRequest{
				Alias:       alias,
				UserHomeDir: func() (string, error) { return home2, nil },
				Now:         fixedRotateNow,
			}); !hasErrCode(err, "key_not_found") {
				t.Fatalf("alias %s: expected key_not_found, got %v", alias, err)
			}
		})
	}
}

func TestExecuteRotateFullSuccessAlreadyAbsentSplitAndDryRun(t *testing.T) {
	// Include BOM, mixed CRLF/LF, trailing comment, and unknown directive to verify byte-for-byte lossless edit.
	rawCfg := "\xef\xbb\xbf# top comment\r\n" +
		"# sshc: tags=prod group=db desc=\"Primary DB\"\r\n" +
		"Host db-main\r\n" +
		"    HostName 10.0.0.5\r\n" +
		"    User deploy # keep comment\r\n" +
		"    IdentityFile ~/.ssh/id_old # old key\r\n" +
		"    XCustomDirective keep-me\r\n" +
		"\n" +
		"Host untouched\n" +
		"    HostName 10.0.0.9\n" +
		"    IdentityFile ~/.ssh/id_other\n"

	home, cfgPath, stateDir := setupGenEnv(t, rawCfg)
	oldPriv := filepath.Join(home, ".ssh", "id_old")
	oldPrivBytes, oldPubBytes := writeSynthKeyPair(t, oldPriv, 11, "old@db")
	writeSynthKeyPair(t, filepath.Join(home, ".ssh", "id_other"), 12, "other@host")

	tree, err := sc.LoadFile(cfgPath, sc.WithHomeDir(home))
	if err != nil {
		t.Fatal(err)
	}
	evalCtx := sc.EvalContext{HomeDir: home, LocalUser: "alice"}
	homeFn := func() (string, error) { return home, nil }

	plan, err := PlanRotate(tree, evalCtx, RotatePlanRequest{
		Alias:        "db-main",
		NoPassphrase: true,
		UserHomeDir:  homeFn,
		Now:          fixedRotateNow,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Dry-run must perform zero side effects (no keygen, no ssh, no revoke, no files, no backup).
	calledExternal := false
	dryRes, err := ExecuteRotate(context.Background(), plan, RotateExecRequest{
		NoPassphrase: true,
		DryRun:       true,
		RunKeygen: func(context.Context, []string, bool, io.Reader, io.Writer) ([]byte, error) {
			calledExternal = true
			return nil, nil
		},
		RunSSH: func(context.Context, []string, io.Reader, io.Writer) ([]byte, []byte, error) {
			calledExternal = true
			return nil, nil, nil
		},
		RunRevokeSession: func(context.Context, []string, RevokeTarget, bool) RevokeSessionResult {
			calledExternal = true
			return RevokeSessionResult{}
		},
	})
	if err != nil {
		t.Fatalf("dry-run failed: %v", err)
	}
	if calledExternal {
		t.Fatal("dry-run invoked external command")
	}
	if !dryRes.DryRun || dryRes.Changed || dryRes.StoppedAt != nil || dryRes.TestLogin != "skipped" || dryRes.Diff == "" {
		t.Fatalf("unexpected dry-run result: %+v", dryRes)
	}
	for _, st := range dryRes.Steps {
		if st.Status != "dry_run" {
			t.Fatalf("expected dry_run step status, got %+v", dryRes.Steps)
		}
	}
	if _, statErr := os.Stat(plan.NewKeyPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("dry-run created new key file: %v", statErr)
	}
	if gotCfg, _ := os.ReadFile(cfgPath); string(gotCfg) != rawCfg {
		t.Fatalf("dry-run mutated ssh_config")
	}
	if _, statErr := os.Stat(filepath.Join(stateDir, "sshc", "backups")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("dry-run created backup dir: %v", statErr)
	}

	// 2. Full 4-step rotation verifies strict order, ControlMaster bypass, lossless write, backup location, and old key preservation.
	var sequence []string
	var testArgs, revokeArgs []string
	sshCall := 0
	res, err := ExecuteRotate(context.Background(), plan, RotateExecRequest{
		NoPassphrase: true,
		JSONMode:     true,
		Verify:       hosts.VerifyOptions{Disabled: true},
		RunKeygen: fakeKeygenWriter(21, func(args []string, interactive bool) {
			sequence = append(sequence, "gen")
			if interactive {
				t.Errorf("expected non-interactive keygen with --no-passphrase")
			}
			// Verify ssh_config is NOT modified during step 1.
			if cur, _ := os.ReadFile(cfgPath); string(cur) != rawCfg {
				t.Errorf("ssh_config modified prematurely during gen")
			}
		}),
		RunSSH: func(_ context.Context, args []string, stdin io.Reader, _ io.Writer) ([]byte, []byte, error) {
			sshCall++
			if sshCall == 1 {
				sequence = append(sequence, "copy-install")
				if cur, _ := os.ReadFile(cfgPath); string(cur) != rawCfg {
					t.Errorf("ssh_config modified prematurely during copy-install")
				}
				data, _ := io.ReadAll(stdin)
				if !strings.HasPrefix(string(data), "ssh-ed25519 ") {
					t.Errorf("expected public key on stdin, got %q", string(data))
				}
				return []byte("SSHC_KEY_ADDED\n"), nil, nil
			}
			sequence = append(sequence, "copy-test")
			testArgs = append([]string(nil), args...)
			if cur, _ := os.ReadFile(cfgPath); string(cur) != rawCfg {
				t.Errorf("ssh_config modified prematurely during copy-test")
			}
			return nil, nil, nil
		},
		OnBeforeConfigCommit: func() {
			sequence = append(sequence, "config")
		},
		RunRevokeSession: func(_ context.Context, args []string, tgt RevokeTarget, force bool) RevokeSessionResult {
			sequence = append(sequence, "revoke")
			revokeArgs = append([]string(nil), args...)
			if force {
				t.Errorf("rotate must not pass force=true to revoke")
			}
			if tgt.PublicKey.Path != oldPriv+".pub" {
				t.Errorf("revoke targeted wrong key %q, want %q", tgt.PublicKey.Path, oldPriv+".pub")
			}
			// Verify ssh_config WAS already updated before step 4.
			cur, _ := os.ReadFile(cfgPath)
			if !strings.Contains(string(cur), "IdentityFile ~/.ssh/id_db-main_20261216") {
				t.Errorf("ssh_config not updated before revoke step:\n%s", string(cur))
			}
			return RevokeSessionResult{ReadyReached: true, Removed: 1}
		},
	})
	if err != nil {
		t.Fatalf("ExecuteRotate failed: %v", err)
	}

	wantSeq := []string{"gen", "copy-install", "copy-test", "config", "revoke"}
	if !reflect.DeepEqual(sequence, wantSeq) {
		t.Fatalf("step sequence = %v, want %v", sequence, wantSeq)
	}
	for _, required := range []string{"ControlMaster=no", "ControlPath=none", "ControlPersist=no", "IdentitiesOnly=yes", "PubkeyAuthentication=yes", "PasswordAuthentication=no", "KbdInteractiveAuthentication=no", "BatchMode=yes", plan.NewKeyPath} {
		if !slices.Contains(testArgs, required) {
			t.Errorf("test-login args missing %q: %v", required, testArgs)
		}
		if !slices.Contains(revokeArgs, required) {
			t.Errorf("revoke args missing %q: %v", required, revokeArgs)
		}
	}

	if !res.Changed || res.DryRun || !res.NewKeyGenerated || !res.NewKeyInstalled || res.TestLogin != "ok" || !res.ConfigUpdated || !res.OldKeyRevoked || res.OldKeyAlreadyAbsent || res.RevokedLines != 1 || res.StoppedAt != nil || res.ContinueHint != nil || len(res.ContinueCommands) != 0 {
		t.Fatalf("unexpected success result: %+v", res)
	}
	wantBackupRoot, err := safewrite.Canonical(filepath.Join(stateDir, "sshc", "backups"))
	if err != nil {
		t.Fatal(err)
	}
	if res.NewFingerprint == nil || *res.NewFingerprint == "" || res.Backup == nil || !safewrite.Under(wantBackupRoot, *res.Backup) {
		t.Fatalf("unexpected fingerprint/backup: fp=%v backup=%v wantUnder=%s", res.NewFingerprint, res.Backup, wantBackupRoot)
	}
	// Ensure no backup or leading-dot temp file landed in ~/.ssh.
	entries, _ := os.ReadDir(filepath.Join(home, ".ssh"))
	for _, ent := range entries {
		if strings.HasPrefix(ent.Name(), ".") || strings.Contains(ent.Name(), "backup") {
			t.Fatalf("unexpected temp/backup artifact in ~/.ssh: %s", ent.Name())
		}
	}
	// Verify lossless write: BOM, CRLF on touched block, trailing comment, unknown directive, and LF on untouched block all preserved.
	wantCfg := strings.Replace(rawCfg, "IdentityFile ~/.ssh/id_old # old key", "IdentityFile ~/.ssh/id_db-main_20261216 # old key", 1)
	gotCfg, _ := os.ReadFile(cfgPath)
	if string(gotCfg) != wantCfg {
		t.Fatalf("lossless config mismatch:\ngot:\n%q\nwant:\n%q", string(gotCfg), wantCfg)
	}
	// Old local private key & .pub must stay byte-for-byte untouched.
	if b, _ := os.ReadFile(oldPriv); !bytes.Equal(b, oldPrivBytes) {
		t.Fatalf("old private key was modified or deleted")
	}
	if b, _ := os.ReadFile(oldPriv + ".pub"); !bytes.Equal(b, oldPubBytes) {
		t.Fatalf("old public key was modified or deleted")
	}

	// 3. Already-absent old key on remote is idempotent success (exit 0) + interactive passphrase omits BatchMode=yes.
	treeAfter, err := sc.LoadFile(cfgPath, sc.WithHomeDir(home))
	if err != nil {
		t.Fatal(err)
	}
	plan2, err := PlanRotate(treeAfter, evalCtx, RotatePlanRequest{
		Alias:        "db-main",
		Out:          filepath.Join(home, ".ssh", "id_db_passphrase"),
		OutSet:       true,
		NoPassphrase: false,
		UserHomeDir:  homeFn,
		Now:          fixedRotateNow,
	})
	if err != nil {
		t.Fatal(err)
	}
	var passTestArgs, passRevokeArgs []string
	sshCall2 := 0
	ttyProber := terminal.NewProber(
		func(int) bool { return true },
		func(uintptr) bool { return false },
		nil,
		nil,
	)
	res2, err := ExecuteRotate(context.Background(), plan2, RotateExecRequest{
		NoPassphrase: false,
		Stdin:        &fakeFDReader{fd: 7},
		Prober:       ttyProber,
		Verify:       hosts.VerifyOptions{Disabled: true},
		RunKeygen:    fakeKeygenWriter(22, nil),
		RunSSH: func(_ context.Context, args []string, _ io.Reader, _ io.Writer) ([]byte, []byte, error) {
			sshCall2++
			if sshCall2 == 1 {
				return []byte("SSHC_KEY_ADDED\n"), nil, nil
			}
			passTestArgs = append([]string(nil), args...)
			return nil, nil, nil
		},
		RunRevokeSession: func(_ context.Context, args []string, _ RevokeTarget, _ bool) RevokeSessionResult {
			passRevokeArgs = append([]string(nil), args...)
			return RevokeSessionResult{ReadyReached: true, AlreadyAbsent: true}
		},
	})
	if err != nil {
		t.Fatalf("already_absent rotation failed: %v", err)
	}
	if res2.OldKeyRevoked || !res2.OldKeyAlreadyAbsent || res2.RevokedLines != 0 || res2.StoppedAt != nil {
		t.Fatalf("unexpected already_absent result: %+v", res2)
	}
	if slices.Contains(passTestArgs, "BatchMode=yes") || slices.Contains(passRevokeArgs, "BatchMode=yes") {
		t.Fatalf("interactive passphrase rotation must not force BatchMode=yes: test=%v revoke=%v", passTestArgs, passRevokeArgs)
	}

	// 4. Multi-alias --split execution splits only target alias, preserves org metadata, and keeps sibling untouched.
	splitCfg := "# sshc: tags=prod group=web desc=\"Shared web\"\nHost web-1 web-2\n    HostName 10.0.8.1\n    IdentityFile ~/.ssh/id_shared\n"
	homeSplit, cfgSplit, _ := setupGenEnv(t, splitCfg)
	writeSynthKeyPair(t, filepath.Join(homeSplit, ".ssh", "id_shared"), 23, "shared@web")
	treeSplit, err := sc.LoadFile(cfgSplit, sc.WithHomeDir(homeSplit))
	if err != nil {
		t.Fatal(err)
	}
	planSplit, err := PlanRotate(treeSplit, sc.EvalContext{HomeDir: homeSplit, LocalUser: "alice"}, RotatePlanRequest{
		Alias:        "web-1",
		NoPassphrase: true,
		Split:        true,
		UserHomeDir:  func() (string, error) { return homeSplit, nil },
		Now:          fixedRotateNow,
	})
	if err != nil {
		t.Fatal(err)
	}
	splitCall := 0
	resSplit, err := ExecuteRotate(context.Background(), planSplit, RotateExecRequest{
		NoPassphrase: true,
		JSONMode:     true,
		RunKeygen:    fakeKeygenWriter(24, nil),
		RunSSH: func(context.Context, []string, io.Reader, io.Writer) ([]byte, []byte, error) {
			splitCall++
			if splitCall == 1 {
				return []byte("SSHC_KEY_ADDED\n"), nil, nil
			}
			return nil, nil, nil
		},
		RunRevokeSession: func(context.Context, []string, RevokeTarget, bool) RevokeSessionResult {
			return RevokeSessionResult{ReadyReached: true, Removed: 1}
		},
	})
	if err != nil {
		t.Fatalf("split rotate failed: %v", err)
	}
	if !reflect.DeepEqual(resSplit.OtherHosts, []string{"web-2"}) {
		t.Fatalf("split other_hosts = %v, want [web-2]", resSplit.OtherHosts)
	}
	gotSplitCfg, _ := os.ReadFile(cfgSplit)
	splitText := string(gotSplitCfg)
	if !strings.Contains(splitText, "Host web-2\n    HostName 10.0.8.1\n    IdentityFile ~/.ssh/id_shared\n") {
		t.Fatalf("sibling block not preserved:\n%s", splitText)
	}
	if !strings.Contains(splitText, "# sshc: tags=prod group=web desc=\"Shared web\"\nHost web-1\n    HostName 10.0.8.1\n    IdentityFile ~/.ssh/id_web-1_20261216\n") {
		t.Fatalf("split block missing metadata or new IdentityFile:\n%s", splitText)
	}
}

func TestExecuteRotateStopAtEveryStepWithoutRollback(t *testing.T) {
	baseCfg := "Host db-main\n    HostName 10.0.0.5\n    User deploy\n    IdentityFile ~/.ssh/id_old\n"

	newEnv := func(t *testing.T) (home, cfgPath string, plan *RotatePlan) {
		t.Helper()
		home, cfgPath, _ = setupGenEnv(t, baseCfg)
		writeSynthKeyPair(t, filepath.Join(home, ".ssh", "id_old"), 31, "old@db")
		tree, err := sc.LoadFile(cfgPath, sc.WithHomeDir(home))
		if err != nil {
			t.Fatal(err)
		}
		plan, err = PlanRotate(tree, sc.EvalContext{HomeDir: home, LocalUser: "alice"}, RotatePlanRequest{
			Alias:        "db-main",
			NoPassphrase: true,
			UserHomeDir:  func() (string, error) { return home, nil },
			Now:          fixedRotateNow,
		})
		if err != nil {
			t.Fatal(err)
		}
		return home, cfgPath, plan
	}

	t.Run("stop at gen (keygen_failed)", func(t *testing.T) {
		_, cfgPath, plan := newEnv(t)
		res, err := ExecuteRotate(context.Background(), plan, RotateExecRequest{
			NoPassphrase: true,
			JSONMode:     true,
			RunKeygen: func(context.Context, []string, bool, io.Reader, io.Writer) ([]byte, error) {
				return []byte("bad keygen"), errors.New("exit status 1")
			},
		})
		if !hasErrCode(err, "keygen_failed") {
			t.Fatalf("expected keygen_failed, got %v", err)
		}
		if res == nil || res.StoppedAt == nil || *res.StoppedAt != RotateStepGen || res.NewKeyGenerated || res.ConfigUpdated || len(res.ContinueCommands) == 0 {
			t.Fatalf("unexpected gen failure result: %+v", res)
		}
		if got, _ := os.ReadFile(cfgPath); string(got) != baseCfg {
			t.Fatal("config modified on gen failure")
		}
	})

	t.Run("stop at copy before install (unreachable)", func(t *testing.T) {
		_, cfgPath, plan := newEnv(t)
		res, err := ExecuteRotate(context.Background(), plan, RotateExecRequest{
			NoPassphrase: true,
			JSONMode:     true,
			RunKeygen:    fakeKeygenWriter(32, nil),
			RunSSH: func(context.Context, []string, io.Reader, io.Writer) ([]byte, []byte, error) {
				return nil, []byte("ssh: connect to host 10.0.0.5 port 22: Connection refused\n"), errors.New("exit status 255")
			},
		})
		if !hasErrCode(err, "unreachable") {
			t.Fatalf("expected unreachable, got %v", err)
		}
		if res == nil || res.StoppedAt == nil || *res.StoppedAt != RotateStepCopy || !res.NewKeyGenerated || res.NewKeyInstalled || res.ConfigUpdated {
			t.Fatalf("unexpected copy unreachable result: %+v", res)
		}
		if _, statErr := os.Stat(plan.NewKeyPath); statErr != nil {
			t.Fatalf("new key should remain on disk: %v", statErr)
		}
		if got, _ := os.ReadFile(cfgPath); string(got) != baseCfg {
			t.Fatal("config modified on copy failure")
		}
		if len(res.ContinueCommands) != 2 || !strings.Contains(res.ContinueCommands[0], "sshc key copy") || !strings.Contains(res.ContinueCommands[1], "sshc key revoke") {
			t.Fatalf("unexpected continue commands: %v", res.ContinueCommands)
		}
	})

	t.Run("stop at copy remote Windows unsupported", func(t *testing.T) {
		_, _, plan := newEnv(t)
		_, err := ExecuteRotate(context.Background(), plan, RotateExecRequest{
			NoPassphrase: true,
			JSONMode:     true,
			RunKeygen:    fakeKeygenWriter(33, nil),
			RunSSH: func(context.Context, []string, io.Reader, io.Writer) ([]byte, []byte, error) {
				return []byte("SSHC_REMOTE_WINDOWS\n"), nil, errors.New("exit status 1")
			},
		})
		var ke *Error
		if !errors.As(err, &ke) || ke.Code != "key_copy_failed" || ke.Detail != RemoteWindowsUnsupportedDetail {
			t.Fatalf("expected remote windows key_copy_failed, got %v", err)
		}
	})

	t.Run("stop at copy after install (test_login_failed)", func(t *testing.T) {
		_, cfgPath, plan := newEnv(t)
		sshCall := 0
		revokeCalled := false
		res, err := ExecuteRotate(context.Background(), plan, RotateExecRequest{
			NoPassphrase: true,
			JSONMode:     true,
			RunKeygen:    fakeKeygenWriter(34, nil),
			RunSSH: func(context.Context, []string, io.Reader, io.Writer) ([]byte, []byte, error) {
				sshCall++
				if sshCall == 1 {
					return []byte("SSHC_KEY_ADDED\n"), nil, nil
				}
				return nil, []byte("Permission denied (publickey).\n"), errors.New("exit status 255")
			},
			RunRevokeSession: func(context.Context, []string, RevokeTarget, bool) RevokeSessionResult {
				revokeCalled = true
				return RevokeSessionResult{}
			},
		})
		if !hasErrCode(err, "test_login_failed") {
			t.Fatalf("expected test_login_failed, got %v", err)
		}
		if revokeCalled {
			t.Fatal("revoke must not run after test_login_failed")
		}
		if res == nil || res.StoppedAt == nil || *res.StoppedAt != RotateStepCopy || !res.NewKeyGenerated || !res.NewKeyInstalled || res.TestLogin != "failed" || res.ConfigUpdated || res.OldKeyRevoked {
			t.Fatalf("unexpected test_login_failed result: %+v", res)
		}
		if got, _ := os.ReadFile(cfgPath); string(got) != baseCfg {
			t.Fatal("ssh_config must remain untouched after test_login_failed")
		}
		if len(res.ContinueCommands) != 3 || !strings.Contains(res.ContinueCommands[1], "sshc set db-main IdentityFile") {
			t.Fatalf("unexpected continue commands: %v", res.ContinueCommands)
		}
	})

	t.Run("stop at config (concurrent_modification)", func(t *testing.T) {
		_, cfgPath, plan := newEnv(t)
		externalEdit := baseCfg + "\n# external change\n"
		revokeCalled := false
		sshCall := 0
		res, err := ExecuteRotate(context.Background(), plan, RotateExecRequest{
			NoPassphrase: true,
			JSONMode:     true,
			RunKeygen:    fakeKeygenWriter(35, nil),
			RunSSH: func(context.Context, []string, io.Reader, io.Writer) ([]byte, []byte, error) {
				sshCall++
				if sshCall == 1 {
					return []byte("SSHC_KEY_ADDED\n"), nil, nil
				}
				return nil, nil, nil
			},
			OnBeforeConfigCommit: func() {
				_ = os.WriteFile(cfgPath, []byte(externalEdit), 0600)
			},
			RunRevokeSession: func(context.Context, []string, RevokeTarget, bool) RevokeSessionResult {
				revokeCalled = true
				return RevokeSessionResult{}
			},
		})
		if !hasErrCode(err, "concurrent_modification") {
			t.Fatalf("expected concurrent_modification, got %v", err)
		}
		if revokeCalled {
			t.Fatal("revoke must not run after config failure")
		}
		if res == nil || res.StoppedAt == nil || *res.StoppedAt != RotateStepConfig || !res.NewKeyGenerated || !res.NewKeyInstalled || res.TestLogin != "ok" || res.ConfigUpdated || res.OldKeyRevoked {
			t.Fatalf("unexpected config failure result: %+v", res)
		}
		if got, _ := os.ReadFile(cfgPath); string(got) != externalEdit {
			t.Fatal("external modification was overwritten")
		}
		if len(res.ContinueCommands) != 2 || !strings.Contains(res.ContinueCommands[0], "sshc set db-main IdentityFile") || !strings.Contains(res.ContinueCommands[1], "sshc key revoke db-main --key") {
			t.Fatalf("unexpected continue commands: %v", res.ContinueCommands)
		}
	})

	t.Run("stop at revoke (unreachable, self_lockout, key_revoke_failed, ssh_not_found)", func(t *testing.T) {
		cases := []struct {
			name     string
			sess     RevokeSessionResult
			wantCode string
		}{
			{"unreachable", RevokeSessionResult{Stderr: "ssh: connect to host 10.0.0.5: Connection timed out\n", Err: errors.New("exit 255")}, "unreachable"},
			{"self_lockout", RevokeSessionResult{ReadyReached: true, UsedForConnection: true, Aborted: true}, "self_lockout"},
			{"key_revoke_failed", RevokeSessionResult{ReadyReached: true, Stderr: "cannot read authorized_keys\n", Err: errors.New("exit 1")}, "key_revoke_failed"},
			{"ssh_not_found", RevokeSessionResult{Err: exec.ErrNotFound}, "ssh_not_found"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, cfgPath, plan := newEnv(t)
				sshCall := 0
				res, err := ExecuteRotate(context.Background(), plan, RotateExecRequest{
					NoPassphrase: true,
					JSONMode:     true,
					RunKeygen:    fakeKeygenWriter(36, nil),
					RunSSH: func(context.Context, []string, io.Reader, io.Writer) ([]byte, []byte, error) {
						sshCall++
						if sshCall == 1 {
							return []byte("SSHC_KEY_ADDED\n"), nil, nil
						}
						return nil, nil, nil
					},
					RunRevokeSession: func(context.Context, []string, RevokeTarget, bool) RevokeSessionResult {
						return tc.sess
					},
				})
				if !hasErrCode(err, tc.wantCode) {
					t.Fatalf("got err=%v, want %q", err, tc.wantCode)
				}
				if res == nil || res.StoppedAt == nil || *res.StoppedAt != RotateStepRevoke || !res.ConfigUpdated || res.Backup == nil || res.OldKeyRevoked {
					t.Fatalf("unexpected revoke failure result: %+v", res)
				}
				if got, _ := os.ReadFile(cfgPath); !strings.Contains(string(got), "id_db-main_20261216") {
					t.Fatalf("config update should remain committed when revoke fails")
				}
				if len(res.ContinueCommands) != 1 || !strings.Contains(res.ContinueCommands[0], "sshc key revoke db-main --key") {
					t.Fatalf("unexpected continue commands: %v", res.ContinueCommands)
				}
			})
		}
	})
}

func hasErrCode(err error, code string) bool {
	var ke *Error
	return errors.As(err, &ke) && ke.Code == code
}
