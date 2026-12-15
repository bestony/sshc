package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bestony/sshc/internal/sshkey"
	"github.com/bestony/sshc/internal/terminal"
	"github.com/bestony/sshc/internal/ui"
)

func runKeyCLI(
	args []string,
	home, stateDir string,
	env map[string]string,
	stdin io.Reader,
	prober terminal.Prober,
	hooks keyHooks,
) (string, string, int) {
	var out, diag bytes.Buffer
	mergedEnv := map[string]string{
		"XDG_STATE_HOME":  stateDir,
		"XDG_CONFIG_HOME": filepath.Join(home, ".config"),
	}
	for k, v := range env {
		mergedEnv[k] = v
	}
	if stdin == nil {
		stdin = strings.NewReader("")
	}
	code := runWithConfig(args, &out, &diag, runConfig{
		stdin:       stdin,
		getenv:      mapEnv(mergedEnv),
		userHomeDir: func() (string, error) { return home, nil },
		streamOpts:  ui.StreamOptions{Prober: prober, GOOS: "linux"},
		keyHooks:    hooks,
	})
	return out.String(), diag.String(), code
}

func TestKeyCLIGenAndCopyBilingualColorJSONAndExitCodes(t *testing.T) {
	home := t.TempDir()
	stateDir := filepath.Join(home, "state")
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_STATE_HOME", stateDir)

	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(sshDir, "config")
	if err := os.WriteFile(cfgPath, []byte("Host db-main\n    HostName db.internal\n    User admin\n"), 0600); err != nil {
		t.Fatal(err)
	}

	nonTTY := terminal.NewProber(func(int) bool { return false }, func(uintptr) bool { return false }, nil, nil)
	fakeGen := func(_ context.Context, args []string, _ bool, _ io.Reader, _ io.Writer) ([]byte, error) {
		var outPath string
		for i := 0; i < len(args)-1; i++ {
			if args[i] == "-f" {
				outPath = args[i+1]
				break
			}
		}
		if err := os.WriteFile(outPath, []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nsynth\n-----END OPENSSH PRIVATE KEY-----\n"), 0600); err != nil {
			return nil, err
		}
		if err := os.WriteFile(outPath+".pub", []byte("ssh-ed25519 "+synthKey(88)+" dev@host\n"), 0644); err != nil {
			return nil, err
		}
		return nil, nil
	}

	// 1. key gen without --no-passphrase in --json -> tty_required (exit 1), ANSI-free stdout-only.
	out, diag, code := runKeyCLI([]string{"--json", "--color=always", "key", "gen", "db-main"}, home, stateDir, map[string]string{"SSHC_LANG": "zh-CN", "CLICOLOR_FORCE": "1"}, nil, nonTTY, keyHooks{runKeygen: fakeGen})
	if code != 1 || diag != "" || strings.Contains(out, "\x1b") || !strings.Contains(out, `"tty_required"`) || !strings.Contains(out, "--no-passphrase") {
		t.Fatalf("tty_required failed: code=%d out=%q diag=%q", code, out, diag)
	}

	// 2. key gen --dry-run in EN and ZH.
	outEN, diagEN, code := runKeyCLI([]string{"--lang", "en", "key", "gen", "db-main", "--no-passphrase", "--dry-run"}, home, stateDir, nil, nil, nonTTY, keyHooks{runKeygen: fakeGen})
	if code != 0 || diagEN != "" || !strings.Contains(outEN, "Would create") || !strings.Contains(outEN, "Dry run") {
		t.Fatalf("key gen dry-run en: code=%d out=%q diag=%q", code, outEN, diagEN)
	}
	outZH, _, code := runKeyCLI([]string{"--lang", "zh-CN", "key", "gen", "db-main", "--no-passphrase", "--dry-run"}, home, stateDir, nil, nil, nonTTY, keyHooks{runKeygen: fakeGen})
	if code != 0 || !strings.Contains(outZH, "将生成密钥") || !strings.Contains(outZH, "预览完成") {
		t.Fatalf("key gen dry-run zh: code=%d out=%q", code, outZH)
	}

	// 3. key gen --no-passphrase --json succeeds and returns full JSON schema.
	outGen, diagGen, code := runKeyCLI([]string{"--output", "json", "--color=always", "key", "gen", "db-main", "--no-passphrase"}, home, stateDir, nil, nil, nonTTY, keyHooks{runKeygen: fakeGen})
	if code != 0 || diagGen != "" || strings.Contains(outGen, "\x1b") {
		t.Fatalf("key gen json: code=%d out=%q diag=%q", code, outGen, diagGen)
	}
	var genEnv struct {
		Schema  string           `json:"schema"`
		Command string           `json:"command"`
		OK      bool             `json:"ok"`
		Data    sshkey.GenResult `json:"data"`
	}
	if err := json.Unmarshal([]byte(outGen), &genEnv); err != nil || genEnv.Schema != "sshc/v1" || genEnv.Command != "key gen" || !genEnv.OK || !genEnv.Data.Changed || genEnv.Data.Fingerprint == nil {
		t.Fatalf("bad key gen json: %v %s", err, outGen)
	}

	// 4. Re-running key gen hits identity_conflict (exit 1); with --force hits file_exists (exit 1).
	outIC, diagIC, code := runKeyCLI([]string{"--json", "key", "gen", "db-main", "--out", filepath.Join(sshDir, "id_other"), "--no-passphrase"}, home, stateDir, nil, nil, nonTTY, keyHooks{runKeygen: fakeGen})
	if code != 1 || diagIC != "" || !strings.Contains(outIC, `"identity_conflict"`) {
		t.Fatalf("identity_conflict: code=%d out=%q diag=%q", code, outIC, diagIC)
	}
	outFE, _, code := runKeyCLI([]string{"--json", "key", "gen", "db-main", "--force", "--no-passphrase"}, home, stateDir, nil, nil, nonTTY, keyHooks{runKeygen: fakeGen})
	if code != 1 || !strings.Contains(outFE, `"file_exists"`) {
		t.Fatalf("file_exists: code=%d out=%q", code, outFE)
	}

	// 5. key gen with --config rejected -> invalid_usage (exit 2).
	outCfg, _, code := runKeyCLI([]string{"--json", "--config", cfgPath, "key", "gen", "db-main", "--no-passphrase"}, home, stateDir, nil, nil, nonTTY, keyHooks{runKeygen: fakeGen})
	if code != 2 || !strings.Contains(outCfg, `"invalid_usage"`) {
		t.Fatalf("--config on key gen: code=%d out=%q", code, outCfg)
	}

	// 6. key copy --dry-run and real copy JSON/text + test_login_failed (exit 1) + ssh_not_found (127).
	step := 0
	fakeSSHOK := func(_ context.Context, _ []string, _ io.Reader, _ io.Writer) ([]byte, []byte, error) {
		step++
		if step == 1 {
			return []byte("SSHC_KEY_ADDED\n"), nil, nil
		}
		return nil, nil, nil
	}
	outCopy, diagCopy, code := runKeyCLI([]string{"--json", "key", "copy", "db-main"}, home, stateDir, nil, nil, nonTTY, keyHooks{runSSH: fakeSSHOK})
	if code != 0 || diagCopy != "" || !strings.Contains(outCopy, `"command":"key copy"`) || !strings.Contains(outCopy, `"installed":true`) || !strings.Contains(outCopy, `"test_login":"ok"`) {
		t.Fatalf("key copy json: code=%d out=%q diag=%q", code, outCopy, diagCopy)
	}

	outCopyEN, _, code := runKeyCLI([]string{"--lang", "en", "key", "copy", "db-main", "--dry-run"}, home, stateDir, nil, nil, nonTTY, keyHooks{runSSH: fakeSSHOK})
	if code != 0 || !strings.Contains(outCopyEN, "Would install") {
		t.Fatalf("key copy dry-run en: code=%d out=%q", code, outCopyEN)
	}

	// test_login_failed (exit 1).
	stepFail := 0
	fakeSSHFailLogin := func(_ context.Context, _ []string, _ io.Reader, _ io.Writer) ([]byte, []byte, error) {
		stepFail++
		if stepFail == 1 {
			return []byte("SSHC_KEY_PRESENT\n"), nil, nil
		}
		return nil, []byte("Permission denied"), errors.New("exit 255")
	}
	outTLF, diagTLF, code := runKeyCLI([]string{"--json", "--lang", "zh-CN", "key", "copy", "db-main"}, home, stateDir, nil, nil, nonTTY, keyHooks{runSSH: fakeSSHFailLogin})
	if code != 1 || diagTLF != "" || !strings.Contains(outTLF, `"test_login_failed"`) || !strings.Contains(outTLF, "公钥已部署") {
		t.Fatalf("test_login_failed: code=%d out=%q diag=%q", code, outTLF, diagTLF)
	}

	// ssh_not_found (exit 127).
	fakeSSHMissing := func(context.Context, []string, io.Reader, io.Writer) ([]byte, []byte, error) {
		return nil, nil, &sshkey.Error{Code: "ssh_not_found", Detail: "ssh"}
	}
	outSNF, _, code := runKeyCLI([]string{"--json", "key", "copy", "db-main"}, home, stateDir, nil, nil, nonTTY, keyHooks{runSSH: fakeSSHMissing})
	if code != 127 || !strings.Contains(outSNF, `"ssh_not_found"`) {
		t.Fatalf("ssh_not_found: code=%d out=%q", code, outSNF)
	}
}

func TestKeyCLIUnifiedErrorAndExitCodes(t *testing.T) {
	home := t.TempDir()
	stateDir := filepath.Join(home, "state")
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_STATE_HOME", stateDir)

	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(sshDir, "config")
	cfgBody := strings.Join([]string{
		"Host db-main",
		"    HostName db.internal",
		"    User admin",
		"Host dup",
		"    HostName 10.0.0.1",
		"Host dup",
		"    HostName 10.0.0.2",
		"Host a b",
		"    HostName 10.0.0.3",
		"Host app-1 app-*",
		"    HostName 10.0.0.4",
		"",
	}, "\n")
	if err := os.WriteFile(cfgPath, []byte(cfgBody), 0600); err != nil {
		t.Fatal(err)
	}
	privOnlyPath := filepath.Join(sshDir, "id_priv_only")
	if err := os.WriteFile(privOnlyPath, []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nsynth\n-----END OPENSSH PRIVATE KEY-----\n"), 0600); err != nil {
		t.Fatal(err)
	}

	nonTTY := terminal.NewProber(func(int) bool { return false }, func(uintptr) bool { return false }, nil, nil)
	mintty := terminal.NewProber(func(int) bool { return false }, func(fd uintptr) bool { return fd == 778 }, nil, nil)
	fakeGen := func(_ context.Context, args []string, _ bool, _ io.Reader, _ io.Writer) ([]byte, error) {
		var outPath string
		for i := 0; i < len(args)-1; i++ {
			if args[i] == "-f" {
				outPath = args[i+1]
				break
			}
		}
		if err := os.WriteFile(outPath, []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nsynth\n-----END OPENSSH PRIVATE KEY-----\n"), 0600); err != nil {
			return nil, err
		}
		if err := os.WriteFile(outPath+".pub", []byte("ssh-ed25519 "+synthKey(89)+" dev@host\n"), 0644); err != nil {
			return nil, err
		}
		return nil, nil
	}

	// 1. host_not_found (1), ambiguous_host (1), multi_alias_block (1), key_not_found (1), invalid_usage (2), invalid_value (2).
	cases := []struct {
		name     string
		args     []string
		wantCode string
		wantExit int
	}{
		{"gen_host_not_found", []string{"key", "gen", "missing", "--no-passphrase"}, "host_not_found", 1},
		{"copy_host_not_found", []string{"key", "copy", "missing"}, "host_not_found", 1},
		{"gen_ambiguous_host", []string{"key", "gen", "dup", "--no-passphrase"}, "ambiguous_host", 1},
		{"copy_ambiguous_host", []string{"key", "copy", "dup"}, "ambiguous_host", 1},
		{"gen_multi_alias_block", []string{"key", "gen", "a", "--no-passphrase"}, "multi_alias_block", 1},
		{"copy_key_not_found", []string{"key", "copy", "db-main"}, "key_not_found", 1},
		{"unknown_subcmd", []string{"key", "bogus"}, "invalid_usage", 2},
		{"gen_missing_arg", []string{"key", "gen"}, "invalid_usage", 2},
		{"copy_missing_arg", []string{"key", "copy"}, "invalid_usage", 2},
		{"gen_wildcard_split", []string{"key", "gen", "app-1", "--split", "--no-passphrase"}, "invalid_usage", 2},
		{"gen_unknown_flag", []string{"key", "gen", "--nope"}, "invalid_usage", 2},
		{"gen_bad_type", []string{"key", "gen", "db-main", "--type", "dsa", "--no-passphrase"}, "invalid_value", 2},
		{"copy_bad_timeout", []string{"key", "copy", "db-main", "--timeout", "bad"}, "invalid_value", 2},
		{"copy_private_key_as_pub", []string{"key", "copy", "db-main", "--key", privOnlyPath}, "invalid_value", 2},
	}
	for _, tc := range cases {
		for _, lang := range []string{"en", "zh-CN"} {
			jArgs := append([]string{"--json", "--lang", lang}, tc.args...)
			out, diag, code := runKeyCLI(jArgs, home, stateDir, nil, nil, nonTTY, keyHooks{runKeygen: fakeGen})
			if code != tc.wantExit || diag != "" || !strings.Contains(out, `"code":"`+tc.wantCode+`"`) {
				t.Fatalf("%s (%s json): code=%d want=%d out=%q diag=%q", tc.name, lang, code, tc.wantExit, out, diag)
			}
			tArgs := append([]string{"--lang", lang}, tc.args...)
			_, tDiag, tCode := runKeyCLI(tArgs, home, stateDir, nil, nil, nonTTY, keyHooks{runKeygen: fakeGen})
			if tCode != tc.wantExit || tDiag == "" {
				t.Fatalf("%s (%s text): code=%d want=%d diag=%q", tc.name, lang, tCode, tc.wantExit, tDiag)
			}
		}
	}

	// Mintty tty_required also exits 1.
	minttyIn := &fakeTermReader{Reader: strings.NewReader(""), fd: 778}
	_, mDiag, mCode := runKeyCLI([]string{"--lang", "en", "key", "gen", "db-main"}, home, stateDir, nil, minttyIn, mintty, keyHooks{runKeygen: fakeGen})
	if mCode != 1 || !strings.Contains(mDiag, "winpty") {
		t.Fatalf("mintty tty_required: code=%d diag=%q", mCode, mDiag)
	}

	// 2. Concurrent modification during key gen -> concurrent_modification (exit 1), generated key preserved & reported.
	concKeyPath := filepath.Join(sshDir, "id_conc_cli")
	external := cfgBody + "# concurrent edit\n"
	concGen := func(ctx context.Context, args []string, interactive bool, stdin io.Reader, stderr io.Writer) ([]byte, error) {
		if _, err := fakeGen(ctx, args, interactive, stdin, stderr); err != nil {
			return nil, err
		}
		if err := os.WriteFile(cfgPath, []byte(external), 0600); err != nil {
			return nil, err
		}
		return nil, nil
	}
	outConc, diagConc, codeConc := runKeyCLI([]string{"--json", "--lang", "zh-CN", "key", "gen", "db-main", "--out", concKeyPath, "--no-passphrase"}, home, stateDir, nil, nil, nonTTY, keyHooks{runKeygen: concGen})
	if codeConc != 1 || diagConc != "" || !strings.Contains(outConc, `"code":"concurrent_modification"`) || !strings.Contains(outConc, "id_conc_cli") {
		t.Fatalf("key gen concurrent_modification: code=%d out=%q diag=%q", codeConc, outConc, diagConc)
	}
	if _, err := os.Stat(concKeyPath); err != nil {
		t.Fatalf("generated key should be preserved on concurrent_modification: %v", err)
	}
	if got, _ := os.ReadFile(cfgPath); string(got) != external {
		t.Fatalf("external ssh_config edit lost: got=%q", string(got))
	}

	// 3. Read failure: syntax error (read_failed, exit 1, file & line number in message) and directory as pubkey.
	badHome := t.TempDir()
	badSSH := filepath.Join(badHome, ".ssh")
	if err := os.MkdirAll(badSSH, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(badSSH, "config"), []byte("Host \"broken\n    HostName 10.0.0.1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "zh-CN"} {
		outSyn, diagSyn, codeSyn := runKeyCLI([]string{"--json", "--lang", lang, "key", "gen", "db-main", "--no-passphrase"}, badHome, stateDir, nil, nil, nonTTY, keyHooks{runKeygen: fakeGen})
		if codeSyn != 1 || diagSyn != "" || !strings.Contains(outSyn, `"code":"read_failed"`) || !strings.Contains(outSyn, "config:1:") {
			t.Fatalf("key gen syntax read_failed (%s): code=%d out=%q diag=%q", lang, codeSyn, outSyn, diagSyn)
		}
	}
	outDirPub, diagDirPub, codeDirPub := runKeyCLI([]string{"--json", "key", "copy", "db-main", "--key", sshDir}, home, stateDir, nil, nil, nonTTY, keyHooks{})
	if codeDirPub != 1 || diagDirPub != "" || !strings.Contains(outDirPub, `"code":"read_failed"`) {
		t.Fatalf("key copy dir read_failed: code=%d out=%q diag=%q", codeDirPub, outDirPub, diagDirPub)
	}

	// 4. Write failure: state backup path blocked by regular file -> write_failed (exit 1).
	blockingState := filepath.Join(home, "state-as-file")
	if err := os.WriteFile(blockingState, []byte("not-a-dir"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_STATE_HOME", blockingState)
	outWF, diagWF, codeWF := runKeyCLI([]string{"--json", "key", "gen", "db-main", "--out", filepath.Join(sshDir, "id_wf"), "--no-passphrase"}, home, blockingState, nil, nil, nonTTY, keyHooks{runKeygen: fakeGen})
	if codeWF != 1 || diagWF != "" || !strings.Contains(outWF, `"code":"write_failed"`) {
		t.Fatalf("key gen write_failed: code=%d out=%q diag=%q", codeWF, outWF, diagWF)
	}

	// 5. Missing ssh-keygen -> ssh_keygen_not_found (exit 127).
	missingKeygen := func(context.Context, []string, bool, io.Reader, io.Writer) ([]byte, error) {
		return nil, &sshkey.Error{Code: "ssh_keygen_not_found", Detail: "ssh-keygen"}
	}
	outKNF, diagKNF, codeKNF := runKeyCLI([]string{"--json", "key", "gen", "db-main", "--out", filepath.Join(sshDir, "id_miss"), "--no-passphrase"}, home, stateDir, nil, nil, nonTTY, keyHooks{runKeygen: missingKeygen})
	if codeKNF != 127 || diagKNF != "" || !strings.Contains(outKNF, `"code":"ssh_keygen_not_found"`) {
		t.Fatalf("ssh_keygen_not_found: code=%d out=%q diag=%q", codeKNF, outKNF, diagKNF)
	}
}
