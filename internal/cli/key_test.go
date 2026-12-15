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

	// 1. key gen without --no-passphrase in --json -> tty_required (exit 2), ANSI-free stdout-only.
	out, diag, code := runKeyCLI([]string{"--json", "--color=always", "key", "gen", "db-main"}, home, stateDir, map[string]string{"SSHC_LANG": "zh-CN", "CLICOLOR_FORCE": "1"}, nil, nonTTY, keyHooks{runKeygen: fakeGen})
	if code != 2 || diag != "" || strings.Contains(out, "\x1b") || !strings.Contains(out, `"tty_required"`) || !strings.Contains(out, "--no-passphrase") {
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

	// 4. Re-running key gen hits identity_conflict (exit 5); with --force hits file_exists (exit 5).
	outIC, diagIC, code := runKeyCLI([]string{"--json", "key", "gen", "db-main", "--out", filepath.Join(sshDir, "id_other"), "--no-passphrase"}, home, stateDir, nil, nil, nonTTY, keyHooks{runKeygen: fakeGen})
	if code != 5 || diagIC != "" || !strings.Contains(outIC, `"identity_conflict"`) {
		t.Fatalf("identity_conflict: code=%d out=%q diag=%q", code, outIC, diagIC)
	}
	outFE, _, code := runKeyCLI([]string{"--json", "key", "gen", "db-main", "--force", "--no-passphrase"}, home, stateDir, nil, nil, nonTTY, keyHooks{runKeygen: fakeGen})
	if code != 5 || !strings.Contains(outFE, `"file_exists"`) {
		t.Fatalf("file_exists: code=%d out=%q", code, outFE)
	}

	// 5. key gen with --config rejected -> usage_error (exit 2).
	outCfg, _, code := runKeyCLI([]string{"--json", "--config", cfgPath, "key", "gen", "db-main", "--no-passphrase"}, home, stateDir, nil, nil, nonTTY, keyHooks{runKeygen: fakeGen})
	if code != 2 || !strings.Contains(outCfg, `"usage_error"`) {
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
