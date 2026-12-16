package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bestony/sshc/internal/safewrite"
	"github.com/bestony/sshc/internal/schema"
	"github.com/bestony/sshc/internal/sshagent"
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

	// 5. key gen with --config writes to the custom config file.
	customGenCfg := filepath.Join(home, "custom_key_gen_cfg")
	if err := os.WriteFile(customGenCfg, []byte("Host custom-db\n    HostName 10.9.0.1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	outCfg, diagCfg, code := runKeyCLI([]string{"--json", "--config", customGenCfg, "key", "gen", "custom-db", "--out", filepath.Join(sshDir, "id_custom_db"), "--no-passphrase", "--no-verify"}, home, stateDir, nil, nil, nonTTY, keyHooks{runKeygen: fakeGen})
	if code != 0 || diagCfg != "" || !strings.Contains(outCfg, `"changed":true`) {
		t.Fatalf("--config on key gen: code=%d out=%q diag=%q", code, outCfg, diagCfg)
	}
	if data, err := os.ReadFile(customGenCfg); err != nil || !strings.Contains(string(data), "IdentityFile") {
		t.Fatalf("customGenCfg missing IdentityFile: err=%v data=%q", err, string(data))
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

func runKeyLsCLI(
	args []string,
	home, stateDir string,
	env map[string]string,
	agentOpts sshagent.ListOptions,
	goos string,
) (string, string, int) {
	var out, diag bytes.Buffer
	mergedEnv := map[string]string{
		"XDG_STATE_HOME":  stateDir,
		"XDG_CONFIG_HOME": filepath.Join(home, ".config"),
	}
	for k, v := range env {
		mergedEnv[k] = v
	}
	if goos == "" {
		goos = "linux"
	}
	nonTTY := terminal.NewProber(func(int) bool { return false }, func(uintptr) bool { return false }, nil, nil)
	code := runWithConfig(args, &out, &diag, runConfig{
		stdin:         strings.NewReader(""),
		getenv:        mapEnv(mergedEnv),
		userHomeDir:   func() (string, error) { return home, nil },
		streamOpts:    ui.StreamOptions{Prober: nonTTY, GOOS: goos},
		agentListOpts: agentOpts,
	})
	return out.String(), diag.String(), code
}

func synthEd25519PubBlob(t *testing.T) ([]byte, string) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var blob []byte
	blob = binary.BigEndian.AppendUint32(blob, uint32(len("ssh-ed25519")))
	blob = append(blob, "ssh-ed25519"...)
	blob = binary.BigEndian.AppendUint32(blob, uint32(len(pub)))
	blob = append(blob, pub...)
	return blob, "ssh-ed25519 " + base64.StdEncoding.EncodeToString(blob)
}

func synthRSAPubBlob(t *testing.T, bits int) ([]byte, string) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	appendMP := func(dst []byte, v *big.Int) []byte {
		raw := v.Bytes()
		if len(raw) > 0 && raw[0]&0x80 != 0 {
			dst = binary.BigEndian.AppendUint32(dst, uint32(len(raw)+1))
			dst = append(dst, 0x00)
			return append(dst, raw...)
		}
		dst = binary.BigEndian.AppendUint32(dst, uint32(len(raw)))
		return append(dst, raw...)
	}
	var blob []byte
	blob = binary.BigEndian.AppendUint32(blob, uint32(len("ssh-rsa")))
	blob = append(blob, "ssh-rsa"...)
	blob = appendMP(blob, big.NewInt(int64(priv.E)))
	blob = appendMP(blob, priv.N)
	return blob, "ssh-rsa " + base64.StdEncoding.EncodeToString(blob)
}

func startCLIUnixMockAgent(t *testing.T, sockPath string, ids []sshagent.AgentIdentity) {
	t.Helper()
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var body bytes.Buffer
	body.WriteByte(12) // SSH_AGENT_IDENTITIES_ANSWER
	_ = binary.Write(&body, binary.BigEndian, uint32(len(ids)))
	for _, id := range ids {
		_ = binary.Write(&body, binary.BigEndian, uint32(len(id.KeyBlob)))
		body.Write(id.KeyBlob)
		_ = binary.Write(&body, binary.BigEndian, uint32(len(id.Comment)))
		body.WriteString(id.Comment)
	}
	var frame bytes.Buffer
	_ = binary.Write(&frame, binary.BigEndian, uint32(body.Len()))
	frame.Write(body.Bytes())
	respBytes := frame.Bytes()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				var req [5]byte
				if _, err := io.ReadFull(c, req[:]); err != nil {
					return
				}
				if req[4] != 11 {
					return
				}
				_, _ = c.Write(respBytes)
			}(conn)
		}
	}()
}

func TestKeyLsCLIThreeSourcesJSONBilingualColorAndReadOnly(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	stateDir := filepath.Join(tmp, "state")
	sshDir := filepath.Join(home, ".ssh")
	extDir := filepath.Join(tmp, "ext")
	for _, d := range []string{sshDir, extDir} {
		if err := os.MkdirAll(d, 0700); err != nil {
			t.Fatal(err)
		}
	}

	webBlob, webPubStr := synthEd25519PubBlob(t)
	_, oldPubStr := synthEd25519PubBlob(t)
	_, deployPubStr := synthRSAPubBlob(t, 2048)
	agentOnlyBlob, _ := synthEd25519PubBlob(t)

	fakePriv := []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nsynth\n-----END OPENSSH PRIVATE KEY-----\n")
	if err := os.WriteFile(filepath.Join(sshDir, "id_web"), fakePriv, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sshDir, "id_web.pub"), []byte(webPubStr+" web@host\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sshDir, "id_old"), fakePriv, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sshDir, "id_old.pub"), []byte(oldPubStr+" old@host\n"), 0644); err != nil {
		t.Fatal(err)
	}
	encPEM := pem.EncodeToMemory(&pem.Block{
		Type: "RSA PRIVATE KEY",
		Headers: map[string]string{
			"Proc-Type": "4,ENCRYPTED",
			"DEK-Info":  "AES-128-CBC,0123456789ABCDEF0123456789ABCDEF",
		},
		Bytes: []byte("encrypted"),
	})
	if err := os.WriteFile(filepath.Join(sshDir, "id_enc_pem"), encPEM, 0600); err != nil {
		t.Fatal(err)
	}
	deployPath := filepath.Join(extDir, "id_deploy")
	if err := os.WriteFile(deployPath, fakePriv, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(deployPath+".pub", []byte(deployPubStr+" deploy@ext\n"), 0644); err != nil {
		t.Fatal(err)
	}

	execSentinel := filepath.Join(tmp, "exec_sentinel")
	cfgPath := filepath.Join(sshDir, "config")
	cfgBytes := append([]byte{0xEF, 0xBB, 0xBF}, []byte(strings.Join([]string{
		"Match exec \"touch " + execSentinel + "\"",
		"    IdentityFile ~/.ssh/id_never",
		"Host web-1",
		"    HostName 10.0.0.1",
		"    IdentityFile ~/.ssh/id_web",
		"    IdentityFile ~/.ssh/id_gone",
		"Host db-1",
		"    HostName 10.0.0.2",
		"Host *",
		"    IdentityFile " + deployPath,
		"",
	}, "\r\n"))...)
	if err := os.WriteFile(cfgPath, cfgBytes, 0600); err != nil {
		t.Fatal(err)
	}

	var agentOpts sshagent.ListOptions
	env := map[string]string{}
	if runtime.GOOS != "windows" {
		sockDir, err := os.MkdirTemp("", "sshc-keyls-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
		sysSock := filepath.Join(sockDir, "agent.sock")
		startCLIUnixMockAgent(t, sysSock, []sshagent.AgentIdentity{
			{KeyBlob: webBlob, Comment: "web@agent"},
			{KeyBlob: agentOnlyBlob, Comment: "vault@agent"},
		})
		env["SSH_AUTH_SOCK"] = sysSock
	} else {
		two := 2
		agentOpts = sshagent.ListOptions{
			TargetOS: "windows",
			ProbeEndpoint: func(string, time.Duration) sshagent.ProbeOutcome {
				return sshagent.ProbeOutcome{
					Status: sshagent.StatusRunning,
					Keys:   &two,
					Identities: []sshagent.AgentIdentity{
						{KeyBlob: webBlob, Comment: "web@agent"},
						{KeyBlob: agentOnlyBlob, Comment: "vault@agent"},
					},
				}
			},
			WinSSHAgentRunning: func() (bool, error) { return true, nil },
		}
	}

	for _, tc := range []struct {
		name string
		args []string
		env  map[string]string
	}{
		{"flag_json", []string{"--json", "--color=always", "key", "ls"}, env},
		{"flag_output_json", []string{"--output", "json", "key", "ls"}, env},
		{"env_output_json", []string{"key", "ls"}, func() map[string]string {
			m := map[string]string{"SSHC_OUTPUT": "json", "CLICOLOR_FORCE": "1"}
			for k, v := range env {
				m[k] = v
			}
			return m
		}()},
	} {
		out, diag, code := runKeyLsCLI(tc.args, home, stateDir, tc.env, agentOpts, runtime.GOOS)
		if code != 0 || diag != "" || strings.Contains(out, "\x1b") {
			t.Fatalf("%s: code=%d diag=%q out=%q", tc.name, code, diag, out)
		}
		var envResp struct {
			Schema   string            `json:"schema"`
			Command  string            `json:"command"`
			OK       bool              `json:"ok"`
			Data     sshkey.ListResult `json:"data"`
			Warnings []WarningItem     `json:"warnings"`
		}
		if err := json.Unmarshal([]byte(out), &envResp); err != nil {
			t.Fatalf("%s invalid json: %v\n%s", tc.name, err, out)
		}
		if envResp.Schema != "sshc/v1" || envResp.Command != "key ls" || !envResp.OK {
			t.Fatalf("%s bad envelope: %+v", tc.name, envResp)
		}
		if len(envResp.Data.Agents) != 2 {
			t.Fatalf("%s expected 2 agents, got %d", tc.name, len(envResp.Data.Agents))
		}
		if len(envResp.Data.Keys) != 6 {
			t.Fatalf("%s expected 6 keys, got %d: %+v", tc.name, len(envResp.Data.Keys), envResp.Data.Keys)
		}
		var gotMissingWarn bool
		for _, w := range envResp.Warnings {
			if w.Code == sshkey.CodeMissingIdentityFile {
				gotMissingWarn = true
			}
		}
		if !gotMissingWarn {
			t.Fatalf("%s expected missing_identity_file warning, got %+v", tc.name, envResp.Warnings)
		}

		var raw map[string]any
		if err := json.Unmarshal([]byte(out), &raw); err != nil {
			t.Fatal(err)
		}
		dataObj := raw["data"].(map[string]any)
		for idx, item := range dataObj["keys"].([]any) {
			obj := item.(map[string]any)
			for _, field := range []string{"path", "type", "bits", "fingerprint", "comment", "has_private", "has_public", "used_by", "in_agent", "passphrase_required", "status", "code"} {
				if _, exists := obj[field]; !exists {
					t.Fatalf("%s keys[%d] missing required field %q", tc.name, idx, field)
				}
			}
			if obj["used_by"] == nil {
				t.Fatalf("%s keys[%d] used_by must be [] not null", tc.name, idx)
			}
		}

		var sawDeploy, sawMissing, sawUnused, sawEnc, sawAgentOnly bool
		for _, k := range envResp.Data.Keys {
			switch {
			case k.Path != nil && strings.HasSuffix(filepath.ToSlash(*k.Path), "/ext/id_deploy"):
				sawDeploy = slices.Equal(k.UsedBy, []string{"web-1", "db-1"}) && k.Bits != nil && *k.Bits == 2048
			case k.Path != nil && strings.HasSuffix(filepath.ToSlash(*k.Path), "/.ssh/id_gone"):
				sawMissing = k.Status == sshkey.KeyStatusMissing && k.Code != nil && *k.Code == sshkey.CodeMissingIdentityFile
			case k.Path != nil && strings.HasSuffix(filepath.ToSlash(*k.Path), "/.ssh/id_old"):
				sawUnused = k.Status == sshkey.KeyStatusUnused && len(k.UsedBy) == 0
			case k.Path != nil && strings.HasSuffix(filepath.ToSlash(*k.Path), "/.ssh/id_enc_pem"):
				sawEnc = k.PassphraseRequired && k.Fingerprint == nil && k.Status == sshkey.KeyStatusUnused
			case k.Path == nil:
				sawAgentOnly = k.InAgent && k.Status == sshkey.KeyStatusAgent
			}
		}
		if !sawDeploy || !sawMissing || !sawUnused || !sawEnc || !sawAgentOnly {
			t.Fatalf("%s key assertions failed: deploy=%v missing=%v unused=%v enc=%v agentOnly=%v", tc.name, sawDeploy, sawMissing, sawUnused, sawEnc, sawAgentOnly)
		}
	}

	outEN, diagEN, codeEN := runKeyLsCLI([]string{"--lang", "en", "--color=never", "key", "ls"}, home, stateDir, env, agentOpts, runtime.GOOS)
	if codeEN != 0 || strings.Contains(outEN, "\x1b") || strings.Contains(diagEN, "\x1b") {
		t.Fatalf("EN text failed: code=%d out=%q diag=%q", codeEN, outEN, diagEN)
	}
	for _, want := range []string{"PATH", "TYPE", "FINGERPRINT", "USED BY", "STATUS", "rsa 2048", "ed25519 256", "passphrase required", "missing", "unused", "web-1, db-1"} {
		if !strings.Contains(outEN, want) {
			t.Fatalf("EN text missing %q:\n%s", want, outEN)
		}
	}
	if !strings.Contains(diagEN, "id_gone") {
		t.Fatalf("EN stderr missing missing_identity_file warning: %q", diagEN)
	}

	outENColor, _, codeENColor := runKeyLsCLI([]string{"--lang", "en", "--color=always", "key", "ls"}, home, stateDir, env, agentOpts, runtime.GOOS)
	if codeENColor != 0 || !strings.Contains(outENColor, "\x1b[") || ui.StripANSI(outENColor) != outEN {
		t.Fatalf("EN color strip parity failed:\ncolored=%q\nplain=%q", ui.StripANSI(outENColor), outEN)
	}

	outZH, diagZH, codeZH := runKeyLsCLI([]string{"--lang", "zh-CN", "key", "ls"}, home, stateDir, func() map[string]string {
		m := map[string]string{"NO_COLOR": "1"}
		for k, v := range env {
			m[k] = v
		}
		return m
	}(), agentOpts, runtime.GOOS)
	if codeZH != 0 || strings.Contains(outZH, "\x1b") {
		t.Fatalf("ZH text failed: code=%d out=%q diag=%q", codeZH, outZH, diagZH)
	}
	for _, want := range []string{"路径", "类型", "指纹", "使用主机", "状态", "需要口令", "缺失", "未使用"} {
		if !strings.Contains(outZH, want) {
			t.Fatalf("ZH text missing %q:\n%s", want, outZH)
		}
	}

	gotCfgBytes, err := os.ReadFile(cfgPath)
	if err != nil || !bytes.Equal(gotCfgBytes, cfgBytes) {
		t.Fatalf("ssh_config was modified during read-only key ls")
	}
	if _, err := os.Stat(execSentinel); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Match exec ran unexpectedly")
	}
	for _, dir := range []string{stateDir, filepath.Join(home, ".config")} {
		if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("key ls created unexpected directory %s", dir)
		}
	}
}

func TestKeyLsCLIErrorsAgentDegradationEmptyAndDocsIntegration(t *testing.T) {
	home := t.TempDir()
	stateDir := filepath.Join(t.TempDir(), "state")

	noAgent := sshagent.ListOptions{
		TargetOS: "linux",
		ProbeEndpoint: func(string, time.Duration) sshagent.ProbeOutcome {
			return sshagent.ProbeOutcome{Status: sshagent.StatusNotRunning}
		},
	}
	outEmptyEN, diagEmptyEN, code := runKeyLsCLI([]string{"--lang", "en", "key", "ls"}, home, stateDir, nil, noAgent, "linux")
	if code != 0 || !strings.Contains(outEmptyEN, "No SSH keys found") || !strings.Contains(diagEmptyEN, "SSH agent") {
		t.Fatalf("empty EN: code=%d out=%q diag=%q", code, outEmptyEN, diagEmptyEN)
	}
	outEmptyZH, _, code := runKeyLsCLI([]string{"--lang", "zh-CN", "key", "ls"}, home, stateDir, nil, noAgent, "linux")
	if code != 0 || !strings.Contains(outEmptyZH, "未找到 SSH 密钥") {
		t.Fatalf("empty ZH: code=%d out=%q", code, outEmptyZH)
	}
	outEmptyJSON, diagEmptyJSON, code := runKeyLsCLI([]string{"--json", "key", "ls"}, home, stateDir, nil, noAgent, "linux")
	if code != 0 || diagEmptyJSON != "" || !strings.Contains(outEmptyJSON, `"config_missing"`) || !strings.Contains(outEmptyJSON, `"agent_unavailable"`) || !strings.Contains(outEmptyJSON, `"keys":[]`) {
		t.Fatalf("empty JSON: code=%d out=%q diag=%q", code, outEmptyJSON, diagEmptyJSON)
	}
	if _, err := os.Stat(filepath.Join(home, ".ssh")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("key ls must not create ~/.ssh when missing")
	}

	permAgent := sshagent.ListOptions{
		TargetOS: "linux",
		ProbeEndpoint: func(path string, _ time.Duration) sshagent.ProbeOutcome {
			if path == "/denied.sock" {
				return sshagent.ProbeOutcome{Status: sshagent.StatusPermissionDenied, ErrMsg: "permission denied"}
			}
			return sshagent.ProbeOutcome{Status: sshagent.StatusNotRunning}
		},
	}
	outPerm, diagPerm, code := runKeyLsCLI([]string{"--json", "key", "ls"}, home, stateDir, map[string]string{"SSH_AUTH_SOCK": "/denied.sock"}, permAgent, "linux")
	if code != 0 || diagPerm != "" || !strings.Contains(outPerm, `"agent_permission_denied"`) {
		t.Fatalf("agent permission denied: code=%d out=%q diag=%q", code, outPerm, diagPerm)
	}

	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatal(err)
	}
	badSyntaxCfg := filepath.Join(t.TempDir(), "bad.conf")
	if err := os.WriteFile(badSyntaxCfg, []byte("Host \"unclosed\n"), 0600); err != nil {
		t.Fatal(err)
	}
	errCases := []struct {
		name     string
		args     []string
		env      map[string]string
		wantCode string
		wantExit int
		wantSub  string
	}{
		{"extra_arg", []string{"key", "ls", "extra"}, nil, "invalid_usage", 2, ""},
		{"unknown_flag", []string{"key", "ls", "--unknown"}, nil, "invalid_usage", 2, ""},
		{"empty_config_flag", []string{"--config", "", "key", "ls"}, nil, "invalid_usage", 2, ""},
		{"missing_explicit_config", []string{"--config", filepath.Join(home, "nope.conf"), "key", "ls"}, nil, "read_failed", 1, ""},
		{"missing_env_config", []string{"key", "ls"}, map[string]string{"SSHC_CONFIG": filepath.Join(home, "nope-env.conf")}, "read_failed", 1, ""},
		{"dir_as_config", []string{"--config", sshDir, "key", "ls"}, nil, "read_failed", 1, ""},
		{"syntax_error_config", []string{"--config", badSyntaxCfg, "key", "ls"}, nil, "read_failed", 1, "bad.conf:1:"},
	}
	for _, tc := range errCases {
		for _, lang := range []string{"en", "zh-CN"} {
			jArgs := append([]string{"--json", "--lang", lang}, tc.args...)
			out, diag, code := runKeyLsCLI(jArgs, home, stateDir, tc.env, noAgent, "linux")
			if code != tc.wantExit || diag != "" || !strings.Contains(out, `"code":"`+tc.wantCode+`"`) || !strings.Contains(out, `"ok":false`) || !strings.Contains(out, `"warnings":[]`) {
				t.Fatalf("%s (%s json): code=%d want=%d out=%q diag=%q", tc.name, lang, code, tc.wantExit, out, diag)
			}
			if tc.wantSub != "" && !strings.Contains(out, tc.wantSub) {
				t.Fatalf("%s (%s json) missing %q in %q", tc.name, lang, tc.wantSub, out)
			}
			tArgs := append([]string{"--lang", lang}, tc.args...)
			tOut, tDiag, tCode := runKeyLsCLI(tArgs, home, stateDir, tc.env, noAgent, "linux")
			if tCode != tc.wantExit || tOut != "" || tDiag == "" {
				t.Fatalf("%s (%s text): code=%d want=%d out=%q diag=%q", tc.name, lang, tCode, tc.wantExit, tOut, tDiag)
			}
		}
	}

	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		noReadCfg := filepath.Join(t.TempDir(), "noread.conf")
		if err := os.WriteFile(noReadCfg, []byte("Host demo\n"), 0000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(noReadCfg, 0600) })
		out, diag, code := runKeyLsCLI([]string{"--json", "--config", noReadCfg, "key", "ls"}, home, stateDir, nil, noAgent, runtime.GOOS)
		if code != 1 || diag != "" || !strings.Contains(out, `"code":"read_failed"`) {
			t.Fatalf("unreadable config: code=%d out=%q diag=%q", code, out, diag)
		}
	}

	helpEN, _, code := runKeyLsCLI([]string{"--lang", "en", "key", "ls", "--help"}, home, stateDir, nil, noAgent, "linux")
	if code != 0 || !strings.Contains(helpEN, "SHA256") {
		t.Fatalf("key ls --help EN: code=%d out=%q", code, helpEN)
	}
	helpZH, _, code := runKeyLsCLI([]string{"--lang", "zh-CN", "key", "ls", "--help"}, home, stateDir, nil, noAgent, "linux")
	if code != 0 || !strings.Contains(helpZH, "列出本地") {
		t.Fatalf("key ls --help ZH: code=%d out=%q", code, helpZH)
	}
	compOut, _, code := runKeyLsCLI([]string{"__complete", "key", ""}, home, stateDir, nil, noAgent, "linux")
	if code != 0 || !strings.Contains(compOut, "ls\t") {
		t.Fatalf("__complete key should include ls: code=%d out=%q", code, compOut)
	}
	compLsOut, _, code := runKeyLsCLI([]string{"__complete", "key", "ls", ""}, home, stateDir, nil, noAgent, "linux")
	if code != 0 || !strings.Contains(compLsOut, ":4") {
		t.Fatalf("__complete key ls should disable file completion (:4): code=%d out=%q", code, compLsOut)
	}

	manDir := t.TempDir()
	_, manDiag, code := runKeyLsCLI([]string{"man", "--dir", manDir}, home, stateDir, nil, noAgent, "linux")
	if code != 0 || manDiag != "" {
		t.Fatalf("man --dir failed: code=%d diag=%q", code, manDiag)
	}
	keyLsMan := filepath.Join(manDir, "man1", "sshc-key-ls.1")
	if _, err := os.Stat(keyLsMan); err != nil {
		t.Fatalf("expected generated man page %s: %v", keyLsMan, err)
	}
	if mandoc, err := exec.LookPath("mandoc"); err == nil {
		if out, err := exec.Command(mandoc, "-T", "lint", keyLsMan).CombinedOutput(); err != nil || strings.TrimSpace(string(out)) != "" {
			t.Fatalf("mandoc -T lint sshc-key-ls.1 failed: err=%v out=%s", err, out)
		}
	}
}

func synthRevokeEd25519Pub(seed byte, comment string) string {
	key := make([]byte, 32)
	for i := range key {
		key[i] = seed + byte(i)
	}
	var blob []byte
	addStr := func(s []byte) {
		n := len(s)
		blob = append(blob, byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
		blob = append(blob, s...)
	}
	addStr([]byte("ssh-ed25519"))
	addStr(key)
	return fmt.Sprintf("ssh-ed25519 %s %s\n", base64.StdEncoding.EncodeToString(blob), comment)
}

func TestKeyRevokeConfirmationDryRunSelfLockoutBatchAndErrors(t *testing.T) {
	home := t.TempDir()
	stateDir := filepath.Join(home, "state")
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_STATE_HOME", stateDir)

	sshDir := filepath.Join(home, ".ssh")
	confD := filepath.Join(sshDir, "conf.d")
	if err := os.MkdirAll(confD, 0700); err != nil {
		t.Fatal(err)
	}

	pub1Path := filepath.Join(sshDir, "id_web1.pub")
	pub2Path := filepath.Join(sshDir, "id_web2.pub")
	privPath := filepath.Join(sshDir, "id_web1")
	pub1Content := "\xEF\xBB\xBF" + strings.TrimSuffix(synthRevokeEd25519Pub(31, "web1@test"), "\n") + "\r\n"
	pub2Content := synthRevokeEd25519Pub(32, "web2@test")
	if err := os.WriteFile(pub1Path, []byte(pub1Content), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pub2Path, []byte(pub2Content), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(privPath, []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nsynth\n-----END OPENSSH PRIVATE KEY-----\n"), 0600); err != nil {
		t.Fatal(err)
	}

	cfgPath := filepath.Join(sshDir, "config")
	incPath := filepath.Join(confD, "prod.conf")
	cfgContent := "\xEF\xBB\xBF" + strings.Join([]string{
		"Include conf.d/*.conf",
		"",
		"# sshc: tags=Prod,web",
		"Host web-1",
		"    HostName 10.0.1.1",
		"    User admin",
		"    Port 2222",
		`    IdentityFile ~\.ssh\id_web1`,
		"",
		"# sshc: tags=prod,web",
		"Host web-3",
		"    HostName 10.0.1.3",
		"    User admin",
		"    IdentityFile ~/.ssh/id_web1",
		"",
		"# sshc: tags=prod,db",
		"Host db-nokey",
		"    HostName 10.0.2.1",
		"",
		"Host dup",
		"    HostName 10.0.9.1",
		"    IdentityFile ~/.ssh/id_web1",
		"",
		"# sshc: tags=dup-batch",
		"Host dup-tag",
		"    HostName 10.0.8.1",
		"    IdentityFile ~/.ssh/id_web1",
	}, "\r\n") + "\r\n"
	incContent := strings.Join([]string{
		"# sshc: tags=PROD,WEB",
		"Host web-2",
		"    HostName 10.0.1.2",
		"    User ops",
		"    IdentityFile ~/.ssh/id_web2",
		"",
		"Host dup",
		"    HostName 10.0.9.2",
		"",
		"# sshc: tags=dup-batch",
		"Host dup-tag",
		"    HostName 10.0.8.2",
		"    IdentityFile ~/.ssh/id_web2",
	}, "\n") + "\n"
	if err := os.WriteFile(cfgPath, []byte(cfgContent), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(incPath, []byte(incContent), 0600); err != nil {
		t.Fatal(err)
	}

	nonTTY := terminal.NewProber(func(int) bool { return false }, func(uintptr) bool { return false }, nil, nil)
	tty := terminal.NewProber(func(fd int) bool { return fd == 900 }, func(uintptr) bool { return false }, nil, nil)
	neverCallHook := keyHooks{
		runRevokeSession: func(context.Context, []string, sshkey.RevokeTarget, bool) sshkey.RevokeSessionResult {
			t.Fatal("ssh revoke session must not be invoked")
			return sshkey.RevokeSessionResult{}
		},
	}

	// 1. Non-interactive text without --yes fails immediately with open pipe write-end (no hang, no prompt).
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pr.Close()
	defer pw.Close()
	out, diag, code := runKeyCLI([]string{"--lang", "en", "key", "revoke", "web-1"}, home, stateDir, nil, pr, nonTTY, neverCallHook)
	if code != 1 || out != "" || !strings.Contains(diag, "--yes") {
		t.Fatalf("non-interactive missing --yes: code=%d out=%q diag=%q", code, out, diag)
	}

	// 2. JSON mode without --yes fails with confirmation_required even on TTY; stderr empty.
	ttyIn := &fakeFDReader{Reader: strings.NewReader("y\n"), fd: 900}
	out, diag, code = runKeyCLI([]string{"--json", "--lang", "zh-CN", "key", "revoke", "web-1"}, home, stateDir, nil, ttyIn, tty, neverCallHook)
	if code != 1 || diag != "" || !strings.Contains(out, `"code":"confirmation_required"`) || !strings.Contains(out, `"command":"key revoke"`) || strings.Contains(out, "\x1b") {
		t.Fatalf("json missing --yes: code=%d out=%q diag=%q", code, out, diag)
	}

	// 3. --dry-run succeeds without --yes even with open pipe write-end, both text and JSON (--color=always stays colorless in JSON).
	out, diag, code = runKeyCLI([]string{"--lang", "zh-CN", "key", "revoke", "web-1", "--dry-run"}, home, stateDir, nil, pr, nonTTY, neverCallHook)
	if code != 0 || diag != "" || !strings.Contains(out, "预览完成") {
		t.Fatalf("text dry-run: code=%d out=%q diag=%q", code, out, diag)
	}
	out, diag, code = runKeyCLI([]string{"--output", "json", "--color=always", "key", "revoke", "web-1", "--dry-run"}, home, stateDir, nil, pr, nonTTY, neverCallHook)
	if code != 0 || diag != "" || strings.Contains(out, "\x1b") || !strings.Contains(out, `"dry_run":true`) || !strings.Contains(out, `"changed":false`) || !strings.Contains(out, `"status":"dry_run"`) {
		t.Fatalf("json dry-run: code=%d out=%q diag=%q", code, out, diag)
	}

	// 4. Interactive TTY confirmation: declining ("n" / Enter) prints Cancelled without invoking SSH; accepting ("y") runs revoke.
	out, diag, code = runKeyCLI([]string{"--lang", "en", "key", "revoke", "web-1"}, home, stateDir, nil, &fakeFDReader{Reader: strings.NewReader("\n"), fd: 900}, tty, neverCallHook)
	if code != 0 || !strings.Contains(diag, "[y/N]") || !strings.Contains(out, "Cancelled") {
		t.Fatalf("interactive cancel EN: code=%d out=%q diag=%q", code, out, diag)
	}
	out, diag, code = runKeyCLI([]string{"--lang", "zh-CN", "key", "revoke", "web-1"}, home, stateDir, nil, &fakeFDReader{Reader: strings.NewReader("n\n"), fd: 900}, tty, neverCallHook)
	if code != 0 || !strings.Contains(diag, "[y/N]") || !strings.Contains(out, "已取消") {
		t.Fatalf("interactive cancel ZH: code=%d out=%q diag=%q", code, out, diag)
	}

	revokeHook := keyHooks{
		runRevokeSession: func(_ context.Context, _ []string, tgt sshkey.RevokeTarget, _ bool) sshkey.RevokeSessionResult {
			return sshkey.RevokeSessionResult{ReadyReached: true, Removed: 1}
		},
	}
	out, diag, code = runKeyCLI([]string{"--lang", "en", "key", "revoke", "web-1"}, home, stateDir, nil, &fakeFDReader{Reader: strings.NewReader("yes\n"), fd: 900}, tty, revokeHook)
	if code != 0 || !strings.Contains(diag, "[y/N]") || !strings.Contains(out, "Revoked") {
		t.Fatalf("interactive accept EN: code=%d out=%q diag=%q", code, out, diag)
	}

	// 5. Already absent returns changed:false and exit 0.
	absentHook := keyHooks{
		runRevokeSession: func(context.Context, []string, sshkey.RevokeTarget, bool) sshkey.RevokeSessionResult {
			return sshkey.RevokeSessionResult{ReadyReached: true, AlreadyAbsent: true}
		},
	}
	out, diag, code = runKeyCLI([]string{"--json", "key", "revoke", "web-1", "--yes"}, home, stateDir, nil, nil, nonTTY, absentHook)
	if code != 0 || diag != "" || !strings.Contains(out, `"ok":true`) || !strings.Contains(out, `"changed":false`) || !strings.Contains(out, `"already_absent":true`) || !strings.Contains(out, `"status":"already_absent"`) {
		t.Fatalf("already absent JSON: code=%d out=%q diag=%q", code, out, diag)
	}

	// 6. Self-lockout without --force -> blocked, exit 1, bilingual message; with --force -> revoked + self_lockout_forced warning, exit 0.
	lockoutHook := keyHooks{
		runRevokeSession: func(_ context.Context, _ []string, _ sshkey.RevokeTarget, force bool) sshkey.RevokeSessionResult {
			if !force {
				return sshkey.RevokeSessionResult{ReadyReached: true, UsedForConnection: true, Aborted: true}
			}
			return sshkey.RevokeSessionResult{ReadyReached: true, UsedForConnection: true, Removed: 1}
		},
	}
	out, diag, code = runKeyCLI([]string{"--lang", "zh-CN", "key", "revoke", "web-1", "--yes"}, home, stateDir, nil, nil, nonTTY, lockoutHook)
	if code != 1 || !strings.Contains(diag, "删完可能登不上") || !strings.Contains(diag, "--force") {
		t.Fatalf("self-lockout text ZH: code=%d out=%q diag=%q", code, out, diag)
	}
	out, diag, code = runKeyCLI([]string{"--lang", "en", "key", "revoke", "web-1", "--yes"}, home, stateDir, nil, nil, nonTTY, lockoutHook)
	if code != 1 || !strings.Contains(strings.ToLower(diag), "lock you out") || !strings.Contains(diag, "--force") {
		t.Fatalf("self-lockout text EN: code=%d out=%q diag=%q", code, out, diag)
	}
	out, diag, code = runKeyCLI([]string{"--json", "--lang", "zh-CN", "key", "revoke", "web-1", "--yes"}, home, stateDir, nil, nil, nonTTY, lockoutHook)
	if code != 1 || diag != "" || !strings.Contains(out, `"ok":true`) || !strings.Contains(out, `"changed":false`) || !strings.Contains(out, `"status":"blocked"`) || !strings.Contains(out, `"error_code":"self_lockout"`) || !strings.Contains(out, `"used_for_connection":true`) {
		t.Fatalf("self-lockout JSON: code=%d out=%q diag=%q", code, out, diag)
	}
	out, diag, code = runKeyCLI([]string{"--json", "key", "revoke", "web-1", "--yes", "--force"}, home, stateDir, nil, nil, nonTTY, lockoutHook)
	if code != 0 || diag != "" || !strings.Contains(out, `"changed":true`) || !strings.Contains(out, `"status":"revoked"`) || !strings.Contains(out, `"used_for_connection":true`) || !strings.Contains(out, `"code":"self_lockout_forced"`) {
		t.Fatalf("forced self-lockout JSON: code=%d out=%q diag=%q", code, out, diag)
	}

	// 7. Single unreachable host exits 10 (text & JSON).
	unreachHook := keyHooks{
		runRevokeSession: func(context.Context, []string, sshkey.RevokeTarget, bool) sshkey.RevokeSessionResult {
			return sshkey.RevokeSessionResult{ReadyReached: false, Stderr: "ssh: connect to host 10.0.1.1 port 2222: Connection refused\n", Err: errors.New("exit 255")}
		},
	}
	out, diag, code = runKeyCLI([]string{"--json", "key", "revoke", "web-1", "--yes"}, home, stateDir, nil, nil, nonTTY, unreachHook)
	if code != 10 || diag != "" || !strings.Contains(out, `"status":"unreachable"`) || !strings.Contains(out, `"error_code":"unreachable"`) {
		t.Fatalf("unreachable JSON: code=%d out=%q diag=%q", code, out, diag)
	}
	_, diag, code = runKeyCLI([]string{"--lang", "zh-CN", "key", "revoke", "web-1", "--yes"}, home, stateDir, nil, nil, nonTTY, unreachHook)
	if code != 10 || !strings.Contains(diag, "无法连接") {
		t.Fatalf("unreachable text ZH: code=%d diag=%q", code, diag)
	}

	// 8. --tag batch: 1 revoked + 1 absent + 1 unreachable -> exit 10; adding blocked/failed -> exit 1.
	batchUnreachHook := keyHooks{
		runRevokeSession: func(_ context.Context, _ []string, tgt sshkey.RevokeTarget, _ bool) sshkey.RevokeSessionResult {
			switch tgt.Alias {
			case "web-2":
				return sshkey.RevokeSessionResult{ReadyReached: true, Removed: 1}
			case "web-1":
				return sshkey.RevokeSessionResult{ReadyReached: true, AlreadyAbsent: true}
			case "web-3":
				return sshkey.RevokeSessionResult{ReadyReached: false, Stderr: "ssh: connect to host 10.0.1.3 port 22: Connection timed out\n", Err: errors.New("exit 255")}
			default:
				return sshkey.RevokeSessionResult{}
			}
		},
	}
	out, diag, code = runKeyCLI([]string{"--json", "key", "revoke", "--tag", "PROD", "--tag", "web", "--key", pub1Path, "--yes"}, home, stateDir, nil, nil, nonTTY, batchUnreachHook)
	if code != 10 || diag != "" {
		t.Fatalf("batch with unreachable JSON: code=%d diag=%q out=%q", code, diag, out)
	}
	var batchEnv struct {
		OK   bool                `json:"ok"`
		Data sshkey.RevokeResult `json:"data"`
	}
	if err := json.Unmarshal([]byte(out), &batchEnv); err != nil {
		t.Fatalf("unmarshal batch JSON: %v\n%s", err, out)
	}
	wantSum := sshkey.RevokeSummary{Total: 3, Revoked: 1, AlreadyAbsent: 1, Unreachable: 1}
	if !batchEnv.OK || !batchEnv.Data.Changed || batchEnv.Data.Summary != wantSum {
		t.Fatalf("unexpected batch result: %+v", batchEnv)
	}

	// Text table output obeys NO_COLOR=1 (zero ANSI) and exits 10.
	out, diag, code = runKeyCLI([]string{"--lang", "zh-CN", "key", "revoke", "--tag", "prod", "--tag", "web", "--key", pub1Path, "--yes"}, home, stateDir, map[string]string{"NO_COLOR": "1"}, nil, nonTTY, batchUnreachHook)
	if code != 10 || diag != "" || strings.Contains(out, "\x1b") || !strings.Contains(out, "汇总") || !strings.Contains(out, "web-2") || !strings.Contains(out, "不可达") {
		t.Fatalf("batch text ZH NO_COLOR: code=%d out=%q diag=%q", code, out, diag)
	}

	// Mixed unreachable + blocked -> exit 1 takes precedence over exit 10.
	batchMixedHook := keyHooks{
		runRevokeSession: func(_ context.Context, _ []string, tgt sshkey.RevokeTarget, _ bool) sshkey.RevokeSessionResult {
			switch tgt.Alias {
			case "web-2":
				return sshkey.RevokeSessionResult{ReadyReached: true, Removed: 1}
			case "web-1":
				return sshkey.RevokeSessionResult{ReadyReached: true, UsedForConnection: true, Aborted: true}
			case "web-3":
				return sshkey.RevokeSessionResult{ReadyReached: false, Stderr: "Connection refused\n", Err: errors.New("exit 255")}
			default:
				return sshkey.RevokeSessionResult{}
			}
		},
	}
	out, diag, code = runKeyCLI([]string{"--json", "key", "revoke", "--tag", "prod", "--tag", "web", "--key", pub1Path, "--yes"}, home, stateDir, nil, nil, nonTTY, batchMixedHook)
	if code != 1 || diag != "" || !strings.Contains(out, `"blocked":1`) || !strings.Contains(out, `"unreachable":1`) || !strings.Contains(out, `"revoked":1`) {
		t.Fatalf("batch mixed blocked+unreachable: code=%d out=%q diag=%q", code, out, diag)
	}

	// 9. --tag with 0 matches returns no_matching_hosts warning, changed:false, exit 0, no --yes needed.
	out, diag, code = runKeyCLI([]string{"--json", "key", "revoke", "--tag", "nonexistent"}, home, stateDir, nil, nil, nonTTY, neverCallHook)
	if code != 0 || diag != "" || !strings.Contains(out, `"changed":false`) || !strings.Contains(out, `"results":[]`) || !strings.Contains(out, `"code":"no_matching_hosts"`) {
		t.Fatalf("0-match --tag JSON: code=%d out=%q diag=%q", code, out, diag)
	}

	// 10. --tag hitting duplicate alias warns duplicate_alias and deduplicates.
	dupCalls := 0
	dupHook := keyHooks{
		runRevokeSession: func(context.Context, []string, sshkey.RevokeTarget, bool) sshkey.RevokeSessionResult {
			dupCalls++
			return sshkey.RevokeSessionResult{ReadyReached: true, AlreadyAbsent: true}
		},
	}
	out, diag, code = runKeyCLI([]string{"--json", "key", "revoke", "--tag", "dup-batch", "--yes"}, home, stateDir, nil, nil, nonTTY, dupHook)
	if code != 0 || diag != "" || dupCalls != 1 || !strings.Contains(out, `"code":"duplicate_alias"`) {
		t.Fatalf("duplicate_alias batch: code=%d calls=%d out=%q diag=%q", code, dupCalls, out, diag)
	}

	// 11. Pre-flight error matrix (text & JSON, EN & ZH).
	badSyntax := filepath.Join(t.TempDir(), "bad.conf")
	if err := os.WriteFile(badSyntax, []byte("Host \"broken\n"), 0600); err != nil {
		t.Fatal(err)
	}
	preErrCases := []struct {
		name     string
		args     []string
		hooks    keyHooks
		wantCode string
		wantExit int
		wantSub  string
	}{
		{"missing_target", []string{"key", "revoke"}, neverCallHook, "invalid_usage", 2, ""},
		{"alias_and_tag", []string{"key", "revoke", "web-1", "--tag", "prod"}, neverCallHook, "invalid_usage", 2, ""},
		{"extra_alias", []string{"key", "revoke", "web-1", "web-2"}, neverCallHook, "invalid_usage", 2, ""},
		{"bad_timeout", []string{"key", "revoke", "web-1", "--timeout", "0s"}, neverCallHook, "invalid_value", 2, ""},
		{"empty_tag", []string{"key", "revoke", "--tag", "   "}, neverCallHook, "invalid_value", 2, ""},
		{"comma_tag", []string{"key", "revoke", "--tag", "a,b"}, neverCallHook, "invalid_value", 2, ""},
		{"empty_key", []string{"key", "revoke", "web-1", "--key", ""}, neverCallHook, "invalid_value", 2, ""},
		{"private_key_arg", []string{"key", "revoke", "web-1", "--key", privPath, "--yes"}, neverCallHook, "invalid_value", 2, ""},
		{"host_not_found", []string{"key", "revoke", "nope", "--yes"}, neverCallHook, "host_not_found", 1, ""},
		{"ambiguous_host", []string{"key", "revoke", "dup", "--yes"}, neverCallHook, "ambiguous_host", 1, ""},
		{"key_not_found", []string{"key", "revoke", "db-nokey", "--yes"}, neverCallHook, "key_not_found", 1, ""},
		{"syntax_error", []string{"--config", badSyntax, "key", "revoke", "web-1", "--yes"}, neverCallHook, "read_failed", 1, "bad.conf:1:"},
		{"ssh_not_found", []string{"key", "revoke", "web-1", "--yes"}, keyHooks{lookPath: func(string) (string, error) { return "", exec.ErrNotFound }}, "ssh_not_found", 127, ""},
	}
	for _, tc := range preErrCases {
		for _, lang := range []string{"en", "zh-CN"} {
			jOut, jDiag, jCode := runKeyCLI(append([]string{"--json", "--lang", lang}, tc.args...), home, stateDir, nil, nil, nonTTY, tc.hooks)
			if jCode != tc.wantExit || jDiag != "" || !strings.Contains(jOut, `"ok":false`) || !strings.Contains(jOut, `"code":"`+tc.wantCode+`"`) || !strings.Contains(jOut, `"command":"key revoke"`) {
				t.Fatalf("%s (%s json): code=%d want=%d out=%q diag=%q", tc.name, lang, jCode, tc.wantExit, jOut, jDiag)
			}
			if tc.wantSub != "" && !strings.Contains(jOut, tc.wantSub) {
				t.Fatalf("%s (%s json) missing %q in %q", tc.name, lang, tc.wantSub, jOut)
			}
			tOut, tDiag, tCode := runKeyCLI(append([]string{"--lang", lang}, tc.args...), home, stateDir, nil, nil, nonTTY, tc.hooks)
			if tCode != tc.wantExit || tOut != "" || tDiag == "" {
				t.Fatalf("%s (%s text): code=%d want=%d out=%q diag=%q", tc.name, lang, tCode, tc.wantExit, tOut, tDiag)
			}
		}
	}

	// 12. Missing default ~/.ssh/config behavior: --tag warns config_missing (exit 0), explicit alias returns host_not_found (exit 1).
	emptyHome := t.TempDir()
	emptyState := filepath.Join(emptyHome, "state")
	out, diag, code = runKeyCLI([]string{"--json", "key", "revoke", "--tag", "prod"}, emptyHome, emptyState, nil, nil, nonTTY, neverCallHook)
	if code != 0 || diag != "" || !strings.Contains(out, `"code":"config_missing"`) || strings.Contains(out, `"no_matching_hosts"`) {
		t.Fatalf("missing default config --tag: code=%d out=%q diag=%q", code, out, diag)
	}
	out, diag, code = runKeyCLI([]string{"--json", "key", "revoke", "demo", "--yes"}, emptyHome, emptyState, nil, nil, nonTTY, neverCallHook)
	if code != 1 || diag != "" || !strings.Contains(out, `"code":"host_not_found"`) || !strings.Contains(out, "sshc add") {
		t.Fatalf("missing default config alias: code=%d out=%q diag=%q", code, out, diag)
	}
	for _, mustNotExist := range []string{
		filepath.Join(emptyHome, ".ssh"),
		filepath.Join(emptyHome, ".config", "sshc"),
		emptyState,
	} {
		if _, err := os.Stat(mustNotExist); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("read-only key revoke unexpectedly created %s", mustNotExist)
		}
	}

	// 13. Local files remain byte-for-byte identical (BOM, CRLF/LF preserved, zero local backups created).
	gotCfg, err := os.ReadFile(cfgPath)
	if err != nil || string(gotCfg) != cfgContent {
		t.Fatalf("local ssh_config was unexpectedly modified")
	}
	gotPub1, err := os.ReadFile(pub1Path)
	if err != nil || string(gotPub1) != pub1Content {
		t.Fatalf("local .pub file was unexpectedly modified")
	}
	if _, err := os.Stat(stateDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("key revoke must not create local backup/state dir %s", stateDir)
	}

	// 14. Bilingual --help.
	helpEN, _, code := runKeyCLI([]string{"--lang", "en", "key", "revoke", "--help"}, home, stateDir, nil, nil, nonTTY, neverCallHook)
	if code != 0 || !strings.Contains(helpEN, "--force") || !strings.Contains(helpEN, "--tag") {
		t.Fatalf("key revoke --help EN: code=%d out=%q", code, helpEN)
	}
	helpZH, _, code := runKeyCLI([]string{"--lang", "zh-CN", "key", "revoke", "--help"}, home, stateDir, nil, nil, nonTTY, neverCallHook)
	if code != 0 || !strings.Contains(helpZH, "撤销公钥") || !strings.Contains(helpZH, "--force") {
		t.Fatalf("key revoke --help ZH: code=%d out=%q", code, helpZH)
	}
}

func TestKeyRevokeCrossPlatformReadOnlySymlinkAndPermissions(t *testing.T) {
	home := t.TempDir()
	stateDir := filepath.Join(home, "state")
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_STATE_HOME", stateDir)

	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatal(err)
	}

	realCfg := filepath.Join(t.TempDir(), "real_config")
	cfgBytes := []byte("\xEF\xBB\xBFHost sym-host\r\n    HostName 10.2.2.2\r\n    IdentityFile ~\\.ssh\\id_sym\r\n")
	if err := os.WriteFile(realCfg, cfgBytes, 0600); err != nil {
		t.Fatal(err)
	}
	cfgLink := filepath.Join(sshDir, "config")
	useSymlink := os.Symlink(realCfg, cfgLink) == nil
	if !useSymlink {
		if err := os.WriteFile(cfgLink, cfgBytes, 0600); err != nil {
			t.Fatal(err)
		}
	}

	realPub := filepath.Join(t.TempDir(), "real_sym.pub")
	pubBytes := []byte("\xEF\xBB\xBF" + strings.TrimSuffix(synthRevokeEd25519Pub(55, "sym@test"), "\n") + "\r\n")
	if err := os.WriteFile(realPub, pubBytes, 0644); err != nil {
		t.Fatal(err)
	}
	pubLink := filepath.Join(sshDir, "id_sym.pub")
	usePubSymlink := os.Symlink(realPub, pubLink) == nil
	if !usePubSymlink {
		if err := os.WriteFile(pubLink, pubBytes, 0644); err != nil {
			t.Fatal(err)
		}
	}

	nonTTY := terminal.NewProber(func(int) bool { return false }, func(uintptr) bool { return false }, nil, nil)
	okHook := keyHooks{
		runRevokeSession: func(context.Context, []string, sshkey.RevokeTarget, bool) sshkey.RevokeSessionResult {
			return sshkey.RevokeSessionResult{ReadyReached: true, AlreadyAbsent: true}
		},
	}

	// Both --dry-run and normal run preserve BOM, CRLF, symlinks, and never create state/config/AppData/AppSupport dirs.
	for _, args := range [][]string{
		{"--json", "key", "revoke", "sym-host", "--dry-run"},
		{"--json", "key", "revoke", "sym-host", "--yes"},
	} {
		out, diag, code := runKeyCLI(args, home, stateDir, nil, nil, nonTTY, okHook)
		if code != 0 || diag != "" || !strings.Contains(out, `"ok":true`) {
			t.Fatalf("%v failed: code=%d out=%q diag=%q", args, code, out, diag)
		}
	}

	gotCfg, err := os.ReadFile(realCfg)
	if err != nil || !bytes.Equal(gotCfg, cfgBytes) {
		t.Fatalf("config bytes changed")
	}
	gotPub, err := os.ReadFile(realPub)
	if err != nil || !bytes.Equal(gotPub, pubBytes) {
		t.Fatalf("pub bytes changed")
	}
	if useSymlink {
		if dest, err := os.Readlink(cfgLink); err != nil || dest != realCfg {
			t.Fatalf("config symlink altered: dest=%q err=%v", dest, err)
		}
	}
	if usePubSymlink {
		if dest, err := os.Readlink(pubLink); err != nil || dest != realPub {
			t.Fatalf("pub symlink altered: dest=%q err=%v", dest, err)
		}
	}
	for _, mustNotExist := range []string{
		filepath.Join(home, ".config", "sshc"),
		stateDir,
		filepath.Join(home, "AppData"),
		filepath.Join(home, "Library", "Application Support"),
	} {
		if _, err := os.Stat(mustNotExist); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("unexpected directory created: %s", mustNotExist)
		}
	}

	// Unreadable .pub file on Unix returns read_failed (exit 1) without altering file mode or bytes.
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		noReadPub := filepath.Join(t.TempDir(), "noread.pub")
		if err := os.WriteFile(noReadPub, pubBytes, 0000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(noReadPub, 0600) })
		out, diag, code := runKeyCLI([]string{"--json", "key", "revoke", "sym-host", "--key", noReadPub, "--yes"}, home, stateDir, nil, nil, nonTTY, okHook)
		if code != 1 || diag != "" || !strings.Contains(out, `"code":"read_failed"`) {
			t.Fatalf("unreadable pub: code=%d out=%q diag=%q", code, out, diag)
		}
		fi, err := os.Stat(noReadPub)
		if err != nil || fi.Mode().Perm() != 0000 {
			t.Fatalf("unreadable pub mode altered: %v err=%v", fi.Mode().Perm(), err)
		}
	}
}

func TestKeyCopyDefaultKeyBindAdHocBatchWindowsUnreachableAndHelp(t *testing.T) {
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
	if err := os.WriteFile(edPub, []byte("ssh-ed25519 "+synthKey(91)+" dev@default\n"), 0644); err != nil {
		t.Fatal(err)
	}

	cfgPath := filepath.Join(sshDir, "config")
	origCfg := strings.Join([]string{
		"# sshc: tags=prod,web group=work",
		"Host web-1",
		"    HostName 10.0.2.1",
		"    User deploy",
		"# sshc: tags=prod group=work",
		"Host web-down",
		"    HostName 10.0.2.2",
		"    User deploy",
		"# sshc: tags=staging group=ops",
		"Host stg-1",
		"    HostName 10.0.2.3",
		"    User ops",
		"Host shared-1 shared-2",
		"    HostName 10.0.2.4",
		"",
	}, "\n")
	if err := os.WriteFile(cfgPath, []byte(origCfg), 0600); err != nil {
		t.Fatal(err)
	}

	nonTTY := terminal.NewProber(func(int) bool { return false }, func(uintptr) bool { return false }, nil, nil)
	okSSH := func(_ context.Context, args []string, _ io.Reader, _ io.Writer) ([]byte, []byte, error) {
		if slices.Contains(args, "true") {
			return nil, nil, nil
		}
		return []byte("SSHC_KEY_ADDED\n"), nil, nil
	}

	// 1. Help mentions ssh-copy-id in EN & ZH, and no new top-level ssh-copy-id command is added.
	for _, lang := range []string{"en", "zh-CN"} {
		for _, args := range [][]string{
			{"--lang", lang, "key", "--help"},
			{"--lang", lang, "key", "copy", "--help"},
		} {
			out, diag, code := runKeyCLI(args, home, stateDir, nil, nil, nonTTY, keyHooks{})
			if code != 0 || diag != "" || !strings.Contains(out, "ssh-copy-id") {
				t.Fatalf("%v: expected ssh-copy-id in help, code=%d out=%q diag=%q", args, code, out, diag)
			}
		}
	}
	outNoCmd, _, codeNoCmd := runKeyCLI([]string{"--json", "ssh-copy-id"}, home, stateDir, nil, nil, nonTTY, keyHooks{})
	if codeNoCmd != 2 || !strings.Contains(outNoCmd, `"invalid_usage"`) {
		t.Fatalf("ssh-copy-id must not be added as command: code=%d out=%q", codeNoCmd, outNoCmd)
	}

	// 2. Acceptance #1: host without IdentityFile installs id_ed25519.pub, reports default key in EN/ZH/JSON, does not modify config.
	outEN, diagEN, code := runKeyCLI([]string{"--lang", "en", "--color=never", "key", "copy", "web-1"}, home, stateDir, nil, nil, nonTTY, keyHooks{runSSH: okSSH})
	if code != 0 || diagEN != "" || strings.Contains(outEN, "\x1b") || !strings.Contains(outEN, "Using default key ~/.ssh/id_ed25519.pub") || !strings.Contains(outEN, "Test login with key: ok") {
		t.Fatalf("default key EN: code=%d out=%q diag=%q", code, outEN, diagEN)
	}
	outZH, diagZH, code := runKeyCLI([]string{"--lang", "zh-CN", "--color=always", "key", "copy", "web-1"}, home, stateDir, nil, nil, nonTTY, keyHooks{runSSH: okSSH})
	if code != 0 || diagZH != "" || !strings.Contains(outZH, "\x1b") || !strings.Contains(ui.StripANSI(outZH), "使用默认公钥 ~/.ssh/id_ed25519.pub") || !strings.Contains(ui.StripANSI(outZH), "密钥试登录：通过") {
		t.Fatalf("default key ZH color: code=%d out=%q diag=%q", code, outZH, diagZH)
	}
	outJSON, diagJSON, code := runKeyCLI([]string{"--output", "json", "--color=always", "key", "copy", "web-1"}, home, stateDir, nil, nil, nonTTY, keyHooks{runSSH: okSSH})
	if code != 0 || diagJSON != "" || strings.Contains(outJSON, "\x1b") {
		t.Fatalf("default key JSON: code=%d out=%q diag=%q", code, outJSON, diagJSON)
	}
	var singleEnv struct {
		OK   bool              `json:"ok"`
		Data sshkey.CopyResult `json:"data"`
	}
	if err := json.Unmarshal([]byte(outJSON), &singleEnv); err != nil || !singleEnv.OK ||
		singleEnv.Data.KeySource != "default" || singleEnv.Data.PublicKeyPath != edPub ||
		singleEnv.Data.Bound || singleEnv.Data.BindChanged || singleEnv.Data.Backup != nil {
		t.Fatalf("unexpected default key JSON: %+v err=%v raw=%s", singleEnv, err, outJSON)
	}
	if got, _ := os.ReadFile(cfgPath); string(got) != origCfg {
		t.Fatalf("key copy without --bind modified ssh_config")
	}

	// 3. Acceptance #2: --tag batch with one unreachable host still installs reachable host and exits 1 (both text and JSON).
	batchSSH := func(_ context.Context, args []string, _ io.Reader, _ io.Writer) ([]byte, []byte, error) {
		if slices.Contains(args, "web-down") {
			return nil, []byte("ssh: connect to host 10.0.2.2 port 22: Connection refused"), errors.New("exit status 255")
		}
		if slices.Contains(args, "true") {
			return nil, nil, nil
		}
		return []byte("SSHC_KEY_ADDED\n"), nil, nil
	}
	bOutEN, bDiagEN, bCodeEN := runKeyCLI([]string{"--lang", "en", "--color=never", "key", "copy", "--tag", "prod"}, home, stateDir, nil, nil, nonTTY, keyHooks{runSSH: batchSSH})
	if bCodeEN != 1 || bDiagEN != "" || !strings.Contains(bOutEN, "web-1") || !strings.Contains(bOutEN, "web-down") || !strings.Contains(bOutEN, "1 of 2 succeeded, 1 failed (1 unreachable)") {
		t.Fatalf("batch EN: code=%d out=%q diag=%q", bCodeEN, bOutEN, bDiagEN)
	}
	bOutZH, bDiagZH, bCodeZH := runKeyCLI([]string{"--lang", "zh-CN", "--color=never", "key", "copy", "--tag", "prod"}, home, stateDir, nil, nil, nonTTY, keyHooks{runSSH: batchSSH})
	if bCodeZH != 1 || bDiagZH != "" || !strings.Contains(bOutZH, "共 2 台：1 台成功，1 台失败（1 台不可达）") {
		t.Fatalf("batch ZH: code=%d out=%q diag=%q", bCodeZH, bOutZH, bDiagZH)
	}
	bOutJSON, bDiagJSON, bCodeJSON := runKeyCLI([]string{"--json", "--color=always", "key", "copy", "--tag", "prod"}, home, stateDir, nil, nil, nonTTY, keyHooks{runSSH: batchSSH})
	if bCodeJSON != 1 || bDiagJSON != "" || strings.Contains(bOutJSON, "\x1b") {
		t.Fatalf("batch JSON: code=%d out=%q diag=%q", bCodeJSON, bOutJSON, bDiagJSON)
	}
	var batchEnv struct {
		Schema  string                 `json:"schema"`
		Command string                 `json:"command"`
		OK      bool                   `json:"ok"`
		Data    sshkey.CopyBatchResult `json:"data"`
	}
	if err := json.Unmarshal([]byte(bOutJSON), &batchEnv); err != nil || batchEnv.Schema != "sshc/v1" || batchEnv.Command != "key copy" || !batchEnv.OK ||
		batchEnv.Data.Summary.Total != 2 || batchEnv.Data.Summary.Succeeded != 1 || batchEnv.Data.Summary.Failed != 1 || batchEnv.Data.Summary.Unreachable != 1 {
		t.Fatalf("unexpected batch JSON: %+v err=%v raw=%s", batchEnv, err, bOutJSON)
	}

	// Batch all-succeed with --group exits 0.
	gOut, gDiag, gCode := runKeyCLI([]string{"--json", "key", "copy", "--group", "ops"}, home, stateDir, nil, nil, nonTTY, keyHooks{runSSH: okSSH})
	if gCode != 0 || gDiag != "" || !strings.Contains(gOut, `"succeeded":1`) {
		t.Fatalf("batch --group ops failed: code=%d out=%q diag=%q", gCode, gOut, gDiag)
	}

	// 4. Single unreachable -> exit 10 (both text and JSON).
	unreachSSH := func(_ context.Context, _ []string, _ io.Reader, _ io.Writer) ([]byte, []byte, error) {
		return nil, []byte("ssh: connect to host 10.0.2.2 port 22: Connection timed out"), errors.New("exit status 255")
	}
	uOut, uDiag, uCode := runKeyCLI([]string{"--json", "--lang", "zh-CN", "key", "copy", "web-down"}, home, stateDir, nil, nil, nonTTY, keyHooks{runSSH: unreachSSH})
	if uCode != 10 || uDiag != "" || !strings.Contains(uOut, `"code":"unreachable"`) || !strings.Contains(uOut, "无法连接远端主机") {
		t.Fatalf("single unreachable JSON: code=%d out=%q diag=%q", uCode, uOut, uDiag)
	}
	_, uTextDiag, uTextCode := runKeyCLI([]string{"--lang", "en", "key", "copy", "web-down"}, home, stateDir, nil, nil, nonTTY, keyHooks{runSSH: unreachSSH})
	if uTextCode != 10 || !strings.Contains(uTextDiag, "Remote host unreachable") {
		t.Fatalf("single unreachable text: code=%d diag=%q", uTextCode, uTextDiag)
	}

	// 5. Remote Windows server -> key_copy_failed (exit 1) with clear bilingual unsupported message.
	winSSH := func(_ context.Context, _ []string, _ io.Reader, _ io.Writer) ([]byte, []byte, error) {
		return nil, []byte("'sh' is not recognized as an internal or external command"), errors.New("exit status 1")
	}
	wOutEN, wDiagEN, wCodeEN := runKeyCLI([]string{"--json", "--lang", "en", "key", "copy", "web-1"}, home, stateDir, nil, nil, nonTTY, keyHooks{runSSH: winSSH})
	if wCodeEN != 1 || wDiagEN != "" || !strings.Contains(wOutEN, `"code":"key_copy_failed"`) || !strings.Contains(wOutEN, "Remote Windows servers are not supported") {
		t.Fatalf("remote Windows EN: code=%d out=%q diag=%q", wCodeEN, wOutEN, wDiagEN)
	}
	wOutZH, _, wCodeZH := runKeyCLI([]string{"--json", "--lang", "zh-CN", "key", "copy", "web-1"}, home, stateDir, nil, nil, nonTTY, keyHooks{runSSH: winSSH})
	if wCodeZH != 1 || !strings.Contains(wOutZH, `"code":"key_copy_failed"`) || !strings.Contains(wOutZH, "不支持向 Windows 远端服务器") {
		t.Fatalf("remote Windows ZH: code=%d out=%q", wCodeZH, wOutZH)
	}

	// 6. --bind dry-run, commit, idempotent repeat, and error flags.
	bdOut, bdDiag, bdCode := runKeyCLI([]string{"--lang", "en", "key", "copy", "web-1", "--bind", "--dry-run"}, home, stateDir, nil, nil, nonTTY, keyHooks{runSSH: okSSH})
	if bdCode != 0 || bdDiag != "" || !strings.Contains(bdOut, "IdentityFile ~/.ssh/id_ed25519") || !strings.Contains(bdOut, "Dry run") {
		t.Fatalf("--bind --dry-run EN: code=%d out=%q diag=%q", bdCode, bdOut, bdDiag)
	}
	bCommitOut, bCommitDiag, bCommitCode := runKeyCLI([]string{"--lang", "zh-CN", "key", "copy", "web-1", "--bind"}, home, stateDir, nil, nil, nonTTY, keyHooks{runSSH: okSSH})
	if bCommitCode != 0 || bCommitDiag != "" || !strings.Contains(bCommitOut, "已为主机 web-1 写入 IdentityFile") {
		t.Fatalf("--bind commit ZH: code=%d out=%q diag=%q", bCommitCode, bCommitOut, bCommitDiag)
	}
	bRepOut, _, bRepCode := runKeyCLI([]string{"--json", "key", "copy", "web-1", "--bind"}, home, stateDir, nil, nil, nonTTY, keyHooks{runSSH: okSSH})
	if bRepCode != 0 || !strings.Contains(bRepOut, `"bound":true`) || !strings.Contains(bRepOut, `"bind_changed":false`) {
		t.Fatalf("--bind repeat JSON: code=%d out=%q", bRepCode, bRepOut)
	}

	// 7. Ad-hoc user@host -p 2222 without ~/.ssh/config.
	emptyHome := t.TempDir()
	emptySSH := filepath.Join(emptyHome, ".ssh")
	if err := os.MkdirAll(emptySSH, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(emptySSH, "id_ed25519.pub"), []byte("ssh-ed25519 "+synthKey(92)+" dev@adhoc\n"), 0644); err != nil {
		t.Fatal(err)
	}
	ahOut, ahDiag, ahCode := runKeyCLI([]string{"--json", "key", "copy", "alice@10.0.0.5", "-p", "2222"}, emptyHome, stateDir, nil, nil, nonTTY, keyHooks{runSSH: okSSH})
	if ahCode != 0 || ahDiag != "" || !strings.Contains(ahOut, `"alias":""`) || !strings.Contains(ahOut, `"target":"alice@10.0.0.5"`) || !strings.Contains(ahOut, `"port":2222`) {
		t.Fatalf("ad-hoc JSON: code=%d out=%q diag=%q", ahCode, ahOut, ahDiag)
	}
	if _, err := os.Stat(filepath.Join(emptySSH, "config")); !os.IsNotExist(err) {
		t.Fatalf("ad-hoc created ~/.ssh/config")
	}

	// 8. CLI flag/error matrix (exit codes 1, 2, 10, 127).
	errMatrix := []struct {
		name     string
		args     []string
		wantCode string
		wantExit int
		hooks    keyHooks
	}{
		{"target_with_tag", []string{"key", "copy", "web-1", "--tag", "prod"}, "invalid_usage", 2, keyHooks{}},
		{"empty_tag", []string{"key", "copy", "--tag", ""}, "invalid_value", 2, keyHooks{}},
		{"empty_group", []string{"key", "copy", "--group", ""}, "invalid_value", 2, keyHooks{}},
		{"bad_port", []string{"key", "copy", "alice@10.0.0.5", "-p", "70000"}, "invalid_value", 2, keyHooks{}},
		{"bad_port_str", []string{"key", "copy", "alice@10.0.0.5", "-p", "abc"}, "invalid_value", 2, keyHooks{}},
		{"bad_adhoc_empty_user", []string{"key", "copy", "@10.0.0.5"}, "invalid_value", 2, keyHooks{}},
		{"bad_adhoc_empty_host", []string{"key", "copy", "alice@"}, "invalid_value", 2, keyHooks{}},
		{"adhoc_bind", []string{"key", "copy", "alice@10.0.0.5", "--bind"}, "invalid_usage", 2, keyHooks{}},
		{"split_without_bind", []string{"key", "copy", "web-1", "--split"}, "invalid_usage", 2, keyHooks{}},
		{"shared_bind_no_flag", []string{"key", "copy", "shared-1", "--bind"}, "multi_alias_block", 1, keyHooks{}},
		{"batch_no_match", []string{"key", "copy", "--tag", "none"}, "host_not_found", 1, keyHooks{}},
		{"batch_missing_ssh", []string{"key", "copy", "--tag", "prod"}, "ssh_not_found", 127, keyHooks{lookPath: func(string) (string, error) { return "", exec.ErrNotFound }}},
		{"adhoc_unreachable", []string{"key", "copy", "alice@10.0.0.5"}, "unreachable", 10, keyHooks{runSSH: unreachSSH}},
	}
	for _, tc := range errMatrix {
		out, diag, code := runKeyCLI(append([]string{"--json"}, tc.args...), home, stateDir, nil, nil, nonTTY, tc.hooks)
		if code != tc.wantExit || diag != "" || !strings.Contains(out, `"code":"`+tc.wantCode+`"`) {
			t.Fatalf("%s: code=%d want=%d out=%q diag=%q", tc.name, code, tc.wantExit, out, diag)
		}
	}

	// Windows hint check on ssh_not_found (exit 127).
	var winOut, winDiag bytes.Buffer
	winCode := runWithConfig([]string{"--json", "--lang", "en", "key", "copy", "--tag", "prod"}, &winOut, &winDiag, runConfig{
		stdin:       strings.NewReader(""),
		getenv:      mapEnv(map[string]string{"XDG_STATE_HOME": stateDir, "XDG_CONFIG_HOME": filepath.Join(home, ".config")}),
		userHomeDir: func() (string, error) { return home, nil },
		streamOpts:  ui.StreamOptions{Prober: nonTTY, GOOS: "windows"},
		lookPath:    func(string) (string, error) { return "", exec.ErrNotFound },
	})
	if winCode != 127 || winDiag.String() != "" || !strings.Contains(winOut.String(), `"ssh_not_found"`) || !strings.Contains(winOut.String(), "Optional features") {
		t.Fatalf("windows ssh_not_found: code=%d out=%q diag=%q", winCode, winOut.String(), winDiag.String())
	}

	// key copy --no-verify without --bind must be rejected with invalid_usage (exit 2).
	var nvOut, nvDiag bytes.Buffer
	nvCode := runWithConfig([]string{"--json", "key", "copy", "web-1", "--no-verify"}, &nvOut, &nvDiag, runConfig{
		stdin:       strings.NewReader(""),
		getenv:      mapEnv(map[string]string{"XDG_STATE_HOME": stateDir, "XDG_CONFIG_HOME": filepath.Join(home, ".config")}),
		userHomeDir: func() (string, error) { return home, nil },
		streamOpts:  ui.StreamOptions{Prober: nonTTY},
	})
	if nvCode != 2 || nvDiag.String() != "" || !strings.Contains(nvOut.String(), `"invalid_usage"`) {
		t.Fatalf("key copy --no-verify without --bind: code=%d out=%q diag=%q", nvCode, nvOut.String(), nvDiag.String())
	}
}

func TestKeyCopyAndRevokeConfiguredSSHAndConfirmRMUnaffected(t *testing.T) {
	home := isolateCleanEnv(t)
	cleanColorEnv(t)
	cfgDir := filepath.Join(home, "xdg-cfg")
	stateDir := filepath.Join(home, "xdg-state")
	t.Setenv("XDG_CONFIG_HOME", cfgDir)
	t.Setenv("XDG_STATE_HOME", stateDir)
	sshcDir := filepath.Join(cfgDir, "sshc")
	if err := os.MkdirAll(sshcDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	priv := filepath.Join(sshDir, "id_ed25519")
	pub := priv + ".pub"
	pubKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var wire bytes.Buffer
	writeSSHString := func(b []byte) {
		_ = binary.Write(&wire, binary.BigEndian, uint32(len(b)))
		wire.Write(b)
	}
	writeSSHString([]byte("ssh-ed25519"))
	writeSSHString(pubKey)
	pubLine := "ssh-ed25519 " + base64.StdEncoding.EncodeToString(wire.Bytes()) + " test@local\n"
	if err := os.WriteFile(priv, []byte("PRIVATE\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pub, []byte(pubLine), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sshDir, "config"), []byte("# sshc: tags=prod\nHost web-1\n  HostName 10.0.0.1\n  IdentityFile ~/.ssh/id_ed25519\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	missingSSH := filepath.Join(home, "missing-key-ssh")
	configToml := filepath.Join(sshcDir, "config.toml")
	if err := os.WriteFile(configToml, []byte("ssh = "+jsonStringLiteral(missingSSH)+"\nconfirm_rm = false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", "")

	// 1. Missing configured ssh returns exit 127 with config.toml ssh setting attribution in key copy (single & batch) and key revoke.
	for _, args := range [][]string{
		{"key", "copy", "web-1"},
		{"key", "copy", "--tag", "prod"},
		{"key", "revoke", "web-1", "--yes"},
	} {
		for _, lang := range []string{"en", "zh-CN"} {
			out, diag, code := invoke(append([]string{"--lang", lang, "--json"}, args...)...)
			if code != 127 || diag != "" {
				t.Fatalf("%v (%s json): code=%d out=%q diag=%q", args, lang, code, out, diag)
			}
			var errEnv schema.Envelope[struct{}]
			if err := json.Unmarshal([]byte(out), &errEnv); err != nil || errEnv.OK || errEnv.Error == nil || errEnv.Error.Code != "ssh_not_found" ||
				!strings.Contains(errEnv.Error.Message, missingSSH) || !strings.Contains(errEnv.Error.Message, "config.toml") {
				t.Fatalf("%v (%s json) unexpected envelope: %+v err=%v raw=%q", args, lang, errEnv, err, out)
			}
			out, diag, code = invoke(append([]string{"--lang", lang}, args...)...)
			if code != 127 || out != "" || !strings.Contains(diag, missingSSH) || !strings.Contains(diag, "config.toml") {
				t.Fatalf("%v (%s text): code=%d out=%q diag=%q", args, lang, code, out, diag)
			}
		}
	}

	// 2. confirm_rm = false does NOT skip interactive key revoke confirmation prompt.
	ttyProber := terminal.NewProber(func(int) bool { return true }, func(uintptr) bool { return false }, nil, nil)
	var ttyOut, ttyErr bytes.Buffer
	ttyCode := runWithConfig([]string{"--lang", "en", "key", "revoke", "web-1"}, &ttyOut, &ttyErr, runConfig{
		stdin:       fakeFDReader{Reader: strings.NewReader("n\n"), fd: 302},
		getenv:      mapEnv(map[string]string{"HOME": home, "USERPROFILE": home, "XDG_CONFIG_HOME": cfgDir, "XDG_STATE_HOME": stateDir, "NO_COLOR": "1"}),
		userHomeDir: func() (string, error) { return home, nil },
		streamOpts:  ui.StreamOptions{Prober: ttyProber},
	})
	if ttyCode != 0 || !strings.Contains(ttyOut.String(), "Cancelled") || !strings.Contains(ttyErr.String(), "[y/N]") {
		t.Fatalf("confirm_rm=false should NOT skip key revoke prompt: code=%d out=%q err=%q", ttyCode, ttyOut.String(), ttyErr.String())
	}
}

func TestKeyRotateCLIBilingualConfirmDryRunJSONAndExitCodes(t *testing.T) {
	home := t.TempDir()
	stateDir := filepath.Join(home, "state")
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_STATE_HOME", stateDir)

	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatal(err)
	}
	oldPriv := filepath.Join(sshDir, "id_old")
	oldPrivBytes := []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nsynth-old\n-----END OPENSSH PRIVATE KEY-----\n")
	oldPubBytes := []byte("ssh-ed25519 " + synthKey(41) + " old@db\n")
	if err := os.WriteFile(oldPriv, oldPrivBytes, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(oldPriv+".pub", oldPubBytes, 0644); err != nil {
		t.Fatal(err)
	}
	sharedPriv := filepath.Join(sshDir, "id_shared")
	if err := os.WriteFile(sharedPriv, []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nsynth-shared\n-----END OPENSSH PRIVATE KEY-----\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sharedPriv+".pub", []byte("ssh-ed25519 "+synthKey(42)+" shared@web\n"), 0644); err != nil {
		t.Fatal(err)
	}

	rawCfg := "\xef\xbb\xbf# header comment\r\n" +
		"Host db-main\r\n" +
		"    HostName 10.0.0.5\r\n" +
		"    User deploy\r\n" +
		"    IdentityFile ~/.ssh/id_old # db key\r\n" +
		"\r\n" +
		"Host web-1\n" +
		"    HostName 10.0.1.1\n" +
		"    IdentityFile ~/.ssh/id_shared\n" +
		"\n" +
		"Host web-2\n" +
		"    HostName 10.0.1.2\n" +
		"    IdentityFile ~/.ssh/id_shared\n" +
		"\n" +
		"# sshc: tags=prod group=app\n" +
		"Host shared-1 shared-2\n" +
		"    HostName 10.0.2.1\n" +
		"    IdentityFile ~/.ssh/id_shared\n" +
		"\n" +
		"Host wild-1 wild-*\n" +
		"    HostName 10.0.2.9\n" +
		"    IdentityFile ~/.ssh/id_old\n" +
		"\n" +
		"Host no-key\n" +
		"    HostName 10.0.3.1\n" +
		"\n" +
		"Host dup-host\n" +
		"    HostName 10.0.4.1\n" +
		"    IdentityFile ~/.ssh/id_old\n" +
		"\n" +
		"Host dup-host\n" +
		"    HostName 10.0.4.2\n" +
		"    IdentityFile ~/.ssh/id_old\n"
	cfgPath := filepath.Join(sshDir, "config")
	if err := os.WriteFile(cfgPath, []byte(rawCfg), 0600); err != nil {
		t.Fatal(err)
	}

	fixedNow := func() time.Time { return time.Date(2026, 12, 16, 15, 0, 0, 0, time.UTC) }
	nonTTY := terminal.NewProber(func(int) bool { return false }, func(uintptr) bool { return false }, nil, nil)
	ttyProber := terminal.NewProber(func(int) bool { return true }, func(uintptr) bool { return false }, nil, nil)
	minttyProber := terminal.NewProber(func(int) bool { return false }, func(uintptr) bool { return true }, nil, nil)

	newKeySeed := byte(50)
	fakeGen := func(_ context.Context, args []string, _ bool, _ io.Reader, _ io.Writer) ([]byte, error) {
		var outPath string
		for i := 0; i < len(args)-1; i++ {
			if args[i] == "-f" {
				outPath = args[i+1]
				break
			}
		}
		if err := os.MkdirAll(filepath.Dir(outPath), 0700); err != nil {
			return nil, err
		}
		if err := os.WriteFile(outPath, []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nsynth-new\n-----END OPENSSH PRIVATE KEY-----\n"), 0600); err != nil {
			return nil, err
		}
		newKeySeed++
		if err := os.WriteFile(outPath+".pub", []byte("ssh-ed25519 "+synthKey(newKeySeed)+" rotated@host\n"), 0644); err != nil {
			return nil, err
		}
		return nil, nil
	}
	okSSH := func(_ context.Context, args []string, _ io.Reader, _ io.Writer) ([]byte, []byte, error) {
		if slices.Contains(args, "true") {
			return nil, nil, nil
		}
		return []byte("SSHC_KEY_ADDED\n"), nil, nil
	}
	okRevoke := func(_ context.Context, _ []string, _ sshkey.RevokeTarget, _ bool) sshkey.RevokeSessionResult {
		return sshkey.RevokeSessionResult{ReadyReached: true, Removed: 1}
	}
	baseHooks := keyHooks{
		runKeygen:        fakeGen,
		runSSH:           okSSH,
		runRevokeSession: okRevoke,
		rotateNow:        fixedNow,
	}

	// 1. Bilingual help: key --help & key rotate --help (ssh-copy-id preserved on key --help).
	for _, tc := range []struct {
		args []string
		want []string
	}{
		{[]string{"--lang", "en", "key", "--help"}, []string{"rotate", "ssh-copy-id"}},
		{[]string{"--lang", "zh-CN", "key", "--help"}, []string{"rotate", "ssh-copy-id", "轮换"}},
		{[]string{"--lang", "en", "key", "rotate", "--help"}, []string{"--type", "--out", "--no-passphrase", "--yes", "--dry-run", "--split", "--timeout"}},
		{[]string{"--lang", "zh-CN", "key", "rotate", "--help"}, []string{"--type", "--out", "--no-passphrase", "--yes", "--dry-run", "--split", "轮换"}},
	} {
		out, diag, code := runKeyCLI(tc.args, home, stateDir, nil, nil, nonTTY, baseHooks)
		if code != 0 || diag != "" {
			t.Fatalf("help %v: code=%d diag=%q out=%q", tc.args, code, diag, out)
		}
		for _, w := range tc.want {
			if !strings.Contains(out, w) {
				t.Fatalf("help %v missing %q:\n%s", tc.args, w, out)
			}
		}
	}

	// 2. --dry-run works without --yes, without --no-passphrase, with open pipe, and with missing ssh/ssh-keygen!
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pr.Close()
	defer pw.Close()
	missingToolsHooks := keyHooks{
		lookPath:  func(string) (string, error) { return "", exec.ErrNotFound },
		rotateNow: fixedNow,
	}
	dryEN, dryDiagEN, dryCodeEN := runKeyCLI([]string{"--lang", "en", "key", "rotate", "web-1", "--dry-run"}, home, stateDir, nil, pr, nonTTY, missingToolsHooks)
	if dryCodeEN != 0 || dryDiagEN != "" || !strings.Contains(dryEN, "id_web-1_20261216") || !strings.Contains(dryEN, "web-2") || !strings.Contains(dryEN, "Dry run") {
		t.Fatalf("dry-run EN: code=%d diag=%q out=%q", dryCodeEN, dryDiagEN, dryEN)
	}
	dryZH, dryDiagZH, dryCodeZH := runKeyCLI([]string{"--lang", "zh-CN", "key", "rotate", "web-1", "--dry-run"}, home, stateDir, nil, pr, nonTTY, missingToolsHooks)
	if dryCodeZH != 0 || dryDiagZH != "" || !strings.Contains(dryZH, "预览完成") || !strings.Contains(dryZH, "web-2") {
		t.Fatalf("dry-run ZH: code=%d diag=%q out=%q", dryCodeZH, dryDiagZH, dryZH)
	}
	dryJSON, dryDiagJSON, dryCodeJSON := runKeyCLI([]string{"--json", "--color=always", "key", "rotate", "web-1", "--dry-run"}, home, stateDir, map[string]string{"CLICOLOR_FORCE": "1"}, pr, nonTTY, missingToolsHooks)
	if dryCodeJSON != 0 || dryDiagJSON != "" || strings.Contains(dryJSON, "\x1b") {
		t.Fatalf("dry-run JSON: code=%d diag=%q out=%q", dryCodeJSON, dryDiagJSON, dryJSON)
	}
	var dryEnv struct {
		Schema  string              `json:"schema"`
		Command string              `json:"command"`
		OK      bool                `json:"ok"`
		Data    sshkey.RotateResult `json:"data"`
	}
	if err := json.Unmarshal([]byte(dryJSON), &dryEnv); err != nil || dryEnv.Schema != "sshc/v1" || dryEnv.Command != "key rotate" || !dryEnv.OK ||
		!dryEnv.Data.DryRun || dryEnv.Data.Changed || dryEnv.Data.StoppedAt != nil || dryEnv.Data.TestLogin != "skipped" || dryEnv.Data.Diff == "" || !slices.Contains(dryEnv.Data.OtherHosts, "web-2") {
		t.Fatalf("unexpected dry-run JSON: %+v err=%v raw=%s", dryEnv, err, dryJSON)
	}
	if got, _ := os.ReadFile(cfgPath); string(got) != rawCfg {
		t.Fatal("dry-run mutated ssh_config")
	}
	if _, statErr := os.Stat(filepath.Join(stateDir, "sshc", "backups")); !os.IsNotExist(statErr) {
		t.Fatal("dry-run created backup dir")
	}

	// 3. Confirmation & passphrase guards (open pipe must not block on confirmation_required!).
	crOut, crDiag, crCode := runKeyCLI([]string{"--lang", "en", "key", "rotate", "db-main", "--no-passphrase"}, home, stateDir, nil, pr, nonTTY, baseHooks)
	if crCode != 1 || crOut != "" || !strings.Contains(crDiag, "--yes") {
		t.Fatalf("non-tty confirmation_required text: code=%d out=%q diag=%q", crCode, crOut, crDiag)
	}
	crJOut, crJDiag, crJCode := runKeyCLI([]string{"--output", "json", "--color=always", "key", "rotate", "db-main", "--no-passphrase"}, home, stateDir, map[string]string{"SSHC_LANG": "zh-CN"}, pr, nonTTY, baseHooks)
	if crJCode != 1 || crJDiag != "" || strings.Contains(crJOut, "\x1b") || !strings.Contains(crJOut, `"code":"confirmation_required"`) || !strings.Contains(crJOut, `"data":null`) {
		t.Fatalf("json confirmation_required: code=%d out=%q diag=%q", crJCode, crJOut, crJDiag)
	}
	// SSHC_OUTPUT=json without --yes -> confirmation_required.
	envJOut, envJDiag, envJCode := runKeyCLI([]string{"key", "rotate", "db-main", "--no-passphrase"}, home, stateDir, map[string]string{"SSHC_OUTPUT": "json"}, pr, nonTTY, baseHooks)
	if envJCode != 1 || envJDiag != "" || !strings.Contains(envJOut, `"code":"confirmation_required"`) {
		t.Fatalf("SSHC_OUTPUT=json confirmation_required: code=%d out=%q diag=%q", envJCode, envJOut, envJDiag)
	}

	// Non-TTY / JSON with --yes but without --no-passphrase -> tty_required (1).
	ttyJOut, ttyJDiag, ttyJCode := runKeyCLI([]string{"--json", "key", "rotate", "db-main", "--yes"}, home, stateDir, nil, pr, nonTTY, baseHooks)
	if ttyJCode != 1 || ttyJDiag != "" || !strings.Contains(ttyJOut, `"code":"tty_required"`) || !strings.Contains(ttyJOut, `"data":null`) {
		t.Fatalf("json tty_required: code=%d out=%q diag=%q", ttyJCode, ttyJOut, ttyJDiag)
	}
	// Mintty without --no-passphrase -> tty_required with winpty hint BEFORE confirmation prompt.
	mtIn := &fakeTermReader{Reader: strings.NewReader("y\n"), fd: 778}
	mtOut, mtDiag, mtCode := runKeyCLI([]string{"--lang", "en", "key", "rotate", "db-main"}, home, stateDir, nil, mtIn, minttyProber, baseHooks)
	if mtCode != 1 || mtOut != "" || !strings.Contains(mtDiag, "winpty") || strings.Contains(mtDiag, "[y/N]") {
		t.Fatalf("mintty tty_required: code=%d out=%q diag=%q", mtCode, mtOut, mtDiag)
	}

	// Interactive TTY cancel (n / Enter / EOF) prints prompt to stderr and Cancelled/已取消 to stdout with exit 0.
	for _, inp := range []string{"n\n", "\n", ""} {
		in := &fakeTermReader{Reader: strings.NewReader(inp), fd: 779}
		cOut, cDiag, cCode := runKeyCLI([]string{"--lang", "zh-CN", "key", "rotate", "web-1"}, home, stateDir, nil, in, ttyProber, baseHooks)
		if cCode != 0 || !strings.Contains(cOut, "已取消") || !strings.Contains(cDiag, "[y/N]") || !strings.Contains(cDiag, "web-2") {
			t.Fatalf("interactive cancel %q: code=%d out=%q diag=%q", inp, cCode, cOut, cDiag)
		}
	}
	// Interactive TTY confirm 'y' succeeds (with interactive passphrase mode!).
	yIn := &fakeTermReader{Reader: strings.NewReader("y\n"), fd: 779}
	yOut, yDiag, yCode := runKeyCLI([]string{"--lang", "en", "key", "rotate", "web-1", "--no-verify"}, home, stateDir, nil, yIn, ttyProber, baseHooks)
	if yCode != 0 || !strings.Contains(yDiag, "[y/N]") || !strings.Contains(yOut, "Old private key kept at") || !strings.Contains(yOut, "web-2") {
		t.Fatalf("interactive confirm y: code=%d out=%q diag=%q", yCode, yOut, yDiag)
	}

	// 4. Full JSON success on db-main (verifying lossless BOM/CRLF preservation + old private key intact).
	okJOut, okJDiag, okJCode := runKeyCLI([]string{"--json", "--color=always", "key", "rotate", "db-main", "--no-passphrase", "--yes", "--no-verify"}, home, stateDir, nil, nil, nonTTY, baseHooks)
	if okJCode != 0 || okJDiag != "" || strings.Contains(okJOut, "\x1b") {
		t.Fatalf("json rotate db-main: code=%d diag=%q out=%q", okJCode, okJDiag, okJOut)
	}
	var okEnv struct {
		Schema   string              `json:"schema"`
		Command  string              `json:"command"`
		OK       bool                `json:"ok"`
		Data     sshkey.RotateResult `json:"data"`
		Warnings []WarningItem       `json:"warnings"`
	}
	if err := json.Unmarshal([]byte(okJOut), &okEnv); err != nil || !okEnv.OK || okEnv.Command != "key rotate" ||
		!okEnv.Data.NewKeyGenerated || !okEnv.Data.NewKeyInstalled || okEnv.Data.TestLogin != "ok" || !okEnv.Data.ConfigUpdated ||
		!okEnv.Data.OldKeyRevoked || okEnv.Data.RevokedLines != 1 || okEnv.Data.StoppedAt != nil || okEnv.Data.ContinueHint != nil ||
		len(okEnv.Data.ContinueCommands) != 0 || okEnv.Data.Backup == nil || okEnv.Data.OldKeyPath == nil || *okEnv.Data.OldKeyPath != oldPriv {
		t.Fatalf("unexpected success JSON: %+v err=%v raw=%s", okEnv, err, okJOut)
	}
	if b, _ := os.ReadFile(oldPriv); !bytes.Equal(b, oldPrivBytes) {
		t.Fatal("old private key altered")
	}

	// 5. Already-absent remote old key in ZH text + NO_COLOR=1 (no ANSI).
	absHooks := baseHooks
	absHooks.runRevokeSession = func(_ context.Context, _ []string, _ sshkey.RevokeTarget, _ bool) sshkey.RevokeSessionResult {
		return sshkey.RevokeSessionResult{ReadyReached: true, AlreadyAbsent: true}
	}
	absOut, absDiag, absCode := runKeyCLI([]string{"--lang", "zh-CN", "key", "rotate", "web-2", "--no-passphrase", "--yes", "--no-verify"}, home, stateDir, map[string]string{"NO_COLOR": "1"}, nil, nonTTY, absHooks)
	if absCode != 0 || absDiag != "" || strings.Contains(absOut, "\x1b") || !strings.Contains(absOut, "本就不含旧公钥") || !strings.Contains(absOut, "本地旧私钥未删除") {
		t.Fatalf("already_absent ZH: code=%d out=%q diag=%q", absCode, absOut, absDiag)
	}

	// 6. Step failures in both text (EN/ZH) and JSON (ok:false with data.stopped_at + exact exit codes).
	failCases := []struct {
		name      string
		alias     string
		outPath   string
		hooks     keyHooks
		wantCode  string
		wantExit  int
		wantStop  sshkey.RotateStep
		wantInst  bool
		wantCfgUp bool
	}{
		{
			name:    "gen_failed",
			alias:   "db-main",
			outPath: filepath.Join(sshDir, "id_fail_gen"),
			hooks: keyHooks{
				runKeygen: func(context.Context, []string, bool, io.Reader, io.Writer) ([]byte, error) {
					return []byte("keygen boom"), errors.New("exit 1")
				},
				runSSH:           okSSH,
				runRevokeSession: okRevoke,
				rotateNow:        fixedNow,
			},
			wantCode: "keygen_failed",
			wantExit: 1,
			wantStop: sshkey.RotateStepGen,
		},
		{
			name:    "copy_unreachable",
			alias:   "db-main",
			outPath: filepath.Join(sshDir, "id_fail_copy_unreach"),
			hooks: keyHooks{
				runKeygen: fakeGen,
				runSSH: func(context.Context, []string, io.Reader, io.Writer) ([]byte, []byte, error) {
					return nil, []byte("ssh: connect to host 10.0.0.5: Connection timed out\n"), errors.New("exit 255")
				},
				runRevokeSession: okRevoke,
				rotateNow:        fixedNow,
			},
			wantCode: "unreachable",
			wantExit: 10,
			wantStop: sshkey.RotateStepCopy,
		},
		{
			name:    "copy_test_login_failed",
			alias:   "db-main",
			outPath: filepath.Join(sshDir, "id_fail_test_login"),
			hooks: keyHooks{
				runKeygen: fakeGen,
				runSSH: func(_ context.Context, args []string, _ io.Reader, _ io.Writer) ([]byte, []byte, error) {
					if slices.Contains(args, "true") {
						return nil, []byte("Permission denied (publickey).\n"), errors.New("exit 255")
					}
					return []byte("SSHC_KEY_ADDED\n"), nil, nil
				},
				runRevokeSession: okRevoke,
				rotateNow:        fixedNow,
			},
			wantCode: "test_login_failed",
			wantExit: 1,
			wantStop: sshkey.RotateStepCopy,
			wantInst: true,
		},
		{
			name:    "config_concurrent_mod",
			alias:   "db-main",
			outPath: filepath.Join(sshDir, "id_fail_cfg"),
			hooks: keyHooks{
				runKeygen:        fakeGen,
				runSSH:           okSSH,
				runRevokeSession: okRevoke,
				rotateNow:        fixedNow,
				onBeforeRotateConfigCommit: func() {
					cur, _ := os.ReadFile(cfgPath)
					_ = os.WriteFile(cfgPath, append(cur, []byte("# concurrent\n")...), 0600)
				},
			},
			wantCode: "concurrent_modification",
			wantExit: 1,
			wantStop: sshkey.RotateStepConfig,
			wantInst: true,
		},
		{
			name:    "revoke_unreachable",
			alias:   "db-main",
			outPath: filepath.Join(sshDir, "id_fail_revoke_unreach"),
			hooks: keyHooks{
				runKeygen: fakeGen,
				runSSH:    okSSH,
				runRevokeSession: func(context.Context, []string, sshkey.RevokeTarget, bool) sshkey.RevokeSessionResult {
					return sshkey.RevokeSessionResult{Stderr: "Connection refused\n", Err: errors.New("exit 255")}
				},
				rotateNow: fixedNow,
			},
			wantCode:  "unreachable",
			wantExit:  10,
			wantStop:  sshkey.RotateStepRevoke,
			wantInst:  true,
			wantCfgUp: true,
		},
		{
			name:    "revoke_self_lockout",
			alias:   "db-main",
			outPath: filepath.Join(sshDir, "id_fail_revoke_lockout"),
			hooks: keyHooks{
				runKeygen: fakeGen,
				runSSH:    okSSH,
				runRevokeSession: func(context.Context, []string, sshkey.RevokeTarget, bool) sshkey.RevokeSessionResult {
					return sshkey.RevokeSessionResult{ReadyReached: true, UsedForConnection: true, Aborted: true}
				},
				rotateNow: fixedNow,
			},
			wantCode:  "self_lockout",
			wantExit:  1,
			wantStop:  sshkey.RotateStepRevoke,
			wantInst:  true,
			wantCfgUp: true,
		},
	}

	for _, tc := range failCases {
		t.Run(tc.name, func(t *testing.T) {
			jOut, jDiag, jCode := runKeyCLI([]string{"--json", "--lang", "zh-CN", "key", "rotate", tc.alias, "--out", tc.outPath + "_j", "--no-passphrase", "--yes", "--no-verify"}, home, stateDir, nil, nil, nonTTY, tc.hooks)
			if jCode != tc.wantExit || jDiag != "" || strings.Contains(jOut, "\x1b") {
				t.Fatalf("JSON %s: code=%d want=%d diag=%q out=%q", tc.name, jCode, tc.wantExit, jDiag, jOut)
			}
			var fEnv struct {
				Schema  string               `json:"schema"`
				Command string               `json:"command"`
				OK      bool                 `json:"ok"`
				Data    *sshkey.RotateResult `json:"data"`
				Error   *struct {
					Code    string `json:"code"`
					Message string `json:"message"`
				} `json:"error"`
			}
			if err := json.Unmarshal([]byte(jOut), &fEnv); err != nil || fEnv.OK || fEnv.Command != "key rotate" || fEnv.Error == nil || fEnv.Error.Code != tc.wantCode || fEnv.Data == nil || fEnv.Data.StoppedAt == nil || *fEnv.Data.StoppedAt != tc.wantStop {
				t.Fatalf("unexpected failure JSON for %s: %+v err=%v raw=%s", tc.name, fEnv, err, jOut)
			}
			if fEnv.Data.NewKeyInstalled != tc.wantInst || fEnv.Data.ConfigUpdated != tc.wantCfgUp || fEnv.Data.ContinueHint == nil || *fEnv.Data.ContinueHint == "" || len(fEnv.Data.ContinueCommands) == 0 {
				t.Fatalf("unexpected failure payload fields for %s: %+v", tc.name, fEnv.Data)
			}

			tOut, tDiag, tCode := runKeyCLI([]string{"--lang", "en", "key", "rotate", tc.alias, "--out", tc.outPath + "_t", "--no-passphrase", "--yes", "--no-verify"}, home, stateDir, nil, nil, nonTTY, tc.hooks)
			if tCode != tc.wantExit || tOut != "" || !strings.Contains(tDiag, "Stopped at step: "+string(tc.wantStop)) || !strings.Contains(tDiag, "How to continue:") {
				t.Fatalf("text %s: code=%d want=%d out=%q diag=%q", tc.name, tCode, tc.wantExit, tOut, tDiag)
			}
		})
	}

	// 7. Preflight errors matrix (JSON ok:false, data:null, exact exit codes).
	preflightCases := []struct {
		name     string
		args     []string
		wantCode string
		wantExit int
		hooks    keyHooks
	}{
		{"missing_alias", []string{"key", "rotate"}, "invalid_usage", 2, baseHooks},
		{"extra_args", []string{"key", "rotate", "db-main", "extra"}, "invalid_usage", 2, baseHooks},
		{"bad_type", []string{"key", "rotate", "db-main", "--type", "dsa", "--no-passphrase", "--yes"}, "invalid_value", 2, baseHooks},
		{"bad_timeout", []string{"key", "rotate", "db-main", "--timeout", "0s", "--no-passphrase", "--yes"}, "invalid_value", 2, baseHooks},
		{"empty_out", []string{"key", "rotate", "db-main", "--out", "", "--no-passphrase", "--yes"}, "invalid_value", 2, baseHooks},
		{"host_not_found", []string{"key", "rotate", "ghost", "--no-passphrase", "--yes"}, "host_not_found", 1, baseHooks},
		{"ambiguous_host", []string{"key", "rotate", "dup-host", "--no-passphrase", "--yes"}, "ambiguous_host", 1, baseHooks},
		{"multi_alias_no_split", []string{"key", "rotate", "shared-1", "--no-passphrase", "--yes"}, "multi_alias_block", 1, baseHooks},
		{"wild_split", []string{"key", "rotate", "wild-1", "--split", "--no-passphrase", "--yes"}, "invalid_usage", 2, baseHooks},
		{"no_key_configured", []string{"key", "rotate", "no-key", "--no-passphrase", "--yes"}, "key_not_found", 1, baseHooks},
		{"file_exists", []string{"key", "rotate", "db-main", "--out", oldPriv, "--no-passphrase", "--yes"}, "file_exists", 1, baseHooks},
		{"missing_ssh_keygen", []string{"key", "rotate", "db-main", "--out", filepath.Join(sshDir, "id_no_kg"), "--no-passphrase", "--yes"}, "ssh_keygen_not_found", 127, keyHooks{
			lookPath:  func(string) (string, error) { return "", exec.ErrNotFound },
			rotateNow: fixedNow,
		}},
		{"missing_ssh", []string{"key", "rotate", "db-main", "--out", filepath.Join(sshDir, "id_no_ssh"), "--no-passphrase", "--yes"}, "ssh_not_found", 127, keyHooks{
			lookPath: func(bin string) (string, error) {
				if bin == "ssh-keygen" {
					return "/usr/bin/ssh-keygen", nil
				}
				return "", exec.ErrNotFound
			},
			rotateNow: fixedNow,
		}},
	}
	for _, tc := range preflightCases {
		t.Run("preflight_"+tc.name, func(t *testing.T) {
			out, diag, code := runKeyCLI(append([]string{"--json"}, tc.args...), home, stateDir, nil, nil, nonTTY, tc.hooks)
			if code != tc.wantExit || diag != "" || !strings.Contains(out, `"ok":false`) || !strings.Contains(out, `"data":null`) || !strings.Contains(out, `"code":"`+tc.wantCode+`"`) {
				t.Fatalf("preflight %s: code=%d want=%d diag=%q out=%q", tc.name, code, tc.wantExit, diag, out)
			}
		})
	}

	// Windows Optional features hint on ssh_keygen_not_found and ssh_not_found (exit 127).
	for _, tc := range []struct {
		name     string
		lookPath func(string) (string, error)
		wantCode string
	}{
		{"win_ssh_keygen_missing", func(string) (string, error) { return "", exec.ErrNotFound }, "ssh_keygen_not_found"},
		{"win_ssh_missing", func(bin string) (string, error) {
			if bin == "ssh-keygen" {
				return `C:\Windows\System32\OpenSSH\ssh-keygen.exe`, nil
			}
			return "", exec.ErrNotFound
		}, "ssh_not_found"},
	} {
		var wOut, wDiag bytes.Buffer
		wCode := runWithConfig([]string{"--json", "--lang", "en", "key", "rotate", "db-main", "--out", filepath.Join(sshDir, "id_"+tc.name), "--no-passphrase", "--yes"}, &wOut, &wDiag, runConfig{
			stdin:       strings.NewReader(""),
			getenv:      mapEnv(map[string]string{"XDG_STATE_HOME": stateDir, "XDG_CONFIG_HOME": filepath.Join(home, ".config")}),
			userHomeDir: func() (string, error) { return home, nil },
			streamOpts:  ui.StreamOptions{Prober: nonTTY, GOOS: "windows"},
			keyHooks:    keyHooks{lookPath: tc.lookPath, rotateNow: fixedNow},
		})
		if wCode != 127 || wDiag.String() != "" || !strings.Contains(wOut.String(), `"`+tc.wantCode+`"`) || !strings.Contains(wOut.String(), "Optional features") {
			t.Fatalf("%s: code=%d diag=%q out=%q", tc.name, wCode, wDiag.String(), wOut.String())
		}
	}
}

func TestKeyRotateCrossPlatformLosslessSymlinkBackupAndPermissions(t *testing.T) {
	home := t.TempDir()
	stateDir := filepath.Join(home, "state")
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_STATE_HOME", stateDir)

	sshDir := filepath.Join(home, ".ssh")
	incDir := filepath.Join(sshDir, "conf.d")
	realCfgDir := filepath.Join(home, "dotfiles")
	for _, d := range []string{sshDir, incDir, realCfgDir} {
		if err := os.MkdirAll(d, 0700); err != nil {
			t.Fatal(err)
		}
	}

	oldPriv := filepath.Join(sshDir, "id_inc_old")
	oldPrivBytes := []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nsynth-inc-old\n-----END OPENSSH PRIVATE KEY-----\n")
	oldPubBytes := []byte("\xef\xbb\xbfssh-ed25519 " + synthKey(71) + " inc@old\r\n")
	if err := os.WriteFile(oldPriv, oldPrivBytes, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(oldPriv+".pub", oldPubBytes, 0644); err != nil {
		t.Fatal(err)
	}

	// Symlink ~/.ssh/config -> ~/dotfiles/ssh_config
	realCfg := filepath.Join(realCfgDir, "ssh_config")
	rootCfgBody := "\xef\xbb\xbfInclude " + filepath.ToSlash(filepath.Join(incDir, "*.conf")) + "\r\n\r\nHost root-keep\r\n    HostName 10.1.0.1\r\n"
	if err := os.WriteFile(realCfg, []byte(rootCfgBody), 0600); err != nil {
		t.Fatal(err)
	}
	cfgLink := filepath.Join(sshDir, "config")
	symlinked := false
	if runtime.GOOS != "windows" {
		if err := os.Symlink(realCfg, cfgLink); err == nil {
			symlinked = true
		}
	}
	if !symlinked {
		if err := os.WriteFile(cfgLink, []byte(rootCfgBody), 0600); err != nil {
			t.Fatal(err)
		}
	}

	incFile := filepath.Join(incDir, "work.conf")
	incOrig := "\xef\xbb\xbf# include header\r\n" +
		"# sshc: tags=prod group=core desc=\"Shared cluster\"\r\n" +
		"Host node-a node-b\r\n" +
		"    HostName 10.2.0.1\r\n" +
		"    User ops # keep inline\r\n" +
		"    IdentityFile ~\\.ssh\\id_inc_old # win tilde\r\n" +
		"    UnknownKeyword preserve-value\r\n" +
		"\n" +
		"Host sibling-lf\n" +
		"    HostName 10.2.0.9\n" +
		"    IdentityFile ~/.ssh/id_inc_old\n"
	if err := os.WriteFile(incFile, []byte(incOrig), 0600); err != nil {
		t.Fatal(err)
	}

	fixedNow := func() time.Time { return time.Date(2026, 12, 16, 18, 0, 0, 0, time.UTC) }
	nonTTY := terminal.NewProber(func(int) bool { return false }, func(uintptr) bool { return false }, nil, nil)
	fakeGen := func(_ context.Context, args []string, _ bool, _ io.Reader, _ io.Writer) ([]byte, error) {
		var outPath string
		for i := 0; i < len(args)-1; i++ {
			if args[i] == "-f" {
				outPath = args[i+1]
				break
			}
		}
		if err := os.WriteFile(outPath, []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nsynth-rot\n-----END OPENSSH PRIVATE KEY-----\n"), 0644); err != nil {
			return nil, err
		}
		if err := os.WriteFile(outPath+".pub", []byte("ssh-ed25519 "+synthKey(72)+" node-a@rot\n"), 0644); err != nil {
			return nil, err
		}
		return nil, nil
	}
	hooks := keyHooks{
		runKeygen: fakeGen,
		runSSH: func(_ context.Context, args []string, _ io.Reader, _ io.Writer) ([]byte, []byte, error) {
			if slices.Contains(args, "true") {
				return nil, nil, nil
			}
			return []byte("SSHC_KEY_ADDED\n"), nil, nil
		},
		runRevokeSession: func(context.Context, []string, sshkey.RevokeTarget, bool) sshkey.RevokeSessionResult {
			return sshkey.RevokeSessionResult{ReadyReached: true, Removed: 1}
		},
		rotateNow: fixedNow,
	}

	// 1. --dry-run on Include + --split creates zero files, zero backups, and leaves bytes intact.
	newCustomDir := filepath.Join(home, "new-keys-dir")
	newCustomKey := filepath.Join(newCustomDir, "id_node_a_rot")
	dryOut, dryDiag, dryCode := runKeyCLI([]string{"--json", "key", "rotate", "node-a", "--split", "--out", newCustomKey, "--dry-run"}, home, stateDir, nil, nil, nonTTY, hooks)
	if dryCode != 0 || dryDiag != "" || !strings.Contains(dryOut, `"dry_run":true`) || !strings.Contains(dryOut, `"node-b"`) || !strings.Contains(dryOut, `"sibling-lf"`) {
		t.Fatalf("dry-run include split: code=%d diag=%q out=%q", dryCode, dryDiag, dryOut)
	}
	for _, mustNotExist := range []string{newCustomDir, stateDir, filepath.Join(home, ".config", "sshc")} {
		if _, err := os.Stat(mustNotExist); !os.IsNotExist(err) {
			t.Fatalf("dry-run unexpectedly created %s", mustNotExist)
		}
	}
	if got, _ := os.ReadFile(incFile); string(got) != incOrig {
		t.Fatal("dry-run altered include file")
	}

	// 2. Real commit: creates private parent dir (0700), tightens private key (0600), splits node-a losslessly inside Include file,
	// preserves BOM/CRLF/LF/comments/unknown keywords/symlink, stores backup strictly under $XDG_STATE_HOME/sshc/backups.
	out, diag, code := runKeyCLI([]string{"--json", "key", "rotate", "node-a", "--split", "--out", newCustomKey, "--no-passphrase", "--yes", "--no-verify"}, home, stateDir, nil, nil, nonTTY, hooks)
	if code != 0 || diag != "" {
		t.Fatalf("include split rotate failed: code=%d diag=%q out=%q", code, diag, out)
	}
	var env struct {
		OK   bool                `json:"ok"`
		Data sshkey.RotateResult `json:"data"`
	}
	if err := json.Unmarshal([]byte(out), &env); err != nil || !env.OK || !env.Data.ConfigUpdated || env.Data.Backup == nil {
		t.Fatalf("unexpected include rotate JSON: %+v err=%v raw=%s", env, err, out)
	}
	wantBackupRoot, err := safewrite.Canonical(filepath.Join(stateDir, "sshc", "backups"))
	if err != nil {
		t.Fatal(err)
	}
	if !safewrite.Under(wantBackupRoot, *env.Data.Backup) {
		t.Fatalf("backup stored outside XDG_STATE_HOME/sshc/backups: %s (want under %s)", *env.Data.Backup, wantBackupRoot)
	}
	if !slices.Contains(env.Data.OtherHosts, "node-b") || !slices.Contains(env.Data.OtherHosts, "sibling-lf") {
		t.Fatalf("expected node-b and sibling-lf in other_hosts, got %v", env.Data.OtherHosts)
	}
	if runtime.GOOS != "windows" {
		if dInfo, err := os.Stat(newCustomDir); err != nil || dInfo.Mode().Perm() != 0700 {
			t.Fatalf("new key parent dir mode = %v err=%v, want 0700", dInfo.Mode().Perm(), err)
		}
		if kInfo, err := os.Stat(newCustomKey); err != nil || kInfo.Mode().Perm() != 0600 {
			t.Fatalf("new private key mode = %v err=%v, want 0600", kInfo.Mode().Perm(), err)
		}
	}
	// Symlink ~/.ssh/config must remain a symlink to realCfg, and rootCfgBody must remain byte-for-byte identical.
	if symlinked {
		if target, err := os.Readlink(cfgLink); err != nil || target != realCfg {
			t.Fatalf("symlink broken: target=%q err=%v", target, err)
		}
	}
	if gotRoot, _ := os.ReadFile(realCfg); string(gotRoot) != rootCfgBody {
		t.Fatalf("untouched root config changed")
	}
	// Verify Include file kept BOM, CRLF on split blocks, LF on sibling-lf, comments, unknown keyword, and no temp/backup files in ~/.ssh or conf.d.
	gotInc, _ := os.ReadFile(incFile)
	gotIncStr := string(gotInc)
	if !strings.HasPrefix(gotIncStr, "\xef\xbb\xbf# include header\r\n") ||
		!strings.Contains(gotIncStr, "Host node-b\r\n    HostName 10.2.0.1\r\n    User ops # keep inline\r\n    IdentityFile ~\\.ssh\\id_inc_old # win tilde\r\n    UnknownKeyword preserve-value\r\n") ||
		!strings.Contains(gotIncStr, "# sshc: tags=prod group=core desc=\"Shared cluster\"\r\nHost node-a\r\n    HostName 10.2.0.1\r\n    User ops # keep inline\r\n    IdentityFile "+newCustomKey+" # win tilde\r\n    UnknownKeyword preserve-value\r\n") ||
		!strings.HasSuffix(gotIncStr, "\nHost sibling-lf\n    HostName 10.2.0.9\n    IdentityFile ~/.ssh/id_inc_old\n") {
		t.Fatalf("lossless include split mismatch:\n%q", gotIncStr)
	}
	for _, checkDir := range []string{sshDir, incDir} {
		entries, _ := os.ReadDir(checkDir)
		for _, ent := range entries {
			if strings.HasPrefix(ent.Name(), ".") || strings.Contains(ent.Name(), "backup") {
				t.Fatalf("unexpected temp/backup file in %s: %s", checkDir, ent.Name())
			}
		}
	}
	// Old private key and .pub remain byte-for-byte untouched.
	if b, _ := os.ReadFile(oldPriv); !bytes.Equal(b, oldPrivBytes) {
		t.Fatal("old private key changed")
	}
	if b, _ := os.ReadFile(oldPriv + ".pub"); !bytes.Equal(b, oldPubBytes) {
		t.Fatal("old pub key changed")
	}

	// 3. Unreadable old .pub returns read_failed (exit 1) without creating keys or backups (Unix non-root).
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		if err := os.Chmod(oldPriv+".pub", 0000); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = os.Chmod(oldPriv+".pub", 0644) }()
		rOut, rDiag, rCode := runKeyCLI([]string{"--json", "key", "rotate", "sibling-lf", "--no-passphrase", "--yes"}, home, stateDir, nil, nil, nonTTY, hooks)
		if rCode != 1 || rDiag != "" || !strings.Contains(rOut, `"code":"read_failed"`) || !strings.Contains(rOut, `"data":null`) {
			t.Fatalf("unreadable old .pub: code=%d diag=%q out=%q", rCode, rDiag, rOut)
		}
	}
}
