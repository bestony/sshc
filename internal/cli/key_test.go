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
