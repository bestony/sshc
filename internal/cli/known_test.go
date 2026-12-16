package cli

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bestony/sshc/internal/knownhosts"
	sc "github.com/bestony/sshc/internal/sshconfig"
	"github.com/bestony/sshc/internal/terminal"
	"github.com/bestony/sshc/internal/ui"
)

func synthKey(seed byte) string {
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
	return base64.StdEncoding.EncodeToString(buf)
}

func synthHashed(target string, seed byte) string {
	salt := make([]byte, sha1.Size)
	for i := range salt {
		salt[i] = seed + byte(i)
	}
	mac := hmac.New(sha1.New, salt)
	_, _ = mac.Write([]byte(strings.ToLower(target)))
	return "|1|" + base64.StdEncoding.EncodeToString(salt) + "|" + base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

type fakeTermReader struct {
	*strings.Reader
	fd uintptr
}

func (f *fakeTermReader) Fd() uintptr { return f.fd }

func runKnownCLI(
	args []string,
	home, stateDir, sysDir string,
	env map[string]string,
	stdin any,
	prober terminal.Prober,
	keyscan func(context.Context, []string) ([]byte, []byte, error),
) (string, string, int) {
	var out, diag bytes.Buffer
	mergedEnv := map[string]string{
		"XDG_STATE_HOME":  stateDir,
		"XDG_CONFIG_HOME": filepath.Join(home, ".config"),
	}
	for k, v := range env {
		mergedEnv[k] = v
	}
	var rcStdin io.Reader
	if r, ok := stdin.(io.Reader); ok {
		rcStdin = r
	} else {
		rcStdin = strings.NewReader("")
	}
	loadOpts := []sc.LoadOption{sc.WithHomeDir(home), sc.WithSystemSSHDir(sysDir)}
	code := runWithConfig(args, &out, &diag, runConfig{
		stdin:         rcStdin,
		getenv:        mapEnv(mergedEnv),
		userHomeDir:   func() (string, error) { return home, nil },
		streamOpts:    ui.StreamOptions{Prober: prober, GOOS: "linux"},
		knownLoadOpts: loadOpts,
		runKeyscan:    keyscan,
	})
	return out.String(), diag.String(), code
}

func TestKnownCLILsRmScanBilingualColorAndJSON(t *testing.T) {
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	sysDir := filepath.Join(home, "etc-ssh")
	stateDir := filepath.Join(home, "state")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(sysDir, 0700); err != nil {
		t.Fatal(err)
	}

	k1 := synthKey(1)
	k2 := synthKey(2)
	k3 := synthKey(3)
	hashed := synthHashed("[db.internal]:2222", 7)

	khPath := filepath.Join(sshDir, "known_hosts")
	khContent := "[db.internal]:2222,10.0.1.5 ssh-ed25519 " + k1 + " multi\n" +
		hashed + " ssh-ed25519 " + k2 + "\n"
	if err := os.WriteFile(khPath, []byte(khContent), 0600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(sshDir, "config")
	if err := os.WriteFile(cfgPath, []byte("Host db-main\n    HostName db.internal\n    Port 2222\n"), 0600); err != nil {
		t.Fatal(err)
	}

	nonTTY := terminal.NewProber(func(int) bool { return false }, func(uintptr) bool { return false }, nil, nil)
	ttyProber := terminal.NewProber(func(fd int) bool { return fd == 900 }, func(uintptr) bool { return false }, nil, nil)

	// 1. known ls in EN and ZH text, and JSON with --color=always (must be ANSI-free).
	outEN, diagEN, code := runKnownCLI([]string{"--lang", "en", "known", "ls", "db-main"}, home, stateDir, sysDir, nil, nil, nonTTY, nil)
	if code != 0 || diagEN != "" || !strings.Contains(outEN, "FINGERPRINT") || !strings.Contains(outEN, "|1|hashed (matches)") || strings.Contains(outEN, "\x1b") {
		t.Fatalf("known ls en: code=%d out=%q diag=%q", code, outEN, diagEN)
	}
	outZH, diagZH, code := runKnownCLI([]string{"--lang", "zh-CN", "known", "ls", "db-main"}, home, stateDir, sysDir, nil, nil, nonTTY, nil)
	if code != 0 || diagZH != "" || !strings.Contains(outZH, "指纹") || !strings.Contains(outZH, "|1|hashed (matches)") {
		t.Fatalf("known ls zh: code=%d out=%q diag=%q", code, outZH, diagZH)
	}
	outJSON, diagJSON, code := runKnownCLI([]string{"--output", "json", "--color=always", "known", "ls", "db-main"}, home, stateDir, sysDir, map[string]string{"CLICOLOR_FORCE": "1"}, nil, nonTTY, nil)
	if code != 0 || diagJSON != "" || strings.Contains(outJSON, "\x1b") {
		t.Fatalf("known ls json: code=%d out=%q diag=%q", code, outJSON, diagJSON)
	}
	var lsEnv struct {
		Schema  string `json:"schema"`
		Command string `json:"command"`
		OK      bool   `json:"ok"`
		Data    struct {
			Alias   *string                `json:"alias"`
			Target  *string                `json:"target"`
			Entries []knownhosts.EntryView `json:"entries"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(outJSON), &lsEnv); err != nil || lsEnv.Schema != "sshc/v1" || lsEnv.Command != "known ls" || !lsEnv.OK || len(lsEnv.Data.Entries) != 2 {
		t.Fatalf("bad known ls JSON: %v %s", err, outJSON)
	}

	// 2. known rm without --yes in non-TTY and --json -> confirmation_required (exit 1).
	for _, args := range [][]string{{"known", "rm", "db-main"}, {"--json", "known", "rm", "db-main"}} {
		out, diag, code := runKnownCLI(args, home, stateDir, sysDir, map[string]string{"SSHC_LANG": "en"}, nil, nonTTY, nil)
		if code != 1 {
			t.Fatalf("expected exit 1 for %v, got %d out=%q diag=%q", args, code, out, diag)
		}
		if args[0] == "--json" {
			if diag != "" || !strings.Contains(out, `"confirmation_required"`) {
				t.Fatalf("expected JSON confirmation_required on stdout, got out=%q diag=%q", out, diag)
			}
		}
	}

	// 3. known rm --dry-run produces diff without modifying file.
	outDry, _, code := runKnownCLI([]string{"--json", "known", "rm", "db-main", "--dry-run"}, home, stateDir, sysDir, nil, nil, nonTTY, nil)
	if code != 0 || !strings.Contains(outDry, `"dry_run":true`) || !strings.Contains(outDry, `"backup":null`) {
		t.Fatalf("known rm dry-run failed: code=%d out=%q", code, outDry)
	}
	if got, _ := os.ReadFile(khPath); string(got) != khContent {
		t.Fatal("known rm --dry-run modified file")
	}

	// 4. Interactive known rm cancel (Enter) leaves file unchanged, exit 0.
	cancelIn := &fakeTermReader{Reader: strings.NewReader("\n"), fd: 900}
	outCancel, _, code := runKnownCLI([]string{"--lang", "zh-CN", "known", "rm", "db-main"}, home, stateDir, sysDir, nil, cancelIn, ttyProber, nil)
	if code != 0 || !strings.Contains(outCancel, "已取消") {
		t.Fatalf("interactive cancel failed: code=%d out=%q", code, outCancel)
	}

	// 5. known rm --yes --json removes entries and reports backup.
	outRm, diagRm, code := runKnownCLI([]string{"--json", "known", "rm", "db-main", "--yes"}, home, stateDir, sysDir, nil, nil, nonTTY, nil)
	if code != 0 || diagRm != "" || !strings.Contains(outRm, `"changed":true`) || !strings.Contains(outRm, `"removed":2`) {
		t.Fatalf("known rm --yes failed: code=%d out=%q diag=%q", code, outRm, diagRm)
	}
	afterRm, _ := os.ReadFile(khPath)
	if string(afterRm) != "10.0.1.5 ssh-ed25519 "+k1+" multi\n" {
		t.Fatalf("unexpected known_hosts after rm: %q", string(afterRm))
	}

	// 6. known scan --yes --json adds scanned key, then missing ssh-keyscan returns 127.
	fakeScan := func(_ context.Context, _ []string) ([]byte, []byte, error) {
		return []byte("[db.internal]:2222 ssh-ed25519 " + k3 + "\n"), nil, nil
	}
	outScan, diagScan, code := runKnownCLI([]string{"--json", "known", "scan", "db-main", "--yes"}, home, stateDir, sysDir, nil, nil, nonTTY, fakeScan)
	if code != 0 || diagScan != "" || !strings.Contains(outScan, `"command":"known scan"`) || !strings.Contains(outScan, `"added":1`) {
		t.Fatalf("known scan failed: code=%d out=%q diag=%q", code, outScan, diagScan)
	}

	missingScan := func(_ context.Context, _ []string) ([]byte, []byte, error) {
		return nil, nil, &knownhosts.Error{Code: "ssh_keyscan_not_found", Detail: "ssh-keyscan"}
	}
	outMiss, diagMiss, code := runKnownCLI([]string{"--json", "known", "scan", "db-main", "--yes"}, home, stateDir, sysDir, map[string]string{"SSHC_LANG": "zh-CN"}, nil, nonTTY, missingScan)
	if code != 127 || diagMiss != "" || !strings.Contains(outMiss, `"ssh_keyscan_not_found"`) || !strings.Contains(outMiss, "ssh-keyscan") {
		t.Fatalf("missing ssh-keyscan: code=%d out=%q diag=%q", code, outMiss, diagMiss)
	}

	// 7. Invalid --timeout -> invalid_value (exit 2), missing host -> host_not_found (exit 1).
	outTO, diagTO, code := runKnownCLI([]string{"--json", "known", "scan", "db-main", "--timeout", "bad"}, home, stateDir, sysDir, nil, nil, nonTTY, fakeScan)
	if code != 2 || diagTO != "" || !strings.Contains(outTO, `"invalid_value"`) {
		t.Fatalf("invalid timeout: code=%d out=%q diag=%q", code, outTO, diagTO)
	}
	outNF, diagNF, code := runKnownCLI([]string{"--json", "known", "ls", "no-such-host"}, home, stateDir, sysDir, nil, nil, nonTTY, nil)
	if code != 1 || diagNF != "" || !strings.Contains(outNF, `"host_not_found"`) {
		t.Fatalf("host_not_found: code=%d out=%q diag=%q", code, outNF, diagNF)
	}
}

type hookTermReader struct {
	fd     uintptr
	before func()
	done   bool
	data   string
}

func (r *hookTermReader) Fd() uintptr { return r.fd }
func (r *hookTermReader) Read(p []byte) (int, error) {
	if r.before != nil {
		fn := r.before
		r.before = nil
		fn()
	}
	if r.done {
		return 0, io.EOF
	}
	r.done = true
	n := copy(p, r.data)
	return n, nil
}

func TestKnownCLIUnifiedErrorAndExitCodes(t *testing.T) {
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	sysDir := filepath.Join(home, "etc-ssh")
	stateDir := filepath.Join(home, "state")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(sysDir, 0700); err != nil {
		t.Fatal(err)
	}

	k1 := synthKey(15)
	khPath := filepath.Join(sshDir, "known_hosts")
	khInitial := "[db.internal]:2222 ssh-ed25519 " + k1 + "\n"
	if err := os.WriteFile(khPath, []byte(khInitial), 0600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(sshDir, "config")
	cfgBody := strings.Join([]string{
		"Host db-main",
		"    HostName db.internal",
		"    Port 2222",
		"Host dup",
		"    HostName 10.0.0.1",
		"Host dup",
		"    HostName 10.0.0.2",
		"Host no-kh",
		"    HostName 10.0.0.3",
		"    UserKnownHostsFile none",
		"",
	}, "\n")
	if err := os.WriteFile(cfgPath, []byte(cfgBody), 0600); err != nil {
		t.Fatal(err)
	}

	nonTTY := terminal.NewProber(func(int) bool { return false }, func(uintptr) bool { return false }, nil, nil)
	ttyProber := terminal.NewProber(func(fd int) bool { return fd == 901 }, func(uintptr) bool { return false }, nil, nil)
	fakeScan := func(_ context.Context, _ []string) ([]byte, []byte, error) {
		return []byte("[db.internal]:2222 ssh-ed25519 " + synthKey(16) + "\n"), nil, nil
	}

	// 1. host_not_found (1), ambiguous_host (1), invalid_usage (2), invalid_value (2), confirmation_required (1).
	cases := []struct {
		name     string
		args     []string
		wantCode string
		wantExit int
	}{
		{"ls_host_not_found", []string{"known", "ls", "missing"}, "host_not_found", 1},
		{"rm_host_not_found", []string{"known", "rm", "missing", "--yes"}, "host_not_found", 1},
		{"scan_host_not_found", []string{"known", "scan", "missing", "--yes"}, "host_not_found", 1},
		{"ambiguous_host", []string{"known", "ls", "dup"}, "ambiguous_host", 1},
		{"unknown_subcmd", []string{"known", "bogus"}, "invalid_usage", 2},
		{"ls_extra_arg", []string{"known", "ls", "db-main", "extra"}, "invalid_usage", 2},
		{"rm_missing_arg", []string{"known", "rm"}, "invalid_usage", 2},
		{"scan_missing_arg", []string{"known", "scan"}, "invalid_usage", 2},
		{"unknown_flag", []string{"known", "ls", "--nope"}, "invalid_usage", 2},
		{"scan_bad_timeout", []string{"known", "scan", "db-main", "--timeout", "0s"}, "invalid_value", 2},
		{"scan_none_kh", []string{"known", "scan", "no-kh", "--yes"}, "invalid_value", 2},
		{"scan_confirmation_required", []string{"known", "scan", "db-main"}, "confirmation_required", 1},
	}
	for _, tc := range cases {
		for _, lang := range []string{"en", "zh-CN"} {
			jArgs := append([]string{"--json", "--lang", lang}, tc.args...)
			out, diag, code := runKnownCLI(jArgs, home, stateDir, sysDir, nil, nil, nonTTY, fakeScan)
			if code != tc.wantExit || diag != "" || !strings.Contains(out, `"code":"`+tc.wantCode+`"`) {
				t.Fatalf("%s (%s json): code=%d want=%d out=%q diag=%q", tc.name, lang, code, tc.wantExit, out, diag)
			}
			tArgs := append([]string{"--lang", lang}, tc.args...)
			_, tDiag, tCode := runKnownCLI(tArgs, home, stateDir, sysDir, nil, nil, nonTTY, fakeScan)
			if tCode != tc.wantExit || tDiag == "" {
				t.Fatalf("%s (%s text): code=%d want=%d diag=%q", tc.name, lang, tCode, tc.wantExit, tDiag)
			}
		}
	}

	// 2. Concurrent modification during interactive known rm -> concurrent_modification (exit 1) & external edit preserved.
	external := khInitial + "peer.example ssh-ed25519 " + k1 + "\n"
	concIn := &hookTermReader{
		fd:   901,
		data: "y\n",
		before: func() {
			_ = os.WriteFile(khPath, []byte(external), 0600)
		},
	}
	outConc, diagConc, codeConc := runKnownCLI([]string{"--lang", "en", "known", "rm", "db-main"}, home, stateDir, sysDir, nil, concIn, ttyProber, nil)
	if codeConc != 1 || outConc != "" || !strings.Contains(diagConc, "concurrently") {
		t.Fatalf("known rm concurrent_modification text: code=%d out=%q diag=%q", codeConc, outConc, diagConc)
	}
	if got, _ := os.ReadFile(khPath); string(got) != external {
		t.Fatalf("external known_hosts edit was overwritten: got=%q", string(got))
	}
	// Verify JSON mapping of concurrent_modification from knownhosts.Error (via runKeyscan returning the error).
	concErrScan := func(context.Context, []string) ([]byte, []byte, error) {
		return nil, nil, &knownhosts.Error{Code: "concurrent_modification", Detail: khPath}
	}
	outConcJSON, diagConcJSON, codeConcJSON := runKnownCLI([]string{"--json", "--lang", "zh-CN", "known", "scan", "db-main", "--yes"}, home, stateDir, sysDir, nil, nil, nonTTY, concErrScan)
	if codeConcJSON != 1 || diagConcJSON != "" || !strings.Contains(outConcJSON, `"code":"concurrent_modification"`) {
		t.Fatalf("known concurrent_modification json: code=%d out=%q diag=%q", codeConcJSON, outConcJSON, diagConcJSON)
	}

	// 3. Read failure: syntax error (read_failed, exit 1, file & line number in message) and directory as config.
	badHome := t.TempDir()
	badSSH := filepath.Join(badHome, ".ssh")
	if err := os.MkdirAll(badSSH, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(badSSH, "config"), []byte("Host \"broken\n    HostName 10.0.0.1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "zh-CN"} {
		outSyn, diagSyn, codeSyn := runKnownCLI([]string{"--json", "--lang", lang, "known", "ls"}, badHome, stateDir, sysDir, nil, nil, nonTTY, nil)
		if codeSyn != 1 || diagSyn != "" || !strings.Contains(outSyn, `"code":"read_failed"`) || !strings.Contains(outSyn, "config:1:") {
			t.Fatalf("known syntax read_failed (%s): code=%d out=%q diag=%q", lang, codeSyn, outSyn, diagSyn)
		}
	}
	dirHome := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dirHome, ".ssh", "config"), 0700); err != nil {
		t.Fatal(err)
	}
	outDir, diagDir, codeDir := runKnownCLI([]string{"--json", "known", "ls"}, dirHome, stateDir, sysDir, nil, nil, nonTTY, nil)
	if codeDir != 1 || diagDir != "" || !strings.Contains(outDir, `"code":"read_failed"`) {
		t.Fatalf("known dir read_failed: code=%d out=%q diag=%q", codeDir, outDir, diagDir)
	}

	// 4. Write failure: state backup path blocked by regular file -> write_failed (exit 1).
	blockingState := filepath.Join(home, "state-as-file")
	if err := os.WriteFile(blockingState, []byte("not-a-dir"), 0600); err != nil {
		t.Fatal(err)
	}
	outWF, diagWF, codeWF := runKnownCLI([]string{"--json", "known", "rm", "db-main", "--yes"}, home, blockingState, sysDir, nil, nil, nonTTY, nil)
	if codeWF != 1 || diagWF != "" || !strings.Contains(outWF, `"code":"write_failed"`) {
		t.Fatalf("known rm write_failed: code=%d out=%q diag=%q", codeWF, outWF, diagWF)
	}
}

func TestKnownRMRespectsBackupSettingAndIgnoresConfirmRM(t *testing.T) {
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	sysDir := filepath.Join(home, "etc-ssh")
	stateDir := filepath.Join(home, "state")
	cfgDir := filepath.Join(home, ".config", "sshc")
	for _, d := range []string{sshDir, sysDir, cfgDir} {
		if err := os.MkdirAll(d, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "config.toml"), []byte("backup = 2\nconfirm_rm = false\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sshDir, "config"), []byte("Host db-main\n    HostName db.internal\n    Port 2222\n"), 0600); err != nil {
		t.Fatal(err)
	}
	khPath := filepath.Join(sshDir, "known_hosts")
	if err := os.WriteFile(khPath, []byte("[db.internal]:2222 ssh-ed25519 "+synthKey(21)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	// confirm_rm = false MUST NOT skip interactive confirmation for known rm.
	ttyProber := terminal.NewProber(func(fd int) bool { return fd == 905 }, func(uintptr) bool { return false }, nil, nil)
	ttyIn := &hookTermReader{fd: 905, data: "\n"}
	outCancel, diagCancel, codeCancel := runKnownCLI([]string{"known", "rm", "db-main"}, home, stateDir, sysDir, nil, ttyIn, ttyProber, nil)
	if codeCancel != 0 || !strings.Contains(outCancel, "Cancelled") || !strings.Contains(diagCancel, "[y/N]") {
		t.Fatalf("known rm should still prompt when confirm_rm=false: code=%d out=%q diag=%q", codeCancel, outCancel, diagCancel)
	}

	// Writing 4 times with backup = 2 retains only 2 backups in backups/known_hosts.
	nonTTY := terminal.NewProber(func(int) bool { return false }, func(uintptr) bool { return false }, nil, nil)
	for i := 1; i <= 4; i++ {
		if err := os.WriteFile(khPath, []byte("[db.internal]:2222 ssh-ed25519 "+synthKey(byte(21+i))+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		_, diag, code := runKnownCLI([]string{"known", "rm", "db-main", "--yes"}, home, stateDir, sysDir, nil, nil, nonTTY, nil)
		if code != 0 || diag != "" {
			t.Fatalf("known rm iter %d failed: code=%d diag=%q", i, code, diag)
		}
	}
	entries, err := os.ReadDir(filepath.Join(stateDir, "sshc", "backups", "known_hosts"))
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, e := range entries {
		if !e.IsDir() && !strings.HasPrefix(e.Name(), ".") {
			count++
		}
	}
	if count != 2 {
		t.Fatalf("known_hosts backups with backup=2 after 4 writes = %d, want 2", count)
	}
}
