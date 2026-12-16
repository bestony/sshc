package cli

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/bestony/sshc/internal/safewrite"
	"github.com/bestony/sshc/internal/schema"
	"github.com/bestony/sshc/internal/terminal"
	"github.com/bestony/sshc/internal/ui"
)

// buildAcceptanceFakeSSH compiles a cross-platform fake ssh executable that records every
// invocation into the file path in SSHC_FAKE_SSH_LOG and responds appropriately to -V, -G,
// key copy, key revoke, connect, tunnel, and exec invocations.
func buildAcceptanceFakeSSH(t *testing.T, dir, name string) string {
	t.Helper()
	if runtime.GOOS == "windows" && !strings.HasSuffix(name, ".exe") {
		name += ".exe"
	}
	src := `package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

func main() {
	args := os.Args[1:]
	if logPath := os.Getenv("SSHC_FAKE_SSH_LOG"); logPath != "" {
		f, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err == nil {
			b, _ := json.Marshal(args)
			_, _ = f.Write(append(b, '\n'))
			_ = f.Close()
		}
	}
	if len(args) > 0 && args[0] == "-V" {
		fmt.Fprintln(os.Stderr, "OpenSSH_9.3p1, OpenSSL 3.0.0")
		return
	}
	if len(args) > 0 && args[0] == "-G" {
		fmt.Println("hostname 10.99.99.99")
		fmt.Println("port 2299")
		fmt.Println("user fakeuser")
		return
	}
	for _, a := range args {
		if strings.Contains(a, "SSHC_KEY_ADDED") {
			fmt.Println("SSHC_KEY_ADDED")
			return
		}
		if strings.Contains(a, "SSHC_REVOKE_READY") {
			fmt.Fprintln(os.Stderr, "debug1: Sending command: sh -c ...")
			fmt.Println("SSHC_REVOKE_READY")
			sc := bufio.NewScanner(os.Stdin)
			for sc.Scan() {
			}
			fmt.Println("SSHC_REVOKE_REMOVED 1")
			return
		}
	}
	_ = json.NewEncoder(os.Stdout).Encode(args)
}
`
	srcPath := filepath.Join(dir, "fake_ssh_acceptance.go")
	if err := os.WriteFile(srcPath, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	binPath := filepath.Join(dir, name)
	if out, err := exec.Command("go", "build", "-o", binPath, srcPath).CombinedOutput(); err != nil {
		t.Fatalf("build acceptance fake ssh: %v\n%s", err, out)
	}
	return binPath
}

func writeTestEd25519KeyPair(t *testing.T, privPath string) {
	t.Helper()
	pubKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var wire bytes.Buffer
	writeStr := func(b []byte) {
		_ = binary.Write(&wire, binary.BigEndian, uint32(len(b)))
		wire.Write(b)
	}
	writeStr([]byte("ssh-ed25519"))
	writeStr(pubKey)
	pubLine := "ssh-ed25519 " + base64.StdEncoding.EncodeToString(wire.Bytes()) + " acceptance@local\n"
	if err := os.WriteFile(privPath, []byte("PRIVATE-TEST-KEY\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(privPath+".pub", []byte(pubLine), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestSettingsBackupSSHConfirmRME2EAcceptance(t *testing.T) {
	home := isolateCleanEnv(t)
	cleanColorEnv(t)
	cfgDir := filepath.Join(home, "xdg-cfg")
	stateDir := filepath.Join(home, "xdg-state")
	t.Setenv("XDG_CONFIG_HOME", cfgDir)
	t.Setenv("XDG_STATE_HOME", stateDir)
	t.Setenv("SSHC_LANG", "en")

	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	extraCfg := filepath.Join(sshDir, "extra.conf")
	extraBody := "Host extra-1\n    HostName 10.0.2.1\n"
	for i := 1; i <= 5; i++ {
		extraBody += fmt.Sprintf("Host kh-%d\n    HostName host%d.example.com\n", i, i)
	}
	if err := os.WriteFile(extraCfg, []byte(extraBody), 0o600); err != nil {
		t.Fatal(err)
	}
	mainCfg := filepath.Join(sshDir, "config")
	mainBody := strings.Join([]string{
		"Include extra.conf",
		"# sshc: tags=prod tunnel.db=L:5432:localhost:5432",
		"Host web-1",
		"    HostName 10.0.1.10",
		"    Port 2200",
		"    IdentityFile ~/.ssh/id_ed25519",
		"Host rm-target",
		"    HostName 10.0.1.20",
		"Host rm-target-2",
		"    HostName 10.0.1.21",
		"",
	}, "\n")
	if err := os.WriteFile(mainCfg, []byte(mainBody), 0o600); err != nil {
		t.Fatal(err)
	}
	writeTestEd25519KeyPair(t, filepath.Join(sshDir, "id_ed25519"))

	pubBytes, err := os.ReadFile(filepath.Join(sshDir, "id_ed25519.pub"))
	if err != nil {
		t.Fatal(err)
	}
	pubParts := strings.Fields(string(pubBytes))
	pubKeySpec := pubParts[0] + " " + pubParts[1]
	khPath := filepath.Join(sshDir, "known_hosts")
	var khLines []string
	for i := 1; i <= 6; i++ {
		khLines = append(khLines, fmt.Sprintf("host%d.example.com %s", i, pubKeySpec))
	}
	if err := os.WriteFile(khPath, []byte(strings.Join(khLines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// =========================================================================
	// Acceptance 1: backup = 3, 5 consecutive writes across all 3 backup scopes
	//               (ssh_config, known_hosts, config.toml) -> retain only 3 each;
	//               lowering backup prunes lazily on next write.
	// =========================================================================
	t.Run("acceptance_1_backup_retention_across_all_three_scopes", func(t *testing.T) {
		if out, diag, code := invoke("settings", "set", "backup", "3"); code != 0 || diag != "" {
			t.Fatalf("settings set backup 3: code=%d out=%q diag=%q", code, out, diag)
		}

		// Create 1 backup for extra.conf to ensure per-file pruning does not touch sibling Include backups.
		if out, diag, code := invoke("set", "extra-1", "Port", "2201"); code != 0 || diag != "" {
			t.Fatalf("set extra-1: code=%d out=%q diag=%q", code, out, diag)
		}

		// 5 consecutive writes to ~/.ssh/config -> only 3 backups retained for mainCfg.
		for i := 1; i <= 5; i++ {
			if out, diag, code := invoke("set", "web-1", "Port", strconv.Itoa(2200+i)); code != 0 || diag != "" {
				t.Fatalf("ssh_config write #%d: code=%d out=%q diag=%q", i, code, out, diag)
			}
		}
		listBackups := func(target string) int {
			t.Helper()
			out, diag, code := invoke("backup", "ls", target, "--json")
			if code != 0 || diag != "" {
				t.Fatalf("backup ls %s: code=%d out=%q diag=%q", target, code, out, diag)
			}
			var env schema.Envelope[schema.BackupListData]
			if err := json.Unmarshal([]byte(out), &env); err != nil || !env.OK || env.Data == nil {
				t.Fatalf("decode backup ls %s: err=%v raw=%q", target, err, out)
			}
			return len(env.Data.Backups)
		}
		if got := listBackups(mainCfg); got != 3 {
			t.Fatalf("ssh_config backups after 5 writes with backup=3: got %d, want 3", got)
		}
		if got := listBackups(extraCfg); got != 1 {
			t.Fatalf("extra.conf backups should remain 1, got %d", got)
		}

		// 5 consecutive writes to known_hosts -> only 3 backups in backups/known_hosts/.
		for i := 1; i <= 5; i++ {
			if out, diag, code := invoke("known", "rm", fmt.Sprintf("kh-%d", i), "--yes"); code != 0 || diag != "" {
				t.Fatalf("known rm #%d: code=%d out=%q diag=%q", i, code, out, diag)
			}
		}
		khBackupDir := filepath.Join(stateDir, "sshc", "backups", "known_hosts")
		khEntries, err := os.ReadDir(khBackupDir)
		if err != nil {
			t.Fatalf("read known_hosts backup dir: %v", err)
		}
		khFiles := 0
		for _, e := range khEntries {
			if !e.IsDir() && !strings.HasPrefix(e.Name(), ".") {
				khFiles++
			}
		}
		if khFiles != 3 {
			t.Fatalf("known_hosts backups after 5 writes with backup=3: got %d, want 3", khFiles)
		}

		// 5 consecutive writes to config.toml -> only 3 backups in backups/settings/.
		modes := []string{"never", "always", "auto", "never", "always"}
		for i, m := range modes {
			if out, diag, code := invoke("settings", "set", "color", m); code != 0 || diag != "" {
				t.Fatalf("settings write #%d (%s): code=%d out=%q diag=%q", i+1, m, code, out, diag)
			}
		}
		setBackupDir := filepath.Join(stateDir, "sshc", "backups", "settings")
		setEntries, err := os.ReadDir(setBackupDir)
		if err != nil {
			t.Fatalf("read settings backup dir: %v", err)
		}
		setFiles := 0
		for _, e := range setEntries {
			if !e.IsDir() && !strings.HasPrefix(e.Name(), ".") {
				setFiles++
			}
		}
		if setFiles != 3 {
			t.Fatalf("settings backups after 5 writes with backup=3: got %d, want 3", setFiles)
		}

		// Lowering backup from 3 -> 2 does NOT prune ssh_config immediately, only on next write.
		if out, diag, code := invoke("settings", "set", "backup", "2"); code != 0 || diag != "" {
			t.Fatalf("settings set backup 2: code=%d out=%q diag=%q", code, out, diag)
		}
		if got := listBackups(mainCfg); got != 3 {
			t.Fatalf("ssh_config backups before next write after lowering backup=2: got %d, want 3", got)
		}
		if out, diag, code := invoke("set", "web-1", "Port", "2299"); code != 0 || diag != "" {
			t.Fatalf("ssh_config next write after lowering backup=2: code=%d out=%q diag=%q", code, out, diag)
		}
		if got := listBackups(mainCfg); got != 2 {
			t.Fatalf("ssh_config backups after next write with backup=2: got %d, want 2", got)
		}
	})

	// =========================================================================
	// Acceptance 2: ssh pointing to a fake ssh invokes it across connect, tunnel,
	//               exec, show, doctor, key copy, key revoke, and renders it in
	//               cmd / cmd --expand; check stays pure TCP (zero ssh calls).
	// =========================================================================
	t.Run("acceptance_2_custom_fake_ssh_invoked_by_all_callers_and_check_pure_tcp", func(t *testing.T) {
		fakeDir := filepath.Join(home, "custom ssh bin")
		if err := os.MkdirAll(fakeDir, 0o700); err != nil {
			t.Fatal(err)
		}
		fakeSSH := buildAcceptanceFakeSSH(t, fakeDir, "fake-ssh")
		logPath := filepath.Join(t.TempDir(), "invocations.jsonl")
		t.Setenv("SSHC_FAKE_SSH_LOG", logPath)
		t.Setenv("PATH", "")

		if out, diag, code := invoke("settings", "set", "ssh", fakeSSH); code != 0 || diag != "" {
			t.Fatalf("settings set ssh: code=%d out=%q diag=%q", code, out, diag)
		}

		readLogLines := func() []string {
			t.Helper()
			b, err := os.ReadFile(logPath)
			if err != nil {
				if os.IsNotExist(err) {
					return nil
				}
				t.Fatal(err)
			}
			raw := strings.TrimSpace(string(b))
			if raw == "" {
				return nil
			}
			return strings.Split(raw, "\n")
		}
		clearLog := func() {
			t.Helper()
			_ = os.Remove(logPath)
		}

		// 1. connect
		clearLog()
		if out, diag, code := invoke("connect", "web-1"); code != 0 || diag != "" || !strings.Contains(out, `"web-1"`) {
			t.Fatalf("connect fake ssh: code=%d out=%q diag=%q", code, out, diag)
		}
		if len(readLogLines()) != 1 {
			t.Fatalf("connect expected 1 fake ssh invocation, got %v", readLogLines())
		}

		// 2. tunnel
		clearLog()
		if out, diag, code := invoke("tunnel", "web-1", "db"); code != 0 || diag != "" || !strings.Contains(out, `"-L"`) {
			t.Fatalf("tunnel fake ssh: code=%d out=%q diag=%q", code, out, diag)
		}
		if len(readLogLines()) != 1 {
			t.Fatalf("tunnel expected 1 fake ssh invocation, got %v", readLogLines())
		}

		// 3. exec
		clearLog()
		if out, diag, code := invoke("exec", "web-1", "--json", "--", "uptime"); code != 0 || diag != "" || !strings.Contains(out, `"succeeded":1`) {
			t.Fatalf("exec fake ssh: code=%d out=%q diag=%q", code, out, diag)
		}
		if len(readLogLines()) != 1 {
			t.Fatalf("exec expected 1 fake ssh invocation, got %v", readLogLines())
		}

		// 4. show
		clearLog()
		outShow, diagShow, codeShow := invoke("show", "web-1", "--json")
		if codeShow != 0 || diagShow != "" {
			t.Fatalf("show fake ssh: code=%d out=%q diag=%q", codeShow, outShow, diagShow)
		}
		var showEnv schema.Envelope[schema.ShowData]
		if err := json.Unmarshal([]byte(outShow), &showEnv); err != nil || !showEnv.OK || showEnv.Data == nil || showEnv.Data.EffectiveMode != "openssh" {
			t.Fatalf("show fake ssh unexpected json: %+v err=%v", showEnv, err)
		}
		if len(readLogLines()) != 1 {
			t.Fatalf("show expected 1 fake ssh invocation, got %v", readLogLines())
		}

		// 5. doctor
		clearLog()
		var docOut, docDiag bytes.Buffer
		docCode := runWithConfig([]string{"--lang", "en", "doctor", "--json"}, &docOut, &docDiag, runConfig{
			getenv:      mapEnv(map[string]string{"HOME": home, "USERPROFILE": home, "XDG_CONFIG_HOME": cfgDir, "XDG_STATE_HOME": stateDir, "PATH": "", "SSHC_FAKE_SSH_LOG": logPath}),
			userHomeDir: func() (string, error) { return home, nil },
			auditPermissions: func(string, []string, string) []safewrite.PermissionIssue {
				return nil
			},
		})
		if docCode != 0 || docDiag.String() != "" {
			t.Fatalf("doctor fake ssh: code=%d out=%q diag=%q", docCode, docOut.String(), docDiag.String())
		}
		docEnv := parseDoctorJSON(t, docOut.String())
		if !docEnv.OK || docEnv.Data == nil || docEnv.Data.OpenSSHVersion == nil || *docEnv.Data.OpenSSHVersion != "9.3" {
			t.Fatalf("doctor fake ssh expected version 9.3, got %+v", docEnv.Data)
		}
		if len(readLogLines()) != 1 {
			t.Fatalf("doctor expected 1 fake ssh invocation, got %v", readLogLines())
		}

		// 6. key copy (install + verify login -> 2 fake ssh invocations)
		clearLog()
		if out, diag, code := invoke("key", "copy", "web-1", "--json"); code != 0 || diag != "" || !strings.Contains(out, `"installed":true`) {
			t.Fatalf("key copy fake ssh: code=%d out=%q diag=%q", code, out, diag)
		}
		if len(readLogLines()) != 2 {
			t.Fatalf("key copy expected 2 fake ssh invocations (install + verify), got %v", readLogLines())
		}

		// 7. key revoke
		clearLog()
		if out, diag, code := invoke("key", "revoke", "web-1", "--yes", "--json"); code != 0 || diag != "" || !strings.Contains(out, `"removed":1`) {
			t.Fatalf("key revoke fake ssh: code=%d out=%q diag=%q", code, out, diag)
		}
		if len(readLogLines()) != 1 {
			t.Fatalf("key revoke expected 1 fake ssh invocation, got %v", readLogLines())
		}

		// 8. cmd & cmd --expand output the configured ssh path.
		for _, args := range [][]string{{"cmd", "web-1", "--json"}, {"cmd", "web-1", "--expand", "--json"}} {
			out, diag, code := invoke(args...)
			if code != 0 || diag != "" {
				t.Fatalf("%v: code=%d out=%q diag=%q", args, code, out, diag)
			}
			var cmdEnv schema.Envelope[schema.CmdData]
			if err := json.Unmarshal([]byte(out), &cmdEnv); err != nil || !cmdEnv.OK || cmdEnv.Data == nil || len(cmdEnv.Data.Argv) == 0 || cmdEnv.Data.Argv[0] != fakeSSH {
				t.Fatalf("%v argv[0] mismatch: %+v err=%v", args, cmdEnv.Data, err)
			}
		}

		// 9. check stays pure TCP and NEVER invokes fake ssh.
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go func() {
			for {
				c, acceptErr := ln.Accept()
				if acceptErr != nil {
					return
				}
				_ = c.Close()
			}
		}()
		_, portStr, err := net.SplitHostPort(ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		probeCfg := filepath.Join(t.TempDir(), "probe.conf")
		if err := os.WriteFile(probeCfg, []byte("Host probe-local\n    HostName 127.0.0.1\n    Port "+portStr+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		clearLog()
		outChk, diagChk, codeChk := invoke("--config", probeCfg, "check", "probe-local", "--json")
		if codeChk != 0 || diagChk != "" || !strings.Contains(outChk, `"status":"open"`) {
			t.Fatalf("check pure tcp: code=%d out=%q diag=%q", codeChk, outChk, diagChk)
		}
		if lines := readLogLines(); len(lines) != 0 {
			t.Fatalf("check unexpectedly invoked fake ssh: %v", lines)
		}
	})

	// =========================================================================
	// Acceptance 3: missing custom ssh fails with ssh_not_found (127) naming
	//               config.toml's ssh setting for strict callers, while show
	//               degrades to static (0) with warning and doctor exits 0.
	// =========================================================================
	t.Run("acceptance_3_missing_configured_ssh_error_contract", func(t *testing.T) {
		missingSSH := filepath.Join(home, "does-not-exist-ssh")
		if out, diag, code := invoke("settings", "set", "ssh", missingSSH); code != 0 || diag != "" {
			t.Fatalf("settings set missing ssh: code=%d out=%q diag=%q", code, out, diag)
		}

		for _, lang := range []string{"en", "zh-CN"} {
			for _, args := range [][]string{
				{"connect", "web-1"},
				{"tunnel", "web-1", "db"},
				{"exec", "web-1", "--", "uptime"},
				{"key", "copy", "web-1"},
				{"key", "revoke", "web-1", "--yes"},
			} {
				out, diag, code := invoke(append([]string{"--lang", lang}, args...)...)
				if code != 127 || out != "" || !strings.Contains(diag, missingSSH) || !strings.Contains(diag, "ssh") || !strings.Contains(diag, "config.toml") {
					t.Fatalf("strict caller %v (%s): code=%d out=%q diag=%q", args, lang, code, out, diag)
				}
			}

			// show degrades to static with exit 0 and warning naming config.toml's ssh setting.
			outShow, diagShow, codeShow := invoke("--lang", lang, "show", "web-1", "--json")
			if codeShow != 0 || diagShow != "" {
				t.Fatalf("show degrade (%s): code=%d out=%q diag=%q", lang, codeShow, outShow, diagShow)
			}
			var showEnv schema.Envelope[schema.ShowData]
			if err := json.Unmarshal([]byte(outShow), &showEnv); err != nil || !showEnv.OK || showEnv.Data == nil ||
				showEnv.Data.EffectiveMode != "static" || showEnv.Data.Reason != "ssh_not_found" ||
				len(showEnv.Warnings) != 1 || showEnv.Warnings[0].Code != "ssh_not_found" ||
				!strings.Contains(showEnv.Warnings[0].Message, missingSSH) || !strings.Contains(showEnv.Warnings[0].Message, "config.toml") {
				t.Fatalf("show degrade (%s) unexpected json: %+v err=%v raw=%q", lang, showEnv, err, outShow)
			}
		}

		// doctor degrades cleanly with exit 0 and openssh_version: null.
		var docOut, docDiag bytes.Buffer
		docCode := runWithConfig([]string{"--lang", "en", "doctor", "--json"}, &docOut, &docDiag, runConfig{
			getenv:      mapEnv(map[string]string{"HOME": home, "USERPROFILE": home, "XDG_CONFIG_HOME": cfgDir, "XDG_STATE_HOME": stateDir, "PATH": ""}),
			userHomeDir: func() (string, error) { return home, nil },
			auditPermissions: func(string, []string, string) []safewrite.PermissionIssue {
				return nil
			},
		})
		if docCode != 0 || docDiag.String() != "" {
			t.Fatalf("doctor missing ssh: code=%d out=%q diag=%q", docCode, docOut.String(), docDiag.String())
		}
		docEnv := parseDoctorJSON(t, docOut.String())
		if !docEnv.OK || docEnv.Data == nil || docEnv.Data.OpenSSHVersion != nil {
			t.Fatalf("doctor expected openssh_version null, got %+v", docEnv.Data)
		}
	})

	// =========================================================================
	// Acceptance 4: backup = "abc" in config.toml emits a single warning line
	//               (EN & ZH) and falls back to retaining 10 backups.
	// =========================================================================
	t.Run("acceptance_4_invalid_backup_warns_once_and_falls_back_to_10", func(t *testing.T) {
		configToml := filepath.Join(cfgDir, "sshc", "config.toml")
		if err := os.WriteFile(configToml, []byte("backup = \"abc\"\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		for _, lang := range []string{"en", "zh-CN"} {
			out, diag, code := invoke("--lang", lang, "settings")
			if code != 0 || !strings.Contains(out, "backup") || !strings.Contains(out, "10") {
				t.Fatalf("settings text (%s): code=%d out=%q diag=%q", lang, code, out, diag)
			}
			warnLines := strings.Split(strings.TrimSpace(diag), "\n")
			if len(warnLines) != 1 || !strings.Contains(warnLines[0], "backup") {
				t.Fatalf("settings text (%s) expected 1 warning line for backup, got %q", lang, diag)
			}
		}

		// Perform 12 consecutive writes to ~/.ssh/config and confirm 10 backups are retained.
		for i := 1; i <= 12; i++ {
			if out, diag, code := invoke("set", "web-1", "Port", strconv.Itoa(2300+i)); code != 0 || !strings.Contains(diag, "backup") {
				t.Fatalf("write #%d with backup=\"abc\": code=%d out=%q diag=%q", i, code, out, diag)
			}
		}
		outLs, diagLs, codeLs := invoke("backup", "ls", mainCfg, "--json")
		if codeLs != 0 || diagLs != "" {
			t.Fatalf("backup ls: code=%d out=%q diag=%q", codeLs, outLs, diagLs)
		}
		var bEnv schema.Envelope[schema.BackupListData]
		if err := json.Unmarshal([]byte(outLs), &bEnv); err != nil || !bEnv.OK || bEnv.Data == nil || len(bEnv.Data.Backups) != 10 {
			t.Fatalf("expected 10 backups after fallback from backup=\"abc\", got %+v (err=%v)", bEnv.Data, err)
		}
	})

	// =========================================================================
	// Acceptance 5: confirm_rm = false skips interactive rm prompt, while
	//               non-interactive and --json rm still require --yes.
	// =========================================================================
	t.Run("acceptance_5_confirm_rm_false_interactive_vs_noninteractive", func(t *testing.T) {
		configToml := filepath.Join(cfgDir, "sshc", "config.toml")
		if err := os.WriteFile(configToml, []byte("confirm_rm = false\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		ttyProber := terminal.NewProber(func(int) bool { return true }, func(uintptr) bool { return false }, nil, nil)
		nonTTYProber := terminal.NewProber(func(int) bool { return false }, func(uintptr) bool { return false }, nil, nil)

		// Interactive text TTY deletes rm-target without prompting or blocking on stdin.
		pr, pw := io.Pipe()
		defer pw.Close()
		defer pr.Close()
		var out, diag bytes.Buffer
		code := runWithConfig([]string{"--lang", "en", "rm", "rm-target"}, &out, &diag, runConfig{
			stdin:       fakeFDReader{Reader: pr, fd: 501},
			getenv:      mapEnv(map[string]string{"HOME": home, "USERPROFILE": home, "XDG_CONFIG_HOME": cfgDir, "XDG_STATE_HOME": stateDir, "NO_COLOR": "1"}),
			userHomeDir: func() (string, error) { return home, nil },
			streamOpts:  ui.StreamOptions{Prober: ttyProber},
		})
		if code != 0 || diag.String() != "" || strings.Contains(out.String(), "[y/N]") {
			t.Fatalf("interactive rm confirm_rm=false: code=%d out=%q diag=%q", code, out.String(), diag.String())
		}

		// Non-interactive pipe still fails with confirmation_required (exit 1).
		out.Reset()
		diag.Reset()
		code = runWithConfig([]string{"--lang", "en", "rm", "rm-target-2"}, &out, &diag, runConfig{
			stdin:       pr,
			getenv:      mapEnv(map[string]string{"HOME": home, "USERPROFILE": home, "XDG_CONFIG_HOME": cfgDir, "XDG_STATE_HOME": stateDir, "NO_COLOR": "1"}),
			userHomeDir: func() (string, error) { return home, nil },
			streamOpts:  ui.StreamOptions{Prober: nonTTYProber},
		})
		if code != 1 || out.String() != "" || !strings.Contains(diag.String(), "--yes") {
			t.Fatalf("non-interactive rm confirm_rm=false: code=%d out=%q diag=%q", code, out.String(), diag.String())
		}

		// --json on TTY still fails with confirmation_required (exit 1).
		out.Reset()
		diag.Reset()
		code = runWithConfig([]string{"--lang", "en", "rm", "rm-target-2", "--json"}, &out, &diag, runConfig{
			stdin:       fakeFDReader{Reader: pr, fd: 502},
			getenv:      mapEnv(map[string]string{"HOME": home, "USERPROFILE": home, "XDG_CONFIG_HOME": cfgDir, "XDG_STATE_HOME": stateDir, "NO_COLOR": "1"}),
			userHomeDir: func() (string, error) { return home, nil },
			streamOpts:  ui.StreamOptions{Prober: ttyProber},
		})
		if code != 1 || diag.String() != "" || !strings.Contains(out.String(), `"code":"confirmation_required"`) {
			t.Fatalf("json rm confirm_rm=false: code=%d out=%q diag=%q", code, out.String(), diag.String())
		}
	})
}

func TestOutputSettingEndToEnd(t *testing.T) {
	home := isolateCleanEnv(t)
	cleanColorEnv(t)
	cfgDir := filepath.Join(home, "xdg-cfg")
	stateDir := filepath.Join(home, "xdg-state")
	t.Setenv("XDG_CONFIG_HOME", cfgDir)
	t.Setenv("XDG_STATE_HOME", stateDir)
	t.Setenv("SSHC_LANG", "en")

	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sshDir, "config"), []byte("Host web\n  HostName 10.0.0.8\n  User ops\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	suffix := ""
	if runtime.GOOS == "windows" {
		suffix = ".exe"
	}
	fakeSSH := filepath.Join(t.TempDir(), "fake-e2e-output-ssh"+suffix)
	if b, err := exec.Command("go", "build", "-o", fakeSSH, "./testdata/fake_ssh.go").CombinedOutput(); err != nil {
		t.Fatalf("build fake_ssh: %v %s", err, b)
	}
	if out, diag, code := invoke("settings", "set", "ssh", fakeSSH); code != 0 || diag != "" {
		t.Fatalf("settings set ssh: code=%d out=%q diag=%q", code, out, diag)
	}

	// 1. Set output = "json" via `sshc settings set output json`.
	if out, diag, code := invoke("settings", "set", "output", "json"); code != 0 || diag != "" || !strings.Contains(out, "output = json") {
		t.Fatalf("settings set output json: code=%d out=%q diag=%q", code, out, diag)
	}

	// 2. Acceptance 1: `sshc ls` outputs colorless JSON with valid warnings array.
	lsOut, lsDiag, lsCode := invoke("ls")
	var lsEnv schema.Envelope[schema.ListData]
	if lsCode != 0 || lsDiag != "" || strings.Contains(lsOut, "\x1b") ||
		json.Unmarshal([]byte(lsOut), &lsEnv) != nil || lsEnv.Schema != "sshc/v1" || lsEnv.Command != "ls" || !lsEnv.OK ||
		lsEnv.Data == nil || len(lsEnv.Data.Hosts) != 1 || lsEnv.Data.Hosts[0].Alias != "web" || lsEnv.Warnings == nil || len(lsEnv.Warnings) != 0 {
		t.Fatalf("ls after settings set output json: code=%d diag=%q out=%q", lsCode, lsDiag, lsOut)
	}

	// 3. Acceptance 2: `--output text` and `SSHC_OUTPUT=text` both override back to text.
	if out, diag, code := invoke("--output", "text", "ls"); code != 0 || diag != "" || strings.HasPrefix(strings.TrimSpace(out), "{") || !strings.Contains(out, "web") {
		t.Fatalf("--output text ls: code=%d diag=%q out=%q", code, diag, out)
	}
	t.Setenv("SSHC_OUTPUT", "text")
	if out, diag, code := invoke("ls"); code != 0 || diag != "" || strings.HasPrefix(strings.TrimSpace(out), "{") || !strings.Contains(out, "web") {
		t.Fatalf("SSHC_OUTPUT=text ls: code=%d diag=%q out=%q", code, diag, out)
	}
	t.Setenv("SSHC_OUTPUT", "")

	// 4. Acceptance 3: `sshc connect web` connects normally without "unsupported JSON".
	connOut, connDiag, connCode := invoke("connect", "web")
	var gotArgs []string
	if connCode != 0 || connDiag != "" || json.Unmarshal([]byte(connOut), &gotArgs) != nil || len(gotArgs) != 1 || gotArgs[0] != "web" {
		t.Fatalf("connect web with output=json: code=%d diag=%q out=%q", connCode, connDiag, connOut)
	}

	// 5. Unset output restores text output for subsequent commands.
	unsetOut, unsetDiag, unsetCode := invoke("settings", "unset", "output")
	var unsetEnv schema.Envelope[schema.SettingsEditData]
	if unsetCode != 0 || unsetDiag != "" || json.Unmarshal([]byte(unsetOut), &unsetEnv) != nil || !unsetEnv.OK || unsetEnv.Data == nil || !unsetEnv.Data.Changed {
		t.Fatalf("settings unset output: code=%d diag=%q out=%q", unsetCode, unsetDiag, unsetOut)
	}
	if out, diag, code := invoke("ls"); code != 0 || diag != "" || strings.HasPrefix(strings.TrimSpace(out), "{") || !strings.Contains(out, "web") {
		t.Fatalf("ls after settings unset output: code=%d diag=%q out=%q", code, diag, out)
	}
}
