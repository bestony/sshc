package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bestony/sshc/internal/schema"
	"github.com/bestony/sshc/internal/ui"
)

// syntheticCodeShimSrc emulates the VS Code `code` CLI for Remote - SSH:
// parses `--remote ssh-remote+<alias>` and optional remote path, then invokes
// real system `ssh` against `<alias>` (using -F "$SSHC_CONFIG" if set) so
// OpenSSH triggers `ProxyCommand sshc proxy %n %h %p` to knock and connect.
const syntheticCodeShimSrc = `package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

type codeShimReport struct {
	Args       []string ` + "`json:\"args\"`" + `
	Alias      string   ` + "`json:\"alias\"`" + `
	RemotePath string   ` + "`json:\"remote_path\"`" + `
	SSHCConfig string   ` + "`json:\"sshc_config\"`" + `
	SSHStdout  string   ` + "`json:\"ssh_stdout\"`" + `
	SSHStderr  string   ` + "`json:\"ssh_stderr\"`" + `
	SSHExit    int      ` + "`json:\"ssh_exit\"`" + `
}

func main() {
	args := os.Args[1:]
	var remoteVal, remotePath string
	for i := 0; i < len(args); i++ {
		if args[i] == "--remote" && i+1 < len(args) {
			remoteVal = args[i+1]
			i++
			continue
		}
		if !strings.HasPrefix(args[i], "-") && remotePath == "" {
			remotePath = args[i]
		}
	}
	alias, ok := strings.CutPrefix(remoteVal, "ssh-remote+")
	if !ok || alias == "" {
		fmt.Fprintf(os.Stderr, "expected --remote ssh-remote+<alias>, got %v\n", args)
		os.Exit(2)
	}

	sshBin := os.Getenv("E2E_SYSTEM_SSH")
	if sshBin == "" {
		sshBin = "ssh"
	}
	sshArgs := []string{}
	if cfg := os.Getenv("SSHC_CONFIG"); cfg != "" {
		sshArgs = append(sshArgs, "-F", cfg)
	} else if home := os.Getenv("HOME"); home != "" {
		// OpenSSH resolves ~ from passwd rather than $HOME; pass $HOME/.ssh/config so the test stays isolated.
		sshArgs = append(sshArgs, "-F", filepath.Join(home, ".ssh", "config"))
	}
	sshArgs = append(sshArgs, "-o", "ConnectTimeout=5", alias, "echo", "CODE_KNOCK_SSHD_OK")

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, sshBin, sshArgs...)
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err := cmd.Run()
	exitCode := 0
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			exitCode = ee.ExitCode()
		} else {
			fmt.Fprintf(os.Stderr, "run ssh: %v\n", err)
			os.Exit(1)
		}
	}

	rep := codeShimReport{
		Args:       args,
		Alias:      alias,
		RemotePath: remotePath,
		SSHCConfig: os.Getenv("SSHC_CONFIG"),
		SSHStdout:  strings.TrimSpace(outBuf.String()),
		SSHStderr:  errBuf.String(),
		SSHExit:    exitCode,
	}
	if outFile := os.Getenv("E2E_CODE_REPORT"); outFile != "" {
		b, _ := json.Marshal(rep)
		tmpFile := outFile + ".tmp"
		_ = os.WriteFile(tmpFile, b, 0o600)
		_ = os.Rename(tmpFile, outFile)
	}
	if exitCode != 0 {
		fmt.Fprintln(os.Stderr, rep.SSHStderr)
		os.Exit(exitCode)
	}
}
`

// TestCodeEmptyPathReturns127AndCodeNotFoundE2E verifies Acceptance 3:
// With an empty PATH (no `code`), the real compiled `sshc` binary exits 127
// and reports `code_not_found` in both text and JSON modes.
func TestCodeEmptyPathReturns127AndCodeNotFoundE2E(t *testing.T) {
	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	sshcBin := e2eBuildSSHC(t, binDir)
	emptyPathDir := filepath.Join(root, "empty-path")
	if err := os.MkdirAll(emptyPathDir, 0o755); err != nil {
		t.Fatal(err)
	}

	home := filepath.Join(root, "home")
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sshDir, "config"), []byte("Host web-1\n  HostName 10.0.0.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	run := func(lang string, args ...string) (string, string, int) {
		cmd := exec.Command(sshcBin, args...)
		var outBuf, errBuf bytes.Buffer
		cmd.Stdout = &outBuf
		cmd.Stderr = &errBuf
		cmd.Env = []string{
			"HOME=" + home,
			"USERPROFILE=" + home,
			"PATH=" + emptyPathDir,
			"SSHC_LANG=" + lang,
			"NO_COLOR=1",
			"XDG_CONFIG_HOME=" + filepath.Join(root, "xdg-cfg"),
			"XDG_STATE_HOME=" + filepath.Join(root, "xdg-state"),
		}
		err := cmd.Run()
		code := 0
		if err != nil {
			var ee *exec.ExitError
			if errors.As(err, &ee) {
				code = ee.ExitCode()
			} else {
				t.Fatalf("exec sshc %v: %v", args, err)
			}
		}
		return outBuf.String(), errBuf.String(), code
	}

	// Text mode EN & ZH
	outEN, errEN, codeEN := run("en", "code", "web-1")
	if codeEN != 127 || outEN != "" || !strings.Contains(errEN, ui.SymbolError) || !strings.Contains(errEN, "VS Code") {
		t.Fatalf("empty PATH text EN: code=%d out=%q err=%q", codeEN, outEN, errEN)
	}
	outZH, errZH, codeZH := run("zh-CN", "code", "web-1")
	if codeZH != 127 || outZH != "" || !strings.Contains(errZH, ui.SymbolError) || !strings.Contains(errZH, "VS Code") {
		t.Fatalf("empty PATH text ZH: code=%d out=%q err=%q", codeZH, outZH, errZH)
	}

	// JSON mode (with and without remote path)
	for _, args := range [][]string{
		{"code", "web-1", "--json"},
		{"code", "web-1", "/srv/app", "--output", "json"},
	} {
		jOut, jErr, jCode := run("en", args...)
		if jCode != 127 || jErr != "" || strings.Contains(jOut, "\x1b") {
			t.Fatalf("empty PATH json %v: code=%d out=%q err=%q", args, jCode, jOut, jErr)
		}
		var env schema.Envelope[struct{}]
		if err := json.Unmarshal([]byte(jOut), &env); err != nil ||
			env.Schema != "sshc/v1" || env.Command != "code" || env.OK || env.Data != nil ||
			env.Error == nil || env.Error.Code != "code_not_found" {
			t.Fatalf("empty PATH json envelope %v: %q", args, jOut)
		}
	}
}

// TestCodeKnockHostRealSSHDE2E verifies Acceptance 2:
// For a host configured via `sshc knock set` (`ProxyCommand sshc proxy %n %h %p`),
// running the real compiled `sshc code <alias>` invokes the synthetic `code` CLI
// with `--remote ssh-remote+<alias>`, which triggers real system `ssh` ->
// `ProxyCommand sshc proxy` -> knocks the gate in order -> connects to real `sshd`.
// Covers both default `~/.ssh/config` and explicit `--config <path with spaces>`.
func TestCodeKnockHostRealSSHDE2E(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("real OpenSSH sshd loopback test runs on Unix")
	}
	root := t.TempDir()
	sshd := startDisposableSSHD(t, root)

	sysSSH, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("ssh not available")
	}

	binDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	sshcBin := e2eBuildSSHC(t, binDir)
	codeBin := e2eBuildGoHelper(t, filepath.Join(binDir, "code"), syntheticCodeShimSrc)

	for _, tc := range []struct {
		name         string
		customConfig bool
		remotePath   string
		jsonMode     bool
	}{
		{"default_config_text", false, "", false},
		{"custom_config_with_spaces_and_path_json", true, "/srv/my app", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gate := startKnockGatedForwarder(t, fmt.Sprintf("127.0.0.1:%d", sshd.Port))
			caseDir := t.TempDir()
			home := filepath.Join(caseDir, "home")
			sshDir := filepath.Join(home, ".ssh")
			if err := os.MkdirAll(sshDir, 0o700); err != nil {
				t.Fatal(err)
			}

			cfgPath := filepath.Join(sshDir, "config")
			if tc.customConfig {
				cfgPath = filepath.Join(caseDir, "custom cfg dir", "ssh config")
				if err := os.MkdirAll(filepath.Dir(cfgPath), 0o700); err != nil {
					t.Fatal(err)
				}
			}

			hostEntry := fmt.Sprintf(
				"Host knock-dev\n  HostName 127.0.0.1\n  Port %d\n  User %s\n  IdentityFile %q\n  IdentitiesOnly yes\n  UserKnownHostsFile %q\n  StrictHostKeyChecking no\n  BatchMode yes\n",
				gate.gatePort, sshd.User, sshd.ClientKey, sshd.KnownHosts,
			)
			if err := os.WriteFile(cfgPath, []byte(hostEntry), 0o600); err != nil {
				t.Fatal(err)
			}

			reportFile := filepath.Join(caseDir, "code_report.json")
			baseEnv := []string{
				"HOME=" + home,
				"USERPROFILE=" + home,
				"PATH=" + binDir + string(os.PathListSeparator) + os.Getenv("PATH"),
				"SSHC_LANG=en",
				"NO_COLOR=1",
				"XDG_CONFIG_HOME=" + filepath.Join(caseDir, "xdg-cfg"),
				"XDG_STATE_HOME=" + filepath.Join(caseDir, "xdg-state"),
				"E2E_SYSTEM_SSH=" + sysSSH,
				"E2E_CODE_REPORT=" + reportFile,
			}

			// 1. Configure port knocking with real `sshc knock set`
			knockArgs := []string{}
			if tc.customConfig {
				knockArgs = append(knockArgs, "--config", cfgPath)
			}
			knockArgs = append(knockArgs, "knock", "set", "knock-dev",
				fmt.Sprintf("tcp:%d", gate.knockPorts[0]),
				fmt.Sprintf("tcp:%d", gate.knockPorts[1]),
				"--delay", "80ms", "--no-verify",
			)
			kCmd := exec.Command(sshcBin, knockArgs...)
			kCmd.Env = baseEnv
			if out, err := kCmd.CombinedOutput(); err != nil {
				t.Fatalf("sshc knock set failed: %v\n%s", err, out)
			}

			// 2. Confirm the target gate refuses traffic BEFORE knocking.
			preConn, dialErr := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", gate.gatePort), time.Second)
			if dialErr == nil {
				_ = preConn.Close()
				t.Fatalf("expected gate port %d to refuse connections before knocking", gate.gatePort)
			}

			// 3. Execute real `sshc code knock-dev [remotePath]`
			codeArgs := []string{}
			if tc.customConfig {
				codeArgs = append(codeArgs, "--config", cfgPath)
			}
			codeArgs = append(codeArgs, "code", "knock-dev")
			if tc.remotePath != "" {
				codeArgs = append(codeArgs, tc.remotePath)
			}
			if tc.jsonMode {
				codeArgs = append(codeArgs, "--json")
			}

			runCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			cCmd := exec.CommandContext(runCtx, sshcBin, codeArgs...)
			cCmd.Env = baseEnv
			var stdout, stderr bytes.Buffer
			cCmd.Stdout = &stdout
			cCmd.Stderr = &stderr
			if err := cCmd.Run(); err != nil {
				knocks, unlocked, forwarded := gate.Snapshot()
				t.Fatalf("sshc %v failed: %v\ngate: knocks=%v want=%v unlocked=%v forwarded=%d openErr=%v\nstdout:\n%s\nstderr:\n%s\nsshd stderr:\n%s",
					codeArgs, err, knocks, gate.knockPorts, unlocked, forwarded, gate.OpenError(), stdout.String(), stderr.String(), sshd.Stderr.String())
			}

			// 4. Verify CLI output
			if tc.jsonMode {
				if stderr.String() != "" {
					t.Fatalf("expected empty stderr in json mode, got %q", stderr.String())
				}
				var env schema.Envelope[schema.CodeData]
				if err := json.Unmarshal(stdout.Bytes(), &env); err != nil {
					t.Fatalf("unmarshal code json: %v (%s)", err, stdout.String())
				}
				if !env.OK || env.Command != "code" || env.Data == nil ||
					env.Data.Alias != "knock-dev" || env.Data.Remote != "ssh-remote+knock-dev" ||
					env.Data.Executable != codeBin ||
					env.Data.Path == nil || *env.Data.Path != tc.remotePath {
					t.Fatalf("unexpected code json payload: %+v", env)
				}
				if tc.customConfig {
					foundWarn := false
					for _, w := range env.Warnings {
						if w.Code == "custom_config_not_passed_to_vscode" {
							foundWarn = true
						}
					}
					if !foundWarn {
						t.Fatalf("expected custom_config_not_passed_to_vscode warning, got %+v", env.Warnings)
					}
				}
			} else {
				if stderr.String() != "" || !strings.Contains(stdout.String(), "Opened knock-dev") {
					t.Fatalf("unexpected text output: stdout=%q stderr=%q", stdout.String(), stderr.String())
				}
			}

			// 5. Verify synthetic `code` received exact args, SSHC_CONFIG, knocked gate, and connected to real sshd!
			repBytes, err := os.ReadFile(reportFile)
			if err != nil {
				t.Fatalf("read code report: %v", err)
			}
			var rep struct {
				Args       []string `json:"args"`
				Alias      string   `json:"alias"`
				RemotePath string   `json:"remote_path"`
				SSHCConfig string   `json:"sshc_config"`
				SSHStdout  string   `json:"ssh_stdout"`
				SSHExit    int      `json:"ssh_exit"`
			}
			if err := json.Unmarshal(repBytes, &rep); err != nil {
				t.Fatalf("unmarshal code report: %v (%s)", err, repBytes)
			}
			if rep.Alias != "knock-dev" || rep.RemotePath != tc.remotePath || rep.SSHExit != 0 || rep.SSHStdout != "CODE_KNOCK_SSHD_OK" {
				t.Fatalf("code shim report mismatch: %+v", rep)
			}
			if tc.customConfig {
				absCfg, _ := filepath.Abs(cfgPath)
				if rep.SSHCConfig != absCfg {
					t.Fatalf("SSHC_CONFIG = %q, want %q", rep.SSHCConfig, absCfg)
				}
			} else if rep.SSHCConfig != "" {
				t.Fatalf("unexpected SSHC_CONFIG for default config: %q", rep.SSHCConfig)
			}

			knocks, unlocked, forwarded := gate.Snapshot()
			if !unlocked || forwarded == 0 || !slices.Equal(knocks, gate.knockPorts) {
				t.Fatalf("knock gate mismatch: knocks=%v want=%v unlocked=%v forwarded=%d", knocks, gate.knockPorts, unlocked, forwarded)
			}
		})
	}
}
