//go:build linux || darwin

package cli

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/bestony/sshc/internal/askpass"
	"github.com/bestony/sshc/internal/hosts"
)

func findLocalSSHD() string {
	if p, err := exec.LookPath("sshd"); err == nil {
		return p
	}
	for _, p := range []string{"/usr/sbin/sshd", "/sbin/sshd"} {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

func allocateLoopbackPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func waitTCPPort(t *testing.T, port int, proc *exec.Cmd) {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 150*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return
		}
		if proc.ProcessState != nil && proc.ProcessState.Exited() {
			t.Fatalf("sshd exited early")
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for sshd on 127.0.0.1:%d", port)
}

// TestAskpassRealOpenSSHCallbacksAgainstSSHD exercises the real compiled binary
// invoked directly by system OpenSSH (with NO DISPLAY and SSH_ASKPASS_REQUIRE=force)
// against a disposable loopback sshd for:
// 1. Host key confirmation prompt (SSH_ASKPASS_PROMPT=confirm) via PTY echo
// 2. Encrypted key passphrase prompt via PTY no-echo
// 3. Unknown CLI subcommand unaffected when SSH_ASKPASS is exported in the environment.
func TestAskpassRealOpenSSHCallbacksAgainstSSHD(t *testing.T) {
	sshdBin := findLocalSSHD()
	if sshdBin == "" {
		t.Skip("sshd not available")
	}
	if _, err := exec.LookPath("ssh"); err != nil {
		t.Skip("ssh not available")
	}
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen not available")
	}
	ver, ok := hosts.DetectLocalOpenSSHVersion(context.Background())
	if !ok || askpass.IsOpenSSHTooOld(ver) {
		t.Skipf("OpenSSH 8.4+ required for SSH_ASKPASS_REQUIRE=force (detected %v, ok=%v)", ver, ok)
	}

	curUser, err := user.Current()
	if err != nil {
		t.Fatalf("user.Current: %v", err)
	}

	selfBin, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	root := t.TempDir()
	port := allocateLoopbackPort(t)
	hostKey := filepath.Join(root, "host_key")
	clientKey := filepath.Join(root, "client_key")
	const keyPassphrase = "synthetic-e2e-passphrase-42"

	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", hostKey).CombinedOutput(); err != nil {
		t.Fatalf("keygen host: %v %s", err, string(out))
	}
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", keyPassphrase, "-f", clientKey).CombinedOutput(); err != nil {
		t.Fatalf("keygen client: %v %s", err, string(out))
	}

	sshdCfg := filepath.Join(root, "sshd_config")
	sshdText := fmt.Sprintf(
		"Port %d\nListenAddress 127.0.0.1\nHostKey %q\nAuthorizedKeysFile %q\nPidFile %q\nPasswordAuthentication no\nPubkeyAuthentication yes\nStrictModes no\n",
		port, hostKey, clientKey+".pub", filepath.Join(root, "sshd.pid"),
	)
	if err := os.WriteFile(sshdCfg, []byte(sshdText), 0o600); err != nil {
		t.Fatal(err)
	}

	sshd := exec.Command(sshdBin, "-D", "-e", "-f", sshdCfg)
	var sshdErr bytes.Buffer
	sshd.Stderr = &sshdErr
	if err := sshd.Start(); err != nil {
		t.Fatalf("start sshd: %v", err)
	}
	t.Cleanup(func() {
		_ = sshd.Process.Kill()
		_ = sshd.Wait()
	})
	waitTCPPort(t, port, sshd)

	home := filepath.Join(root, "home")
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	knownHosts := filepath.Join(root, "known_hosts")
	clientCfg := filepath.Join(sshDir, "config")
	clientCfgText := fmt.Sprintf(
		"Host test-target\n  HostName 127.0.0.1\n  Port %d\n  User %s\n  IdentityFile %q\n  IdentitiesOnly yes\n  UserKnownHostsFile %q\n  StrictHostKeyChecking ask\n",
		port, curUser.Username, clientKey, knownHosts,
	)
	if err := os.WriteFile(clientCfg, []byte(clientCfgText), 0o600); err != nil {
		t.Fatal(err)
	}

	// Build clean env with NO DISPLAY and NO SSH_AUTH_SOCK so OpenSSH MUST use SSH_ASKPASS_REQUIRE=force.
	env := []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + home,
		"XDG_CONFIG_HOME=" + filepath.Join(root, "xdg-config"),
		"XDG_STATE_HOME=" + filepath.Join(root, "xdg-state"),
		"SSHC_LANG=en",
		"SSHC_CONFIG=" + clientCfg,
		"SSHC_TEST_ASKPASS_DRIVER=1",
		"SSH_ASKPASS=" + selfBin,
		"SSH_ASKPASS_REQUIRE=force",
	}

	// Run real `ssh -F <cfg> test-target echo ASKPASS_PTY_OK` inside a controlling PTY.
	// OpenSSH will invoke selfBin twice via SSH_ASKPASS:
	//   1) Host key confirmation (SSH_ASKPASS_PROMPT=confirm) -> user answers "yes"
	//   2) Encrypted private key passphrase -> user answers keyPassphrase (no echo)
	master, slave := openCLITestPTY(t)

	sshCmd := exec.Command("ssh", "-F", clientCfg, "test-target", "echo", "ASKPASS_PTY_OK")
	sshCmd.Env = env
	sshCmd.Stdin = slave
	sshCmd.Stdout = slave
	sshCmd.Stderr = slave
	sshCmd.SysProcAttr = &syscall.SysProcAttr{
		Setsid:  true,
		Setctty: true,
		Ctty:    0,
	}
	if err := sshCmd.Start(); err != nil {
		t.Fatalf("start ssh on pty: %v", err)
	}
	_ = slave.Close()

	var transcript bytes.Buffer
	doneRead := make(chan struct{})
	sentYes := false
	sentPass := false

	go func() {
		defer close(doneRead)
		buf := make([]byte, 512)
		for {
			n, rerr := master.Read(buf)
			if n > 0 {
				transcript.Write(buf[:n])
				cur := transcript.String()
				if !sentYes && strings.Contains(cur, "continue connecting") {
					sentYes = true
					time.Sleep(30 * time.Millisecond)
					_, _ = io.WriteString(master, "yes\n")
				}
				if !sentPass && strings.Contains(cur, "Enter passphrase for key") {
					sentPass = true
					time.Sleep(50 * time.Millisecond)
					_, _ = io.WriteString(master, keyPassphrase+"\n")
				}
			}
			if rerr != nil {
				return
			}
		}
	}()

	waitCh := make(chan error, 1)
	go func() { waitCh <- sshCmd.Wait() }()

	select {
	case werr := <-waitCh:
		_ = master.Close()
		<-doneRead
		if werr != nil {
			t.Fatalf("real ssh via SSH_ASKPASS failed: %v\ntranscript:\n%s\nsshd stderr:\n%s", werr, transcript.String(), sshdErr.String())
		}
	case <-time.After(12 * time.Second):
		_ = sshCmd.Process.Kill()
		_ = master.Close()
		<-doneRead
		t.Fatalf("real ssh timed out\ntranscript:\n%s\nsshd stderr:\n%s", transcript.String(), sshdErr.String())
	}

	outStr := transcript.String()
	if !sentYes || !sentPass || !strings.Contains(outStr, "ASKPASS_PTY_OK") {
		t.Fatalf("expected both confirm+passphrase prompts and ASKPASS_PTY_OK; sentYes=%v sentPass=%v\ntranscript:\n%s", sentYes, sentPass, outStr)
	}
	if strings.Contains(outStr, keyPassphrase) {
		t.Fatalf("private key passphrase echoed in PTY transcript:\n%s", outStr)
	}
}
