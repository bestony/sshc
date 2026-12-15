package sshkey

import (
	"bytes"
	"context"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/bestony/sshc/internal/sshagent"
	sc "github.com/bestony/sshc/internal/sshconfig"
	"github.com/bestony/sshc/internal/terminal"
)

func findSSHDBinary() string {
	for _, cand := range []string{"sshd", "/usr/sbin/sshd", "/sbin/sshd"} {
		if p, err := exec.LookPath(cand); err == nil {
			return p
		}
		if info, err := os.Stat(cand); err == nil && !info.IsDir() {
			return cand
		}
	}
	return ""
}

func TestOpenSSHE2EKeyGenCopyAndAgentConfigValidation(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX ForceCommand sshd E2E runs on Unix hosts")
	}
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skipf("ssh-keygen not found: %v", err)
	}
	sshBin, err := exec.LookPath("ssh")
	if err != nil {
		t.Skipf("ssh not found: %v", err)
	}
	sshd := findSSHDBinary()
	if sshd == "" {
		t.Skip("sshd not found; skipping live key gen/copy E2E test")
	}
	curUser, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}

	tmp := t.TempDir()
	home := filepath.Join(tmp, "client-home")
	remoteHome := filepath.Join(tmp, "remote-home")
	stateDir := filepath.Join(tmp, "state")
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(remoteHome, ".ssh"), 0700); err != nil {
		t.Fatal(err)
	}

	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_STATE_HOME", stateDir)

	// Generate disposable host key and bootstrap client key.
	hostKey := filepath.Join(tmp, "host_ed25519")
	bootKey := filepath.Join(tmp, "boot_ed25519")
	for _, kp := range []string{hostKey, bootKey} {
		if out, err := exec.Command(keygen, "-q", "-t", "ed25519", "-N", "", "-f", kp).CombinedOutput(); err != nil {
			t.Fatalf("ssh-keygen %s failed: %v\n%s", kp, err, out)
		}
	}

	// Pre-authorize ONLY bootstrap key inside disposable remoteHome (never touching real user ~/.ssh).
	bootPub, err := os.ReadFile(bootKey + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	remoteAuthKeys := filepath.Join(remoteHome, ".ssh", "authorized_keys")
	if err := os.WriteFile(remoteAuthKeys, bootPub, 0600); err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	portStr := strconv.Itoa(port)

	// ForceCommand redirects $HOME to disposable remoteHome so remoteAuthorizeCmd stays 100% isolated.
	forceWrapper := filepath.Join(tmp, "force_cmd.sh")
	wrapperBody := "#!/bin/sh\nexport HOME='" + remoteHome + "'\nexec /bin/sh -c \"$SSH_ORIGINAL_COMMAND\"\n"
	if err := os.WriteFile(forceWrapper, []byte(wrapperBody), 0700); err != nil {
		t.Fatal(err)
	}

	sshdCfg := filepath.Join(tmp, "sshd_config")
	sshdBody := strings.Join([]string{
		"ListenAddress 127.0.0.1",
		"Port " + portStr,
		"HostKey " + hostKey,
		"AuthorizedKeysFile " + remoteAuthKeys,
		"PidFile " + filepath.Join(tmp, "sshd.pid"),
		"PasswordAuthentication no",
		"PubkeyAuthentication yes",
		"UsePAM no",
		"StrictModes no",
		"ForceCommand " + forceWrapper,
	}, "\n") + "\n"
	if err := os.WriteFile(sshdCfg, []byte(sshdBody), 0600); err != nil {
		t.Fatal(err)
	}

	sshdCmd := exec.Command(sshd, "-D", "-e", "-f", sshdCfg)
	var sshdErr bytes.Buffer
	sshdCmd.Stderr = &sshdErr
	if err := sshdCmd.Start(); err != nil {
		t.Skipf("unable to start unprivileged sshd: %v", err)
	}
	t.Cleanup(func() {
		if sshdCmd.Process != nil {
			_ = sshdCmd.Process.Kill()
			_ = sshdCmd.Wait()
		}
	})

	ready := false
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		c, derr := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", portStr), 100*time.Millisecond)
		if derr == nil {
			_ = c.Close()
			ready = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !ready {
		t.Skipf("sshd did not become ready: %s", strings.TrimSpace(sshdErr.String()))
	}

	hostPub, err := os.ReadFile(hostKey + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	clientKH := filepath.Join(sshDir, "known_hosts")
	if err := os.WriteFile(clientKH, []byte("[127.0.0.1]:"+portStr+" "+string(hostPub)), 0600); err != nil {
		t.Fatal(err)
	}

	// Client ssh_config: bootstrap key allows step 1 of key copy; generated key will be installed and verified in step 2!
	clientCfg := filepath.Join(sshDir, "config")
	cfgContent := strings.Join([]string{
		"Host demo",
		"    HostName 127.0.0.1",
		"    Port " + portStr,
		"    User " + curUser.Username,
		"    UserKnownHostsFile " + clientKH,
		"    StrictHostKeyChecking yes",
		"Host *",
		"    IdentityFile " + bootKey,
	}, "\n") + "\n"
	if err := os.WriteFile(clientCfg, []byte(cfgContent), 0600); err != nil {
		t.Fatal(err)
	}

	// 1. Real key gen --no-passphrase invoking real ssh-keygen and writing IdentityFile to ssh_config.
	tree, err := sc.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	genRes, err := Generate(context.Background(), tree, GenRequest{
		Alias:        "demo",
		Type:         "ed25519",
		NoPassphrase: true,
		JSONMode:     true,
		UserHomeDir:  func() (string, error) { return home, nil },
	})
	if err != nil {
		t.Fatalf("live Generate failed: %v", err)
	}
	if !genRes.Changed || genRes.Fingerprint == nil {
		t.Fatalf("unexpected live Generate result: %+v", genRes)
	}

	// Verify fingerprint matches ssh-keygen -lf verbatim.
	lfOut, err := exec.Command(keygen, "-lf", genRes.PublicKeyPath, "-E", "sha256").CombinedOutput()
	if err != nil {
		t.Fatalf("ssh-keygen -lf: %v\n%s", err, lfOut)
	}
	wantFP := strings.Fields(strings.TrimSpace(string(lfOut)))[1]
	if *genRes.Fingerprint != wantFP {
		t.Fatalf("fingerprint mismatch: got %q, ssh-keygen=%q", *genRes.Fingerprint, wantFP)
	}

	// 2. Real key copy (1st run installs & passes test login; 2nd run is idempotent with AlreadyPresent=true).
	tree2, err := sc.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	nonTTY := terminal.NewProber(func(int) bool { return false }, func(uintptr) bool { return false }, nil, nil)
	evalCtx := sc.EvalContext{HomeDir: home, LocalUser: curUser.Username}

	copyRes1, err := Copy(context.Background(), tree2, evalCtx, CopyRequest{
		Alias:       "demo",
		ConfigPath:  clientCfg,
		Timeout:     10 * time.Second,
		JSONMode:    true,
		Prober:      nonTTY,
		UserHomeDir: func() (string, error) { return home, nil },
	})
	if err != nil {
		t.Fatalf("live Copy #1 failed: %v (sshd stderr: %s)", err, sshdErr.String())
	}
	if !copyRes1.Installed || copyRes1.AlreadyPresent || copyRes1.TestLogin != "ok" {
		t.Fatalf("unexpected live Copy #1 result: %+v", copyRes1)
	}

	copyRes2, err := Copy(context.Background(), tree2, evalCtx, CopyRequest{
		Alias:       "demo",
		ConfigPath:  clientCfg,
		Timeout:     10 * time.Second,
		JSONMode:    true,
		Prober:      nonTTY,
		UserHomeDir: func() (string, error) { return home, nil },
	})
	if err != nil {
		t.Fatalf("live Copy #2 failed: %v", err)
	}
	if copyRes2.Installed || !copyRes2.AlreadyPresent || copyRes2.TestLogin != "ok" {
		t.Fatalf("expected idempotent AlreadyPresent=true on live Copy #2, got %+v", copyRes2)
	}

	// Verify remote authorized_keys contains exactly 2 lines (bootstrap + new key, no duplicate).
	authBytes, err := os.ReadFile(remoteAuthKeys)
	if err != nil {
		t.Fatal(err)
	}
	nonEmpty := 0
	for _, l := range strings.Split(strings.TrimSpace(string(authBytes)), "\n") {
		if strings.TrimSpace(l) != "" {
			nonEmpty++
		}
	}
	if nonEmpty != 2 {
		t.Fatalf("expected exactly 2 keys in authorized_keys, got %d:\n%s", nonEmpty, string(authBytes))
	}

	// 3. Configure agent use 1password --host demo and validate written ssh_config via real `ssh -G`.
	tree3, err := sc.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	zero := 0
	agentRes, err := sshagent.Use(tree3, sshagent.UseRequest{
		Agent: "1password",
		Host:  "demo",
		ListOptions: sshagent.ListOptions{
			TargetOS:    "linux",
			UserHomeDir: func() (string, error) { return home, nil },
			ProbeEndpoint: func(string, time.Duration) sshagent.ProbeOutcome {
				return sshagent.ProbeOutcome{Status: sshagent.StatusRunning, Keys: &zero}
			},
		},
	})
	if err != nil || !agentRes.Changed {
		t.Fatalf("agent use failed: res=%+v err=%v", agentRes, err)
	}

	sshGOut, err := exec.Command(sshBin, "-G", "-F", clientCfg, "demo").CombinedOutput()
	if err != nil {
		t.Fatalf("ssh -G failed on written config: %v\n%s", err, sshGOut)
	}
	gText := string(sshGOut)
	if !strings.Contains(gText, "identityfile ~/.ssh/id_demo") && !strings.Contains(gText, "identityfile "+filepath.Join(home, ".ssh", "id_demo")) {
		t.Fatalf("ssh -G missing generated IdentityFile:\n%s", gText)
	}
	if !strings.Contains(gText, "identityagent ") || !strings.Contains(gText, "/.1password/agent.sock") {
		t.Fatalf("ssh -G missing configured IdentityAgent:\n%s", gText)
	}
}
