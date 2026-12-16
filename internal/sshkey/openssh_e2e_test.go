package sshkey

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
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

func TestOpenSSHE2EKeyLsParityWithSSHKeygen(t *testing.T) {
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skipf("ssh-keygen not found: %v", err)
	}

	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	sshDir := filepath.Join(home, ".ssh")
	caDir := filepath.Join(tmp, "ca")
	for _, d := range []string{sshDir, caDir} {
		if err := os.MkdirAll(d, 0700); err != nil {
			t.Fatal(err)
		}
	}

	runKG := func(args ...string) {
		t.Helper()
		out, err := exec.Command(keygen, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("ssh-keygen %v failed: %v\n%s", args, err, out)
		}
	}

	// Generate real keys across all supported algorithms & formats.
	runKG("-q", "-t", "ed25519", "-N", "", "-C", "ed@e2e", "-f", filepath.Join(sshDir, "id_ed25519"))
	runKG("-q", "-t", "rsa", "-b", "2048", "-N", "", "-C", "rsa2048@e2e", "-f", filepath.Join(sshDir, "id_rsa_2048"))
	runKG("-q", "-t", "rsa", "-b", "4096", "-N", "", "-C", "rsa4096@e2e", "-f", filepath.Join(sshDir, "id_rsa_4096"))
	runKG("-q", "-t", "ecdsa", "-b", "256", "-N", "", "-C", "ec256@e2e", "-f", filepath.Join(sshDir, "id_ecdsa_256"))
	runKG("-q", "-t", "ecdsa", "-b", "384", "-N", "", "-C", "ec384@e2e", "-f", filepath.Join(sshDir, "id_ecdsa_384"))
	runKG("-q", "-t", "ecdsa", "-b", "521", "-N", "", "-C", "ec521@e2e", "-f", filepath.Join(sshDir, "id_ecdsa_521"))

	// No-.pub private keys (unencrypted & encrypted openssh-key-v1, unencrypted PEM, encrypted legacy PEM & PKCS#8).
	noPubSpecs := []struct {
		name string
		args []string
	}{
		{"id_ed_nopub_plain", []string{"-q", "-t", "ed25519", "-N", "", "-C", "nopub-plain@e2e"}},
		{"id_ed_nopub_enc", []string{"-q", "-t", "ed25519", "-N", "secret123", "-C", "nopub-enc@e2e"}},
		{"id_rsa_pem_plain", []string{"-q", "-t", "rsa", "-b", "2048", "-m", "PEM", "-N", ""}},
		{"id_ecdsa_pem_plain", []string{"-q", "-t", "ecdsa", "-b", "256", "-m", "PEM", "-N", ""}},
		{"id_rsa_pem_enc", []string{"-q", "-t", "rsa", "-b", "2048", "-m", "PEM", "-N", "secret123"}},
		{"id_pkcs8_enc", []string{"-q", "-t", "rsa", "-b", "2048", "-m", "PKCS8", "-N", "secret123"}},
	}
	for _, spec := range noPubSpecs {
		p := filepath.Join(sshDir, spec.name)
		runKG(append(spec.args, "-f", p)...)
		if err := os.Remove(p + ".pub"); err != nil {
			t.Fatal(err)
		}
	}

	// Real OpenSSH certificate signed by disposable CA.
	caKey := filepath.Join(caDir, "ca_ed25519")
	runKG("-q", "-t", "ed25519", "-N", "", "-f", caKey)
	runKG("-q", "-s", caKey, "-I", "e2e-cert", "-n", "tester", filepath.Join(sshDir, "id_ed25519.pub"))

	// Collect authoritative `ssh-keygen -lf -E sha256` output for every readable key.
	type kgExpect struct {
		file string
		bits int
		fp   string
	}
	readableTargets := []struct {
		entrySuffix string
		lfFile      string
	}{
		{"/.ssh/id_ed25519", filepath.Join(sshDir, "id_ed25519.pub")},
		{"/.ssh/id_rsa_2048", filepath.Join(sshDir, "id_rsa_2048.pub")},
		{"/.ssh/id_rsa_4096", filepath.Join(sshDir, "id_rsa_4096.pub")},
		{"/.ssh/id_ecdsa_256", filepath.Join(sshDir, "id_ecdsa_256.pub")},
		{"/.ssh/id_ecdsa_384", filepath.Join(sshDir, "id_ecdsa_384.pub")},
		{"/.ssh/id_ecdsa_521", filepath.Join(sshDir, "id_ecdsa_521.pub")},
		{"/.ssh/id_ed_nopub_plain", filepath.Join(sshDir, "id_ed_nopub_plain")},
		{"/.ssh/id_ed_nopub_enc", filepath.Join(sshDir, "id_ed_nopub_enc")},
		{"/.ssh/id_rsa_pem_plain", filepath.Join(sshDir, "id_rsa_pem_plain")},
		{"/.ssh/id_ecdsa_pem_plain", filepath.Join(sshDir, "id_ecdsa_pem_plain")},
		{"/.ssh/id_ed25519-cert.pub", filepath.Join(sshDir, "id_ed25519-cert.pub")},
	}
	expected := make(map[string]kgExpect, len(readableTargets))
	for _, tgt := range readableTargets {
		out, err := exec.Command(keygen, "-lf", tgt.lfFile, "-E", "sha256").CombinedOutput()
		if err != nil {
			t.Fatalf("ssh-keygen -lf %s failed: %v\n%s", tgt.lfFile, err, out)
		}
		fields := strings.Fields(strings.TrimSpace(string(out)))
		if len(fields) < 2 {
			t.Fatalf("unexpected ssh-keygen -lf output for %s: %q", tgt.lfFile, string(out))
		}
		bits, err := strconv.Atoi(fields[0])
		if err != nil {
			t.Fatalf("parse bits from %q: %v", string(out), err)
		}
		expected[tgt.entrySuffix] = kgExpect{file: tgt.lfFile, bits: bits, fp: fields[1]}
	}

	// Run sshkey.List with PATH="" to prove zero runtime dependency on ssh-keygen.
	t.Setenv("PATH", "")
	zero := 0
	res, err := List(nil, ListOptions{
		HomeDir: home,
		SSHDir:  sshDir,
		AgentOptions: sshagent.ListOptions{
			Getenv: func(string) string { return "" },
			ProbeEndpoint: func(string, time.Duration) sshagent.ProbeOutcome {
				return sshagent.ProbeOutcome{Status: sshagent.StatusRunning, Keys: &zero}
			},
		},
	})
	if err != nil {
		t.Fatalf("sshkey.List failed without ssh-keygen in PATH: %v", err)
	}

	for suffix, want := range expected {
		got := findKeyBySuffix(res.Keys, suffix)
		if got == nil {
			t.Fatalf("missing key %s in List output", suffix)
		}
		if got.Fingerprint == nil || *got.Fingerprint != want.fp {
			t.Fatalf("%s fingerprint mismatch: got=%v want=%q (unreadable=%v err=%q passphrase=%v)", suffix, got.Fingerprint, want.fp, got.Unreadable, got.UnreadableErr, got.PassphraseRequired)
		}
		if got.Bits == nil || *got.Bits != want.bits {
			t.Fatalf("%s bits mismatch: got=%v want=%d", suffix, got.Bits, want.bits)
		}
		if got.PassphraseRequired {
			t.Fatalf("%s should not require passphrase: %+v", suffix, got)
		}
	}

	// Verify encrypted legacy PEM & PKCS#8 without .pub report PassphraseRequired=true without prompting.
	for _, encSuffix := range []string{"/.ssh/id_rsa_pem_enc", "/.ssh/id_pkcs8_enc"} {
		got := findKeyBySuffix(res.Keys, encSuffix)
		if got == nil {
			t.Fatalf("missing encrypted key %s", encSuffix)
		}
		if !got.PassphraseRequired || got.Fingerprint != nil || got.Bits != nil || !got.HasPrivate || got.HasPublic {
			t.Fatalf("unexpected encrypted key %s: %+v", encSuffix, got)
		}
	}
	if cert := findKeyBySuffix(res.Keys, "/.ssh/id_ed25519-cert.pub"); cert == nil || cert.Type == nil || *cert.Type != "ed25519-cert" {
		t.Fatalf("unexpected cert entry: %+v", cert)
	}
}

func TestOpenSSHE2EKeyRevoke(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX ForceCommand sshd E2E runs on Unix hosts")
	}
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skipf("ssh-keygen not found: %v", err)
	}
	if _, err := exec.LookPath("ssh"); err != nil {
		t.Skipf("ssh not found: %v", err)
	}
	sshd := findSSHDBinary()
	if sshd == "" {
		t.Skip("sshd not found; skipping live key revoke E2E test")
	}
	curUser, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}

	tmp := t.TempDir()
	home := filepath.Join(tmp, "client-home")
	remoteHome := filepath.Join(tmp, "remote-home")
	emptyRemoteHome := filepath.Join(tmp, "empty-remote-home")
	sshDir := filepath.Join(home, ".ssh")
	for _, d := range []string{sshDir, filepath.Join(remoteHome, ".ssh"), emptyRemoteHome} {
		if err := os.MkdirAll(d, 0700); err != nil {
			t.Fatal(err)
		}
	}

	hostKey := filepath.Join(tmp, "host_ed25519")
	bootKey := filepath.Join(sshDir, "id_boot")
	targetKey := filepath.Join(sshDir, "id_target")
	otherKey := filepath.Join(sshDir, "id_other")
	for _, kp := range []string{hostKey, bootKey, targetKey, otherKey} {
		if out, err := exec.Command(keygen, "-q", "-t", "ed25519", "-N", "", "-f", kp).CombinedOutput(); err != nil {
			t.Fatalf("ssh-keygen %s failed: %v\n%s", kp, err, out)
		}
	}

	readTrim := func(p string) string {
		t.Helper()
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(b))
	}
	bootPubLine := readTrim(bootKey + ".pub")
	targetPubLine := readTrim(targetKey + ".pub")
	otherPubLine := readTrim(otherKey + ".pub")
	targetInfo, err := ParsePublicKeyFile(targetKey + ".pub")
	if err != nil {
		t.Fatal(err)
	}

	// Build remote authorized_keys with comments, blank line, bootstrap key, other key,
	// target key (different comment), target key with options prefix, and duplicate target key.
	remoteAuthKeys := filepath.Join(remoteHome, ".ssh", "authorized_keys")
	keptLines := []string{
		"# Team keys header",
		"# commented target: " + targetInfo.KeyType + " " + targetInfo.KeyBase64 + " old@comment",
		"",
		bootPubLine,
		otherPubLine,
	}
	initialAuthKeys := strings.Join([]string{
		keptLines[0],
		keptLines[1],
		keptLines[2],
		keptLines[3],
		targetInfo.KeyType + " " + targetInfo.KeyBase64 + " renamed@comment",
		keptLines[4],
		`command="/bin/echo hi",no-pty ` + targetInfo.KeyType + " " + targetInfo.KeyBase64 + " opt@comment",
		targetPubLine,
	}, "\n") + "\n"
	if err := os.WriteFile(remoteAuthKeys, []byte(initialAuthKeys), 0600); err != nil {
		t.Fatal(err)
	}

	// Start isolated sshd.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	portStr := strconv.Itoa(port)

	// Pick a guaranteed closed port for real unreachable (exit 10) verification.
	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPortStr := strconv.Itoa(closedLn.Addr().(*net.TCPAddr).Port)
	_ = closedLn.Close()

	// Allow switching remote HOME via file pointer so we can also test missing remote authorized_keys cleanly.
	homePtrFile := filepath.Join(tmp, "remote_home_ptr")
	if err := os.WriteFile(homePtrFile, []byte(remoteHome+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	forceWrapper := filepath.Join(tmp, "force_cmd.sh")
	wrapperBody := "#!/bin/sh\nexport HOME=\"$(cat '" + homePtrFile + "')\"\nexec /bin/sh -c \"$SSH_ORIGINAL_COMMAND\"\n"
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

	clientCfg := filepath.Join(sshDir, "config")
	cfgContent := strings.Join([]string{
		"Host via-boot",
		"    HostName 127.0.0.1",
		"    Port " + portStr,
		"    User " + curUser.Username,
		"    IdentityFile " + bootKey,
		"    IdentitiesOnly yes",
		"    UserKnownHostsFile " + clientKH,
		"    StrictHostKeyChecking yes",
		"",
		"Host self-lock",
		"    HostName 127.0.0.1",
		"    Port " + portStr,
		"    User " + curUser.Username,
		"    IdentityFile " + bootKey,
		"    IdentitiesOnly yes",
		"    FingerprintHash md5",
		"    ControlMaster auto",
		"    ControlPath " + filepath.Join(tmp, "cm-%r@%h:%p"),
		"    ControlPersist 10s",
		"    UserKnownHostsFile " + clientKH,
		"    StrictHostKeyChecking yes",
		"",
		"Host closed-host",
		"    HostName 127.0.0.1",
		"    Port " + closedPortStr,
		"    User " + curUser.Username,
		"    IdentityFile " + bootKey,
		"    IdentitiesOnly yes",
		"    StrictHostKeyChecking no",
	}, "\n") + "\n"
	if err := os.WriteFile(clientCfg, []byte(cfgContent), 0600); err != nil {
		t.Fatal(err)
	}

	tree, err := sc.LoadFile(clientCfg, sc.WithHomeDir(home))
	if err != nil {
		t.Fatal(err)
	}
	evalCtx := sc.EvalContext{HomeDir: home, LocalUser: curUser.Username}
	nonTTY := terminal.NewProber(func(int) bool { return false }, func(uintptr) bool { return false }, nil, nil)
	homeFn := func() (string, error) { return home, nil }

	// 1. Revoke targetKey using via-boot (authenticated by bootKey, NOT targetKey).
	plan1, err := PlanRevoke(tree, evalCtx, RevokePlanRequest{
		Alias:       "via-boot",
		KeyPath:     targetKey + ".pub",
		UserHomeDir: homeFn,
	})
	if err != nil {
		t.Fatalf("PlanRevoke #1 failed: %v", err)
	}
	res1, err := ExecuteRevoke(context.Background(), plan1, RevokeExecRequest{
		ConfigPath: clientCfg,
		Timeout:    10 * time.Second,
		JSONMode:   true,
		Prober:     nonTTY,
	})
	if err != nil {
		t.Fatalf("live ExecuteRevoke #1 failed: %v (sshd: %s)", err, sshdErr.String())
	}
	if !res1.Changed || res1.Summary.Revoked != 1 || res1.Results[0].Removed != 3 || res1.Results[0].UsedForConnection {
		t.Fatalf("unexpected live revoke #1 result: %+v (sshd: %s)", res1, sshdErr.String())
	}

	// Verify byte-for-byte preservation of untouched lines, mode 0600, and zero temp files left behind.
	gotAuth, err := os.ReadFile(remoteAuthKeys)
	if err != nil {
		t.Fatal(err)
	}
	wantAuth := strings.Join(keptLines, "\n") + "\n"
	if string(gotAuth) != wantAuth {
		t.Fatalf("remote authorized_keys mismatch:\ngot:\n%q\nwant:\n%q", string(gotAuth), wantAuth)
	}
	fi, err := os.Stat(remoteAuthKeys)
	if err != nil || fi.Mode().Perm() != 0600 {
		t.Fatalf("remote authorized_keys mode = %04o (err=%v), want 0600", fi.Mode().Perm(), err)
	}
	dirEntries, err := os.ReadDir(filepath.Join(remoteHome, ".ssh"))
	if err != nil || len(dirEntries) != 1 || dirEntries[0].Name() != "authorized_keys" {
		t.Fatalf("unexpected files in remote ~/.ssh: %v (err=%v)", dirEntries, err)
	}

	// 2a. Idempotent repeat revoke returns changed=false, already_absent=true.
	res2, err := ExecuteRevoke(context.Background(), plan1, RevokeExecRequest{
		ConfigPath: clientCfg,
		Timeout:    10 * time.Second,
		JSONMode:   true,
		Prober:     nonTTY,
	})
	if err != nil {
		t.Fatalf("live ExecuteRevoke #2 failed: %v", err)
	}
	if res2.Changed || res2.Summary.AlreadyAbsent != 1 || !res2.Results[0].AlreadyAbsent || res2.Results[0].Removed != 0 {
		t.Fatalf("expected idempotent already_absent, got %+v", res2)
	}

	// 2b. Missing remote ~/.ssh/authorized_keys returns changed=false and does NOT create ~/.ssh.
	if err := os.WriteFile(homePtrFile, []byte(emptyRemoteHome+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	resAbsentFile, err := ExecuteRevoke(context.Background(), plan1, RevokeExecRequest{
		ConfigPath: clientCfg,
		Timeout:    10 * time.Second,
		JSONMode:   true,
		Prober:     nonTTY,
	})
	if err != nil {
		t.Fatalf("live ExecuteRevoke missing file failed: %v", err)
	}
	if resAbsentFile.Changed || !resAbsentFile.Results[0].AlreadyAbsent {
		t.Fatalf("expected already_absent on missing remote file, got %+v", resAbsentFile)
	}
	if _, statErr := os.Stat(filepath.Join(emptyRemoteHome, ".ssh")); !os.IsNotExist(statErr) {
		t.Fatalf("missing remote ~/.ssh must not be created")
	}
	if err := os.WriteFile(homePtrFile, []byte(remoteHome+"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	// 3a. Self-lockout guard on live sshd (even with FingerprintHash md5 and ControlMaster auto in config):
	//     revoking bootKey while authenticating with bootKey MUST abort without --force, keeping authorized_keys byte-identical.
	planSelf, err := PlanRevoke(tree, evalCtx, RevokePlanRequest{
		Alias:       "self-lock",
		UserHomeDir: homeFn,
	})
	if err != nil {
		t.Fatalf("PlanRevoke self-lock failed: %v", err)
	}
	resBlocked, err := ExecuteRevoke(context.Background(), planSelf, RevokeExecRequest{
		ConfigPath: clientCfg,
		Force:      false,
		Timeout:    10 * time.Second,
		JSONMode:   true,
		Prober:     nonTTY,
	})
	if err != nil {
		t.Fatalf("live self-lockout ExecuteRevoke error: %v", err)
	}
	if resBlocked.Changed || resBlocked.Summary.Blocked != 1 || !resBlocked.Results[0].UsedForConnection || resBlocked.Results[0].Status != RevokeStatusBlocked || resBlocked.Results[0].ErrorCode == nil || *resBlocked.Results[0].ErrorCode != "self_lockout" {
		t.Fatalf("expected live self_lockout block, got %+v", resBlocked)
	}
	gotAfterBlock, err := os.ReadFile(remoteAuthKeys)
	if err != nil || string(gotAfterBlock) != wantAuth {
		t.Fatalf("self-lockout block unexpectedly modified authorized_keys")
	}

	// 3b. With Force=true, bootKey IS revoked and self_lockout_forced warning is emitted.
	resForced, err := ExecuteRevoke(context.Background(), planSelf, RevokeExecRequest{
		ConfigPath: clientCfg,
		Force:      true,
		Timeout:    10 * time.Second,
		JSONMode:   true,
		Prober:     nonTTY,
	})
	if err != nil {
		t.Fatalf("live forced ExecuteRevoke error: %v", err)
	}
	if !resForced.Changed || resForced.Summary.Revoked != 1 || !resForced.Results[0].UsedForConnection || len(resForced.Warnings) != 1 || resForced.Warnings[0].Code != "self_lockout_forced" {
		t.Fatalf("expected live forced revoke + warning, got %+v warnings=%+v", resForced, resForced.Warnings)
	}
	gotAfterForce, err := os.ReadFile(remoteAuthKeys)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(gotAfterForce), bootPubLine) || !strings.Contains(string(gotAfterForce), otherPubLine) {
		t.Fatalf("expected bootKey removed and otherKey kept, got:\n%s", string(gotAfterForce))
	}

	// 4. Closed localhost port -> real ssh Connection refused -> status=unreachable.
	planClosed, err := PlanRevoke(tree, evalCtx, RevokePlanRequest{
		Alias:       "closed-host",
		UserHomeDir: homeFn,
	})
	if err != nil {
		t.Fatalf("PlanRevoke closed-host failed: %v", err)
	}
	resClosed, err := ExecuteRevoke(context.Background(), planClosed, RevokeExecRequest{
		ConfigPath: clientCfg,
		Timeout:    5 * time.Second,
		JSONMode:   true,
		Prober:     nonTTY,
	})
	if err != nil {
		t.Fatalf("live closed-host ExecuteRevoke error: %v", err)
	}
	if resClosed.Summary.Unreachable != 1 || resClosed.Results[0].Status != RevokeStatusUnreachable || resClosed.Results[0].ErrorCode == nil || *resClosed.Results[0].ErrorCode != "unreachable" {
		t.Fatalf("expected unreachable for closed port, got %+v", resClosed)
	}
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestOpenSSHE2EKeyCopyDefaultKeyBindAdHocBatchAndUnreachable(t *testing.T) {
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
	agentBin, err := exec.LookPath("ssh-agent")
	if err != nil {
		t.Skipf("ssh-agent not found: %v", err)
	}
	addBin, err := exec.LookPath("ssh-add")
	if err != nil {
		t.Skipf("ssh-add not found: %v", err)
	}
	sshd := findSSHDBinary()
	if sshd == "" {
		t.Skip("sshd not found; skipping live key copy E2E test")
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

	runKG := func(args ...string) {
		t.Helper()
		if out, err := exec.Command(keygen, args...).CombinedOutput(); err != nil {
			t.Fatalf("ssh-keygen %v failed: %v\n%s", args, err, out)
		}
	}

	hostKey := filepath.Join(tmp, "host_ed25519")
	bootKey := filepath.Join(tmp, "boot_ed25519")
	edKey := filepath.Join(sshDir, "id_ed25519")
	adhocKey := filepath.Join(tmp, "id_adhoc")
	runKG("-q", "-t", "ed25519", "-N", "", "-f", hostKey)
	runKG("-q", "-t", "ed25519", "-N", "", "-f", bootKey)
	runKG("-q", "-t", "ed25519", "-N", "", "-f", edKey)
	runKG("-q", "-t", "ed25519", "-N", "", "-f", adhocKey)

	// Start a disposable ssh-agent holding ONLY bootKey so step 1 authenticates without
	// configuring any IdentityFile on Host plain, while step 2 uses IdentitiesOnly=yes -i id_ed25519.
	agentSock := filepath.Join(tmp, "agent.sock")
	agentCmd := exec.Command(agentBin, "-D", "-a", agentSock)
	if err := agentCmd.Start(); err != nil {
		t.Skipf("unable to start ssh-agent: %v", err)
	}
	t.Cleanup(func() {
		if agentCmd.Process != nil {
			_ = agentCmd.Process.Kill()
			_ = agentCmd.Wait()
		}
	})
	agentReady := false
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); {
		if _, err := os.Stat(agentSock); err == nil {
			agentReady = true
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !agentReady {
		t.Skip("disposable ssh-agent socket did not appear")
	}
	t.Setenv("SSH_AUTH_SOCK", agentSock)
	addCmd := exec.Command(addBin, bootKey)
	addCmd.Env = append(os.Environ(), "SSH_AUTH_SOCK="+agentSock)
	if out, err := addCmd.CombinedOutput(); err != nil {
		t.Fatalf("ssh-add bootKey failed: %v\n%s", err, out)
	}

	bootPub, err := os.ReadFile(bootKey + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	remoteAuthKeys := filepath.Join(remoteHome, ".ssh", "authorized_keys")
	if err := os.WriteFile(remoteAuthKeys, bootPub, 0600); err != nil {
		t.Fatal(err)
	}

	// Reserve live sshd port and a guaranteed-closed port for unreachable test.
	lnLive, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	livePort := lnLive.Addr().(*net.TCPAddr).Port
	_ = lnLive.Close()
	livePortStr := strconv.Itoa(livePort)

	lnDead, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadPort := lnDead.Addr().(*net.TCPAddr).Port
	_ = lnDead.Close()
	deadPortStr := strconv.Itoa(deadPort)

	forceWrapper := filepath.Join(tmp, "force_cmd.sh")
	wrapperBody := "#!/bin/sh\nexport HOME='" + remoteHome + "'\nexec /bin/sh -c \"$SSH_ORIGINAL_COMMAND\"\n"
	if err := os.WriteFile(forceWrapper, []byte(wrapperBody), 0700); err != nil {
		t.Fatal(err)
	}

	sshdCfg := filepath.Join(tmp, "sshd_config")
	sshdBody := strings.Join([]string{
		"ListenAddress 127.0.0.1",
		"Port " + livePortStr,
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
	var sshdErr lockedBuffer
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
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); {
		if c, derr := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", livePortStr), 100*time.Millisecond); derr == nil {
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
	if err := os.WriteFile(clientKH, []byte("[127.0.0.1]:"+livePortStr+" "+string(hostPub)), 0600); err != nil {
		t.Fatal(err)
	}

	// Host plain has NO IdentityFile configured.
	clientCfg := filepath.Join(sshDir, "config")
	cfgContent := strings.Join([]string{
		"# sshc: tags=prod",
		"Host plain",
		"    HostName 127.0.0.1",
		"    Port " + livePortStr,
		"    User " + curUser.Username,
		"    UserKnownHostsFile " + clientKH,
		"    StrictHostKeyChecking yes",
		"# sshc: tags=prod",
		"Host dead-host",
		"    HostName 127.0.0.1",
		"    Port " + deadPortStr,
		"    User " + curUser.Username,
		"    UserKnownHostsFile " + clientKH,
		"    StrictHostKeyChecking yes",
		"Host *",
		"    UserKnownHostsFile " + clientKH,
		"    StrictHostKeyChecking yes",
	}, "\n") + "\n"
	if err := os.WriteFile(clientCfg, []byte(cfgContent), 0600); err != nil {
		t.Fatal(err)
	}

	// Real system ssh reads pw_dir rather than $HOME for ~/.ssh/config; inject -F clientCfg
	// only at the exec boundary so CopyRequest.ConfigPath remains "" for --bind testing.
	realRunner := defaultRunSSHWithConfig("")
	runRealSSHWithTempCfg := func(ctx context.Context, args []string, stdin io.Reader, interactiveStderr io.Writer) ([]byte, []byte, error) {
		fullArgs := append([]string{"-F", clientCfg}, args...)
		return realRunner(ctx, fullArgs, stdin, interactiveStderr)
	}

	nonTTY := terminal.NewProber(func(int) bool { return false }, func(uintptr) bool { return false }, nil, nil)
	evalCtx := sc.EvalContext{HomeDir: home, LocalUser: curUser.Username}

	// 1. Default key fallback: plain (no IdentityFile) installs ~/.ssh/id_ed25519.pub without modifying ssh_config.
	tree, err := sc.LoadDefault(sc.WithHomeDir(home))
	if err != nil {
		t.Fatal(err)
	}
	resDefault, err := Copy(context.Background(), tree, evalCtx, CopyRequest{
		Target:      "plain",
		Timeout:     5 * time.Second,
		JSONMode:    true,
		Prober:      nonTTY,
		UserHomeDir: func() (string, error) { return home, nil },
		RunSSH:      runRealSSHWithTempCfg,
	})
	if err != nil {
		t.Fatalf("live default key copy failed: %v (sshd: %s)", err, sshdErr.String())
	}
	if !resDefault.Installed || resDefault.TestLogin != "ok" || resDefault.KeySource != KeySourceDefault || resDefault.PublicKeyPath != edKey+".pub" || resDefault.Bound {
		t.Fatalf("unexpected live default key result: %+v", resDefault)
	}
	if got, _ := os.ReadFile(clientCfg); string(got) != cfgContent {
		t.Fatalf("default copy without --bind altered ssh_config")
	}

	// 2. Live --bind writes IdentityFile ~/.ssh/id_ed25519 and is accepted by `ssh -G`.
	resBind, err := Copy(context.Background(), tree, evalCtx, CopyRequest{
		Target:      "plain",
		Bind:        true,
		Timeout:     5 * time.Second,
		JSONMode:    true,
		Prober:      nonTTY,
		UserHomeDir: func() (string, error) { return home, nil },
		RunSSH:      runRealSSHWithTempCfg,
	})
	if err != nil {
		t.Fatalf("live --bind failed: %v", err)
	}
	if !resBind.AlreadyPresent || resBind.TestLogin != "ok" || !resBind.Bound || !resBind.BindChanged {
		t.Fatalf("unexpected live --bind result: %+v", resBind)
	}
	sshGOut, err := exec.Command(sshBin, "-G", "-F", clientCfg, "plain").CombinedOutput()
	if err != nil || !strings.Contains(string(sshGOut), "id_ed25519") {
		t.Fatalf("ssh -G missing bound IdentityFile: err=%v out=%s", err, sshGOut)
	}

	// 3. Live ad-hoc user@127.0.0.1 -p <livePort> installs adhocKey without touching ssh_config.
	beforeAdHoc, _ := os.ReadFile(clientCfg)
	resAdHoc, err := Copy(context.Background(), tree, evalCtx, CopyRequest{
		Target:      curUser.Username + "@127.0.0.1",
		Port:        livePort,
		KeyPath:     adhocKey + ".pub",
		Timeout:     5 * time.Second,
		JSONMode:    true,
		Prober:      nonTTY,
		UserHomeDir: func() (string, error) { return home, nil },
		RunSSH:      runRealSSHWithTempCfg,
	})
	if err != nil {
		t.Fatalf("live ad-hoc copy failed: %v (sshd: %s)", err, sshdErr.String())
	}
	if !resAdHoc.Installed || resAdHoc.TestLogin != "ok" || resAdHoc.Alias != "" || resAdHoc.Port != livePort {
		t.Fatalf("unexpected live ad-hoc result: %+v", resAdHoc)
	}
	if afterAdHoc, _ := os.ReadFile(clientCfg); !bytes.Equal(beforeAdHoc, afterAdHoc) {
		t.Fatalf("ad-hoc copy modified ssh_config")
	}

	// 4. Single unreachable host returns unreachable.
	treeLatest, err := sc.LoadDefault(sc.WithHomeDir(home))
	if err != nil {
		t.Fatal(err)
	}
	_, err = Copy(context.Background(), treeLatest, evalCtx, CopyRequest{
		Target:      "dead-host",
		Timeout:     3 * time.Second,
		JSONMode:    true,
		Prober:      nonTTY,
		UserHomeDir: func() (string, error) { return home, nil },
		RunSSH:      runRealSSHWithTempCfg,
	})
	var ke *Error
	if !errors.As(err, &ke) || ke.Code != "unreachable" {
		t.Fatalf("live dead-host expected unreachable, got %v", err)
	}

	// 5. Batch --tag prod: dead-host fails unreachable while plain still succeeds.
	batchRes, err := CopyBatch(context.Background(), treeLatest, evalCtx, CopyBatchRequest{
		Tags:        []string{"prod"},
		Timeout:     3 * time.Second,
		JSONMode:    true,
		Prober:      nonTTY,
		UserHomeDir: func() (string, error) { return home, nil },
		RunSSH:      runRealSSHWithTempCfg,
	})
	if err != nil {
		t.Fatalf("live CopyBatch unexpected err: %v", err)
	}
	if batchRes.Summary.Total != 2 || batchRes.Summary.Succeeded != 1 || batchRes.Summary.Failed != 1 || batchRes.Summary.Unreachable != 1 {
		t.Fatalf("unexpected live batch summary: %+v", batchRes.Summary)
	}
}

func TestOpenSSHE2EKeyRotate(t *testing.T) {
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
		t.Skip("sshd not found; skipping live key rotate E2E test")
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

	hostKey := filepath.Join(tmp, "host_ed25519")
	oldKey := filepath.Join(sshDir, "id_old_rot")
	otherKey := filepath.Join(tmp, "other_ed25519")
	for _, kp := range []string{hostKey, oldKey, otherKey} {
		if out, err := exec.Command(keygen, "-q", "-t", "ed25519", "-N", "", "-f", kp).CombinedOutput(); err != nil {
			t.Fatalf("ssh-keygen %s failed: %v\n%s", kp, err, out)
		}
	}

	oldPrivOrig, err := os.ReadFile(oldKey)
	if err != nil {
		t.Fatal(err)
	}
	oldPubOrig, err := os.ReadFile(oldKey + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	otherPub, err := os.ReadFile(otherKey + ".pub")
	if err != nil {
		t.Fatal(err)
	}

	remoteAuthKeys := filepath.Join(remoteHome, ".ssh", "authorized_keys")
	initialAK := "# preserve this comment\n" + string(otherPub) + string(oldPubOrig)
	if err := os.WriteFile(remoteAuthKeys, []byte(initialAK), 0600); err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	portStr := strconv.Itoa(port)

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
	var sshdErr lockedBuffer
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
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); {
		if c, derr := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", portStr), 100*time.Millisecond); derr == nil {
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

	clientCfg := filepath.Join(sshDir, "config")
	initialCfg := strings.Join([]string{
		"# sshc: tags=prod group=db",
		"Host rot-host",
		"    HostName 127.0.0.1",
		"    Port " + portStr,
		"    User " + curUser.Username,
		"    IdentityFile " + oldKey,
		"    IdentitiesOnly yes",
		"    UserKnownHostsFile " + clientKH,
		"    StrictHostKeyChecking yes",
	}, "\n") + "\n"
	if err := os.WriteFile(clientCfg, []byte(initialCfg), 0600); err != nil {
		t.Fatal(err)
	}

	canLoginWithKey := func(keyPath string) bool {
		args := []string{
			"-F", "/dev/null",
			"-p", portStr,
			"-l", curUser.Username,
			"-o", "UserKnownHostsFile=" + clientKH,
			"-o", "StrictHostKeyChecking=yes",
			"-o", "BatchMode=yes",
			"-o", "IdentitiesOnly=yes",
			"-o", "PasswordAuthentication=no",
			"-o", "KbdInteractiveAuthentication=no",
			"-o", "PubkeyAuthentication=yes",
			"-o", "ControlMaster=no",
			"-o", "ControlPath=none",
			"-o", "ConnectTimeout=5",
			"-i", keyPath,
			"--", "127.0.0.1", "true",
		}
		return exec.Command(sshBin, args...).Run() == nil
	}
	canLoginWithConfig := func() bool {
		args := []string{
			"-F", clientCfg,
			"-o", "BatchMode=yes",
			"-o", "IdentitiesOnly=yes",
			"-o", "PasswordAuthentication=no",
			"-o", "KbdInteractiveAuthentication=no",
			"-o", "PubkeyAuthentication=yes",
			"-o", "ControlMaster=no",
			"-o", "ControlPath=none",
			"-o", "ConnectTimeout=5",
			"--", "rot-host", "true",
		}
		return exec.Command(sshBin, args...).Run() == nil
	}

	if !canLoginWithKey(oldKey) {
		t.Fatalf("precondition failed: old key cannot login to isolated sshd (%s)", sshdErr.String())
	}

	realSSH := defaultRunSSHWithConfig("")
	runRealSSH := func(ctx context.Context, args []string, stdin io.Reader, interactiveStderr io.Writer) ([]byte, []byte, error) {
		return realSSH(ctx, append([]string{"-F", clientCfg}, args...), stdin, interactiveStderr)
	}
	runRealRevoke := func(ctx context.Context, args []string, target RevokeTarget, force bool) RevokeSessionResult {
		return defaultRunRevokeSession(ctx, append([]string{"-F", clientCfg}, args...), target, force)
	}
	nonTTY := terminal.NewProber(func(int) bool { return false }, func(uintptr) bool { return false }, nil, nil)
	evalCtx := sc.EvalContext{HomeDir: home, LocalUser: curUser.Username}
	homeFn := func() (string, error) { return home, nil }
	fixedNow := func() time.Time { return time.Date(2026, 12, 16, 16, 0, 0, 0, time.UTC) }

	// 1. Acceptance #3: --dry-run generates no files, modifies no config, and does not connect.
	tree0, err := sc.LoadDefault(sc.WithHomeDir(home))
	if err != nil {
		t.Fatal(err)
	}
	dryPlan, err := PlanRotate(tree0, evalCtx, RotatePlanRequest{
		Alias:        "rot-host",
		NoPassphrase: true,
		UserHomeDir:  homeFn,
		Now:          fixedNow,
	})
	if err != nil {
		t.Fatal(err)
	}
	dryRes, err := ExecuteRotate(context.Background(), dryPlan, RotateExecRequest{
		NoPassphrase: true,
		DryRun:       true,
	})
	if err != nil || !dryRes.DryRun || dryRes.Changed || dryRes.StoppedAt != nil {
		t.Fatalf("live dry-run failed: res=%+v err=%v", dryRes, err)
	}
	if _, statErr := os.Stat(dryPlan.NewKeyPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("dry-run created key file")
	}
	if curCfg, _ := os.ReadFile(clientCfg); string(curCfg) != initialCfg {
		t.Fatalf("dry-run modified ssh_config")
	}
	if curAK, _ := os.ReadFile(remoteAuthKeys); string(curAK) != initialAK {
		t.Fatalf("dry-run modified remote authorized_keys")
	}

	// 2. Acceptance #2a: Simulate failure right after "install" — strip the newly installed key from
	// remote authorized_keys right before real ssh test-login so real ssh actually falls back to oldKey
	// from ssh_config; sshAuthTracker MUST detect old-key fallback and fail with test_login_failed!
	failLoginPlan, err := PlanRotate(tree0, evalCtx, RotatePlanRequest{
		Alias:        "rot-host",
		Out:          filepath.Join(sshDir, "id_fail_after_install"),
		OutSet:       true,
		NoPassphrase: true,
		UserHomeDir:  homeFn,
		Now:          fixedNow,
	})
	if err != nil {
		t.Fatal(err)
	}
	failLoginRes, err := ExecuteRotate(context.Background(), failLoginPlan, RotateExecRequest{
		NoPassphrase: true,
		Timeout:      5 * time.Second,
		JSONMode:     true,
		Prober:       nonTTY,
		RunSSH: func(ctx context.Context, args []string, stdin io.Reader, interactiveStderr io.Writer) ([]byte, []byte, error) {
			if args[len(args)-1] == "true" {
				// Simulate remote rejecting the newly installed key while oldKey remains authorized.
				_ = os.WriteFile(remoteAuthKeys, []byte(initialAK), 0600)
			}
			return runRealSSH(ctx, args, stdin, interactiveStderr)
		},
		RunRevokeSession: runRealRevoke,
	})
	if !hasErrCode(err, "test_login_failed") {
		t.Fatalf("expected test_login_failed, got %v", err)
	}
	if failLoginRes == nil || failLoginRes.StoppedAt == nil || *failLoginRes.StoppedAt != RotateStepCopy || !failLoginRes.NewKeyInstalled || failLoginRes.ConfigUpdated {
		t.Fatalf("unexpected fail-after-install result: %+v", failLoginRes)
	}
	if !canLoginWithKey(oldKey) {
		t.Fatalf("old key stopped working after test_login_failed!")
	}
	if curCfg, _ := os.ReadFile(clientCfg); string(curCfg) != initialCfg {
		t.Fatalf("ssh_config was modified despite test_login_failed")
	}

	// 3. Acceptance #2b: Simulate failure at config step (concurrent_modification) -> old key still logs in, config not overwritten.
	if err := os.WriteFile(remoteAuthKeys, []byte(initialAK), 0600); err != nil {
		t.Fatal(err)
	}
	failCfgPlan, err := PlanRotate(tree0, evalCtx, RotatePlanRequest{
		Alias:        "rot-host",
		Out:          filepath.Join(sshDir, "id_fail_at_config"),
		OutSet:       true,
		NoPassphrase: true,
		UserHomeDir:  homeFn,
		Now:          fixedNow,
	})
	if err != nil {
		t.Fatal(err)
	}
	concurrentCfg := initialCfg + "# external concurrent edit\n"
	failCfgRes, err := ExecuteRotate(context.Background(), failCfgPlan, RotateExecRequest{
		NoPassphrase: true,
		Timeout:      5 * time.Second,
		JSONMode:     true,
		Prober:       nonTTY,
		RunSSH:       runRealSSH,
		OnBeforeConfigCommit: func() {
			_ = os.WriteFile(clientCfg, []byte(concurrentCfg), 0600)
		},
		RunRevokeSession: runRealRevoke,
	})
	if !hasErrCode(err, "concurrent_modification") {
		t.Fatalf("expected concurrent_modification, got %v", err)
	}
	if failCfgRes == nil || failCfgRes.StoppedAt == nil || *failCfgRes.StoppedAt != RotateStepConfig || !failCfgRes.NewKeyInstalled || failCfgRes.TestLogin != "ok" || failCfgRes.ConfigUpdated {
		t.Fatalf("unexpected fail-at-config result: %+v", failCfgRes)
	}
	if !canLoginWithKey(oldKey) {
		t.Fatalf("old key stopped working after config step failure!")
	}
	if curCfg, _ := os.ReadFile(clientCfg); string(curCfg) != concurrentCfg {
		t.Fatalf("concurrent edit in ssh_config was overwritten")
	}

	// 4. Acceptance #1: Full live 4-step rotation -> new key logs in, old key CANNOT log in, local old key kept, remote 0600 & comments intact.
	if err := os.WriteFile(clientCfg, []byte(initialCfg), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(remoteAuthKeys, []byte(initialAK), 0600); err != nil {
		t.Fatal(err)
	}
	tree1, err := sc.LoadDefault(sc.WithHomeDir(home))
	if err != nil {
		t.Fatal(err)
	}
	okPlan, err := PlanRotate(tree1, evalCtx, RotatePlanRequest{
		Alias:        "rot-host",
		NoPassphrase: true,
		UserHomeDir:  homeFn,
		Now:          fixedNow,
	})
	if err != nil {
		t.Fatal(err)
	}
	okRes, err := ExecuteRotate(context.Background(), okPlan, RotateExecRequest{
		NoPassphrase:     true,
		Timeout:          5 * time.Second,
		JSONMode:         true,
		Prober:           nonTTY,
		RunSSH:           runRealSSH,
		RunRevokeSession: runRealRevoke,
	})
	if err != nil {
		t.Fatalf("live 4-step rotate failed: %v (sshd: %s)", err, sshdErr.String())
	}
	if okRes.StoppedAt != nil || !okRes.NewKeyGenerated || !okRes.NewKeyInstalled || okRes.TestLogin != "ok" || !okRes.ConfigUpdated || !okRes.OldKeyRevoked || okRes.RevokedLines != 1 || okRes.Backup == nil {
		t.Fatalf("unexpected live rotate success result: %+v", okRes)
	}
	if !canLoginWithKey(okPlan.NewKeyPath) {
		t.Fatalf("new key failed to log into sshd after rotation!")
	}
	if canLoginWithKey(oldKey) {
		t.Fatalf("old key STILL logged into sshd after rotation!")
	}
	if curCfg, _ := os.ReadFile(clientCfg); !strings.Contains(string(curCfg), "IdentityFile ~/.ssh/id_rot-host_20261216\n") {
		t.Fatalf("updated ssh_config missing expected default date IdentityFile:\n%s", string(curCfg))
	}
	// Check remote authorized_keys integrity, 0600 mode, and no leftover temp files.
	akInfo, err := os.Stat(remoteAuthKeys)
	if err != nil || akInfo.Mode().Perm() != 0600 {
		t.Fatalf("remote authorized_keys mode = %v err=%v, want 0600", akInfo.Mode().Perm(), err)
	}
	akAfter, _ := os.ReadFile(remoteAuthKeys)
	if !strings.Contains(string(akAfter), "# preserve this comment\n") || !strings.Contains(string(akAfter), string(otherPub)) {
		t.Fatalf("remote authorized_keys lost comment or other key:\n%s", string(akAfter))
	}
	remoteEntries, _ := os.ReadDir(filepath.Join(remoteHome, ".ssh"))
	for _, ent := range remoteEntries {
		if strings.HasPrefix(ent.Name(), ".authorized_keys.sshc.") {
			t.Fatalf("leftover remote temp file: %s", ent.Name())
		}
	}
	// Local old key pair must be untouched.
	if b, _ := os.ReadFile(oldKey); !bytes.Equal(b, oldPrivOrig) {
		t.Fatal("local old private key was modified or removed")
	}
	if b, _ := os.ReadFile(oldKey + ".pub"); !bytes.Equal(b, oldPubOrig) {
		t.Fatal("local old public key was modified or removed")
	}

	// 5. Failure at revoke step leaves BOTH previous and new keys working, and finishing revoke locks out previous key.
	// Note: clientCfg now references ~/.ssh/id_rot-host_20261216 (which real ssh expands via pw_dir); update to absolute path for real ssh -F test.
	curCfgBytes, _ := os.ReadFile(clientCfg)
	absUpdatedCfg := strings.Replace(string(curCfgBytes), "~/.ssh/id_rot-host_20261216", okPlan.NewKeyPath, 1)
	if err := os.WriteFile(clientCfg, []byte(absUpdatedCfg), 0600); err != nil {
		t.Fatal(err)
	}
	tree2, err := sc.LoadDefault(sc.WithHomeDir(home))
	if err != nil {
		t.Fatal(err)
	}
	key3 := filepath.Join(sshDir, "id_rot_third")
	revFailPlan, err := PlanRotate(tree2, evalCtx, RotatePlanRequest{
		Alias:        "rot-host",
		Out:          key3,
		OutSet:       true,
		NoPassphrase: true,
		UserHomeDir:  homeFn,
		Now:          fixedNow,
	})
	if err != nil {
		t.Fatal(err)
	}
	revFailRes, err := ExecuteRotate(context.Background(), revFailPlan, RotateExecRequest{
		NoPassphrase: true,
		Timeout:      5 * time.Second,
		JSONMode:     true,
		Prober:       nonTTY,
		RunSSH:       runRealSSH,
		RunRevokeSession: func(context.Context, []string, RevokeTarget, bool) RevokeSessionResult {
			return RevokeSessionResult{Stderr: "Connection refused\n", Err: errors.New("exit 255")}
		},
	})
	if !hasErrCode(err, "unreachable") || revFailRes == nil || revFailRes.StoppedAt == nil || *revFailRes.StoppedAt != RotateStepRevoke || !revFailRes.ConfigUpdated {
		t.Fatalf("expected revoke unreachable: res=%+v err=%v", revFailRes, err)
	}
	if !canLoginWithKey(okPlan.NewKeyPath) || !canLoginWithKey(key3) {
		t.Fatalf("both previous and new keys must work when stopped at revoke")
	}
	// Complete final step by running real revoke of okPlan.NewKeyPath.pub using key3.
	finishPlan := &RevokePlan{Targets: []RevokeTarget{{
		Alias:     "rot-host",
		Host:      "127.0.0.1",
		User:      curUser.Username,
		Port:      port,
		PublicKey: revFailPlan.OldPublicKey,
	}}}
	finishRes, err := ExecuteRevoke(context.Background(), finishPlan, RevokeExecRequest{
		IdentityFile:   key3,
		ForceBatchMode: true,
		Timeout:        5 * time.Second,
		JSONMode:       true,
		Prober:         nonTTY,
		RunSession:     runRealRevoke,
	})
	if err != nil || finishRes.Summary.Revoked != 1 {
		t.Fatalf("recovery revoke failed: res=%+v err=%v", finishRes, err)
	}
	if !canLoginWithKey(key3) {
		t.Fatalf("after recovery revoke: key3 failed to log in")
	}
	if !canLoginWithConfig() {
		cur, _ := os.ReadFile(clientCfg)
		t.Fatalf("after recovery revoke: updated ssh_config failed to log in:\n%s\nsshd:\n%s", string(cur), sshdErr.String())
	}
	if canLoginWithKey(okPlan.NewKeyPath) {
		t.Fatalf("after recovery revoke: previous key still logged in")
	}
}
