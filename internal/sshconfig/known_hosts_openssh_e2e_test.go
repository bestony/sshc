package sshconfig

import (
	"bytes"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func requireSSHKeygen(t *testing.T) string {
	t.Helper()
	path, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skipf("ssh-keygen not installed: %v", err)
	}
	return path
}

func runSSHKeygenFingerprint(t *testing.T, keygenPath, filePath, hashAlg string) string {
	t.Helper()
	cmd := exec.Command(keygenPath, "-lf", filePath, "-E", hashAlg)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("ssh-keygen -lf %s -E %s failed: %v\noutput: %s", filePath, hashAlg, err, out)
	}
	fields := strings.Fields(strings.TrimSpace(string(out)))
	if len(fields) < 2 {
		t.Fatalf("unexpected ssh-keygen -lf output: %q", string(out))
	}
	return fields[1]
}

func TestKnownHostsOpenSSHDifferentialFingerprints(t *testing.T) {
	keygen := requireSSHKeygen(t)
	dir := t.TempDir()

	// Generate an ephemeral CA key for signing host certificates.
	caKey := filepath.Join(dir, "ca_ed25519")
	if out, err := exec.Command(keygen, "-q", "-t", "ed25519", "-N", "", "-f", caKey).CombinedOutput(); err != nil {
		t.Fatalf("generate CA key failed: %v\n%s", err, out)
	}

	keySpecs := []struct {
		name      string
		args      []string
		wantShort string
		signCert  bool
		certShort string
	}{
		{"ed25519", []string{"-t", "ed25519"}, "ed25519", true, "ed25519-cert"},
		{"ecdsa256", []string{"-t", "ecdsa", "-b", "256"}, "ecdsa", true, "ecdsa-cert"},
		{"ecdsa384", []string{"-t", "ecdsa", "-b", "384"}, "ecdsa", false, ""},
		{"ecdsa521", []string{"-t", "ecdsa", "-b", "521"}, "ecdsa", false, ""},
		{"rsa2048", []string{"-t", "rsa", "-b", "2048"}, "rsa", true, "rsa-cert"},
	}

	for _, spec := range keySpecs {
		t.Run(spec.name, func(t *testing.T) {
			keyFile := filepath.Join(dir, spec.name)
			args := append([]string{"-q"}, spec.args...)
			args = append(args, "-N", "", "-f", keyFile, "-C", spec.name+"@e2e")
			if out, err := exec.Command(keygen, args...).CombinedOutput(); err != nil {
				t.Fatalf("ssh-keygen %v failed: %v\n%s", args, err, out)
			}

			pubPath := keyFile + ".pub"
			pubData, err := os.ReadFile(pubPath)
			if err != nil {
				t.Fatalf("ReadFile(%s): %v", pubPath, err)
			}
			khLine := "[db.internal]:2222 " + strings.TrimSpace(string(pubData)) + "\n"
			doc := ParseKnownHostsString("known_hosts", khLine)
			if len(doc.Diagnostics) != 0 {
				t.Fatalf("unexpected diagnostics: %+v", doc.Diagnostics)
			}
			entries := doc.Entries()
			if len(entries) != 1 {
				t.Fatalf("expected 1 entry, got %d", len(entries))
			}

			wantSHA256 := runSSHKeygenFingerprint(t, keygen, pubPath, "sha256")
			wantMD5 := runSSHKeygenFingerprint(t, keygen, pubPath, "md5")
			if entries[0].FingerprintSHA256 != wantSHA256 {
				t.Errorf("SHA256 mismatch: got %q, ssh-keygen=%q", entries[0].FingerprintSHA256, wantSHA256)
			}
			if entries[0].FingerprintMD5 != wantMD5 {
				t.Errorf("MD5 mismatch: got %q, ssh-keygen=%q", entries[0].FingerprintMD5, wantMD5)
			}
			if entries[0].ShortKeyType != spec.wantShort {
				t.Errorf("ShortKeyType = %q, want %q", entries[0].ShortKeyType, spec.wantShort)
			}

			if !spec.signCert {
				return
			}

			// Sign an OpenSSH host certificate and verify our cert fingerprint matches `ssh-keygen -lf` verbatim.
			if out, err := exec.Command(keygen, "-q", "-s", caKey, "-I", spec.name+"-host", "-h", "-n", "db.internal", pubPath).CombinedOutput(); err != nil {
				t.Fatalf("sign cert failed: %v\n%s", err, out)
			}
			certPath := keyFile + "-cert.pub"
			certData, err := os.ReadFile(certPath)
			if err != nil {
				t.Fatalf("ReadFile(%s): %v", certPath, err)
			}
			certDoc := ParseKnownHostsString("known_hosts", "[db.internal]:2222 "+strings.TrimSpace(string(certData))+"\n")
			if len(certDoc.Diagnostics) != 0 || len(certDoc.Entries()) != 1 {
				t.Fatalf("cert parse failed: entries=%d diags=%+v", len(certDoc.Entries()), certDoc.Diagnostics)
			}
			ce := certDoc.Entries()[0]
			wantCertSHA256 := runSSHKeygenFingerprint(t, keygen, certPath, "sha256")
			wantCertMD5 := runSSHKeygenFingerprint(t, keygen, certPath, "md5")
			if ce.FingerprintSHA256 != wantCertSHA256 {
				t.Errorf("cert SHA256 mismatch: got %q, ssh-keygen=%q", ce.FingerprintSHA256, wantCertSHA256)
			}
			if ce.FingerprintMD5 != wantCertMD5 {
				t.Errorf("cert MD5 mismatch: got %q, ssh-keygen=%q", ce.FingerprintMD5, wantCertMD5)
			}
			if ce.ShortKeyType != spec.certShort {
				t.Errorf("cert ShortKeyType = %q, want %q", ce.ShortKeyType, spec.certShort)
			}
		})
	}
}

func sshKeygenFindCount(t *testing.T, keygenPath, khPath, query string) int {
	t.Helper()
	cmd := exec.Command(keygenPath, "-F", query, "-f", khPath)
	out, err := cmd.Output()
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok && exitErr.ExitCode() == 1 {
			return 0
		}
		t.Fatalf("ssh-keygen -F %q failed: %v", query, err)
	}
	count := 0
	for _, line := range strings.Split(strings.ReplaceAll(string(out), "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		count++
	}
	return count
}

func TestKnownHostsOpenSSHDifferentialHashAndFind(t *testing.T) {
	keygen := requireSSHKeygen(t)
	dir := t.TempDir()

	// 1. Differential test for plain, wildcard, negation, @cert-authority, @revoked, [host]:port, IPv6.
	plainKH := filepath.Join(dir, "known_hosts_plain")
	plainContent := strings.Join([]string{
		"[DB.Internal]:2222 " + testED25519Type + " " + testED25519Key,
		"Example.ORG,192.0.2.10 " + testECDSA256Type + " " + testECDSA256Key,
		"[2001:db8::1]:2222 " + testED25519Type + " " + testED25519Key,
		"2001:db8::2 " + testED25519Type + " " + testED25519Key,
		"[explicit22.example]:22 " + testED25519Type + " " + testED25519Key,
		"*.wild.example,!bad.wild.example " + testED25519Type + " " + testED25519Key,
		"@cert-authority *.ca.example " + testED25519Type + " " + testED25519Key,
		"@revoked rev.example " + testECDSA256Type + " " + testECDSA256Key,
	}, "\n") + "\n"

	if err := os.WriteFile(plainKH, []byte(plainContent), 0o600); err != nil {
		t.Fatalf("WriteFile(plainKH): %v", err)
	}
	plainDoc, err := LoadKnownHostsFile(plainKH)
	if err != nil {
		t.Fatalf("LoadKnownHostsFile(plainKH): %v", err)
	}

	plainQueries := []struct {
		host string
		port string
	}{
		{"db.internal", "2222"},
		{"db.internal", "22"},
		{"example.org", "22"},
		{"192.0.2.10", "22"},
		{"2001:db8::1", "2222"},
		{"2001:db8::2", "22"},
		{"explicit22.example", "22"},
		{"ok.wild.example", "22"},
		{"bad.wild.example", "22"},
		{"app.ca.example", "22"},
		{"rev.example", "22"},
		{"missing.example", "22"},
	}

	for _, q := range plainQueries {
		canonical := FormatKnownHostTarget(q.host, q.port)
		want := sshKeygenFindCount(t, keygen, plainKH, canonical)
		got := len(plainDoc.MatchHost(q.host, q.port))
		if got != want {
			t.Errorf("plain diff (%s:%s -> %q): our matches=%d, ssh-keygen -F=%d", q.host, q.port, canonical, got, want)
		}
	}

	// 2. Differential test after running real `ssh-keygen -H` to hash all hostnames.
	hashedKH := filepath.Join(dir, "known_hosts_hashed")
	hashSeed := strings.Join([]string{
		"[DB.Internal]:2222 " + testED25519Type + " " + testED25519Key,
		"Example.ORG,192.0.2.10 " + testECDSA256Type + " " + testECDSA256Key,
		"[2001:db8::1]:2222 " + testED25519Type + " " + testED25519Key,
		"2001:db8::2 " + testED25519Type + " " + testED25519Key,
	}, "\n") + "\n"
	if err := os.WriteFile(hashedKH, []byte(hashSeed), 0o600); err != nil {
		t.Fatalf("WriteFile(hashedKH): %v", err)
	}
	if out, err := exec.Command(keygen, "-H", "-f", hashedKH).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen -H failed: %v\n%s", err, out)
	}

	hashedBytes, err := os.ReadFile(hashedKH)
	if err != nil {
		t.Fatalf("ReadFile(hashedKH): %v", err)
	}
	hashedDoc := ParseKnownHostsBytes(hashedKH, hashedBytes)
	if len(hashedDoc.Diagnostics) != 0 {
		t.Fatalf("unexpected diagnostics parsing ssh-keygen -H output: %+v", hashedDoc.Diagnostics)
	}
	if !bytes.Equal(hashedDoc.Bytes(), hashedBytes) {
		t.Fatalf("lossless round-trip failed on ssh-keygen -H output")
	}

	// ssh-keygen -H splits multi-host line "Example.ORG,192.0.2.10" into two hashed lines -> 5 hashed entries total.
	if len(hashedDoc.Entries()) != 5 {
		t.Fatalf("expected 5 hashed entries after ssh-keygen -H, got %d", len(hashedDoc.Entries()))
	}
	for _, e := range hashedDoc.Entries() {
		if !e.IsHashed {
			t.Errorf("expected all entries after ssh-keygen -H to have IsHashed=true: %+v", e)
		}
	}

	hashedQueries := []struct {
		host string
		port string
	}{
		{"db.internal", "2222"},
		{"db.internal", "22"},
		{"example.org", "22"},
		{"192.0.2.10", "22"},
		{"2001:db8::1", "2222"},
		{"2001:db8::2", "22"},
		{"unknown.example", "22"},
	}
	for _, q := range hashedQueries {
		canonical := FormatKnownHostTarget(q.host, q.port)
		want := sshKeygenFindCount(t, keygen, hashedKH, canonical)
		gotMatches := hashedDoc.MatchHost(q.host, q.port)
		if len(gotMatches) != want {
			t.Errorf("hashed diff (%s:%s -> %q): our matches=%d, ssh-keygen -F=%d", q.host, q.port, canonical, len(gotMatches), want)
		}
		for _, m := range gotMatches {
			if !m.IsHashed {
				t.Errorf("expected hashed match for %q to set IsHashed=true", canonical)
			}
		}
	}

	// Verify case-insensitive query against hashed entries matches OpenSSH ssh client behavior.
	if got := hashedDoc.MatchHost("DB.Internal", "2222"); len(got) != 1 || !got[0].IsHashed {
		t.Errorf("mixed-case hashed query DB.Internal:2222 = %+v, want 1 hashed match", got)
	}
}

func findSSHD() string {
	for _, candidate := range []string{"sshd", "/usr/sbin/sshd", "/sbin/sshd"} {
		if p, err := exec.LookPath(candidate); err == nil {
			return p
		}
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			return candidate
		}
	}
	return ""
}

func TestKnownHostsOpenSSHLiveKeyscanE2E(t *testing.T) {
	keygen := requireSSHKeygen(t)
	keyscan, err := exec.LookPath("ssh-keyscan")
	if err != nil {
		t.Skipf("ssh-keyscan not installed: %v", err)
	}
	sshdPath := findSSHD()
	if sshdPath == "" {
		t.Skip("sshd binary not found; skipping live ssh-keyscan E2E test")
	}

	dir := t.TempDir()
	edKey := filepath.Join(dir, "ssh_host_ed25519_key")
	ecKey := filepath.Join(dir, "ssh_host_ecdsa_key")
	for _, pair := range [][2]string{{"ed25519", edKey}, {"ecdsa", ecKey}} {
		if out, err := exec.Command(keygen, "-q", "-t", pair[0], "-N", "", "-f", pair[1]).CombinedOutput(); err != nil {
			t.Fatalf("generate host key %s failed: %v\n%s", pair[0], err, out)
		}
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate ephemeral port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	portStr := strconv.Itoa(port)

	sshdCfg := filepath.Join(dir, "sshd_config")
	cfgBody := strings.Join([]string{
		"ListenAddress 127.0.0.1",
		"Port " + portStr,
		"HostKey " + edKey,
		"HostKey " + ecKey,
		"PidFile " + filepath.Join(dir, "sshd.pid"),
		"UsePAM no",
		"StrictModes no",
	}, "\n") + "\n"
	if err := os.WriteFile(sshdCfg, []byte(cfgBody), 0o600); err != nil {
		t.Fatalf("WriteFile(sshd_config): %v", err)
	}

	sshdCmd := exec.Command(sshdPath, "-D", "-e", "-f", sshdCfg)
	var sshdStderr bytes.Buffer
	sshdCmd.Stderr = &sshdStderr
	if err := sshdCmd.Start(); err != nil {
		t.Skipf("unable to start unprivileged sshd in this environment: %v", err)
	}
	t.Cleanup(func() {
		if sshdCmd.Process != nil {
			_ = sshdCmd.Process.Kill()
			_ = sshdCmd.Wait()
		}
	})

	// Wait until sshd is accepting TCP connections (or exits early on restricted platforms).
	ready := false
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		conn, dialErr := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", portStr), 100*time.Millisecond)
		if dialErr == nil {
			_ = conn.Close()
			ready = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !ready {
		t.Skipf("unprivileged sshd did not become ready (stderr: %s)", strings.TrimSpace(sshdStderr.String()))
	}

	wantEDSHA256 := runSSHKeygenFingerprint(t, keygen, edKey+".pub", "sha256")
	wantECSHA256 := runSSHKeygenFingerprint(t, keygen, ecKey+".pub", "sha256")
	wantEDMD5 := runSSHKeygenFingerprint(t, keygen, edKey+".pub", "md5")
	wantECMD5 := runSSHKeygenFingerprint(t, keygen, ecKey+".pub", "md5")

	// 1. Plain ssh-keyscan output (including banner comments if merged or stdout lines).
	plainOut, err := exec.Command(keyscan, "-t", "ed25519,ecdsa", "-p", portStr, "127.0.0.1").CombinedOutput()
	if err != nil {
		t.Fatalf("ssh-keyscan plain failed: %v\n%s", err, plainOut)
	}
	plainDoc := ParseKnownHostsBytes("ssh-keyscan:plain", plainOut)
	if len(plainDoc.Diagnostics) != 0 {
		t.Fatalf("unexpected diagnostics parsing ssh-keyscan output: %+v\nraw:\n%s", plainDoc.Diagnostics, plainOut)
	}
	if !bytes.Equal(plainDoc.Bytes(), plainOut) {
		t.Fatalf("lossless round-trip failed on ssh-keyscan plain output")
	}
	plainMatches := plainDoc.MatchHost("127.0.0.1", portStr)
	if len(plainMatches) != 2 {
		t.Fatalf("expected 2 plain ssh-keyscan matches for 127.0.0.1:%s, got %d (%+v)\nraw:\n%s", portStr, len(plainMatches), plainMatches, plainOut)
	}

	// 2. Hashed ssh-keyscan -H output.
	hashedOut, err := exec.Command(keyscan, "-H", "-t", "ed25519,ecdsa", "-p", portStr, "127.0.0.1").CombinedOutput()
	if err != nil {
		t.Fatalf("ssh-keyscan -H failed: %v\n%s", err, hashedOut)
	}
	hashedDoc := ParseKnownHostsBytes("ssh-keyscan:hashed", hashedOut)
	if len(hashedDoc.Diagnostics) != 0 {
		t.Fatalf("unexpected diagnostics parsing ssh-keyscan -H output: %+v\nraw:\n%s", hashedDoc.Diagnostics, hashedOut)
	}
	if !bytes.Equal(hashedDoc.Bytes(), hashedOut) {
		t.Fatalf("lossless round-trip failed on ssh-keyscan -H output")
	}
	hashedMatches := hashedDoc.MatchHost("127.0.0.1", portStr)
	if len(hashedMatches) != 2 {
		t.Fatalf("expected 2 hashed ssh-keyscan matches for 127.0.0.1:%s, got %d (%+v)", portStr, len(hashedMatches), hashedMatches)
	}

	verifyFingerprints := func(label string, matches []KnownHostsMatch, expectHashed bool) {
		gotSHA := map[string]string{}
		gotMD5 := map[string]string{}
		for _, m := range matches {
			if m.IsHashed != expectHashed {
				t.Errorf("%s match IsHashed=%v, want %v", label, m.IsHashed, expectHashed)
			}
			gotSHA[m.Entry.ShortKeyType] = m.Entry.FingerprintSHA256
			gotMD5[m.Entry.ShortKeyType] = m.Entry.FingerprintMD5
		}
		if gotSHA["ed25519"] != wantEDSHA256 || gotSHA["ecdsa"] != wantECSHA256 {
			t.Errorf("%s SHA256 mismatch: got=%v want ed25519=%q ecdsa=%q", label, gotSHA, wantEDSHA256, wantECSHA256)
		}
		if gotMD5["ed25519"] != wantEDMD5 || gotMD5["ecdsa"] != wantECMD5 {
			t.Errorf("%s MD5 mismatch: got=%v want ed25519=%q ecdsa=%q", label, gotMD5, wantEDMD5, wantECMD5)
		}
	}
	verifyFingerprints("plain", plainMatches, false)
	verifyFingerprints("hashed", hashedMatches, true)
}
