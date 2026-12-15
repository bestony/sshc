package knownhosts

import (
	"bytes"
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	sc "github.com/bestony/sshc/internal/sshconfig"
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

func sshKeygenFindMatches(t *testing.T, keygen, khPath, query string) int {
	t.Helper()
	cmd := exec.Command(keygen, "-F", query, "-f", khPath)
	out, err := cmd.Output()
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok && ee.ExitCode() == 1 {
			return 0
		}
		t.Fatalf("ssh-keygen -F %q failed: %v", query, err)
	}
	count := 0
	for _, line := range strings.Split(strings.ReplaceAll(string(out), "\r\n", "\n"), "\n") {
		tr := strings.TrimSpace(line)
		if tr == "" || strings.HasPrefix(tr, "#") {
			continue
		}
		count++
	}
	return count
}

func TestOpenSSHE2EScanListRemoveHashed(t *testing.T) {
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skipf("ssh-keygen not found: %v", err)
	}
	if _, err := exec.LookPath("ssh-keyscan"); err != nil {
		t.Skipf("ssh-keyscan not found: %v", err)
	}
	sshd := findSSHDBinary()
	if sshd == "" {
		t.Skip("sshd not found; skipping live OpenSSH E2E test")
	}

	tmp := t.TempDir()
	hostKey := filepath.Join(tmp, "host_ed25519")
	if out, err := exec.Command(keygen, "-q", "-t", "ed25519", "-N", "", "-f", hostKey).CombinedOutput(); err != nil {
		t.Fatalf("generate host key: %v\n%s", err, out)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	portStr := strconv.Itoa(port)

	sshdCfg := filepath.Join(tmp, "sshd_config")
	cfgBody := strings.Join([]string{
		"ListenAddress 127.0.0.1",
		"Port " + portStr,
		"HostKey " + hostKey,
		"PidFile " + filepath.Join(tmp, "sshd.pid"),
		"UsePAM no",
		"StrictModes no",
	}, "\n") + "\n"
	if err := os.WriteFile(sshdCfg, []byte(cfgBody), 0600); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(sshd, "-D", "-e", "-f", sshdCfg)
	var sshdErr bytes.Buffer
	cmd.Stderr = &sshdErr
	if err := cmd.Start(); err != nil {
		t.Skipf("unable to start unprivileged sshd: %v", err)
	}
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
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

	home := filepath.Join(tmp, "home")
	sshDir := filepath.Join(home, ".ssh")
	stateDir := filepath.Join(tmp, "state")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatal(err)
	}
	clientCfg := filepath.Join(sshDir, "config")
	if err := os.WriteFile(clientCfg, []byte(
		"Host live-demo\n    HostName 127.0.0.1\n    Port "+portStr+"\n    HashKnownHosts yes\n",
	), 0600); err != nil {
		t.Fatal(err)
	}

	loadOpts := []sc.LoadOption{sc.WithHomeDir(home), sc.WithSystemSSHDir(filepath.Join(tmp, "no-etc"))}
	tree, err := sc.LoadFile(clientCfg, loadOpts...)
	if err != nil {
		t.Fatal(err)
	}
	evalCtx := sc.EvalContext{HomeDir: home}
	baseOpts := Options{
		LoadOptions: loadOpts,
		Getenv: func(k string) string {
			if k == "XDG_STATE_HOME" {
				return stateDir
			}
			return ""
		},
		UserHomeDir: func() (string, error) { return home, nil },
	}

	// 1. Live Scan with real ssh-keyscan and write hashed |1| entry.
	scanRes, err := Scan(context.Background(), tree, evalCtx, "live-demo", ScanOptions{
		Options: baseOpts,
		Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("live Scan failed: %v", err)
	}
	plan, err := PlanScanWrite(scanRes, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := plan.Commit(); err != nil {
		t.Fatal(err)
	}

	khPath := filepath.Join(sshDir, "known_hosts")
	query := "[127.0.0.1]:" + portStr
	if n := sshKeygenFindMatches(t, keygen, khPath, query); n < 1 {
		t.Fatalf("ssh-keygen -F %q found %d matches after hashed Scan commit", query, n)
	}

	// 2. List finds the hashed entry and matches ssh-keygen -lf SHA256 fingerprint.
	fpOut, err := exec.Command(keygen, "-lf", hostKey+".pub", "-E", "sha256").CombinedOutput()
	if err != nil {
		t.Fatalf("ssh-keygen -lf failed: %v\n%s", err, fpOut)
	}
	wantFP := strings.Fields(strings.TrimSpace(string(fpOut)))[1]

	listRes, err := List(tree, evalCtx, "live-demo", baseOpts)
	if err != nil {
		t.Fatal(err)
	}
	if len(listRes.Entries) != 1 || !listRes.Entries[0].Hashed || listRes.Entries[0].Fingerprint != wantFP {
		t.Fatalf("unexpected live List result: got=%+v wantFP=%q", listRes.Entries, wantFP)
	}

	// 3. Remove cleans it up and ssh-keygen -F confirms 0 matches remain.
	rmPlan, err := PlanRemove(tree, evalCtx, "live-demo", baseOpts)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rmPlan.Commit(); err != nil {
		t.Fatal(err)
	}
	if n := sshKeygenFindMatches(t, keygen, khPath, query); n != 0 {
		t.Fatalf("expected 0 matches after PlanRemove, ssh-keygen -F found %d", n)
	}
}
