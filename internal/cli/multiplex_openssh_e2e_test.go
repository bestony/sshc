//go:build linux || darwin

package cli

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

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

var cmHashSuffixRe = regexp.MustCompile(`/cm-[0-9a-f]{40}$`)

// TestOpenSSHE2EMultiplex verifies the built-in `multiplex` template against a live
// local unprivileged OpenSSH sshd:
//  1. `sshc add --template multiplex` and `sshc set --template multiplex` write
//     ControlMaster auto, ControlPath ~/.ssh/cm-%C, ControlPersist 10m and OpenSSH
//     `ssh -G` resolves %C into a short 40-hex-char socket path.
//  2. Running `ssh <alias> true` twice reuses the persisted ControlMaster socket
//     (only 1 sshd publickey auth, `ssh -O check` succeeds, and the second call is
//     clearly faster than the first), with sockets isolated in a short temp directory
//     and cleanly torn down via `ssh -O exit`.
func TestOpenSSHE2EMultiplex(t *testing.T) {
	sshdBin := findLocalSSHD()
	if sshdBin == "" {
		t.Skip("sshd not available")
	}
	sshBin, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("ssh not available")
	}
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen not available")
	}
	curUser, err := user.Current()
	if err != nil {
		t.Fatalf("user.Current: %v", err)
	}

	root := t.TempDir()
	port := allocateLoopbackPort(t)
	hostKey := filepath.Join(root, "host_key")
	clientKey := filepath.Join(root, "client_key")
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", hostKey).CombinedOutput(); err != nil {
		t.Fatalf("keygen host: %v %s", err, string(out))
	}
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", clientKey).CombinedOutput(); err != nil {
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
	var sshdErr lockedBuffer
	sshd.Stderr = &sshdErr
	if err := sshd.Start(); err != nil {
		t.Fatalf("start sshd: %v", err)
	}
	t.Cleanup(func() {
		_ = sshd.Process.Kill()
		_ = sshd.Wait()
	})
	waitTCPPort(t, port, sshd)

	cleanColorEnv(t)
	home := isolateCleanEnv(t)
	t.Setenv("SSHC_LANG", "en")
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))

	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	clientCfg := filepath.Join(sshDir, "config")
	baseCfg := fmt.Sprintf(
		"Host mux-set\n    HostName 127.0.0.1\n    Port %d\n    User %s\n    IdentityFile %s\n    IdentitiesOnly yes\n    StrictHostKeyChecking no\n    UserKnownHostsFile /dev/null\n",
		port, curUser.Username, clientKey,
	)
	if err := os.WriteFile(clientCfg, []byte(baseCfg), 0o600); err != nil {
		t.Fatal(err)
	}

	// Apply built-in multiplex template via both `add` and `set`.
	if out, diag, code := invoke(
		"add", "mux-add", "--template", "multiplex",
		"--hostname", "127.0.0.1",
		"--port", strconv.Itoa(port),
		"--user", curUser.Username,
		"-o", "IdentityFile="+clientKey,
		"-o", "IdentitiesOnly=yes",
		"-o", "StrictHostKeyChecking=no",
		"-o", "UserKnownHostsFile=/dev/null",
		"--json",
	); code != 0 || diag != "" {
		t.Fatalf("sshc add mux-add --template multiplex failed: code=%d out=%q diag=%q", code, out, diag)
	}
	if out, diag, code := invoke("set", "mux-set", "--template", "multiplex", "--json"); code != 0 || diag != "" {
		t.Fatalf("sshc set mux-set --template multiplex failed: code=%d out=%q diag=%q", code, out, diag)
	}

	// Phase 1: Verify `ssh -F <cfg> -G <alias>` parses exact generated config and expands %C to a short 40-hex hash.
	for _, alias := range []string{"mux-add", "mux-set"} {
		out, err := exec.Command(sshBin, "-F", clientCfg, "-G", alias).CombinedOutput()
		if err != nil {
			t.Fatalf("ssh -G %s failed: %v\n%s", alias, err, string(out))
		}
		kv := map[string]string{}
		for _, line := range strings.Split(string(out), "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				kv[fields[0]] = fields[1]
			}
		}
		if kv["controlmaster"] != "auto" {
			t.Fatalf("%s controlmaster = %q, want auto", alias, kv["controlmaster"])
		}
		if kv["controlpersist"] != "600" && kv["controlpersist"] != "10m" {
			t.Fatalf("%s controlpersist = %q, want 600 (10m)", alias, kv["controlpersist"])
		}
		if !cmHashSuffixRe.MatchString(kv["controlpath"]) {
			t.Fatalf("%s controlpath = %q, want suffix /cm-<40-hex>", alias, kv["controlpath"])
		}
	}

	// Phase 2: Live multiplexing against sshd with sockets isolated in a short /tmp directory
	// (never touching the real user's ~/.ssh directory, and avoiding macOS's long $TMPDIR
	// /var/folders/.../T/ prefix which can push unix sun_path past its 104-byte limit).
	sockDir, err := os.MkdirTemp("/tmp", "cm-")
	if err != nil {
		t.Fatalf("MkdirTemp sockDir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPattern := filepath.Join(sockDir, "cm-%C")

	for idx, alias := range []string{"mux-add", "mux-set"} {
		t.Run(alias, func(t *testing.T) {
			t.Cleanup(func() {
				_ = exec.Command(sshBin, "-F", clientCfg, "-o", "ControlPath="+sockPattern, "-O", "exit", alias).Run()
			})

			authBefore := strings.Count(sshdErr.String(), "Accepted publickey")

			// First connection performs full SSH handshake + publickey authentication and starts persisted master.
			t1Start := time.Now()
			if out, err := exec.Command(sshBin, "-F", clientCfg, "-o", "ControlPath="+sockPattern, alias, "true").CombinedOutput(); err != nil {
				t.Fatalf("first ssh %s true failed: %v\n%s\nsshd:\n%s", alias, err, string(out), sshdErr.String())
			}
			dur1 := time.Since(t1Start)

			// Verify persisted ControlMaster socket is active.
			if out, err := exec.Command(sshBin, "-F", clientCfg, "-o", "ControlPath="+sockPattern, "-O", "check", alias).CombinedOutput(); err != nil {
				t.Fatalf("ssh -O check %s failed: %v\n%s", alias, err, string(out))
			}

			// Second connection reuses the persisted master socket (no handshake or auth).
			t2Start := time.Now()
			if out, err := exec.Command(sshBin, "-F", clientCfg, "-o", "ControlPath="+sockPattern, alias, "true").CombinedOutput(); err != nil {
				t.Fatalf("second ssh %s true failed: %v\n%s", alias, err, string(out))
			}
			dur2 := time.Since(t2Start)

			// Third connection also reuses the master socket.
			if out, err := exec.Command(sshBin, "-F", clientCfg, "-o", "ControlPath="+sockPattern, alias, "true").CombinedOutput(); err != nil {
				t.Fatalf("third ssh %s true failed: %v\n%s", alias, err, string(out))
			}

			authAfter := strings.Count(sshdErr.String(), "Accepted publickey")
			if authAfter-authBefore != 1 {
				t.Fatalf("%s expected exactly 1 sshd publickey authentication across 3 invocations, got %d (idx=%d)\nsshd:\n%s", alias, authAfter-authBefore, idx, sshdErr.String())
			}
			t.Logf("%s: first=%v second=%v (speedup=%.2fx, auths=%d)", alias, dur1, dur2, float64(dur1)/float64(max(dur2, 1)), authAfter-authBefore)
			if dur2 >= dur1 {
				t.Fatalf("%s expected second multiplexed ssh invocation (%v) to be faster than first (%v)", alias, dur2, dur1)
			}

			// Cleanly exit persisted master before test ends.
			if out, err := exec.Command(sshBin, "-F", clientCfg, "-o", "ControlPath="+sockPattern, "-O", "exit", alias).CombinedOutput(); err != nil {
				t.Fatalf("ssh -O exit %s failed: %v\n%s", alias, err, string(out))
			}
		})
	}
}
