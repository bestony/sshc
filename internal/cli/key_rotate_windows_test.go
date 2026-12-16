//go:build windows

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bestony/sshc/internal/safewrite"
	"github.com/bestony/sshc/internal/sshkey"
	"github.com/bestony/sshc/internal/terminal"
	"golang.org/x/sys/windows"
)

func TestKeyRotateWindowsACLLosslessBackupAndDeniedHandling(t *testing.T) {
	home := isolateCleanEnv(t)
	cleanColorEnv(t)
	stateDir := filepath.Join(home, "state")
	t.Setenv("XDG_STATE_HOME", stateDir)
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}

	cfgPath := filepath.Join(sshDir, "config")
	oldPriv := filepath.Join(sshDir, "id_win_old")
	oldPub := oldPriv + ".pub"
	origCfg := []byte("\xef\xbb\xbf# win header\r\nHost win-box\r\n    HostName 10.0.0.1\r\n    IdentityFile ~\\.ssh\\id_win_old # win key\r\n    UnknownOpt keep-me\r\n")
	origPriv := []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nsynth-win-old\n-----END OPENSSH PRIVATE KEY-----\n")
	origPub := []byte("\xef\xbb\xbf" + strings.TrimSuffix(synthRevokeEd25519Pub(91, "win@old"), "\n") + "\r\n")
	if err := os.WriteFile(cfgPath, origCfg, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(oldPriv, origPriv, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(oldPub, origPub, 0o600); err != nil {
		t.Fatal(err)
	}

	fixedNow := func() time.Time { return time.Date(2026, 12, 16, 15, 0, 0, 0, time.UTC) }
	nonTTY := terminal.NewProber(func(int) bool { return false }, func(uintptr) bool { return false }, nil, nil)
	hooks := keyHooks{
		runKeygen: func(_ context.Context, args []string, _ bool, _ io.Reader, _ io.Writer) ([]byte, error) {
			var outPath string
			for i := 0; i < len(args)-1; i++ {
				if args[i] == "-f" {
					outPath = args[i+1]
					break
				}
			}
			if err := os.WriteFile(outPath, []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nsynth-win-new\n-----END OPENSSH PRIVATE KEY-----\n"), 0o600); err != nil {
				return nil, err
			}
			if err := os.WriteFile(outPath+".pub", []byte(synthRevokeEd25519Pub(92, "win@new")), 0o644); err != nil {
				return nil, err
			}
			return nil, nil
		},
		runSSH: func(_ context.Context, args []string, _ io.Reader, _ io.Writer) ([]byte, []byte, error) {
			if slices.Contains(args, "true") {
				return nil, nil, nil
			}
			return []byte("SSHC_KEY_ADDED\n"), nil, nil
		},
		runRevokeSession: func(context.Context, []string, sshkey.RevokeTarget, bool) sshkey.RevokeSessionResult {
			return sshkey.RevokeSessionResult{ReadyReached: true, Removed: 1}
		},
		rotateNow: fixedNow,
	}

	beforeCfgACL := configPermissions(t, cfgPath)
	beforePubACL := configPermissions(t, oldPub)

	// 1. Dry-run makes zero filesystem changes and preserves ACLs.
	dryOut, dryDiag, dryCode := runKeyCLI([]string{"--json", "key", "rotate", "win-box", "--dry-run"}, home, stateDir, nil, nil, nonTTY, hooks)
	if dryCode != 0 || dryDiag != "" || !strings.Contains(dryOut, `"dry_run":true`) {
		t.Fatalf("windows dry-run failed: code=%d out=%q diag=%q", dryCode, dryOut, dryDiag)
	}
	if got, _ := os.ReadFile(cfgPath); !bytes.Equal(got, origCfg) {
		t.Fatal("dry-run modified config")
	}
	if _, err := os.Stat(stateDir); !os.IsNotExist(err) {
		t.Fatal("dry-run created state dir")
	}

	// 2. Full rotation preserves BOM, CRLF, comments, unknown options, and Windows ACLs; backup lands under XDG_STATE_HOME/sshc/backups.
	out, diag, code := runKeyCLI([]string{"--json", "key", "rotate", "win-box", "--no-passphrase", "--yes", "--no-verify"}, home, stateDir, nil, nil, nonTTY, hooks)
	if code != 0 || diag != "" {
		t.Fatalf("windows rotate failed: code=%d out=%q diag=%q", code, out, diag)
	}
	var env struct {
		OK   bool                `json:"ok"`
		Data sshkey.RotateResult `json:"data"`
	}
	wantBackupRoot, err := safewrite.Canonical(filepath.Join(stateDir, "sshc", "backups"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(out), &env); err != nil || !env.OK || env.Data.Backup == nil || !safewrite.Under(wantBackupRoot, *env.Data.Backup) {
		t.Fatalf("unexpected windows rotate JSON: %+v err=%v wantUnder=%s raw=%s", env, err, wantBackupRoot, out)
	}
	if configPermissions(t, cfgPath) != beforeCfgACL || configPermissions(t, oldPub) != beforePubACL {
		t.Fatalf("key rotate altered Windows ACL on config or old pub")
	}
	wantCfg := bytes.Replace(origCfg, []byte(`IdentityFile ~\.ssh\id_win_old # win key`), []byte(`IdentityFile ~/.ssh/id_win-box_20261216 # win key`), 1)
	if got, _ := os.ReadFile(cfgPath); !bytes.Equal(got, wantCfg) {
		t.Fatalf("windows lossless config mismatch:\ngot=%q\nwant=%q", string(got), string(wantCfg))
	}
	if got, _ := os.ReadFile(oldPriv); !bytes.Equal(got, origPriv) {
		t.Fatal("windows old private key altered")
	}

	// 3. Windows missing ssh-keygen / ssh include Optional features hint (exit 127).
	mOut, mDiag, mCode := runKeyCLI([]string{"--json", "--lang", "en", "key", "rotate", "win-box", "--out", filepath.Join(sshDir, "id_win_missing"), "--no-passphrase", "--yes"}, home, stateDir, nil, nil, nonTTY, keyHooks{
		lookPath:  func(string) (string, error) { return "", exec.ErrNotFound },
		rotateNow: fixedNow,
	})
	if mCode != 127 || mDiag != "" || !strings.Contains(mOut, `"code":"ssh_keygen_not_found"`) || !strings.Contains(mOut, "Optional features") {
		t.Fatalf("windows ssh_keygen_not_found: code=%d out=%q diag=%q", mCode, mOut, mDiag)
	}

	// 4. Deny read on current .pub via Windows ACL -> read_failed (exit 1), ACL & bytes preserved.
	curPub := filepath.Join(sshDir, "id_win-box_20261216.pub")
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sid := "*" + user.User.Sid.String()
	if b, err := exec.Command("icacls", curPub, "/deny", sid+":(RD)").CombinedOutput(); err != nil {
		t.Fatalf("deny pub ACL: %s %v", b, err)
	}
	defer func() {
		if b, err := exec.Command("icacls", curPub, "/remove:d", sid).CombinedOutput(); err != nil {
			t.Errorf("restore pub ACL: %s %v", b, err)
		}
	}()
	deniedACL := configPermissions(t, curPub)

	dOut, dDiag, dCode := runKeyCLI([]string{"--json", "key", "rotate", "win-box", "--out", filepath.Join(sshDir, "id_win_denied"), "--no-passphrase", "--yes"}, home, stateDir, nil, nil, nonTTY, hooks)
	if dCode != 1 || dDiag != "" || !strings.Contains(dOut, `"code":"read_failed"`) || configPermissions(t, curPub) != deniedACL {
		t.Fatalf("windows denied pub: code=%d out=%q diag=%q", dCode, dOut, dDiag)
	}
}
