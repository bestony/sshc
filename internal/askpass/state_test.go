package askpass

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bestony/sshc/internal/safewrite"
	sc "github.com/bestony/sshc/internal/sshconfig"
)

func TestResolveStateDirAndOverlapRejection(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// Default path: ~/.local/state/sshc/askpass (ignores APPDATA / Library)
	got, err := ResolveStateDir(nil, func(k string) string {
		if k == "APPDATA" {
			return filepath.Join(home, "AppData", "Roaming")
		}
		return ""
	}, func() (string, error) { return home, nil })
	if err != nil {
		t.Fatalf("ResolveStateDir default: %v", err)
	}
	wantDefault, err := safewrite.Canonical(filepath.Join(home, ".local", "state", "sshc", "askpass"))
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Clean(got) != filepath.Clean(wantDefault) {
		t.Fatalf("got %q, want %q", got, wantDefault)
	}

	// Custom XDG_STATE_HOME
	customBase := filepath.Join(home, "custom-state")
	gotCustom, err := ResolveStateDir(nil, func(k string) string {
		if k == "XDG_STATE_HOME" {
			return customBase
		}
		return ""
	}, func() (string, error) { return home, nil })
	if err != nil {
		t.Fatalf("ResolveStateDir custom: %v", err)
	}
	wantCustom, err := safewrite.Canonical(filepath.Join(customBase, "sshc", "askpass"))
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Clean(gotCustom) != filepath.Clean(wantCustom) {
		t.Fatalf("got %q, want %q", gotCustom, wantCustom)
	}

	// Reject overlap with ~/.ssh
	if _, err := ResolveStateDir(nil, func(k string) string {
		if k == "XDG_STATE_HOME" {
			return sshDir
		}
		return ""
	}, func() (string, error) { return home, nil }); err == nil {
		t.Fatal("expected error when XDG_STATE_HOME overlaps ~/.ssh")
	}

	// Reject overlap with Include directory
	incDir := filepath.Join(home, "inc-root")
	if err := os.MkdirAll(incDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(sshDir, "config")
	if err := os.WriteFile(cfgPath, []byte("Include "+filepath.ToSlash(incDir)+"/*.conf\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tree, err := sc.LoadFile(cfgPath, sc.WithHomeDir(home))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveStateDir(tree, func(k string) string {
		if k == "XDG_STATE_HOME" {
			return incDir
		}
		return ""
	}, func() (string, error) { return home, nil }); err == nil {
		t.Fatal("expected error when XDG_STATE_HOME overlaps Include directory")
	}
}

func TestStateStoreClaimTTLPermissionsAndCleanup(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	dir := filepath.Join(base, "state", "sshc", "askpass")

	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	store := StateStore{
		Now: func() time.Time { return now },
		TTL: MarkerTTL,
	}

	sessA := SessionKey("nonce-aaa", ParentInfo{PID: 100, StartID: "42"})
	sessB := SessionKey("", ParentInfo{PID: 200, StartID: "99"})

	// Missing directory: IsConsumed returns false without creating dir.
	consumed, err := store.IsConsumed(dir, sessA)
	if err != nil || consumed {
		t.Fatalf("IsConsumed missing dir: (%v, %v)", consumed, err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("IsConsumed should not create dir; stat err = %v", err)
	}

	// First claim succeeds.
	claimed, err := store.Claim(dir, sessA)
	if err != nil || !claimed {
		t.Fatalf("first Claim = (%v, %v), want (true, nil)", claimed, err)
	}
	// Verify permissions on Unix (0700 dir, 0600 marker, no leftover .sshc-* temp files).
	markPath := filepath.Join(dir, MarkerFilename(sessA))
	if runtime.GOOS != "windows" {
		dInfo, err := os.Stat(dir)
		if err != nil {
			t.Fatal(err)
		}
		if dInfo.Mode().Perm() != 0o700 {
			t.Fatalf("state dir perm = %o, want 0700", dInfo.Mode().Perm())
		}
		fInfo, err := os.Stat(markPath)
		if err != nil {
			t.Fatal(err)
		}
		if fInfo.Mode().Perm() != 0o600 {
			t.Fatalf("marker file perm = %o, want 0600", fInfo.Mode().Perm())
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".sshc-") {
			t.Fatalf("leftover temp file found: %s", e.Name())
		}
	}

	// Second claim within 59s is refused.
	now = now.Add(59 * time.Second)
	consumed, err = store.IsConsumed(dir, sessA)
	if err != nil || !consumed {
		t.Fatalf("IsConsumed at 59s = (%v, %v), want (true, nil)", consumed, err)
	}
	claimed, err = store.Claim(dir, sessA)
	if err != nil || claimed {
		t.Fatalf("second Claim at 59s = (%v, %v), want (false, nil)", claimed, err)
	}

	// Distinct session can still claim.
	claimed, err = store.Claim(dir, sessB)
	if err != nil || !claimed {
		t.Fatalf("Claim sessB = (%v, %v), want (true, nil)", claimed, err)
	}

	// At +60s from sessA creation, sessA marker expires and is cleaned lazily when sessC checks.
	now = now.Add(2 * time.Second) // t = +61s from sessA, +2s from sessB
	sessC := SessionKey("nonce-ccc", ParentInfo{})
	consumed, err = store.IsConsumed(dir, sessC)
	if err != nil || consumed {
		t.Fatalf("IsConsumed sessC = (%v, %v)", consumed, err)
	}
	if _, err := os.Stat(markPath); !os.IsNotExist(err) {
		t.Fatalf("expired sessA marker should have been cleaned up, stat err = %v", err)
	}
	// sessB (2s old) must remain intact.
	consumedB, err := store.IsConsumed(dir, sessB)
	if err != nil || !consumedB {
		t.Fatalf("sessB should still be valid: (%v, %v)", consumedB, err)
	}
	// sessA can claim again after expiration.
	claimed, err = store.Claim(dir, sessA)
	if err != nil || !claimed {
		t.Fatalf("Claim sessA after expiry = (%v, %v), want (true, nil)", claimed, err)
	}
}

func TestStateStoreConcurrentClaimOnlyOneWins(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "askpass")
	store := StateStore{TTL: MarkerTTL}
	key := SessionKey("race-session", ParentInfo{PID: 777, StartID: "1"})

	const workers = 8
	var wins atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			ok, err := store.Claim(dir, key)
			if err != nil {
				t.Errorf("Claim error: %v", err)
				return
			}
			if ok {
				wins.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("concurrent Claim wins = %d, want exactly 1", wins.Load())
	}
}
