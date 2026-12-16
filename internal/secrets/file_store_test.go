package secrets

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"filippo.io/age"
)

type memCacheEntry struct {
	val    []byte
	expire time.Time
}

type fakeClockCache struct {
	mu      sync.Mutex
	now     func() time.Time
	entries map[string]memCacheEntry
	lastTTL time.Duration
	setCnt  int
}

func newFakeClockCache(now func() time.Time) *fakeClockCache {
	return &fakeClockCache{now: now, entries: map[string]memCacheEntry{}}
}

func (c *fakeClockCache) Get(key string) ([]byte, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	ent, ok := c.entries[key]
	if !ok || !c.now().Before(ent.expire) {
		delete(c.entries, key)
		return nil, false
	}
	cp := append([]byte(nil), ent.val...)
	return cp, true
}

func (c *fakeClockCache) Set(key string, val []byte, ttl time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.lastTTL = ttl
	c.setCnt++
	c.entries[key] = memCacheEntry{
		val:    append([]byte(nil), val...),
		expire: c.now().Add(ttl),
	}
}

func (c *fakeClockCache) Delete(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.entries, key)
}

func TestFileStoreInitPermissionsAgeInteropAndCacheTTL(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	// Plant decoys in Windows AppData and macOS Application Support to prove they are ignored.
	for _, decoy := range []string{
		filepath.Join(home, "AppData", "Roaming", "sshc"),
		filepath.Join(home, "Library", "Application Support", "sshc"),
	} {
		if err := os.MkdirAll(decoy, 0700); err != nil {
			t.Fatal(err)
		}
	}

	curTime := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	now := func() time.Time { return curTime }
	cache := newFakeClockCache(now)

	prompts := 0
	masterPW := "correct-horse-battery-staple"
	prompter := PrompterFunc(func(confirm bool) ([]byte, error) {
		prompts++
		return []byte(masterPW), nil
	})

	getenv := func(string) string { return "" }
	homeFn := func() (string, error) { return home, nil }

	store, err := Resolve(ResolveOptions{
		Mode:        ModeFile,
		GOOS:        runtime.GOOS,
		Getenv:      getenv,
		UserHomeDir: homeFn,
		Prompter:    prompter,
		Cache:       cache,
		Now:         now,
	})
	if err != nil {
		t.Fatalf("Resolve(file): %v", err)
	}
	if store.Kind() != BackendFile {
		t.Fatalf("Kind() = %q, want file", store.Kind())
	}

	// Empty store: List and Delete must NOT prompt or create ~/.config/sshc.
	entries, err := store.List()
	if err != nil || len(entries) != 0 {
		t.Fatalf("empty List = (%v, %v), want ([], nil)", entries, err)
	}
	removed, err := store.Delete("admin@10.0.0.1:22")
	if err != nil || removed {
		t.Fatalf("empty Delete = (%v, %v), want (false, nil)", removed, err)
	}
	if prompts != 0 {
		t.Fatalf("empty store unexpectedly prompted %d times", prompts)
	}
	cfgDir := filepath.Join(home, ".config", "sshc")
	if _, err := os.Stat(cfgDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("empty operations created %s: err=%v", cfgDir, err)
	}

	// First Set initializes identity.age + secrets.age with PQ age1pq1 identity.
	const secret1 = "s3cr3t-pass-!@#"
	const acct1 = "admin@192.168.1.20:22"
	if err := store.Set(acct1, []byte(secret1)); err != nil {
		t.Fatalf("Set(acct1): %v", err)
	}
	if prompts != 1 {
		t.Fatalf("expected 1 prompt for init, got %d", prompts)
	}
	if cache.lastTTL != 15*time.Minute {
		t.Fatalf("cache TTL = %v, want 15m", cache.lastTTL)
	}

	idPath := filepath.Join(cfgDir, "identity.age")
	secPath := filepath.Join(cfgDir, "secrets.age")

	// Verify Unix 0700 / 0600 permissions and no leftover temp files.
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(cfgDir); err != nil || info.Mode().Perm() != 0700 {
			t.Fatalf("configDir mode = %o err=%v, want 0700", info.Mode().Perm(), err)
		}
		for _, p := range []string{idPath, secPath} {
			info, err := os.Stat(p)
			if err != nil || info.Mode().Perm() != 0600 {
				t.Fatalf("%s mode = %o err=%v, want 0600", p, info.Mode().Perm(), err)
			}
		}
	}
	dirEntries, err := os.ReadDir(cfgDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, de := range dirEntries {
		if strings.HasPrefix(de.Name(), ".sshc-") {
			t.Fatalf("leftover temp file %q", de.Name())
		}
	}

	// Raw ciphertext on disk MUST NOT contain plaintext secrets or master password.
	idRaw, err := os.ReadFile(idPath)
	if err != nil {
		t.Fatal(err)
	}
	secRaw, err := os.ReadFile(secPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{secret1, masterPW, acct1, "AGE-SECRET-KEY-PQ-1"} {
		if bytes.Contains(idRaw, []byte(forbidden)) || bytes.Contains(secRaw, []byte(forbidden)) {
			t.Fatalf("encrypted files leaked plaintext %q", forbidden)
		}
	}

	// Verify standard age format & PQ age1pq1 identity using filippo.io/age directly.
	scryptID, err := age.NewScryptIdentity(masterPW)
	if err != nil {
		t.Fatal(err)
	}
	idReader, err := age.Decrypt(bytes.NewReader(idRaw), scryptID)
	if err != nil {
		t.Fatalf("age.Decrypt(identity.age): %v", err)
	}
	idPlain, err := io.ReadAll(idReader)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(idPlain), "# public key: age1pq1") || !strings.Contains(string(idPlain), "AGE-SECRET-KEY-PQ-1") {
		t.Fatalf("identity.age plaintext missing age1pq1/AGE-SECRET-KEY-PQ-1: %q", string(idPlain))
	}
	parsedIDs, err := age.ParseIdentities(bytes.NewReader(idPlain))
	if err != nil || len(parsedIDs) != 1 {
		t.Fatalf("age.ParseIdentities: ids=%v err=%v", parsedIDs, err)
	}
	if _, ok := parsedIDs[0].(*age.HybridIdentity); !ok {
		t.Fatalf("parsed identity is %T, want *age.HybridIdentity", parsedIDs[0])
	}
	secReader, err := age.Decrypt(bytes.NewReader(secRaw), parsedIDs...)
	if err != nil {
		t.Fatalf("age.Decrypt(secrets.age): %v", err)
	}
	secPlain, err := io.ReadAll(secReader)
	if err != nil {
		t.Fatal(err)
	}
	var payload secretsPayload
	if err := json.Unmarshal(secPlain, &payload); err != nil {
		t.Fatalf("unmarshal decrypted secrets.age: %v", err)
	}
	if payload.Entries[acct1] != secret1 {
		t.Fatalf("decrypted entry = %q, want %q", payload.Entries[acct1], secret1)
	}

	// Verify real `age` CLI interoperability when `age` is available in PATH.
	if ageBin, lookErr := exec.LookPath("age"); lookErr == nil {
		tmpKey := filepath.Join(t.TempDir(), "id.txt")
		if err := os.WriteFile(tmpKey, idPlain, 0600); err != nil {
			t.Fatal(err)
		}
		out, runErr := exec.Command(ageBin, "-d", "-i", tmpKey, secPath).CombinedOutput()
		if runErr != nil {
			t.Fatalf("age CLI decrypt failed: %v (%s)", runErr, string(out))
		}
		if !strings.Contains(string(out), acct1) || !strings.Contains(string(out), secret1) {
			t.Fatalf("age CLI decrypted unexpected output: %q", string(out))
		}
	}

	// Within 15 minutes, subsequent List/Set/Get/Delete hit cache and do NOT re-prompt.
	curTime = curTime.Add(14 * time.Minute)
	const acct2 = "ops@[2001:db8::1]:2222"
	if err := store.Set(acct2, []byte("second-secret")); err != nil {
		t.Fatalf("Set(acct2): %v", err)
	}
	entries, err = store.List()
	if err != nil || len(entries) != 2 {
		t.Fatalf("List() = (%+v, %v)", entries, err)
	}
	if entries[0].Account != acct1 || entries[1].Account != acct2 {
		t.Fatalf("List order = %+v", entries)
	}
	gotPW, err := store.Get(acct2)
	if err != nil || string(gotPW) != "second-secret" {
		t.Fatalf("Get(acct2) = (%q, %v)", string(gotPW), err)
	}
	if prompts != 1 {
		t.Fatalf("cache miss within 15m: prompts=%d, want 1", prompts)
	}

	// After 15 minutes, cache expires and re-prompts master password.
	curTime = curTime.Add(2 * time.Minute)
	removed, err = store.Delete(acct1)
	if err != nil || !removed {
		t.Fatalf("Delete(acct1) = (%v, %v)", removed, err)
	}
	if prompts != 2 {
		t.Fatalf("expected re-prompt after 15m TTL, got prompts=%d", prompts)
	}

	// Idempotent delete of already removed account returns false, nil.
	removed, err = store.Delete(acct1)
	if err != nil || removed {
		t.Fatalf("second Delete(acct1) = (%v, %v), want (false, nil)", removed, err)
	}
}

func TestFileStoreWrongMasterPasswordAndInitValidation(t *testing.T) {
	t.Parallel()

	// 1. Mismatch/empty master password during init -> zero files created.
	home1 := t.TempDir()
	store1, err := Resolve(ResolveOptions{
		Mode:        ModeFile,
		Getenv:      func(string) string { return "" },
		UserHomeDir: func() (string, error) { return home1, nil },
		Prompter: PrompterFunc(func(confirm bool) ([]byte, error) {
			return nil, &Error{Code: "invalid_value", Detail: "master passwords do not match"}
		}),
		Cache: NoopCache{},
	})
	if err != nil {
		t.Fatal(err)
	}
	err = store1.Set("admin@host:22", []byte("pw"))
	var se *Error
	if !errors.As(err, &se) || se.Code != "invalid_value" {
		t.Fatalf("expected invalid_value, got %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(home1, ".config")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("failed init created ~/.config: %v", statErr)
	}

	// 2. Wrong master password when unlocking existing identity.age -> unlock_failed.
	home2 := t.TempDir()
	rightStore, err := Resolve(ResolveOptions{
		Mode:        ModeFile,
		Getenv:      func(string) string { return "" },
		UserHomeDir: func() (string, error) { return home2, nil },
		Prompter:    PrompterFunc(func(bool) ([]byte, error) { return []byte("right-master"), nil }),
		Cache:       NoopCache{},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := rightStore.Set("admin@host:22", []byte("pw")); err != nil {
		t.Fatal(err)
	}

	wrongStore, err := Resolve(ResolveOptions{
		Mode:        ModeFile,
		Getenv:      func(string) string { return "" },
		UserHomeDir: func() (string, error) { return home2, nil },
		Prompter:    PrompterFunc(func(bool) ([]byte, error) { return []byte("wrong-master"), nil }),
		Cache:       NoopCache{},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wrongStore.List(); !errors.As(err, &se) || se.Code != "unlock_failed" {
		t.Fatalf("wrong master on List: got %v, want unlock_failed", err)
	}
	if _, err := wrongStore.Delete("admin@host:22"); !errors.As(err, &se) || se.Code != "unlock_failed" {
		t.Fatalf("wrong master on Delete: got %v, want unlock_failed", err)
	}
}

func TestFileStoreHonorsXDGConfigHomeAndPreservesSymlink(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	xdg := filepath.Join(t.TempDir(), "custom-xdg")
	prompter := PrompterFunc(func(bool) ([]byte, error) { return []byte("master-pw"), nil })
	store, err := Resolve(ResolveOptions{
		Mode: ModeFile,
		Getenv: func(k string) string {
			if k == "XDG_CONFIG_HOME" {
				return xdg
			}
			return ""
		},
		UserHomeDir: func() (string, error) { return home, nil },
		Prompter:    prompter,
		Cache:       NoopCache{},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Set("u@h:22", []byte("pw1")); err != nil {
		t.Fatal(err)
	}
	wantSec := filepath.Join(xdg, "sshc", "secrets.age")
	if store.Location() != wantSec {
		t.Fatalf("Location() = %q, want %q", store.Location(), wantSec)
	}
	if _, err := os.Stat(wantSec); err != nil {
		t.Fatalf("missing XDG secrets.age: %v", err)
	}
	if _, err := os.Stat(filepath.Join(home, ".config")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpectedly wrote to ~/.config when XDG_CONFIG_HOME was set")
	}

	// Replace secrets.age with a symlink to a real file and verify updating preserves the symlink.
	if runtime.GOOS != "windows" {
		realTarget := filepath.Join(t.TempDir(), "real-secrets.age")
		raw, err := os.ReadFile(wantSec)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(realTarget, raw, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(wantSec); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(realTarget, wantSec); err != nil {
			t.Fatal(err)
		}
		if err := store.Set("u@h:22", []byte("pw2")); err != nil {
			t.Fatalf("Set through symlink: %v", err)
		}
		fi, err := os.Lstat(wantSec)
		if err != nil || fi.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("secrets.age symlink was replaced with regular file: fi=%v err=%v", fi, err)
		}
		got, err := store.Get("u@h:22")
		if err != nil || string(got) != "pw2" {
			t.Fatalf("Get through symlink = (%q, %v), want pw2", string(got), err)
		}
	}
}
