package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/bestony/sshc/internal/schema"
	"github.com/bestony/sshc/internal/secrets"
	sc "github.com/bestony/sshc/internal/sshconfig"
	"github.com/bestony/sshc/internal/terminal"
	"github.com/bestony/sshc/internal/ui"
	"github.com/zalando/go-keyring"
)

type fakeTTYFile uintptr

func (f fakeTTYFile) Fd() uintptr            { return uintptr(f) }
func (fakeTTYFile) Read([]byte) (int, error) { return 0, io.EOF }

type memKeyringDriver struct {
	mu       sync.Mutex
	availErr error
	items    map[string]map[string]string
	getCalls int
}

func newMemKeyringDriver() *memKeyringDriver {
	return &memKeyringDriver{items: map[string]map[string]string{}}
}

func (m *memKeyringDriver) CheckAvailable() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.availErr
}

func (m *memKeyringDriver) Set(service, account, secret string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.availErr != nil {
		return m.availErr
	}
	if m.items[service] == nil {
		m.items[service] = map[string]string{}
	}
	m.items[service][account] = secret
	return nil
}

func (m *memKeyringDriver) Get(service, account string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.getCalls++
	if m.availErr != nil {
		return "", m.availErr
	}
	v, ok := m.items[service][account]
	if !ok {
		return "", keyring.ErrNotFound
	}
	return v, nil
}

func (m *memKeyringDriver) Delete(service, account string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.availErr != nil {
		return m.availErr
	}
	if _, ok := m.items[service][account]; !ok {
		return keyring.ErrNotFound
	}
	delete(m.items[service], account)
	return nil
}

func (m *memKeyringDriver) ListUsers(service string) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.availErr != nil {
		return nil, m.availErr
	}
	var out []string
	for k := range m.items[service] {
		out = append(out, k)
	}
	sort.Strings(out)
	return out, nil
}

type fakePassCache struct {
	mu    sync.Mutex
	now   func() time.Time
	items map[string]struct {
		val    []byte
		expire time.Time
	}
}

func newFakePassCache(now func() time.Time) *fakePassCache {
	return &fakePassCache{
		now: now,
		items: map[string]struct {
			val    []byte
			expire time.Time
		}{},
	}
}

func (c *fakePassCache) Get(key string) ([]byte, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	ent, ok := c.items[key]
	if !ok || !c.now().Before(ent.expire) {
		delete(c.items, key)
		return nil, false
	}
	return append([]byte(nil), ent.val...), true
}

func (c *fakePassCache) Set(key string, val []byte, ttl time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.items[key] = struct {
		val    []byte
		expire time.Time
	}{val: append([]byte(nil), val...), expire: c.now().Add(ttl)}
}

func (c *fakePassCache) Delete(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.items, key)
}

func newQueuedPasswordProber(isTerm, isMintty bool, responses ...any) (terminal.Prober, *int) {
	calls := 0
	return terminal.NewProber(
		func(int) bool { return isTerm },
		func(uintptr) bool { return isMintty },
		func(int) (int, int, error) { return 80, 24, nil },
		func(int) ([]byte, error) {
			idx := calls
			calls++
			if idx >= len(responses) {
				return nil, io.EOF
			}
			switch v := responses[idx].(type) {
			case string:
				return []byte(v), nil
			case error:
				return nil, v
			default:
				return nil, io.EOF
			}
		},
	), &calls
}

func runPassIsolated(args []string, home string, env map[string]string, tweak func(*runConfig)) (string, string, int) {
	var out, diag bytes.Buffer
	merged := map[string]string{
		"PATH": home, // no system ssh required
	}
	for k, v := range env {
		merged[k] = v
	}
	rc := runConfig{
		getenv: func(k string) string { return merged[k] },
		userHomeDir: func() (string, error) {
			return home, nil
		},
		passHooks: passHooks{
			evalCtx: &sc.EvalContext{LocalUser: "localdev", HomeDir: home},
		},
	}
	if tweak != nil {
		tweak(&rc)
	}
	code := runWithConfig(args, &out, &diag, rc)
	return out.String(), diag.String(), code
}

func assertNoPasswordFieldsInJSON(t *testing.T, raw string, forbiddenSecrets ...string) {
	t.Helper()
	for _, secret := range forbiddenSecrets {
		if secret != "" && strings.Contains(raw, secret) {
			t.Fatalf("JSON output leaked secret %q: %s", secret, raw)
		}
	}
	var root any
	if err := json.Unmarshal([]byte(raw), &root); err != nil {
		t.Fatalf("invalid JSON %q: %v", raw, err)
	}
	var walk func(path string, v any)
	walk = func(path string, v any) {
		switch node := v.(type) {
		case map[string]any:
			for k, child := range node {
				lk := strings.ToLower(k)
				if strings.Contains(lk, "password") || strings.Contains(lk, "secret") || lk == "passwd" || lk == "value" {
					t.Fatalf("forbidden credential field %q found at %s in JSON: %s", k, path, raw)
				}
				walk(path+"."+k, child)
			}
		case []any:
			for i, elem := range node {
				walk(path, elem)
				_ = i
			}
		}
	}
	walk("$", root)
}

func TestPassSetListRemoveEndToEndKeyringAndLosslessRoundTrip(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	stateDir := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatal(err)
	}

	initial := "\xef\xbb\xbf# header comment\r\n" +
		"# nas comment\r\n" +
		"Host nas\r\n" +
		"    HostName 192.168.1.20\r\n" +
		"    User bai\r\n" +
		"\r\n" +
		"# sshc: tags=prod group=ops\r\n" +
		"Host db-1\r\n" +
		"    HostName 10.0.0.5\r\n" +
		"    User admin\r\n" +
		"    Port 2222\r\n"

	cfgPath := filepath.Join(sshDir, "config")
	if err := os.WriteFile(cfgPath, []byte(initial), 0600); err != nil {
		t.Fatal(err)
	}

	kr := newMemKeyringDriver()
	env := map[string]string{
		"SSHC_LANG":         "en",
		"SSHC_SECRET_STORE": "keyring",
		"XDG_STATE_HOME":    stateDir,
	}

	// Acceptance #1: pass set adds ONLY auth=password in ssh_config and saves user@host:port in store.
	const nasSecret = "my-nas-password-999!"
	prober, calls := newQueuedPasswordProber(true, false, nasSecret)
	out, diag, code := runPassIsolated([]string{"pass", "set", "nas", "--no-verify", "--json", "--color=always"}, home, env, func(rc *runConfig) {
		rc.stdin = fakeTTYFile(5)
		rc.streamOpts = ui.StreamOptions{Prober: prober, GOOS: "darwin"}
		rc.passHooks.keyring = kr
	})
	if code != 0 || *calls != 1 {
		t.Fatalf("pass set nas: code=%d calls=%d out=%q diag=%q", code, *calls, out, diag)
	}
	if strings.Contains(out, "\x1b") || strings.Contains(out, nasSecret) || strings.Contains(diag, nasSecret) {
		t.Fatalf("pass set leaked ANSI or secret: out=%q diag=%q", out, diag)
	}
	assertNoPasswordFieldsInJSON(t, out, nasSecret)

	var setEnv schema.Envelope[schema.PassSetData]
	if err := json.Unmarshal([]byte(out), &setEnv); err != nil || !setEnv.OK || setEnv.Command != "pass set" || setEnv.Data == nil {
		t.Fatalf("pass set envelope = %+v err=%v", setEnv, err)
	}
	if setEnv.Data.Alias != "nas" || setEnv.Data.Account != "bai@192.168.1.20:22" || setEnv.Data.Store != "keyring" || setEnv.Data.Location != "macOS Keychain" || !setEnv.Data.Changed || setEnv.Data.DryRun || setEnv.Data.Backup == nil {
		t.Fatalf("unexpected pass set data = %+v", setEnv.Data)
	}
	canonStateDir, err := filepath.EvalSymlinks(stateDir)
	if err != nil {
		canonStateDir = filepath.Clean(stateDir)
	}
	canonBackup, err := filepath.EvalSymlinks(*setEnv.Data.Backup)
	if err != nil {
		canonBackup = filepath.Clean(*setEnv.Data.Backup)
	}
	if rel, relErr := filepath.Rel(canonStateDir, canonBackup); relErr != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		t.Fatalf("backup %q (canon %q) not under XDG_STATE_HOME %q (canon %q)", *setEnv.Data.Backup, canonBackup, stateDir, canonStateDir)
	}

	// Verify ssh_config ONLY gained `# sshc: auth=password\r\n` and NEVER contains the password!
	wantAfterSet := "\xef\xbb\xbf# header comment\r\n" +
		"# nas comment\r\n" +
		"# sshc: auth=password\r\n" +
		"Host nas\r\n" +
		"    HostName 192.168.1.20\r\n" +
		"    User bai\r\n" +
		"\r\n" +
		"# sshc: tags=prod group=ops\r\n" +
		"Host db-1\r\n" +
		"    HostName 10.0.0.5\r\n" +
		"    User admin\r\n" +
		"    Port 2222\r\n"
	gotCfg, _ := os.ReadFile(cfgPath)
	if string(gotCfg) != wantAfterSet {
		t.Fatalf("ssh_config after pass set:\ngot:  %q\nwant: %q", string(gotCfg), wantAfterSet)
	}
	if gotStored := kr.items[secrets.ServiceName]["bai@192.168.1.20:22"]; gotStored != nasSecret {
		t.Fatalf("keyring stored = %q, want %q", gotStored, nasSecret)
	}

	// Also add an orphaned entry in keyring to verify `pass ls` shows both matched and orphaned entries.
	_ = kr.Set(secrets.ServiceName, "orphan@old.example:22", "orphan-pw-xyz")

	// Acceptance #2: pass ls --json has ZERO password fields and never reads secret payloads!
	lsOut, lsDiag, lsCode := runPassIsolated([]string{"pass", "ls", "--json", "--color=always"}, home, env, func(rc *runConfig) {
		rc.streamOpts = ui.StreamOptions{GOOS: "darwin"}
		rc.passHooks.keyring = kr
	})
	if lsCode != 0 || lsDiag != "" || strings.Contains(lsOut, "\x1b") {
		t.Fatalf("pass ls --json: code=%d out=%q diag=%q", lsCode, lsOut, lsDiag)
	}
	if kr.getCalls != 0 {
		t.Fatalf("pass ls unexpectedly read secrets via Get (%d calls)", kr.getCalls)
	}
	assertNoPasswordFieldsInJSON(t, lsOut, nasSecret, "orphan-pw-xyz")

	var lsEnv schema.Envelope[schema.PassListData]
	if err := json.Unmarshal([]byte(lsOut), &lsEnv); err != nil || !lsEnv.OK || lsEnv.Command != "pass ls" || lsEnv.Data == nil {
		t.Fatalf("pass ls envelope = %+v err=%v", lsEnv, err)
	}
	wantEntries := []schema.PassEntry{
		{Aliases: []string{"nas"}, Account: "bai@192.168.1.20:22", Store: "keyring", Location: "macOS Keychain"},
		{Aliases: []string{}, Account: "orphan@old.example:22", Store: "keyring", Location: "macOS Keychain"},
	}
	if !reflect.DeepEqual(lsEnv.Data.Entries, wantEntries) {
		t.Fatalf("pass ls entries = %+v, want %+v", lsEnv.Data.Entries, wantEntries)
	}

	// Text table shows alias, account, store, and `-` for orphan; never leaks passwords.
	txtOut, txtDiag, txtCode := runPassIsolated([]string{"pass", "ls"}, home, env, func(rc *runConfig) {
		rc.streamOpts = ui.StreamOptions{GOOS: "darwin"}
		rc.passHooks.keyring = kr
	})
	if txtCode != 0 || txtDiag != "" || !strings.Contains(txtOut, "nas") || !strings.Contains(txtOut, "bai@192.168.1.20:22") || !strings.Contains(txtOut, "macOS Keychain") || strings.Contains(txtOut, nasSecret) {
		t.Fatalf("pass ls text: code=%d out=%q diag=%q", txtCode, txtOut, txtDiag)
	}

	// pass rm deletes secret AND restores ssh_config byte-for-byte!
	rmOut, rmDiag, rmCode := runPassIsolated([]string{"pass", "rm", "nas", "--no-verify", "--json"}, home, env, func(rc *runConfig) {
		rc.streamOpts = ui.StreamOptions{GOOS: "darwin"}
		rc.passHooks.keyring = kr
	})
	if rmCode != 0 || rmDiag != "" {
		t.Fatalf("pass rm nas: code=%d out=%q diag=%q", rmCode, rmOut, rmDiag)
	}
	var rmEnv schema.Envelope[schema.PassRemoveData]
	if err := json.Unmarshal([]byte(rmOut), &rmEnv); err != nil || !rmEnv.OK || rmEnv.Data == nil || !rmEnv.Data.Changed || !rmEnv.Data.RemovedSecret || !rmEnv.Data.RemovedAuth || rmEnv.Data.Backup == nil {
		t.Fatalf("pass rm envelope = %+v err=%v", rmEnv, err)
	}
	if cur, _ := os.ReadFile(cfgPath); string(cur) != initial {
		t.Fatalf("pass rm did not restore initial bytes:\ngot:  %q\nwant: %q", string(cur), initial)
	}

	// Idempotent pass rm on never-saved / already-removed host -> changed: false, exit 0!
	rmOut2, rmDiag2, rmCode2 := runPassIsolated([]string{"pass", "rm", "nas", "--json"}, home, env, func(rc *runConfig) {
		rc.streamOpts = ui.StreamOptions{GOOS: "darwin"}
		rc.passHooks.keyring = kr
	})
	if rmCode2 != 0 || rmDiag2 != "" {
		t.Fatalf("idempotent pass rm: code=%d out=%q diag=%q", rmCode2, rmOut2, rmDiag2)
	}
	var rmEnv2 schema.Envelope[schema.PassRemoveData]
	if err := json.Unmarshal([]byte(rmOut2), &rmEnv2); err != nil || !rmEnv2.OK || rmEnv2.Data == nil || rmEnv2.Data.Changed || rmEnv2.Data.RemovedSecret || rmEnv2.Data.RemovedAuth || rmEnv2.Data.Backup != nil {
		t.Fatalf("idempotent pass rm envelope = %+v", rmEnv2)
	}
}

func TestPassFileBackendAgePQPermissionsUnlockAndCaching(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	stateDir := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(sshDir, "config")
	if err := os.WriteFile(cfgPath, []byte("Host srv\n  HostName 10.1.2.3\n  User root\n"), 0600); err != nil {
		t.Fatal(err)
	}

	curTime := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	now := func() time.Time { return curTime }
	cache := newFakePassCache(now)

	// Headless Linux with secret_store=auto falls back to file store when Secret Service is unavailable.
	brokenKR := &memKeyringDriver{availErr: errors.New("no D-Bus session bus")}
	env := map[string]string{
		"SSHC_LANG":         "en",
		"SSHC_SECRET_STORE": "auto",
		"XDG_STATE_HOME":    stateDir,
	}

	// Empty pass rm in file mode when secrets.age doesn't exist -> changed: false, exit 0, ZERO prompts, ZERO dirs!
	noPromptProber, noCalls := newQueuedPasswordProber(true, false)
	rmEmptyOut, rmEmptyDiag, rmEmptyCode := runPassIsolated([]string{"pass", "rm", "srv", "--json"}, home, env, func(rc *runConfig) {
		rc.stdin = fakeTTYFile(5)
		rc.streamOpts = ui.StreamOptions{Prober: noPromptProber, GOOS: "linux"}
		rc.passHooks.keyring = brokenKR
		rc.passHooks.cache = cache
		rc.passHooks.now = now
	})
	if rmEmptyCode != 0 || rmEmptyDiag != "" || *noCalls != 0 {
		t.Fatalf("empty file rm: code=%d calls=%d out=%q diag=%q", rmEmptyCode, *noCalls, rmEmptyOut, rmEmptyDiag)
	}
	if _, err := os.Stat(filepath.Join(home, ".config")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("empty file rm created ~/.config")
	}

	// Mismatched master password confirmation on init -> invalid_value (exit 2), zero files created.
	mismatchProber, _ := newQueuedPasswordProber(true, false, "host-pw", "master-1", "master-2")
	mmOut, _, mmCode := runPassIsolated([]string{"pass", "set", "srv", "--json"}, home, env, func(rc *runConfig) {
		rc.stdin = fakeTTYFile(5)
		rc.streamOpts = ui.StreamOptions{Prober: mismatchProber, GOOS: "linux"}
		rc.passHooks.keyring = brokenKR
		rc.passHooks.cache = cache
		rc.passHooks.now = now
	})
	if mmCode != 2 || !strings.Contains(mmOut, `"invalid_value"`) {
		t.Fatalf("master mismatch: code=%d out=%q", mmCode, mmOut)
	}
	if _, err := os.Stat(filepath.Join(home, ".config")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed init created ~/.config")
	}

	// Successful init: host password + master password + confirm master password.
	const hostPW = "srv-pw-secret"
	const masterPW = "vault-master-pw"
	initProber, initCalls := newQueuedPasswordProber(true, false, hostPW, masterPW, masterPW)
	setOut, _, setCode := runPassIsolated([]string{"pass", "set", "srv", "--json"}, home, env, func(rc *runConfig) {
		rc.stdin = fakeTTYFile(5)
		rc.streamOpts = ui.StreamOptions{Prober: initProber, GOOS: "linux"}
		rc.passHooks.keyring = brokenKR
		rc.passHooks.cache = cache
		rc.passHooks.now = now
	})
	if setCode != 0 || *initCalls != 3 {
		t.Fatalf("file pass set: code=%d calls=%d out=%q", setCode, *initCalls, setOut)
	}
	assertNoPasswordFieldsInJSON(t, setOut, hostPW, masterPW)

	// Acceptance #3: identity.age and secrets.age have 0600 permissions and decrypt with standard age!
	idPath := filepath.Join(home, ".config", "sshc", "identity.age")
	secPath := filepath.Join(home, ".config", "sshc", "secrets.age")
	if runtime.GOOS != "windows" {
		for _, p := range []string{idPath, secPath} {
			fi, err := os.Stat(p)
			if err != nil || fi.Mode().Perm() != 0600 {
				t.Fatalf("%s perm = %o err=%v, want 0600", p, fi.Mode().Perm(), err)
			}
		}
	}
	idRaw, _ := os.ReadFile(idPath)
	secRaw, _ := os.ReadFile(secPath)
	scryptID, _ := age.NewScryptIdentity(masterPW)
	idR, err := age.Decrypt(bytes.NewReader(idRaw), scryptID)
	if err != nil {
		t.Fatalf("age decrypt identity.age: %v", err)
	}
	idPlain, _ := io.ReadAll(idR)
	if !strings.Contains(string(idPlain), "age1pq1") || !strings.Contains(string(idPlain), "AGE-SECRET-KEY-PQ-1") {
		t.Fatalf("identity.age does not contain age1pq1 PQ identity: %q", string(idPlain))
	}
	parsedIDs, err := age.ParseIdentities(bytes.NewReader(idPlain))
	if err != nil {
		t.Fatalf("age.ParseIdentities: %v", err)
	}
	secR, err := age.Decrypt(bytes.NewReader(secRaw), parsedIDs...)
	if err != nil {
		t.Fatalf("age decrypt secrets.age: %v", err)
	}
	secPlain, _ := io.ReadAll(secR)
	if !strings.Contains(string(secPlain), "root@10.1.2.3:22") || !strings.Contains(string(secPlain), hostPW) {
		t.Fatalf("decrypted secrets.age missing entry: %q", string(secPlain))
	}

	// Within 15 min: pass ls hits cache and needs ZERO master password prompts!
	curTime = curTime.Add(10 * time.Minute)
	cachedProber, cachedCalls := newQueuedPasswordProber(true, false)
	lsOut, lsDiag, lsCode := runPassIsolated([]string{"pass", "ls", "--json"}, home, env, func(rc *runConfig) {
		rc.stdin = fakeTTYFile(5)
		rc.streamOpts = ui.StreamOptions{Prober: cachedProber, GOOS: "linux"}
		rc.passHooks.keyring = brokenKR
		rc.passHooks.cache = cache
		rc.passHooks.now = now
	})
	if lsCode != 0 || lsDiag != "" || *cachedCalls != 0 {
		t.Fatalf("cached pass ls: code=%d calls=%d out=%q diag=%q", lsCode, *cachedCalls, lsOut, lsDiag)
	}
	assertNoPasswordFieldsInJSON(t, lsOut, hostPW, masterPW)

	// After 15 min: cache expires; wrong master password returns unlock_failed (exit 1)!
	curTime = curTime.Add(6 * time.Minute)
	wrongProber, _ := newQueuedPasswordProber(true, false, "wrong-master-pw")
	badOut, _, badCode := runPassIsolated([]string{"pass", "ls", "--json"}, home, env, func(rc *runConfig) {
		rc.stdin = fakeTTYFile(5)
		rc.streamOpts = ui.StreamOptions{Prober: wrongProber, GOOS: "linux"}
		rc.passHooks.keyring = brokenKR
		rc.passHooks.cache = cache
		rc.passHooks.now = now
	})
	if badCode != 1 || !strings.Contains(badOut, `"unlock_failed"`) {
		t.Fatalf("wrong master password: code=%d out=%q, want exit 1 unlock_failed", badCode, badOut)
	}
}

func TestPassErrorsTTYRequiredMinttyDryRunMultiAliasAndConcurrentRollback(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	stateDir := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(sshDir, "config")
	origCfg := "Host nas\n  HostName 192.168.1.20\n  User bai\n\nHost web-1 web-2\n  HostName 10.0.0.1\n  User ops\n\nHost wild *.corp\n  User corp\n"
	if err := os.WriteFile(cfgPath, []byte(origCfg), 0600); err != nil {
		t.Fatal(err)
	}

	kr := newMemKeyringDriver()
	env := map[string]string{
		"SSHC_SECRET_STORE": "keyring",
		"XDG_STATE_HOME":    stateDir,
	}

	// 1. Non-TTY and Windows Git Bash (mintty) -> invalid_usage (exit 2) with Windows Terminal / winpty hint,
	// and ZERO stray prompt on stderr in JSON mode.
	for _, lang := range []string{"en", "zh-CN"} {
		for _, tc := range []struct {
			name   string
			mintty bool
			want   string
		}{
			{"pipe", false, "interactive terminal"},
			{"mintty", true, "winpty"},
		} {
			if lang == "zh-CN" && !tc.mintty {
				tc.want = "非交互终端"
			}
			prober, calls := newQueuedPasswordProber(false, tc.mintty)
			e := map[string]string{"SSHC_LANG": lang, "SSHC_SECRET_STORE": "keyring", "XDG_STATE_HOME": stateDir}
			jOut, jDiag, jCode := runPassIsolated([]string{"pass", "set", "nas", "--json"}, home, e, func(rc *runConfig) {
				rc.stdin = fakeTTYFile(5)
				rc.streamOpts = ui.StreamOptions{Prober: prober, GOOS: "windows"}
				rc.passHooks.keyring = kr
			})
			if jCode != 2 || jDiag != "" || *calls != 0 || !strings.Contains(jOut, `"invalid_usage"`) || !strings.Contains(jOut, tc.want) {
				t.Fatalf("json %s/%s: code=%d calls=%d diag=%q out=%q (want %q)", lang, tc.name, jCode, *calls, jDiag, jOut, tc.want)
			}
			if tc.mintty && !strings.Contains(jOut, "Windows Terminal") {
				t.Fatalf("mintty message missing Windows Terminal: %q", jOut)
			}

			tOut, tDiag, tCode := runPassIsolated([]string{"pass", "set", "nas"}, home, e, func(rc *runConfig) {
				rc.stdin = fakeTTYFile(5)
				rc.streamOpts = ui.StreamOptions{Prober: prober, GOOS: "windows"}
				rc.passHooks.keyring = kr
			})
			if tCode != 2 || tOut != "" || !strings.Contains(tDiag, tc.want) {
				t.Fatalf("text %s/%s: code=%d out=%q diag=%q", lang, tc.name, tCode, tOut, tDiag)
			}
		}
	}

	// 2. host_not_found (1), multi_alias_block (1), wildcard --split (2), --config on write (2), secret_store_unavailable (1).
	ttyProber, _ := newQueuedPasswordProber(true, false, "pw", "", io.EOF)
	checkErr := func(args []string, wantCode int, wantErr string, tweak func(*runConfig)) {
		t.Helper()
		out, diag, code := runPassIsolated(append(append([]string(nil), args...), "--json"), home, env, func(rc *runConfig) {
			rc.stdin = fakeTTYFile(5)
			rc.streamOpts = ui.StreamOptions{Prober: ttyProber, GOOS: "darwin"}
			rc.passHooks.keyring = kr
			if tweak != nil {
				tweak(rc)
			}
		})
		if code != wantCode || !strings.Contains(out, `"`+wantErr+`"`) {
			t.Fatalf("%v: code=%d diag=%q out=%q (want code=%d err=%q)", args, code, diag, out, wantCode, wantErr)
		}
	}
	checkErr([]string{"pass", "set", "missing"}, 1, "host_not_found", nil)
	checkErr([]string{"pass", "rm", "missing"}, 1, "host_not_found", nil)
	checkErr([]string{"pass", "set", "web-1"}, 1, "multi_alias_block", nil)
	checkErr([]string{"pass", "set", "wild", "--split"}, 2, "invalid_usage", nil)
	checkErr([]string{"--config", cfgPath, "pass", "set", "nas"}, 2, "invalid_usage", nil)
	checkErr([]string{"--config", cfgPath, "pass", "rm", "nas"}, 2, "invalid_usage", nil)
	checkErr([]string{"pass", "ls", "extra"}, 2, "invalid_usage", nil)
	checkErr([]string{"pass", "unknown"}, 2, "invalid_usage", nil)
	checkErr([]string{"pass", "ls"}, 1, "secret_store_unavailable", func(rc *runConfig) {
		rc.passHooks.keyring = &memKeyringDriver{availErr: errors.New("locked")}
	})

	// Empty password -> invalid_value (2); EOF -> cancelled (1).
	emptyProber, _ := newQueuedPasswordProber(true, false, "")
	checkErr([]string{"pass", "set", "nas"}, 2, "invalid_value", func(rc *runConfig) {
		rc.streamOpts.Prober = emptyProber
	})
	eofProber, _ := newQueuedPasswordProber(true, false, io.EOF)
	checkErr([]string{"pass", "set", "nas"}, 1, "cancelled", func(rc *runConfig) {
		rc.streamOpts.Prober = eofProber
	})

	// 3. --dry-run does not prompt, does not write store, does not write config or backup!
	dryProber, dryCalls := newQueuedPasswordProber(false, false) // even works without TTY!
	dryOut, dryDiag, dryCode := runPassIsolated([]string{"pass", "set", "nas", "--dry-run", "--json"}, home, env, func(rc *runConfig) {
		rc.streamOpts = ui.StreamOptions{Prober: dryProber, GOOS: "darwin"}
		rc.passHooks.keyring = kr
	})
	if dryCode != 0 || dryDiag != "" || *dryCalls != 0 {
		t.Fatalf("dry-run: code=%d calls=%d diag=%q out=%q", dryCode, *dryCalls, dryDiag, dryOut)
	}
	var dryEnv schema.Envelope[schema.PassSetData]
	if err := json.Unmarshal([]byte(dryOut), &dryEnv); err != nil || !dryEnv.OK || dryEnv.Data == nil || dryEnv.Data.Changed || !dryEnv.Data.DryRun || dryEnv.Data.Backup != nil || dryEnv.Data.Diff == nil || !strings.Contains(*dryEnv.Data.Diff, "auth=password") {
		t.Fatalf("unexpected dry-run envelope = %+v", dryEnv)
	}
	if cur, _ := os.ReadFile(cfgPath); string(cur) != origCfg {
		t.Fatalf("dry-run altered ssh_config")
	}
	if len(kr.items[secrets.ServiceName]) != 0 {
		t.Fatalf("dry-run wrote to keyring: %+v", kr.items)
	}

	// 4. Bare `sshc pass` & `--help` (EN/ZH) include SSH key recommendation.
	for _, tc := range []struct {
		lang string
		want string
	}{
		{"en", "Prefer SSH key"},
		{"zh-CN", "优先使用 SSH 密钥"},
	} {
		hOut, hDiag, hCode := runPassIsolated([]string{"pass"}, home, map[string]string{"SSHC_LANG": tc.lang}, nil)
		if hCode != 0 || hDiag != "" || !strings.Contains(hOut, tc.want) {
			t.Fatalf("bare pass (%s): code=%d diag=%q out=%q", tc.lang, hCode, hDiag, hOut)
		}
	}

	// 5. Concurrent modification during pass set rolls back newly written secret and preserves external edit.
	concProber, _ := newQueuedPasswordProber(true, false, "temp-pw")
	concOut, _, concCode := runPassIsolated([]string{"pass", "set", "nas", "--json"}, home, env, func(rc *runConfig) {
		rc.stdin = fakeTTYFile(5)
		rc.streamOpts = ui.StreamOptions{Prober: concProber, GOOS: "darwin"}
		rc.passHooks.keyring = kr
		rc.passHooks.onBeforeCommit = func() {
			_ = os.WriteFile(cfgPath, []byte(origCfg+"# external change\n"), 0600)
		}
	})
	if concCode != 1 || !strings.Contains(concOut, `"concurrent_modification"`) {
		t.Fatalf("concurrent pass set: code=%d out=%q", concCode, concOut)
	}
	if _, exists := kr.items[secrets.ServiceName]["bai@192.168.1.20:22"]; exists {
		t.Fatalf("newly saved secret was not rolled back after concurrent_modification")
	}
	if cur, _ := os.ReadFile(cfgPath); !strings.Contains(string(cur), "# external change") {
		t.Fatalf("external concurrent edit was lost: %q", string(cur))
	}
}
