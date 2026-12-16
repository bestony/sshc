package version

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bestony/sshc/internal/safewrite"
)

func TestResolveUpdateCachePathAndBoundaries(t *testing.T) {
	home := t.TempDir()
	homeFn := func() (string, error) { return home, nil }

	// Default uses ~/.local/state/sshc/update-check.json uniformly and ignores APPDATA/LOCALAPPDATA.
	got, err := ResolveUpdateCachePath(func(k string) string {
		switch k {
		case "APPDATA":
			return filepath.Join(home, "AppData", "Roaming")
		case "LOCALAPPDATA":
			return filepath.Join(home, "AppData", "Local")
		default:
			return ""
		}
	}, homeFn)
	if err != nil {
		t.Fatalf("ResolveUpdateCachePath default: %v", err)
	}
	wantDefault, _ := safewrite.Canonical(filepath.Join(home, ".local", "state", "sshc", UpdateCacheFilename))
	if !safewrite.SamePath(got, wantDefault) {
		t.Fatalf("default cache path = %q, want %q", got, wantDefault)
	}

	// Absolute XDG_STATE_HOME overrides default; relative XDG_STATE_HOME falls back to default.
	customState := filepath.Join(home, "custom-state")
	gotCustom, err := ResolveUpdateCachePath(func(k string) string {
		if k == "XDG_STATE_HOME" {
			return customState
		}
		return ""
	}, homeFn)
	if err != nil {
		t.Fatalf("ResolveUpdateCachePath custom XDG: %v", err)
	}
	wantCustom, _ := safewrite.Canonical(filepath.Join(customState, "sshc", UpdateCacheFilename))
	if !safewrite.SamePath(gotCustom, wantCustom) {
		t.Fatalf("custom cache path = %q, want %q", gotCustom, wantCustom)
	}

	gotRel, err := ResolveUpdateCachePath(func(k string) string {
		if k == "XDG_STATE_HOME" {
			return "relative/state"
		}
		return ""
	}, homeFn)
	if err != nil || !safewrite.SamePath(gotRel, wantDefault) {
		t.Fatalf("relative XDG_STATE_HOME = (%q, %v), want %q", gotRel, err, wantDefault)
	}

	// XDG_STATE_HOME overlapping ~/.ssh must be rejected.
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveUpdateCachePath(func(k string) string {
		if k == "XDG_STATE_HOME" {
			return sshDir
		}
		return ""
	}, homeFn); err == nil {
		t.Fatalf("expected error when XDG_STATE_HOME points to ~/.ssh")
	}
}

func TestReadUpdateCacheBOMCRLFAndCorruption(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := safewrite.EnsurePrivateDir(dir); err != nil {
		t.Fatal(err)
	}

	// Valid JSON with UTF-8 BOM and CRLF line endings.
	bomPath := filepath.Join(dir, "bom.json")
	raw := "\xef\xbb\xbf{\r\n  \"checked_at\": \"2026-12-16T10:00:00Z\",\r\n  \"latest\": \"v1.2.3\",\r\n  \"release_url\": \"https://github.com/bestony/sshc/releases/tag/v1.2.3\"\r\n}\r\n"
	if err := os.WriteFile(bomPath, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	cache, err := ReadUpdateCache(bomPath)
	if err != nil {
		t.Fatalf("ReadUpdateCache BOM/CRLF: %v", err)
	}
	if cache.Latest != "1.2.3" || cache.ReleaseURL != "https://github.com/bestony/sshc/releases/tag/v1.2.3" {
		t.Fatalf("parsed cache = %+v", cache)
	}

	// Untrusted/forged release_url (non-official host or non-https) is sanitized to empty so UI falls back to official Releases URL.
	for _, forged := range []string{
		"javascript:alert(1)",
		"https://evil.example/sshc/releases/tag/v1.2.3",
		"http://github.com/bestony/sshc/releases/tag/v1.2.3",
		"https://github.com/other/repo/releases/tag/v1.2.3",
	} {
		badURLPath := filepath.Join(dir, "badurl.json")
		if err := os.WriteFile(badURLPath, []byte(`{"checked_at":"2026-12-16T10:00:00Z","latest":"1.2.3","release_url":"`+forged+`"}`), 0600); err != nil {
			t.Fatal(err)
		}
		cache, err = ReadUpdateCache(badURLPath)
		if err != nil || cache.Latest != "1.2.3" || cache.ReleaseURL != "" {
			t.Fatalf("forged url %q cache = (%+v, %v), want empty ReleaseURL", forged, cache, err)
		}
	}

	// Group/world-writable cache file or parent directory is rejected on Unix.
	if runtime.GOOS != "windows" {
		openPath := filepath.Join(dir, "open.json")
		if err := os.WriteFile(openPath, []byte(`{"checked_at":"2026-12-16T10:00:00Z","latest":"1.2.3"}`), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(openPath, 0666); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadUpdateCache(openPath); err == nil {
			t.Fatalf("expected ReadUpdateCache to reject 0666 cache file")
		}
		openDir := filepath.Join(t.TempDir(), "shared")
		if err := os.MkdirAll(openDir, 0777); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(openDir, 0777); err != nil {
			t.Fatal(err)
		}
		inOpenDir := filepath.Join(openDir, "update-check.json")
		if err := os.WriteFile(inOpenDir, []byte(`{"checked_at":"2026-12-16T10:00:00Z","latest":"1.2.3"}`), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadUpdateCache(inOpenDir); err == nil {
			t.Fatalf("expected ReadUpdateCache to reject cache inside 0777 directory")
		}
	}

	// Corrupt, missing checked_at, prerelease latest, or directory must fail safely.
	badInputs := map[string]string{
		"corrupt.json":     `{not json`,
		"missing_ts.json":  `{"latest":"1.2.0"}`,
		"prerelease.json":  `{"checked_at":"2026-12-16T10:00:00Z","latest":"1.2.0-rc.1"}`,
		"array.json":       `[]`,
	}
	for name, content := range badInputs {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadUpdateCache(p); err == nil {
			t.Fatalf("expected error reading %s", name)
		}
	}
	if _, err := ReadUpdateCache(dir); err == nil {
		t.Fatalf("expected error reading directory as cache")
	}
	if _, err := ReadUpdateCache(filepath.Join(dir, "missing.json")); err == nil {
		t.Fatalf("expected error reading missing cache")
	}
}

func TestEvaluateCacheFreshnessAndSemVer(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	v100, _ := Parse("1.0.0")
	v120, _ := Parse("1.2.0")
	v130, _ := Parse("1.3.0")
	vDev, _ := Parse("0.0.0-dev+abc")

	// Missing cache requires refresh and reports no update.
	ev := EvaluateCache(v100, nil, now)
	if !ev.NeedsRefresh || ev.UpdateAvailable {
		t.Fatalf("nil cache eval = %+v", ev)
	}

	// Fresh cache (<24h) with newer release reports update without refresh.
	fresh := &UpdateCache{
		CheckedAt:  now.Add(-23*time.Hour - 59*time.Minute),
		Latest:     "1.2.0",
		ReleaseURL: "https://github.com/bestony/sshc/releases/tag/v1.2.0",
	}
	ev = EvaluateCache(v100, fresh, now)
	if ev.NeedsRefresh || !ev.UpdateAvailable || ev.Latest.String() != "1.2.0" || ev.ReleaseURL != fresh.ReleaseURL {
		t.Fatalf("fresh newer eval = %+v", ev)
	}

	// Stale cache (>=24h) both reports known update and triggers refresh.
	stale := &UpdateCache{
		CheckedAt: now.Add(-24 * time.Hour),
		Latest:    "1.2.0",
	}
	ev = EvaluateCache(v100, stale, now)
	if !ev.NeedsRefresh || !ev.UpdateAvailable || ev.ReleaseURL != DefaultReleasesPageURL {
		t.Fatalf("stale newer eval = %+v", ev)
	}

	// Up-to-date, newer local version, and dev builds never report UpdateAvailable.
	if ev := EvaluateCache(v120, fresh, now); ev.UpdateAvailable {
		t.Fatalf("same version should not show update: %+v", ev)
	}
	if ev := EvaluateCache(v130, fresh, now); ev.UpdateAvailable {
		t.Fatalf("newer local version should not show update: %+v", ev)
	}
	if ev := EvaluateCache(vDev, fresh, now); ev.UpdateAvailable {
		t.Fatalf("dev build should never compare versions: %+v", ev)
	}
}

func TestRefreshUpdateCacheSuccessFailureCooldownPrivacyAndLock(t *testing.T) {
	home := t.TempDir()
	homeFn := func() (string, error) { return home, nil }
	envFn := func(string) string { return "" }
	v100, _ := Parse("1.0.0")

	var hits atomic.Int32
	var seenAuth atomic.Value
	var seenUA atomic.Value
	var mode atomic.Int32 // 0=ok 1.2.0, 1=http 503, 2=slow timeout

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		seenAuth.Store(r.Header.Get("Authorization"))
		seenUA.Store(r.Header.Get("User-Agent"))
		switch mode.Load() {
		case 0:
			_, _ = fmt.Fprint(w, `{"tag_name":"v1.2.0","html_url":"https://github.com/bestony/sshc/releases/tag/v1.2.0","draft":false,"prerelease":false}`)
		case 1:
			w.WriteHeader(http.StatusServiceUnavailable)
		case 2:
			select {
			case <-r.Context().Done():
			case <-time.After(2 * time.Second):
			}
		}
	}))
	defer srv.Close()

	// Ensure credentials in env are never forwarded.
	t.Setenv("GITHUB_TOKEN", "secret-token-should-never-be-sent")
	t.Setenv("GH_TOKEN", "secret-gh-token")

	t0 := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	if err := RefreshUpdateCache(context.Background(), v100, RefreshOptions{
		Getenv:      envFn,
		UserHomeDir: homeFn,
		CheckOpts:   CheckOptions{EndpointURL: srv.URL},
		Now:         func() time.Time { return t0 },
	}); err != nil {
		t.Fatalf("first RefreshUpdateCache: %v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("hits = %d, want 1", hits.Load())
	}
	if auth, _ := seenAuth.Load().(string); auth != "" {
		t.Fatalf("unexpected Authorization header sent: %q", auth)
	}
	if ua, _ := seenUA.Load().(string); ua != "sshc/1.0.0" {
		t.Fatalf("User-Agent = %q, want sshc/1.0.0", ua)
	}

	cachePath, err := ResolveUpdateCachePath(envFn, homeFn)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(cachePath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.HasPrefix(raw, utf8BOM) || bytes.Contains(raw, []byte("\r\n")) || !bytes.HasSuffix(raw, []byte("\n")) {
		t.Fatalf("cache file must be LF without BOM: %q", string(raw))
	}
	if runtime.GOOS != "windows" {
		stDir, _ := os.Stat(filepath.Dir(cachePath))
		stFile, _ := os.Stat(cachePath)
		if stDir.Mode().Perm() != 0700 || stFile.Mode().Perm() != 0600 {
			t.Fatalf("Unix perms dir=%o file=%o, want 0700/0600", stDir.Mode().Perm(), stFile.Mode().Perm())
		}
	}
	// Ensure no leftover .sshc-* temp files in state dir.
	entries, _ := os.ReadDir(filepath.Dir(cachePath))
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".sshc-") {
			t.Fatalf("leftover temp file %q in state dir", e.Name())
		}
	}

	// Second call within 24 hours makes zero HTTP requests.
	if err := RefreshUpdateCache(context.Background(), v100, RefreshOptions{
		Getenv:      envFn,
		UserHomeDir: homeFn,
		CheckOpts:   CheckOptions{EndpointURL: srv.URL},
		Now:         func() time.Time { return t0.Add(12 * time.Hour) },
	}); err != nil {
		t.Fatalf("fresh RefreshUpdateCache: %v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("fresh cache triggered network call: hits=%d", hits.Load())
	}

	// After 24h, server returns HTTP 503 -> error returned, checked_at updated, previous latest preserved, no retry within next 24h!
	mode.Store(1)
	t1 := t0.Add(25 * time.Hour)
	if err := RefreshUpdateCache(context.Background(), v100, RefreshOptions{
		Getenv:      envFn,
		UserHomeDir: homeFn,
		CheckOpts:   CheckOptions{EndpointURL: srv.URL},
		Now:         func() time.Time { return t1 },
	}); err == nil {
		t.Fatalf("expected error on HTTP 503")
	}
	if hits.Load() != 2 {
		t.Fatalf("hits after stale failure = %d, want 2", hits.Load())
	}
	afterFail, err := ReadUpdateCache(cachePath)
	if err != nil {
		t.Fatal(err)
	}
	if !afterFail.CheckedAt.Equal(t1) || afterFail.Latest != "1.2.0" {
		t.Fatalf("afterFail cache = %+v, want CheckedAt=%v and preserved Latest=1.2.0", afterFail, t1)
	}
	// Retry 1 hour later must be skipped because checked_at was recorded!
	if err := RefreshUpdateCache(context.Background(), v100, RefreshOptions{
		Getenv:      envFn,
		UserHomeDir: homeFn,
		CheckOpts:   CheckOptions{EndpointURL: srv.URL},
		Now:         func() time.Time { return t1.Add(time.Hour) },
	}); err != nil {
		t.Fatalf("cooldown call should skip silently: %v", err)
	}
	if hits.Load() != 2 {
		t.Fatalf("failure cooldown failed; retried within 24h: hits=%d", hits.Load())
	}

	// Timeout test on fresh install: aborts promptly and records checked_at with empty latest.
	mode.Store(2)
	home2 := t.TempDir()
	homeFn2 := func() (string, error) { return home2, nil }
	start := time.Now()
	err = RefreshUpdateCache(context.Background(), v100, RefreshOptions{
		Getenv:      envFn,
		UserHomeDir: homeFn2,
		CheckOpts:   CheckOptions{EndpointURL: srv.URL, Timeout: 150 * time.Millisecond},
		Now:         func() time.Time { return t1 },
	})
	elapsed := time.Since(start)
	if err == nil || elapsed > time.Second {
		t.Fatalf("timeout test: err=%v elapsed=%v", err, elapsed)
	}
	cachePath2, _ := ResolveUpdateCachePath(envFn, homeFn2)
	c2, err := ReadUpdateCache(cachePath2)
	if err != nil || !c2.CheckedAt.Equal(t1) || c2.Latest != "" {
		t.Fatalf("timeout cache = (%+v, %v), want CheckedAt=%v and empty Latest", c2, err, t1)
	}
	var rawMap map[string]any
	b2, _ := os.ReadFile(cachePath2)
	if json.Unmarshal(b2, &rawMap) != nil || rawMap["checked_at"] == nil {
		t.Fatalf("unexpected cache json: %q", string(b2))
	}

	// Contended non-blocking lock skips network call cleanly.
	home3 := t.TempDir()
	stateDir3 := filepath.Join(home3, ".local", "state", "sshc")
	if err := safewrite.EnsurePrivateDir(stateDir3); err != nil {
		t.Fatal(err)
	}
	lf, err := os.OpenFile(filepath.Join(stateDir3, updateLockFilename), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer lf.Close()
	if locked, err := safewrite.TryLockFile(lf); err != nil || !locked {
		t.Fatalf("pre-lock failed: locked=%v err=%v", locked, err)
	}
	hitsBeforeLock := hits.Load()
	if err := RefreshUpdateCache(context.Background(), v100, RefreshOptions{
		Getenv:      envFn,
		UserHomeDir: func() (string, error) { return home3, nil },
		CheckOpts:   CheckOptions{EndpointURL: srv.URL},
		Now:         func() time.Time { return t1 },
	}); err != nil {
		t.Fatalf("contended lock should return nil, got %v", err)
	}
	if hits.Load() != hitsBeforeLock {
		t.Fatalf("contended lock still hit network: %d -> %d", hitsBeforeLock, hits.Load())
	}

	// Offline transport error also records checked_at and skips next-day retry.
	home4 := t.TempDir()
	offlineClient := &http.Client{
		Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return nil, errors.New("dial tcp: network is unreachable")
		}),
	}
	if err := RefreshUpdateCache(context.Background(), v100, RefreshOptions{
		Getenv:      envFn,
		UserHomeDir: func() (string, error) { return home4, nil },
		CheckOpts:   CheckOptions{EndpointURL: DefaultReleaseURL, HTTPClient: offlineClient},
		Now:         func() time.Time { return t1 },
	}); err == nil {
		t.Fatalf("expected offline error")
	}
	cachePath4, _ := ResolveUpdateCachePath(envFn, func() (string, error) { return home4, nil })
	if c4, err := ReadUpdateCache(cachePath4); err != nil || !c4.CheckedAt.Equal(t1) {
		t.Fatalf("offline cache = (%+v, %v), want CheckedAt=%v", c4, err, t1)
	}
}
