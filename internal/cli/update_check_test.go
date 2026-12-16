package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bestony/sshc/internal/askpass"
	"github.com/bestony/sshc/internal/safewrite"
	"github.com/bestony/sshc/internal/settings"
	"github.com/bestony/sshc/internal/terminal"
	"github.com/bestony/sshc/internal/ui"
	"github.com/bestony/sshc/internal/version"
)

func setupUpdateCheckTestHome(t *testing.T) (home, stateDir string) {
	t.Helper()
	home = t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sshDir, "config"), []byte("Host web-1\n    HostName 10.0.0.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stateDir = filepath.Join(home, ".local", "state", "sshc")
	return home, stateDir
}

func writeTestUpdateCache(t *testing.T, stateDir string, cache version.UpdateCache) string {
	t.Helper()
	if err := safewrite.EnsurePrivateDir(stateDir); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(cache)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(stateDir, version.UpdateCacheFilename)
	if err := os.WriteFile(p, append(raw, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = safewrite.PrivateFile(p)
	return p
}

func ttyStderrPair() (*fakeTermWriter, terminal.Prober) {
	w := &fakeTermWriter{fd: 950}
	p := terminal.NewProber(func(fd int) bool { return fd == 950 }, nil, nil, nil)
	return w, p
}

// TestUpdateCheckDetachedSubprocessHelper is invoked as a real detached OS child process
// by TestUpdateCheckAcceptance1DetachedNonBlockingAndNextRunReminder to exercise the real
// spawnDetachedUpdateCheck implementation without hitting external GitHub APIs.
func TestUpdateCheckDetachedSubprocessHelper(t *testing.T) {
	endpoint := os.Getenv("SSHC_TEST_HELPER_ENDPOINT")
	home := os.Getenv("SSHC_TEST_HELPER_HOME")
	if endpoint == "" || home == "" {
		return
	}
	ver := mustTestVer(t, "1.0.0")
	var out, diag bytes.Buffer
	code := runWithConfig([]string{"__update-check"}, &out, &diag, runConfig{
		version:          ver,
		getenv:           mapEnv(map[string]string{}),
		userHomeDir:      func() (string, error) { return home, nil },
		versionCheckOpts: &version.CheckOptions{EndpointURL: endpoint},
	})
	if code != 0 || out.Len() != 0 || diag.Len() != 0 {
		t.Fatalf("detached helper unexpected result: code=%d out=%q diag=%q", code, out.String(), diag.String())
	}
}

func TestUpdateCheckAcceptance1DetachedNonBlockingAndNextRunReminder(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		time.Sleep(800 * time.Millisecond)
		_, _ = fmt.Fprint(w, `{"tag_name":"v1.2.0","html_url":"https://github.com/bestony/sshc/releases/tag/v1.2.0","draft":false,"prerelease":false}`)
	}))
	defer srv.Close()

	home, stateDir := setupUpdateCheckTestHome(t)
	testBin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ver := mustTestVer(t, "1.0.0")

	// Set env for the real detached child helper process.
	t.Setenv("SSHC_TEST_HELPER_ENDPOINT", srv.URL)
	t.Setenv("SSHC_TEST_HELPER_HOME", home)

	// 1. Fresh install first run of `ls` in terminal: returns immediately without waiting for
	// the 800ms delayed server, shows no reminder yet, and spawns detached background refresh.
	ttyErr, prober := ttyStderrPair()
	var out bytes.Buffer
	start := time.Now()
	code := runWithConfig([]string{"ls"}, &out, ttyErr, runConfig{
		version:     ver,
		getenv:      mapEnv(map[string]string{"SSHC_LANG": "en", "NO_COLOR": "1"}),
		userHomeDir: func() (string, error) { return home, nil },
		streamOpts:  ui.StreamOptions{Prober: prober, GOOS: "linux"},
		updateCheckExe: func() (string, error) {
			return testBin, nil
		},
		updateCheckSpawn: func(exe string, args []string) error {
			if len(args) != 1 || args[0] != "__update-check" {
				return fmt.Errorf("unexpected spawn args: %v", args)
			}
			return spawnDetachedUpdateCheck(exe, []string{"-test.run=^TestUpdateCheckDetachedSubprocessHelper$"})
		},
	})
	elapsed := time.Since(start)
	if code != 0 || !strings.Contains(out.String(), "web-1") || ttyErr.Len() != 0 {
		t.Fatalf("first ls: code=%d out=%q err=%q", code, out.String(), ttyErr.String())
	}
	if elapsed >= 600*time.Millisecond {
		t.Fatalf("first ls blocked waiting for background check: elapsed=%v", elapsed)
	}

	// Wait for the real detached background process to finish updating update-check.json.
	cachePath := filepath.Join(stateDir, version.UpdateCacheFilename)
	deadline := time.Now().Add(6 * time.Second)
	var cached *version.UpdateCache
	for time.Now().Before(deadline) {
		if c, err := version.ReadUpdateCache(cachePath); err == nil && c.Latest == "1.2.0" {
			cached = c
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if cached == nil {
		t.Fatalf("detached background process did not populate %s within timeout (hits=%d)", cachePath, hits.Load())
	}

	// 2. Second run of `ls` after cache update: shows one-line reminder on stderr, does NOT spawn again.
	var secondSpawns int
	ttyErr2, prober2 := ttyStderrPair()
	out.Reset()
	code = runWithConfig([]string{"ls"}, &out, ttyErr2, runConfig{
		version:     ver,
		getenv:      mapEnv(map[string]string{"SSHC_LANG": "en", "NO_COLOR": "1"}),
		userHomeDir: func() (string, error) { return home, nil },
		streamOpts:  ui.StreamOptions{Prober: prober2, GOOS: "linux"},
		updateCheckSpawn: func(string, []string) error {
			secondSpawns++
			return nil
		},
		updateCheckDetect: &version.ChannelDetectOptions{
			GOOS:       "darwin",
			Executable: "/opt/homebrew/bin/sshc",
		},
	})
	if code != 0 || !strings.Contains(out.String(), "web-1") || secondSpawns != 0 {
		t.Fatalf("second ls: code=%d spawns=%d out=%q err=%q", code, secondSpawns, out.String(), ttyErr2.String())
	}
	errLines := strings.Split(strings.TrimSuffix(ttyErr2.String(), "\n"), "\n")
	if len(errLines) != 1 || !strings.Contains(errLines[0], "1.0.0") || !strings.Contains(errLines[0], "1.2.0") || !strings.Contains(errLines[0], "brew upgrade sshc") {
		t.Fatalf("expected single reminder line on stderr, got %q", ttyErr2.String())
	}
}

func TestUpdateCheckAcceptance2DisabledSwitchesAndInvalidFallback(t *testing.T) {
	origBuild := settings.DefaultUpdateCheckBuild
	t.Cleanup(func() { settings.DefaultUpdateCheckBuild = origBuild })

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = fmt.Fprint(w, `{"tag_name":"v1.2.0","html_url":"https://github.com/bestony/sshc/releases/tag/v1.2.0"}`)
	}))
	defer srv.Close()

	ver := mustTestVer(t, "1.0.0")
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)

	checkDisabled := func(t *testing.T, home string, env map[string]string) {
		t.Helper()
		var spawns int
		ttyErr, prober := ttyStderrPair()
		var out bytes.Buffer
		code := runWithConfig([]string{"ls"}, &out, ttyErr, runConfig{
			version:     ver,
			getenv:      mapEnv(env),
			userHomeDir: func() (string, error) { return home, nil },
			streamOpts:  ui.StreamOptions{Prober: prober, GOOS: "linux"},
			updateCheckNow: func() time.Time {
				return now
			},
			updateCheckSpawn: func(string, []string) error {
				spawns++
				return nil
			},
			versionCheckOpts: &version.CheckOptions{EndpointURL: srv.URL},
		})
		if code != 0 || spawns != 0 || ttyErr.Len() != 0 {
			t.Fatalf("disabled ls: code=%d spawns=%d err=%q", code, spawns, ttyErr.String())
		}

		// Direct hidden __update-check also makes zero requests and creates zero files.
		var bgOut, bgErr bytes.Buffer
		bgCode := runWithConfig([]string{"__update-check"}, &bgOut, &bgErr, runConfig{
			version:          ver,
			getenv:           mapEnv(env),
			userHomeDir:      func() (string, error) { return home, nil },
			versionCheckOpts: &version.CheckOptions{EndpointURL: srv.URL},
			updateCheckNow:   func() time.Time { return now },
		})
		if bgCode != 0 || bgOut.Len() != 0 || bgErr.Len() != 0 || hits.Load() != 0 {
			t.Fatalf("disabled __update-check: code=%d hits=%d out=%q err=%q", bgCode, hits.Load(), bgOut.String(), bgErr.String())
		}
	}

	// (a) config.toml update_check = false (even with stale + newer cache present).
	t.Run("config_toml_false", func(t *testing.T) {
		settings.DefaultUpdateCheckBuild = "true"
		home, stateDir := setupUpdateCheckTestHome(t)
		writeConfigTOML(t, home, "update_check = false\n")
		writeTestUpdateCache(t, stateDir, version.UpdateCache{
			CheckedAt:  now.Add(-48 * time.Hour),
			Latest:     "1.2.0",
			ReleaseURL: "https://github.com/bestony/sshc/releases/tag/v1.2.0",
		})
		checkDisabled(t, home, map[string]string{"SSHC_LANG": "en", "NO_COLOR": "1"})
	})

	// (b) SSHC_NO_UPDATE_CHECK=1 and true.
	for _, val := range []string{"1", "true"} {
		t.Run("env_"+val, func(t *testing.T) {
			settings.DefaultUpdateCheckBuild = "true"
			home, stateDir := setupUpdateCheckTestHome(t)
			writeTestUpdateCache(t, stateDir, version.UpdateCache{
				CheckedAt: now.Add(-48 * time.Hour),
				Latest:    "1.2.0",
			})
			checkDisabled(t, home, map[string]string{"SSHC_LANG": "en", "NO_COLOR": "1", "SSHC_NO_UPDATE_CHECK": val})
		})
	}

	// (c) Compile-time default false with no config.toml.
	t.Run("compile_default_false", func(t *testing.T) {
		settings.DefaultUpdateCheckBuild = "false"
		home, _ := setupUpdateCheckTestHome(t)
		checkDisabled(t, home, map[string]string{"SSHC_LANG": "en", "NO_COLOR": "1"})
	})

	// (d) Running `sshc settings set update_check false` in TTY immediately respects false and does not spawn/remind.
	t.Run("settings_set_update_check_false_immediate", func(t *testing.T) {
		settings.DefaultUpdateCheckBuild = "true"
		home, stateDir := setupUpdateCheckTestHome(t)
		writeTestUpdateCache(t, stateDir, version.UpdateCache{
			CheckedAt: now.Add(-48 * time.Hour),
			Latest:    "1.2.0",
		})
		var spawns int
		ttyErr, prober := ttyStderrPair()
		var out bytes.Buffer
		code := runWithConfig([]string{"settings", "set", "update_check", "false"}, &out, ttyErr, runConfig{
			version:        ver,
			getenv:         mapEnv(map[string]string{"SSHC_LANG": "en", "NO_COLOR": "1"}),
			userHomeDir:    func() (string, error) { return home, nil },
			streamOpts:     ui.StreamOptions{Prober: prober, GOOS: "linux"},
			updateCheckNow: func() time.Time { return now },
			updateCheckSpawn: func(string, []string) error {
				spawns++
				return nil
			},
		})
		if code != 0 || spawns != 0 || ttyErr.Len() != 0 {
			t.Fatalf("settings set update_check false should not spawn or remind: code=%d spawns=%d err=%q", code, spawns, ttyErr.String())
		}
	})

	// (e) Invalid value in config.toml warns one line on stderr and falls back to true.
	t.Run("invalid_config_value_warns_and_treats_as_true", func(t *testing.T) {
		settings.DefaultUpdateCheckBuild = "true"
		home, _ := setupUpdateCheckTestHome(t)
		writeConfigTOML(t, home, "update_check = \"invalid\"\n")
		var spawns int
		ttyErr, prober := ttyStderrPair()
		var out bytes.Buffer
		code := runWithConfig([]string{"ls"}, &out, ttyErr, runConfig{
			version:        ver,
			getenv:         mapEnv(map[string]string{"SSHC_LANG": "en", "NO_COLOR": "1"}),
			userHomeDir:    func() (string, error) { return home, nil },
			streamOpts:     ui.StreamOptions{Prober: prober, GOOS: "linux"},
			updateCheckNow: func() time.Time { return now },
			updateCheckSpawn: func(string, []string) error {
				spawns++
				return nil
			},
		})
		if code != 0 || spawns != 1 || !strings.Contains(ttyErr.String(), "update_check") {
			t.Fatalf("invalid update_check fallback: code=%d spawns=%d err=%q", code, spawns, ttyErr.String())
		}
	})
}

func TestUpdateCheckAcceptance3OfflineSilentAndNextDayRetry(t *testing.T) {
	home, _ := setupUpdateCheckTestHome(t)
	ver := mustTestVer(t, "1.0.0")
	t0 := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)

	offlineOpts := &version.CheckOptions{
		EndpointURL: version.DefaultReleaseURL,
		HTTPClient: &http.Client{
			Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				return nil, errors.New("dial tcp: network is unreachable")
			}),
		},
	}

	// Main command runs offline -> no latency hit, exit 0, empty stderr, spawns background check.
	var spawns int
	ttyErr, prober := ttyStderrPair()
	var out bytes.Buffer
	code := runWithConfig([]string{"ls"}, &out, ttyErr, runConfig{
		version:        ver,
		getenv:         mapEnv(map[string]string{"SSHC_LANG": "en", "NO_COLOR": "1"}),
		userHomeDir:    func() (string, error) { return home, nil },
		streamOpts:     ui.StreamOptions{Prober: prober, GOOS: "linux"},
		updateCheckNow: func() time.Time { return t0 },
		updateCheckSpawn: func(string, []string) error {
			spawns++
			// Simulate the detached __update-check running offline.
			var bgOut, bgErr bytes.Buffer
			bgCode := runWithConfig([]string{"__update-check"}, &bgOut, &bgErr, runConfig{
				version:          ver,
				getenv:           mapEnv(map[string]string{}),
				userHomeDir:      func() (string, error) { return home, nil },
				versionCheckOpts: offlineOpts,
				updateCheckNow:   func() time.Time { return t0 },
			})
			if bgCode != 0 || bgOut.Len() != 0 || bgErr.Len() != 0 {
				t.Errorf("offline __update-check must be silent exit 0: code=%d out=%q err=%q", bgCode, bgOut.String(), bgErr.String())
			}
			return nil
		},
	})
	if code != 0 || ttyErr.Len() != 0 || spawns != 1 {
		t.Fatalf("offline first ls: code=%d spawns=%d err=%q", code, spawns, ttyErr.String())
	}

	// 1 hour later: cache has checked_at from offline attempt -> NO retry, NO stderr output.
	ttyErr2, prober2 := ttyStderrPair()
	out.Reset()
	code = runWithConfig([]string{"ls"}, &out, ttyErr2, runConfig{
		version:        ver,
		getenv:         mapEnv(map[string]string{"SSHC_LANG": "en", "NO_COLOR": "1"}),
		userHomeDir:    func() (string, error) { return home, nil },
		streamOpts:     ui.StreamOptions{Prober: prober2, GOOS: "linux"},
		updateCheckNow: func() time.Time { return t0.Add(time.Hour) },
		updateCheckSpawn: func(string, []string) error {
			spawns++
			return nil
		},
	})
	if code != 0 || ttyErr2.Len() != 0 || spawns != 1 {
		t.Fatalf("within 24h after failure must not retry: code=%d spawns=%d err=%q", code, spawns, ttyErr2.String())
	}

	// Next day (24h later): triggers a new check!
	ttyErr3, prober3 := ttyStderrPair()
	out.Reset()
	code = runWithConfig([]string{"ls"}, &out, ttyErr3, runConfig{
		version:        ver,
		getenv:         mapEnv(map[string]string{"SSHC_LANG": "en", "NO_COLOR": "1"}),
		userHomeDir:    func() (string, error) { return home, nil },
		streamOpts:     ui.StreamOptions{Prober: prober3, GOOS: "linux"},
		updateCheckNow: func() time.Time { return t0.Add(24 * time.Hour) },
		updateCheckSpawn: func(string, []string) error {
			spawns++
			return nil
		},
	})
	if code != 0 || ttyErr3.Len() != 0 || spawns != 2 {
		t.Fatalf("after 24h should check again: code=%d spawns=%d err=%q", code, spawns, ttyErr3.String())
	}
}

func TestUpdateCheckReminderBilingualColorChannelsAndExitCodes(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	ver := mustTestVer(t, "1.0.0")
	home, stateDir := setupUpdateCheckTestHome(t)
	writeTestUpdateCache(t, stateDir, version.UpdateCache{
		CheckedAt:  now.Add(-time.Hour),
		Latest:     "1.2.0",
		ReleaseURL: "https://github.com/bestony/sshc/releases/tag/v1.2.0",
	})

	// 1. Bilingual + color / NO_COLOR + all package manager channels & Releases URL fallback.
	channelCases := []struct {
		name     string
		lang     string
		noColor  string
		detect   version.ChannelDetectOptions
		wantSub  string
		wantWord string
	}{
		{
			name:     "en_homebrew_colored",
			lang:     "en",
			noColor:  "",
			detect:   version.ChannelDetectOptions{GOOS: "darwin", Executable: "/opt/homebrew/bin/sshc"},
			wantSub:  `brew upgrade sshc`,
			wantWord: "Update available (1.0.0 -> 1.2.0)",
		},
		{
			name:     "zh_scoop_no_color",
			lang:     "zh-CN",
			noColor:  "1",
			detect:   version.ChannelDetectOptions{GOOS: "windows", Executable: `C:\Users\u\scoop\shims\sshc.exe`},
			wantSub:  `scoop update sshc`,
			wantWord: "发现新版本（1.0.0 -> 1.2.0）",
		},
		{
			name:     "en_winget",
			lang:     "en",
			noColor:  "1",
			detect:   version.ChannelDetectOptions{GOOS: "windows", Executable: `C:\Users\u\AppData\Local\Microsoft\WinGet\Links\sshc.exe`},
			wantSub:  `winget upgrade bestony.sshc`,
			wantWord: "Update available",
		},
		{
			name:     "zh_releases_fallback",
			lang:     "zh-CN",
			noColor:  "1",
			detect:   version.ChannelDetectOptions{GOOS: "linux", Executable: "/usr/local/bin/sshc"},
			wantSub:  "https://github.com/bestony/sshc/releases/tag/v1.2.0",
			wantWord: "发现新版本",
		},
	}

	for _, tc := range channelCases {
		t.Run(tc.name, func(t *testing.T) {
			ttyErr, prober := ttyStderrPair()
			var out bytes.Buffer
			env := map[string]string{"SSHC_LANG": tc.lang, "TERM": "xterm"}
			if tc.noColor != "" {
				env["NO_COLOR"] = tc.noColor
			}
			det := tc.detect
			code := runWithConfig([]string{"ls"}, &out, ttyErr, runConfig{
				version:           ver,
				getenv:            mapEnv(env),
				userHomeDir:       func() (string, error) { return home, nil },
				streamOpts:        ui.StreamOptions{Prober: prober, GOOS: "linux"},
				updateCheckNow:    func() time.Time { return now },
				updateCheckDetect: &det,
			})
			if code != 0 {
				t.Fatalf("ls code=%d", code)
			}
			rawErr := ttyErr.String()
			if tc.noColor != "" && strings.Contains(rawErr, "\x1b") {
				t.Fatalf("NO_COLOR=1 emitted ANSI: %q", rawErr)
			}
			if tc.noColor == "" && !strings.Contains(rawErr, "\x1b") {
				t.Fatalf("expected ANSI color on TTY stderr: %q", rawErr)
			}
			plain := ui.StripANSI(rawErr)
			lines := strings.Split(strings.TrimSuffix(plain, "\n"), "\n")
			if len(lines) != 1 {
				t.Fatalf("expected exactly 1 line on stderr, got %d: %q", len(lines), plain)
			}
			if !strings.Contains(lines[0], ui.SymbolWarning) || !strings.Contains(lines[0], tc.wantWord) || !strings.Contains(lines[0], tc.wantSub) {
				t.Fatalf("unexpected reminder line: %q", lines[0])
			}
		})
	}

	// 2. Preserves non-zero exit codes (e.g. `check` unreachable exit 10).
	t.Run("preserves_nonzero_exit_code", func(t *testing.T) {
		ttyErr, prober := ttyStderrPair()
		var out bytes.Buffer
		code := runWithConfig([]string{"check", "web-1"}, &out, ttyErr, runConfig{
			version:     ver,
			getenv:      mapEnv(map[string]string{"SSHC_LANG": "en", "NO_COLOR": "1"}),
			userHomeDir: func() (string, error) { return home, nil },
			streamOpts:  ui.StreamOptions{Prober: prober, GOOS: "linux"},
			checkDial: func(_ context.Context, _, _ string) (net.Conn, error) {
				return nil, errors.New("connection refused")
			},
			updateCheckNow: func() time.Time { return now },
			updateCheckDetect: &version.ChannelDetectOptions{
				GOOS:       "linux",
				Executable: "/usr/local/bin/sshc",
			},
		})
		if code != exitUnreachable {
			t.Fatalf("check exit code = %d, want %d", code, exitUnreachable)
		}
		if !strings.Contains(ttyErr.String(), "Update available (1.0.0 -> 1.2.0)") {
			t.Fatalf("expected update reminder after exit 10 check, got stderr=%q", ttyErr.String())
		}
	})

	// 3. Same version, newer local version, and dev builds emit zero reminders (and dev does not spawn).
	for _, rawVer := range []string{"1.2.0", "1.3.0", "0.0.0-dev", "0.0.0-dev+local"} {
		t.Run("no_reminder_for_"+rawVer, func(t *testing.T) {
			cur := mustTestVer(t, rawVer)
			staleHome, staleState := setupUpdateCheckTestHome(t)
			writeTestUpdateCache(t, staleState, version.UpdateCache{
				CheckedAt: now.Add(-48 * time.Hour),
				Latest:    "1.2.0",
			})
			var spawns int
			ttyErr, prober := ttyStderrPair()
			var out bytes.Buffer
			code := runWithConfig([]string{"ls"}, &out, ttyErr, runConfig{
				version:        cur,
				getenv:         mapEnv(map[string]string{"SSHC_LANG": "en", "NO_COLOR": "1"}),
				userHomeDir:    func() (string, error) { return staleHome, nil },
				streamOpts:     ui.StreamOptions{Prober: prober, GOOS: "linux"},
				updateCheckNow: func() time.Time { return now },
				updateCheckSpawn: func(string, []string) error {
					spawns++
					return nil
				},
			})
			if code != 0 || ttyErr.Len() != 0 {
				t.Fatalf("version %s: code=%d err=%q", rawVer, code, ttyErr.String())
			}
			if cur.IsDev() && spawns != 0 {
				t.Fatalf("dev build %s should not spawn background refresh, spawns=%d", rawVer, spawns)
			}
		})
	}
}

func TestUpdateCheckSuppressionMatrix(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	ver := mustTestVer(t, "1.0.0")
	home, stateDir := setupUpdateCheckTestHome(t)
	// Write a cache that is BOTH stale (>24h) AND has a newer release so any bug triggers either reminder or spawn!
	writeTestUpdateCache(t, stateDir, version.UpdateCache{
		CheckedAt:  now.Add(-48 * time.Hour),
		Latest:     "1.2.0",
		ReleaseURL: "https://github.com/bestony/sshc/releases/tag/v1.2.0",
	})

	runSuppressed := func(t *testing.T, args []string, env map[string]string, useTTY bool, customize func(*runConfig)) {
		t.Helper()
		var spawns int
		var out bytes.Buffer
		var errBuf bytes.Buffer
		var stderr io.Writer = &errBuf
		prober := terminal.NewProber(func(int) bool { return false }, nil, nil, nil)
		var ttyErr *fakeTermWriter
		if useTTY {
			ttyErr, prober = ttyStderrPair()
			stderr = ttyErr
		}
		rc := runConfig{
			version:        ver,
			getenv:         mapEnv(env),
			userHomeDir:    func() (string, error) { return home, nil },
			streamOpts:     ui.StreamOptions{Prober: prober, GOOS: "linux"},
			updateCheckNow: func() time.Time { return now },
			updateCheckSpawn: func(string, []string) error {
				spawns++
				return nil
			},
			updateCheckDetect: &version.ChannelDetectOptions{
				GOOS:       "linux",
				Executable: "/usr/local/bin/sshc",
			},
		}
		if customize != nil {
			customize(&rc)
		}
		_ = runWithConfig(args, &out, stderr, rc)
		gotErr := errBuf.String()
		if ttyErr != nil {
			gotErr = ttyErr.String()
		}
		if spawns != 0 {
			t.Fatalf("args=%v env=%v useTTY=%v unexpectedly spawned background check (%d)", args, env, useTTY, spawns)
		}
		if strings.Contains(gotErr, "Update available") || strings.Contains(gotErr, "发现新版本") {
			t.Fatalf("args=%v env=%v useTTY=%v unexpectedly emitted update reminder: %q", args, env, useTTY, gotErr)
		}
	}

	baseEnv := map[string]string{"SSHC_LANG": "en", "NO_COLOR": "1"}

	// JSON outputs (even when stderr is a TTY).
	runSuppressed(t, []string{"ls", "--json"}, baseEnv, true, nil)
	runSuppressed(t, []string{"ls", "--output", "json"}, baseEnv, true, nil)
	runSuppressed(t, []string{"ls"}, map[string]string{"SSHC_LANG": "en", "SSHC_OUTPUT": "json"}, true, nil)
	runSuppressed(t, []string{"export"}, baseEnv, true, nil)
	runSuppressed(t, []string{"schema"}, baseEnv, true, nil)
	runSuppressed(t, []string{"schema", "ls"}, baseEnv, true, nil)

	// Non-terminal stderr.
	runSuppressed(t, []string{"ls"}, baseEnv, false, nil)

	// CI environment variables.
	for _, ciKey := range []string{"CI", "GITHUB_ACTIONS", "GITLAB_CI", "CIRCLECI", "TRAVIS", "JENKINS_URL", "BUILDKITE", "TF_BUILD"} {
		runSuppressed(t, []string{"ls"}, map[string]string{"SSHC_LANG": "en", "NO_COLOR": "1", ciKey: "true"}, true, nil)
	}

	// Excluded commands & modes.
	runSuppressed(t, []string{"connect", "web-1"}, baseEnv, true, func(rc *runConfig) {
		rc.lookPath = func(string) (string, error) { return "", errors.New("not found") }
	})
	runSuppressed(t, []string{"tunnel", "web-1", "db"}, baseEnv, true, func(rc *runConfig) {
		rc.lookPath = func(string) (string, error) { return "", errors.New("not found") }
	})
	runSuppressed(t, []string{"--tui", "--json"}, baseEnv, true, nil)
	runSuppressed(t, []string{"completion", "bash"}, baseEnv, true, nil)
	runSuppressed(t, []string{"completion", "zsh"}, baseEnv, true, nil)
	runSuppressed(t, []string{"completion", "powershell"}, baseEnv, true, nil)
	runSuppressed(t, []string{"__complete", "ls", ""}, baseEnv, true, nil)
	runSuppressed(t, []string{"__completeNoDesc", "ls", ""}, baseEnv, true, nil)
	runSuppressed(t, []string{"askpass", "init"}, baseEnv, true, nil)
	runSuppressed(t, []string{"__askpass", "user@host's password: "}, baseEnv, true, func(rc *runConfig) {
		rc.askpassPrompter = askpass.TerminalPrompterFunc(func(string, askpass.PromptKind) ([]byte, error) {
			return nil, &terminal.TTYRequiredError{Reason: terminal.ReasonNotTTY}
		})
	})
	runSuppressed(t, []string{"user@host's password: "}, map[string]string{
		"SSHC_LANG":           "en",
		"NO_COLOR":            "1",
		askpass.EnvAskpass:    "/usr/local/bin/sshc",
		askpass.EnvAskpassPrompt: "confirm",
	}, true, func(rc *runConfig) {
		rc.askpassExecutable = func() (string, error) { return "/usr/local/bin/sshc", nil }
		rc.askpassPrompter = askpass.TerminalPrompterFunc(func(string, askpass.PromptKind) ([]byte, error) {
			return nil, &terminal.TTYRequiredError{Reason: terminal.ReasonNotTTY}
		})
	})
	runSuppressed(t, []string{"proxy", "web-1", "127.0.0.1", "1"}, baseEnv, true, nil)
	runSuppressed(t, []string{"version"}, baseEnv, true, nil)
	runSuppressed(t, []string{"--version"}, baseEnv, true, nil)
	runSuppressed(t, []string{"version", "--check"}, baseEnv, true, func(rc *runConfig) {
		rc.versionCheckOpts = &version.CheckOptions{
			EndpointURL: version.DefaultReleaseURL,
			HTTPClient: &http.Client{
				Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
					return nil, errors.New("offline")
				}),
			},
		}
	})
	runSuppressed(t, []string{"__update-check"}, baseEnv, true, func(rc *runConfig) {
		rc.versionCheckOpts = &version.CheckOptions{
			EndpointURL: version.DefaultReleaseURL,
			HTTPClient: &http.Client{
				Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
					return nil, errors.New("offline")
				}),
			},
		}
	})
	runSuppressed(t, []string{"unknown-command"}, baseEnv, true, nil)

	// --dry-run invocations must never spawn cache-writing background workers or alter disk state.
	runSuppressed(t, []string{"settings", "set", "update_check", "false", "--dry-run"}, baseEnv, true, nil)
	runSuppressed(t, []string{"add", "dry-host", "--hostname", "10.0.0.2", "--dry-run"}, baseEnv, true, nil)
	runSuppressed(t, []string{"man", "--dir", filepath.Join(home, "dry-man"), "--dry-run"}, baseEnv, true, nil)

	// Contrast: Windows mintty/Cygwin TTY stderr IS eligible, and `tunnel ls` IS eligible!
	// Re-seed stale cache since the explicit `__update-check` call above refreshed checked_at.
	writeTestUpdateCache(t, stateDir, version.UpdateCache{
		CheckedAt:  now.Add(-48 * time.Hour),
		Latest:     "1.2.0",
		ReleaseURL: "https://github.com/bestony/sshc/releases/tag/v1.2.0",
	})
	var minttySpawns int
	minttyErr := &fakeTermWriter{fd: 960}
	minttyProber := terminal.NewProber(func(int) bool { return false }, func(fd uintptr) bool { return fd == 960 }, nil, nil)
	var out bytes.Buffer
	code := runWithConfig([]string{"tunnel", "ls"}, &out, minttyErr, runConfig{
		version:        ver,
		getenv:         mapEnv(map[string]string{"SSHC_LANG": "en", "NO_COLOR": "1", "CI": "false"}),
		userHomeDir:    func() (string, error) { return home, nil },
		streamOpts:     ui.StreamOptions{Prober: minttyProber, GOOS: "windows"},
		updateCheckNow: func() time.Time { return now },
		updateCheckSpawn: func(string, []string) error {
			minttySpawns++
			return nil
		},
		updateCheckDetect: &version.ChannelDetectOptions{
			GOOS:       "windows",
			Executable: `C:\Users\u\scoop\shims\sshc.exe`,
		},
	})
	if code != 0 || minttySpawns != 1 || !strings.Contains(minttyErr.String(), "scoop update sshc") {
		t.Fatalf("mintty tunnel ls should allow reminder and refresh: code=%d spawns=%d err=%q", code, minttySpawns, minttyErr.String())
	}
}

func TestUpdateCheckCompileDefault(t *testing.T) {
	// Verifies whatever value was linked into settings.DefaultUpdateCheckBuild (standard "true"
	// or -ldflags "-X github.com/bestony/sshc/internal/settings.DefaultUpdateCheckBuild=false").
	wantDefault := settings.DefaultUpdateCheck()
	home, stateDir := setupUpdateCheckTestHome(t)
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	writeTestUpdateCache(t, stateDir, version.UpdateCache{
		CheckedAt:  now.Add(-48 * time.Hour),
		Latest:     "1.2.0",
		ReleaseURL: "https://github.com/bestony/sshc/releases/tag/v1.2.0",
	})

	var spawns int
	ttyErr, prober := ttyStderrPair()
	var out bytes.Buffer
	code := runWithConfig([]string{"ls"}, &out, ttyErr, runConfig{
		version:        mustTestVer(t, "1.0.0"),
		getenv:         mapEnv(map[string]string{"SSHC_LANG": "en", "NO_COLOR": "1"}),
		userHomeDir:    func() (string, error) { return home, nil },
		streamOpts:     ui.StreamOptions{Prober: prober, GOOS: "linux"},
		updateCheckNow: func() time.Time { return now },
		updateCheckSpawn: func(string, []string) error {
			spawns++
			return nil
		},
		updateCheckDetect: &version.ChannelDetectOptions{
			GOOS:       "linux",
			Executable: "/usr/local/bin/sshc",
		},
	})
	if code != 0 {
		t.Fatalf("ls code=%d", code)
	}
	if wantDefault {
		if spawns != 1 || !strings.Contains(ttyErr.String(), "Update available") {
			t.Fatalf("compile default true: spawns=%d err=%q", spawns, ttyErr.String())
		}
	} else {
		if spawns != 0 || ttyErr.Len() != 0 {
			t.Fatalf("compile default false: spawns=%d err=%q", spawns, ttyErr.String())
		}
	}
}

func TestUpdateCheckInstallScriptNotice(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	ver := mustTestVer(t, "1.0.0")

	cases := []struct {
		name    string
		goos    string
		binPath string
		lang    string
		wantCmd string
	}{
		{
			name:    "linux_en",
			goos:    "linux",
			binPath: "/home/alice/.local/bin/sshc",
			lang:    "en",
			wantCmd: version.UnixInstallUpgradeCommand,
		},
		{
			name:    "windows_zh",
			goos:    "windows",
			binPath: `C:\Users\Alice\AppData\Local\Programs\sshc\bin\sshc.exe`,
			lang:    "zh-CN",
			wantCmd: version.WindowsInstallUpgradeCommand,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			home, stateDir := setupUpdateCheckTestHome(t)
			writeTestUpdateCache(t, stateDir, version.UpdateCache{
				CheckedAt:  now.Add(-1 * time.Hour),
				Latest:     "1.2.0",
				ReleaseURL: "https://github.com/bestony/sshc/releases/tag/v1.2.0",
			})
			recJSON, err := json.Marshal(map[string]any{
				"schema_version": 1,
				"version":        "1.0.0",
				"binary_path":    tc.binPath,
			})
			if err != nil {
				t.Fatal(err)
			}
			tmp, err := safewrite.StagePrivate(stateDir, append(recJSON, '\n'))
			if err != nil {
				t.Fatal(err)
			}
			if err := safewrite.ReplaceFile(tmp, filepath.Join(stateDir, "install.json"), false); err != nil {
				t.Fatal(err)
			}

			ttyErr, prober := ttyStderrPair()
			var out bytes.Buffer
			code := runWithConfig([]string{"ls"}, &out, ttyErr, runConfig{
				version:        ver,
				getenv:         mapEnv(map[string]string{"SSHC_LANG": tc.lang, "NO_COLOR": "1"}),
				userHomeDir:    func() (string, error) { return home, nil },
				streamOpts:     ui.StreamOptions{Prober: prober, GOOS: tc.goos},
				updateCheckNow: func() time.Time { return now },
				updateCheckExe: func() (string, error) { return tc.binPath, nil },
			})
			if code != 0 {
				t.Fatalf("ls code=%d err=%q", code, ttyErr.String())
			}
			lines := strings.Split(strings.TrimSpace(ttyErr.String()), "\n")
			if len(lines) != 1 || !strings.Contains(lines[0], tc.wantCmd) {
				t.Fatalf("expected single update reminder containing %q, got %q", tc.wantCmd, ttyErr.String())
			}
		})
	}
}
