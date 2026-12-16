package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bestony/sshc/internal/safewrite"
	"github.com/bestony/sshc/internal/schema"
	"github.com/bestony/sshc/internal/terminal"
	"github.com/bestony/sshc/internal/ui"
	"github.com/bestony/sshc/internal/version"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func forbidNetworkOpts(t *testing.T, called *atomic.Int32) *version.CheckOptions {
	t.Helper()
	return &version.CheckOptions{
		EndpointURL: "https://api.github.com/repos/bestony/sshc/releases/latest",
		HTTPClient: &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if called != nil {
					called.Add(1)
				}
				t.Errorf("unexpected network request to %s", r.URL.String())
				return nil, errors.New("network forbidden in test")
			}),
		},
	}
}

func TestVersionTextOutput(t *testing.T) {
	isolateCleanEnv(t)
	for _, tc := range []struct {
		lang       string
		schemaLine string
	}{
		{"en", "JSON schema: sshc/v1"},
		{"zh-CN", "JSON schema 版本: sshc/v1"},
	} {
		t.Setenv("SSHC_LANG", tc.lang)
		t.Setenv("NO_COLOR", "1")
		flagOut, flagErr, flagCode := invoke("--version")
		cmdOut, cmdErr, cmdCode := invoke("version")
		if flagCode != 0 || cmdCode != 0 || flagErr != "" || cmdErr != "" {
			t.Fatalf("lang=%s: flag=(%d,%q) cmd=(%d,%q)", tc.lang, flagCode, flagErr, cmdCode, cmdErr)
		}
		if flagOut != cmdOut {
			t.Fatalf("lang=%s: --version and version differ:\n%q\nvs\n%q", tc.lang, flagOut, cmdOut)
		}
		lines := strings.Split(strings.TrimSpace(flagOut), "\n")
		if len(lines) < 2 || lines[0] != "sshc "+version.BuildVersion {
			t.Fatalf("lang=%s: unexpected version text %q", tc.lang, flagOut)
		}
		if !strings.Contains(flagOut, tc.schemaLine) || strings.Contains(flagOut, "\x1b") {
			t.Fatalf("lang=%s: expected %q without ANSI, got %q", tc.lang, tc.schemaLine, flagOut)
		}
	}
}

func TestVersionJSONOutput(t *testing.T) {
	isolateCleanEnv(t)
	variants := [][]string{
		{"--version", "--json"},
		{"--version", "--output", "json"},
		{"version", "--json"},
		{"version", "--output", "json"},
		{"--json", "version"},
	}
	var first string
	for _, args := range variants {
		out, diag, code := invoke(args...)
		var payload schema.Envelope[schema.VersionData]
		if code != 0 || diag != "" || json.Unmarshal([]byte(out), &payload) != nil {
			t.Fatalf("%v: code=%d out=%q err=%q", args, code, out, diag)
		}
		if payload.Schema != "sshc/v1" || payload.Command != "version" || !payload.OK || payload.Data == nil || payload.Error != nil || payload.Warnings == nil || payload.Data.Name != "sshc" {
			t.Fatalf("%v: unexpected payload %+v", args, payload)
		}
		if _, err := version.Parse(payload.Data.Version); err != nil {
			t.Fatalf("%v: version %q is not valid semver: %v", args, payload.Data.Version, err)
		}
		if first != "" && out != first {
			t.Fatalf("%v: JSON differs: %q vs %q", args, out, first)
		}
		first = out
	}
}

func TestVersionRejectsShortVAndExtraArgs(t *testing.T) {
	home := isolateCleanEnv(t)
	var netCalls atomic.Int32
	for _, lang := range []string{"en", "zh-CN"} {
		cases := [][]string{
			{"-v"},
			{"version", "extra"},
			{"--version", "extra"},
			{"version", "--check", "extra"},
			{"--version", "--check"},
		}
		for _, args := range cases {
			var outBuf, diagBuf bytes.Buffer
			code := runWithConfig(args, &outBuf, &diagBuf, runConfig{
				getenv:           mapEnv(map[string]string{"SSHC_LANG": lang, "NO_COLOR": "1"}),
				userHomeDir:      func() (string, error) { return home, nil },
				versionCheckOpts: forbidNetworkOpts(t, &netCalls),
			})
			out, diag := outBuf.String(), diagBuf.String()
			if code != 2 || out != "" || diag == "" {
				t.Fatalf("text lang=%s args=%v: code=%d out=%q err=%q", lang, args, code, out, diag)
			}

			for _, jsonArgs := range [][]string{
				append([]string{"--json"}, args...),
				append(append([]string{}, args...), "--json"),
			} {
				outBuf.Reset()
				diagBuf.Reset()
				code = runWithConfig(jsonArgs, &outBuf, &diagBuf, runConfig{
					getenv:           mapEnv(map[string]string{"SSHC_LANG": lang, "NO_COLOR": "1"}),
					userHomeDir:      func() (string, error) { return home, nil },
					versionCheckOpts: forbidNetworkOpts(t, &netCalls),
				})
				out, diag = outBuf.String(), diagBuf.String()
				var payload struct {
					Schema string `json:"schema"`
					Error  struct {
						Code    string `json:"code"`
						Message string `json:"message"`
					} `json:"error"`
				}
				if code != 2 || diag != "" || json.Unmarshal([]byte(out), &payload) != nil ||
					payload.Schema != "sshc/v1" || payload.Error.Code != "invalid_usage" || payload.Error.Message == "" {
					t.Fatalf("json lang=%s args=%v: code=%d out=%q err=%q", lang, jsonArgs, code, out, diag)
				}
			}
		}
	}
	if netCalls.Load() != 0 {
		t.Fatalf("expected zero network calls on invalid usage, got %d", netCalls.Load())
	}
}

func TestVersionWithoutSSH(t *testing.T) {
	home := isolateCleanEnv(t)
	t.Setenv("PATH", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "config"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))

	for _, args := range [][]string{{"--version"}, {"version"}} {
		if _, diag, code := invoke(args...); code != 0 || diag != "" {
			t.Fatalf("%v: code=%d err=%q", args, code, diag)
		}
	}
	entries, err := os.ReadDir(home)
	if err != nil || len(entries) != 0 {
		t.Fatalf("home modified: entries=%v err=%v", entries, err)
	}

	sshDir := filepath.Join(home, ".ssh")
	if err := os.Mkdir(sshDir, 0700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(sshDir, "config")
	raw := []byte("\xef\xbb\xbfHost example\r\n  HostName server\n")
	if err := os.WriteFile(cfgPath, raw, 0400); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"--version"}, {"version"}} {
		if _, diag, code := invoke(args...); code != 0 || diag != "" {
			t.Fatalf("%v with ssh config: code=%d err=%q", args, code, diag)
		}
	}
	after, err := os.Stat(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(cfgPath)
	if err != nil || !bytes.Equal(raw, got) || before.Mode() != after.Mode() || !os.SameFile(before, after) {
		t.Fatalf("SSH config modified: err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(home, "config")); !os.IsNotExist(err) {
		t.Fatalf("XDG_CONFIG_HOME unexpectedly created: %v", err)
	}
	if _, err := os.Stat(filepath.Join(home, "state")); !os.IsNotExist(err) {
		t.Fatalf("XDG_STATE_HOME unexpectedly created: %v", err)
	}

	t.Run("symlink", func(t *testing.T) {
		target := filepath.Join(sshDir, "target")
		if err := os.Chmod(cfgPath, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(cfgPath, target); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(target, 0400); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, cfgPath); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		if _, diag, code := invoke("version"); code != 0 || diag != "" {
			t.Fatalf("version symlink: code=%d err=%q", code, diag)
		}
		linkTarget, err := os.Readlink(cfgPath)
		if err != nil || linkTarget != target {
			t.Fatalf("symlink changed: %q %v", linkTarget, err)
		}
		got, err := os.ReadFile(target)
		if err != nil || !bytes.Equal(raw, got) {
			t.Fatalf("target changed: %v", err)
		}
	})
}

func TestVersionSubcommandHelpAndLanguage(t *testing.T) {
	home := isolateCleanEnv(t)
	var netCalls atomic.Int32
	runHelp := func(env map[string]string, args ...string) (string, string, int) {
		var out, diag bytes.Buffer
		code := runWithConfig(args, &out, &diag, runConfig{
			getenv:           mapEnv(env),
			userHomeDir:      func() (string, error) { return home, nil },
			versionCheckOpts: forbidNetworkOpts(t, &netCalls),
		})
		return out.String(), diag.String(), code
	}

	baseEnv := map[string]string{"LC_ALL": "en_US.UTF-8", "SSHC_LANG": "zh-CN", "NO_COLOR": "1"}

	zhOut, zhErr, zhCode := runHelp(baseEnv, "version", "--help")
	if zhCode != 0 || zhErr != "" || !strings.Contains(zhOut, "显示版本信息") || !strings.Contains(zhOut, "用法: sshc version") ||
		!strings.Contains(zhOut, "--check") || !strings.Contains(zhOut, "检查 GitHub 上的最新正式发布") || strings.Contains(zhOut, "\x1b") {
		t.Fatalf("zh help: %d %q %q", zhCode, zhOut, zhErr)
	}

	enOut, enErr, enCode := runHelp(baseEnv, "version", "--help", "--lang", "en")
	if enCode != 0 || enErr != "" || !strings.Contains(enOut, "Show version information") || !strings.Contains(enOut, "Usage: sshc version") ||
		!strings.Contains(enOut, "--check") || !strings.Contains(enOut, "Check GitHub for the latest stable release") || strings.Contains(enOut, "\x1b") {
		t.Fatalf("en help: %d %q %q", enCode, enOut, enErr)
	}

	jsonOut, jsonErr, jsonCode := runHelp(baseEnv, "version", "--help", "--json")
	var help schema.Envelope[schema.CommandHelpData]
	if jsonCode != 0 || jsonErr != "" || json.Unmarshal([]byte(jsonOut), &help) != nil ||
		help.Schema != "sshc/v1" || help.Command != "help" || !help.OK || help.Data == nil ||
		help.Data.Name != "version" || !strings.Contains(help.Data.Usage, "sshc version") ||
		len(help.Data.Commands) != 0 ||
		!slices.Equal(help.Data.Flags, []string{"--check", "--color", "--config", "-h", "--help", "--json", "--lang", "--output", "--schema"}) {
		t.Fatalf("version help json: %d %q %q", jsonCode, jsonOut, jsonErr)
	}
	if netCalls.Load() != 0 {
		t.Fatalf("help triggered %d network calls", netCalls.Load())
	}
}

func TestSchemaStabilityAcrossSemVerEvolution(t *testing.T) {
	home := t.TempDir()
	for _, rawVer := range []string{"0.0.0-dev", "1.0.0", "1.1.0", "1.1.1"} {
		parsed, err := version.Parse(rawVer)
		if err != nil {
			t.Fatalf("Parse(%q): %v", rawVer, err)
		}
		var out, diag bytes.Buffer
		code := runWithConfig([]string{"version", "--json"}, &out, &diag, runConfig{
			version:     &parsed,
			getenv:      func(string) string { return "" },
			userHomeDir: func() (string, error) { return home, nil },
		})
		var payload schema.Envelope[schema.VersionData]
		if code != 0 || diag.Len() != 0 || json.Unmarshal(out.Bytes(), &payload) != nil ||
			payload.Schema != "sshc/v1" || payload.Command != "version" || !payload.OK || payload.Data == nil || payload.Data.Name != "sshc" || payload.Data.Version != rawVer {
			t.Fatalf("ver=%s: code=%d out=%q err=%q", rawVer, code, out.String(), diag.String())
		}
	}
}

func TestVersionBuildLdflagsInjection(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "sshc-test-bin")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	buildCmd := exec.Command("go", "build", "-ldflags", "-X github.com/bestony/sshc/internal/version.BuildVersion=1.2.3", "-o", bin, "../../cmd/sshc")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build -ldflags failed: %v\n%s", err, out)
	}
	home := t.TempDir()
	runCmd := exec.Command(bin, "--version", "--json")
	runCmd.Env = append(os.Environ(), "HOME="+home, "USERPROFILE="+home, "XDG_CONFIG_HOME=", "SSHC_OUTPUT=", "SSHC_DEPRECATED=", "SSHC_COMPAT=")
	var stdout, stderr bytes.Buffer
	runCmd.Stdout = &stdout
	runCmd.Stderr = &stderr
	if err := runCmd.Run(); err != nil {
		t.Fatalf("binary run failed: %v stderr=%q", err, stderr.String())
	}
	var payload schema.Envelope[schema.VersionData]
	if stderr.Len() != 0 || json.Unmarshal(stdout.Bytes(), &payload) != nil ||
		payload.Schema != "sshc/v1" || payload.Command != "version" || !payload.OK || payload.Data == nil || payload.Data.Name != "sshc" || payload.Data.Version != "1.2.3" {
		t.Fatalf("unexpected ldflags output: stdout=%q stderr=%q", stdout.String(), stderr.String())
	}
}

func TestAllJSONPathsCarrySchemaAcrossLanguages(t *testing.T) {
	type testCase struct {
		name      string
		args      []string
		extraEnv  map[string]string
		wantCode  int
		wantErr   string
		useLegacy bool
	}
	cases := []testCase{
		{name: "root_help", args: []string{"--json"}, wantCode: 0},
		{name: "version", args: []string{"version", "--json"}, wantCode: 0},
		{name: "settings", args: []string{"settings", "--json"}, wantCode: 0},
		{name: "invalid_usage", args: []string{"--json", "unknown-command"}, wantCode: 2, wantErr: "invalid_usage"},
		{name: "settings_invalid_usage", args: []string{"settings", "extra", "--json"}, wantCode: 2, wantErr: "invalid_usage"},
		{name: "deprecated_option", args: []string{"version", "--json", "--legacy-format", "json"}, extraEnv: map[string]string{"SSHC_DEPRECATED": "error"}, wantCode: 2, wantErr: "deprecated_option", useLegacy: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			messages := map[string]string{}
			for _, lang := range []string{"en", "zh-CN"} {
				env := map[string]string{"SSHC_LANG": lang}
				for k, v := range tc.extraEnv {
					env[k] = v
				}
				var bindings []deprecatedBinding
				if tc.useLegacy {
					bindings = []deprecatedBinding{testLegacyBinding(t, nil)}
				}
				out, diag, code := runIsolated(tc.args, home, env, mustTestVer(t, "1.2.0"), bindings, nil)
				if code != tc.wantCode || diag != "" {
					t.Fatalf("lang=%s: code=%d (want %d) out=%q err=%q", lang, code, tc.wantCode, out, diag)
				}
				var raw map[string]any
				if err := json.Unmarshal([]byte(out), &raw); err != nil {
					t.Fatalf("lang=%s: invalid JSON %q: %v", lang, out, err)
				}
				if raw["schema"] != "sshc/v1" {
					t.Fatalf("lang=%s: schema=%v, want sshc/v1", lang, raw["schema"])
				}
				if tc.wantErr != "" {
					errObj, ok := raw["error"].(map[string]any)
					if !ok || errObj["code"] != tc.wantErr {
						t.Fatalf("lang=%s: error=%v, want code %s", lang, raw["error"], tc.wantErr)
					}
					msg, _ := errObj["message"].(string)
					if msg == "" {
						t.Fatalf("lang=%s: empty error.message", lang)
					}
					messages[lang] = msg
				}
			}
			if tc.wantErr != "" && messages["en"] == messages["zh-CN"] {
				t.Fatalf("error.message was not localized between en and zh-CN: %q", messages["en"])
			}
		})
	}
}

func TestVersionWithoutCheckMakesNoNetworkCall(t *testing.T) {
	home := t.TempDir()
	var netCalls atomic.Int32
	ver := mustTestVer(t, "1.0.0")
	cases := [][]string{
		{"version"},
		{"--version"},
		{"version", "--json"},
		{"--version", "--json"},
		{"version", "--output", "json"},
		{"--version", "--output", "json"},
		{"version", "--help"},
		{"__complete", "version", "--"},
	}
	for _, args := range cases {
		var out, diag bytes.Buffer
		code := runWithConfig(args, &out, &diag, runConfig{
			version:          ver,
			getenv:           mapEnv(map[string]string{"NO_COLOR": "1"}),
			userHomeDir:      func() (string, error) { return home, nil },
			versionCheckOpts: forbidNetworkOpts(t, &netCalls),
		})
		if code != 0 {
			t.Fatalf("args=%v: code=%d out=%q err=%q", args, code, out.String(), diag.String())
		}
		if args[0] == "__complete" {
			if !strings.Contains(out.String(), "--check") {
				t.Fatalf("__complete version -- missing --check: %q", out.String())
			}
			continue
		}
		if diag.Len() != 0 {
			t.Fatalf("args=%v: unexpected stderr %q", args, diag.String())
		}
		if slices.Contains(args, "--json") || slices.Contains(args, "json") {
			var raw struct {
				Data map[string]any `json:"data"`
			}
			if err := json.Unmarshal(out.Bytes(), &raw); err != nil {
				t.Fatalf("args=%v: invalid JSON %q: %v", args, out.String(), err)
			}
			for _, forbidden := range []string{"latest", "update_available", "release_url"} {
				if _, exists := raw.Data[forbidden]; exists {
					t.Fatalf("args=%v: unexpected field %q in non-check output: %q", args, forbidden, out.String())
				}
			}
		}
	}
	if netCalls.Load() != 0 {
		t.Fatalf("expected zero network calls without --check, got %d", netCalls.Load())
	}
}

func TestVersionCheckSuccessCases(t *testing.T) {
	const releaseURL = "https://github.com/bestony/sshc/releases/tag/v1.2.0"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"tag_name":"v1.2.0","html_url":%q,"draft":false,"prerelease":false}`, releaseURL)
	}))
	defer srv.Close()

	home := t.TempDir()
	checkOpts := &version.CheckOptions{EndpointURL: srv.URL}

	cases := []struct {
		name         string
		current      string
		wantAvail    *bool // nil means JSON null
		enStatusText string
		zhStatusText string
		forbidEN     []string
		forbidZH     []string
	}{
		{
			name:         "update_available",
			current:      "1.0.0",
			wantAvail:    boolPtr(true),
			enStatusText: "! Update available (1.0.0 -> 1.2.0)",
			zhStatusText: "! 发现新版本（1.0.0 -> 1.2.0）",
		},
		{
			name:         "same_version",
			current:      "1.2.0",
			wantAvail:    boolPtr(false),
			enStatusText: "✓ Already up to date",
			zhStatusText: "✓ 已是最新版本",
		},
		{
			name:         "ahead_of_latest",
			current:      "1.3.0",
			wantAvail:    boolPtr(false),
			enStatusText: "✓ Already up to date",
			zhStatusText: "✓ 已是最新版本",
		},
		{
			name:         "dev_build",
			current:      "0.0.0-dev",
			wantAvail:    nil,
			enStatusText: "Development build; skipping version comparison",
			zhStatusText: "开发版；跳过版本比较",
			forbidEN:     []string{"Update available", "Already up to date"},
			forbidZH:     []string{"发现新版本", "已是最新版本"},
		},
		{
			name:         "dev_build_with_meta",
			current:      "0.0.0-dev+abc123",
			wantAvail:    nil,
			enStatusText: "Development build; skipping version comparison",
			zhStatusText: "开发版；跳过版本比较",
			forbidEN:     []string{"Update available", "Already up to date"},
			forbidZH:     []string{"发现新版本", "已是最新版本"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ver := mustTestVer(t, tc.current)

			// Text mode: English & Simplified Chinese, colorless & forced color.
			for _, lang := range []string{"en", "zh-CN"} {
				wantStatus := tc.enStatusText
				forbid := tc.forbidEN
				if lang == "zh-CN" {
					wantStatus = tc.zhStatusText
					forbid = tc.forbidZH
				}

				// Colorless (NO_COLOR=1)
				var outBuf, diagBuf bytes.Buffer
				code := runWithConfig([]string{"version", "--check"}, &outBuf, &diagBuf, runConfig{
					version:          ver,
					getenv:           mapEnv(map[string]string{"SSHC_LANG": lang, "NO_COLOR": "1"}),
					userHomeDir:      func() (string, error) { return home, nil },
					versionCheckOpts: checkOpts,
				})
				out, diag := outBuf.String(), diagBuf.String()
				if code != 0 || diag != "" {
					t.Fatalf("text colorless lang=%s: code=%d out=%q err=%q", lang, code, out, diag)
				}
				if strings.Contains(out, "\x1b") {
					t.Fatalf("text colorless lang=%s contained ANSI: %q", lang, out)
				}
				for _, want := range []string{tc.current, "1.2.0", wantStatus, releaseURL} {
					if !strings.Contains(out, want) {
						t.Fatalf("text lang=%s missing %q in:\n%s", lang, want, out)
					}
				}
				for _, bad := range forbid {
					if strings.Contains(out, bad) {
						t.Fatalf("text lang=%s unexpectedly contained %q in:\n%s", lang, bad, out)
					}
				}

				// Colored (--color=always) preserves complete text once ANSI is stripped.
				outBuf.Reset()
				diagBuf.Reset()
				code = runWithConfig([]string{"version", "--check", "--color=always"}, &outBuf, &diagBuf, runConfig{
					version:          ver,
					getenv:           mapEnv(map[string]string{"SSHC_LANG": lang, "TERM": "xterm-256color"}),
					userHomeDir:      func() (string, error) { return home, nil },
					versionCheckOpts: checkOpts,
				})
				if code != 0 || diagBuf.Len() != 0 {
					t.Fatalf("text colored lang=%s: code=%d err=%q", lang, code, diagBuf.String())
				}
				if !strings.Contains(outBuf.String(), "\x1b") {
					t.Fatalf("text colored lang=%s expected ANSI sequences: %q", lang, outBuf.String())
				}
				if ui.StripANSI(outBuf.String()) != out {
					t.Fatalf("stripped ANSI output differs:\n%q\nvs\n%q", ui.StripANSI(outBuf.String()), out)
				}
			}

			// JSON mode variants: --json, --output json, SSHC_OUTPUT=json, and --color=always.
			jsonVariants := []struct {
				args []string
				env  map[string]string
			}{
				{args: []string{"version", "--check", "--json"}},
				{args: []string{"version", "--check", "--output", "json"}},
				{args: []string{"version", "--check"}, env: map[string]string{"SSHC_OUTPUT": "json"}},
				{args: []string{"version", "--check", "--json", "--color=always"}, env: map[string]string{"CLICOLOR_FORCE": "1"}},
			}
			for _, jv := range jsonVariants {
				var outBuf, diagBuf bytes.Buffer
				code := runWithConfig(jv.args, &outBuf, &diagBuf, runConfig{
					version:          ver,
					getenv:           mapEnv(jv.env),
					userHomeDir:      func() (string, error) { return home, nil },
					versionCheckOpts: checkOpts,
				})
				out, diag := outBuf.String(), diagBuf.String()
				if code != 0 || diag != "" || strings.Contains(out, "\x1b") {
					t.Fatalf("json args=%v env=%v: code=%d out=%q err=%q", jv.args, jv.env, code, out, diag)
				}
				var envPayload struct {
					Schema   string         `json:"schema"`
					Command  string         `json:"command"`
					OK       bool           `json:"ok"`
					Data     map[string]any `json:"data"`
					Error    any            `json:"error"`
					Warnings []any          `json:"warnings"`
				}
				if err := json.Unmarshal([]byte(out), &envPayload); err != nil {
					t.Fatalf("invalid JSON %q: %v", out, err)
				}
				if envPayload.Schema != "sshc/v1" || envPayload.Command != "version" || !envPayload.OK || envPayload.Error != nil || len(envPayload.Warnings) != 0 {
					t.Fatalf("unexpected envelope: %s", out)
				}
				if envPayload.Data["name"] != "sshc" || envPayload.Data["version"] != tc.current ||
					envPayload.Data["latest"] != "1.2.0" || envPayload.Data["release_url"] != releaseURL {
					t.Fatalf("unexpected data fields: %s", out)
				}
				rawAvail, exists := envPayload.Data["update_available"]
				if !exists {
					t.Fatalf("missing update_available key in %s", out)
				}
				if tc.wantAvail == nil {
					if rawAvail != nil {
						t.Fatalf("dev build update_available = %v (%T), want null", rawAvail, rawAvail)
					}
				} else {
					b, ok := rawAvail.(bool)
					if !ok || b != *tc.wantAvail {
						t.Fatalf("update_available = %v (%T), want %v", rawAvail, rawAvail, *tc.wantAvail)
					}
				}
			}
		})
	}
}

func TestVersionCheckIgnoresDisableSwitches(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, `{"tag_name":"v1.2.0","html_url":"https://github.com/bestony/sshc/releases/tag/v1.2.0"}`)
	}))
	defer srv.Close()

	home := t.TempDir()
	xdgConfig := filepath.Join(home, "xdg-config")
	cfgDir := filepath.Join(xdgConfig, "sshc")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "config.toml"), []byte("update_check = false\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	ver := mustTestVer(t, "1.0.0")
	checkOpts := &version.CheckOptions{EndpointURL: srv.URL}

	// 1. Only SSHC_NO_UPDATE_CHECK=1 (no config.toml): clean check, exit 0, empty stderr & warnings.
	emptyHome := t.TempDir()
	var out, diag bytes.Buffer
	code := runWithConfig([]string{"version", "--check", "--json"}, &out, &diag, runConfig{
		version:          ver,
		getenv:           mapEnv(map[string]string{"SSHC_NO_UPDATE_CHECK": "1"}),
		userHomeDir:      func() (string, error) { return emptyHome, nil },
		versionCheckOpts: checkOpts,
	})
	if code != 0 || diag.Len() != 0 || !strings.Contains(out.String(), `"update_available":true`) || !strings.Contains(out.String(), `"warnings":[]`) {
		t.Fatalf("SSHC_NO_UPDATE_CHECK=1 json: code=%d out=%q err=%q", code, out.String(), diag.String())
	}

	// 2. Both SSHC_NO_UPDATE_CHECK=1 and config.toml update_check = false: check still executes
	// with zero config warnings (update_check is now an active setting), no duplicate stderr reminder,
	// and zero cache writes.
	env := map[string]string{
		"XDG_CONFIG_HOME":      xdgConfig,
		"SSHC_NO_UPDATE_CHECK": "1",
		"SSHC_LANG":            "en",
		"NO_COLOR":             "1",
	}

	out.Reset()
	diag.Reset()
	ttyErr := &fakeTermWriter{fd: 910}
	ttyProber := terminal.NewProber(func(fd int) bool { return fd == 910 }, nil, nil, nil)
	code = runWithConfig([]string{"version", "--check"}, &out, ttyErr, runConfig{
		version:          ver,
		getenv:           mapEnv(env),
		userHomeDir:      func() (string, error) { return home, nil },
		versionCheckOpts: checkOpts,
		streamOpts:       ui.StreamOptions{Prober: ttyProber, GOOS: "linux"},
	})
	if code != 0 || !strings.Contains(out.String(), "1.2.0") || ttyErr.Len() != 0 {
		t.Fatalf("text with update_check=false: code=%d out=%q err=%q", code, out.String(), ttyErr.String())
	}
	if _, err := os.Stat(filepath.Join(home, ".local")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("version --check must not write update-check cache under ~/.local")
	}

	out.Reset()
	diag.Reset()
	code = runWithConfig([]string{"version", "--check", "--json"}, &out, &diag, runConfig{
		version:          ver,
		getenv:           mapEnv(env),
		userHomeDir:      func() (string, error) { return home, nil },
		versionCheckOpts: checkOpts,
	})
	var payload schema.Envelope[schema.VersionData]
	if code != 0 || diag.Len() != 0 || json.Unmarshal(out.Bytes(), &payload) != nil ||
		!payload.OK || payload.Data == nil || payload.Data.Latest != "1.2.0" ||
		payload.Data.UpdateAvailable == nil || payload.Data.UpdateAvailable.Value == nil || !*payload.Data.UpdateAvailable.Value ||
		payload.Warnings == nil || len(payload.Warnings) != 0 {
		t.Fatalf("json with update_check=false: code=%d out=%q err=%q", code, out.String(), diag.String())
	}
}

func TestVersionCheckUnreachableAndTimeout(t *testing.T) {
	home := t.TempDir()
	ver := mustTestVer(t, "1.0.0")

	t.Run("transport_error_bilingual_text_and_json", func(t *testing.T) {
		offlineOpts := &version.CheckOptions{
			EndpointURL: "https://api.github.com/repos/bestony/sshc/releases/latest",
			HTTPClient: &http.Client{
				Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
					return nil, errors.New("dial tcp: network is unreachable")
				}),
			},
		}

		// Text mode EN & ZH (colorless and colored).
		for _, tc := range []struct {
			lang string
			want string
		}{
			{"en", "Unable to reach GitHub release API"},
			{"zh-CN", "无法连接 GitHub 发布接口"},
		} {
			var out, diag bytes.Buffer
			code := runWithConfig([]string{"version", "--check"}, &out, &diag, runConfig{
				version:          ver,
				getenv:           mapEnv(map[string]string{"SSHC_LANG": tc.lang, "NO_COLOR": "1"}),
				userHomeDir:      func() (string, error) { return home, nil },
				versionCheckOpts: offlineOpts,
			})
			if code != 10 || out.Len() != 0 || !strings.Contains(diag.String(), "✗") || !strings.Contains(diag.String(), tc.want) || strings.Contains(diag.String(), "\x1b") {
				t.Fatalf("text lang=%s: code=%d out=%q err=%q", tc.lang, code, out.String(), diag.String())
			}
		}

		// JSON mode (--json, --output json, SSHC_OUTPUT=json).
		for _, tc := range []struct {
			args []string
			env  map[string]string
		}{
			{args: []string{"version", "--check", "--json"}, env: map[string]string{"SSHC_LANG": "en"}},
			{args: []string{"version", "--check", "--output", "json"}, env: map[string]string{"SSHC_LANG": "zh-CN"}},
			{args: []string{"version", "--check"}, env: map[string]string{"SSHC_OUTPUT": "json", "SSHC_LANG": "en", "CLICOLOR_FORCE": "1"}},
		} {
			var out, diag bytes.Buffer
			code := runWithConfig(tc.args, &out, &diag, runConfig{
				version:          ver,
				getenv:           mapEnv(tc.env),
				userHomeDir:      func() (string, error) { return home, nil },
				versionCheckOpts: offlineOpts,
			})
			if code != 10 || diag.Len() != 0 || strings.Contains(out.String(), "\x1b") {
				t.Fatalf("json args=%v: code=%d out=%q err=%q", tc.args, code, out.String(), diag.String())
			}
			var payload schema.Envelope[struct{}]
			if err := json.Unmarshal(out.Bytes(), &payload); err != nil {
				t.Fatalf("invalid JSON %q: %v", out.String(), err)
			}
			if payload.Schema != "sshc/v1" || payload.Command != "version" || payload.OK || payload.Data != nil ||
				payload.Error == nil || payload.Error.Code != "unreachable" || payload.Error.Message == "" || payload.Warnings == nil {
				t.Fatalf("unexpected error envelope: %s", out.String())
			}
		}
	})

	t.Run("closed_port_exits_10_within_5s", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		closedAddr := ln.Addr().String()
		_ = ln.Close()

		start := time.Now()
		var out, diag bytes.Buffer
		code := runWithConfig([]string{"version", "--check", "--json"}, &out, &diag, runConfig{
			version:     ver,
			getenv:      mapEnv(nil),
			userHomeDir: func() (string, error) { return home, nil },
			versionCheckOpts: &version.CheckOptions{
				EndpointURL: "http://" + closedAddr + "/repos/bestony/sshc/releases/latest",
			},
		})
		elapsed := time.Since(start)
		if code != 10 || diag.Len() != 0 || !strings.Contains(out.String(), `"code":"unreachable"`) {
			t.Fatalf("closed port: code=%d out=%q err=%q", code, out.String(), diag.String())
		}
		if elapsed > 5*time.Second {
			t.Fatalf("closed port exceeded 5s: %v", elapsed)
		}
	})

	t.Run("hanging_server_real_5s_default_timeout_exits_10", func(t *testing.T) {
		t.Parallel()
		done := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-done:
			}
		}))
		defer func() {
			close(done)
			srv.Close()
		}()

		start := time.Now()
		var out, diag bytes.Buffer
		code := runWithConfig([]string{"version", "--check", "--json"}, &out, &diag, runConfig{
			version:          ver,
			getenv:           mapEnv(nil),
			userHomeDir:      func() (string, error) { return home, nil },
			versionCheckOpts: &version.CheckOptions{EndpointURL: srv.URL}, // uses DefaultCheckTimeout (5s)
		})
		elapsed := time.Since(start)
		if code != 10 || diag.Len() != 0 || !strings.Contains(out.String(), `"code":"unreachable"`) {
			t.Fatalf("hanging server: code=%d out=%q err=%q", code, out.String(), diag.String())
		}
		if elapsed < 4*time.Second || elapsed > 6500*time.Millisecond {
			t.Fatalf("expected ~5s default timeout, elapsed=%v", elapsed)
		}
	})
}

func TestVersionCheckUpdateCheckFailed(t *testing.T) {
	home := t.TempDir()
	ver := mustTestVer(t, "1.0.0")

	cases := []struct {
		name       string
		statusCode int
		body       string
	}{
		{"http_403", http.StatusForbidden, `{"message":"API rate limit exceeded"}`},
		{"http_404", http.StatusNotFound, `{"message":"Not Found"}`},
		{"http_500", http.StatusInternalServerError, `server error`},
		{"invalid_json", http.StatusOK, `{bad json`},
		{"draft_release", http.StatusOK, `{"tag_name":"v1.2.0","html_url":"https://github.com/bestony/sshc/releases/tag/v1.2.0","draft":true}`},
		{"prerelease_flag", http.StatusOK, `{"tag_name":"v1.2.0","html_url":"https://github.com/bestony/sshc/releases/tag/v1.2.0","prerelease":true}`},
		{"prerelease_tag", http.StatusOK, `{"tag_name":"v1.2.0-rc.1","html_url":"https://github.com/bestony/sshc/releases/tag/v1.2.0-rc.1"}`},
		{"invalid_url", http.StatusOK, `{"tag_name":"v1.2.0","html_url":"javascript:alert(1)"}`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.statusCode)
				_, _ = fmt.Fprint(w, tc.body)
			}))
			defer srv.Close()

			checkOpts := &version.CheckOptions{EndpointURL: srv.URL}
			for _, lang := range []string{"en", "zh-CN"} {
				// Text mode
				var out, diag bytes.Buffer
				code := runWithConfig([]string{"version", "--check"}, &out, &diag, runConfig{
					version:          ver,
					getenv:           mapEnv(map[string]string{"SSHC_LANG": lang, "NO_COLOR": "1"}),
					userHomeDir:      func() (string, error) { return home, nil },
					versionCheckOpts: checkOpts,
				})
				if code != 1 || out.Len() != 0 || !strings.Contains(diag.String(), "✗") || strings.Contains(diag.String(), "\x1b") {
					t.Fatalf("text lang=%s: code=%d out=%q err=%q", lang, code, out.String(), diag.String())
				}

				// JSON mode
				out.Reset()
				diag.Reset()
				code = runWithConfig([]string{"version", "--check", "--json"}, &out, &diag, runConfig{
					version:          ver,
					getenv:           mapEnv(map[string]string{"SSHC_LANG": lang}),
					userHomeDir:      func() (string, error) { return home, nil },
					versionCheckOpts: checkOpts,
				})
				var payload schema.Envelope[struct{}]
				if code != 1 || diag.Len() != 0 || json.Unmarshal(out.Bytes(), &payload) != nil ||
					payload.Schema != "sshc/v1" || payload.Command != "version" || payload.OK || payload.Data != nil ||
					payload.Error == nil || payload.Error.Code != "update_check_failed" || payload.Error.Message == "" || payload.Warnings == nil {
					t.Fatalf("json lang=%s: code=%d out=%q err=%q", lang, code, out.String(), diag.String())
				}
			}
		})
	}
}

func TestVersionCheckReadOnlyAndWithoutSSH(t *testing.T) {
	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, `{"tag_name":"v1.2.0","html_url":"https://github.com/bestony/sshc/releases/tag/v1.2.0"}`)
	}))
	defer okSrv.Close()

	badSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer badSrv.Close()

	offlineOpts := &version.CheckOptions{
		EndpointURL: "https://api.github.com/repos/bestony/sshc/releases/latest",
		HTTPClient: &http.Client{
			Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
				return nil, errors.New("offline")
			}),
		},
	}

	home := t.TempDir()
	xdgConfig := filepath.Join(home, "xdg-config")
	xdgState := filepath.Join(home, "xdg-state")
	env := map[string]string{
		"PATH":            home, // no ssh binary
		"XDG_CONFIG_HOME": xdgConfig,
		"XDG_STATE_HOME":  xdgState,
		"NO_COLOR":        "1",
	}
	ver := mustTestVer(t, "1.0.0")

	// Empty home: success, unreachable, and update_check_failed must create zero files/dirs.
	for _, tc := range []struct {
		opts     *version.CheckOptions
		wantCode int
	}{
		{&version.CheckOptions{EndpointURL: okSrv.URL}, 0},
		{offlineOpts, 10},
		{&version.CheckOptions{EndpointURL: badSrv.URL}, 1},
	} {
		var out, diag bytes.Buffer
		code := runWithConfig([]string{"version", "--check", "--json"}, &out, &diag, runConfig{
			version:          ver,
			getenv:           mapEnv(env),
			userHomeDir:      func() (string, error) { return home, nil },
			versionCheckOpts: tc.opts,
		})
		if code != tc.wantCode || diag.Len() != 0 {
			t.Fatalf("wantCode=%d: got code=%d out=%q err=%q", tc.wantCode, code, out.String(), diag.String())
		}
	}
	if entries, err := os.ReadDir(home); err != nil || len(entries) != 0 {
		t.Fatalf("empty home modified: entries=%v err=%v", entries, err)
	}

	// Existing ~/.ssh/config with UTF-8 BOM, mixed CRLF/LF, read-only mode, and symlink target remains byte-identical.
	sshDir := filepath.Join(home, ".ssh")
	if err := os.Mkdir(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(sshDir, "target_config")
	raw := []byte("\xef\xbb\xbfHost demo\r\n  HostName 10.0.0.1\n")
	if err := os.WriteFile(target, raw, 0o400); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(sshDir, "config")
	linked := true
	if err := os.Symlink(target, cfgPath); err != nil {
		linked = false
		if err := os.WriteFile(cfgPath, raw, 0o400); err != nil {
			t.Fatal(err)
		}
	}
	beforeInfo, err := os.Stat(cfgPath)
	if err != nil {
		t.Fatal(err)
	}

	var out, diag bytes.Buffer
	code := runWithConfig([]string{"version", "--check", "--json"}, &out, &diag, runConfig{
		version:          ver,
		getenv:           mapEnv(env),
		userHomeDir:      func() (string, error) { return home, nil },
		versionCheckOpts: &version.CheckOptions{EndpointURL: okSrv.URL},
	})
	if code != 0 || diag.Len() != 0 {
		t.Fatalf("version --check with ssh config: code=%d err=%q", code, diag.String())
	}
	afterInfo, err := os.Stat(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(cfgPath)
	if err != nil || !bytes.Equal(raw, got) || beforeInfo.Mode() != afterInfo.Mode() {
		t.Fatalf("ssh config altered: err=%v mode %v->%v", err, beforeInfo.Mode(), afterInfo.Mode())
	}
	if linked {
		if lt, err := os.Readlink(cfgPath); err != nil || lt != target {
			t.Fatalf("symlink altered: %q err=%v", lt, err)
		}
	}
	if _, err := os.Stat(xdgConfig); !os.IsNotExist(err) {
		t.Fatalf("XDG_CONFIG_HOME unexpectedly created: %v", err)
	}
	if _, err := os.Stat(xdgState); !os.IsNotExist(err) {
		t.Fatalf("XDG_STATE_HOME unexpectedly created: %v", err)
	}

	// On Unix, overly-permissive ~/.ssh/config emits stderr warning without altering JSON stdout or exit code.
	if runtime.GOOS != "windows" {
		if err := os.Chmod(target, 0o666); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(target, 0o600) })
		var outW, diagW bytes.Buffer
		codeW := runWithConfig([]string{"version", "--check", "--json"}, &outW, &diagW, runConfig{
			version:          ver,
			getenv:           mapEnv(env),
			userHomeDir:      func() (string, error) { return home, nil },
			versionCheckOpts: &version.CheckOptions{EndpointURL: okSrv.URL},
		})
		if codeW != 0 || outW.String() != out.String() || !strings.Contains(diagW.String(), "!") || !strings.Contains(diagW.String(), "chmod") {
			t.Fatalf("permissive config: code=%d out=%q diag=%q", codeW, outW.String(), diagW.String())
		}
	}
}

func TestVersionCheckInstallScriptUpgradeHint(t *testing.T) {
	const releaseURL = "https://github.com/bestony/sshc/releases/tag/v1.2.0"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintf(w, `{"tag_name":"v1.2.0","html_url":%q,"draft":false,"prerelease":false}`, releaseURL)
	}))
	defer srv.Close()

	ver := mustTestVer(t, "1.0.0")
	checkOpts := &version.CheckOptions{EndpointURL: srv.URL}

	cases := []struct {
		name    string
		goos    string
		binPath string
		wantCmd string
	}{
		{
			name:    "unix_install_sh",
			goos:    "linux",
			binPath: "/home/alice/.local/bin/sshc",
			wantCmd: version.UnixInstallUpgradeCommand,
		},
		{
			name:    "windows_install_ps1",
			goos:    "windows",
			binPath: `C:\Users\Alice\AppData\Local\Programs\sshc\bin\sshc.exe`,
			wantCmd: version.WindowsInstallUpgradeCommand,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			stateDir := filepath.Join(home, ".local", "state", "sshc")
			if err := safewrite.EnsurePrivateDir(stateDir); err != nil {
				t.Fatal(err)
			}
			recBytes, err := json.Marshal(map[string]any{
				"schema_version": 1,
				"version":        "1.0.0",
				"binary_path":    tc.binPath,
			})
			if err != nil {
				t.Fatal(err)
			}
			bomCRLF := append([]byte{0xEF, 0xBB, 0xBF}, append(recBytes, '\r', '\n')...)
			tmp, err := safewrite.StagePrivate(stateDir, bomCRLF)
			if err != nil {
				t.Fatal(err)
			}
			recPath := filepath.Join(stateDir, "install.json")
			if err := safewrite.ReplaceFile(tmp, recPath, false); err != nil {
				t.Fatal(err)
			}

			for _, lang := range []string{"en", "zh-CN"} {
				var out, diag bytes.Buffer
				code := runWithConfig([]string{"version", "--check"}, &out, &diag, runConfig{
					version:          ver,
					streamOpts:       ui.StreamOptions{GOOS: tc.goos},
					getenv:           mapEnv(map[string]string{"SSHC_LANG": lang, "NO_COLOR": "1"}),
					userHomeDir:      func() (string, error) { return home, nil },
					versionCheckOpts: checkOpts,
					updateCheckExe:   func() (string, error) { return tc.binPath, nil },
				})
				if code != 0 || diag.Len() != 0 {
					t.Fatalf("lang=%s code=%d err=%q", lang, code, diag.String())
				}
				if !strings.Contains(out.String(), tc.wantCmd) {
					t.Fatalf("lang=%s missing upgrade command %q in:\n%s", lang, tc.wantCmd, out.String())
				}
				wantLabel := "Upgrade:"
				if lang == "zh-CN" {
					wantLabel = "升级命令:"
				}
				if !strings.Contains(out.String(), wantLabel) {
					t.Fatalf("lang=%s missing label %q in:\n%s", lang, wantLabel, out.String())
				}
			}

			// JSON output must remain strictly unchanged (sshc/v1 contract).
			var jsonOut, jsonErr bytes.Buffer
			code := runWithConfig([]string{"version", "--check", "--json"}, &jsonOut, &jsonErr, runConfig{
				version:          ver,
				streamOpts:       ui.StreamOptions{GOOS: tc.goos},
				getenv:           mapEnv(map[string]string{"SSHC_LANG": "en", "NO_COLOR": "1"}),
				userHomeDir:      func() (string, error) { return home, nil },
				versionCheckOpts: checkOpts,
				updateCheckExe:   func() (string, error) { return tc.binPath, nil },
			})
			if code != 0 || jsonErr.Len() != 0 {
				t.Fatalf("json code=%d err=%q", code, jsonErr.String())
			}
			var envPayload struct {
				Schema string         `json:"schema"`
				OK     bool           `json:"ok"`
				Data   map[string]any `json:"data"`
			}
			if err := json.Unmarshal(jsonOut.Bytes(), &envPayload); err != nil {
				t.Fatalf("invalid json: %v", err)
			}
			if envPayload.Schema != "sshc/v1" || !envPayload.OK || len(envPayload.Data) != 5 {
				t.Fatalf("unexpected json payload: %s", jsonOut.String())
			}
		})
	}
}

func boolPtr(v bool) *bool { return &v }
