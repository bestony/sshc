package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/bestony/sshc/internal/schema"
	"github.com/bestony/sshc/internal/version"
)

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
	isolateCleanEnv(t)
	for _, lang := range []string{"en", "zh-CN"} {
		t.Setenv("SSHC_LANG", lang)
		cases := [][]string{
			{"-v"},
			{"version", "extra"},
			{"--version", "extra"},
		}
		for _, args := range cases {
			out, diag, code := invoke(args...)
			if code != 2 || out != "" || diag == "" {
				t.Fatalf("text lang=%s args=%v: code=%d out=%q err=%q", lang, args, code, out, diag)
			}

			for _, jsonArgs := range [][]string{
				append([]string{"--json"}, args...),
				append(append([]string{}, args...), "--json"),
			} {
				out, diag, code = invoke(jsonArgs...)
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
	isolateCleanEnv(t)
	t.Setenv("LC_ALL", "en_US.UTF-8")
	t.Setenv("SSHC_LANG", "zh-CN")
	t.Setenv("NO_COLOR", "1")

	zhOut, zhErr, zhCode := invoke("version", "--help")
	if zhCode != 0 || zhErr != "" || !strings.Contains(zhOut, "显示版本信息") || !strings.Contains(zhOut, "用法: sshc version") || strings.Contains(zhOut, "\x1b") {
		t.Fatalf("zh help: %d %q %q", zhCode, zhOut, zhErr)
	}

	enOut, enErr, enCode := invoke("version", "--help", "--lang", "en")
	if enCode != 0 || enErr != "" || !strings.Contains(enOut, "Show version information") || !strings.Contains(enOut, "Usage: sshc version") || strings.Contains(enOut, "\x1b") {
		t.Fatalf("en help: %d %q %q", enCode, enOut, enErr)
	}

	jsonOut, jsonErr, jsonCode := invoke("version", "--help", "--json")
	var help schema.Envelope[schema.CommandHelpData]
	if jsonCode != 0 || jsonErr != "" || json.Unmarshal([]byte(jsonOut), &help) != nil ||
		help.Schema != "sshc/v1" || help.Command != "help" || !help.OK || help.Data == nil ||
		help.Data.Name != "version" || !strings.Contains(help.Data.Usage, "sshc version") ||
		len(help.Data.Commands) != 0 ||
		!slices.Equal(help.Data.Flags, []string{"--color", "--config", "-h", "--help", "--json", "--lang", "--output", "--schema"}) {
		t.Fatalf("version help json: %d %q %q", jsonCode, jsonOut, jsonErr)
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
