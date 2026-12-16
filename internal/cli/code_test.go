package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/bestony/sshc/internal/connect"
	"github.com/bestony/sshc/internal/schema"
	"github.com/bestony/sshc/internal/ui"
)

func runCLIWithRC(args []string, rc runConfig) (string, string, int) {
	var out, errBuf bytes.Buffer
	code := runWithConfig(args, &out, &errBuf, rc)
	return out.String(), errBuf.String(), code
}

func TestCodeCommandTextJSONBilingualAndColor(t *testing.T) {
	home := isolateCleanEnv(t)
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(sshDir, "config")
	if err := os.WriteFile(cfgPath, []byte("Host web-1\n  HostName 10.0.0.1\n  User deploy\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	fakeCodeBin := "/usr/bin/code"
	if runtime.GOOS == "windows" {
		fakeCodeBin = `C:\Program Files\Microsoft VS Code\bin\code.cmd`
	}
	var captured connect.CodePlan
	baseRC := func() runConfig {
		return runConfig{
			lookPath: func(bin string) (string, error) {
				// Intentionally omit "ssh" to prove `sshc code` works without ssh in PATH.
				if bin == "code" || bin == "code.cmd" || bin == "code.exe" {
					return fakeCodeBin, nil
				}
				return "", exec.ErrNotFound
			},
			launchCode: func(plan connect.CodePlan) error {
				captured = plan
				return nil
			},
		}
	}

	// 1. Default session (no path), English & Chinese, color & NO_COLOR
	for _, tc := range []struct {
		lang       string
		wantSubstr string
	}{
		{"en", "Opened web-1 in VS Code (ssh-remote+web-1)"},
		{"zh-CN", "已在 VS Code 中打开 web-1（ssh-remote+web-1）"},
	} {
		t.Setenv("SSHC_LANG", tc.lang)
		t.Setenv("NO_COLOR", "1")
		out, diag, code := runCLIWithRC([]string{"code", "web-1"}, baseRC())
		if code != 0 || diag != "" || strings.Contains(out, "\x1b") || !strings.Contains(out, ui.SymbolSuccess) || !strings.Contains(out, tc.wantSubstr) {
			t.Fatalf("code text (%s): code=%d out=%q diag=%q", tc.lang, code, out, diag)
		}
		if captured.HasPath || !reflect.DeepEqual(captured.Launch.Args, []string{"--remote", "ssh-remote+web-1"}) {
			t.Fatalf("unexpected plan: %+v", captured)
		}

		// Forced color adds ANSI and stripping ANSI matches plain text.
		t.Setenv("NO_COLOR", "")
		cOut, cDiag, cCode := runCLIWithRC([]string{"code", "web-1", "--color=always"}, baseRC())
		if cCode != 0 || cDiag != "" || !strings.Contains(cOut, "\x1b") || ui.StripANSI(cOut) != out {
			t.Fatalf("code color (%s): code=%d cOut=%q out=%q diag=%q", tc.lang, cCode, cOut, out, cDiag)
		}

		// --color=never overrides CLICOLOR_FORCE=1
		t.Setenv("CLICOLOR_FORCE", "1")
		nOut, nDiag, nCode := runCLIWithRC([]string{"code", "web-1", "--color=never"}, baseRC())
		if nCode != 0 || nDiag != "" || strings.Contains(nOut, "\x1b") || nOut != out {
			t.Fatalf("code --color=never (%s): code=%d nOut=%q diag=%q", tc.lang, nCode, nOut, nDiag)
		}
		t.Setenv("CLICOLOR_FORCE", "")
	}

	// 2. Remote paths with spaces and tilde
	t.Setenv("SSHC_LANG", "en")
	t.Setenv("NO_COLOR", "1")
	for _, rp := range []string{"/srv/app", "/var/www/my app", "~/proj"} {
		out, diag, code := runCLIWithRC([]string{"code", "web-1", rp}, baseRC())
		if code != 0 || diag != "" || !strings.Contains(out, rp) {
			t.Fatalf("code path=%q: code=%d out=%q diag=%q", rp, code, out, diag)
		}
		if !captured.HasPath || captured.Path != rp || !reflect.DeepEqual(captured.Launch.Args, []string{"--remote", "ssh-remote+web-1", rp}) {
			t.Fatalf("code path=%q plan=%+v", rp, captured)
		}
	}

	// 3. JSON mode via --json, --output json, and SSHC_OUTPUT=json (strictly ANSI-free even with --color=always / CLICOLOR_FORCE=1)
	jsonCalls := []struct {
		envOut string
		args   []string
		wantRP *string
	}{
		{"", []string{"code", "web-1", "--json", "--color=always"}, nil},
		{"", []string{"code", "web-1", "/srv/app", "--output", "json"}, ptrString("/srv/app")},
		{"json", []string{"code", "web-1"}, nil},
	}
	for _, jc := range jsonCalls {
		t.Setenv("SSHC_OUTPUT", jc.envOut)
		t.Setenv("CLICOLOR_FORCE", "1")
		out, diag, code := runCLIWithRC(jc.args, baseRC())
		if code != 0 || diag != "" || strings.Contains(out, "\x1b") {
			t.Fatalf("code json (%v): code=%d out=%q diag=%q", jc.args, code, out, diag)
		}
		var env schema.Envelope[schema.CodeData]
		if err := json.Unmarshal([]byte(out), &env); err != nil {
			t.Fatalf("unmarshal code json: %v (%q)", err, out)
		}
		if env.Schema != "sshc/v1" || env.Command != "code" || !env.OK || env.Data == nil || env.Error != nil || env.Warnings == nil || len(env.Warnings) != 0 {
			t.Fatalf("unexpected envelope: %+v", env)
		}
		if env.Data.Alias != "web-1" || env.Data.Remote != "ssh-remote+web-1" || env.Data.Executable != fakeCodeBin || env.Data.Command == "" {
			t.Fatalf("unexpected CodeData: %+v", env.Data)
		}
		if jc.wantRP == nil {
			if env.Data.Path != nil || !reflect.DeepEqual(env.Data.Argv, []string{fakeCodeBin, "--remote", "ssh-remote+web-1"}) {
				t.Fatalf("expected nil path, got %+v", env.Data)
			}
		} else {
			if env.Data.Path == nil || *env.Data.Path != *jc.wantRP || !reflect.DeepEqual(env.Data.Argv, []string{fakeCodeBin, "--remote", "ssh-remote+web-1", *jc.wantRP}) {
				t.Fatalf("expected path %q, got %+v", *jc.wantRP, env.Data)
			}
		}
	}
	t.Setenv("SSHC_OUTPUT", "")
	t.Setenv("CLICOLOR_FORCE", "")
}

func TestCodeCommandWarningsAndErrors(t *testing.T) {
	home := isolateCleanEnv(t)
	dir := t.TempDir()
	customCfg := filepath.Join(dir, "custom config")
	cfgBody := "# sshc: knock=tcp:7000,udp:8000\nHost knock-dev\n  HostName 10.0.0.9\n  ProxyCommand sshc proxy %n %h %p\n" +
		"Host web-1\n  HostName 10.0.0.1\n" +
		"Host dup\n  HostName 10.0.0.2\n" +
		"Host dup\n  HostName 10.0.0.3\n" +
		"Host *\n  User nobody\n"
	if err := os.WriteFile(customCfg, []byte(cfgBody), 0o600); err != nil {
		t.Fatal(err)
	}

	okCodeRC := func(goos string, hasSSHC bool) runConfig {
		return runConfig{
			streamOpts: ui.StreamOptions{GOOS: goos},
			lookPath: func(bin string) (string, error) {
				if bin == "code" || bin == "code.cmd" || bin == "code.exe" {
					return "/usr/bin/code", nil
				}
				if hasSSHC && (bin == "sshc" || bin == "sshc.exe") {
					return "/usr/local/bin/sshc", nil
				}
				return "", exec.ErrNotFound
			},
			launchCode: func(connect.CodePlan) error { return nil },
		}
	}

	// 1. Non-fatal warnings: custom config + knock host without sshc in PATH
	t.Setenv("SSHC_LANG", "en")
	t.Setenv("NO_COLOR", "1")
	out, diag, code := runCLIWithRC([]string{"--config", customCfg, "code", "knock-dev"}, okCodeRC("linux", false))
	if code != 0 || !strings.Contains(out, "Opened knock-dev") ||
		!strings.Contains(diag, ui.SymbolWarning) ||
		!strings.Contains(diag, "remote.SSH.configFile") ||
		!strings.Contains(diag, "sshc was not found in PATH") {
		t.Fatalf("text warnings mismatch: code=%d out=%q diag=%q", code, out, diag)
	}

	// JSON mode routes both warnings to top-level warnings array with empty stderr.
	jOut, jDiag, jCode := runCLIWithRC([]string{"--config", customCfg, "code", "knock-dev", "--json"}, okCodeRC("linux", false))
	if jCode != 0 || jDiag != "" {
		t.Fatalf("json warnings mismatch: code=%d out=%q diag=%q", jCode, jOut, jDiag)
	}
	var warnEnv schema.Envelope[schema.CodeData]
	if err := json.Unmarshal([]byte(jOut), &warnEnv); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	var wCodes []string
	for _, w := range warnEnv.Warnings {
		wCodes = append(wCodes, w.Code)
	}
	if !slices.Contains(wCodes, "custom_config_not_passed_to_vscode") || !slices.Contains(wCodes, "sshc_not_in_path") {
		t.Fatalf("expected both warning codes, got %+v", warnEnv.Warnings)
	}

	// SSHC_CONFIG also triggers custom_config_not_passed_to_vscode; with sshc in PATH, sshc_not_in_path disappears.
	t.Setenv("SSHC_CONFIG", customCfg)
	jOut2, jDiag2, jCode2 := runCLIWithRC([]string{"code", "knock-dev", "--json"}, okCodeRC("linux", true))
	if jCode2 != 0 || jDiag2 != "" {
		t.Fatalf("env config json: code=%d out=%q diag=%q", jCode2, jOut2, jDiag2)
	}
	var warnEnv2 schema.Envelope[schema.CodeData]
	_ = json.Unmarshal([]byte(jOut2), &warnEnv2)
	if len(warnEnv2.Warnings) != 1 || warnEnv2.Warnings[0].Code != "custom_config_not_passed_to_vscode" {
		t.Fatalf("expected only custom_config_not_passed_to_vscode, got %+v", warnEnv2.Warnings)
	}
	t.Setenv("SSHC_CONFIG", "")

	// 2. code_not_found (exit 127) across linux/windows/darwin, EN/ZH, text & JSON
	missingRC := func(goos string) runConfig {
		return runConfig{
			streamOpts: ui.StreamOptions{GOOS: goos},
			lookPath:   func(string) (string, error) { return "", exec.ErrNotFound },
		}
	}
	for _, tc := range []struct {
		goos     string
		lang     string
		wantHint string
	}{
		{"linux", "en", "Install VS Code"},
		{"linux", "zh-CN", "安装 VS Code"},
		{"windows", "en", "PATH"},
		{"darwin", "en", "Shell Command: Install 'code' command in PATH"},
		{"darwin", "zh-CN", "Shell Command: Install 'code' command in PATH"},
	} {
		t.Setenv("SSHC_LANG", tc.lang)
		tOut, tDiag, tCode := runCLIWithRC([]string{"--config", customCfg, "code", "web-1"}, missingRC(tc.goos))
		if tCode != 127 || tOut != "" || !strings.Contains(tDiag, ui.SymbolError) || !strings.Contains(tDiag, tc.wantHint) {
			t.Errorf("code_not_found text (%s/%s): code=%d out=%q diag=%q", tc.goos, tc.lang, tCode, tOut, tDiag)
		}
		jOut, jDiag, jCode := runCLIWithRC([]string{"--config", customCfg, "code", "web-1", "/srv/app", "--json"}, missingRC(tc.goos))
		if jCode != 127 || jDiag != "" || strings.Contains(jOut, "\x1b") {
			t.Errorf("code_not_found json (%s/%s): code=%d out=%q diag=%q", tc.goos, tc.lang, jCode, jOut, jDiag)
		}
		var errEnv schema.Envelope[struct{}]
		if err := json.Unmarshal([]byte(jOut), &errEnv); err != nil ||
			errEnv.Schema != "sshc/v1" || errEnv.Command != "code" || errEnv.OK || errEnv.Data != nil ||
			errEnv.Error == nil || errEnv.Error.Code != "code_not_found" || !strings.Contains(errEnv.Error.Message, tc.wantHint) ||
			errEnv.Warnings == nil {
			t.Errorf("code_not_found json envelope (%s/%s): %q", tc.goos, tc.lang, jOut)
		}
	}

	// 3. Invalid usage / invalid value (2), host_not_found / ambiguous_host / read_failed / launch_failed (1)
	badCfg := filepath.Join(dir, "bad.conf")
	if err := os.WriteFile(badCfg, []byte("Host web-1\n  \"unterminated\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	errCases := []struct {
		name     string
		args     []string
		rc       runConfig
		wantCode string
		wantExit int
	}{
		{"missing_alias", []string{"--config", customCfg, "code"}, okCodeRC("linux", true), "invalid_usage", 2},
		{"extra_args", []string{"--config", customCfg, "code", "web-1", "/a", "/b"}, okCodeRC("linux", true), "invalid_usage", 2},
		{"dash_alias", []string{"--config", customCfg, "code", "-bad"}, okCodeRC("linux", true), "invalid_usage", 2},
		{"dash_alias_after_sep", []string{"--config", customCfg, "code", "--", "-bad"}, okCodeRC("linux", true), "invalid_usage", 2},
		{"extra_after_dash", []string{"--config", customCfg, "code", "web-1", "--", "/a", "/b"}, okCodeRC("linux", true), "invalid_usage", 2},
		{"empty_remote_path", []string{"--config", customCfg, "code", "web-1", ""}, okCodeRC("linux", true), "invalid_value", 2},
		{"newline_remote_path", []string{"--config", customCfg, "code", "web-1", "/srv/\napp"}, okCodeRC("linux", true), "invalid_value", 2},
		{"nul_remote_path", []string{"--config", customCfg, "code", "web-1", "/srv/\x00app"}, okCodeRC("linux", true), "invalid_value", 2},
		{"missing_host", []string{"--config", customCfg, "code", "missing"}, okCodeRC("linux", true), "host_not_found", 1},
		{"wildcard_only", []string{"--config", customCfg, "code", "*"}, okCodeRC("linux", true), "host_not_found", 1},
		{"ambiguous_host", []string{"--config", customCfg, "code", "dup"}, okCodeRC("linux", true), "ambiguous_host", 1},
		{"read_failed", []string{"--config", badCfg, "code", "web-1"}, okCodeRC("linux", true), "read_failed", 1},
		{"launch_failed", []string{"--config", customCfg, "code", "web-1"}, func() runConfig {
			rc := okCodeRC("linux", true)
			rc.launchCode = func(connect.CodePlan) error {
				return &connect.Failure{Code: "launch_failed", Detail: "code exited 1"}
			}
			return rc
		}(), "launch_failed", 1},
	}

	t.Setenv("SSHC_LANG", "en")
	for _, tc := range errCases {
		t.Run(tc.name, func(t *testing.T) {
			called := false
			rc := tc.rc
			if tc.wantCode != "launch_failed" {
				rc.launchCode = func(connect.CodePlan) error {
					called = true
					return nil
				}
			}
			// Text mode
			tOut, tDiag, tExit := runCLIWithRC(tc.args, rc)
			if tExit != tc.wantExit || tOut != "" || !strings.Contains(tDiag, ui.SymbolError) {
				t.Fatalf("text: exit=%d (want %d) out=%q diag=%q", tExit, tc.wantExit, tOut, tDiag)
			}
			if tc.wantCode == "ambiguous_host" && (!strings.Contains(tDiag, ":7") || !strings.Contains(tDiag, ":9")) {
				t.Fatalf("ambiguous_host missing line numbers: %q", tDiag)
			}
			// JSON mode
			jArgs := append(append([]string(nil), tc.args...), "--json")
			if tc.name == "dash_alias_after_sep" || tc.name == "extra_after_dash" {
				jArgs = append([]string{"--json"}, tc.args...)
			}
			jOut, jDiag, jExit := runCLIWithRC(jArgs, rc)
			if jExit != tc.wantExit || jDiag != "" {
				t.Fatalf("json: exit=%d (want %d) out=%q diag=%q", jExit, tc.wantExit, jOut, jDiag)
			}
			var errEnv schema.Envelope[struct{}]
			if err := json.Unmarshal([]byte(jOut), &errEnv); err != nil ||
				errEnv.Command != "code" || errEnv.OK || errEnv.Data != nil ||
				errEnv.Error == nil || errEnv.Error.Code != tc.wantCode {
				t.Fatalf("json envelope mismatch: %q", jOut)
			}
			if called {
				t.Fatalf("code launcher must not be invoked on %s", tc.name)
			}
		})
	}

	// Verify no ~/.ssh, ~/.config/sshc, or ~/.local/state/sshc created.
	if entries, err := os.ReadDir(home); err != nil || len(entries) != 0 {
		t.Fatalf("unexpected files created in HOME: %v %v", entries, err)
	}
}

func TestCodeCommandReadOnlyAndUnixPermissionWarning(t *testing.T) {
	home := isolateCleanEnv(t)
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(home, "match_exec_ran")
	raw := append([]byte{0xEF, 0xBB, 0xBF}, []byte(
		"Match exec \"touch "+marker+"\"\r\n"+
			"  User evil\r\n"+
			"Host web-1\n"+
			"  HostName 10.0.0.1\r\n",
	)...)
	realCfg := filepath.Join(sshDir, "real_config")
	if err := os.WriteFile(realCfg, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(sshDir, "config")
	linked := false
	if err := os.Symlink(realCfg, cfgPath); err == nil {
		linked = true
	} else {
		if err := os.WriteFile(cfgPath, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		realCfg = cfgPath
	}

	rc := runConfig{
		lookPath: func(bin string) (string, error) {
			if bin == "code" || bin == "code.cmd" || bin == "code.exe" {
				return "/usr/bin/code", nil
			}
			return "", exec.ErrNotFound
		},
		launchCode: func(connect.CodePlan) error { return nil },
	}

	out, diag, code := runCLIWithRC([]string{"code", "web-1", "--json"}, rc)
	if code != 0 || diag != "" {
		t.Fatalf("code readonly: code=%d out=%q diag=%q", code, out, diag)
	}
	if after, err := os.ReadFile(realCfg); err != nil || !bytes.Equal(after, raw) {
		t.Fatalf("config modified during sshc code")
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatalf("Match exec ran during sshc code")
	}
	if linked {
		if target, err := os.Readlink(cfgPath); err != nil || target != realCfg {
			t.Fatalf("symlink modified: %q %v", target, err)
		}
	}

	// Unix over-permissive file/dir emits stderr warning with chmod without altering JSON stdout or exit code.
	if runtime.GOOS != "windows" {
		if err := os.Chmod(realCfg, 0o666); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(sshDir, 0o777); err != nil {
			t.Fatal(err)
		}
		wOut, wDiag, wCode := runCLIWithRC([]string{"code", "web-1", "--json"}, rc)
		if wCode != 0 || wOut != out {
			t.Fatalf("permission warning altered code stdout/exit: code=%d out=%q want=%q", wCode, wOut, out)
		}
		if !strings.Contains(wDiag, ui.SymbolWarning) || !strings.Contains(wDiag, "chmod 600") || !strings.Contains(wDiag, "chmod 700") {
			t.Fatalf("expected chmod 600 and chmod 700 warnings on stderr, got %q", wDiag)
		}
		info, _ := os.Stat(realCfg)
		if info.Mode().Perm() != 0o666 {
			t.Fatalf("sshc code modified file permissions: %o", info.Mode().Perm())
		}
	}
}

func ptrString(s string) *string { return &s }
