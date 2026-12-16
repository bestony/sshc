package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/bestony/sshc/internal/askpass"
	"github.com/bestony/sshc/internal/schema"
	"github.com/bestony/sshc/internal/ui"
)

var (
	e2eBuildOnce sync.Once
	e2eBinaryDir string
	e2eBinaryBin string
	e2eBuildErr  error
)

func TestMain(m *testing.M) {
	if os.Getenv("SSHC_TEST_ASKPASS_DRIVER") == "1" {
		os.Exit(runAskpassTestDriver())
	}
	code := m.Run()
	if e2eBinaryDir != "" {
		_ = os.RemoveAll(e2eBinaryDir)
	}
	os.Exit(code)
}

func runAskpassTestDriver() int {
	var reader askpass.SecretReader
	if secretFile := os.Getenv("SSHC_TEST_SECRET_FILE"); secretFile != "" {
		reader = askpass.SecretReaderFunc(func(_ context.Context, account string) ([]byte, error) {
			raw, err := os.ReadFile(secretFile)
			if err != nil {
				return nil, err
			}
			var secrets map[string]string
			if err := json.Unmarshal(raw, &secrets); err != nil {
				return nil, err
			}
			val, ok := secrets[account]
			if !ok {
				return nil, askpass.ErrSecretNotFound
			}
			return []byte(val), nil
		})
	}
	return runWithConfig(os.Args[1:], os.Stdout, os.Stderr, runConfig{
		askpassSecretReader: reader,
	})
}

func e2eBinary(t *testing.T) string {
	t.Helper()
	e2eBuildOnce.Do(func() {
		tmpDir, err := os.MkdirTemp("", "sshc-e2e-*")
		if err != nil {
			e2eBuildErr = fmt.Errorf("create temp dir: %w", err)
			return
		}

		binName := "sshc"
		if runtime.GOOS == "windows" {
			binName = "sshc.exe"
		}
		binPath := filepath.Join(tmpDir, binName)

		build := exec.Command("go", "build", "-o", binPath, "../../cmd/sshc")
		if out, err := build.CombinedOutput(); err != nil {
			_ = os.RemoveAll(tmpDir)
			e2eBuildErr = fmt.Errorf("go build ./cmd/sshc failed: %w\n%s", err, string(out))
			return
		}
		e2eBinaryDir = tmpDir
		e2eBinaryBin = binPath
	})
	if e2eBuildErr != nil {
		t.Fatalf("%v", e2eBuildErr)
	}
	return e2eBinaryBin
}

func isolatedSubprocessEnv(t *testing.T, overrides map[string]string) []string {
	t.Helper()
	strip := map[string]bool{
		"NO_COLOR":        true,
		"CLICOLOR_FORCE":  true,
		"FORCE_COLOR":     true,
		"TERM":            true,
		"COLORTERM":       true,
		"TERM_PROGRAM":    true,
		"SSHC_LANG":       true,
		"SSHC_OUTPUT":     true,
		"SSHC_CONFIG":     true,
		"SSHC_DEPRECATED": true,
		"SSHC_COMPAT":     true,
		"LC_ALL":          true,
		"LC_MESSAGES":     true,
		"LANG":            true,
		"XDG_CONFIG_HOME": true,
		"XDG_STATE_HOME":  true,
		"HOME":            true,
		"USERPROFILE":     true,
		"APPDATA":         true,
	}

	var env []string
	for _, kv := range os.Environ() {
		k, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		if strip[strings.ToUpper(k)] {
			continue
		}
		env = append(env, kv)
	}

	home := t.TempDir()
	defaults := map[string]string{
		"HOME":            home,
		"USERPROFILE":     home,
		"XDG_CONFIG_HOME": filepath.Join(home, "xdg-config"),
		"XDG_STATE_HOME":  filepath.Join(home, "xdg-state"),
		"SSHC_LANG":       "en",
	}
	for k, v := range overrides {
		defaults[k] = v
	}
	for k, v := range defaults {
		if v == "" {
			continue
		}
		env = append(env, k+"="+v)
	}
	return env
}

func runE2EBinary(t *testing.T, envOverrides map[string]string, args ...string) (stdout, stderr string, exitCode int) {
	t.Helper()
	cmd := exec.Command(e2eBinary(t), args...)
	cmd.Env = isolatedSubprocessEnv(t, envOverrides)
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err := cmd.Run()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			t.Fatalf("exec sshc %v failed: %v", args, err)
		}
	}
	return outBuf.String(), errBuf.String(), exitCode
}

func TestE2EBinaryColorAndScriptContracts(t *testing.T) {
	t.Parallel()

	t.Run("redirect_to_file_is_plain", func(t *testing.T) {
		t.Parallel()
		outFilePath := filepath.Join(t.TempDir(), "hosts.txt")
		f, err := os.Create(outFilePath)
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(e2eBinary(t), "--help")
		cmd.Env = isolatedSubprocessEnv(t, map[string]string{"TERM": "xterm-256color"})
		cmd.Stdout = f
		var errBuf bytes.Buffer
		cmd.Stderr = &errBuf
		err = cmd.Run()
		_ = f.Close()
		if err != nil || errBuf.Len() != 0 {
			t.Fatalf("redirected help failed: err=%v stderr=%q", err, errBuf.String())
		}
		raw, err := os.ReadFile(outFilePath)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), "\x1b") || !strings.Contains(string(raw), "Usage: sshc") {
			t.Fatalf("redirected file output unexpected: %q", string(raw))
		}
	})

	t.Run("pipe_color_always_and_no_color", func(t *testing.T) {
		t.Parallel()
		plain, stderr, code := runE2EBinary(t, map[string]string{"TERM": "xterm-256color"}, "--help")
		if code != 0 || stderr != "" || strings.Contains(plain, "\x1b") {
			t.Fatalf("piped auto help: code=%d stderr=%q out=%q", code, stderr, plain)
		}

		// sshc --help --color=always | less -R (beats NO_COLOR=1 and TERM=dumb)
		colored, stderr, code := runE2EBinary(t, map[string]string{
			"NO_COLOR": "1",
			"TERM":     "dumb",
		}, "--help", "--color=always")
		if code != 0 || stderr != "" || !strings.Contains(colored, "\x1b[1mUsage:\x1b[0m") {
			t.Fatalf("piped --color=always: code=%d stderr=%q out=%q", code, stderr, colored)
		}
		if ui.StripANSI(colored) != plain {
			t.Fatalf("StripANSI mismatch:\ngot:  %q\nwant: %q", ui.StripANSI(colored), plain)
		}

		// NO_COLOR=1 beats CLICOLOR_FORCE=1 and FORCE_COLOR=1
		noColorOut, stderr, code := runE2EBinary(t, map[string]string{
			"NO_COLOR":       "1",
			"CLICOLOR_FORCE": "1",
			"FORCE_COLOR":    "1",
		}, "--help")
		if code != 0 || stderr != "" || strings.Contains(noColorOut, "\x1b") {
			t.Fatalf("NO_COLOR=1 leaked ANSI: code=%d stderr=%q out=%q", code, stderr, noColorOut)
		}

		// FORCE_COLOR=1 without NO_COLOR forces color on pipe
		forceOut, stderr, code := runE2EBinary(t, map[string]string{
			"FORCE_COLOR": "1",
		}, "--help")
		if code != 0 || stderr != "" || !strings.Contains(forceOut, "\x1b") {
			t.Fatalf("FORCE_COLOR=1 did not enable color: code=%d stderr=%q out=%q", code, stderr, forceOut)
		}
	})

	t.Run("json_never_colored_even_with_all_overrides", func(t *testing.T) {
		t.Parallel()
		xdg := t.TempDir()
		cfgPath := filepath.Join(xdg, "sshc", "config.toml")
		if err := os.MkdirAll(filepath.Dir(cfgPath), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cfgPath, []byte("color = \"always\"\n"), 0600); err != nil {
			t.Fatal(err)
		}

		env := map[string]string{
			"XDG_CONFIG_HOME": xdg,
			"CLICOLOR_FORCE":  "1",
			"FORCE_COLOR":     "1",
			"TERM":            "xterm-256color",
		}

		out, stderr, code := runE2EBinary(t, env, "--json", "--color=always")
		if code != 0 || stderr != "" || strings.Contains(out, "\x1b") {
			t.Fatalf("JSON help: code=%d stderr=%q out=%q", code, stderr, out)
		}
		var help schema.Envelope[schema.CommandHelpData]
		if err := json.Unmarshal([]byte(out), &help); err != nil || help.Schema != "sshc/v1" || help.Command != "help" || !help.OK || help.Data == nil || help.Data.Name != "sshc" {
			t.Fatalf("invalid JSON help: %v %q", err, out)
		}

		errOut, errStderr, errCode := runE2EBinary(t, env, "--output", "json", "--color=always", "--color=red")
		if errCode != 2 || errStderr != "" || strings.Contains(errOut, "\x1b") {
			t.Fatalf("JSON invalid --color: code=%d stderr=%q out=%q", errCode, errStderr, errOut)
		}
		var errPayload struct {
			Error struct{ Code, Message string }
		}
		if err := json.Unmarshal([]byte(errOut), &errPayload); err != nil || errPayload.Error.Code != "invalid_usage" {
			t.Fatalf("invalid JSON error: %v %q", err, errOut)
		}
	})

	t.Run("config_bom_crlf_readonly_and_invalid_fallback", func(t *testing.T) {
		t.Parallel()
		home := t.TempDir()
		xdg := filepath.Join(home, "xdg")
		cfgPath := filepath.Join(xdg, "sshc", "config.toml")
		if err := os.MkdirAll(filepath.Dir(cfgPath), 0700); err != nil {
			t.Fatal(err)
		}
		raw := []byte("\xef\xbb\xbfcolor = \"always\"\r\n")
		if err := os.WriteFile(cfgPath, raw, 0400); err != nil {
			t.Fatal(err)
		}
		// Decoy in AppData / Application Support must be ignored.
		for _, decoy := range []string{
			filepath.Join(home, "AppData", "Roaming", "sshc", "config.toml"),
			filepath.Join(home, "Library", "Application Support", "sshc", "config.toml"),
		} {
			if err := os.MkdirAll(filepath.Dir(decoy), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(decoy, []byte("color = \"never\"\n"), 0600); err != nil {
				t.Fatal(err)
			}
		}

		out, stderr, code := runE2EBinary(t, map[string]string{
			"HOME":            home,
			"USERPROFILE":     home,
			"XDG_CONFIG_HOME": xdg,
			"APPDATA":         filepath.Join(home, "AppData", "Roaming"),
		}, "--help")
		if code != 0 || stderr != "" || !strings.Contains(out, "\x1b[1mUsage:\x1b[0m") {
			t.Fatalf("BOM+CRLF config always: code=%d stderr=%q out=%q", code, stderr, out)
		}
		after, err := os.ReadFile(cfgPath)
		if err != nil || !bytes.Equal(after, raw) {
			t.Fatalf("config.toml modified on read: err=%v", err)
		}

		// Invalid config.toml value -> non-fatal localized zh-CN warning + fallback to defaults (exit 0).
		badXDG := t.TempDir()
		badCfg := filepath.Join(badXDG, "sshc", "config.toml")
		if err := os.MkdirAll(filepath.Dir(badCfg), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(badCfg, []byte("color = \"purple\"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		out, stderr, code = runE2EBinary(t, map[string]string{
			"XDG_CONFIG_HOME": badXDG,
			"SSHC_LANG":       "zh-CN",
		}, "--help")
		if code != 0 || out == "" || !strings.Contains(stderr, ui.SymbolWarning) || !strings.Contains(stderr, "color") {
			t.Fatalf("invalid config text warning: code=%d out=%q stderr=%q", code, out, stderr)
		}
		out, stderr, code = runE2EBinary(t, map[string]string{
			"XDG_CONFIG_HOME": badXDG,
			"SSHC_LANG":       "zh-CN",
			"CLICOLOR_FORCE":  "1",
		}, "--json")
		if code != 0 || stderr != "" || strings.Contains(out, "\x1b") {
			t.Fatalf("invalid config json warning: code=%d out=%q stderr=%q", code, out, stderr)
		}
		var help schema.Envelope[schema.CommandHelpData]
		if err := json.Unmarshal([]byte(out), &help); err != nil || help.Schema != "sshc/v1" || help.Command != "help" || !help.OK || help.Data == nil || help.Data.Name != "sshc" ||
			len(help.Warnings) != 1 || help.Warnings[0].Code != "invalid_value" || !strings.Contains(help.Warnings[0].Message, "color") {
			t.Fatalf("invalid config json help payload: %v %q", err, out)
		}

		// Invalid SSHC_OUTPUT -> fatal invalid_config (exit 3) in text and JSON modes.
		out, stderr, code = runE2EBinary(t, map[string]string{
			"SSHC_OUTPUT": "xml",
			"SSHC_LANG":   "zh-CN",
		}, "--help")
		if code != 3 || out != "" || !strings.Contains(stderr, ui.SymbolError) || !strings.Contains(stderr, "SSHC_OUTPUT") {
			t.Fatalf("invalid SSHC_OUTPUT text: code=%d out=%q stderr=%q", code, out, stderr)
		}
		out, stderr, code = runE2EBinary(t, map[string]string{
			"SSHC_OUTPUT":    "xml",
			"SSHC_LANG":      "zh-CN",
			"CLICOLOR_FORCE": "1",
		}, "--json")
		if code != 3 || stderr != "" || strings.Contains(out, "\x1b") {
			t.Fatalf("invalid SSHC_OUTPUT json: code=%d out=%q stderr=%q", code, out, stderr)
		}
		var errPayload struct {
			Error struct{ Code, Message string }
		}
		if err := json.Unmarshal([]byte(out), &errPayload); err != nil || errPayload.Error.Code != "invalid_config" {
			t.Fatalf("invalid SSHC_OUTPUT json payload: %v %q", err, out)
		}
	})
}
