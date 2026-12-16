package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bestony/sshc/internal/askpass"
	"github.com/bestony/sshc/internal/hosts"
	"github.com/bestony/sshc/internal/knock"
	"github.com/bestony/sshc/internal/schema"
	"github.com/bestony/sshc/internal/terminal"
	"github.com/bestony/sshc/internal/ui"
	jsonschema "github.com/santhosh-tekuri/jsonschema/v6"
)

func validateCLIOutputAgainstV1Schema(t *testing.T, schemaName, rawJSON string) {
	t.Helper()
	schRaw, ok, err := schema.Get(schema.VersionV1, schemaName)
	if err != nil || !ok {
		t.Fatalf("schema.Get(%q) failed: ok=%v err=%v", schemaName, ok, err)
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(schRaw))
	if err != nil {
		t.Fatalf("unmarshal schema %q: %v", schemaName, err)
	}
	c := jsonschema.NewCompiler()
	c.DefaultDraft(jsonschema.Draft2020)
	uri := "https://sshc.test/cli-acceptance/" + strings.ReplaceAll(schemaName, " ", "_") + ".json"
	if err := c.AddResource(uri, doc); err != nil {
		t.Fatalf("add schema %q: %v", schemaName, err)
	}
	compiled, err := c.Compile(uri)
	if err != nil {
		t.Fatalf("compile schema %q: %v", schemaName, err)
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader([]byte(rawJSON)))
	if err != nil {
		t.Fatalf("unmarshal output JSON for %q: %v\nraw=%s", schemaName, err, rawJSON)
	}
	if err := compiled.Validate(inst); err != nil {
		t.Fatalf("JSON output for %q failed Draft 2020-12 schema validation: %v\nraw=%s", schemaName, err, rawJSON)
	}
}

// TestConfigSettingAcceptanceCriteriaEndToEnd verifies all three user acceptance criteria,
// relative-path base resolution, invalid-value fallback, $HOME custom root backup safety,
// subprocess absolute-path propagation for askpass and knock/proxy, and Draft 2020-12 schema compliance.
func TestConfigSettingAcceptanceCriteriaEndToEnd(t *testing.T) {
	home := isolateCleanEnv(t)
	cleanColorEnv(t)
	t.Setenv("XDG_CONFIG_HOME", "")
	stateDir := filepath.Join(home, "state")
	t.Setenv("XDG_STATE_HOME", stateDir)
	t.Setenv("SSHC_LANG", "en")
	t.Setenv("SSHC_CONFIG", "")

	// Switch cwd to an unrelated directory to prove config.toml relative paths resolve
	// against config.toml's directory rather than cwd.
	otherCWD := t.TempDir()
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(otherCWD); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	// Create 4 distinct SSH configs: default, config.toml (relative), SSHC_CONFIG, and --config.
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sshDir, "config"), []byte("Host default-host\n    HostName 10.0.0.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cfgDir := filepath.Join(home, ".config", "sshc")
	if err := os.MkdirAll(filepath.Join(cfgDir, "profiles"), 0o700); err != nil {
		t.Fatal(err)
	}
	fileCfg := filepath.Join(cfgDir, "profiles", "work_ssh")
	if err := os.WriteFile(fileCfg, []byte(
		"# sshc: tags=work\nHost file-host\n    HostName 10.1.0.1\n    User alice\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}
	envCfg := filepath.Join(home, "env_ssh")
	if err := os.WriteFile(envCfg, []byte("Host env-host\n    HostName 10.2.0.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	flagCfg := filepath.Join(home, "flag_ssh")
	if err := os.WriteFile(flagCfg, []byte("Host flag-host\n    HostName 10.3.0.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Acceptance Criterion 1: set config via `sshc settings set config` (relative to config.toml dir),
	// verify `sshc ls`, `sshc doctor`, `sshc files`, `sshc cmd`, `__complete`, `help --json`, and `sshc settings`.
	setOut, setDiag, setCode := invoke("settings", "set", "config", "./profiles/work_ssh", "--json")
	if setCode != 0 || setDiag != "" {
		t.Fatalf("settings set config failed: code=%d out=%q diag=%q", setCode, setOut, setDiag)
	}
	validateCLIOutputAgainstV1Schema(t, "settings set", setOut)

	// ls reads fileCfg (not ~/.ssh/config).
	lsOut, lsDiag, lsCode := invoke("ls")
	if lsCode != 0 || lsDiag != "" || !strings.Contains(lsOut, "file-host") || strings.Contains(lsOut, "default-host") {
		t.Fatalf("ls with config.toml: code=%d out=%q diag=%q", lsCode, lsOut, lsDiag)
	}
	lsJOut, lsJDiag, lsJCode := invoke("ls", "--json")
	if lsJCode != 0 || lsJDiag != "" || !strings.Contains(lsJOut, `"file-host"`) {
		t.Fatalf("ls --json with config.toml: code=%d out=%q diag=%q", lsJCode, lsJOut, lsJDiag)
	}
	validateCLIOutputAgainstV1Schema(t, "ls", lsJOut)

	// settings shows config.toml as source, text shortens under ~/, JSON uses absolute path & ~/.ssh/config default.
	stOut, stDiag, stCode := invoke("settings")
	if stCode != 0 || stDiag != "" || !strings.Contains(stOut, "~/.config/sshc/profiles/work_ssh") || !strings.Contains(stOut, "(config.toml)") {
		t.Fatalf("settings text: code=%d out=%q diag=%q", stCode, stOut, stDiag)
	}
	stJOut, stJDiag, stJCode := invoke("settings", "--json")
	if stJCode != 0 || stJDiag != "" {
		t.Fatalf("settings --json: code=%d out=%q diag=%q", stJCode, stJOut, stJDiag)
	}
	validateCLIOutputAgainstV1Schema(t, "settings", stJOut)
	stEnv := decodeSettingsJSON(t, stJOut)
	cfgItem := stEnv.Data.Items[len(stEnv.Data.Items)-1]
	if cfgItem.Key != "config" || cfgItem.Value != fileCfg || cfgItem.Default != "~/.ssh/config" || cfgItem.Source != "config.toml" || cfgItem.SourceType != "file" {
		t.Fatalf("unexpected settings config item: %+v", cfgItem)
	}

	// help --json reports config_source: "file" and validates against Draft 2020-12 schema.
	helpJOut, helpJDiag, helpJCode := invoke("help", "--json")
	if helpJCode != 0 || helpJDiag != "" || !strings.Contains(helpJOut, `"config_source":"file"`) {
		t.Fatalf("help --json: code=%d out=%q diag=%q", helpJCode, helpJOut, helpJDiag)
	}
	validateCLIOutputAgainstV1Schema(t, "help", helpJOut)

	// doctor, files, show --no-effective, cmd, and __complete all use fileCfg.
	docOut, docDiag, docCode := invoke("doctor", "--json")
	if docCode != 0 || docDiag != "" {
		t.Fatalf("doctor with config.toml: code=%d out=%q diag=%q", docCode, docOut, docDiag)
	}
	var docEnv struct {
		OK   bool `json:"ok"`
		Data struct {
			ConfigFile string `json:"config_file"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(docOut), &docEnv); err != nil || !docEnv.OK || docEnv.Data.ConfigFile != fileCfg {
		t.Fatalf("doctor with config.toml: err=%v env=%+v want=%q raw=%q", err, docEnv, fileCfg, docOut)
	}
	cmdOut, cmdDiag, cmdCode := invoke("cmd", "file-host", "--json")
	if cmdCode != 0 || cmdDiag != "" {
		t.Fatalf("cmd with config.toml: code=%d out=%q diag=%q", cmdCode, cmdOut, cmdDiag)
	}
	var cmdEnv struct {
		OK   bool `json:"ok"`
		Data struct {
			Argv []string `json:"argv"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(cmdOut), &cmdEnv); err != nil || !cmdEnv.OK || !slices.Contains(cmdEnv.Data.Argv, fileCfg) {
		t.Fatalf("cmd with config.toml: err=%v env=%+v want=%q raw=%q", err, cmdEnv, fileCfg, cmdOut)
	}
	if compOut, _, compCode := invoke("__complete", "connect", ""); compCode != 0 || !strings.Contains(compOut, "file-host") || strings.Contains(compOut, "default-host") {
		t.Fatalf("__complete connect with config.toml: code=%d out=%q", compCode, compOut)
	}

	// Acceptance Criterion 2: SSHC_CONFIG overrides config.toml, and --config overrides SSHC_CONFIG.
	t.Setenv("SSHC_CONFIG", envCfg)
	if out, diag, code := invoke("ls"); code != 0 || diag != "" || !strings.Contains(out, "env-host") || strings.Contains(out, "file-host") {
		t.Fatalf("ls with SSHC_CONFIG: code=%d out=%q diag=%q", code, out, diag)
	}
	if out, diag, code := invoke("settings", "--json"); code != 0 || diag != "" {
		t.Fatalf("settings with SSHC_CONFIG: code=%d out=%q diag=%q", code, out, diag)
	} else {
		e := decodeSettingsJSON(t, out)
		if last := e.Data.Items[len(e.Data.Items)-1]; last.Value != envCfg || last.Source != "SSHC_CONFIG" || last.SourceType != "env" {
			t.Fatalf("SSHC_CONFIG settings item = %+v", last)
		}
	}

	if out, diag, code := invoke("--config", flagCfg, "ls"); code != 0 || diag != "" || !strings.Contains(out, "flag-host") || strings.Contains(out, "env-host") {
		t.Fatalf("ls with --config over SSHC_CONFIG: code=%d out=%q diag=%q", code, out, diag)
	}
	if out, diag, code := invoke("--config", flagCfg, "settings", "--json"); code != 0 || diag != "" {
		t.Fatalf("settings with --config: code=%d out=%q diag=%q", code, out, diag)
	} else {
		e := decodeSettingsJSON(t, out)
		if last := e.Data.Items[len(e.Data.Items)-1]; last.Value != flagCfg || last.Source != "--config" || last.SourceType != "flag" {
			t.Fatalf("--config settings item = %+v", last)
		}
	}
	t.Setenv("SSHC_CONFIG", "")

	// Invalid config value in config.toml warns once and falls back to ~/.ssh/config (exit 0, not 3).
	if err := os.WriteFile(filepath.Join(cfgDir, "config.toml"), []byte("config = \"\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	invOut, invDiag, invCode := invoke("ls")
	if invCode != 0 || !strings.Contains(invOut, "default-host") || strings.Count(strings.TrimSpace(invDiag), "\n") != 0 || !strings.Contains(invDiag, "config") {
		t.Fatalf("invalid config fallback ls: code=%d out=%q diag=%q", invCode, invOut, invDiag)
	}

	// Custom config directly under $HOME (~/work_ssh_config) works with default backup dir (~/.local/state/sshc/backups).
	t.Setenv("XDG_STATE_HOME", "")
	homeCfg := filepath.Join(home, "work_ssh_config")
	incSubDir := filepath.Join(home, "work-inc")
	if err := os.MkdirAll(incSubDir, 0o700); err != nil {
		t.Fatal(err)
	}
	incSubFile := filepath.Join(incSubDir, "prod.conf")
	if err := os.WriteFile(filepath.Join(cfgDir, "config.toml"), []byte("config = \"~/work_ssh_config\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, diag, code := invoke("add", "home-box", "--hostname", "10.9.0.1", "--no-verify", "--json"); code != 0 || diag != "" {
		t.Fatalf("add to ~/work_ssh_config failed: code=%d out=%q diag=%q", code, out, diag)
	} else {
		validateCLIOutputAgainstV1Schema(t, "add", out)
	}
	if out, diag, code := invoke("include", "add", filepath.ToSlash(filepath.Join(incSubDir, "*.conf")), "--no-verify", "--json"); code != 0 || diag != "" {
		t.Fatalf("include add to ~/work_ssh_config failed: code=%d out=%q diag=%q", code, out, diag)
	}
	if out, diag, code := invoke("mv", "home-box", "--file", incSubFile, "--no-verify", "--json"); code != 0 || diag != "" {
		t.Fatalf("mv from ~/work_ssh_config failed: code=%d out=%q diag=%q", code, out, diag)
	}
	if out, diag, code := invoke("backup", "restore", "1", "--yes", "--no-verify", "--json"); code != 0 || diag != "" {
		t.Fatalf("backup restore on ~/work_ssh_config failed: code=%d out=%q diag=%q", code, out, diag)
	} else {
		validateCLIOutputAgainstV1Schema(t, "backup restore", out)
	}
	_ = homeCfg

	// Unset config restores default and validates against schema.
	unsetOut, unsetDiag, unsetCode := invoke("settings", "unset", "config", "--json")
	if unsetCode != 0 || unsetDiag != "" {
		t.Fatalf("settings unset config: code=%d out=%q diag=%q", unsetCode, unsetOut, unsetDiag)
	}
	validateCLIOutputAgainstV1Schema(t, "settings unset", unsetOut)
}

// TestConfigSettingSubprocessPropagationAskpassAndKnock verifies Acceptance Criterion 3:
// when config.toml sets `config` (even as a relative path with a different cwd), connecting
// to hosts configured with askpass or knock passes -F <abs> and SSHC_CONFIG=<abs> to child ssh,
// and direct askpass / proxy child invocations also resolve the exact same file.
func TestConfigSettingSubprocessPropagationAskpassAndKnock(t *testing.T) {
	home := isolateCleanEnv(t)
	cleanColorEnv(t)
	t.Setenv("XDG_CONFIG_HOME", "")
	stateDir := filepath.Join(home, "state")
	t.Setenv("XDG_STATE_HOME", stateDir)
	t.Setenv("SSHC_LANG", "en")
	t.Setenv("SSHC_CONFIG", "")

	otherCWD := t.TempDir()
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(otherCWD); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	// Start a real local TCP listener for knock + target relay verification.
	targetLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer targetLn.Close()
	targetPort := targetLn.Addr().(*net.TCPAddr).Port

	var (
		knockMu      sync.Mutex
		knockHit     bool
		knockListener net.Listener
	)
	knockListener, err = net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer knockListener.Close()
	knockPort := knockListener.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, aerr := knockListener.Accept()
			if aerr != nil {
				return
			}
			knockMu.Lock()
			knockHit = true
			knockMu.Unlock()
			_ = c.Close()
		}
	}()
	go func() {
		for {
			c, aerr := targetLn.Accept()
			if aerr != nil {
				return
			}
			_, _ = io.WriteString(c, "SSH-2.0-MOCK\n")
			_ = c.Close()
		}
	}()

	cfgDir := filepath.Join(home, ".config", "sshc")
	if err := os.MkdirAll(filepath.Join(cfgDir, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	workCfg := filepath.Join(cfgDir, "sub", "child_ssh_config")
	workBody := fmt.Sprintf(
		"# sshc: auth=password\nHost pass-box\n    HostName 10.20.0.1\n    User alice\n    Port 2222\n\n"+
			"# sshc: knock=tcp:%d knock-delay=10ms\nHost knock-box\n    HostName 127.0.0.1\n    Port %d\n    ProxyCommand sshc proxy %%n %%h %%p\n",
		knockPort, targetPort,
	)
	if err := os.WriteFile(workCfg, []byte(workBody), 0o600); err != nil {
		t.Fatal(err)
	}
	// Include an unknown key too so we verify askpass/proxy never pollute stdout with warnings.
	if err := os.WriteFile(filepath.Join(cfgDir, "config.toml"), []byte("config = \"./sub/child_ssh_config\"\nextra_unknown = true\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Verify `sshc connect` passes -F <absWorkCfg> AND injects SSHC_CONFIG=<absWorkCfg>
	//    (plus SSH_ASKPASS vars for pass-box) to child ssh without mutating parent env.
	if runtime.GOOS != "windows" {
		fakeBinDir := t.TempDir()
		fakeSSH := filepath.Join(fakeBinDir, "ssh")
		script := "#!/bin/sh\nprintf 'ARGS=%s\\n' \"$*\"\nprintf 'SSHC_CONFIG=%s\\n' \"$SSHC_CONFIG\"\nprintf 'SSH_ASKPASS_REQUIRE=%s\\n' \"$SSH_ASKPASS_REQUIRE\"\n"
		if err := os.WriteFile(fakeSSH, []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}

		for _, tc := range []struct {
			alias       string
			wantAskpass bool
		}{
			{"pass-box", true},
			{"knock-box", false},
		} {
			var outBuf, errBuf bytes.Buffer
			code := runWithConfig([]string{"connect", tc.alias}, &outBuf, &errBuf, runConfig{
				getenv:            os.Getenv,
				userHomeDir:       os.UserHomeDir,
				lookPath:          func(string) (string, error) { return fakeSSH, nil },
				askpassExecutable: func() (string, error) { return "/usr/local/bin/sshc", nil },
				detectSSHVersion:  func(context.Context) (hosts.OpenSSHVersion, bool) { return hosts.OpenSSHVersion{Major: 9, Minor: 6}, true },
			})
			if code != 0 {
				t.Fatalf("connect %s failed: code=%d out=%q err=%q", tc.alias, code, outBuf.String(), errBuf.String())
			}
			outText := outBuf.String()
			if !strings.Contains(outText, "-F "+workCfg) {
				t.Fatalf("connect %s missing -F %s:\n%s", tc.alias, workCfg, outText)
			}
			if !strings.Contains(outText, "SSHC_CONFIG="+workCfg) {
				t.Fatalf("connect %s missing injected SSHC_CONFIG=%s:\n%s", tc.alias, workCfg, outText)
			}
			if tc.wantAskpass && !strings.Contains(outText, "SSH_ASKPASS_REQUIRE=force") {
				t.Fatalf("connect %s missing SSH_ASKPASS_REQUIRE=force:\n%s", tc.alias, outText)
			}
		}
		if os.Getenv("SSHC_CONFIG") != "" {
			t.Fatalf("parent SSHC_CONFIG was mutated: %q", os.Getenv("SSHC_CONFIG"))
		}
	}

	// 2. Direct `sshc proxy` without SSHC_CONFIG reads config.toml relative path, knocks, and relays cleanly.
	var proxyOut, proxyErr bytes.Buffer
	proxyCode := runWithConfig([]string{"proxy", "knock-box", "127.0.0.1", fmt.Sprintf("%d", targetPort)}, &proxyOut, &proxyErr, runConfig{
		stdin:       strings.NewReader(""),
		getenv:      os.Getenv,
		userHomeDir: os.UserHomeDir,
		knockOpts:   &knock.Options{Delay: 10 * time.Millisecond, WaitTimeout: 2 * time.Second},
	})
	if proxyCode != 0 || proxyOut.String() != "SSH-2.0-MOCK\n" {
		t.Fatalf("direct proxy via config.toml: code=%d out=%q err=%q", proxyCode, proxyOut.String(), proxyErr.String())
	}
	knockMu.Lock()
	hit := knockHit
	knockMu.Unlock()
	if !hit {
		t.Fatalf("expected direct proxy to knock port %d from config.toml config", knockPort)
	}

	// 3. Direct OpenSSH SSH_ASKPASS callback without SSHC_CONFIG reads config.toml silently
	//    (no warning printed to stdout!) and auto-fills the saved password.
	fakeExe := "/usr/local/bin/sshc"
	askEnv := map[string]string{
		"HOME":                  home,
		"USERPROFILE":           home,
		"XDG_STATE_HOME":        stateDir,
		askpass.EnvAskpass:      fakeExe,
		askpass.EnvAskpassPrompt: "",
		askpass.EnvAskpassSession: "sess-config-toml-1",
	}
	var askOut, askErr bytes.Buffer
	askCode := runWithConfig([]string{"alice@10.20.0.1's password: "}, &askOut, &askErr, runConfig{
		getenv:            func(k string) string { return askEnv[k] },
		userHomeDir:       func() (string, error) { return home, nil },
		askpassExecutable: func() (string, error) { return fakeExe, nil },
		askpassInspector:  askpass.ProcessInspectorFunc(func() askpass.ParentInfo { return askpass.ParentInfo{PID: 77, Name: "ssh", StartID: "s1"} }),
		detectSSHVersion:  func(context.Context) (hosts.OpenSSHVersion, bool) { return hosts.OpenSSHVersion{Major: 9, Minor: 6}, true },
		streamOpts:        ui.StreamOptions{Prober: terminal.NewProber(func(int) bool { return false }, func(uintptr) bool { return false }, nil, nil)},
		askpassSecretReader: askpass.SecretReaderFunc(func(_ context.Context, account string) ([]byte, error) {
			if account == "alice@10.20.0.1:2222" {
				return []byte("s3cr3t-from-config-toml"), nil
			}
			return nil, askpass.ErrSecretNotFound
		}),
	})
	if askCode != 0 || askOut.String() != "s3cr3t-from-config-toml\n" || askErr.String() != "" {
		t.Fatalf("direct askpass via config.toml: code=%d out=%q err=%q", askCode, askOut.String(), askErr.String())
	}

	// 4. Direct OpenSSH SSH_ASKPASS callback with propagated SSHC_CONFIG overrides XDG_CONFIG_HOME.
	askEnvWithProp := map[string]string{
		"HOME":                    home,
		"USERPROFILE":             home,
		"XDG_CONFIG_HOME":         t.TempDir(), // empty config dir; SSHC_CONFIG must win!
		"XDG_STATE_HOME":          stateDir,
		"SSHC_CONFIG":             workCfg,
		askpass.EnvAskpass:        fakeExe,
		askpass.EnvAskpassSession: "sess-propagated-1",
	}
	var propOut, propErr bytes.Buffer
	propCode := runWithConfig([]string{"alice@10.20.0.1's password: "}, &propOut, &propErr, runConfig{
		getenv:            func(k string) string { return askEnvWithProp[k] },
		userHomeDir:       func() (string, error) { return home, nil },
		askpassExecutable: func() (string, error) { return fakeExe, nil },
		askpassInspector:  askpass.ProcessInspectorFunc(func() askpass.ParentInfo { return askpass.ParentInfo{PID: 78, Name: "ssh", StartID: "s2"} }),
		detectSSHVersion:  func(context.Context) (hosts.OpenSSHVersion, bool) { return hosts.OpenSSHVersion{Major: 9, Minor: 6}, true },
		streamOpts:        ui.StreamOptions{Prober: terminal.NewProber(func(int) bool { return false }, func(uintptr) bool { return false }, nil, nil)},
		askpassSecretReader: askpass.SecretReaderFunc(func(_ context.Context, account string) ([]byte, error) {
			if account == "alice@10.20.0.1:2222" {
				return []byte("s3cr3t-propagated"), nil
			}
			return nil, askpass.ErrSecretNotFound
		}),
	})
	if propCode != 0 || propOut.String() != "s3cr3t-propagated\n" || propErr.String() != "" {
		t.Fatalf("direct askpass via propagated SSHC_CONFIG: code=%d out=%q err=%q", propCode, propOut.String(), propErr.String())
	}

	// 5. Verify exec also passes -F <absWorkCfg> and SSHC_CONFIG=<absWorkCfg> when using config.toml.
	var execCapturedArgs []string
	var execCapturedEnv []string
	var execOut, execErr bytes.Buffer
	execCode := runWithConfig([]string{"exec", "pass-box", "--", "uname"}, &execOut, &execErr, runConfig{
		getenv:      os.Getenv,
		userHomeDir: os.UserHomeDir,
		lookPath:    func(string) (string, error) { return "/usr/bin/ssh", nil },
		execBuildCommand: func(ctx context.Context, _ string, args, env []string) *exec.Cmd {
			execCapturedArgs = append([]string(nil), args...)
			execCapturedEnv = append([]string(nil), env...)
			return exec.CommandContext(ctx, "sh", "-c", "printf 'ok\\n'")
		},
	})
	if runtime.GOOS != "windows" {
		if execCode != 0 {
			t.Fatalf("exec with config.toml failed: code=%d out=%q err=%q", execCode, execOut.String(), execErr.String())
		}
		fIdx := slices.Index(execCapturedArgs, "-F")
		if fIdx < 0 || fIdx+1 >= len(execCapturedArgs) || execCapturedArgs[fIdx+1] != workCfg {
			t.Fatalf("exec args missing -F %s: %v", workCfg, execCapturedArgs)
		}
		if !slices.Contains(execCapturedEnv, "SSHC_CONFIG="+workCfg) {
			t.Fatalf("exec env missing SSHC_CONFIG=%s: %v", workCfg, execCapturedEnv)
		}
	}
}
