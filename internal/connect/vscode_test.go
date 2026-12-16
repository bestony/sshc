package connect

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func TestPrepareCodeLaunch_DefaultAndRemotePaths(t *testing.T) {
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgContent := "Host web-1\n  HostName 10.0.0.1\n  User deploy\n"
	if err := os.WriteFile(filepath.Join(sshDir, "config"), []byte(cfgContent), 0o600); err != nil {
		t.Fatal(err)
	}

	opts := CodeOptions{
		GOOS:        "linux",
		UserHomeDir: func() (string, error) { return home, nil },
		LookPath:    fakeLookPath(map[string]string{"code": "/usr/bin/code"}),
	}

	// 1. Without remote path (default ~/.ssh/config -> no warnings, no SSHC_CONFIG env)
	plan, _, err := PrepareCodeLaunch("web-1", "", false, opts)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if plan.Alias != "web-1" || plan.Remote != "ssh-remote+web-1" || plan.HasPath || plan.Path != "" {
		t.Fatalf("plan = %+v", plan)
	}
	if plan.Executable != "/usr/bin/code" {
		t.Fatalf("executable = %q", plan.Executable)
	}
	if !reflect.DeepEqual(plan.Launch.Args, []string{"--remote", "ssh-remote+web-1"}) {
		t.Fatalf("args = %#v", plan.Launch.Args)
	}
	if len(plan.Launch.Env) != 0 || len(plan.Warnings) != 0 {
		t.Fatalf("expected zero env/warnings for default config, got env=%v warnings=%v", plan.Launch.Env, plan.Warnings)
	}

	// 2. With remote paths containing spaces and tilde
	for _, rp := range []string{"/srv/app", "/var/www/my app", "~/proj", `C:\Projects\my app`} {
		p, _, err := PrepareCodeLaunch("web-1", rp, true, opts)
		if err != nil {
			t.Fatalf("remotePath=%q unexpected err: %v", rp, err)
		}
		if !p.HasPath || p.Path != rp {
			t.Fatalf("remotePath=%q got HasPath=%v Path=%q", rp, p.HasPath, p.Path)
		}
		wantArgs := []string{"--remote", "ssh-remote+web-1", rp}
		if !reflect.DeepEqual(p.Launch.Args, wantArgs) {
			t.Fatalf("remotePath=%q args = %#v, want %#v", rp, p.Launch.Args, wantArgs)
		}
	}

	// 3. Windows resolves code.cmd cleanly without mangling drive path.
	winPlan, _, err := PrepareCodeLaunch("web-1", "/srv/app", true, CodeOptions{
		GOOS:        "windows",
		UserHomeDir: func() (string, error) { return home, nil },
		LookPath:    fakeLookPath(map[string]string{"code.cmd": `C:\Program Files\Microsoft VS Code\bin\code.cmd`}),
	})
	if err != nil {
		t.Fatalf("windows plan err: %v", err)
	}
	if winPlan.Executable != `C:\Program Files\Microsoft VS Code\bin\code.cmd` {
		t.Fatalf("windows executable = %q", winPlan.Executable)
	}
}

func TestPrepareCodeLaunch_Errors(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config")
	if err := os.WriteFile(cfgPath, []byte(
		"Host web-1\n  HostName 10.0.0.1\n"+
			"Host dup\n  HostName 10.0.0.2\n"+
			"Host dup\n  HostName 10.0.0.3\n"+
			"Host *\n  User root\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}

	okLook := fakeLookPath(map[string]string{"code": "/usr/bin/code"})
	cases := []struct {
		name     string
		alias    string
		path     string
		hasPath  bool
		cfg      string
		lookPath func(string) (string, error)
		wantCode string
	}{
		{"empty_alias", "", "", false, cfgPath, okLook, "invalid_usage"},
		{"dash_alias", "-bad", "", false, cfgPath, okLook, "invalid_usage"},
		{"newline_alias", "web\n1", "", false, cfgPath, okLook, "invalid_usage"},
		{"nul_alias", "web\x001", "", false, cfgPath, okLook, "invalid_usage"},
		{"empty_remote_path", "web-1", "", true, cfgPath, okLook, "invalid_value"},
		{"newline_remote_path", "web-1", "/srv/\napp", true, cfgPath, okLook, "invalid_value"},
		{"cr_remote_path", "web-1", "/srv/\rapp", true, cfgPath, okLook, "invalid_value"},
		{"nul_remote_path", "web-1", "/srv/\x00app", true, cfgPath, okLook, "invalid_value"},
		{"missing_host", "unknown", "", false, cfgPath, okLook, "host_not_found"},
		{"wildcard_only", "*", "", false, cfgPath, okLook, "host_not_found"},
		{"ambiguous_host", "dup", "", false, cfgPath, okLook, "ambiguous_host"},
		{"missing_code_binary", "web-1", "", false, cfgPath, fakeLookPath(nil), "code_not_found"},
		{"missing_explicit_config", "web-1", "", false, filepath.Join(dir, "does-not-exist"), okLook, "read_failed"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := PrepareCodeLaunch(tc.alias, tc.path, tc.hasPath, CodeOptions{
				GOOS:       "linux",
				ConfigPath: tc.cfg,
				LookPath:   tc.lookPath,
			})
			var fail *Failure
			if !errors.As(err, &fail) || fail.Code != tc.wantCode {
				t.Fatalf("got %v, want Failure{Code: %q}", err, tc.wantCode)
			}
		})
	}

	// Syntax error in config -> read_failed
	badCfg := filepath.Join(dir, "bad")
	if err := os.WriteFile(badCfg, []byte("Host web-1\n  \"unterminated\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, err := PrepareCodeLaunch("web-1", "", false, CodeOptions{
		GOOS:       "linux",
		ConfigPath: badCfg,
		LookPath:   okLook,
	})
	var fail *Failure
	if !errors.As(err, &fail) || fail.Code != "read_failed" {
		t.Fatalf("syntax error got %v, want read_failed", err)
	}
}

func TestPrepareCodeLaunch_WarningsAndChildEnvIsolation(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "custom ssh config")
	cfgContent := "# sshc: knock=tcp:7000,udp:8000\nHost knock-dev\n  HostName 10.0.0.9\n  ProxyCommand sshc proxy %n %h %p\n"
	if err := os.WriteFile(cfgPath, []byte(cfgContent), 0o600); err != nil {
		t.Fatal(err)
	}

	beforeParent := os.Getenv("SSHC_CONFIG")

	// Custom config + knock host + sshc missing from PATH -> both warnings + SSHC_CONFIG injected in child Launch.Env
	plan, _, err := PrepareCodeLaunch("knock-dev", "", false, CodeOptions{
		GOOS:       "linux",
		ConfigPath: cfgPath,
		LookPath:   fakeLookPath(map[string]string{"code": "/usr/bin/code"}),
	})
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if os.Getenv("SSHC_CONFIG") != beforeParent {
		t.Fatalf("parent process SSHC_CONFIG was mutated")
	}
	absCfg, _ := filepath.Abs(cfgPath)
	if !slices.Contains(plan.Launch.Env, "SSHC_CONFIG="+absCfg) {
		t.Fatalf("expected SSHC_CONFIG=%s in Launch.Env, got %v", absCfg, plan.Launch.Env)
	}
	codes := make([]string, len(plan.Warnings))
	for i, w := range plan.Warnings {
		codes[i] = w.Code
	}
	if !slices.Contains(codes, "custom_config_not_passed_to_vscode") || !slices.Contains(codes, "sshc_not_in_path") {
		t.Fatalf("expected both warnings, got %+v", plan.Warnings)
	}

	// When sshc IS in PATH, sshc_not_in_path must NOT be emitted.
	planWithSSHC, _, err := PrepareCodeLaunch("knock-dev", "", false, CodeOptions{
		GOOS:       "linux",
		ConfigPath: cfgPath,
		LookPath:   fakeLookPath(map[string]string{"code": "/usr/bin/code", "sshc": "/usr/local/bin/sshc"}),
	})
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	for _, w := range planWithSSHC.Warnings {
		if w.Code == "sshc_not_in_path" {
			t.Fatalf("unexpected sshc_not_in_path warning when sshc is in PATH")
		}
	}
}

func TestPrepareCodeLaunch_ReadOnlyPreservesBOMCRLFSymlinkAndSkipsMatchExec(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "match_exec_ran")
	raw := append([]byte{0xEF, 0xBB, 0xBF}, []byte(
		"Match exec \"touch "+marker+"\"\r\n"+
			"  User evil\r\n"+
			"Host web-1\n"+
			"  HostName 10.0.0.1\r\n",
	)...)
	realCfg := filepath.Join(dir, "real_config")
	if err := os.WriteFile(realCfg, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	cfgArg := realCfg
	linkCfg := filepath.Join(dir, "link_config")
	if err := os.Symlink(realCfg, linkCfg); err == nil {
		cfgArg = linkCfg
	}

	// Notice LookPath has ONLY "code" and NO "ssh" — PrepareCodeLaunch must succeed without ssh.
	_, _, err := PrepareCodeLaunch("web-1", "/srv/app", true, CodeOptions{
		GOOS:       "linux",
		ConfigPath: cfgArg,
		LookPath:   fakeLookPath(map[string]string{"code": "/usr/bin/code"}),
	})
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	after, err := os.ReadFile(realCfg)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(after, raw) {
		t.Fatalf("config bytes altered")
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatalf("Match exec was executed")
	}
	if cfgArg == linkCfg {
		target, err := os.Readlink(linkCfg)
		if err != nil || target != realCfg {
			t.Fatalf("symlink altered: target=%q err=%v", target, err)
		}
	}
}

func TestRunCodeLaunch(t *testing.T) {
	if runtime.GOOS == "windows" {
		err := RunCodeLaunch(CodePlan{})
		var fail *Failure
		if !errors.As(err, &fail) || fail.Code != "launch_failed" {
			t.Fatalf("empty plan got %v, want launch_failed", err)
		}
		return
	}

	dir := t.TempDir()
	outFile := filepath.Join(dir, "captured.txt")
	okCode := filepath.Join(dir, "fake-code.sh")
	script := "#!/bin/sh\nprintf 'CFG=%s\\n' \"$SSHC_CONFIG\" > " + QuotePOSIXSingle(outFile) + "\nfor a in \"$@\"; do printf 'ARG=%s\\n' \"$a\" >> " + QuotePOSIXSingle(outFile) + "; done\necho noisy-stdout\n"
	if err := os.WriteFile(okCode, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	cfgPath := filepath.Join(dir, "my config")
	if err := os.WriteFile(cfgPath, []byte("Host web-1\n  HostName 10.0.0.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	plan, _, err := PrepareCodeLaunch("web-1", "/var/www/my app", true, CodeOptions{
		GOOS:       "linux",
		ConfigPath: cfgPath,
		LookPath:   fakeLookPath(map[string]string{"code": okCode}),
	})
	if err != nil {
		t.Fatalf("PrepareCodeLaunch err: %v", err)
	}
	if err := RunCodeLaunch(plan); err != nil {
		t.Fatalf("RunCodeLaunch err: %v", err)
	}
	captured, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatal(err)
	}
	want := "CFG=" + cfgPath + "\nARG=--remote\nARG=ssh-remote+web-1\nARG=/var/www/my app\n"
	if string(captured) != want {
		t.Fatalf("captured =\n%q\nwant\n%q", string(captured), want)
	}

	// Non-zero exit -> launch_failed with stderr message
	failCode := filepath.Join(dir, "fail-code.sh")
	if err := os.WriteFile(failCode, []byte("#!/bin/sh\necho 'vscode ipc refused' >&2\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	err = RunCodeLaunch(CodePlan{
		Launch: Launch{Path: failCode, Args: []string{"--remote", "ssh-remote+web-1"}},
	})
	var fail *Failure
	if !errors.As(err, &fail) || fail.Code != "launch_failed" || !strings.Contains(fail.Detail, "vscode ipc refused") {
		t.Fatalf("fail code got %v, want launch_failed with stderr", err)
	}

	// Missing binary -> launch_failed
	err = RunCodeLaunch(CodePlan{
		Launch: Launch{Path: filepath.Join(dir, "does-not-exist")},
	})
	if !errors.As(err, &fail) || fail.Code != "launch_failed" {
		t.Fatalf("missing binary got %v, want launch_failed", err)
	}

	// Empty path -> launch_failed
	err = RunCodeLaunch(CodePlan{})
	if !errors.As(err, &fail) || fail.Code != "launch_failed" {
		t.Fatalf("empty path got %v, want launch_failed", err)
	}
}
