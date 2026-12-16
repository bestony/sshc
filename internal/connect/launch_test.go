package connect

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/bestony/sshc/internal/askpass"
	"github.com/bestony/sshc/internal/hosts"
	"github.com/bestony/sshc/internal/settings"
	sc "github.com/bestony/sshc/internal/sshconfig"
)

func TestExpand(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config")
	sentinel := filepath.Join(dir, "sentinel")
	body := "Host db\n HostName db.internal\n User admin\n Port 2222\n IdentityFile \"file one\"\n IdentityFile file2\n ProxyJump bastion\n ServerAliveInterval 30\nHost *\n Port 444\nMatch exec \"touch " + filepath.ToSlash(sentinel) + "\"\n User other\n"
	if err := os.WriteFile(p, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	l, tree, err := Prepare("db", p, nil, func(l *Launch, b *hosts.Block) error { l.Env = []string{"TAG=one"}; return nil })
	if err != nil || len(l.Env) != 1 {
		t.Fatalf("%+v %v", l, err)
	}
	expanded, warning := Expand(tree, "db")
	want := []string{"-p", "2222", "-i", "file one", "-i", "file2", "-J", "bastion", "-o", "ServerAliveInterval=30", "admin@db.internal"}
	if !warning || !reflect.DeepEqual(expanded.Args, want) {
		t.Fatalf("%q warning=%t", expanded.Args, warning)
	}
	os.Remove(p)
	if _, e := os.Stat(sentinel); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("executed Match")
	}
	if ssh, e := exec.LookPath("ssh"); e == nil {
		args := append([]string{"-G", "-F", os.DevNull}, expanded.Args...)
		out, e := exec.Command(ssh, args...).CombinedOutput()
		if e != nil || !strings.Contains(string(out), "hostname db.internal") {
			t.Fatalf("%s %v", out, e)
		}
	}
}
func TestProxyAlias(t *testing.T) {
	p := filepath.Join(t.TempDir(), "cfg")
	os.WriteFile(p, []byte("Host db\n HostName db.internal\n ProxyCommand sshc proxy %n %h %p\n"), 0600)
	_, tree, e := Prepare("db", p, nil)
	if e != nil {
		t.Fatal(e)
	}
	l, _ := Expand(tree, "db")
	want := []string{"-o", "ProxyCommand=sshc proxy %n %h %p", "-o", "HostName=db.internal", "db"}
	if !reflect.DeepEqual(l.Args, want) {
		t.Fatal(l)
	}
}
func TestConfigBytes(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "cfg")
	for _, eol := range []string{"\n", "\r\n"} {
		b := "\ufeffHost db" + eol
		os.WriteFile(p, []byte(b), 0600)
		if _, _, e := Prepare("db", p, nil); e != nil {
			t.Fatal(e)
		}
		if got, e := os.ReadFile(p); e != nil || string(got) != b {
			t.Fatal(e)
		}
	}
	link := filepath.Join(dir, "link")
	if os.Symlink(p, link) == nil {
		if _, _, e := Prepare("db", link, nil); e != nil {
			t.Fatal(e)
		}
		if _, e := os.Readlink(link); e != nil {
			t.Fatal(e)
		}
	}
	for _, path := range []string{dir, filepath.Join(dir, "missing")} {
		_, _, e := Prepare("db", path, nil)
		var f *Failure
		if !errors.As(e, &f) || f.Code != "read_failed" {
			t.Fatal(e)
		}
	}
	if runtime.GOOS != "windows" {
		os.Chmod(p, 0)
		defer os.Chmod(p, 0600)
		if _, e := os.ReadFile(p); errors.Is(e, os.ErrPermission) {
			_, _, e = Prepare("db", p, nil)
			var f *Failure
			if !errors.As(e, &f) || f.Code != "read_failed" {
				t.Fatal(e)
			}
		}
	}
}

func TestFirstProxyOption(t *testing.T) {
	for _, tc := range []struct {
		rules string
		want  []string
	}{
		{"ProxyCommand first %h\n ProxyJump later", []string{"-o", "ProxyCommand=first %h", "db"}},
		{"ProxyJump first\n ProxyCommand later %h", []string{"-J", "first", "db"}},
	} {
		p := filepath.Join(t.TempDir(), "config")
		if e := os.WriteFile(p, []byte("Host db\n "+tc.rules+"\n"), 0600); e != nil {
			t.Fatal(e)
		}
		_, tree, e := Prepare("db", p, nil)
		if e != nil {
			t.Fatal(e)
		}
		l, _ := Expand(tree, "db")
		if !reflect.DeepEqual(l.Args, tc.want) {
			t.Errorf("%q, want %q", l.Args, tc.want)
		}
	}
}

func TestConfigEnvHook(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "my ssh config")
	if err := os.WriteFile(cfgPath, []byte("# sshc: knock=tcp:7000,udp:8000,tcp:9000\nHost web-1\n  HostName 10.0.1.11\n  ProxyCommand sshc proxy %n %h %p\n"), 0600); err != nil {
		t.Fatal(err)
	}

	// Empty config adds no env override.
	lEmpty := Launch{Path: "ssh"}
	if err := ConfigEnvHook("")(&lEmpty, nil); err != nil {
		t.Fatal(err)
	}
	if len(lEmpty.Env) != 0 {
		t.Fatalf("empty config unexpectedly added env: %v", lEmpty.Env)
	}

	// Explicit config with spaces propagates SSHC_CONFIG without mutating parent env.
	t.Setenv("SSHC_CONFIG", "/old/parent/config")
	launch, tree, err := Prepare("web-1", cfgPath, nil, ConfigEnvHook(cfgPath))
	if err != nil {
		t.Fatal(err)
	}
	if os.Getenv("SSHC_CONFIG") != "/old/parent/config" {
		t.Fatalf("parent SSHC_CONFIG mutated: %q", os.Getenv("SSHC_CONFIG"))
	}
	absCfg, err := filepath.Abs(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	wantKV := "SSHC_CONFIG=" + absCfg
	if !reflect.DeepEqual(launch.Env, []string{wantKV}) {
		t.Fatalf("launch.Env = %v, want [%q]", launch.Env, wantKV)
	}

	// mergeEnv deduplicates pre-existing SSHC_CONFIG entries cleanly.
	merged := mergeEnv([]string{"PATH=/bin", "SSHC_CONFIG=/old/parent/config", "FOO=bar"}, launch.Env)
	count := 0
	gotVal := ""
	for _, kv := range merged {
		if strings.HasPrefix(kv, "SSHC_CONFIG=") {
			count++
			gotVal = kv
		}
	}
	if count != 1 || gotVal != wantKV {
		t.Fatalf("mergeEnv SSHC_CONFIG count=%d val=%q (merged=%v)", count, gotVal, merged)
	}

	// Expand preserves ProxyCommand sshc proxy %n %h %p and original alias %n.
	expanded, _ := Expand(tree, "web-1")
	wantExpanded := []string{"-o", "ProxyCommand=sshc proxy %n %h %p", "-o", "HostName=10.0.1.11", "web-1"}
	if !reflect.DeepEqual(expanded.Args, wantExpanded) {
		t.Fatalf("Expand args = %v, want %v", expanded.Args, wantExpanded)
	}
}

func TestLoadCheckedCrossPlatformAndDiagnostics(t *testing.T) {
	home := t.TempDir()
	// 1. Missing default config succeeds cleanly without creating ~/.ssh or state/config dirs.
	tree, err := LoadChecked("", sc.WithHomeDir(home))
	if err != nil {
		t.Fatalf("missing default config: %v", err)
	}
	if tree.Exists {
		t.Fatalf("expected Exists=false for missing default config")
	}
	if entries, err := os.ReadDir(home); err != nil || len(entries) != 0 {
		t.Fatalf("LoadChecked mutated empty home: entries=%v err=%v", entries, err)
	}

	// 2. Valid UTF-8 BOM + mixed CRLF/LF + symlink + Match exec (not executed) stays byte-for-byte untouched.
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(home, "should-not-exist")
	realCfg := filepath.Join(sshDir, "real-config")
	orig := "\ufeffInclude extra\r\nHost app-1\r\n  HostName 10.0.0.1\nMatch exec \"touch " + filepath.ToSlash(sentinel) + "\"\n  User bad\n"
	extraPath := filepath.Join(sshDir, "extra")
	extraOrig := "Host app-2\r\n  HostName 10.0.0.2\r\n"
	if err := os.WriteFile(realCfg, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(extraPath, []byte(extraOrig), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgLink := filepath.Join(sshDir, "config")
	linked := false
	if err := os.Symlink(realCfg, cfgLink); err == nil {
		linked = true
	} else if runtime.GOOS == "windows" {
		if err := os.WriteFile(cfgLink, []byte(orig), 0o600); err != nil {
			t.Fatal(err)
		}
		realCfg = cfgLink
	} else {
		t.Fatal(err)
	}
	loaded, err := LoadChecked("", sc.WithHomeDir(home))
	if err != nil {
		t.Fatalf("LoadChecked default valid: %v", err)
	}
	if len(hosts.Index(loaded).Entries) != 2 {
		t.Fatalf("expected 2 concrete entries, got %d", len(hosts.Index(loaded).Entries))
	}
	if got, err := os.ReadFile(realCfg); err != nil || string(got) != orig {
		t.Fatalf("config bytes modified: err=%v got=%q", err, string(got))
	}
	if got, err := os.ReadFile(extraPath); err != nil || string(got) != extraOrig {
		t.Fatalf("extra bytes modified: err=%v got=%q", err, string(got))
	}
	if linked {
		if target, err := os.Readlink(cfgLink); err != nil || target != realCfg {
			t.Fatalf("symlink changed: %q %v", target, err)
		}
	}
	if _, err := os.Stat(sentinel); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Match exec was unexpectedly executed")
	}

	// 3. Syntax error returns read_failed.
	badSyntax := filepath.Join(home, "syntax-bad")
	if err := os.WriteFile(badSyntax, []byte("Host broken\n  User \"unterminated\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = LoadChecked(badSyntax)
	var f *Failure
	if !errors.As(err, &f) || f.Code != "read_failed" || !strings.Contains(f.Detail, ":2") {
		t.Fatalf("syntax error got %v, want read_failed with line :2", err)
	}

	// 4. Include cycle returns read_failed.
	cycA := filepath.Join(home, "cyc-a")
	cycB := filepath.Join(home, "cyc-b")
	if err := os.WriteFile(cycA, []byte("Include "+filepath.ToSlash(cycB)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cycB, []byte("Include "+filepath.ToSlash(cycA)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = LoadChecked(cycA)
	if !errors.As(err, &f) || f.Code != "read_failed" {
		t.Fatalf("include cycle got %v, want read_failed", err)
	}

	// 5. Explicit missing config returns read_failed.
	_, err = LoadChecked(filepath.Join(home, "no-such-file"))
	if !errors.As(err, &f) || f.Code != "read_failed" {
		t.Fatalf("missing explicit config got %v, want read_failed", err)
	}

	// 6. Unix permission denied returns read_failed.
	if runtime.GOOS != "windows" {
		noRead := filepath.Join(home, "no-read")
		if err := os.WriteFile(noRead, []byte("Host secret\n"), 0o000); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(noRead, 0o600)
		if _, readErr := os.ReadFile(noRead); errors.Is(readErr, os.ErrPermission) {
			_, err = LoadChecked(noRead)
			if !errors.As(err, &f) || f.Code != "read_failed" {
				t.Fatalf("permission denied got %v, want read_failed", err)
			}
		}
	}
}

func TestBuildAndPrepareTunnel(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "my ssh config")
	content := strings.Join([]string{
		"# sshc: tunnel.db=L:5432:localhost:5432 tunnel.web=R:127.0.0.1:8080:localhost:3000 tunnel.socks=D:[::1]:1080",
		"Host prod-db",
		"    HostName 10.0.1.10",
		"# sshc: tunnel.bad=X:123",
		"Host bad-meta",
		"    HostName 10.0.1.11",
		"Host dup",
		"    HostName 10.0.1.12",
		"Host dup",
		"    HostName 10.0.1.13",
		"",
	}, "\n")
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	// BuildTunnel without config vs with spaced config + verbatim tail.
	l0 := BuildTunnel("prod-db", "", hosts.TunnelLocal, "5432:localhost:5432", nil)
	if !reflect.DeepEqual(l0.Args, []string{"-N", "-L", "5432:localhost:5432", "prod-db"}) {
		t.Fatalf("BuildTunnel args = %q", l0.Args)
	}

	// PrepareTunnelWithOptions for -L, -R, -D with explicit config, ConfigEnvHook, and tail args.
	cases := []struct {
		name string
		tail []string
		want []string
	}{
		{"db", nil, []string{"-F", cfgPath, "-N", "-L", "5432:localhost:5432", "prod-db"}},
		{"web", []string{"-v", "-o", "ExitOnForwardFailure=yes"}, []string{"-F", cfgPath, "-N", "-R", "127.0.0.1:8080:localhost:3000", "prod-db", "-v", "-o", "ExitOnForwardFailure=yes"}},
		{"socks", []string{"--json", "", "a b"}, []string{"-F", cfgPath, "-N", "-D", "[::1]:1080", "prod-db", "--json", "", "a b"}},
	}
	for _, tc := range cases {
		l, tm, _, err := PrepareTunnelWithOptions("prod-db", tc.name, cfgPath, tc.tail, nil, ConfigEnvHook(cfgPath))
		if err != nil {
			t.Fatalf("%s: unexpected err: %v", tc.name, err)
		}
		if tm == nil || tm.Name != tc.name {
			t.Fatalf("%s: unexpected TunnelMeta: %+v", tc.name, tm)
		}
		if !reflect.DeepEqual(l.Args, tc.want) {
			t.Fatalf("%s: args = %q, want %q", tc.name, l.Args, tc.want)
		}
		absCfg, _ := filepath.Abs(cfgPath)
		if len(l.Env) != 1 || l.Env[0] != "SSHC_CONFIG="+absCfg {
			t.Fatalf("%s: env = %q, want SSHC_CONFIG=%s", tc.name, l.Env, absCfg)
		}
	}

	// Error cases.
	errCases := []struct {
		alias, tunnel, cfg, wantCode string
	}{
		{"-bad", "db", cfgPath, "invalid_usage"},
		{"prod-db", "bad.name", cfgPath, "invalid_value"},
		{"missing", "db", cfgPath, "host_not_found"},
		{"dup", "db", cfgPath, "ambiguous_host"},
		{"bad-meta", "bad", cfgPath, "invalid_meta"},
		{"prod-db", "missing", cfgPath, "tunnel_not_found"},
		{"prod-db", "db", filepath.Join(dir, "no-such-config"), "read_failed"},
	}
	for _, tc := range errCases {
		_, _, _, err := PrepareTunnelWithOptions(tc.alias, tc.tunnel, tc.cfg, nil, nil)
		var f *Failure
		if !errors.As(err, &f) || f.Code != tc.wantCode {
			t.Fatalf("PrepareTunnel(%q, %q, %q) = %v, want %s", tc.alias, tc.tunnel, tc.cfg, err, tc.wantCode)
		}
	}

	// Missing ssh in PATH returns ssh_not_found.
	t.Setenv("PATH", t.TempDir())
	if _, err := l0.Command(); err == nil {
		t.Fatal("expected ssh_not_found")
	} else {
		var f *Failure
		if !errors.As(err, &f) || f.Code != "ssh_not_found" {
			t.Fatalf("expected ssh_not_found, got %v", err)
		}
	}
}

func TestAskpassEnvHook(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config")
	cfg := "# sshc: auth=password\nHost pw-host\n  HostName 10.0.0.10\n  User admin\n\n" +
		"Host key-host\n  HostName 10.0.0.11\n  User deploy\n\n" +
		"# sshc: auth=password invalid\nHost bad-meta\n  HostName 10.0.0.12\n"
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	fakeExe := filepath.Join(dir, "sshc")

	// 1. auth=password on OpenSSH >= 8.4 injects all three variables with unique session IDs.
	var sess1, sess2 string
	for i := 0; i < 2; i++ {
		var warned bool
		l, _, err := Prepare("pw-host", cfgPath, nil,
			ConfigEnvHook(cfgPath),
			AskpassEnvHook(AskpassHookOptions{
				Executable:       func() (string, error) { return fakeExe, nil },
				DetectSSHVersion: func(context.Context) (hosts.OpenSSHVersion, bool) { return hosts.OpenSSHVersion{Major: 8, Minor: 4}, true },
				OnTooOld:         func(hosts.OpenSSHVersion) { warned = true },
			}),
		)
		if err != nil || warned {
			t.Fatalf("run %d: err=%v warned=%v", i, err, warned)
		}
		envMap := map[string]string{}
		for _, kv := range l.Env {
			k, v, _ := strings.Cut(kv, "=")
			envMap[k] = v
		}
		if envMap[askpass.EnvAskpass] != fakeExe {
			t.Fatalf("SSH_ASKPASS = %q, want %q", envMap[askpass.EnvAskpass], fakeExe)
		}
		if envMap[askpass.EnvAskpassRequire] != askpass.RequireValue {
			t.Fatalf("SSH_ASKPASS_REQUIRE = %q, want %q", envMap[askpass.EnvAskpassRequire], askpass.RequireValue)
		}
		if len(envMap[askpass.EnvAskpassSession]) != 32 {
			t.Fatalf("SSHC_ASKPASS_SESSION = %q, want 32-char hex", envMap[askpass.EnvAskpassSession])
		}
		if i == 0 {
			sess1 = envMap[askpass.EnvAskpassSession]
		} else {
			sess2 = envMap[askpass.EnvAskpassSession]
		}
	}
	if sess1 == sess2 {
		t.Fatalf("expected distinct session IDs across connections, both were %q", sess1)
	}

	// 2. auth=password on OpenSSH < 8.4 warns OnTooOld and injects no askpass variables.
	for _, oldVer := range []hosts.OpenSSHVersion{{Major: 8, Minor: 1}, {Major: 8, Minor: 3}} {
		var gotVer hosts.OpenSSHVersion
		l, _, err := Prepare("pw-host", cfgPath, nil,
			AskpassEnvHook(AskpassHookOptions{
				Executable:       func() (string, error) { return fakeExe, nil },
				DetectSSHVersion: func(context.Context) (hosts.OpenSSHVersion, bool) { return oldVer, true },
				OnTooOld:         func(v hosts.OpenSSHVersion) { gotVer = v },
			}),
		)
		if err != nil {
			t.Fatalf("oldVer %s: err=%v", oldVer, err)
		}
		if gotVer != oldVer {
			t.Fatalf("OnTooOld got %v, want %v", gotVer, oldVer)
		}
		if len(l.Env) != 0 {
			t.Fatalf("oldVer %s should not inject askpass env, got %v", oldVer, l.Env)
		}
	}

	// 3. Hosts without auth=password or with broken metadata never inject env or warn even on OpenSSH 8.1.
	for _, alias := range []string{"key-host", "bad-meta"} {
		var detectCalled, warned bool
		l, _, err := Prepare(alias, cfgPath, nil,
			AskpassEnvHook(AskpassHookOptions{
				Executable: func() (string, error) { return fakeExe, nil },
				DetectSSHVersion: func(context.Context) (hosts.OpenSSHVersion, bool) {
					detectCalled = true
					return hosts.OpenSSHVersion{Major: 8, Minor: 1}, true
				},
				OnTooOld: func(hosts.OpenSSHVersion) { warned = true },
			}),
		)
		if err != nil {
			t.Fatalf("%s: err=%v", alias, err)
		}
		if detectCalled || warned || len(l.Env) != 0 {
			t.Fatalf("%s: detectCalled=%v warned=%v env=%v", alias, detectCalled, warned, l.Env)
		}
	}
}

func TestLaunchWithCustomSSH(t *testing.T) {
	home := t.TempDir()
	binDir := filepath.Join(home, "my tools")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	suffix := ""
	if runtime.GOOS == "windows" {
		suffix = ".exe"
	}
	fakeSSH := filepath.Join(binDir, "custom-ssh"+suffix)
	build := exec.Command("go", "build", "-o", fakeSSH, "../cli/testdata/fake_ssh.go")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build fake ssh: %v %s", err, out)
	}

	cfg := filepath.Join(home, "config")
	if err := os.WriteFile(cfg, []byte("Host db\n  HostName db.internal\n  Port 2222\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	launch, tree, err := Prepare("db", cfg, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Custom tilde path with space resolves and runs even when PATH is empty.
	t.Setenv("PATH", "")
	tildeSpec := settings.SSHSpec{
		Value:      "~/my tools/custom-ssh" + suffix,
		Source:     filepath.Join(home, "config.toml"),
		SourceType: settings.SourceFile,
	}
	homeFn := func() (string, error) { return home, nil }
	custom := launch.WithSSH(tildeSpec, nil, homeFn)
	if custom.Path != fakeSSH {
		t.Fatalf("WithSSH Path = %q, want %q", custom.Path, fakeSSH)
	}
	cmd, err := custom.Command()
	if err != nil {
		t.Fatalf("custom.Command() err = %v", err)
	}
	if cmd.Path != fakeSSH {
		t.Fatalf("cmd.Path = %q, want %q", cmd.Path, fakeSSH)
	}

	// ExpandWithSSH preserves expanded custom SSH path.
	expanded, _ := ExpandWithSSH(tree, "db", tildeSpec, homeFn)
	if expanded.Path != fakeSSH {
		t.Fatalf("ExpandWithSSH Path = %q, want %q", expanded.Path, fakeSSH)
	}

	// Missing custom path wraps *settings.SSHNotFoundError and exec.ErrNotFound.
	missingSpec := settings.SSHSpec{
		Value:      filepath.Join(home, "missing-ssh"),
		Source:     filepath.Join(home, "config.toml"),
		SourceType: settings.SourceFile,
	}
	missing := launch.WithSSH(missingSpec, nil, homeFn)
	_, err = missing.Command()
	var f *Failure
	var nfe *settings.SSHNotFoundError
	if !errors.As(err, &f) || f.Code != "ssh_not_found" {
		t.Fatalf("expected ssh_not_found Failure, got %v", err)
	}
	if !errors.As(err, &nfe) || !nfe.Spec.FromConfig() || !errors.Is(err, exec.ErrNotFound) {
		t.Fatalf("expected wrapped SSHNotFoundError from config, got %v", err)
	}
}
