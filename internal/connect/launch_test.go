package connect

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/bestony/sshc/internal/hosts"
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
