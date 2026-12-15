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
	for path, code := range map[string]string{dir: "io_error", filepath.Join(dir, "missing"): "io_error"} {
		_, _, e := Prepare("db", path, nil)
		var f *Failure
		if !errors.As(e, &f) || f.Code != code {
			t.Fatal(e)
		}
	}
	if runtime.GOOS != "windows" {
		os.Chmod(p, 0)
		defer os.Chmod(p, 0600)
		if _, e := os.ReadFile(p); errors.Is(e, os.ErrPermission) {
			_, _, e = Prepare("db", p, nil)
			var f *Failure
			if !errors.As(e, &f) || f.Code != "permission_denied" {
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
