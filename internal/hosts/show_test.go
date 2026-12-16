package hosts

import (
	"context"
	"errors"
	"github.com/bestony/sshc/internal/settings"
	sc "github.com/bestony/sshc/internal/sshconfig"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

func fixture(t *testing.T, files map[string]string) *Catalog {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	dir := filepath.Join(home, ".ssh")
	if e := os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	for name, contents := range files {
		file := filepath.Join(dir, name)
		if e := os.MkdirAll(filepath.Dir(file), 0700); e != nil {
			t.Fatal(e)
		}
		if e := os.WriteFile(file, []byte(contents), 0600); e != nil {
			t.Fatal(e)
		}
	}
	return reload(t)
}
func reload(t *testing.T) *Catalog {
	t.Helper()
	tree, e := sc.LoadDefault()
	if e != nil {
		t.Fatal(e)
	}
	return Index(tree)
}
func TestSnapshotComparison(t *testing.T) {
	c := fixture(t, map[string]string{"config": "Include work\nHost *\n ServerAliveInterval 30\n", "work": "Host db-main\n Port 2222\n IdentityFile a\n IdentityFile b\n"})
	query := func(_ context.Context, path, alias string) ([]byte, error) {
		dir := filepath.Dir(path)
		files, e := os.ReadDir(dir)
		if e != nil || len(files) != 3 {
			t.Fatal(files, e)
		}
		for _, file := range files {
			b, e := os.ReadFile(filepath.Join(dir, file.Name()))
			if e != nil || strings.Contains(string(b), "Include work") {
				t.Fatal(string(b), e)
			}
		}
		return []byte("hostname db-main\nport 2222\nidentityfile a\nidentityfile b\nserveraliveinterval 30\n"), nil
	}
	r, e := c.compare(context.Background(), "db-main", false, nil, nil, query)
	if e != nil || r.Mode != "openssh" {
		t.Fatal(r, e)
	}
	values := map[string]*Option{}
	for _, o := range r.Options {
		values[o.Key] = o
	}
	o := values["ServerAliveInterval"]
	if len(o.InFile) != 0 || len(o.Sources) != 1 || o.Sources[0] == nil || o.Sources[0].Section != "Host *" || o.Sources[0].SectionLine != 2 || o.Sources[0].Line != 3 {
		t.Fatal(o)
	}
	if v := values["IdentityFile"]; !slices.Equal(v.InFile, []string{"a", "b"}) || !slices.Equal(v.Effective, v.InFile) {
		t.Fatal(v)
	}
	if _, e := exec.LookPath("ssh"); e == nil {
		real, e := c.compare(context.Background(), "db-main", false, nil, nil, systemQuery)
		if e != nil || real.Mode != "openssh" {
			t.Fatal(real, e)
		}
		for _, o := range real.Options {
			if o.Key == "Port" && !slices.Equal(o.Effective, []string{"2222"}) {
				t.Fatal(o)
			}
		}
	}
}
func TestQueryFallback(t *testing.T) {
	c := fixture(t, map[string]string{"config": "Host demo\n"})
	sys := fixture(t, map[string]string{"config": "Include child\n", "child": "Match exec harmless\n Port 2222\n"})
	calls := 0
	q := func(context.Context, string, string) ([]byte, error) {
		calls++
		return nil, errors.New("old ssh rejected an option")
	}
	for _, tree := range []*sc.ConfigTree{sys.Tree, nil} {
		if tree == nil {
			c.Tree = sys.Tree
		}
		_, reason := querySnapshot(context.Background(), "demo", false, []*sc.ConfigTree{c.Tree, tree}, q)
		if reason != "match_exec" || calls != 0 {
			t.Fatal(reason, calls)
		}
	}
	_, reason := querySnapshot(context.Background(), "demo", true, []*sc.ConfigTree{sys.Tree}, q)
	if reason != "ssh_unavailable" || calls != 1 {
		t.Fatal(reason, calls)
	}
	notFoundQuery := func(context.Context, string, string) ([]byte, error) {
		return nil, &exec.Error{Name: "ssh", Err: exec.ErrNotFound}
	}
	clean := fixture(t, map[string]string{"config": "Host demo\n  HostName 10.0.0.1\n"})
	comp, err := clean.compare(context.Background(), "demo", false, nil, nil, notFoundQuery)
	if err != nil || comp.Mode != "static" || comp.Reason != "ssh_not_found" {
		t.Fatalf("missing ssh compare: err=%v comp=%+v", err, comp)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond)
	defer cancel()
	_, reason = querySnapshot(ctx, "demo", true, nil, func(ctx context.Context, _, _ string) ([]byte, error) { <-ctx.Done(); return nil, ctx.Err() })
	if reason != "timeout" {
		t.Fatal(reason)
	}
}

func TestShowNoEffective(t *testing.T) {
	c := fixture(t, map[string]string{
		"config": strings.Join([]string{
			"Include work",
			"Host web-*",
			"  User deploy",
			"Host !web-1 web-*",
			"  Port 2299",
			"Host db-*",
			"  User postgres",
			"Host bare",
			"Match originalhost web-*",
			"  ForwardAgent yes",
			"Match originalhost db-*",
			"  ForwardAgent no",
			"Match exec \"exit 1\"",
			"  Port 9999",
			"Host *",
			"  ServerAliveInterval 30",
			"",
		}, "\n"),
		"work": strings.Join([]string{
			"Host web-1",
			"  HostName 10.0.1.11",
			"  IdentityFile ~/.ssh/id_a",
			"  IdentityFile ~/.ssh/id_b",
			"  UseKeychain yes",
			"  usekeychain no",
			"",
		}, "\n"),
	})

	// Remove ssh from PATH to guarantee zero ssh lookup or execution.
	t.Setenv("PATH", "")

	// Mutual exclusion: NoEffective + AllowExec -> invalid_usage.
	if _, err := c.Show(context.Background(), "web-1", ShowOptions{NoEffective: true, AllowExec: true}); err == nil {
		t.Fatal("expected error for NoEffective + AllowExec")
	} else {
		var he *Error
		if !errors.As(err, &he) || he.Code != "invalid_usage" {
			t.Fatalf("unexpected error for NoEffective + AllowExec: %v", err)
		}
	}

	// Leading-dash alias -> invalid_usage.
	if _, err := c.Show(context.Background(), "-bad", ShowOptions{NoEffective: true}); err == nil {
		t.Fatal("expected error for -bad")
	} else {
		var he *Error
		if !errors.As(err, &he) || he.Code != "invalid_usage" {
			t.Fatalf("unexpected error for -bad: %v", err)
		}
	}

	// Main happy path for web-1.
	res, err := c.Show(context.Background(), "web-1", ShowOptions{NoEffective: true})
	if err != nil {
		t.Fatalf("Show(web-1, NoEffective): %v", err)
	}
	if res.Mode != "static" || res.Reason != "no_effective" {
		t.Fatalf("Mode=%q Reason=%q, want static/no_effective", res.Mode, res.Reason)
	}
	// Only file options written in web-1's block (no synthesized User/Port or inherited ServerAliveInterval).
	if len(res.Options) != 3 {
		t.Fatalf("Options len=%d, want 3: %+v", len(res.Options), res.Options)
	}
	if res.Options[0].Key != "HostName" || !slices.Equal(res.Options[0].InFile, []string{"10.0.1.11"}) ||
		res.Options[0].Effective == nil || len(res.Options[0].Effective) != 0 ||
		res.Options[0].Sources == nil || len(res.Options[0].Sources) != 0 {
		t.Fatalf("unexpected HostName option: %+v", res.Options[0])
	}
	if res.Options[1].Key != "IdentityFile" || !slices.Equal(res.Options[1].InFile, []string{"~/.ssh/id_a", "~/.ssh/id_b"}) ||
		len(res.Options[1].Effective) != 0 || len(res.Options[1].Sources) != 0 {
		t.Fatalf("unexpected IdentityFile option: %+v", res.Options[1])
	}
	if res.Options[2].Key != "UseKeychain" || !slices.Equal(res.Options[2].InFile, []string{"yes", "no"}) ||
		len(res.Options[2].Effective) != 0 || len(res.Options[2].Sources) != 0 {
		t.Fatalf("unexpected UseKeychain option: %+v", res.Options[2])
	}

	// AppliedBlocks excludes web-1's own Host block, negated/unmatched pattern blocks, and unmatched Match blocks.
	wantBlocks := []struct {
		kind    string
		header  string
		dynamic bool
		reason  string
	}{
		{"host", "Host web-*", false, ""},
		{"match", "Match originalhost web-*", false, ""},
		{"match", `Match exec "exit 1"`, true, "exec"},
		{"host", "Host *", false, ""},
	}
	if len(res.AppliedBlocks) != len(wantBlocks) {
		t.Fatalf("AppliedBlocks len=%d, want %d: %+v", len(res.AppliedBlocks), len(wantBlocks), res.AppliedBlocks)
	}
	for i, w := range wantBlocks {
		g := res.AppliedBlocks[i]
		if g.Kind != w.kind || g.Header != w.header || g.Dynamic != w.dynamic || g.Reason != w.reason || g.File == "" || g.Line <= 0 {
			t.Errorf("AppliedBlocks[%d] = %+v, want %+v", i, g, w)
		}
	}

	// Empty Host block returns non-nil empty Options slice.
	bare, err := c.Show(context.Background(), "bare", ShowOptions{NoEffective: true})
	if err != nil {
		t.Fatalf("Show(bare, NoEffective): %v", err)
	}
	if bare.Options == nil || len(bare.Options) != 0 {
		t.Fatalf("expected non-nil empty Options for bare host, got %#v", bare.Options)
	}
}

func buildCustomSSHBinary(t *testing.T, dir, name, src string) string {
	t.Helper()
	if runtime.GOOS == "windows" && !strings.HasSuffix(name, ".exe") {
		name += ".exe"
	}
	srcFile := filepath.Join(dir, "main.go")
	if err := os.WriteFile(srcFile, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	binPath := filepath.Join(dir, name)
	cmd := exec.Command("go", "build", "-o", binPath, srcFile)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build custom ssh %s: %v %s", name, err, out)
	}
	return binPath
}

func TestCompareWithOptionsCustomSSHAndMissingFallback(t *testing.T) {
	c := fixture(t, map[string]string{"config": "Host demo\n  HostName 10.0.0.1\n  Port 2222\n"})
	binDir := t.TempDir()
	fakeSSH := buildCustomSSHBinary(t, binDir, "fake-ssh-g", `package main
import ("fmt"; "os")
func main() {
	fmt.Println("hostname 10.0.0.99")
	fmt.Println("port 2299")
	fmt.Println("user customuser")
	_ = os.Args
}
`)

	// Empty PATH proves CompareWithOptions invokes custom ssh from SSHSpec.
	t.Setenv("PATH", "")
	res, err := c.CompareWithOptions(context.Background(), "demo", CompareOptions{
		Custom: true,
		SSH:    settings.SSHSpec{Value: fakeSSH, Source: "/cfg/config.toml", SourceType: settings.SourceFile},
	})
	if err != nil || res.Mode != "openssh" || res.Reason != "" {
		t.Fatalf("CompareWithOptions custom ssh: err=%v res=%+v", err, res)
	}
	byKey := map[string]*Option{}
	for _, o := range res.Options {
		byKey[o.Key] = o
	}
	if !slices.Equal(byKey["HostName"].Effective, []string{"10.0.0.99"}) || !slices.Equal(byKey["Port"].Effective, []string{"2299"}) {
		t.Fatalf("unexpected custom ssh -G output: HostName=%v Port=%v", byKey["HostName"].Effective, byKey["Port"].Effective)
	}

	// Missing custom ssh falls back to static with reason ssh_not_found.
	missingRes, err := c.CompareWithOptions(context.Background(), "demo", CompareOptions{
		Custom: true,
		SSH:    settings.SSHSpec{Value: filepath.Join(binDir, "nonexistent-ssh"), Source: "/cfg/config.toml", SourceType: settings.SourceFile},
	})
	if err != nil || missingRes.Mode != "static" || missingRes.Reason != "ssh_not_found" {
		t.Fatalf("CompareWithOptions missing custom ssh: err=%v res=%+v", err, missingRes)
	}
}

func TestShowJumpChainNormalCommaCycleAndNoEffective(t *testing.T) {
	c := fixture(t, map[string]string{
		"config": strings.Join([]string{
			"Include conf.d/*.conf",
			"Host web-1",
			"  HostName 10.10.0.5",
			"  ProxyJump bastion",
			"Host app-1",
			"  HostName 10.20.0.8",
			"  ProxyJump gw,mid",
			"Host mid",
			"  ProxyJump ignored",
			"Host direct-1",
			"  HostName 10.0.0.1",
			"  ProxyJump none",
			"Host pc-first",
			"  ProxyCommand ssh -W %h:%p other",
			"  ProxyJump bastion",
			"Host loop-a",
			"  ProxyJump loop-b",
			"Host loop-b",
			"  ProxyJump loop-a",
			"",
		}, "\n"),
		"conf.d/jumps.conf": strings.Join([]string{
			"Host bastion",
			"  ProxyJump edge",
			"Host edge",
			"  HostName 203.0.113.10",
			"Host gw",
			"  ProxyJump outer",
			"Host outer",
			"  HostName 203.0.113.20",
			"",
		}, "\n"),
	})

	t.Setenv("PATH", "")

	for _, noEff := range []bool{false, true} {
		web, err := c.Show(context.Background(), "web-1", ShowOptions{CustomConfig: true, NoEffective: noEff})
		if err != nil || web.JumpHasCycle || !slices.Equal(web.JumpChain, []string{"web-1", "bastion", "edge"}) {
			t.Fatalf("web-1 (noEff=%v): err=%v chain=%v cycle=%v", noEff, err, web.JumpChain, web.JumpHasCycle)
		}
		app, err := c.Show(context.Background(), "app-1", ShowOptions{CustomConfig: true, NoEffective: noEff})
		if err != nil || app.JumpHasCycle || !slices.Equal(app.JumpChain, []string{"app-1", "mid", "gw", "outer"}) {
			t.Fatalf("app-1 (noEff=%v): err=%v chain=%v cycle=%v", noEff, err, app.JumpChain, app.JumpHasCycle)
		}
		for _, noJump := range []string{"direct-1", "pc-first", "edge"} {
			r, err := c.Show(context.Background(), noJump, ShowOptions{CustomConfig: true, NoEffective: noEff})
			if err != nil || r.JumpChain == nil || len(r.JumpChain) != 0 || r.JumpHasCycle {
				t.Fatalf("%s (noEff=%v): err=%v chain=%#v cycle=%v", noJump, noEff, err, r.JumpChain, r.JumpHasCycle)
			}
		}
		loop, err := c.Show(context.Background(), "loop-a", ShowOptions{CustomConfig: true, NoEffective: noEff})
		if err != nil || !loop.JumpHasCycle || !slices.Equal(loop.JumpChain, []string{"loop-a", "loop-b", "loop-a"}) {
			t.Fatalf("loop-a (noEff=%v): err=%v chain=%v cycle=%v", noEff, err, loop.JumpChain, loop.JumpHasCycle)
		}
	}
}

func TestShowJumpChainSyncsWithEffectiveOpenSSHOutput(t *testing.T) {
	c := fixture(t, map[string]string{
		"config": strings.Join([]string{
			"Host app",
			"  HostName 10.10.0.5",
			"Host bastion",
			"  ProxyJump edge",
			"Host edge",
			"  HostName 203.0.113.10",
			"",
		}, "\n"),
	})
	binDir := t.TempDir()
	fakeSSH := buildCustomSSHBinary(t, binDir, "fake-ssh-pj", `package main
import "fmt"
func main() {
	fmt.Println("hostname 10.10.0.5")
	fmt.Println("port 22")
	fmt.Println("user alice")
	fmt.Println("proxyjump bastion")
}
`)
	t.Setenv("PATH", "")
	res, err := c.Show(context.Background(), "app", ShowOptions{
		CustomConfig: true,
		SSH:          settings.SSHSpec{Value: fakeSSH, Source: "/cfg/config.toml", SourceType: settings.SourceFile},
	})
	if err != nil || res.Mode != "openssh" || !slices.Equal(res.JumpChain, []string{"app", "bastion", "edge"}) {
		t.Fatalf("show synced with ssh -G proxyjump: err=%v mode=%q chain=%v", err, res.Mode, res.JumpChain)
	}
}
