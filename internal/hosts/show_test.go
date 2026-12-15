package hosts

import (
	"context"
	"errors"
	sc "github.com/bestony/sshc/internal/sshconfig"
	"os"
	"os/exec"
	"path/filepath"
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
