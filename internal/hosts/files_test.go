package hosts

import (
	"encoding/json"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	sc "github.com/bestony/sshc/internal/sshconfig"
)

func TestBuildFileTreeThreeLevelsCountingEmptyAndDiamond(t *testing.T) {
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	confDir := filepath.Join(sshDir, "config.d")
	tier3Dir := filepath.Join(confDir, "nested")
	if err := os.MkdirAll(tier3Dir, 0o700); err != nil {
		t.Fatal(err)
	}

	mustWrite := func(p string, content []byte) {
		t.Helper()
		if err := os.WriteFile(p, content, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Root: 3 concrete hosts (web-1, web-2 from multi-alias block; nas from mixed block; Host * ignored; Match ignored).
	// Plus multi-arg Include, conditional Include, and nested wildcard Include.
	rootCfg := filepath.Join(sshDir, "config")
	mustWrite(rootCfg, []byte(strings.Join([]string{
		"Include config.d/* shared.conf",
		"Host web-1 web-2 web-1",
		"  HostName 10.0.0.1",
		"Host nas *.home !bad",
		"  User nas",
		"  Include cond.conf",
		"Host *",
		"  ServerAliveInterval 30",
		"Match user ops",
		"  Port 2222",
		"",
	}, "\n")))

	// Hidden dotfile inside config.d must be ignored by config.d/*.
	mustWrite(filepath.Join(confDir, ".hidden"), []byte("Host secret\n"))
	// Empty files (0 bytes, BOM-only, whitespace-only).
	mustWrite(filepath.Join(confDir, "01-empty-zero"), nil)
	mustWrite(filepath.Join(confDir, "02-empty-bom-ws"), []byte("\xef\xbb\xbf  \r\n\t\n"))
	// Non-empty 0-host file (only comment + Host *).
	mustWrite(filepath.Join(confDir, "03-pattern-only"), []byte("# defaults\nHost *\n  ForwardAgent no\n"))
	// Level 2 file with 1 host and Level 3 relative Include + diamond shared.conf.
	mustWrite(filepath.Join(confDir, "04-work"), []byte("Include config.d/nested/tier3.conf shared.conf\nHost work-1\n  User alice\n"))
	// Level 3 file with 2 hosts.
	mustWrite(filepath.Join(tier3Dir, "tier3.conf"), []byte("Host t3-a\nHost t3-b\n"))
	// Diamond shared file (1 host).
	mustWrite(filepath.Join(sshDir, "shared.conf"), []byte("Host shared-1\n"))
	// Conditional Include file (1 host).
	mustWrite(filepath.Join(sshDir, "cond.conf"), []byte("Host cond-1\n"))

	// Load via relative path to verify JSON/model paths are always normalized to expanded absolute paths.
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(home); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(wd) })

	tree, err := sc.LoadFile(filepath.Join(".", ".ssh", "config"), sc.WithHomeDir(home), sc.WithSSHDir(sshDir))
	if err != nil {
		t.Fatalf("LoadFile error: %v", err)
	}

	ft := BuildFileTree(tree)
	if !ft.Exists || ft.Root == nil {
		t.Fatalf("expected existing root, got %+v", ft)
	}
	if !filepath.IsAbs(ft.Root.Path) {
		t.Fatalf("root path %q must be absolute", ft.Root.Path)
	}
	if ft.Root.Hosts != 3 || ft.Root.Empty || ft.Root.Status != "loaded" || ft.Root.ErrorCode != nil {
		t.Fatalf("root = %+v, want hosts=3 empty=false loaded", ft.Root)
	}
	if len(ft.Root.Includes) != 3 {
		t.Fatalf("root includes = %d, want 3 (config.d/*, shared.conf, cond.conf)", len(ft.Root.Includes))
	}

	// Include 0: config.d/* -> 4 files (.hidden and nested/ dir skipped).
	inc0 := ft.Root.Includes[0]
	if inc0.Pattern != "config.d/*" || inc0.Conditional || inc0.Line != 1 || inc0.Status != "loaded" || len(inc0.Files) != 4 {
		t.Fatalf("inc0 = %+v", inc0)
	}
	if !filepath.IsAbs(inc0.Resolved) {
		t.Fatalf("inc0.Resolved %q must be absolute", inc0.Resolved)
	}
	if filepath.Base(inc0.Files[0].Path) != "01-empty-zero" || inc0.Files[0].Hosts != 0 || !inc0.Files[0].Empty {
		t.Errorf("file[0] = %+v, want empty zero", inc0.Files[0])
	}
	if filepath.Base(inc0.Files[1].Path) != "02-empty-bom-ws" || inc0.Files[1].Hosts != 0 || !inc0.Files[1].Empty {
		t.Errorf("file[1] = %+v, want empty bom+ws", inc0.Files[1])
	}
	if filepath.Base(inc0.Files[2].Path) != "03-pattern-only" || inc0.Files[2].Hosts != 0 || inc0.Files[2].Empty {
		t.Errorf("file[2] = %+v, want non-empty 0 hosts", inc0.Files[2])
	}
	work := inc0.Files[3]
	if filepath.Base(work.Path) != "04-work" || work.Hosts != 1 || work.Empty || len(work.Includes) != 2 {
		t.Fatalf("work = %+v", work)
	}
	if len(work.Includes[0].Files) != 1 || work.Includes[0].Files[0].Hosts != 2 {
		t.Fatalf("tier3 = %+v", work.Includes[0])
	}
	// Diamond shared.conf appears under work AND directly under root.
	if len(work.Includes[1].Files) != 1 || work.Includes[1].Files[0].Hosts != 1 {
		t.Fatalf("diamond under work = %+v", work.Includes[1])
	}
	if ft.Root.Includes[1].Pattern != "shared.conf" || len(ft.Root.Includes[1].Files) != 1 || ft.Root.Includes[1].Files[0].Hosts != 1 {
		t.Fatalf("diamond under root = %+v", ft.Root.Includes[1])
	}

	// Include 2: conditional Include inside Host nas block.
	inc2 := ft.Root.Includes[2]
	if inc2.Pattern != "cond.conf" || !inc2.Conditional || inc2.Line != 6 || len(inc2.Files) != 1 || inc2.Files[0].Hosts != 1 {
		t.Fatalf("conditional include = %+v", inc2)
	}

	// Verify JSON encodes empty arrays as [] rather than null.
	raw, err := json.Marshal(ft)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), `"includes":null`) || strings.Contains(string(raw), `"files":null`) {
		t.Fatalf("JSON contains null array: %s", raw)
	}
}

func TestBuildFileTreeMissingDefaultAndWindowsPaths(t *testing.T) {
	home := t.TempDir()
	tree, err := sc.LoadDefault(sc.WithHomeDir(home))
	if err != nil {
		t.Fatalf("LoadDefault error: %v", err)
	}
	ft := BuildFileTree(tree)
	if ft.Exists || ft.Root == nil || ft.Root.Exists || ft.Root.Status != "not_found" || ft.Root.Hosts != 0 || ft.Root.Empty || len(ft.Root.Includes) != 0 {
		t.Fatalf("missing default = %+v", ft)
	}
	if !filepath.IsAbs(ft.Root.Path) {
		t.Fatalf("missing root path %q must be absolute", ft.Root.Path)
	}

	// Windows synthetic filesystem verifies drive-letter and backslash absolute paths are preserved intact.
	winFS := &memFileFS{
		home:     `C:\Users\alice`,
		targetOS: "windows",
		files: map[string][]byte{
			`c:/users/alice/.ssh/config`:        []byte("Include config.d\\* missing.conf\r\nHost win-root\r\n"),
			`c:/users/alice/.ssh/config.d/a`:    []byte("Host win-a\r\n"),
			`c:/users/alice/.ssh/config.d/.dot`: []byte("Host ignored\r\n"),
		},
		denied: map[string]bool{
			`c:/users/alice/.ssh/config.d/b`: true,
		},
	}
	winTree, err := sc.LoadDefault(sc.WithFileSystem(winFS), sc.WithTargetOS("windows"))
	if err != nil {
		t.Fatalf("win LoadDefault: %v", err)
	}
	winFT := BuildFileTree(winTree)
	if !winFT.Exists || winFT.Root.Path != `C:\Users\alice\.ssh\config` || winFT.Root.Hosts != 1 {
		t.Fatalf("win root = %+v", winFT.Root)
	}
	if len(winFT.Root.Includes) != 2 {
		t.Fatalf("win includes = %+v", winFT.Root.Includes)
	}
	g := winFT.Root.Includes[0]
	if g.Resolved != `C:\Users\alice\.ssh\config.d\*` || len(g.Files) != 2 {
		t.Fatalf("win glob = %+v", g)
	}
	if g.Files[0].Status != "loaded" || g.Files[0].Hosts != 1 {
		t.Errorf("win loaded target = %+v", g.Files[0])
	}
	if g.Files[1].Status != "error" || g.Files[1].ErrorCode == nil || *g.Files[1].ErrorCode != "file_permission_denied" {
		t.Errorf("win denied target = %+v", g.Files[1])
	}
	m := winFT.Root.Includes[1]
	if m.Status != "not_found" || m.ErrorCode == nil || *m.ErrorCode != "include_not_found" || len(m.Files) != 0 {
		t.Errorf("win missing = %+v", m)
	}
}

type memFileInfo struct {
	name string
	size int64
}

func (f memFileInfo) Name() string       { return f.name }
func (f memFileInfo) Size() int64        { return f.size }
func (f memFileInfo) Mode() fs.FileMode  { return 0o600 }
func (f memFileInfo) ModTime() time.Time { return time.Time{} }
func (f memFileInfo) IsDir() bool        { return false }
func (f memFileInfo) Sys() any           { return nil }

type memFileFS struct {
	home     string
	targetOS string
	files    map[string][]byte
	denied   map[string]bool
}

func (m *memFileFS) norm(p string) string {
	if m.targetOS == "windows" {
		return strings.ToLower(strings.ReplaceAll(p, `\`, `/`))
	}
	return path.Clean(p)
}

func (m *memFileFS) ReadFile(name string) ([]byte, error) {
	if m.denied[m.norm(name)] {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrPermission}
	}
	b, ok := m.files[m.norm(name)]
	if !ok {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
	}
	return append([]byte(nil), b...), nil
}

func (m *memFileFS) Stat(name string) (fs.FileInfo, error) {
	if m.denied[m.norm(name)] {
		return nil, &fs.PathError{Op: "stat", Path: name, Err: fs.ErrPermission}
	}
	b, ok := m.files[m.norm(name)]
	if !ok {
		return nil, &fs.PathError{Op: "stat", Path: name, Err: fs.ErrNotExist}
	}
	return memFileInfo{name: path.Base(m.norm(name)), size: int64(len(b))}, nil
}

func (m *memFileFS) EvalSymlinks(name string) (string, error) {
	return name, nil
}

func (m *memFileFS) Glob(pattern string) ([]string, error) {
	normPat := m.norm(pattern)
	all := map[string]struct{}{}
	for k := range m.files {
		all[k] = struct{}{}
	}
	for k := range m.denied {
		all[k] = struct{}{}
	}
	var out []string
	for k := range all {
		ok, err := path.Match(normPat, k)
		if err != nil {
			return nil, err
		}
		if ok {
			if m.targetOS == "windows" {
				out = append(out, strings.ReplaceAll(k, "/", `\`))
			} else {
				out = append(out, k)
			}
		}
	}
	sort.Strings(out)
	return out, nil
}

func (m *memFileFS) UserHomeDir() (string, error) { return m.home, nil }
