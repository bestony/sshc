package hosts

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	sc "github.com/bestony/sshc/internal/sshconfig"
)

type includeTestFileInfo struct {
	name string
	size int64
	dir  bool
}

func (f includeTestFileInfo) Name() string       { return f.name }
func (f includeTestFileInfo) Size() int64        { return f.size }
func (f includeTestFileInfo) Mode() fs.FileMode  { return 0o600 }
func (f includeTestFileInfo) ModTime() time.Time { return time.Time{} }
func (f includeTestFileInfo) IsDir() bool        { return f.dir }
func (f includeTestFileInfo) Sys() any           { return nil }

type memFS struct {
	home     string
	targetOS string
	files    map[string][]byte
	symlinks map[string]string
	denied   map[string]bool
}

func (m *memFS) norm(p string) string {
	if m.targetOS == "windows" {
		return strings.ToLower(strings.ReplaceAll(p, `\`, `/`))
	}
	return path.Clean(p)
}

func (m *memFS) resolveLink(p string) string {
	cur := p
	for range 16 {
		if t, ok := m.symlinks[m.norm(cur)]; ok {
			cur = t
			continue
		}
		// Resolve symlinked parent directory prefix if present.
		n := m.norm(cur)
		replaced := false
		for link, target := range m.symlinks {
			if strings.HasPrefix(n, link+"/") {
				rest := n[len(link):]
				cur = strings.TrimRight(strings.ReplaceAll(target, `\`, `/`), "/") + rest
				if m.targetOS == "windows" {
					cur = strings.ReplaceAll(cur, "/", `\`)
				}
				replaced = true
				break
			}
		}
		if !replaced {
			break
		}
	}
	return cur
}

func (m *memFS) ReadFile(name string) ([]byte, error) {
	if m.denied[m.norm(name)] {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrPermission}
	}
	target := m.resolveLink(name)
	if m.denied[m.norm(target)] {
		return nil, &fs.PathError{Op: "open", Path: target, Err: fs.ErrPermission}
	}
	data, ok := m.files[m.norm(target)]
	if !ok {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
	}
	return append([]byte(nil), data...), nil
}

func (m *memFS) Stat(name string) (fs.FileInfo, error) {
	if m.denied[m.norm(name)] {
		return nil, &fs.PathError{Op: "stat", Path: name, Err: fs.ErrPermission}
	}
	target := m.resolveLink(name)
	if m.denied[m.norm(target)] {
		return nil, &fs.PathError{Op: "stat", Path: target, Err: fs.ErrPermission}
	}
	if data, ok := m.files[m.norm(target)]; ok {
		return includeTestFileInfo{name: path.Base(m.norm(target)), size: int64(len(data))}, nil
	}
	prefix := strings.TrimRight(m.norm(target), "/") + "/"
	for k := range m.files {
		if strings.HasPrefix(k, prefix) {
			return includeTestFileInfo{name: path.Base(m.norm(target)), dir: true}, nil
		}
	}
	return nil, &fs.PathError{Op: "stat", Path: name, Err: fs.ErrNotExist}
}

func (m *memFS) EvalSymlinks(name string) (string, error) {
	target := m.resolveLink(name)
	nt := m.norm(target)
	if _, ok := m.files[nt]; ok || m.denied[nt] {
		return target, nil
	}
	prefix := strings.TrimRight(nt, "/") + "/"
	for k := range m.files {
		if strings.HasPrefix(k, prefix) {
			return target, nil
		}
	}
	return "", &fs.PathError{Op: "lstat", Path: name, Err: fs.ErrNotExist}
}

func (m *memFS) Glob(pattern string) ([]string, error) {
	normPat := m.norm(pattern)
	// Also test if pattern targets through a symlinked parent dir.
	resolvedPat := m.norm(m.resolveLink(pattern))
	seen := map[string]bool{}
	var out []string
	allKeys := make([]string, 0, len(m.files)+len(m.symlinks)+len(m.denied))
	for k := range m.files {
		allKeys = append(allKeys, k)
	}
	for k := range m.symlinks {
		allKeys = append(allKeys, k)
	}
	for k := range m.denied {
		allKeys = append(allKeys, k)
	}
	for _, k := range allKeys {
		ok1, err := path.Match(normPat, k)
		if err != nil {
			return nil, err
		}
		ok2 := false
		if resolvedPat != normPat {
			ok2, err = path.Match(resolvedPat, k)
			if err != nil {
				return nil, err
			}
		}
		if (ok1 || ok2) && !seen[k] {
			seen[k] = true
			if m.targetOS == "windows" {
				out = append(out, strings.ReplaceAll(k, "/", `\`))
			} else {
				out = append(out, k)
			}
		}
	}
	return out, nil
}

func (m *memFS) UserHomeDir() (string, error) { return m.home, nil }

func loadMemCatalog(t *testing.T, fsys *memFS) *Catalog {
	t.Helper()
	tree, err := sc.LoadDefault(
		sc.WithFileSystem(fsys),
		sc.WithHomeDir(fsys.home),
		sc.WithTargetOS(fsys.targetOS),
	)
	if err != nil {
		t.Fatalf("LoadDefault: %v", err)
	}
	return Index(tree)
}

func assertHostsErrorCode(t *testing.T, err error, wantCode string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error %q, got nil", wantCode)
	}
	var he *Error
	if !errors.As(err, &he) {
		t.Fatalf("expected *hosts.Error(%q), got %T: %v", wantCode, err, err)
	}
	if he.Code != wantCode {
		t.Fatalf("error code = %q (detail: %q), want %q", he.Code, he.Detail, wantCode)
	}
}

func TestPlanIncludeAddInsertionPointsAndLosslessBytes(t *testing.T) {
	tests := []struct {
		name     string
		before   []byte
		pattern  string
		want     []byte
		wantLine int
	}{
		{
			name:     "empty file",
			before:   nil,
			pattern:  "config.d/*",
			want:     []byte("Include config.d/*\n"),
			wantLine: 1,
		},
		{
			name:     "Host at line 1",
			before:   []byte("Host web-1\n    HostName 10.0.1.11\n"),
			pattern:  "config.d/clients/*",
			want:     []byte("Include config.d/clients/*\nHost web-1\n    HostName 10.0.1.11\n"),
			wantLine: 1,
		},
		{
			name:     "Match at line 1",
			before:   []byte("Match host *.prod\n    User ops\n"),
			pattern:  "config.d/*",
			want:     []byte("Include config.d/*\nMatch host *.prod\n    User ops\n"),
			wantLine: 1,
		},
		{
			name: "leading comments + blank + Host",
			before: []byte(
				"# Personal SSH config\n" +
					"# Keep tidy\n" +
					"\n" +
					"Host web-1\n" +
					"    HostName 10.0.1.11\n",
			),
			pattern: "config.d/clients/*",
			want: []byte(
				"# Personal SSH config\n" +
					"# Keep tidy\n" +
					"Include config.d/clients/*\n" +
					"\n" +
					"Host web-1\n" +
					"    HostName 10.0.1.11\n",
			),
			wantLine: 3,
		},
		{
			name: "after existing leading Include and before global directive",
			before: []byte(
				"# Header\n" +
					"Include config.d/base/*\n" +
					"ServerAliveInterval 60\n" +
					"\n" +
					"Host web-1\n",
			),
			pattern: "config.d/clients/*",
			want: []byte(
				"# Header\n" +
					"Include config.d/base/*\n" +
					"Include config.d/clients/*\n" +
					"ServerAliveInterval 60\n" +
					"\n" +
					"Host web-1\n",
			),
			wantLine: 3,
		},
		{
			name: "preserves # sshc: metadata attached to first Host at line 1",
			before: []byte(
				"# sshc: tags=prod group=work\n" +
					"Host web-1\n" +
					"    HostName 10.0.1.11\n",
			),
			pattern: "config.d/clients/*",
			want: []byte(
				"Include config.d/clients/*\n" +
					"# sshc: tags=prod group=work\n" +
					"Host web-1\n" +
					"    HostName 10.0.1.11\n",
			),
			wantLine: 1,
		},
		{
			name: "inserts between file header comment and # sshc: metadata",
			before: []byte(
				"# File header\n" +
					"# sshc: tags=prod\n" +
					"Host web-1\n",
			),
			pattern: "config.d/clients/*",
			want: []byte(
				"# File header\n" +
					"Include config.d/clients/*\n" +
					"# sshc: tags=prod\n" +
					"Host web-1\n",
			),
			wantLine: 2,
		},
		{
			name: "UTF-8 BOM, mixed CRLF/LF, trailing comments, unknown keywords preserved byte-for-byte",
			before: append(
				[]byte{0xEF, 0xBB, 0xBF},
				[]byte("# Top comment\r\n\r\nHost web-1\r\n    HostName 10.0.1.11 # keep\n    UseKeychain yes\r\n")...,
			),
			pattern: "~/.ssh/extra.conf",
			want: append(
				[]byte{0xEF, 0xBB, 0xBF},
				[]byte("# Top comment\r\nInclude ~/.ssh/extra.conf\r\n\r\nHost web-1\r\n    HostName 10.0.1.11 # keep\n    UseKeychain yes\r\n")...,
			),
			wantLine: 2,
		},
		{
			name:     "comment-only file without trailing newline",
			before:   []byte("# only comment"),
			pattern:  "config.d/*",
			want:     []byte("# only comment\nInclude config.d/*\n"),
			wantLine: 2,
		},
		{
			name:     "path with spaces quoted safely without expanding tilde",
			before:   []byte("Host web-1\n"),
			pattern:  "~/my ssh configs/*.conf",
			want:     []byte("Include \"~/my ssh configs/*.conf\"\nHost web-1\n"),
			wantLine: 1,
		},
		{
			name:     "never inserts inside Host block with conditional Include",
			before:   []byte("Host bastion\n    Include config.d/clients/*\n"),
			pattern:  "config.d/clients/*",
			want:     []byte("Include config.d/clients/*\nHost bastion\n    Include config.d/clients/*\n"),
			wantLine: 1,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fsys := &memFS{
				home:     "/home/alice",
				targetOS: "linux",
				files: map[string][]byte{
					"/home/alice/.ssh/config":                  tc.before,
					"/home/alice/.ssh/config.d/clients/a.conf": []byte("Host client-a\n"),
					"/home/alice/.ssh/extra.conf":              []byte("Host extra\n"),
				},
			}
			cat := loadMemCatalog(t, fsys)
			res, err := cat.PlanIncludeAdd(IncludeAddRequest{
				Pattern:  tc.pattern,
				HomeDir:  "/home/alice",
				TargetOS: "linux",
				FS:       fsys,
			})
			if err != nil {
				t.Fatalf("PlanIncludeAdd(%q): %v", tc.pattern, err)
			}
			if res.AlreadyIncluded {
				t.Fatalf("expected AlreadyIncluded=false")
			}
			if res.Line != tc.wantLine {
				t.Fatalf("Line = %d, want %d", res.Line, tc.wantLine)
			}
			if !bytes.Equal(res.Plan.After, tc.want) {
				t.Fatalf("After mismatch:\ngot:  %q\nwant: %q", res.Plan.After, tc.want)
			}
			if len(res.Changes) != 1 || res.Changes[0].Op != "add_include" || res.Changes[0].Pattern != tc.pattern || res.Changes[0].Line != tc.wantLine {
				t.Fatalf("unexpected Changes: %+v", res.Changes)
			}
		})
	}
}

func TestPlanIncludeAddValidationAndTargetFile(t *testing.T) {
	fsys := &memFS{
		home:     "/home/alice",
		targetOS: "linux",
		files: map[string][]byte{
			"/home/alice/.ssh/config":             []byte("Include config.d/work.conf\nHost root-h\n"),
			"/home/alice/.ssh/config.d/work.conf": []byte("# work\nHost work-1\n"),
			"/home/alice/.ssh/outside.conf":       []byte("Host out\n"),
			"/home/alice/.ssh/sub/more.conf":      []byte("Host more\n"),
		},
		symlinks: map[string]string{
			"/home/alice/.ssh/work-link.conf": "/home/alice/.ssh/config.d/work.conf",
		},
	}
	cat := loadMemCatalog(t, fsys)

	// --file targeting an in-tree child file works (including via symlink) and resolves relative path against ~/.ssh.
	for _, target := range []string{"~/.ssh/config.d/work.conf", "/home/alice/.ssh/work-link.conf"} {
		res, err := cat.PlanIncludeAdd(IncludeAddRequest{
			Pattern:  "sub/more.conf",
			File:     target,
			HomeDir:  "/home/alice",
			TargetOS: "linux",
			FS:       fsys,
		})
		if err != nil {
			t.Fatalf("PlanIncludeAdd --file %q: %v", target, err)
		}
		if res.File != "/home/alice/.ssh/config.d/work.conf" {
			t.Fatalf("File = %q", res.File)
		}
		if res.Resolved != "/home/alice/.ssh/sub/more.conf" {
			t.Fatalf("Resolved = %q, want ~/.ssh-relative path", res.Resolved)
		}
		if len(res.WarningCodes) != 0 {
			t.Fatalf("unexpected warnings: %v", res.WarningCodes)
		}
		wantAfter := "# work\nInclude sub/more.conf\nHost work-1\n"
		if string(res.Plan.After) != wantAfter {
			t.Fatalf("After = %q, want %q", res.Plan.After, wantAfter)
		}
	}

	// --file outside Include tree or nonexistent -> invalid_value.
	for _, badFile := range []string{"/home/alice/.ssh/outside.conf", "/home/alice/.ssh/missing.conf", "   ", "bad\nfile"} {
		_, err := cat.PlanIncludeAdd(IncludeAddRequest{
			Pattern:  "sub/more.conf",
			File:     badFile,
			HomeDir:  "/home/alice",
			TargetOS: "linux",
			FS:       fsys,
		})
		assertHostsErrorCode(t, err, "invalid_value")
	}

	// Invalid pattern inputs -> invalid_value.
	for _, badPat := range []string{"", "   ", "a\nb", "a\rb", "a\tb", `has"quote`, "config.d/[unclosed"} {
		_, err := cat.PlanIncludeAdd(IncludeAddRequest{
			Pattern:  badPat,
			HomeDir:  "/home/alice",
			TargetOS: "linux",
			FS:       fsys,
		})
		assertHostsErrorCode(t, err, "invalid_value")
	}
}

func TestPlanIncludeAddIdempotencyAndEquivalence(t *testing.T) {
	t.Run("POSIX multi-arg, relative, tilde, absolute, symlink", func(t *testing.T) {
		fsys := &memFS{
			home:     "/home/alice",
			targetOS: "linux",
			files: map[string][]byte{
				"/home/alice/.ssh/config":                  []byte("Include other.conf config.d/clients/* config.d/work.conf\nHost h\n"),
				"/home/alice/.ssh/config.d/clients/a.conf": []byte("Host a\n"),
				"/home/alice/.ssh/config.d/work.conf":      []byte("Host w\n"),
			},
			symlinks: map[string]string{
				"/home/alice/.ssh/work-sym.conf": "/home/alice/.ssh/config.d/work.conf",
				"/home/alice/.ssh/clients-link":  "/home/alice/.ssh/config.d/clients",
			},
		}
		cat := loadMemCatalog(t, fsys)
		for _, eq := range []string{
			"config.d/clients/*",
			"./config.d/clients/*",
			"~/.ssh/config.d/clients/*",
			"/home/alice/.ssh/config.d/clients/*",
			"clients-link/*",
			"work-sym.conf",
		} {
			res, err := cat.PlanIncludeAdd(IncludeAddRequest{
				Pattern:  eq,
				HomeDir:  "/home/alice",
				TargetOS: "linux",
				FS:       fsys,
			})
			if err != nil {
				t.Fatalf("PlanIncludeAdd(%q): %v", eq, err)
			}
			if !res.AlreadyIncluded || len(res.Changes) != 0 || !bytes.Equal(res.Plan.Before, res.Plan.After) {
				t.Fatalf("expected idempotent no-op for %q, got %+v", eq, res)
			}
		}
	})

	t.Run("Windows slash and case-insensitive equivalence plus spaced path quoting", func(t *testing.T) {
		fsys := &memFS{
			home:     `C:\Users\Alice`,
			targetOS: "windows",
			files: map[string][]byte{
				`c:/users/alice/.ssh/config`:                  []byte("Include config.d/clients/*\r\nHost h\r\n"),
				`c:/users/alice/.ssh/config.d/clients/a.conf`: []byte("Host a\r\n"),
			},
		}
		cat := loadMemCatalog(t, fsys)
		for _, eq := range []string{
			`config.d\clients\*`,
			`~\.ssh\CONFIG.D\clients\*`,
			`c:/users/alice/.ssh/config.d/clients/*`,
		} {
			res, err := cat.PlanIncludeAdd(IncludeAddRequest{
				Pattern:  eq,
				HomeDir:  `C:\Users\Alice`,
				TargetOS: "windows",
				FS:       fsys,
			})
			if err != nil {
				t.Fatalf("Windows PlanIncludeAdd(%q): %v", eq, err)
			}
			if !res.AlreadyIncluded {
				t.Fatalf("Windows expected AlreadyIncluded=true for %q", eq)
			}
		}

		// Windows path with spaces preserves backslashes cleanly inside double quotes.
		res, err := cat.PlanIncludeAdd(IncludeAddRequest{
			Pattern:  `C:\Users\Alice Smith\.ssh\work\*`,
			HomeDir:  `C:\Users\Alice`,
			TargetOS: "windows",
			FS:       fsys,
		})
		if err != nil {
			t.Fatalf("Windows spaced path: %v", err)
		}
		wantLine := "Include \"C:\\Users\\Alice Smith\\.ssh\\work\\*\"\r\n"
		if !strings.Contains(string(res.Plan.After), wantLine) {
			t.Fatalf("Windows spaced After = %q, want substring %q", string(res.Plan.After), wantLine)
		}
		if !slices.Equal(res.WarningCodes, []string{"include_no_match"}) {
			t.Fatalf("expected include_no_match, got %v", res.WarningCodes)
		}
	})
}

func TestPlanIncludeAddNoMatchCyclesDepthAndReadErrors(t *testing.T) {
	t.Run("no_match for missing literal, empty glob, and dotfile-only dir", func(t *testing.T) {
		fsys := &memFS{
			home:     "/home/alice",
			targetOS: "linux",
			files: map[string][]byte{
				"/home/alice/.ssh/config":                []byte("Host h\n"),
				"/home/alice/.ssh/hidden.d/.hidden.conf": []byte("Host hidden\n"),
			},
		}
		cat := loadMemCatalog(t, fsys)
		for _, pat := range []string{"missing.conf", "empty.d/*", "hidden.d/*"} {
			res, err := cat.PlanIncludeAdd(IncludeAddRequest{
				Pattern:  pat,
				HomeDir:  "/home/alice",
				TargetOS: "linux",
				FS:       fsys,
			})
			if err != nil {
				t.Fatalf("PlanIncludeAdd(%q): %v", pat, err)
			}
			if !slices.Equal(res.WarningCodes, []string{"include_no_match"}) {
				t.Fatalf("pattern %q warnings = %v, want [include_no_match]", pat, res.WarningCodes)
			}
		}
	})

	t.Run("direct, wildcard, indirect, internal, symlink, and new-root self cycles -> invalid_value", func(t *testing.T) {
		fsys := &memFS{
			home:     "/home/alice",
			targetOS: "linux",
			files: map[string][]byte{
				"/home/alice/.ssh/config":     []byte("Include sub/a.conf\nHost h\n"),
				"/home/alice/.ssh/sub/a.conf": []byte("Host a\n"),
				"/home/alice/.ssh/back.conf":  []byte("Include config\n"),
				"/home/alice/.ssh/loop1.conf": []byte("Include loop2.conf\n"),
				"/home/alice/.ssh/loop2.conf": []byte("Include loop1.conf\n"),
			},
			symlinks: map[string]string{
				"/home/alice/.ssh/root-link.conf": "/home/alice/.ssh/config",
			},
		}
		cat := loadMemCatalog(t, fsys)
		for _, req := range []IncludeAddRequest{
			{Pattern: "config"},
			{Pattern: "~/.ssh/config"},
			{Pattern: "*"},
			{Pattern: "root-link.conf"},
			{Pattern: "back.conf"},
			{Pattern: "loop1.conf"},
			{Pattern: "config", File: "/home/alice/.ssh/sub/a.conf"},
			{Pattern: "sub/a.conf", File: "/home/alice/.ssh/sub/a.conf"},
		} {
			req.HomeDir = "/home/alice"
			req.TargetOS = "linux"
			req.FS = fsys
			_, err := cat.PlanIncludeAdd(req)
			assertHostsErrorCode(t, err, "invalid_value")
		}

		// Missing default root: adding "config" or "*" is caught as self-cycle before creation.
		emptyFS := &memFS{home: "/home/alice", targetOS: "linux", files: map[string][]byte{}}
		emptyCat := loadMemCatalog(t, emptyFS)
		for _, pat := range []string{"config", "~/.ssh/config", "*"} {
			_, err := emptyCat.PlanIncludeAdd(IncludeAddRequest{
				Pattern:  pat,
				HomeDir:  "/home/alice",
				TargetOS: "linux",
				FS:       emptyFS,
			})
			assertHostsErrorCode(t, err, "invalid_value")
		}
	})

	t.Run("depth 16 allowed, depth 17 (leaf or diamond deepest path) rejected with invalid_value", func(t *testing.T) {
		files := map[string][]byte{
			"/home/alice/.ssh/config": []byte("Include d1.conf\n"),
		}
		// Build a 16-level chain: config(0) -> d1(1) -> ... -> d16(16).
		for i := 1; i <= 16; i++ {
			name := fmt.Sprintf("/home/alice/.ssh/d%d.conf", i)
			if i < 16 {
				files[name] = []byte(fmt.Sprintf("Include d%d.conf\n", i+1))
			} else {
				files[name] = []byte("Host leaf\n")
			}
		}
		files["/home/alice/.ssh/extra.conf"] = []byte("Host extra\n")

		fsys := &memFS{home: "/home/alice", targetOS: "linux", files: files}
		cat := loadMemCatalog(t, fsys)

		// Adding Include inside d15 (depth 15 -> extra at depth 16) MUST succeed.
		res, err := cat.PlanIncludeAdd(IncludeAddRequest{
			Pattern:  "extra.conf",
			File:     "/home/alice/.ssh/d15.conf",
			HomeDir:  "/home/alice",
			TargetOS: "linux",
			FS:       fsys,
		})
		if err != nil {
			t.Fatalf("depth 16 should be allowed, got: %v", err)
		}
		if res.Line != 2 {
			t.Fatalf("Line = %d, want 2", res.Line)
		}

		// Adding Include inside d16 (depth 16 -> extra at depth 17) MUST fail with invalid_value.
		_, err = cat.PlanIncludeAdd(IncludeAddRequest{
			Pattern:  "extra.conf",
			File:     "/home/alice/.ssh/d16.conf",
			HomeDir:  "/home/alice",
			TargetOS: "linux",
			FS:       fsys,
		})
		assertHostsErrorCode(t, err, "invalid_value")

		// Diamond case: root -> d15 directly (depth 1) AND root -> d1..d15 (depth 15).
		// Adding Include pointing to a 2-level chain (x -> y) inside d15 hits depth 17 on the deep branch!
		files["/home/alice/.ssh/config"] = []byte("Include d15.conf\nInclude d1.conf\n")
		files["/home/alice/.ssh/x.conf"] = []byte("Include y.conf\n")
		files["/home/alice/.ssh/y.conf"] = []byte("Host y\n")
		diamondCat := loadMemCatalog(t, fsys)
		_, err = diamondCat.PlanIncludeAdd(IncludeAddRequest{
			Pattern:  "x.conf",
			File:     "/home/alice/.ssh/d15.conf",
			HomeDir:  "/home/alice",
			TargetOS: "linux",
			FS:       fsys,
		})
		assertHostsErrorCode(t, err, "invalid_value")
	})

	t.Run("unreadable newly matched file returns read_failed", func(t *testing.T) {
		fsys := &memFS{
			home:     "/home/alice",
			targetOS: "linux",
			files: map[string][]byte{
				"/home/alice/.ssh/config": []byte("Host h\n"),
			},
			denied: map[string]bool{
				"/home/alice/.ssh/secret.conf": true,
			},
		}
		cat := loadMemCatalog(t, fsys)
		_, err := cat.PlanIncludeAdd(IncludeAddRequest{
			Pattern:  "secret.conf",
			HomeDir:  "/home/alice",
			TargetOS: "linux",
			FS:       fsys,
		})
		assertHostsErrorCode(t, err, "read_failed")
	})
}

func TestPlanIncludeAddConcurrentModificationAndBackupOverlap(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	stateDir := filepath.Join(home, "state")
	t.Setenv("XDG_STATE_HOME", stateDir)

	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(filepath.Join(sshDir, "config.d"), 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(sshDir, "config")
	if err := os.WriteFile(cfgPath, []byte("Host web-1\n    HostName 10.0.1.11\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sshDir, "config.d", "a.conf"), []byte("Host a\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Concurrent external edit between Capture and Commit returns concurrent_modification.
	tree, err := sc.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	res, err := Index(tree).PlanIncludeAdd(IncludeAddRequest{Pattern: "config.d/*"})
	if err != nil {
		t.Fatal(err)
	}
	if err := res.Plan.Capture(); err != nil {
		t.Fatal(err)
	}
	external := []byte("# external change\nHost web-1\n    HostName 10.0.1.11\n")
	if err := os.WriteFile(cfgPath, external, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = res.Plan.Commit()
	assertHostsErrorCode(t, err, "concurrent_modification")
	got, _ := os.ReadFile(cfgPath)
	if !bytes.Equal(got, external) {
		t.Fatalf("external edit was overwritten: %q", got)
	}

	// Backup directory overlapping newly added Include directory returns write_failed.
	backupsDir := filepath.Join(stateDir, "sshc", "backups")
	if err := os.MkdirAll(backupsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	tree2, err := sc.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	patOverlap := filepath.Join(backupsDir, "*")
	if runtime.GOOS == "windows" {
		patOverlap = filepath.ToSlash(patOverlap)
	}
	res2, err := Index(tree2).PlanIncludeAdd(IncludeAddRequest{Pattern: patOverlap})
	if err != nil {
		t.Fatalf("PlanIncludeAdd overlap: %v", err)
	}
	if err := res2.Plan.Capture(); err != nil {
		t.Fatal(err)
	}
	_, err = res2.Plan.Commit()
	assertHostsErrorCode(t, err, "write_failed")
	got2, _ := os.ReadFile(cfgPath)
	if !bytes.Equal(got2, external) {
		t.Fatalf("config modified despite backup overlap failure: %q", got2)
	}
}
