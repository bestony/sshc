package sshconfig

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"
)

type fakeFileInfo struct {
	name string
	size int64
	dir  bool
}

func (f fakeFileInfo) Name() string       { return f.name }
func (f fakeFileInfo) Size() int64        { return f.size }
func (f fakeFileInfo) Mode() fs.FileMode  { return 0o600 }
func (f fakeFileInfo) ModTime() time.Time { return time.Time{} }
func (f fakeFileInfo) IsDir() bool        { return f.dir }
func (f fakeFileInfo) Sys() any           { return nil }

type fakeFS struct {
	home     string
	targetOS string
	files    map[string][]byte
	symlinks map[string]string
	denied   map[string]bool
}

func (f *fakeFS) norm(p string) string {
	if f.targetOS == "windows" {
		return strings.ToLower(strings.ReplaceAll(p, `\`, `/`))
	}
	return path.Clean(p)
}

func (f *fakeFS) resolveLink(p string) string {
	cur := p
	for range 16 {
		if target, ok := f.symlinks[f.norm(cur)]; ok {
			cur = target
			continue
		}
		break
	}
	return cur
}

func (f *fakeFS) ReadFile(name string) ([]byte, error) {
	if f.denied[f.norm(name)] {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrPermission}
	}
	target := f.resolveLink(name)
	if f.denied[f.norm(target)] {
		return nil, &fs.PathError{Op: "open", Path: target, Err: fs.ErrPermission}
	}
	data, ok := f.files[f.norm(target)]
	if !ok {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
	}
	return append([]byte(nil), data...), nil
}

func (f *fakeFS) Stat(name string) (fs.FileInfo, error) {
	if f.denied[f.norm(name)] {
		return nil, &fs.PathError{Op: "stat", Path: name, Err: fs.ErrPermission}
	}
	target := f.resolveLink(name)
	if f.denied[f.norm(target)] {
		return nil, &fs.PathError{Op: "stat", Path: target, Err: fs.ErrPermission}
	}
	data, ok := f.files[f.norm(target)]
	if !ok {
		return nil, &fs.PathError{Op: "stat", Path: name, Err: fs.ErrNotExist}
	}
	return fakeFileInfo{name: path.Base(f.norm(target)), size: int64(len(data))}, nil
}

func (f *fakeFS) EvalSymlinks(name string) (string, error) {
	target := f.resolveLink(name)
	if _, ok := f.files[f.norm(target)]; !ok && !f.denied[f.norm(target)] {
		return "", &fs.PathError{Op: "lstat", Path: name, Err: fs.ErrNotExist}
	}
	return target, nil
}

func (f *fakeFS) Glob(pattern string) ([]string, error) {
	normPat := f.norm(pattern)
	var matches []string
	all := make(map[string]string)
	for k := range f.files {
		all[k] = k
	}
	for k := range f.symlinks {
		all[k] = k
	}
	for k := range f.denied {
		all[k] = k
	}
	for k := range all {
		ok, err := path.Match(normPat, k)
		if err != nil {
			return nil, err
		}
		if ok {
			if f.targetOS == "windows" {
				matches = append(matches, strings.ReplaceAll(k, "/", `\`))
			} else {
				matches = append(matches, k)
			}
		}
	}
	sort.Strings(matches)
	return matches, nil
}

func (f *fakeFS) UserHomeDir() (string, error) {
	return f.home, nil
}

func TestLoadIncludeOrderNestedBaseDotSkipAndWindows(t *testing.T) {
	// 1. Real OS temporary directory test: multi-path Include, lexical glob, dotfile skip,
	// and nested subfile relative Include resolving against ~/.ssh (NOT subfile dir).
	tmpHome := t.TempDir()
	sshDir := filepath.Join(tmpHome, ".ssh")
	confDir := filepath.Join(sshDir, "conf.d")
	if err := os.MkdirAll(confDir, 0o700); err != nil {
		t.Fatal(err)
	}

	mustWrite := func(p, content string) {
		t.Helper()
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	mustWrite(filepath.Join(sshDir, "config"), "Include conf.d/*.conf ~/extra.conf\n")
	mustWrite(filepath.Join(confDir, ".tmp.conf"), "Host ignored\n  User bad\n")
	mustWrite(filepath.Join(confDir, "20-second.conf"), "Host second\n  User two\n")
	mustWrite(filepath.Join(confDir, "10-first.conf"), "Include root-rel.inc\nHost first\n  User one\n")
	// Put root-rel.inc in ~/.ssh (OpenSSH base) AND a decoy in conf.d/ (must NOT be chosen).
	mustWrite(filepath.Join(sshDir, "root-rel.inc"), "Host rel\n  User from_ssh_root\n")
	mustWrite(filepath.Join(confDir, "root-rel.inc"), "Host rel\n  User wrong_sub_dir\n")
	mustWrite(filepath.Join(tmpHome, "extra.conf"), "Host extra\n  User three\n")

	tree, err := LoadFile(filepath.Join(sshDir, "config"), WithHomeDir(tmpHome), WithSSHDir(sshDir))
	if err != nil {
		t.Fatalf("LoadFile error: %v", err)
	}

	// Expected load order: config -> 10-first.conf -> root-rel.inc (from ~/.ssh) -> 20-second.conf -> extra.conf
	// .tmp.conf MUST be skipped!
	wantBases := []string{"config", "10-first.conf", "root-rel.inc", "20-second.conf", "extra.conf"}
	if len(tree.Files) != len(wantBases) {
		gotPaths := make([]string, len(tree.Files))
		for i, doc := range tree.Files {
			gotPaths[i] = doc.Path
		}
		t.Fatalf("loaded %d files (%v), want %d (%v)", len(tree.Files), gotPaths, len(wantBases), wantBases)
	}
	for i, want := range wantBases {
		if filepath.Base(tree.Files[i].Path) != want {
			t.Errorf("Files[%d] = %q, want base %q", i, tree.Files[i].Path, want)
		}
	}
	// Confirm root-rel.conf came from ~/.ssh, not ~/.ssh/conf.d.
	if filepath.Dir(tree.Files[2].Path) != sshDir {
		t.Errorf("nested relative Include resolved to %q, want parent %q", tree.Files[2].Path, sshDir)
	}

	// 2. Windows path separators (/ and \) & system config relative base via fakeFS.
	winFS := &fakeFS{
		home:     `C:\Users\alice`,
		targetOS: "windows",
		files: map[string][]byte{
			`c:/users/alice/.ssh/config`:        []byte("Include conf.d/*.conf ~\\extra\\win.conf\r\n"),
			`c:/users/alice/.ssh/conf.d/a.conf`: []byte("Host win-a\r\n  User alice\r\n"),
			`c:/users/alice/.ssh/conf.d/.swap`:  []byte("Host swap\r\n  User hidden\r\n"),
			`c:/users/alice/extra/win.conf`:     []byte("Host win-extra\r\n  Port 2222\r\n"),
		},
	}
	winTree, err := LoadDefault(WithFileSystem(winFS), WithTargetOS("windows"))
	if err != nil {
		t.Fatalf("Windows LoadDefault error: %v", err)
	}
	if len(winTree.Files) != 3 {
		t.Fatalf("Windows loaded %d files, want 3 (config, a.conf, win.conf)", len(winTree.Files))
	}

	// 3. System config relative Include base (/etc/ssh).
	sysFS := &fakeFS{
		home:     "/home/alice",
		targetOS: "linux",
		files: map[string][]byte{
			"/etc/ssh/ssh_config":               []byte("Include ssh_config.d/*.conf\n"),
			"/etc/ssh/ssh_config.d/01-sys.conf": []byte("Host *\n  SendEnv LANG\n"),
		},
	}
	sysTree, err := LoadFile("/etc/ssh/ssh_config", WithFileSystem(sysFS), WithSystemConfig(true), WithTargetOS("linux"))
	if err != nil {
		t.Fatalf("System LoadFile error: %v", err)
	}
	if len(sysTree.Files) != 2 {
		t.Fatalf("System loaded %d files, want 2", len(sysTree.Files))
	}
}

func TestLoadIncludeMissingCycleDepthAndPermissions(t *testing.T) {
	hasCode := func(diags []Diagnostic, code ErrorCode) bool {
		for _, d := range diags {
			if d.Code == code {
				return true
			}
		}
		return false
	}

	// 1. Missing literal file & unmatched glob are non-fatal warnings; sibling valid file still loads.
	t.Run("missing and unmatched glob non-fatal", func(t *testing.T) {
		fsys := &fakeFS{
			home:     "/home/u",
			targetOS: "linux",
			files: map[string][]byte{
				"/home/u/.ssh/config":  []byte("Include missing.conf empty/*.conf ok.conf\nHost main\n  User root\n"),
				"/home/u/.ssh/ok.conf": []byte("Host ok\n  User alice\n"),
			},
		}
		tree, err := LoadDefault(WithFileSystem(fsys), WithTargetOS("linux"))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(tree.Files) != 2 {
			t.Fatalf("expected 2 loaded files, got %d", len(tree.Files))
		}
		inc := tree.Root.Sections[0].Nodes[0].(*Directive).Include
		if len(inc.Entries) != 3 {
			t.Fatalf("expected 3 include entries, got %d", len(inc.Entries))
		}
		if inc.Entries[0].Status != IncludeNotFound || inc.Entries[1].Status != IncludeNoMatch || inc.Entries[2].Status != IncludeLoaded {
			t.Errorf("unexpected statuses: %+v", inc.Entries)
		}
		if !hasCode(tree.Diagnostics, ErrIncludeNotFound) {
			t.Errorf("expected ErrIncludeNotFound warning, got %+v", tree.Diagnostics)
		}
	})

	// 2. Direct cycle AND symlink cycle detection.
	t.Run("direct and symlink include cycles", func(t *testing.T) {
		fsys := &fakeFS{
			home:     "/home/u",
			targetOS: "linux",
			files: map[string][]byte{
				"/home/u/.ssh/config": []byte("Include a.conf link_to_root.conf\n"),
				"/home/u/.ssh/a.conf": []byte("Include b.conf\n"),
				"/home/u/.ssh/b.conf": []byte("Include a.conf\n"),
			},
			symlinks: map[string]string{
				"/home/u/.ssh/link_to_root.conf": "/home/u/.ssh/config",
			},
		}
		tree, err := LoadDefault(WithFileSystem(fsys), WithTargetOS("linux"))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		cycleCount := 0
		for _, d := range tree.Diagnostics {
			if d.Code == ErrIncludeCycle && d.Severity == SeverityError {
				cycleCount++
			}
		}
		if cycleCount != 2 {
			t.Errorf("expected 2 include_cycle diagnostics (direct + symlink), got %d: %+v", cycleCount, tree.Diagnostics)
		}
	})

	// 3. Recursion depth limit (OpenSSH READCONF_MAX_DEPTH = 16).
	t.Run("include depth exceeded beyond 16", func(t *testing.T) {
		files := map[string][]byte{
			"/home/u/.ssh/config": []byte("Include d1.conf\n"),
		}
		for i := 1; i <= 18; i++ {
			name := fmt.Sprintf("/home/u/.ssh/d%d.conf", i)
			if i < 18 {
				files[name] = []byte(fmt.Sprintf("Include d%d.conf\n", i+1))
			} else {
				files[name] = []byte("Host deep\n  User deep\n")
			}
		}
		fsys := &fakeFS{home: "/home/u", targetOS: "linux", files: files}
		tree, err := LoadDefault(WithFileSystem(fsys), WithTargetOS("linux"))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		// Depth 0 (root) + 16 nested files = 17 loaded files; d17 is blocked.
		if len(tree.Files) != 17 {
			t.Errorf("loaded %d files, want 17 (root + 16 nested)", len(tree.Files))
		}
		if !hasCode(tree.Diagnostics, ErrIncludeDepthExceeded) {
			t.Errorf("expected ErrIncludeDepthExceeded diagnostic, got %+v", tree.Diagnostics)
		}
	})

	// 4. Permission denied (Windows ACL / Unix mode via fakeFS, plus real OS chmod on non-root Unix).
	t.Run("permission denied on include and root", func(t *testing.T) {
		fsys := &fakeFS{
			home:     `C:\Users\alice`,
			targetOS: "windows",
			files: map[string][]byte{
				`c:/users/alice/.ssh/config`:  []byte("Include secret.conf ok.conf\r\n"),
				`c:/users/alice/.ssh/ok.conf`: []byte("Host ok\r\n  User alice\r\n"),
			},
			denied: map[string]bool{
				`c:/users/alice/.ssh/secret.conf`: true,
			},
		}
		tree, err := LoadDefault(WithFileSystem(fsys), WithTargetOS("windows"))
		if err != nil {
			t.Fatalf("include permission error should not abort tree load, got %v", err)
		}
		if len(tree.Files) != 2 {
			t.Errorf("expected ok.conf to still load alongside denied include, got %d files", len(tree.Files))
		}
		if !hasCode(tree.Diagnostics, ErrFilePermissionDenied) {
			t.Errorf("expected ErrFilePermissionDenied diagnostic, got %+v", tree.Diagnostics)
		}

		// Real Unix chmod 0000 test when running as non-root on Unix.
		if runtime.GOOS != "windows" && os.Geteuid() != 0 {
			dir := t.TempDir()
			sshDir := filepath.Join(dir, ".ssh")
			if err := os.MkdirAll(sshDir, 0o700); err != nil {
				t.Fatal(err)
			}
			locked := filepath.Join(sshDir, "locked.conf")
			if err := os.WriteFile(locked, []byte("Host x\n  User x\n"), 0o000); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(locked, 0o600) })
			mainCfg := filepath.Join(sshDir, "config")
			if err := os.WriteFile(mainCfg, []byte("Include locked.conf\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			osTree, err := LoadFile(mainCfg, WithHomeDir(dir), WithSSHDir(sshDir))
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !hasCode(osTree.Diagnostics, ErrFilePermissionDenied) {
				t.Errorf("expected real OS ErrFilePermissionDenied, got %+v", osTree.Diagnostics)
			}
		}
	})
}

func TestLoadDefaultCrossPlatformReadOnlyAndZeroSideEffects(t *testing.T) {
	// 1. Missing ~/.ssh/config with isolated HOME / USERPROFILE / XDG and empty PATH (no system ssh).
	t.Run("missing default config creates no directories and needs no ssh", func(t *testing.T) {
		tmpHome := t.TempDir()
		xdgConfig := filepath.Join(tmpHome, "xdg-config")
		xdgState := filepath.Join(tmpHome, "xdg-state")
		t.Setenv("HOME", tmpHome)
		t.Setenv("USERPROFILE", tmpHome)
		t.Setenv("XDG_CONFIG_HOME", xdgConfig)
		t.Setenv("XDG_STATE_HOME", xdgState)
		t.Setenv("PATH", "")

		tree, err := LoadDefault()
		if err != nil {
			t.Fatalf("missing default config should not error, got %v", err)
		}
		if tree.Exists || tree.Root != nil {
			t.Fatalf("expected Exists=false Root=nil, got %+v", tree)
		}

		for _, mustNotExist := range []string{
			filepath.Join(tmpHome, ".ssh"),
			filepath.Join(tmpHome, ".config", "sshc"),
			filepath.Join(tmpHome, ".local", "state", "sshc"),
			filepath.Join(xdgConfig, "sshc"),
			filepath.Join(xdgState, "sshc"),
		} {
			if _, statErr := os.Stat(mustNotExist); !os.IsNotExist(statErr) {
				t.Errorf("path %q must not be created during LoadDefault (err=%v)", mustNotExist, statErr)
			}
		}
	})

	// 2. Existing symlinked CRLF+BOM ~/.ssh/config remains untouched byte-for-byte, symlink target & mode unchanged.
	t.Run("existing symlinked CRLF+BOM config untouched", func(t *testing.T) {
		tmpHome := t.TempDir()
		sshDir := filepath.Join(tmpHome, ".ssh")
		if err := os.MkdirAll(sshDir, 0o700); err != nil {
			t.Fatal(err)
		}
		realTarget := filepath.Join(tmpHome, "real_ssh_config")
		origBytes := append([]byte{0xEF, 0xBB, 0xBF}, []byte("Host usdevbox\r\n  User root\r\n  HostName 170.106.116.76\r\n")...)
		if err := os.WriteFile(realTarget, origBytes, 0o600); err != nil {
			t.Fatal(err)
		}
		origStat, err := os.Stat(realTarget)
		if err != nil {
			t.Fatal(err)
		}

		cfgPath := filepath.Join(sshDir, "config")
		symlinkCreated := false
		if err := os.Symlink(realTarget, cfgPath); err == nil {
			symlinkCreated = true
		} else {
			// Fallback on unprivileged Windows environments without symlink privileges.
			if writeErr := os.WriteFile(cfgPath, origBytes, 0o600); writeErr != nil {
				t.Fatal(writeErr)
			}
		}

		t.Setenv("HOME", tmpHome)
		t.Setenv("USERPROFILE", tmpHome)
		t.Setenv("PATH", "")

		tree, err := LoadDefault()
		if err != nil {
			t.Fatalf("LoadDefault error: %v", err)
		}
		if !tree.Exists || tree.Root == nil {
			t.Fatalf("expected default config loaded")
		}
		if !bytes.Equal(tree.Root.Bytes(), origBytes) {
			t.Errorf("round-trip bytes mismatch")
		}
		res := tree.Resolve("usdevbox", EvalContext{})
		if v, ok := res.Get("HostName"); !ok || v.RawValue != "170.106.116.76" {
			t.Errorf("usdevbox HostName = %+v, want 170.106.116.76", v)
		}

		// Verify zero file/symlink/permission mutations and zero sshc directory creation.
		afterBytes, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(afterBytes, origBytes) {
			t.Errorf("source file bytes were modified")
		}
		if symlinkCreated {
			gotTarget, err := os.Readlink(cfgPath)
			if err != nil || gotTarget != realTarget {
				t.Errorf("symlink target changed: got %q (err=%v), want %q", gotTarget, err, realTarget)
			}
		}
		afterStat, err := os.Stat(realTarget)
		if err != nil {
			t.Fatal(err)
		}
		if afterStat.Mode() != origStat.Mode() {
			t.Errorf("file mode changed: got %v, want %v", afterStat.Mode(), origStat.Mode())
		}
		for _, mustNotExist := range []string{
			filepath.Join(tmpHome, ".config", "sshc"),
			filepath.Join(tmpHome, ".local", "state", "sshc"),
		} {
			if _, statErr := os.Stat(mustNotExist); !os.IsNotExist(statErr) {
				t.Errorf("path %q must not be created", mustNotExist)
			}
		}
	})

	// 3. Root config permission denied (Windows ACL / Unix mode) returns structured diagnostic & fs.ErrPermission.
	t.Run("root config permission denied", func(t *testing.T) {
		fsys := &fakeFS{
			home:     `C:\Users\alice`,
			targetOS: "windows",
			denied:   map[string]bool{`c:/users/alice/.ssh/config`: true},
		}
		tree, err := LoadDefault(WithFileSystem(fsys), WithTargetOS("windows"))
		if !errors.Is(err, fs.ErrPermission) {
			t.Fatalf("expected fs.ErrPermission, got %v", err)
		}
		if tree == nil || !tree.Exists || len(tree.Diagnostics) == 0 || tree.Diagnostics[0].Code != ErrFilePermissionDenied {
			t.Errorf("expected ErrFilePermissionDenied diagnostic on tree, got %+v", tree)
		}
	})
}

func TestLoadIncludeEntryTargetsMixedAndEdgeCases(t *testing.T) {
	t.Run("mixed glob preserves loaded, denied, and cycle targets in order", func(t *testing.T) {
		fsys := &fakeFS{
			home:     "/home/u",
			targetOS: "linux",
			files: map[string][]byte{
				"/home/u/.ssh/config":         []byte("Include config.d/* [bad missing.conf empty.d/*\n"),
				"/home/u/.ssh/config.d/01-ok": []byte("Host ok\n  User alice\n"),
			},
			denied: map[string]bool{
				"/home/u/.ssh/config.d/02-denied": true,
			},
			symlinks: map[string]string{
				"/home/u/.ssh/config.d/03-loop": "/home/u/.ssh/config",
			},
		}
		tree, err := LoadDefault(WithFileSystem(fsys), WithTargetOS("linux"))
		if err != nil {
			t.Fatalf("LoadDefault error: %v", err)
		}
		inc := tree.Root.Sections[0].Nodes[0].(*Directive).Include
		if len(inc.Entries) != 4 {
			t.Fatalf("entries = %d, want 4", len(inc.Entries))
		}

		// Entry 0: mixed glob config.d/*
		e0 := inc.Entries[0]
		if e0.Status != IncludeLoaded || e0.ErrorCode != "" || len(e0.Documents) != 1 || len(e0.Targets) != 3 {
			t.Fatalf("mixed glob entry = %+v", e0)
		}
		if e0.Targets[0].Path != "/home/u/.ssh/config.d/01-ok" || e0.Targets[0].Status != IncludeLoaded || e0.Targets[0].Document == nil {
			t.Errorf("target[0] = %+v", e0.Targets[0])
		}
		if e0.Targets[1].Path != "/home/u/.ssh/config.d/02-denied" || e0.Targets[1].Status != IncludeError || e0.Targets[1].ErrorCode != ErrFilePermissionDenied || e0.Targets[1].Document != nil {
			t.Errorf("target[1] = %+v", e0.Targets[1])
		}
		if e0.Targets[2].Path != "/home/u/.ssh/config.d/03-loop" || e0.Targets[2].Status != IncludeCycle || e0.Targets[2].ErrorCode != ErrIncludeCycle || e0.Targets[2].Document != nil {
			t.Errorf("target[2] = %+v", e0.Targets[2])
		}

		// Entry 1: invalid glob pattern [bad
		e1 := inc.Entries[1]
		if e1.Status != IncludeError || e1.ErrorCode != ErrFileReadError || len(e1.Targets) != 0 {
			t.Errorf("bad glob entry = %+v", e1)
		}

		// Entry 2: literal missing.conf
		e2 := inc.Entries[2]
		if e2.Status != IncludeNotFound || e2.ErrorCode != ErrIncludeNotFound || len(e2.Targets) != 0 {
			t.Errorf("missing entry = %+v", e2)
		}

		// Entry 3: unmatched glob empty.d/*
		e3 := inc.Entries[3]
		if e3.Status != IncludeNoMatch || e3.ErrorCode != ErrIncludeNotFound || len(e3.Targets) != 0 {
			t.Errorf("no_match entry = %+v", e3)
		}
	})

	t.Run("literal cycle, literal denied, and depth exceeded targets", func(t *testing.T) {
		files := map[string][]byte{
			"/home/u/.ssh/config": []byte("Include config locked.conf d1.conf\n"),
		}
		for i := 1; i <= 17; i++ {
			name := fmt.Sprintf("/home/u/.ssh/d%d.conf", i)
			if i < 17 {
				files[name] = []byte(fmt.Sprintf("Include d%d.conf\n", i+1))
			} else {
				files[name] = []byte("Host deep\n")
			}
		}
		fsys := &fakeFS{
			home:     "/home/u",
			targetOS: "linux",
			files:    files,
			denied:   map[string]bool{"/home/u/.ssh/locked.conf": true},
		}
		tree, err := LoadDefault(WithFileSystem(fsys), WithTargetOS("linux"))
		if err != nil {
			t.Fatalf("LoadDefault error: %v", err)
		}
		inc := tree.Root.Sections[0].Nodes[0].(*Directive).Include
		if inc.Entries[0].Status != IncludeCycle || inc.Entries[0].ErrorCode != ErrIncludeCycle || len(inc.Entries[0].Targets) != 1 || inc.Entries[0].Targets[0].Status != IncludeCycle {
			t.Errorf("literal cycle = %+v", inc.Entries[0])
		}
		if inc.Entries[1].Status != IncludeError || inc.Entries[1].ErrorCode != ErrFilePermissionDenied || len(inc.Entries[1].Targets) != 1 || inc.Entries[1].Targets[0].ErrorCode != ErrFilePermissionDenied {
			t.Errorf("literal denied = %+v", inc.Entries[1])
		}
		// Walk down 16 nested files to verify depth_exceeded entry has empty Targets.
		cur := inc.Entries[2].Targets[0].Document
		for i := 1; i < 16; i++ {
			nextInc := cur.Sections[0].Nodes[0].(*Directive).Include
			cur = nextInc.Entries[0].Targets[0].Document
		}
		leafInc := cur.Sections[0].Nodes[0].(*Directive).Include
		if leafInc.Entries[0].Status != IncludeDepthExceeded || leafInc.Entries[0].ErrorCode != ErrIncludeDepthExceeded || len(leafInc.Entries[0].Targets) != 0 {
			t.Errorf("depth exceeded leaf = %+v", leafInc.Entries[0])
		}
	})
}

func TestResolveIncludePatternAndCanonicalHelpers(t *testing.T) {
	t.Run("POSIX resolution and symlink canonicalization", func(t *testing.T) {
		fsys := &fakeFS{
			home:     "/home/alice",
			targetOS: "linux",
			files: map[string][]byte{
				"/home/alice/.ssh/config.d/work.conf": []byte("Host w\n"),
			},
			symlinks: map[string]string{
				"/home/alice/.ssh/link.conf": "/home/alice/.ssh/config.d/work.conf",
			},
		}
		opts := []LoadOption{WithFileSystem(fsys), WithHomeDir("/home/alice"), WithTargetOS("linux")}

		want := "/home/alice/.ssh/config.d/clients/*"
		for _, raw := range []string{
			"config.d/clients/*",
			"./config.d/clients/*",
			"~/.ssh/config.d/clients/*",
			"/home/alice/.ssh/config.d/clients/*",
			"/home/alice/.ssh/config.d/sub/../clients/*",
		} {
			if got := ResolveIncludePattern(raw, opts...); got != want {
				t.Errorf("ResolveIncludePattern(%q) = %q, want %q", raw, got, want)
			}
			if !HasGlobMeta(raw) {
				t.Errorf("HasGlobMeta(%q) = false, want true", raw)
			}
		}

		if HasGlobMeta("config.d/work.conf") {
			t.Errorf("HasGlobMeta(literal) = true, want false")
		}
		if !HasGlobMeta("config.d/host?.conf") || !HasGlobMeta("config.d/host[0-9].conf") {
			t.Errorf("HasGlobMeta(?/[) = false, want true")
		}

		linkKey := CanonicalPathKey(ResolveIncludePattern("link.conf", opts...), opts...)
		realKey := CanonicalPathKey(ResolveIncludePattern("config.d/work.conf", opts...), opts...)
		if linkKey != realKey || realKey != "/home/alice/.ssh/config.d/work.conf" {
			t.Errorf("CanonicalPathKey link=%q real=%q", linkKey, realKey)
		}
	})

	t.Run("Windows resolution and case-insensitive canonical key", func(t *testing.T) {
		fsys := &fakeFS{
			home:     `C:\Users\Alice`,
			targetOS: "windows",
			files: map[string][]byte{
				`c:/users/alice/.ssh/config.d/work.conf`: []byte("Host w\n"),
			},
		}
		opts := []LoadOption{WithFileSystem(fsys), WithHomeDir(`C:\Users\Alice`), WithTargetOS("windows")}

		want := `C:\Users\Alice\.ssh\config.d\clients\*`
		for _, raw := range []string{
			`config.d\clients\*`,
			`config.d/clients/*`,
			`./config.d/clients/*`,
			`~\.ssh\config.d\clients\*`,
			`~/.ssh/config.d/clients/*`,
			`C:\Users\Alice\.ssh\config.d\clients\*`,
		} {
			if got := ResolveIncludePattern(raw, opts...); got != want {
				t.Errorf("ResolveIncludePattern(%q) = %q, want %q", raw, got, want)
			}
		}

		k1 := CanonicalPathKey(`C:\Users\Alice\.ssh\config.d\clients\*`, opts...)
		k2 := CanonicalPathKey(`c:/users/alice/.ssh/config.d/clients/*`, opts...)
		if k1 != k2 || k1 != `c:\users\alice\.ssh\config.d\clients\*` {
			t.Errorf("Windows CanonicalPathKey mismatch: k1=%q k2=%q", k1, k2)
		}
	})
}

func TestLoadFileAllowMissing(t *testing.T) {
	t.Run("missing_posix_and_windows_paths_return_exists_false_nil_err", func(t *testing.T) {
		fsysPOSIX := &fakeFS{home: "/home/alice", targetOS: "linux"}
		tree, err := LoadFileAllowMissing("~/work/ssh_config", WithFileSystem(fsysPOSIX), WithTargetOS("linux"))
		if err != nil {
			t.Fatalf("LoadFileAllowMissing POSIX err = %v", err)
		}
		if tree == nil || tree.Exists || tree.Root != nil || tree.RootPath != "/home/alice/work/ssh_config" {
			t.Fatalf("POSIX missing tree = %+v", tree)
		}

		fsysWin := &fakeFS{home: `C:\Users\Alice`, targetOS: "windows"}
		winTree, err := LoadFileAllowMissing(`~\work\ssh_config`, WithFileSystem(fsysWin), WithTargetOS("windows"))
		if err != nil {
			t.Fatalf("LoadFileAllowMissing Windows err = %v", err)
		}
		if winTree == nil || winTree.Exists || winTree.Root != nil || winTree.RootPath != `C:\Users\Alice\work\ssh_config` {
			t.Fatalf("Windows missing tree = %+v", winTree)
		}
	})

	t.Run("existing_file_loads_with_includes", func(t *testing.T) {
		fsys := &fakeFS{
			home:     "/home/alice",
			targetOS: "linux",
			files: map[string][]byte{
				"/home/alice/work/ssh_config":         []byte("Include /home/alice/work/sub.conf\nHost app\n  HostName 10.0.0.1\n"),
				"/home/alice/work/sub.conf":           []byte("Host db\n  HostName 10.0.0.2\n"),
			},
		}
		tree, err := LoadFileAllowMissing("~/work/ssh_config", WithFileSystem(fsys), WithTargetOS("linux"))
		if err != nil {
			t.Fatalf("LoadFileAllowMissing existing err = %v", err)
		}
		if !tree.Exists || len(tree.Files) != 2 {
			t.Fatalf("existing tree = Exists:%v Files:%d, want true/2", tree.Exists, len(tree.Files))
		}
	})

	t.Run("permission_denied_and_directory_still_return_error", func(t *testing.T) {
		fsys := &fakeFS{
			home:     "/home/alice",
			targetOS: "linux",
			denied:   map[string]bool{"/home/alice/work/locked": true},
		}
		if _, err := LoadFileAllowMissing("/home/alice/work/locked", WithFileSystem(fsys), WithTargetOS("linux")); !errors.Is(err, fs.ErrPermission) {
			t.Fatalf("permission denied err = %v, want fs.ErrPermission", err)
		}

		dir := t.TempDir()
		if _, err := LoadFileAllowMissing(dir); err == nil {
			t.Fatalf("expected error loading directory %q", dir)
		}
	})
}
