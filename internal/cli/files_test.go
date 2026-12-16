package cli

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/bestony/sshc/internal/schema"
	sc "github.com/bestony/sshc/internal/sshconfig"
	"github.com/bestony/sshc/internal/ui"
	"github.com/charmbracelet/x/ansi"
)

type cliFakeFileInfo struct {
	name string
	size int64
	dir  bool
}

func (f cliFakeFileInfo) Name() string       { return f.name }
func (f cliFakeFileInfo) Size() int64        { return f.size }
func (f cliFakeFileInfo) Mode() fs.FileMode  { return 0o600 }
func (f cliFakeFileInfo) ModTime() time.Time { return time.Time{} }
func (f cliFakeFileInfo) IsDir() bool        { return f.dir }
func (f cliFakeFileInfo) Sys() any           { return nil }

type cliFakeFS struct {
	home     string
	targetOS string
	files    map[string][]byte
	symlinks map[string]string
	denied   map[string]bool
	dirs     map[string]bool
}

func (f *cliFakeFS) norm(p string) string {
	if f.targetOS == "windows" {
		return strings.ToLower(strings.ReplaceAll(p, `\`, `/`))
	}
	return path.Clean(p)
}

func (f *cliFakeFS) resolveLink(p string) string {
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

func (f *cliFakeFS) ReadFile(name string) ([]byte, error) {
	if f.denied[f.norm(name)] {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrPermission}
	}
	if f.dirs[f.norm(name)] {
		return nil, &fs.PathError{Op: "read", Path: name, Err: fs.ErrInvalid}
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

func (f *cliFakeFS) Stat(name string) (fs.FileInfo, error) {
	if f.denied[f.norm(name)] {
		return nil, &fs.PathError{Op: "stat", Path: name, Err: fs.ErrPermission}
	}
	if f.dirs[f.norm(name)] {
		return cliFakeFileInfo{name: path.Base(f.norm(name)), dir: true}, nil
	}
	target := f.resolveLink(name)
	if f.denied[f.norm(target)] {
		return nil, &fs.PathError{Op: "stat", Path: target, Err: fs.ErrPermission}
	}
	data, ok := f.files[f.norm(target)]
	if !ok {
		return nil, &fs.PathError{Op: "stat", Path: name, Err: fs.ErrNotExist}
	}
	return cliFakeFileInfo{name: path.Base(f.norm(target)), size: int64(len(data))}, nil
}

func (f *cliFakeFS) EvalSymlinks(name string) (string, error) {
	target := f.resolveLink(name)
	if _, ok := f.files[f.norm(target)]; !ok && !f.denied[f.norm(target)] {
		return "", &fs.PathError{Op: "lstat", Path: name, Err: fs.ErrNotExist}
	}
	return target, nil
}

func (f *cliFakeFS) Glob(pattern string) ([]string, error) {
	normPat := f.norm(pattern)
	all := map[string]struct{}{}
	for k := range f.files {
		all[k] = struct{}{}
	}
	for k := range f.symlinks {
		all[k] = struct{}{}
	}
	for k := range f.denied {
		all[k] = struct{}{}
	}
	for k := range f.dirs {
		all[k] = struct{}{}
	}
	var out []string
	for k := range all {
		ok, err := path.Match(normPat, k)
		if err != nil {
			return nil, err
		}
		if ok {
			if f.targetOS == "windows" {
				out = append(out, strings.ReplaceAll(k, "/", `\`))
			} else {
				out = append(out, k)
			}
		}
	}
	sort.Strings(out)
	return out, nil
}

func (f *cliFakeFS) UserHomeDir() (string, error) { return f.home, nil }

func runFilesCLI(rc runConfig, args ...string) (string, string, int) {
	var out, diag bytes.Buffer
	code := runWithConfig(append([]string{}, args...), &out, &diag, rc)
	return out.String(), diag.String(), code
}

type filesJSONEnvelope struct {
	Schema   string         `json:"schema"`
	Command  string         `json:"command"`
	OK       bool           `json:"ok"`
	Data     *filesJSONData `json:"data"`
	Error    *schema.ErrorDetail `json:"error"`
	Warnings []WarningItem  `json:"warnings"`
}

type filesJSONData struct {
	Exists bool           `json:"exists"`
	Root   *filesJSONNode `json:"root"`
}

type filesJSONNode struct {
	Path      string            `json:"path"`
	Exists    bool              `json:"exists"`
	Status    string            `json:"status"`
	Hosts     int               `json:"hosts"`
	Empty     bool              `json:"empty"`
	ErrorCode *string           `json:"error_code"`
	Includes  []filesJSONIncRef `json:"includes"`
}

type filesJSONIncRef struct {
	Pattern     string          `json:"pattern"`
	Resolved    string          `json:"resolved"`
	Line        int             `json:"line"`
	Conditional bool            `json:"conditional"`
	Status      string          `json:"status"`
	ErrorCode   *string         `json:"error_code"`
	Files       []filesJSONNode `json:"files"`
}

// Task 2.1: Three-level Include, wildcards, empty/non-empty 0-host, multi-arg, conditional, diamond, alignment & completion.
func TestFilesThreeLevelWildcardEmptyAndFormatting(t *testing.T) {
	home := isolateCleanEnv(t)
	cleanColorEnv(t)
	sshDir := filepath.Join(home, ".ssh")
	confDir := filepath.Join(sshDir, "config.d")
	tier3Dir := filepath.Join(confDir, "tier3")
	if err := os.MkdirAll(tier3Dir, 0o700); err != nil {
		t.Fatal(err)
	}

	mustWrite := func(p string, content []byte) {
		t.Helper()
		if err := os.WriteFile(p, content, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Root: 3 concrete hosts (web-1, web-2, nas); Host * and Match excluded.
	mustWrite(filepath.Join(sshDir, "config"), []byte(strings.Join([]string{
		"Include config.d/* shared.conf",
		"Host web-1 web-2 web-1",
		"  HostName 10.0.1.1",
		"Host nas *.home !bad",
		"  User nas",
		"  Include cond.conf",
		"Host *",
		"  ServerAliveInterval 30",
		"Match user ops",
		"  Port 2222",
		"",
	}, "\n")))

	// Hidden dotfile inside config.d must be skipped by config.d/*.
	mustWrite(filepath.Join(confDir, ".tmp"), []byte("Host hidden\n"))
	// Level 2 files.
	mustWrite(filepath.Join(confDir, "01-personal"), nil)
	mustWrite(filepath.Join(confDir, "02-bom-empty"), []byte("\xef\xbb\xbf  \r\n\t\n"))
	mustWrite(filepath.Join(confDir, "03-pattern-only"), []byte("# comment only + wildcard\nHost *\n  ForwardAgent no\n"))
	mustWrite(filepath.Join(confDir, "04-work"), []byte("Include config.d/tier3/leaf.conf shared.conf\nHost work-1\n  User alice\n"))
	// Level 3 file.
	mustWrite(filepath.Join(tier3Dir, "leaf.conf"), []byte("Host leaf-a\nHost leaf-b\n"))
	// Diamond shared file and conditional file.
	mustWrite(filepath.Join(sshDir, "shared.conf"), []byte("Host shared-1\n"))
	mustWrite(filepath.Join(sshDir, "cond.conf"), []byte("Host cond-1\n"))

	t.Setenv("SSHC_LANG", "en")
	out, diag, code := invoke("files")
	if code != 0 || diag != "" {
		t.Fatalf("en files: code=%d diag=%q out=\n%s", code, diag, out)
	}
	for _, want := range []string{
		"~/.ssh/config",
		"3 hosts",
		"├─ Include config.d/*",
		"├─ ~/.ssh/config.d/01-personal",
		"0 hosts (file empty)",
		"├─ ~/.ssh/config.d/02-bom-empty",
		"├─ ~/.ssh/config.d/03-pattern-only",
		"└─ ~/.ssh/config.d/04-work",
		"1 host",
		"├─ Include config.d/tier3/leaf.conf",
		"└─ ~/.ssh/config.d/tier3/leaf.conf",
		"2 hosts",
		"└─ Include shared.conf",
		"├─ Include shared.conf",
		"└─ Include cond.conf (conditional)",
		"└─ ~/.ssh/cond.conf",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("en output missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, ".tmp") {
		t.Fatalf("hidden dotfile leaked into output:\n%s", out)
	}
	// Verify non-empty 0-host file does NOT get (file empty).
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if strings.Contains(line, "03-pattern-only") {
			if !strings.Contains(line, "0 hosts") || strings.Contains(line, "(file empty)") {
				t.Errorf("non-empty 0-host line incorrect: %q", line)
			}
		}
	}
	// Verify diamond shared.conf appears twice (under 04-work and directly under root).
	if strings.Count(out, "~/.ssh/shared.conf") != 2 {
		t.Errorf("expected diamond ~/.ssh/shared.conf twice, got:\n%s", out)
	}
	// Verify right-hand column alignment across file rows using visual width.
	rightCols := map[int]bool{}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		idx := strings.Index(line, " hosts")
		if idx < 0 {
			idx = strings.Index(line, " host")
		}
		if idx > 0 {
			// Walk back over digits before " host(s)".
			start := idx - 1
			for start > 0 && line[start-1] >= '0' && line[start-1] <= '9' {
				start--
			}
			rightCols[ansi.StringWidth(line[:start])] = true
		}
	}
	if len(rightCols) != 1 {
		t.Errorf("file host-count column not aligned (widths=%v):\n%s", rightCols, out)
	}

	// Simplified Chinese verification.
	t.Setenv("SSHC_LANG", "zh-CN")
	zhOut, zhDiag, zhCode := invoke("files")
	if zhCode != 0 || zhDiag != "" {
		t.Fatalf("zh files: code=%d diag=%q out=\n%s", zhCode, zhDiag, zhOut)
	}
	for _, want := range []string{
		"3 台主机",
		"1 台主机",
		"2 台主机",
		"0 台主机（空文件）",
		"Include cond.conf（条件生效）",
	} {
		if !strings.Contains(zhOut, want) {
			t.Errorf("zh output missing %q:\n%s", want, zhOut)
		}
	}
	for _, line := range strings.Split(strings.TrimSpace(zhOut), "\n") {
		if strings.Contains(line, "03-pattern-only") {
			if !strings.Contains(line, "0 台主机") || strings.Contains(line, "（空文件）") {
				t.Errorf("zh non-empty 0-host line incorrect: %q", line)
			}
		}
	}

	// Verify shell completion disables file completion for positional args of `files`.
	compOut, _, compCode := invoke("__complete", "files", "")
	if compCode != 0 || strings.TrimSpace(compOut) != ":4" {
		t.Fatalf("__complete files: code=%d out=%q", compCode, compOut)
	}
}

// Task 2.2: Default ~/.ssh/config missing produces non-destructive output, exit 0, zero dirs created.
func TestFilesMissingDefaultNonDestructive(t *testing.T) {
	home := isolateCleanEnv(t)
	cleanColorEnv(t)
	xdgCfg := filepath.Join(home, "xdg-cfg")
	xdgState := filepath.Join(home, "xdg-state")
	t.Setenv("XDG_CONFIG_HOME", xdgCfg)
	t.Setenv("XDG_STATE_HOME", xdgState)

	t.Setenv("SSHC_LANG", "en")
	out, diag, code := invoke("files")
	if code != 0 || diag != "" || !strings.Contains(out, "~/.ssh/config") || !strings.Contains(out, "! (not found)") {
		t.Fatalf("missing default en: code=%d out=%q diag=%q", code, out, diag)
	}

	t.Setenv("SSHC_LANG", "zh-CN")
	zhOut, zhDiag, zhCode := invoke("files")
	if zhCode != 0 || zhDiag != "" || !strings.Contains(zhOut, "~/.ssh/config") || !strings.Contains(zhOut, "!（未找到）") {
		t.Fatalf("missing default zh: code=%d out=%q diag=%q", zhCode, zhOut, zhDiag)
	}

	for _, mustNotExist := range []string{
		filepath.Join(home, ".ssh"),
		filepath.Join(home, ".config", "sshc"),
		filepath.Join(home, ".local", "state", "sshc"),
		filepath.Join(xdgCfg, "sshc"),
		filepath.Join(xdgState, "sshc"),
	} {
		if _, err := os.Stat(mustNotExist); !os.IsNotExist(err) {
			t.Fatalf("must not create %q (err=%v)", mustNotExist, err)
		}
	}

	// Synthetic Windows %USERPROFILE%\.ssh\config missing check.
	winFS := &cliFakeFS{home: `C:\Users\alice`, targetOS: "windows", files: map[string][]byte{}}
	winOut, winDiag, winCode := runFilesCLI(runConfig{
		userHomeDir:   func() (string, error) { return `C:\Users\alice`, nil },
		filesLoadOpts: []sc.LoadOption{sc.WithFileSystem(winFS), sc.WithTargetOS("windows")},
		getenv:        mapEnv(map[string]string{"SSHC_LANG": "en"}),
	}, "files")
	if winCode != 0 || winDiag != "" || !strings.Contains(winOut, "~/.ssh/config") || !strings.Contains(winOut, "! (not found)") {
		t.Fatalf("missing default win: code=%d out=%q diag=%q", winCode, winOut, winDiag)
	}
}

// Task 2.3: Unmatched glob (including dotfile/subdir-only dir) and missing literal Include do not interrupt tree.
func TestFilesUnmatchedAndMissingIncludeNonInterrupting(t *testing.T) {
	home := isolateCleanEnv(t)
	cleanColorEnv(t)
	sshDir := filepath.Join(home, ".ssh")
	okDir := filepath.Join(sshDir, "ok.d")
	dotOnlyDir := filepath.Join(sshDir, "dotonly.d")
	if err := os.MkdirAll(okDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dotOnlyDir, "subdir"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dotOnlyDir, ".ignored"), []byte("Host x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(okDir, "first.conf"), []byte("Host first\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sshDir, "after.conf"), []byte("Host after-1\nHost after-2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := strings.Join([]string{
		"Include ok.d/*",
		"Include dotonly.d/*",
		"Include missing.conf",
		"Include after.conf",
		"Host main",
		"",
	}, "\n")
	if err := os.WriteFile(filepath.Join(sshDir, "config"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("SSHC_LANG", "en")
	out, diag, code := invoke("files")
	if code != 0 || diag != "" {
		t.Fatalf("en unmatched: code=%d diag=%q out=\n%s", code, diag, out)
	}
	for _, want := range []string{
		"~/.ssh/ok.d/first.conf",
		"Include dotonly.d/*",
		"! (no matching files)",
		"Include missing.conf",
		"! (not found)",
		"~/.ssh/after.conf",
		"2 hosts",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("en output missing %q:\n%s", want, out)
		}
	}

	t.Setenv("SSHC_LANG", "zh-CN")
	zhOut, zhDiag, zhCode := invoke("files")
	if zhCode != 0 || zhDiag != "" {
		t.Fatalf("zh unmatched: code=%d diag=%q out=\n%s", zhCode, zhDiag, zhOut)
	}
	for _, want := range []string{"!（未匹配到任何文件）", "!（未找到）", "2 台主机"} {
		if !strings.Contains(zhOut, want) {
			t.Errorf("zh output missing %q:\n%s", want, zhOut)
		}
	}
}

// Task 2.4: Cycles (direct, indirect, symlink), >16 depth, bad glob, and mixed glob with unreadable sub-file never interrupt output.
func TestFilesCycleDepthUnreadableAndMixedGlobNonInterrupting(t *testing.T) {
	files := map[string][]byte{
		`c:/users/alice/.ssh/config`:           []byte("Include config.d/* a.conf [bad d1.conf tail.conf\r\nHost root-1\r\n"),
		`c:/users/alice/.ssh/config.d/01-good`: []byte("Host good-1\r\n"),
		`c:/users/alice/.ssh/a.conf`:           []byte("Include b.conf\r\nHost a-1\r\n"),
		`c:/users/alice/.ssh/b.conf`:           []byte("Include a.conf\r\nHost b-1\r\n"),
		`c:/users/alice/.ssh/tail.conf`:        []byte("Host tail-1\r\nHost tail-2\r\n"),
	}
	for i := 1; i <= 17; i++ {
		name := "c:/users/alice/.ssh/d" + itoa(i) + ".conf"
		if i < 17 {
			files[name] = []byte("Include d" + itoa(i+1) + ".conf\r\n")
		} else {
			files[name] = []byte("Host too-deep\r\n")
		}
	}
	winFS := &cliFakeFS{
		home:     `C:\Users\alice`,
		targetOS: "windows",
		files:    files,
		denied: map[string]bool{
			`c:/users/alice/.ssh/config.d/02-acl-denied`: true,
		},
		symlinks: map[string]string{
			`c:/users/alice/.ssh/config.d/03-sym-loop`: `C:\Users\alice\.ssh\config`,
		},
	}

	rcBase := runConfig{
		userHomeDir:   func() (string, error) { return `C:\Users\alice`, nil },
		filesLoadOpts: []sc.LoadOption{sc.WithFileSystem(winFS), sc.WithTargetOS("windows")},
	}

	rcEn := rcBase
	rcEn.getenv = mapEnv(map[string]string{"SSHC_LANG": "en"})
	out, diag, code := runFilesCLI(rcEn, "files")
	if code != 0 || diag != "" {
		t.Fatalf("en anomalies: code=%d diag=%q out=\n%s", code, diag, out)
	}
	for _, want := range []string{
		"~/.ssh/config.d/01-good",
		"1 host",
		"~/.ssh/config.d/02-acl-denied",
		"✗ (permission denied)",
		"~/.ssh/config.d/03-sym-loop",
		"✗ (include cycle)",
		"~/.ssh/a.conf",
		"~/.ssh/b.conf",
		"Include [bad",
		"✗ (read error)",
		"Include d17.conf",
		"✗ (max include depth 16 exceeded)",
		"~/.ssh/tail.conf",
		"2 hosts",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("en output missing %q:\n%s", want, out)
		}
	}

	rcZh := rcBase
	rcZh.getenv = mapEnv(map[string]string{"SSHC_LANG": "zh-CN"})
	zhOut, zhDiag, zhCode := runFilesCLI(rcZh, "files")
	if zhCode != 0 || zhDiag != "" {
		t.Fatalf("zh anomalies: code=%d diag=%q out=\n%s", zhCode, zhDiag, zhOut)
	}
	for _, want := range []string{
		"✗（权限不足）",
		"✗（循环 Include）",
		"✗（读取失败）",
		"✗（超过最大 16 层 Include 限制）",
		"2 台主机",
	} {
		if !strings.Contains(zhOut, want) {
			t.Errorf("zh output missing %q:\n%s", want, zhOut)
		}
	}

	// Real Unix chmod 0000 sub-file inside mixed glob (when non-root on Unix).
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		home := isolateCleanEnv(t)
		cleanColorEnv(t)
		sshDir := filepath.Join(home, ".ssh")
		confDir := filepath.Join(sshDir, "conf.d")
		if err := os.MkdirAll(confDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(sshDir, "config"), []byte("Include conf.d/*\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(confDir, "01-ok"), []byte("Host ok\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		locked := filepath.Join(confDir, "02-locked")
		if err := os.WriteFile(locked, []byte("Host secret\n"), 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(locked, 0o600) })

		t.Setenv("SSHC_LANG", "en")
		uOut, uDiag, uCode := invoke("files")
		if uCode != 0 || uDiag != "" || !strings.Contains(uOut, "01-ok") || !strings.Contains(uOut, "02-locked") || !strings.Contains(uOut, "✗ (permission denied)") {
			t.Fatalf("unix chmod sub-file: code=%d diag=%q out=\n%s", uCode, uDiag, uOut)
		}
	}
}

// Task 2.5: --config > SSHC_CONFIG > default ~/.ssh/config precedence (including relative, ~/, and Windows ~\).
func TestFilesConfigAndEnvPrecedence(t *testing.T) {
	home := isolateCleanEnv(t)
	cleanColorEnv(t)
	t.Setenv("SSHC_LANG", "en")

	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sshDir, "config"), []byte("Host def-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	envCfg := filepath.Join(home, "env.conf")
	if err := os.WriteFile(envCfg, []byte("Host env-1\nHost env-2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cliCfg := filepath.Join(home, "sub", "cli.conf")
	if err := os.MkdirAll(filepath.Dir(cliCfg), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cliCfg, []byte("Host cli-1\nHost cli-2\nHost cli-3\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. SSHC_CONFIG overrides default.
	t.Setenv("SSHC_CONFIG", envCfg)
	out, diag, code := invoke("files")
	if code != 0 || diag != "" || !strings.Contains(out, "~/env.conf") || !strings.Contains(out, "2 hosts") {
		t.Fatalf("SSHC_CONFIG: code=%d out=%q diag=%q", code, out, diag)
	}

	// 2. --config with ~/ overrides SSHC_CONFIG.
	out, diag, code = invoke("--config", "~/sub/cli.conf", "files")
	if code != 0 || diag != "" || !strings.Contains(out, "~/sub/cli.conf") || !strings.Contains(out, "3 hosts") {
		t.Fatalf("--config ~/: code=%d out=%q diag=%q", code, out, diag)
	}

	// 3. --config with relative path overrides SSHC_CONFIG.
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(home); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(wd) })

	out, diag, code = invoke("files", "--config", filepath.Join(".", "sub", "cli.conf"))
	if code != 0 || diag != "" || !strings.Contains(out, "~/sub/cli.conf") || !strings.Contains(out, "3 hosts") {
		t.Fatalf("--config relative: code=%d out=%q diag=%q", code, out, diag)
	}

	// 3b. Symlinked HOME (e.g. macOS /var -> /private/var) still shortens resolved path to ~/.
	t.Run("symlinked home shortening", func(t *testing.T) {
		base := t.TempDir()
		realHome := filepath.Join(base, "real-home")
		linkHome := filepath.Join(base, "link-home")
		if err := os.MkdirAll(filepath.Join(realHome, "sub"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(realHome, linkHome); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		got := prettyPathWithHome(filepath.Join(realHome, "sub", "cli.conf"), linkHome)
		if got != "~/sub/cli.conf" {
			t.Fatalf("prettyPathWithHome symlinked home = %q, want ~/sub/cli.conf", got)
		}
	})

	// 4. Synthetic Windows ~\ path overrides SSHC_CONFIG.
	winFS := &cliFakeFS{
		home:     `C:\Users\alice`,
		targetOS: "windows",
		files: map[string][]byte{
			`c:/users/alice/env.conf`: []byte("Host e1\r\n"),
			`c:/users/alice/win.conf`: []byte("Host w1\r\nHost w2\r\n"),
		},
	}
	winOut, winDiag, winCode := runFilesCLI(runConfig{
		userHomeDir:   func() (string, error) { return `C:\Users\alice`, nil },
		filesLoadOpts: []sc.LoadOption{sc.WithFileSystem(winFS), sc.WithTargetOS("windows")},
		getenv:        mapEnv(map[string]string{"SSHC_LANG": "en", "SSHC_CONFIG": `C:\Users\alice\env.conf`}),
	}, "files", "--config", `~\win.conf`)
	if winCode != 0 || winDiag != "" || !strings.Contains(winOut, "~/win.conf") || !strings.Contains(winOut, "2 hosts") {
		t.Fatalf("windows ~\\ --config: code=%d out=%q diag=%q", winCode, winOut, winDiag)
	}
}

// Task 2.6: Unreadable root config or missing explicit --config / SSHC_CONFIG returns read_failed (exit 1).
func TestFilesMainConfigReadFailed(t *testing.T) {
	home := isolateCleanEnv(t)
	cleanColorEnv(t)
	missingPath := filepath.Join(home, "no-such-config")
	dirPath := filepath.Join(home, "is-a-dir")
	if err := os.MkdirAll(dirPath, 0o700); err != nil {
		t.Fatal(err)
	}

	checkReadFailed := func(name string, rc runConfig, args ...string) {
		t.Helper()
		// Text mode (en & zh-CN)
		for _, tc := range []struct {
			lang string
			want string
		}{
			{"en", "Cannot read SSH configuration"},
			{"zh-CN", "无法读取 SSH 配置"},
		} {
			rcLang := rc
			baseEnv := rc.getenv
			rcLang.getenv = func(k string) string {
				if k == "SSHC_LANG" {
					return tc.lang
				}
				if baseEnv != nil {
					return baseEnv(k)
				}
				return os.Getenv(k)
			}
			out, diag, code := runFilesCLI(rcLang, args...)
			if code != 1 || out != "" || !strings.Contains(diag, ui.SymbolError) || !strings.Contains(diag, tc.want) {
				t.Errorf("%s text (%s): code=%d out=%q diag=%q", name, tc.lang, code, out, diag)
			}
		}

		// JSON mode (--json and --output json)
		for _, jsonFlags := range [][]string{{"--json"}, {"--output", "json", "--color=always"}} {
			fullArgs := append(append([]string{}, args...), jsonFlags...)
			out, diag, code := runFilesCLI(rc, fullArgs...)
			if code != 1 || diag != "" || strings.Contains(out, "\x1b") {
				t.Errorf("%s json %v: code=%d out=%q diag=%q", name, jsonFlags, code, out, diag)
				continue
			}
			var env filesJSONEnvelope
			if err := json.Unmarshal([]byte(out), &env); err != nil {
				t.Errorf("%s invalid json %q: %v", name, out, err)
				continue
			}
			if env.Schema != "sshc/v1" || env.Command != "files" || env.OK || env.Data != nil || env.Error == nil || env.Error.Code != "read_failed" || env.Error.Message == "" || env.Warnings == nil || len(env.Warnings) != 0 {
				t.Errorf("%s bad envelope: %+v raw=%s", name, env, out)
			}
		}
	}

	checkReadFailed("explicit missing --config", runConfig{}, "files", "--config", missingPath)
	checkReadFailed("explicit dir --config", runConfig{}, "files", "--config", dirPath)
	checkReadFailed("missing SSHC_CONFIG", runConfig{
		getenv: mapEnv(map[string]string{"SSHC_CONFIG": missingPath}),
	}, "files")

	// Synthetic Windows ACL denied default root config.
	deniedWinFS := &cliFakeFS{
		home:     `C:\Users\alice`,
		targetOS: "windows",
		denied:   map[string]bool{`c:/users/alice/.ssh/config`: true},
	}
	checkReadFailed("windows ACL denied root", runConfig{
		userHomeDir:   func() (string, error) { return `C:\Users\alice`, nil },
		filesLoadOpts: []sc.LoadOption{sc.WithFileSystem(deniedWinFS), sc.WithTargetOS("windows")},
	}, "files")

	// Real Unix chmod 0000 default root config (when non-root on Unix).
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		sshDir := filepath.Join(home, ".ssh")
		if err := os.MkdirAll(sshDir, 0o700); err != nil {
			t.Fatal(err)
		}
		locked := filepath.Join(sshDir, "config")
		if err := os.WriteFile(locked, []byte("Host x\n"), 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(locked, 0o600) })
		checkReadFailed("unix chmod 0000 default root", runConfig{}, "files")
	}
}

// Task 2.7: Extra positional arguments, empty --config, and unknown/invalid options return invalid_usage (exit 2).
func TestFilesInvalidUsageErrors(t *testing.T) {
	isolateCleanEnv(t)
	cleanColorEnv(t)

	cases := [][]string{
		{"files", "extra"},
		{"files", "--config", ""},
		{"files", "--unknown"},
		{"files", "--color", "red"},
		{"files", "--lang", "fr"},
		{"files", "--output", "yaml"},
	}

	for _, baseArgs := range cases {
		for _, lang := range []string{"en", "zh-CN"} {
			t.Setenv("SSHC_LANG", lang)
			out, diag, code := invoke(baseArgs...)
			if code != 2 || out != "" || !strings.Contains(diag, ui.SymbolError) {
				t.Errorf("text %v (%s): code=%d out=%q diag=%q", baseArgs, lang, code, out, diag)
			}
		}

		// JSON modes (skip --output yaml which overrides output itself, and don't override --color red with --color=always).
		jsonVariants := [][]string{{"--json"}}
		if !containsArg(baseArgs, "--output") {
			if containsArg(baseArgs, "--color") {
				jsonVariants = append(jsonVariants, []string{"--output", "json"})
			} else {
				jsonVariants = append(jsonVariants, []string{"--output", "json", "--color=always"})
			}
		}
		for _, jf := range jsonVariants {
			t.Setenv("SSHC_LANG", "en")
			args := append(append([]string{}, baseArgs...), jf...)
			out, diag, code := invoke(args...)
			if code != 2 || diag != "" || strings.Contains(out, "\x1b") {
				t.Errorf("json %v: code=%d out=%q diag=%q", args, code, out, diag)
				continue
			}
			var env filesJSONEnvelope
			if err := json.Unmarshal([]byte(out), &env); err != nil {
				t.Errorf("json parse %v (%q): %v", args, out, err)
				continue
			}
			if env.Schema != "sshc/v1" || env.Command != "files" || env.OK || env.Data != nil || env.Error == nil || env.Error.Code != "invalid_usage" || env.Error.Message == "" || env.Warnings == nil {
				t.Errorf("json envelope %v: %+v raw=%s", args, env, out)
			}
		}
	}
}

// Task 2.8: JSON mode unified envelope, expanded absolute paths, and non-null arrays across all statuses.
func TestFilesJSONEnvelopeAndAbsolutePaths(t *testing.T) {
	home := isolateCleanEnv(t)
	cleanColorEnv(t)
	sshDir := filepath.Join(home, ".ssh")
	confDir := filepath.Join(sshDir, "config.d")
	tier3Dir := filepath.Join(confDir, "tier3")
	if err := os.MkdirAll(tier3Dir, 0o700); err != nil {
		t.Fatal(err)
	}

	mustWrite := func(p string, content []byte) {
		t.Helper()
		if err := os.WriteFile(p, content, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	rootCfg := filepath.Join(sshDir, "config")
	mustWrite(rootCfg, []byte(strings.Join([]string{
		"Include config.d/*",
		"Include missing.conf",
		"Include no-match-dir/*",
		"Include d1.conf",
		"Host main-1",
		"  Include ~/cond.conf",
		"",
	}, "\n")))
	mustWrite(filepath.Join(confDir, "01-work"), []byte("Include config.d/tier3/sub.conf\nHost w1\n"))
	mustWrite(filepath.Join(confDir, "02-empty"), nil)
	mustWrite(filepath.Join(tier3Dir, "sub.conf"), []byte("Include config\nHost s1\nHost s2\n"))
	mustWrite(filepath.Join(home, "cond.conf"), []byte("Host c1\n"))
	for i := 1; i <= 17; i++ {
		p := filepath.Join(sshDir, "d"+itoa(i)+".conf")
		if i < 17 {
			mustWrite(p, []byte("Include d"+itoa(i+1)+".conf\n"))
		} else {
			mustWrite(p, []byte("Host deep\n"))
		}
	}

	// Pass relative --config from inside home to prove JSON expands it to an absolute path.
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(home); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(wd) })

	t.Setenv("CLICOLOR_FORCE", "1")
	var first string
	for _, args := range [][]string{
		{"files", "--config", filepath.Join(".", ".ssh", "config"), "--json", "--color=always"},
		{"files", "--config", filepath.Join(".", ".ssh", "config"), "--output", "json"},
	} {
		out, diag, code := invoke(args...)
		if code != 0 || diag != "" || strings.Contains(out, "\x1b") {
			t.Fatalf("%v: code=%d diag=%q out=%q", args, code, diag, out)
		}
		if strings.Contains(out, `"includes":null`) || strings.Contains(out, `"files":null`) || strings.Contains(out, `"warnings":null`) {
			t.Fatalf("JSON contains null array: %s", out)
		}
		if first != "" && out != first {
			t.Fatalf("--json and --output json differ:\n%s\nvs\n%s", first, out)
		}
		first = out

		var env filesJSONEnvelope
		if err := json.Unmarshal([]byte(out), &env); err != nil {
			t.Fatalf("unmarshal: %v\n%s", err, out)
		}
		if env.Schema != "sshc/v1" || env.Command != "files" || !env.OK || env.Error != nil || env.Warnings == nil || len(env.Warnings) != 0 {
			t.Fatalf("bad top-level envelope: %+v", env)
		}
		if env.Data == nil || !env.Data.Exists || env.Data.Root == nil {
			t.Fatalf("bad data: %+v", env.Data)
		}

		// Recursively verify every FileNode.Path and IncludeNode.Resolved is absolute and has no leading ~.
		var checkAbs func(n filesJSONNode)
		checkAbs = func(n filesJSONNode) {
			if !filepath.IsAbs(n.Path) || strings.HasPrefix(n.Path, "~") {
				t.Errorf("non-absolute file path %q", n.Path)
			}
			for _, inc := range n.Includes {
				if !filepath.IsAbs(inc.Resolved) || strings.HasPrefix(inc.Resolved, "~") {
					t.Errorf("non-absolute include resolved %q (pattern=%q)", inc.Resolved, inc.Pattern)
				}
				if inc.Line <= 0 {
					t.Errorf("expected 1-based line for include %q, got %d", inc.Pattern, inc.Line)
				}
				for _, child := range inc.Files {
					checkAbs(child)
				}
			}
		}
		checkAbs(*env.Data.Root)

		root := env.Data.Root
		if root.Hosts != 1 || root.Empty || len(root.Includes) != 5 {
			t.Fatalf("root = %+v", root)
		}
		// Check 3-level + cycle inside sub.conf.
		sub := root.Includes[0].Files[0].Includes[0].Files[0]
		if sub.Hosts != 2 || len(sub.Includes) != 1 || sub.Includes[0].Status != "cycle" || len(sub.Includes[0].Files) != 1 || sub.Includes[0].Files[0].Status != "cycle" {
			t.Errorf("tier3 cycle = %+v", sub)
		}
		if !root.Includes[0].Files[1].Empty {
			t.Errorf("expected 02-empty to have empty=true")
		}
		if root.Includes[1].Status != "not_found" || root.Includes[1].ErrorCode == nil || *root.Includes[1].ErrorCode != "include_not_found" {
			t.Errorf("missing include = %+v", root.Includes[1])
		}
		if root.Includes[2].Status != "no_match" || root.Includes[2].ErrorCode == nil || *root.Includes[2].ErrorCode != "include_not_found" {
			t.Errorf("no_match include = %+v", root.Includes[2])
		}
		// Depth > 16 leaf.
		cur := root.Includes[3].Files[0]
		for i := 1; i < 16; i++ {
			cur = cur.Includes[0].Files[0]
		}
		if cur.Includes[0].Status != "depth_exceeded" || cur.Includes[0].ErrorCode == nil || *cur.Includes[0].ErrorCode != "include_depth_exceeded" {
			t.Errorf("depth exceeded = %+v", cur.Includes[0])
		}
		// Conditional include with ~/ expansion.
		cond := root.Includes[4]
		if !cond.Conditional || cond.Status != "loaded" || len(cond.Files) != 1 || cond.Files[0].Hosts != 1 {
			t.Errorf("conditional include = %+v", cond)
		}
	}
}

// Task 2.9: Missing default JSON structure, bilingual switching, help text/JSON, and color degradation.
func TestFilesMissingDefaultJSONBilingualAndColorDegradation(t *testing.T) {
	home := isolateCleanEnv(t)
	cleanColorEnv(t)

	// 1. Missing default config JSON structure.
	out, diag, code := invoke("files", "--json")
	if code != 0 || diag != "" || strings.Contains(out, "\x1b") {
		t.Fatalf("missing default json: code=%d out=%q diag=%q", code, out, diag)
	}
	var env filesJSONEnvelope
	if err := json.Unmarshal([]byte(out), &env); err != nil {
		t.Fatal(err)
	}
	if env.Schema != "sshc/v1" || env.Command != "files" || !env.OK || env.Data == nil || env.Data.Exists ||
		env.Data.Root == nil || env.Data.Root.Exists || env.Data.Root.Status != "not_found" ||
		!filepath.IsAbs(env.Data.Root.Path) || env.Data.Root.Hosts != 0 || len(env.Data.Root.Includes) != 0 ||
		len(env.Warnings) != 1 || env.Warnings[0].Code != "config_missing" || !strings.Contains(env.Warnings[0].Message, "sshc add") {
		t.Fatalf("unexpected missing default json: %+v raw=%s", env, out)
	}
	// Missing default text output includes bilingual add guidance.
	for _, tc := range []struct {
		lang string
		want string
	}{
		{"en", "sshc add"},
		{"zh-CN", "还没有 ~/.ssh/config，用 sshc add 新增第一个主机"},
	} {
		t.Setenv("SSHC_LANG", tc.lang)
		txtOut, txtDiag, txtCode := invoke("files")
		if txtCode != 0 || txtDiag != "" || !strings.Contains(txtOut, tc.want) {
			t.Fatalf("files missing default text (%s): code=%d diag=%q out=%q", tc.lang, txtCode, txtDiag, txtOut)
		}
	}

	// 2. Bilingual help (text & JSON) and language precedence (--lang > SSHC_LANG > LANG).
	t.Setenv("LANG", "en_US.UTF-8")
	t.Setenv("SSHC_LANG", "zh-CN")
	zhHelp, diag, code := invoke("files", "--help")
	if code != 0 || diag != "" || !strings.Contains(zhHelp, "显示 Include 文件结构") {
		t.Fatalf("zh help: code=%d out=%q diag=%q", code, zhHelp, diag)
	}
	enHelp, diag, code := invoke("files", "--help", "--lang", "en")
	if code != 0 || diag != "" || !strings.Contains(enHelp, "Show Include file tree") {
		t.Fatalf("en help: code=%d out=%q diag=%q", code, enHelp, diag)
	}
	helpJSON, diag, code := invoke("files", "--help", "--json", "--color=always")
	if code != 0 || diag != "" || strings.Contains(helpJSON, "\x1b") {
		t.Fatalf("help json: code=%d out=%q diag=%q", code, helpJSON, diag)
	}
	var hp schema.Envelope[schema.CommandHelpData]
	if err := json.Unmarshal([]byte(helpJSON), &hp); err != nil || hp.Schema != "sshc/v1" || hp.Command != "help" || !hp.OK || hp.Data == nil || hp.Data.Name != "files" {
		t.Fatalf("bad help json: %v %+v", err, hp)
	}

	// 3. Color degradation: redirected / NO_COLOR / --color=never have zero ANSI;
	// --color=always / CLICOLOR_FORCE=1 emit ANSI and StripANSI matches plain byte-for-byte.
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sshDir, "config"), []byte("Include empty.conf\nInclude missing.conf\nInclude config\nHost a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sshDir, "empty.conf"), nil, 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("SSHC_LANG", "en")
	plain, diag, code := invoke("files")
	if code != 0 || diag != "" || strings.Contains(plain, "\x1b") {
		t.Fatalf("redirected plain must have no ANSI: code=%d diag=%q out=%q", code, diag, plain)
	}
	never, diag, code := invoke("files", "--color=never")
	if code != 0 || diag != "" || never != plain {
		t.Fatalf("--color=never mismatch: %q vs %q", never, plain)
	}

	t.Setenv("NO_COLOR", "1")
	t.Setenv("CLICOLOR_FORCE", "1")
	noColorOut, diag, code := invoke("files")
	if code != 0 || diag != "" || strings.Contains(noColorOut, "\x1b") || noColorOut != plain {
		t.Fatalf("NO_COLOR must suppress CLICOLOR_FORCE: code=%d out=%q", code, noColorOut)
	}

	t.Setenv("NO_COLOR", "")
	forceOut, diag, code := invoke("files")
	if code != 0 || diag != "" || !strings.Contains(forceOut, "\x1b") || ui.StripANSI(forceOut) != plain {
		t.Fatalf("CLICOLOR_FORCE color/strip mismatch:\ncolored=%q\nplain=%q", forceOut, plain)
	}

	t.Setenv("CLICOLOR_FORCE", "")
	alwaysOut, diag, code := invoke("files", "--color=always")
	if code != 0 || diag != "" || !strings.Contains(alwaysOut, "\x1b") || ui.StripANSI(alwaysOut) != plain {
		t.Fatalf("--color=always color/strip mismatch:\ncolored=%q\nplain=%q", alwaysOut, plain)
	}
}

// Task 2.10: Cross-platform BOM, CRLF/LF, symlink, Match exec safety (never executed), empty PATH (no ssh), zero writes.
func TestFilesCrossPlatformReadOnlyAndMatchExecSafe(t *testing.T) {
	home := isolateCleanEnv(t)
	cleanColorEnv(t)
	xdgCfg := filepath.Join(home, "xdg-cfg")
	xdgState := filepath.Join(home, "xdg-state")
	t.Setenv("XDG_CONFIG_HOME", xdgCfg)
	t.Setenv("XDG_STATE_HOME", xdgState)
	t.Setenv("PATH", "") // No system ssh available.

	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(home, "match-exec-ran")
	realTarget := filepath.Join(home, "real-config")
	origRoot := append([]byte{0xEF, 0xBB, 0xBF}, []byte("Include sub.conf\r\nMatch exec \"touch "+sentinel+"\"\r\n  User bad\nHost web-1\r\n  HostName 10.0.0.1\r\n")...)
	origSub := []byte("Host sub-1\n  User ops\r\n")
	if err := os.WriteFile(realTarget, origRoot, 0o600); err != nil {
		t.Fatal(err)
	}
	subPath := filepath.Join(sshDir, "sub.conf")
	if err := os.WriteFile(subPath, origSub, 0o600); err != nil {
		t.Fatal(err)
	}

	cfgPath := filepath.Join(sshDir, "config")
	symlinkCreated := false
	if err := os.Symlink(realTarget, cfgPath); err == nil {
		symlinkCreated = true
	} else {
		if err := os.WriteFile(cfgPath, origRoot, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	beforeRootStat, err := os.Stat(realTarget)
	if err != nil {
		t.Fatal(err)
	}
	beforeSubStat, err := os.Stat(subPath)
	if err != nil {
		t.Fatal(err)
	}

	for _, args := range [][]string{{"files"}, {"files", "--json"}} {
		out, diag, code := invoke(args...)
		if code != 0 || diag != "" || out == "" {
			t.Fatalf("%v: code=%d diag=%q out=%q", args, code, diag, out)
		}
	}

	// Match exec sentinel MUST NOT exist.
	if _, err := os.Stat(sentinel); !os.IsNotExist(err) {
		t.Fatalf("Match exec executed unexpectedly (sentinel err=%v)", err)
	}
	// Files, bytes, BOM, CRLF/LF, symlink target, and modes MUST be unchanged.
	gotRoot, err := os.ReadFile(cfgPath)
	if err != nil || !bytes.Equal(gotRoot, origRoot) {
		t.Fatalf("root config modified: err=%v", err)
	}
	gotSub, err := os.ReadFile(subPath)
	if err != nil || !bytes.Equal(gotSub, origSub) {
		t.Fatalf("sub config modified: err=%v", err)
	}
	if symlinkCreated {
		link, err := os.Readlink(cfgPath)
		if err != nil || link != realTarget {
			t.Fatalf("symlink changed: %q %v", link, err)
		}
	}
	if afterRootStat, err := os.Stat(realTarget); err != nil || afterRootStat.Mode() != beforeRootStat.Mode() {
		t.Fatalf("root mode changed: %v", err)
	}
	if afterSubStat, err := os.Stat(subPath); err != nil || afterSubStat.Mode() != beforeSubStat.Mode() {
		t.Fatalf("sub mode changed: %v", err)
	}
	// No sshc config/state/AppData/Application Support dirs created.
	for _, mustNotExist := range []string{
		filepath.Join(home, ".config", "sshc"),
		filepath.Join(home, ".local", "state", "sshc"),
		filepath.Join(xdgCfg, "sshc"),
		filepath.Join(xdgState, "sshc"),
		filepath.Join(home, "AppData"),
		filepath.Join(home, "Library"),
	} {
		if _, err := os.Stat(mustNotExist); !os.IsNotExist(err) {
			t.Fatalf("directory %q must not be created", mustNotExist)
		}
	}
}

// Task 2.11: Cross-platform failure / denied / dangling & cyclic symlink paths leave filesystem untouched.
func TestFilesCrossPlatformFailureZeroSideEffects(t *testing.T) {
	home := isolateCleanEnv(t)
	cleanColorEnv(t)
	xdgCfg := filepath.Join(home, "xdg-cfg")
	xdgState := filepath.Join(home, "xdg-state")
	t.Setenv("XDG_CONFIG_HOME", xdgCfg)
	t.Setenv("XDG_STATE_HOME", xdgState)
	t.Setenv("PATH", "")

	// Case 1: --config missing (exit 1) creates nothing (not even ~/.ssh).
	_, _, code := invoke("files", "--config", filepath.Join(home, "missing.conf"))
	if code != 1 {
		t.Fatalf("missing --config code=%d, want 1", code)
	}
	if _, err := os.Stat(filepath.Join(home, ".ssh")); !os.IsNotExist(err) {
		t.Fatalf("~/.ssh must not be created on read_failed")
	}

	// Case 2: Dangling symlink and cyclic symlink under config tree (exit 0) leave all files & links untouched.
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(sshDir, "config")
	origCfg := []byte("Include dangling.conf loop.conf\nHost ok\n")
	if err := os.WriteFile(cfgPath, origCfg, 0o600); err != nil {
		t.Fatal(err)
	}
	dangling := filepath.Join(sshDir, "dangling.conf")
	loopLink := filepath.Join(sshDir, "loop.conf")
	haveLinks := false
	if err := os.Symlink(filepath.Join(sshDir, "does-not-exist"), dangling); err == nil {
		if err := os.Symlink(cfgPath, loopLink); err == nil {
			haveLinks = true
		}
	}

	out, diag, code := invoke("files")
	if code != 0 || diag != "" || !strings.Contains(out, "1 host") {
		t.Fatalf("dangling/cyclic symlink: code=%d diag=%q out=%q", code, diag, out)
	}
	if got, err := os.ReadFile(cfgPath); err != nil || !bytes.Equal(got, origCfg) {
		t.Fatalf("config modified: %v", err)
	}
	if haveLinks {
		if target, err := os.Readlink(dangling); err != nil || target != filepath.Join(sshDir, "does-not-exist") {
			t.Fatalf("dangling symlink changed: %q %v", target, err)
		}
		if target, err := os.Readlink(loopLink); err != nil || target != cfgPath {
			t.Fatalf("loop symlink changed: %q %v", target, err)
		}
	}

	for _, mustNotExist := range []string{
		filepath.Join(home, ".config", "sshc"),
		filepath.Join(home, ".local", "state", "sshc"),
		filepath.Join(xdgCfg, "sshc"),
		filepath.Join(xdgState, "sshc"),
		filepath.Join(home, "AppData"),
		filepath.Join(home, "Library"),
	} {
		if _, err := os.Stat(mustNotExist); !os.IsNotExist(err) {
			t.Fatalf("path %q must not be created", mustNotExist)
		}
	}
}

func containsArg(args []string, target string) bool {
	for _, a := range args {
		if a == target {
			return true
		}
	}
	return false
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var digits [20]byte
	i := len(digits)
	for n > 0 {
		i--
		digits[i] = byte('0' + n%10)
		n /= 10
	}
	return string(digits[i:])
}
