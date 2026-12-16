package settings

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func createExecutable(t *testing.T, path string) string {
	t.Helper()
	if runtime.GOOS == "windows" && filepath.Ext(path) == "" {
		path += ".cmd"
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	content := "#!/bin/sh\nexit 0\n"
	if runtime.GOOS == "windows" {
		content = "@echo off\r\nexit /b 0\r\n"
	}
	if err := os.WriteFile(path, []byte(content), 0700); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestExpandSSHPath(t *testing.T) {
	t.Parallel()
	home := filepath.Join(t.TempDir(), "user-home")

	cases := []struct {
		in   string
		want string
	}{
		{"", DefaultSSHBinary},
		{"ssh", "ssh"},
		{"fake-ssh", "fake-ssh"},
		{"~", home},
		{"~/bin/fake-ssh", filepath.Join(home, "bin", "fake-ssh")},
		{`~\bin\fake-ssh.exe`, filepath.Join(home, "bin", "fake-ssh.exe")},
		{"/opt/my tools/ssh", "/opt/my tools/ssh"},
	}
	for _, tc := range cases {
		got, err := ExpandSSHPath(tc.in, homeFunc(home))
		if err != nil {
			t.Fatalf("ExpandSSHPath(%q) err = %v", tc.in, err)
		}
		if got != tc.want {
			t.Fatalf("ExpandSSHPath(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	if _, err := ExpandSSHPath("~/bin/ssh", func() (string, error) { return "", errors.New("no home") }); err == nil {
		t.Fatal("expected error when UserHomeDir fails for ~/ path")
	}
}

func TestResolveSSHSuccessCases(t *testing.T) {
	home := t.TempDir()

	// 1. Absolute path with spaces.
	spaceBin := createExecutable(t, filepath.Join(home, "my tools", "fake ssh"))
	got, err := ResolveSSH(SSHSpec{Value: spaceBin, SourceType: SourceFile}, ResolveSSHOptions{UserHomeDir: homeFunc(home)})
	if err != nil || got != spaceBin {
		t.Fatalf("space path: got=(%q, %v), want (%q, nil)", got, err, spaceBin)
	}

	// 2. ~/ and ~\ expansion.
	tildeBin := createExecutable(t, filepath.Join(home, "bin", "custom-ssh"))
	relName := filepath.Base(tildeBin)
	for _, raw := range []string{"~/bin/" + relName, `~\bin\` + relName} {
		got, err := ResolveSSH(SSHSpec{Value: raw, SourceType: SourceFile}, ResolveSSHOptions{UserHomeDir: homeFunc(home)})
		if err != nil || got != tildeBin {
			t.Fatalf("tilde path %q: got=(%q, %v), want (%q, nil)", raw, got, err, tildeBin)
		}
	}

	// 3. Symlink to executable.
	linkPath := filepath.Join(home, "ssh-link")
	if runtime.GOOS == "windows" {
		linkPath += ".cmd"
	}
	if err := os.Symlink(spaceBin, linkPath); err == nil {
		got, err := ResolveSSH(SSHSpec{Value: linkPath, SourceType: SourceFile}, ResolveSSHOptions{UserHomeDir: homeFunc(home)})
		if err != nil || got != linkPath {
			t.Fatalf("symlink path: got=(%q, %v), want (%q, nil)", got, err, linkPath)
		}
	}

	// 4. Bare command name resolved via PATH.
	pathDir := filepath.Join(home, "pathbin")
	bareBin := createExecutable(t, filepath.Join(pathDir, "my-fake-ssh"))
	t.Setenv("PATH", pathDir)
	got, err = ResolveSSH(SSHSpec{Value: "my-fake-ssh", SourceType: SourceFile}, ResolveSSHOptions{UserHomeDir: homeFunc(home)})
	if err != nil || got != bareBin {
		t.Fatalf("bare PATH lookup: got=(%q, %v), want (%q, nil)", got, err, bareBin)
	}

	// 5. Relative path with directory separator.
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(home); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(cwd) })
	relPath := "." + string(filepath.Separator) + filepath.Join("bin", relName)
	got, err = ResolveSSH(SSHSpec{Value: relPath, SourceType: SourceFile}, ResolveSSHOptions{UserHomeDir: homeFunc(home)})
	if err != nil || !strings.HasSuffix(got, relName) {
		t.Fatalf("relative path %q: got=(%q, %v)", relPath, got, err)
	}
}

func TestResolveSSHNotFoundAndErrorClassification(t *testing.T) {
	home := t.TempDir()
	t.Setenv("PATH", filepath.Join(home, "empty-path"))

	// Create a directory, a non-executable file (Unix), and a dangling symlink.
	dirTarget := filepath.Join(home, "a-dir")
	if err := os.MkdirAll(dirTarget, 0700); err != nil {
		t.Fatal(err)
	}
	nonExec := filepath.Join(home, "not-exec")
	if err := os.WriteFile(nonExec, []byte("plain"), 0600); err != nil {
		t.Fatal(err)
	}
	dangling := filepath.Join(home, "dangling-ssh")
	_ = os.Symlink(filepath.Join(home, "does-not-exist"), dangling)

	cases := []struct {
		name       string
		spec       SSHSpec
		fromConfig bool
	}{
		{"default_missing_in_path", DefaultSSHSpec(), false},
		{"config_missing_abs_path", SSHSpec{Value: filepath.Join(home, "missing", "ssh"), SourceType: SourceFile}, true},
		{"config_missing_bare_name", SSHSpec{Value: "nonexistent-ssh-xyz", SourceType: SourceFile}, true},
		{"config_missing_tilde", SSHSpec{Value: "~/missing/ssh", SourceType: SourceFile}, true},
		{"config_directory_target", SSHSpec{Value: dirTarget, SourceType: SourceFile}, true},
		{"config_non_executable", SSHSpec{Value: nonExec, SourceType: SourceFile}, true},
		{"config_dangling_symlink", SSHSpec{Value: dangling, SourceType: SourceFile}, true},
		{"config_with_extra_args_not_split", SSHSpec{Value: "ssh -v", SourceType: SourceFile}, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ResolveSSH(tc.spec, ResolveSSHOptions{UserHomeDir: homeFunc(home)})
			if err == nil {
				t.Fatalf("%s: expected error, got nil", tc.name)
			}
			var nfe *SSHNotFoundError
			if !errors.As(err, &nfe) {
				t.Fatalf("%s: err = %T (%v), want *SSHNotFoundError", tc.name, err, err)
			}
			if !errors.Is(err, exec.ErrNotFound) {
				t.Fatalf("%s: expected errors.Is(err, exec.ErrNotFound) == true", tc.name)
			}
			if nfe.Spec.FromConfig() != tc.fromConfig {
				t.Fatalf("%s: FromConfig = %v, want %v", tc.name, nfe.Spec.FromConfig(), tc.fromConfig)
			}
			if tc.fromConfig && !strings.Contains(nfe.Error(), "config.toml") {
				t.Fatalf("%s: error message %q missing config.toml", tc.name, nfe.Error())
			}
		})
	}

	// Custom injected LookPath mock works without touching real filesystem Stat.
	got, err := ResolveSSH(SSHSpec{Value: "mock-ssh", SourceType: SourceFile}, ResolveSSHOptions{
		LookPath: func(name string) (string, error) {
			if name != "mock-ssh" {
				t.Fatalf("LookPath received %q, want mock-ssh", name)
			}
			return "/virtual/bin/mock-ssh", nil
		},
	})
	if err != nil || got != "/virtual/bin/mock-ssh" {
		t.Fatalf("injected LookPath: got=(%q, %v)", got, err)
	}
}
