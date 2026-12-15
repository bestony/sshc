package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/x/xpty"
	"golang.org/x/term"
)

// The helper runs the real CLI in a fresh terminal. Compare terminal modes
// inside the child, where the console handles are available on every OS.
func TestTUIChild(t *testing.T) {
	if os.Getenv("SSHC_TUI_TEST_CHILD") != "1" {
		return
	}
	before, err := term.GetState(int(os.Stdin.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	code := Run([]string{"--tui"}, os.Stdout, os.Stderr)
	after, err := term.GetState(int(os.Stdin.Fd()))
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatal("terminal mode changed", err)
	}
	fmt.Printf("session-exit=%d\n", code)
}

// Capture the actual DACL on Windows, where POSIX mode bits are insufficient.
func configPermissions(t *testing.T, path string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		exe := filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
		cmd := exec.Command(exe, "-NoProfile", "-NonInteractive", "-Command", "(Get-Acl -LiteralPath $env:SSHC_ACL_FIXTURE).Sddl")
		cmd.Env = append(os.Environ(), "SSHC_ACL_FIXTURE="+path)
		data, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("read DACL: %v %s", err, data)
		}
		return string(data)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.Mode().String()
}

func TestTerminalSession(t *testing.T) {
	for _, name := range []string{"preview", "cancel", "interrupt", "read-error"} {
		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			dir := filepath.Join(home, ".ssh")
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			config := filepath.Join(dir, "config")
			target := filepath.Join(dir, "source")
			files := map[string]string{"source": "\ufeffInclude extra\r\nMatch exec \"exit 1\"\r\n", "extra": "Host existing\n  HostName localhost\n"}
			for file, body := range files {
				if err := os.WriteFile(filepath.Join(dir, file), []byte(body), 0600); err != nil {
					t.Fatal(err)
				}
			}
			link := false
			if name == "read-error" {
				if err := os.Mkdir(config, 0700); err != nil {
					t.Fatal(err)
				}
			} else if err := os.Symlink(target, config); err == nil {
				link = true
			} else if runtime.GOOS == "windows" {
				files["config"] = files["source"]
				if err := os.WriteFile(config, []byte(files["config"]), 0600); err != nil {
					t.Fatal(err)
				}
			} else {
				t.Fatal(err)
			}
			beforeMode := configPermissions(t, config)
			p, err := xpty.NewPty(95, 30)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			cmd := exec.Command(os.Args[0], "-test.run=^TestTUIChild$")
			for key, value := range map[string]string{"SSHC_TUI_TEST_CHILD": "1", "USERPROFILE": home, "HOME": home, "PATH": home, "SSHC_LANG": "en", "TERM": "xterm", "NO_COLOR": "1", "XDG_CONFIG_HOME": filepath.Join(home, "settings"), "XDG_STATE_HOME": filepath.Join(home, "state")} {
				t.Setenv(key, value)
			}
			cmd.Env = os.Environ()
			if err = p.Start(cmd); err != nil {
				p.Close()
				t.Fatal(err)
			}
			defer p.Close()
			defer cmd.Process.Kill()
			chunks := make(chan string, 32)
			go func() {
				defer close(chunks)
				buf := make([]byte, 4096)
				for {
					n, err := p.Read(buf)
					if n > 0 {
						select {
						case chunks <- string(buf[:n]):
						case <-ctx.Done():
							return
						}
					}
					if err != nil {
						return
					}
				}
			}()
			var pending string
			wait := func(want string) {
				t.Helper()
				for !strings.Contains(pending, want) {
					select {
					case part, ok := <-chunks:
						if !ok {
							t.Fatalf("terminal closed waiting for %q: %q", want, pending)
						}
						pending += part
					case <-ctx.Done():
						t.Fatalf("timeout waiting for %q: %q", want, pending)
					}
				}
				_, pending, _ = strings.Cut(pending, want)
			}
			send := func(s string) {
				t.Helper()
				if _, err := io.WriteString(p, s); err != nil {
					t.Fatal(err)
				}
			}
			if name == "read-error" {
				wait("Cannot read SSH configuration")
				wait("session-exit=1")
			} else {
				wait("existing")
				send("a")
				wait("Host alias")
				switch name {
				case "interrupt":
					send("\x03")
				case "cancel":
					send("\x1b")
					wait("existing")
					send("q")
				case "preview":
					send("demo")
					wait("demo")
					send("\r")
					time.Sleep(80 * time.Millisecond)
					send("example.org")
					wait("example.org")
					send("\r")
					wait("User (optional)")
					send("\r")
					time.Sleep(80 * time.Millisecond)
					send("2222")
					wait("2222")
					send("\r")
					wait("Preview (not saved)")
					wait("Port 2222")
					send("\r")
					wait("existing")
					send("q")
				}
				wait("session-exit=0")
			}
			if err := xpty.WaitProcess(ctx, cmd); err != nil || !cmd.ProcessState.Success() {
				t.Fatal(cmd.ProcessState, err)
			}
			for file, want := range files {
				b, err := os.ReadFile(filepath.Join(dir, file))
				if err != nil || string(b) != want {
					t.Fatalf("changed %s: %q %v", file, b, err)
				}
			}
			if after := configPermissions(t, config); after != beforeMode {
				t.Fatalf("config permissions changed: %q -> %q", beforeMode, after)
			}
			if link {
				got, err := os.Readlink(config)
				if err != nil || got != target {
					t.Fatal("changed symlink", got, err)
				}
			}
			entries, err := os.ReadDir(dir)
			if err != nil || len(entries) != 3 {
				t.Fatal("changed SSH directory", entries, err)
			}
			entries, err = os.ReadDir(home)
			if err != nil || len(entries) != 1 {
				t.Fatal("changed home", entries, err)
			}
		})
	}
}
