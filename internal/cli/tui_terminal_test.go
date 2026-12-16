package cli

import (
	"context"
	"encoding/json"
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

	"github.com/bestony/sshc/internal/schema"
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

func TestTerminalSession(t *testing.T) {
	for _, name := range []string{"preview-cancel", "cancel", "interrupt", "check", "read-error", "edit-lifecycle"} {
		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			dir := filepath.Join(home, ".ssh")
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			extraBody := "Host existing\n  HostName localhost\n"
			if name == "check" {
				port, closeLn := startLocalTCPListener(t)
				defer closeLn()
				extraBody = fmt.Sprintf("Host existing\n  HostName 127.0.0.1\n  Port %d\n", port)
			}
			config := filepath.Join(dir, "config")
			target := filepath.Join(dir, "source")
			files := map[string]string{"source": "\ufeffInclude extra\r\nMatch exec \"exit 1\"\r\n", "extra": extraBody}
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
			} else if name == "check" {
				wait("existing")
				send("c")
				wait("open (")
				send("q")
				wait("session-exit=0")
			} else if name == "edit-lifecycle" {
				wait("existing")
				// 1. Add host 'demo' and save via diff confirmation
				send("a")
				wait("Add SSH host")
				send("demo\r")
				send("example.org\r")
				send("\r") // skip User
				send("2222")
				send("\x13") // Ctrl+S -> diff confirm
				wait("Confirm add Host demo")
				wait("+    Port 2222")
				send("y")
				wait("Added Host demo")
				// 2. Edit 'demo' (selected after add) Port 2222 -> 2223
				send("e")
				wait("Edit Host demo")
				send("\x1b[B\r") // Down to Port, Enter to edit
				wait("Set Port")
				send("\x7f\x7f\x7f\x7f2223\r")
				wait("2223")
				send("s")
				wait("Confirm edit Host demo")
				wait("+    Port 2223")
				send("y")
				wait("Updated Host demo")
				// 3. Delete 'demo'
				send("d")
				wait("Confirm delete Host demo")
				wait("-Host demo")
				send("y")
				wait("Removed Host demo")
				// 4. Undo delete -> restores 'demo'
				send("u")
				wait("Confirm undo rm demo")
				wait("+Host demo")
				send("y")
				wait("Restored")
				send("q")
				wait("session-exit=0")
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
				case "preview-cancel":
					send("demo\r")
					send("example.org\r")
					send("\r") // skip User
					send("2222")
					send("\x13") // Ctrl+S -> diff confirm
					wait("Confirm add Host demo")
					wait("+    Port 2222")
					send("\x1b") // cancel without saving
					wait("existing")
					send("q")
				}
				wait("session-exit=0")
			}
			if err := xpty.WaitProcess(ctx, cmd); err != nil || !cmd.ProcessState.Success() {
				t.Fatal(cmd.ProcessState, err)
			}
			if name == "edit-lifecycle" {
				readPath := config
				if link {
					readPath = target
				}
				b, err := os.ReadFile(readPath)
				if err != nil {
					t.Fatal(err)
				}
				if !strings.Contains(string(b), "Host demo\r\n    HostName example.org\r\n    Port 2223\r\n") {
					t.Fatalf("unexpected final config after edit-lifecycle: %q", string(b))
				}
				if link {
					if got, err := os.Readlink(config); err != nil || got != target {
						t.Fatal("changed symlink", got, err)
					}
				}
				backupEntries, err := os.ReadDir(filepath.Join(home, "state", "sshc", "backups"))
				if err != nil || len(backupEntries) < 4 {
					t.Fatalf("expected backups in XDG_STATE_HOME, got %v err=%v", backupEntries, err)
				}
				sshEntries, err := os.ReadDir(dir)
				if err != nil || len(sshEntries) != 3 {
					t.Fatalf("unexpected files in .ssh after edit-lifecycle: %v err=%v", sshEntries, err)
				}
				return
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

func TestTUIIgnoresConfigTOMLOutputJSON(t *testing.T) {
	home := isolateCleanEnv(t)
	cleanColorEnv(t)
	cfgDir := filepath.Join(home, "xdg-cfg")
	t.Setenv("XDG_CONFIG_HOME", cfgDir)
	sshcDir := filepath.Join(cfgDir, "sshc")
	if err := os.MkdirAll(sshcDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sshcDir, "config.toml"), []byte("output = \"json\"\ncolor = \"always\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sshDir, "config"), []byte("Host existing\n  HostName localhost\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Non-TTY `--tui` with config.toml output = "json" + color = "always" reaches TTY check (exit 1, colored text stderr, NOT JSON invalid_usage exit 2).
	out, diag, code := invoke("--lang", "en", "--tui")
	if code != 1 || out != "" || diag == "" || strings.Contains(diag, "JSON") || !strings.Contains(diag, "\x1b[") {
		t.Fatalf("non-tty --tui with config.toml output=json+color=always: code=%d out=%q diag=%q", code, out, diag)
	}

	// 2. Real PTY session with config.toml output = "json" + color = "always" launches TUI normally and exits 0 on 'q'.
	p, err := xpty.NewPty(95, 30)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.Command(os.Args[0], "-test.run=^TestTUIChild$")
	for key, value := range map[string]string{
		"SSHC_TUI_TEST_CHILD": "1",
		"USERPROFILE":         home,
		"HOME":                home,
		"PATH":                home,
		"SSHC_LANG":           "en",
		"TERM":                "xterm",
		"XDG_CONFIG_HOME":     cfgDir,
		"XDG_STATE_HOME":      filepath.Join(home, "state"),
	} {
		t.Setenv(key, value)
	}
	cmd.Env = os.Environ()
	if err := p.Start(cmd); err != nil {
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
			n, rErr := p.Read(buf)
			if n > 0 {
				select {
				case chunks <- string(buf[:n]):
				case <-ctx.Done():
					return
				}
			}
			if rErr != nil {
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
				t.Fatalf("timed out waiting for %q: %q", want, pending)
			}
		}
	}
	wait("existing")
	if _, err := io.WriteString(p, "q"); err != nil {
		t.Fatal(err)
	}
	wait("session-exit=0")
	if err := xpty.WaitProcess(ctx, cmd); err != nil {
		t.Fatal(err)
	}

	// 3. Explicit --json, --output json, and SSHC_OUTPUT=json still reject --tui with invalid_usage (exit 2) JSON on stdout;
	//    --output text overrides SSHC_OUTPUT=json.
	for _, tc := range []struct {
		name string
		args []string
		env  string
	}{
		{"flag_json", []string{"--lang", "en", "--tui", "--json"}, ""},
		{"flag_output_json", []string{"--lang", "en", "--tui", "--output", "json"}, ""},
		{"env_sshc_output_json", []string{"--lang", "en", "--tui"}, "json"},
	} {
		t.Setenv("SSHC_OUTPUT", tc.env)
		jOut, jDiag, jCode := invoke(tc.args...)
		var payload schema.Envelope[struct{}]
		if jCode != 2 || jDiag != "" || strings.Contains(jOut, "\x1b") ||
			json.Unmarshal([]byte(jOut), &payload) != nil || payload.Schema != "sshc/v1" || payload.OK || payload.Error == nil || payload.Error.Code != "invalid_usage" {
			t.Fatalf("%s: code=%d diag=%q out=%q", tc.name, jCode, jDiag, jOut)
		}
	}
	t.Setenv("SSHC_OUTPUT", "json")
	ovOut, ovDiag, ovCode := invoke("--lang", "en", "--output", "text", "--tui")
	if ovCode != 1 || ovOut != "" || ovDiag == "" || strings.Contains(ovDiag, "JSON") {
		t.Fatalf("SSHC_OUTPUT=json + --output text --tui: code=%d out=%q diag=%q", ovCode, ovOut, ovDiag)
	}
}
