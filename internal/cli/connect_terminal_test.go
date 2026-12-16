package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/x/xpty"
	"golang.org/x/term"
)

func TestConnectPickerChild(t *testing.T) {
	if os.Getenv("SSHC_CONNECT_TEST_CHILD") != "1" {
		return
	}
	var args []string
	if raw := os.Getenv("SSHC_CONNECT_TEST_ARGS"); raw != "" {
		if err := json.Unmarshal([]byte(raw), &args); err != nil {
			t.Fatal(err)
		}
	}
	before, err := term.GetState(int(os.Stdin.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	code := Run(args, os.Stdout, os.Stderr)
	after, err := term.GetState(int(os.Stdin.Fd()))
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatalf("terminal mode changed: err=%v", err)
	}
	fmt.Printf("picker-exit=%d\n", code)
}

func TestInteractiveConnectTerminalSession(t *testing.T) {
	binDir := t.TempDir()
	suffix := ""
	if runtime.GOOS == "windows" {
		suffix = ".exe"
	}
	buildCmd := exec.Command("go", "build", "-o", filepath.Join(binDir, "ssh"+suffix), "./testdata/fake_ssh.go")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build fake ssh: %v\n%s", err, out)
	}

	type sessionCase struct {
		name         string
		setup        func(t *testing.T, home string) (args []string, extraEnv map[string]string, verify func(t *testing.T))
		interact     func(t *testing.T, wait func(string), send func(string))
		pathOverride *string
	}

	emptyBin := t.TempDir()

	cases := []sessionCase{
		{
			name: "select-filter-and-forward-args",
			setup: func(t *testing.T, home string) ([]string, map[string]string, func(*testing.T)) {
				sshDir := filepath.Join(home, ".ssh")
				if err := os.MkdirAll(sshDir, 0o700); err != nil {
					t.Fatal(err)
				}
				cfg := "Host alpha-box\n  HostName 10.0.0.1\n# sshc: tags=prod,web\nHost prod-web\n  HostName sample.org\n"
				if err := os.WriteFile(filepath.Join(sshDir, "config"), []byte(cfg), 0o600); err != nil {
					t.Fatal(err)
				}
				return []string{"connect", "--", "-L", "8080:localhost:80"}, nil, nil
			},
			interact: func(t *testing.T, wait func(string), send func(string)) {
				wait("alpha-box")
				send("pweb")
				wait("prod-web")
				send("\r")
				wait(`["prod-web","-L","8080:localhost:80"]`)
				wait("picker-exit=0")
			},
		},
		{
			name: "select-remote-args-with-empty-space-and-json",
			setup: func(t *testing.T, home string) ([]string, map[string]string, func(*testing.T)) {
				sshDir := filepath.Join(home, ".ssh")
				if err := os.MkdirAll(sshDir, 0o700); err != nil {
					t.Fatal(err)
				}
				cfg := "Host first-box\n  HostName 10.0.0.1\nHost prod-web\n  HostName 10.0.0.2\n"
				if err := os.WriteFile(filepath.Join(sshDir, "config"), []byte(cfg), 0o600); err != nil {
					t.Fatal(err)
				}
				return []string{"connect", "--", "uptime", "", "a b", "--json"}, nil, nil
			},
			interact: func(t *testing.T, wait func(string), send func(string)) {
				wait("first-box")
				send("\x1b[B") // Down to prod-web
				send("\r")
				wait(`["prod-web","uptime","","a b","--json"]`)
				wait("picker-exit=0")
			},
		},
		{
			name: "select-custom-config-prefilter-knock-env-and-exit-7",
			setup: func(t *testing.T, home string) ([]string, map[string]string, func(*testing.T)) {
				customCfg := filepath.Join(home, "custom file")
				body := "# sshc: tags=dev group=other\nHost dev-box\n  HostName 10.0.0.1\n" +
					"# sshc: tags=prod,web group=\"work team\" knock=tcp:7000,udp:8000\nHost knock-web\n  HostName 10.0.0.9\n  ProxyCommand sshc proxy %n %h %p\n"
				if err := os.WriteFile(customCfg, []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
				return []string{"--config", customCfg, "connect", "--tag", "PROD", "--group", "WORK TEAM"},
					map[string]string{"ECHO_SSHC_CONFIG": "1", "SSH_EXIT": "7"},
					nil
			},
			interact: func(t *testing.T, wait func(string), send func(string)) {
				wait("knock-web")
				send("\r")
				wait(`"-F"`)
				wait(`"knock-web"]`)
				wait("SSHC_CONFIG=")
				wait("custom file")
				wait("picker-exit=7")
			},
		},
		{
			name: "select-exit-255-passthrough",
			setup: func(t *testing.T, home string) ([]string, map[string]string, func(*testing.T)) {
				sshDir := filepath.Join(home, ".ssh")
				if err := os.MkdirAll(sshDir, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(sshDir, "config"), []byte("Host err-box\n  HostName 10.0.0.3\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				return []string{"connect"}, map[string]string{"SSH_EXIT": "255"}, nil
			},
			interact: func(t *testing.T, wait func(string), send func(string)) {
				wait("err-box")
				send("\r")
				wait(`["err-box"]`)
				wait("picker-exit=255")
			},
		},
		{
			name: "cancel-esc-en",
			setup: func(t *testing.T, home string) ([]string, map[string]string, func(*testing.T)) {
				sshDir := filepath.Join(home, ".ssh")
				if err := os.MkdirAll(sshDir, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(sshDir, "config"), []byte("Host web-1\n  HostName 10.0.0.1\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				return []string{"--lang", "en", "connect"}, nil, nil
			},
			interact: func(t *testing.T, wait func(string), send func(string)) {
				wait("web-1")
				send("web")
				send("\x1b")
				wait("Connection cancelled")
				wait("picker-exit=1")
			},
		},
		{
			name: "cancel-ctrl-c-zh",
			setup: func(t *testing.T, home string) ([]string, map[string]string, func(*testing.T)) {
				sshDir := filepath.Join(home, ".ssh")
				if err := os.MkdirAll(sshDir, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(sshDir, "config"), []byte("Host web-1\n  HostName 10.0.0.1\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				return []string{"--lang", "zh-CN", "connect"}, nil, nil
			},
			interact: func(t *testing.T, wait func(string), send func(string)) {
				wait("web-1")
				send("web")
				send("\x03")
				wait("已取消连接")
				wait("picker-exit=1")
			},
		},
		{
			name: "duplicate-alias-first",
			setup: func(t *testing.T, home string) ([]string, map[string]string, func(*testing.T)) {
				sshDir := filepath.Join(home, ".ssh")
				if err := os.MkdirAll(sshDir, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(sshDir, "config"), []byte("Host demo\n  HostName 10.0.0.1\nInclude extra\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(sshDir, "extra"), []byte("Host demo\n  HostName 10.0.0.2\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				return []string{"--lang", "en", "connect"}, nil, nil
			},
			interact: func(t *testing.T, wait func(string), send func(string)) {
				wait("~/.ssh/config:1")
				wait("~/.ssh/extra:1")
				send("\r")
				wait("Conflicting host definitions")
				wait("config:1")
				wait("extra:1")
				wait("picker-exit=1")
			},
		},
		{
			name: "duplicate-alias-second",
			setup: func(t *testing.T, home string) ([]string, map[string]string, func(*testing.T)) {
				sshDir := filepath.Join(home, ".ssh")
				if err := os.MkdirAll(sshDir, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(sshDir, "config"), []byte("Host demo\n  HostName 10.0.0.1\nInclude extra\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(sshDir, "extra"), []byte("Host demo\n  HostName 10.0.0.2\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				return []string{"--lang", "en", "connect"}, nil, nil
			},
			interact: func(t *testing.T, wait func(string), send func(string)) {
				wait("~/.ssh/config:1")
				wait("~/.ssh/extra:1")
				send("\x1b[B") // Down to second duplicate definition
				send("\r")
				wait("Conflicting host definitions")
				wait("config:1")
				wait("extra:1")
				wait("picker-exit=1")
			},
		},
		{
			name: "duplicate-alias-same-file",
			setup: func(t *testing.T, home string) ([]string, map[string]string, func(*testing.T)) {
				sshDir := filepath.Join(home, ".ssh")
				if err := os.MkdirAll(sshDir, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(sshDir, "config"), []byte("Host demo\n  HostName 10.0.0.1\nHost demo\n  HostName 10.0.0.2\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				return []string{"--lang", "en", "connect"}, nil, nil
			},
			interact: func(t *testing.T, wait func(string), send func(string)) {
				wait("~/.ssh/config:1")
				wait("~/.ssh/config:3")
				send("\x1b[B")
				send("\r")
				wait("Conflicting host definitions")
				wait(":1")
				wait(":3")
				wait("picker-exit=1")
			},
		},
		{
			name:         "missing-ssh",
			pathOverride: &emptyBin,
			setup: func(t *testing.T, home string) ([]string, map[string]string, func(*testing.T)) {
				sshDir := filepath.Join(home, ".ssh")
				if err := os.MkdirAll(sshDir, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(sshDir, "config"), []byte("Host valid-box\n  HostName 10.0.0.5\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				return []string{"--lang", "en", "connect"}, nil, nil
			},
			interact: func(t *testing.T, wait func(string), send func(string)) {
				wait("valid-box")
				send("\r")
				wait("System ssh not found in PATH")
				if runtime.GOOS == "windows" {
					wait("Optional features")
				}
				wait("picker-exit=127")
			},
		},
		{
			name: "readonly-bom-crlf-symlink-match-exec",
			setup: func(t *testing.T, home string) ([]string, map[string]string, func(*testing.T)) {
				sshDir := filepath.Join(home, ".ssh")
				if err := os.MkdirAll(sshDir, 0o700); err != nil {
					t.Fatal(err)
				}
				sentinel := filepath.Join(home, "match-exec-sentinel")
				source := filepath.Join(sshDir, "source")
				extra := filepath.Join(sshDir, "extra")
				config := filepath.Join(sshDir, "config")
				origSource := "\ufeffInclude extra\r\nMatch exec \"touch " + filepath.ToSlash(sentinel) + "\"\r\n  User bad\n"
				origExtra := "Host safe-box\r\n  HostName 10.0.0.8\n"
				if err := os.WriteFile(source, []byte(origSource), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(extra, []byte(origExtra), 0o600); err != nil {
					t.Fatal(err)
				}
				linked := false
				if err := os.Symlink(source, config); err == nil {
					linked = true
				} else if runtime.GOOS == "windows" {
					if err := os.WriteFile(config, []byte(origSource), 0o600); err != nil {
						t.Fatal(err)
					}
					source = config
				} else {
					t.Fatal(err)
				}
				beforePerm := configPermissions(t, config)
				verify := func(t *testing.T) {
					if got, err := os.ReadFile(source); err != nil || string(got) != origSource {
						t.Fatalf("source modified: err=%v got=%q", err, string(got))
					}
					if got, err := os.ReadFile(extra); err != nil || string(got) != origExtra {
						t.Fatalf("extra modified: err=%v got=%q", err, string(got))
					}
					if after := configPermissions(t, config); after != beforePerm {
						t.Fatalf("permissions changed: %q -> %q", beforePerm, after)
					}
					if linked {
						if target, err := os.Readlink(config); err != nil || target != source {
							t.Fatalf("symlink changed: %q %v", target, err)
						}
					}
					if _, err := os.Stat(sentinel); !errors.Is(err, os.ErrNotExist) {
						t.Fatalf("Match exec was executed")
					}
					if _, err := os.Stat(filepath.Join(home, "xdg-cfg")); !errors.Is(err, os.ErrNotExist) {
						t.Fatalf("unexpected XDG_CONFIG_HOME creation: %v", err)
					}
					if _, err := os.Stat(filepath.Join(home, "xdg-state")); !errors.Is(err, os.ErrNotExist) {
						t.Fatalf("unexpected XDG_STATE_HOME creation: %v", err)
					}
				}
				return []string{"--lang", "en", "connect"}, nil, verify
			},
			interact: func(t *testing.T, wait func(string), send func(string)) {
				wait("safe-box")
				send("\x1b")
				wait("Connection cancelled")
				wait("picker-exit=1")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			args, extraEnv, verify := tc.setup(t, home)
			rawArgs, err := json.Marshal(args)
			if err != nil {
				t.Fatal(err)
			}

			p, err := xpty.NewPty(95, 30)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()

			cmd := exec.Command(os.Args[0], "-test.run=^TestConnectPickerChild$")
			pathVal := binDir
			if tc.pathOverride != nil {
				pathVal = *tc.pathOverride
			}
			envMap := map[string]string{
				"SSHC_CONNECT_TEST_CHILD": "1",
				"SSHC_CONNECT_TEST_ARGS":  string(rawArgs),
				"HOME":                    home,
				"USERPROFILE":             home,
				"PATH":                    pathVal,
				"SSHC_LANG":               "en",
				"TERM":                    "xterm",
				"NO_COLOR":                "1",
				"XDG_CONFIG_HOME":         filepath.Join(home, "xdg-cfg"),
				"XDG_STATE_HOME":          filepath.Join(home, "xdg-state"),
			}
			for k, v := range extraEnv {
				envMap[k] = v
			}
			for k, v := range envMap {
				t.Setenv(k, v)
			}
			cmd.Env = os.Environ()

			if err := p.Start(cmd); err != nil {
				p.Close()
				t.Fatal(err)
			}
			defer p.Close()
			defer cmd.Process.Kill()

			chunks := make(chan string, 64)
			go func() {
				defer close(chunks)
				buf := make([]byte, 4096)
				for {
					n, readErr := p.Read(buf)
					if n > 0 {
						select {
						case chunks <- string(buf[:n]):
						case <-ctx.Done():
							return
						}
					}
					if readErr != nil {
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
							t.Fatalf("terminal closed waiting for %q; buffer:\n%q", want, pending)
						}
						pending += part
					case <-ctx.Done():
						t.Fatalf("timeout waiting for %q; buffer:\n%q", want, pending)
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

			tc.interact(t, wait, send)
			if err := xpty.WaitProcess(ctx, cmd); err != nil || !cmd.ProcessState.Success() {
				t.Fatalf("child test failed: state=%v err=%v", cmd.ProcessState, err)
			}
			if verify != nil {
				verify(t)
			}
		})
	}
}

func TestInteractiveConnectSubprocessPipeNoBlock(t *testing.T) {
	binDir := t.TempDir()
	suffix := ""
	if runtime.GOOS == "windows" {
		suffix = ".exe"
	}
	sshcBin := filepath.Join(binDir, "sshc"+suffix)
	if out, err := exec.Command("go", "build", "-o", sshcBin, "../../cmd/sshc").CombinedOutput(); err != nil {
		t.Fatalf("build sshc: %v\n%s", err, out)
	}
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sshDir, "config"), []byte("Host web-1\n  HostName 10.0.0.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, sshcBin, "--lang", "en", "connect")
	cmd.Stdin = r
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	cmd.Env = []string{
		"HOME=" + home,
		"USERPROFILE=" + home,
		"PATH=" + binDir,
		"NO_COLOR=1",
		"XDG_CONFIG_HOME=" + filepath.Join(home, "xdg-cfg"),
		"XDG_STATE_HOME=" + filepath.Join(home, "xdg-state"),
	}
	err = cmd.Run()
	if ctx.Err() != nil {
		t.Fatalf("sshc connect blocked on open stdin pipe")
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 2 {
		t.Fatalf("expected exit code 2, got err=%v code=%s stdout=%q stderr=%q", err, strconv.Itoa(cmd.ProcessState.ExitCode()), stdout.String(), stderr.String())
	}
	if stdout.String() != "" || !strings.Contains(stderr.String(), "terminal") {
		t.Fatalf("unexpected streams: stdout=%q stderr=%q", stdout.String(), stderr.String())
	}
}
