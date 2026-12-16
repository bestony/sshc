package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bestony/sshc/internal/askpass"
	"github.com/bestony/sshc/internal/connect"
	"github.com/bestony/sshc/internal/hosts"
	"github.com/bestony/sshc/internal/ui"
)

func e2eFindSSHD() string {
	if p, err := exec.LookPath("sshd"); err == nil {
		return p
	}
	for _, p := range []string{"/usr/sbin/sshd", "/sbin/sshd"} {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

func e2eAllocLoopbackPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func e2eWaitPort(t *testing.T, port int, proc *exec.Cmd) {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 150*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return
		}
		if proc != nil && proc.ProcessState != nil && proc.ProcessState.Exited() {
			t.Fatalf("process exited early")
		}
		time.Sleep(40 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for 127.0.0.1:%d", port)
}

func e2eBuildSSHC(t *testing.T, dir string) string {
	t.Helper()
	suffix := ""
	if runtime.GOOS == "windows" {
		suffix = ".exe"
	}
	outBin := filepath.Join(dir, "sshc"+suffix)
	cmd := exec.Command("go", "build", "-o", outBin, "../../cmd/sshc")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build sshc: %v\n%s", err, out)
	}
	return outBin
}

func e2eBuildGoHelper(t *testing.T, outPath, src string) string {
	t.Helper()
	srcDir := t.TempDir()
	srcFile := filepath.Join(srcDir, "main.go")
	if err := os.WriteFile(srcFile, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("go", "build", "-o", outPath, srcFile)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build helper %s: %v\n%s", outPath, err, out)
	}
	return outPath
}

type knockGate struct {
	knockPorts []int
	gatePort   int
	upstream   string

	mu        sync.Mutex
	knocks    []int
	unlocked  bool
	forwarded int
	openErr   error
	gateLn    net.Listener
	gateDone  chan struct{}
	closed    bool
	closers   []io.Closer
}

func (g *knockGate) Reset() {
	g.mu.Lock()
	ln := g.gateLn
	done := g.gateDone
	g.gateLn = nil
	g.gateDone = nil
	g.knocks = nil
	g.unlocked = false
	g.forwarded = 0
	g.openErr = nil
	g.mu.Unlock()
	if ln != nil {
		_ = ln.Close()
		if done != nil {
			<-done
		}
	}
}

func (g *knockGate) Snapshot() (knocks []int, unlocked bool, forwarded int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]int(nil), g.knocks...), g.unlocked, g.forwarded
}

func (g *knockGate) OpenError() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.openErr
}

func (g *knockGate) openGate() {
	var ln net.Listener
	var err error
	for range 20 {
		ln, err = net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", g.gatePort))
		if err == nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	g.mu.Lock()
	if g.closed || !g.unlocked {
		g.mu.Unlock()
		if ln != nil {
			_ = ln.Close()
		}
		return
	}
	if err != nil {
		g.openErr = err
		g.mu.Unlock()
		return
	}
	done := make(chan struct{})
	g.gateLn = ln
	g.gateDone = done
	g.mu.Unlock()

	go func() {
		defer close(done)
		for {
			client, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			g.mu.Lock()
			g.forwarded++
			g.mu.Unlock()
			go func(dst net.Conn) {
				defer dst.Close()
				up, dialErr := net.DialTimeout("tcp", g.upstream, 3*time.Second)
				if dialErr != nil {
					return
				}
				defer up.Close()
				var wg sync.WaitGroup
				wg.Add(2)
				go func() {
					defer wg.Done()
					_, _ = io.Copy(up, dst)
					if cw, ok := up.(interface{ CloseWrite() error }); ok {
						_ = cw.CloseWrite()
					}
				}()
				go func() {
					defer wg.Done()
					_, _ = io.Copy(dst, up)
					if cw, ok := dst.(interface{ CloseWrite() error }); ok {
						_ = cw.CloseWrite()
					}
				}()
				wg.Wait()
			}(client)
		}
	}()
}

// startKnockGatedForwarder starts a synthetic 2-port TCP knock gate that keeps
// gatePort genuinely closed (refusing TCP connections) until both knock ports
// have been hit in exact sequence, then listens on gatePort and relays traffic
// to upstreamAddr. Keeping gatePort unbound while locked mirrors a real knockd
// firewall so knock.WaitForPort retries cleanly instead of accepting an
// immediately-closed socket when k2.Accept() lags behind the TCP handshake.
func startKnockGatedForwarder(t *testing.T, upstreamAddr string) *knockGate {
	t.Helper()
	k1, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	k2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = k1.Close()
		t.Fatal(err)
	}
	gp := e2eAllocLoopbackPort(t)

	p1 := k1.Addr().(*net.TCPAddr).Port
	p2 := k2.Addr().(*net.TCPAddr).Port

	kg := &knockGate{
		knockPorts: []int{p1, p2},
		gatePort:   gp,
		upstream:   upstreamAddr,
		closers:    []io.Closer{k1, k2},
	}
	t.Cleanup(func() {
		kg.mu.Lock()
		kg.closed = true
		ln := kg.gateLn
		done := kg.gateDone
		kg.gateLn = nil
		kg.gateDone = nil
		kg.mu.Unlock()
		if ln != nil {
			_ = ln.Close()
			if done != nil {
				<-done
			}
		}
		for _, c := range kg.closers {
			_ = c.Close()
		}
	})

	acceptKnock := func(ln net.Listener, port int) {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
			shouldOpen := false
			kg.mu.Lock()
			if !kg.closed {
				kg.knocks = append(kg.knocks, port)
				if !kg.unlocked && len(kg.knocks) >= 2 &&
					kg.knocks[len(kg.knocks)-2] == p1 && kg.knocks[len(kg.knocks)-1] == p2 {
					kg.unlocked = true
					shouldOpen = true
				}
			}
			kg.mu.Unlock()
			if shouldOpen {
				kg.openGate()
			}
		}
	}
	go acceptKnock(k1, p1)
	go acceptKnock(k2, p2)

	return kg
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type disposableSSHD struct {
	Port       int
	User       string
	ClientKey  string
	KnownHosts string
	Stderr     *syncBuffer
}

func startDisposableSSHD(t *testing.T, root string) *disposableSSHD {
	t.Helper()
	sshdBin := e2eFindSSHD()
	if sshdBin == "" {
		t.Skip("sshd not available")
	}
	if _, err := exec.LookPath("ssh"); err != nil {
		t.Skip("ssh not available")
	}
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen not available")
	}
	curUser, err := user.Current()
	if err != nil {
		t.Fatalf("user.Current: %v", err)
	}

	port := e2eAllocLoopbackPort(t)
	hostKey := filepath.Join(root, "sshd_host_ed25519")
	clientKey := filepath.Join(root, "client_ed25519")
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", hostKey).CombinedOutput(); err != nil {
		t.Fatalf("keygen host: %v %s", err, out)
	}
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", clientKey).CombinedOutput(); err != nil {
		t.Fatalf("keygen client: %v %s", err, out)
	}

	sshdCfg := filepath.Join(root, "sshd_config")
	cfgText := fmt.Sprintf(
		"Port %d\nListenAddress 127.0.0.1\nHostKey %q\nAuthorizedKeysFile %q\nPidFile %q\nPasswordAuthentication no\nPubkeyAuthentication yes\nStrictModes no\n",
		port, hostKey, clientKey+".pub", filepath.Join(root, "sshd.pid"),
	)
	if err := os.WriteFile(sshdCfg, []byte(cfgText), 0o600); err != nil {
		t.Fatal(err)
	}

	sshd := exec.Command(sshdBin, "-D", "-e", "-f", sshdCfg)
	errBuf := &syncBuffer{}
	sshd.Stderr = errBuf
	if err := sshd.Start(); err != nil {
		t.Fatalf("start sshd: %v", err)
	}
	t.Cleanup(func() {
		_ = sshd.Process.Kill()
		_ = sshd.Wait()
	})
	e2eWaitPort(t, port, sshd)

	// Pre-populate known_hosts for 127.0.0.1 with the ephemeral host key (HostKeyAlias / wildcard localhost).
	pubBytes, err := os.ReadFile(hostKey + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	knownHosts := filepath.Join(root, "known_hosts")
	pubLine := strings.TrimSpace(string(pubBytes))
	if err := os.WriteFile(knownHosts, []byte(fmt.Sprintf("127.0.0.1 %s\n", pubLine)), 0o600); err != nil {
		t.Fatal(err)
	}

	return &disposableSSHD{
		Port:       port,
		User:       curUser.Username,
		ClientKey:  clientKey,
		KnownHosts: knownHosts,
		Stderr:     errBuf,
	}
}

// syntheticTerminalShimSrc is a tiny cross-platform Go binary that emulates
// platform default terminal launchers (Linux gnome-terminal, macOS osascript,
// Windows wt.exe, and Windows conhost.exe), extracts the inner `sshc connect`
// command, executes it inside the "new window", and writes a JSON transcript.
const syntheticTerminalShimSrc = `package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

type report struct {
	Mode       string   ` + "`json:\"mode\"`" + `
	RawArgs    []string ` + "`json:\"raw_args\"`" + `
	InnerArgv  []string ` + "`json:\"inner_argv\"`" + `
	ExitCode   int      ` + "`json:\"exit_code\"`" + `
	Stdout     string   ` + "`json:\"stdout\"`" + `
	Stderr     string   ` + "`json:\"stderr\"`" + `
	LaunchErr  string   ` + "`json:\"launch_err,omitempty\"`" + `
}

func parsePOSIXSingleQuoted(cmd string) ([]string, error) {
	var args []string
	i := 0
	for i < len(cmd) {
		for i < len(cmd) && (cmd[i] == ' ' || cmd[i] == '\t') {
			i++
		}
		if i >= len(cmd) {
			break
		}
		var b strings.Builder
		for i < len(cmd) && cmd[i] != ' ' && cmd[i] != '\t' {
			if cmd[i] == '\'' {
				i++
				for i < len(cmd) && cmd[i] != '\'' {
					b.WriteByte(cmd[i])
					i++
				}
				if i >= len(cmd) {
					return nil, fmt.Errorf("unterminated single quote")
				}
				i++ // closing quote
			} else if cmd[i] == '\\' && i+1 < len(cmd) {
				i++
				b.WriteByte(cmd[i])
				i++
			} else {
				b.WriteByte(cmd[i])
				i++
			}
		}
		args = append(args, b.String())
	}
	return args, nil
}

func main() {
	mode := os.Getenv("SHIM_MODE")
	outFile := os.Getenv("SHIM_OUT")
	args := os.Args[1:]
	var inner []string

	switch mode {
	case "gnome-terminal":
		// Expects: --window -- <inner...>
		for i, a := range args {
			if a == "--" {
				inner = args[i+1:]
				break
			}
		}
	case "osascript":
		// Expects: -e ... -- <posixCmd>
		for i, a := range args {
			if a == "--" && i+1 < len(args) {
				parsed, err := parsePOSIXSingleQuoted(args[i+1])
				if err != nil {
					fmt.Fprintln(os.Stderr, err)
					os.Exit(2)
				}
				inner = parsed
				break
			}
		}
	case "wt":
		// Expects: -w new -- <escapedInner...>
		for i, a := range args {
			if a == "--" {
				for _, raw := range args[i+1:] {
					inner = append(inner, strings.ReplaceAll(raw, ` + "`\\;`" + `, ";"))
				}
				break
			}
		}
	case "conhost":
		inner = args
	default:
		fmt.Fprintf(os.Stderr, "unknown SHIM_MODE %q\n", mode)
		os.Exit(2)
	}

	rep := report{
		Mode:      mode,
		RawArgs:   args,
		InnerArgv: inner,
	}
	if len(inner) == 0 {
		rep.LaunchErr = "empty inner argv"
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, inner[0], inner[1:]...)
		var outBuf, errBuf bytes.Buffer
		cmd.Stdout = &outBuf
		cmd.Stderr = &errBuf
		// Keep child env clean of SSHC_CONFIG before running inner sshc so we prove
		// inner --config flag alone preserves config path across daemon boundaries.
		var childEnv []string
		for _, kv := range os.Environ() {
			if strings.HasPrefix(kv, "SSHC_CONFIG=") {
				continue
			}
			childEnv = append(childEnv, kv)
		}
		if os.Getenv("SHIM_ENABLE_ASKPASS_DRIVER") == "1" {
			childEnv = append(childEnv, "SSHC_TEST_ASKPASS_DRIVER=1")
		}
		cmd.Env = childEnv
		err := cmd.Run()
		rep.Stdout = outBuf.String()
		rep.Stderr = errBuf.String()
		if err != nil {
			if ee, ok := err.(*exec.ExitError); ok {
				rep.ExitCode = ee.ExitCode()
			} else {
				rep.ExitCode = -1
				rep.LaunchErr = err.Error()
			}
		}
	}
	b, _ := json.Marshal(rep)
	tmpFile := outFile + ".tmp"
	_ = os.WriteFile(tmpFile, b, 0o600)
	_ = os.Rename(tmpFile, outFile)
	if rep.LaunchErr != "" {
		os.Exit(1)
	}
}
`

// syntheticAskpassSSHShimSrc emulates OpenSSH 9.6+:
// - Responds to `-V` with "OpenSSH_9.6p1"
// - Invokes `sshc proxy <alias> 127.0.0.1 <gatePort>` to trigger real port knocking & read sshd banner
// - Invokes `$SSH_ASKPASS "<user>@127.0.0.1's password:"` twice in the same session to verify
//   single-answer password auto-fill via SSH_ASKPASS_REQUIRE=force and SSHC_ASKPASS_SESSION.
const syntheticAskpassSSHShimSrc = `package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

type sshReport struct {
	Args           []string ` + "`json:\"args\"`" + `
	SSHCConfig     string   ` + "`json:\"sshc_config\"`" + `
	AskpassBin     string   ` + "`json:\"askpass_bin\"`" + `
	AskpassRequire string   ` + "`json:\"askpass_require\"`" + `
	AskpassSession string   ` + "`json:\"askpass_session\"`" + `
	FirstPassword  string   ` + "`json:\"first_password\"`" + `
	SecondFailed   bool     ` + "`json:\"second_failed\"`" + `
	Banner         string   ` + "`json:\"banner\"`" + `
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "-V" {
		fmt.Fprintln(os.Stderr, "OpenSSH_9.6p1, OpenSSL 3.0.13")
		os.Exit(0)
	}
	rep := sshReport{
		Args:           os.Args[1:],
		SSHCConfig:     os.Getenv("SSHC_CONFIG"),
		AskpassBin:     os.Getenv("SSH_ASKPASS"),
		AskpassRequire: os.Getenv("SSH_ASKPASS_REQUIRE"),
		AskpassSession: os.Getenv("SSHC_ASKPASS_SESSION"),
	}

	// 1. Trigger real sshc proxy <alias> 127.0.0.1 <gatePort> if requested.
	if alias := os.Getenv("E2E_PROXY_ALIAS"); alias != "" {
		gatePort := os.Getenv("E2E_GATE_PORT")
		sshcBin := os.Getenv("E2E_SSHC_BIN")
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		proxyCmd := exec.CommandContext(ctx, sshcBin, "proxy", alias, "127.0.0.1", gatePort)
		proxyIn, err := proxyCmd.StdinPipe()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		proxyOut, err := proxyCmd.StdoutPipe()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		var proxyErr bytes.Buffer
		proxyCmd.Stderr = &proxyErr
		if err := proxyCmd.Start(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		line, _ := bufio.NewReader(proxyOut).ReadString('\n')
		rep.Banner = strings.TrimSpace(line)
		_ = proxyIn.Close()
		_ = proxyCmd.Process.Kill()
		_ = proxyCmd.Wait()
	}

	// 2. Invoke SSH_ASKPASS callback (emulating OpenSSH password prompt) twice to verify single-answer auto-fill.
	if rep.AskpassBin != "" {
		prompt := os.Getenv("E2E_ASKPASS_PROMPT")
		c1 := exec.Command(rep.AskpassBin, prompt)
		c1.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		var err1Buf bytes.Buffer
		c1.Stderr = &err1Buf
		out1, err1 := c1.Output()
		if err1 != nil {
			fmt.Fprintf(os.Stderr, "askpass call 1 failed: %v stderr=%q\n", err1, err1Buf.String())
			os.Exit(1)
		}
		rep.FirstPassword = strings.TrimRight(string(out1), "\r\n")

		c2 := exec.Command(rep.AskpassBin, prompt)
		c2.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		if _, err2 := c2.Output(); err2 != nil {
			rep.SecondFailed = true
		}
	}

	b, _ := json.Marshal(rep)
	fmt.Println(string(b))
}
`

// TestNewWindowThreePlatformDefaultTerminalsRealSSHDE2E verifies Acceptance 1:
// Running `sshc connect <alias> --new-window` across Linux, macOS, and Windows
// default terminal shims launches the inner `sshc connect <alias>` inside the
// new window, completes real port knocking (`ProxyCommand sshc proxy %n %h %p`),
// and connects cleanly to a real disposable loopback `sshd`.
func TestNewWindowThreePlatformDefaultTerminalsRealSSHDE2E(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("real OpenSSH sshd loopback test runs on Unix")
	}
	root := t.TempDir()
	sshd := startDisposableSSHD(t, root)
	gate := startKnockGatedForwarder(t, fmt.Sprintf("127.0.0.1:%d", sshd.Port))

	binDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	sshcBin := e2eBuildSSHC(t, binDir)
	shimBin := e2eBuildGoHelper(t, filepath.Join(binDir, "term-shim"), syntheticTerminalShimSrc)

	home := filepath.Join(root, "home")
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(root, "cfg with spaces", "ssh_config")
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0o700); err != nil {
		t.Fatal(err)
	}
	initialCfg := fmt.Sprintf(
		"Host knock-e2e\n  HostName 127.0.0.1\n  Port %d\n  User %s\n  IdentityFile %q\n  IdentitiesOnly yes\n  UserKnownHostsFile %q\n  StrictHostKeyChecking no\n  BatchMode yes\n",
		gate.gatePort, sshd.User, sshd.ClientKey, sshd.KnownHosts,
	)
	if err := os.WriteFile(cfgPath, []byte(initialCfg), 0o600); err != nil {
		t.Fatal(err)
	}

	// Configure knocking via the real compiled `sshc knock set`.
	setCmd := exec.Command(sshcBin, "--config", cfgPath, "knock", "set", "knock-e2e",
		fmt.Sprintf("tcp:%d", gate.knockPorts[0]),
		fmt.Sprintf("tcp:%d", gate.knockPorts[1]),
		"--delay", "80ms", "--no-verify",
	)
	setCmd.Env = append(os.Environ(),
		"HOME="+home,
		"PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"),
		"XDG_CONFIG_HOME="+filepath.Join(root, "xdg-cfg"),
		"XDG_STATE_HOME="+filepath.Join(root, "xdg-state"),
	)
	if out, err := setCmd.CombinedOutput(); err != nil {
		t.Fatalf("sshc knock set failed: %v\n%s", err, out)
	}

	// Put binDir first in PATH so inner `sshc connect` -> `ssh` -> `ProxyCommand sshc proxy` finds our freshly built sshc.
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(root, "xdg-cfg"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(root, "xdg-state"))
	t.Setenv("NO_COLOR", "1")

	platforms := []struct {
		name     string
		goos     string
		shimMode string
		lookKey  string
		statPath string
		detached bool
	}{
		{"linux_gnome_terminal", "linux", "gnome-terminal", "gnome-terminal", "", false},
		{"darwin_terminal_app", "darwin", "osascript", "osascript", "/System/Applications/Utilities/Terminal.app", false},
		{"windows11_wt", "windows", "wt", "wt.exe", "", false},
		{"windows10_conhost", "windows", "conhost", "conhost.exe", "", true},
	}

	for _, pf := range platforms {
		t.Run(pf.name, func(t *testing.T) {
			gate.Reset()
			reportFile := filepath.Join(t.TempDir(), "report.json")
			t.Setenv("SHIM_MODE", pf.shimMode)
			t.Setenv("SHIM_OUT", reportFile)

			rc := runConfig{
				streamOpts: ui.StreamOptions{GOOS: pf.goos},
				getenv:     os.Getenv,
				userHomeDir: func() (string, error) {
					return home, nil
				},
				lookPath: func(bin string) (string, error) {
					if bin == pf.lookKey {
						return shimBin, nil
					}
					return "", exec.ErrNotFound
				},
				terminalStat:      cliFakeStat(pf.statPath),
				askpassExecutable: func() (string, error) { return sshcBin, nil },
			}

			out, diag, code := runCLIWithRC(
				[]string{"--config", cfgPath, "connect", "knock-e2e", "--new-window", "--", "echo", "NEW_WINDOW_SSHD_OK"},
				rc,
			)
			if code != 0 || out != "" || diag != "" {
				t.Fatalf("connect --new-window (%s): code=%d out=%q diag=%q", pf.name, code, out, diag)
			}

			// Wait for detached shim (conhost) or read immediately for IPC shims.
			var repBytes []byte
			deadline := time.Now().Add(20 * time.Second)
			for time.Now().Before(deadline) {
				b, err := os.ReadFile(reportFile)
				if err == nil && len(b) > 0 {
					repBytes = b
					break
				}
				time.Sleep(40 * time.Millisecond)
			}
			if len(repBytes) == 0 {
				knocks, unlocked, forwarded := gate.Snapshot()
				t.Fatalf("terminal shim (%s) did not write report (knocks=%v unlocked=%v forwarded=%d openErr=%v)",
					pf.name, knocks, unlocked, forwarded, gate.OpenError())
			}

			var rep struct {
				Mode      string   `json:"mode"`
				InnerArgv []string `json:"inner_argv"`
				ExitCode  int      `json:"exit_code"`
				Stdout    string   `json:"stdout"`
				Stderr    string   `json:"stderr"`
				LaunchErr string   `json:"launch_err"`
			}
			if err := json.Unmarshal(repBytes, &rep); err != nil {
				t.Fatalf("unmarshal report: %v (%s)", err, repBytes)
			}
			if rep.ExitCode != 0 || rep.LaunchErr != "" || !strings.Contains(rep.Stdout, "NEW_WINDOW_SSHD_OK") {
				t.Fatalf("inner sshc connect (%s) failed: rep=%+v\nsshd stderr:\n%s", pf.name, rep, sshd.Stderr.String())
			}
			if slices.Contains(rep.InnerArgv, "--new-window") || slices.Contains(rep.InnerArgv, "--terminal") {
				t.Fatalf("inner argv must not contain window flags: %v", rep.InnerArgv)
			}
			knocks, unlocked, forwarded := gate.Snapshot()
			if !unlocked || forwarded == 0 || !slices.Equal(knocks, gate.knockPorts) {
				t.Fatalf("knock gate (%s): knocks=%v want=%v unlocked=%v forwarded=%d", pf.name, knocks, gate.knockPorts, unlocked, forwarded)
			}
		})
	}
}

// TestNewWindowKnockAndAskpassPasswordAutoFillE2E verifies Acceptance 1 for
// `# sshc: auth=password` + port knocking across Linux, macOS, and Windows
// default terminal shims: inner `sshc connect` injects SSH_ASKPASS,
// SSH_ASKPASS_REQUIRE=force, and SSHC_ASKPASS_SESSION, knocks the gate via
// `sshc proxy`, and auto-fills the synthetic password at most once per session.
func TestNewWindowKnockAndAskpassPasswordAutoFillE2E(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("pass backend test runs on Unix (Windows rejects pass store by design)")
	}
	root := t.TempDir()
	// Start a lightweight synthetic TCP banner server behind the real knock gate
	// so this test runs even on environments without sshd installed.
	bannerLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = bannerLn.Close() })
	go func() {
		for {
			c, err := bannerLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.WriteString(conn, "SSH-2.0-OpenSSH_Synthetic_E2E\r\n")
				_, _ = io.Copy(io.Discard, conn)
			}(c)
		}
	}()
	gate := startKnockGatedForwarder(t, bannerLn.Addr().String())

	binDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	sshcBin := e2eBuildSSHC(t, binDir)
	shimBin := e2eBuildGoHelper(t, filepath.Join(binDir, "term-shim"), syntheticTerminalShimSrc)
	_ = e2eBuildGoHelper(t, filepath.Join(binDir, "ssh"), syntheticAskpassSSHShimSrc)
	selfBin, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	home := filepath.Join(root, "home")
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	account := fmt.Sprintf("deploy@127.0.0.1:%d", gate.gatePort)
	const synthSecret = "synthetic-password-newwin-77"
	secretFile := filepath.Join(root, "synthetic_secrets.json")
	secretJSON, _ := json.Marshal(map[string]string{account: synthSecret})
	if err := os.WriteFile(secretFile, secretJSON, 0o600); err != nil {
		t.Fatal(err)
	}

	cfgPath := filepath.Join(root, "pw config")
	cfgBody := fmt.Sprintf(
		"# sshc: auth=password knock=tcp:%d,tcp:%d knock-delay=80ms\nHost pass-knock\n  HostName 127.0.0.1\n  Port %d\n  User deploy\n  ProxyCommand sshc proxy %%n %%h %%p\n",
		gate.knockPorts[0], gate.knockPorts[1], gate.gatePort,
	)
	if err := os.WriteFile(cfgPath, []byte(cfgBody), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(root, "xdg-cfg"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(root, "xdg-state"))
	t.Setenv("SSHC_TEST_SECRET_FILE", secretFile)
	t.Setenv("SHIM_ENABLE_ASKPASS_DRIVER", "1")
	t.Setenv("E2E_PROXY_ALIAS", "pass-knock")
	t.Setenv("E2E_GATE_PORT", fmt.Sprintf("%d", gate.gatePort))
	t.Setenv("E2E_SSHC_BIN", sshcBin)
	t.Setenv("E2E_ASKPASS_PROMPT", "deploy@127.0.0.1's password:")
	t.Setenv("NO_COLOR", "1")

	// Verify OpenSSH version helper parses our fake ssh as >= 8.4.
	if ver, ok := hosts.DetectLocalOpenSSHVersion(context.Background()); !ok || askpass.IsOpenSSHTooOld(ver) {
		t.Fatalf("expected synthetic ssh to report OpenSSH >= 8.4, got ver=%v ok=%v", ver, ok)
	}

	for _, pf := range []struct {
		name     string
		goos     string
		shimMode string
		lookKey  string
		statPath string
	}{
		{"linux", "linux", "gnome-terminal", "gnome-terminal", ""},
		{"darwin", "darwin", "osascript", "osascript", "/System/Applications/Utilities/Terminal.app"},
		{"windows_wt", "windows", "wt", "wt.exe", ""},
		{"windows_conhost", "windows", "conhost", "conhost.exe", ""},
	} {
		t.Run(pf.name, func(t *testing.T) {
			gate.Reset()
			reportFile := filepath.Join(t.TempDir(), "term.json")
			t.Setenv("SHIM_MODE", pf.shimMode)
			t.Setenv("SHIM_OUT", reportFile)

			rc := runConfig{
				streamOpts:  ui.StreamOptions{GOOS: pf.goos},
				getenv:      os.Getenv,
				userHomeDir: func() (string, error) { return home, nil },
				lookPath: func(bin string) (string, error) {
					if bin == pf.lookKey {
						return shimBin, nil
					}
					return "", exec.ErrNotFound
				},
				terminalStat:      cliFakeStat(pf.statPath),
				askpassExecutable: func() (string, error) { return selfBin, nil },
			}

			out, diag, code := runCLIWithRC([]string{"--config", cfgPath, "connect", "pass-knock", "--new-window"}, rc)
			if code != 0 || out != "" || diag != "" {
				t.Fatalf("connect --new-window (%s): code=%d out=%q diag=%q", pf.name, code, out, diag)
			}

			var repBytes []byte
			deadline := time.Now().Add(20 * time.Second)
			for time.Now().Before(deadline) {
				b, err := os.ReadFile(reportFile)
				if err == nil && len(b) > 0 {
					repBytes = b
					break
				}
				time.Sleep(40 * time.Millisecond)
			}
			if len(repBytes) == 0 {
				knocks, unlocked, forwarded := gate.Snapshot()
				t.Fatalf("shim (%s) did not write report (knocks=%v unlocked=%v forwarded=%d openErr=%v)",
					pf.name, knocks, unlocked, forwarded, gate.OpenError())
			}

			var termRep struct {
				ExitCode int    `json:"exit_code"`
				Stdout   string `json:"stdout"`
				Stderr   string `json:"stderr"`
			}
			if err := json.Unmarshal(repBytes, &termRep); err != nil {
				t.Fatalf("unmarshal term report: %v (%s)", err, repBytes)
			}
			if termRep.ExitCode != 0 {
				t.Fatalf("inner sshc connect (%s) failed: exit=%d stdout=%q stderr=%q", pf.name, termRep.ExitCode, termRep.Stdout, termRep.Stderr)
			}

			var sshRep struct {
				AskpassBin     string `json:"askpass_bin"`
				AskpassRequire string `json:"askpass_require"`
				AskpassSession string `json:"askpass_session"`
				FirstPassword  string `json:"first_password"`
				SecondFailed   bool   `json:"second_failed"`
				Banner         string `json:"banner"`
			}
			if err := json.Unmarshal([]byte(strings.TrimSpace(termRep.Stdout)), &sshRep); err != nil {
				t.Fatalf("unmarshal ssh report: %v (%q)", err, termRep.Stdout)
			}
			sameExecutable := func(a, b string) bool {
				if a == b {
					return true
				}
				ra, errA := filepath.EvalSymlinks(a)
				rb, errB := filepath.EvalSymlinks(b)
				return errA == nil && errB == nil && ra == rb
			}
			if !sameExecutable(sshRep.AskpassBin, selfBin) || sshRep.AskpassRequire != "force" || sshRep.AskpassSession == "" {
				t.Fatalf("missing askpass env (%s): got=%+v wantBin=%q", pf.name, sshRep, selfBin)
			}
			if sshRep.FirstPassword != synthSecret {
				t.Fatalf("askpass password (%s) = %q, want %q", pf.name, sshRep.FirstPassword, synthSecret)
			}
			if !sshRep.SecondFailed {
				t.Fatalf("askpass allowed answering twice in same session (%s)", pf.name)
			}
			if !strings.HasPrefix(sshRep.Banner, "SSH-2.0-OpenSSH_Synthetic_E2E") {
				t.Fatalf("unexpected banner after knock (%s): %q", pf.name, sshRep.Banner)
			}
			knocks, unlocked, forwarded := gate.Snapshot()
			if !unlocked || forwarded == 0 || !slices.Equal(knocks, gate.knockPorts) {
				t.Fatalf("knock gate (%s): knocks=%v want=%v unlocked=%v forwarded=%d", pf.name, knocks, gate.knockPorts, unlocked, forwarded)
			}
		})
	}
}

// Keep unused import check satisfied on all build tags.
var _ = connect.QuotePOSIXSingle
