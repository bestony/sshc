package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bestony/sshc/internal/hosts"
	"github.com/bestony/sshc/internal/knock"
	"github.com/bestony/sshc/internal/schema"
	sc "github.com/bestony/sshc/internal/sshconfig"
	"github.com/bestony/sshc/internal/ui"
	"github.com/rogpeppe/go-internal/testscript"
)

func runKnockCLI(rc runConfig, args ...string) (string, string, int) {
	var out, diag bytes.Buffer
	code := runWithConfig(args, &out, &diag, rc)
	return out.String(), diag.String(), code
}

func isPathUnderDir(path, dir string) bool {
	if path == "" {
		return false
	}
	gotInfo, err := os.Stat(filepath.Dir(path))
	if err != nil {
		return false
	}
	wantInfo, err := os.Stat(dir)
	if err != nil {
		return false
	}
	return os.SameFile(gotInfo, wantInfo)
}

type knockTestEnvelope struct {
	Schema   string              `json:"schema"`
	Command  string              `json:"command"`
	OK       bool                `json:"ok"`
	Data     any                 `json:"data"`
	Error    *schema.ErrorDetail `json:"error"`
	Warnings []WarningItem       `json:"warnings"`
}

func decodeEnvelope(t *testing.T, raw string) knockTestEnvelope {
	t.Helper()
	if strings.Contains(raw, "\x1b") {
		t.Fatalf("JSON output contains ANSI escapes: %q", raw)
	}
	var env knockTestEnvelope
	if err := json.Unmarshal([]byte(raw), &env); err != nil {
		t.Fatalf("invalid JSON %q: %v", raw, err)
	}
	if env.Schema != "sshc/v1" {
		t.Fatalf("unexpected schema: %q", env.Schema)
	}
	return env
}

// fakeKnockServer records TCP/UDP knock order + timestamps and only opens targetPort
// after receiving the exact expected [tcp1, udp2, tcp3] sequence.
type fakeKnockServer struct {
	tcp1Port   int
	udp2Port   int
	tcp3Port   int
	targetPort int

	mu       sync.Mutex
	events   []knockEvent
	unlocked bool
	targetLn net.Listener

	stopOnce sync.Once
	stopCh   chan struct{}
	wg       sync.WaitGroup

	tcp1Ln   net.Listener
	udp2Conn net.PacketConn
	tcp3Ln   net.Listener
}

type knockEvent struct {
	proto string
	port  int
	at    time.Time
}

func startFakeKnockServer(t *testing.T, echoHandler func(net.Conn)) *fakeKnockServer {
	t.Helper()

	tcp1Ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	udp2Conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		tcp1Ln.Close()
		t.Fatal(err)
	}
	tcp3Ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		tcp1Ln.Close()
		udp2Conn.Close()
		t.Fatal(err)
	}
	// Reserve an ephemeral port for the locked target, then close it until unlocked.
	probeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		tcp1Ln.Close()
		udp2Conn.Close()
		tcp3Ln.Close()
		t.Fatal(err)
	}
	targetPort := probeLn.Addr().(*net.TCPAddr).Port
	probeLn.Close()

	srv := &fakeKnockServer{
		tcp1Port:   tcp1Ln.Addr().(*net.TCPAddr).Port,
		udp2Port:   udp2Conn.LocalAddr().(*net.UDPAddr).Port,
		tcp3Port:   tcp3Ln.Addr().(*net.TCPAddr).Port,
		targetPort: targetPort,
		stopCh:     make(chan struct{}),
		tcp1Ln:     tcp1Ln,
		udp2Conn:   udp2Conn,
		tcp3Ln:     tcp3Ln,
	}

	record := func(proto string, port int) {
		srv.mu.Lock()
		defer srv.mu.Unlock()
		srv.events = append(srv.events, knockEvent{proto: proto, port: port, at: time.Now()})
		if srv.unlocked || len(srv.events) < 3 {
			return
		}
		last := srv.events[len(srv.events)-3:]
		if last[0].proto == "tcp" && last[0].port == srv.tcp1Port &&
			last[1].proto == "udp" && last[1].port == srv.udp2Port &&
			last[2].proto == "tcp" && last[2].port == srv.tcp3Port {
			ln, lErr := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", srv.targetPort))
			if lErr != nil {
				return
			}
			srv.unlocked = true
			srv.targetLn = ln
			srv.wg.Add(1)
			go func() {
				defer srv.wg.Done()
				for {
					c, aErr := ln.Accept()
					if aErr != nil {
						return
					}
					if echoHandler != nil {
						go echoHandler(c)
					} else {
						_ = c.Close()
					}
				}
			}()
		}
	}

	srv.wg.Add(3)
	go func() {
		defer srv.wg.Done()
		for {
			c, aErr := tcp1Ln.Accept()
			if aErr != nil {
				return
			}
			_ = c.Close()
			record("tcp", srv.tcp1Port)
		}
	}()
	go func() {
		defer srv.wg.Done()
		buf := make([]byte, 64)
		for {
			_, _, rErr := udp2Conn.ReadFrom(buf)
			if rErr != nil {
				return
			}
			record("udp", srv.udp2Port)
		}
	}()
	go func() {
		defer srv.wg.Done()
		for {
			c, aErr := tcp3Ln.Accept()
			if aErr != nil {
				return
			}
			_ = c.Close()
			record("tcp", srv.tcp3Port)
		}
	}()

	t.Cleanup(func() { srv.Close() })
	return srv
}

func (s *fakeKnockServer) Close() {
	s.stopOnce.Do(func() {
		close(s.stopCh)
		_ = s.tcp1Ln.Close()
		_ = s.udp2Conn.Close()
		_ = s.tcp3Ln.Close()
		s.mu.Lock()
		if s.targetLn != nil {
			_ = s.targetLn.Close()
		}
		s.mu.Unlock()
		s.wg.Wait()
	})
}

func (s *fakeKnockServer) Events() []knockEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]knockEvent(nil), s.events...)
}

func (s *fakeKnockServer) Steps() []string {
	return []string{
		fmt.Sprintf("tcp:%d", s.tcp1Port),
		fmt.Sprintf("udp:%d", s.udp2Port),
		fmt.Sprintf("tcp:%d", s.tcp3Port),
	}
}

func TestKnockSetByteExactAndPathWarning(t *testing.T) {
	home := isolateCleanEnv(t)
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(sshDir, "config")
	orig := "\xef\xbb\xbf# top comment\r\n# sshc: tags=prod\r\nHost web-1\r\n    HostName 10.0.1.11\r\n    User deploy # keep\r\n\r\nHost other\n    HostName 10.0.1.12\n"
	if err := os.WriteFile(cfgPath, []byte(orig), 0600); err != nil {
		t.Fatal(err)
	}

	// Verify knock set --help and knock --help include security disclaimer and ssh -F limitation in EN and ZH.
	for _, tc := range []struct {
		lang string
		args []string
		want []string
	}{
		{"en", []string{"knock", "set", "--help"}, []string{"hides ports", "not authentication", "--delay", "--store"}},
		{"zh-CN", []string{"knock", "set", "--help"}, []string{"隐藏端口", "不是身份认证", "--delay", "--store"}},
		{"en", []string{"knock", "--help"}, []string{"ssh -F", "SSHC_CONFIG", "set", "unset"}},
		{"zh-CN", []string{"knock", "--help"}, []string{"ssh -F", "SSHC_CONFIG", "set", "unset"}},
	} {
		t.Setenv("SSHC_LANG", tc.lang)
		out, diag, code := invoke(tc.args...)
		if code != 0 || diag != "" {
			t.Fatalf("%v (%s): code=%d diag=%q out=%q", tc.args, tc.lang, code, diag, out)
		}
		for _, w := range tc.want {
			if !strings.Contains(out, w) {
				t.Fatalf("%v (%s) missing %q:\n%s", tc.args, tc.lang, w, out)
			}
		}
	}

	// 1. knock set WITHOUT --delay and WITH sshc present in PATH (EN text).
	// Fixture has a UTF-8 BOM, so pass --no-verify to test lossless BOM preservation.
	t.Setenv("SSHC_LANG", "en")
	foundLookPath := func(string) (string, error) { return "/usr/local/bin/sshc", nil }
	out, diag, code := runKnockCLI(runConfig{lookPath: foundLookPath}, "knock", "set", "web-1", "tcp:7000", "udp:8000", "tcp:9000", "--no-verify")
	if code != 0 || diag != "" {
		t.Fatalf("knock set default delay: code=%d out=%q diag=%q", code, out, diag)
	}
	if !strings.Contains(out, "web-1 knock: tcp:7000, udp:8000, tcp:9000 (200ms apart)") || !strings.Contains(out, "ProxyCommand") {
		t.Fatalf("unexpected EN text output: %q", out)
	}
	gotBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	wantNoDelay := "\xef\xbb\xbf# top comment\r\n# sshc: tags=prod knock=tcp:7000,udp:8000,tcp:9000\r\nHost web-1\r\n    HostName 10.0.1.11\r\n    User deploy # keep\r\n    ProxyCommand sshc proxy %n %h %p\r\n\r\nHost other\n    HostName 10.0.1.12\n"
	if string(gotBytes) != wantNoDelay {
		t.Fatalf("byte mismatch without --delay:\ngot:  %q\nwant: %q", string(gotBytes), wantNoDelay)
	}

	// 2. knock set WITH explicit --delay 200ms and MISSING sshc in PATH (JSON + ZH text).
	missingLookPath := func(string) (string, error) { return "", exec.ErrNotFound }
	t.Setenv("SSHC_LANG", "zh-CN")
	t.Setenv("CLICOLOR_FORCE", "1")
	out, diag, code = runKnockCLI(runConfig{lookPath: missingLookPath}, "knock", "set", "web-1", "TCP:7000", "UDP:8000", "TCP:9000", "--delay", "200ms", "--no-verify", "--output", "json")
	if code != 0 || diag != "" {
		t.Fatalf("knock set --delay JSON: code=%d out=%q diag=%q", code, out, diag)
	}
	env := decodeEnvelope(t, out)
	if env.Command != "knock set" || !env.OK {
		t.Fatalf("unexpected envelope: %+v", env)
	}
	if len(env.Warnings) == 0 || env.Warnings[0].Code != "sshc_not_in_path" || !strings.Contains(env.Warnings[0].Message, "PATH") {
		t.Fatalf("expected PATH warning in JSON warnings, got %v", env.Warnings)
	}
	dataMap := env.Data.(map[string]any)
	if dataMap["knock_delay"] != "200ms" || dataMap["changed"] != true {
		t.Fatalf("unexpected data: %+v", dataMap)
	}
	gotBytes, _ = os.ReadFile(cfgPath)
	wantWithDelay := "\xef\xbb\xbf# top comment\r\n# sshc: tags=prod knock=tcp:7000,udp:8000,tcp:9000 knock-delay=200ms\r\nHost web-1\r\n    HostName 10.0.1.11\r\n    User deploy # keep\r\n    ProxyCommand sshc proxy %n %h %p\r\n\r\nHost other\n    HostName 10.0.1.12\n"
	if string(gotBytes) != wantWithDelay {
		t.Fatalf("byte mismatch with --delay 200ms:\ngot:  %q\nwant: %q", string(gotBytes), wantWithDelay)
	}

	// Also verify text-mode PATH warning goes to stderr in ZH.
	out, diag, code = runKnockCLI(runConfig{lookPath: missingLookPath}, "knock", "set", "web-1", "tcp:7000", "udp:8000", "tcp:9000", "--delay", "250ms", "--no-verify")
	if code != 0 || !strings.Contains(ui.StripANSI(diag), "PATH") || !strings.Contains(ui.StripANSI(out), "敲门序列") {
		t.Fatalf("ZH text with PATH warning: code=%d out=%q diag=%q", code, out, diag)
	}
}

func TestKnockSetProxyConflicts(t *testing.T) {
	home := isolateCleanEnv(t)
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(sshDir, "config")
	initial := "Host pc-host\n    HostName 10.0.0.1\n    ProxyCommand ssh -W %h:%p jump\n\nHost pj-host\n    HostName 10.0.0.2\n    ProxyJump bastion\n\nHost pj-inherited\n    HostName 10.0.0.3\n\nHost pj-*\n    ProxyJump bastion2\n"
	if err := os.WriteFile(cfgPath, []byte(initial), 0600); err != nil {
		t.Fatal(err)
	}
	before := homeFiles(t, home)
	lookPath := func(string) (string, error) { return "/usr/bin/sshc", nil }

	// 1. Existing ProxyCommand without --force -> proxy_conflict (1), untouched.
	for _, lang := range []string{"en", "zh-CN"} {
		t.Setenv("SSHC_LANG", lang)
		out, diag, code := runKnockCLI(runConfig{lookPath: lookPath}, "knock", "set", "pc-host", "tcp:7000", "--json")
		if code != 1 || diag != "" {
			t.Fatalf("pc-host no force (%s): code=%d out=%q diag=%q", lang, code, out, diag)
		}
		env := decodeEnvelope(t, out)
		if env.OK || env.Error == nil || env.Error.Code != "proxy_conflict" {
			t.Fatalf("expected proxy_conflict, got %+v", env)
		}
	}

	// 2. ProxyJump (local & inherited) rejected BOTH without --force AND with --force!
	for _, alias := range []string{"pj-host", "pj-inherited"} {
		for _, extra := range [][]string{nil, {"--force"}} {
			for _, tc := range []struct {
				lang string
				hint string
			}{
				{"en", "jump host"},
				{"zh-CN", "跳板机"},
			} {
				t.Setenv("SSHC_LANG", tc.lang)
				args := append([]string{"knock", "set", alias, "tcp:7000"}, extra...)
				out, diag, code := runKnockCLI(runConfig{lookPath: lookPath}, append(args, "--json")...)
				if code != 1 || diag != "" {
					t.Fatalf("%v (%s): code=%d out=%q diag=%q", args, tc.lang, code, out, diag)
				}
				env := decodeEnvelope(t, out)
				if env.OK || env.Error == nil || env.Error.Code != "proxy_conflict" || !strings.Contains(env.Error.Message, tc.hint) {
					t.Fatalf("%v (%s): unexpected error %+v", args, tc.lang, env)
				}
			}
		}
	}
	if !reflect.DeepEqual(before, homeFiles(t, home)) {
		t.Fatal("rejected proxy conflicts modified files or created backups")
	}

	// 3. Existing ProxyCommand WITH --force overwrites ProxyCommand cleanly.
	t.Setenv("SSHC_LANG", "en")
	out, diag, code := runKnockCLI(runConfig{lookPath: lookPath}, "knock", "set", "pc-host", "tcp:7000", "--force", "--json")
	if code != 0 || diag != "" {
		t.Fatalf("pc-host --force: code=%d out=%q diag=%q", code, out, diag)
	}
	got, _ := os.ReadFile(cfgPath)
	if !strings.Contains(string(got), "    ProxyCommand sshc proxy %n %h %p\n") || strings.Contains(string(got), "ssh -W %h:%p jump") {
		t.Fatalf("expected ProxyCommand overwrite, got:\n%s", string(got))
	}
}

func TestKnockSetInvalidArgsAndKeyring(t *testing.T) {
	home := isolateCleanEnv(t)
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(sshDir, "config")
	incPath := filepath.Join(sshDir, "extra")
	if err := os.WriteFile(cfgPath, []byte("Include extra\nHost web-1\n    HostName 10.0.1.11\nHost dup\n    HostName 10.0.1.12\nHost web-*\n    User wildcard\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(incPath, []byte("Host dup\n    HostName 10.0.1.13\n"), 0600); err != nil {
		t.Fatal(err)
	}
	before := homeFiles(t, home)
	lookPath := func(string) (string, error) { return "/usr/bin/sshc", nil }

	tooMany := []string{"knock", "set", "web-1"}
	for i := range 17 {
		tooMany = append(tooMany, fmt.Sprintf("tcp:%d", 7000+i))
	}

	cases := []struct {
		name     string
		args     []string
		wantExit int
		wantCode string
		wantSub  string
	}{
		{"missing_alias", []string{"knock", "set"}, 2, "invalid_usage", ""},
		{"empty_sequence", []string{"knock", "set", "web-1"}, 2, "invalid_value", ""},
		{"too_many_steps", tooMany, 2, "invalid_value", ""},
		{"bad_proto", []string{"knock", "set", "web-1", "icmp:7000"}, 2, "invalid_value", ""},
		{"port_zero", []string{"knock", "set", "web-1", "tcp:0"}, 2, "invalid_value", ""},
		{"port_overflow", []string{"knock", "set", "web-1", "udp:65536"}, 2, "invalid_value", ""},
		{"bad_delay_zero", []string{"knock", "set", "web-1", "tcp:7000", "--delay", "0s"}, 2, "invalid_value", ""},
		{"bad_delay_neg", []string{"knock", "set", "web-1", "tcp:7000", "--delay", "-10ms"}, 2, "invalid_value", ""},
		{"bad_delay_str", []string{"knock", "set", "web-1", "tcp:7000", "--delay", "soon"}, 2, "invalid_value", ""},
		{"store_keyring", []string{"knock", "set", "web-1", "tcp:7000", "--store", "keyring"}, 2, "invalid_value", "pass"},
		{"store_unknown", []string{"knock", "set", "web-1", "tcp:7000", "--store", "file"}, 2, "invalid_value", ""},
		{"host_missing", []string{"knock", "set", "nope", "tcp:7000"}, 1, "host_not_found", ""},
		{"pattern_only_match", []string{"knock", "set", "web-2", "tcp:7000"}, 1, "host_not_found", ""},
		{"pattern_literal", []string{"knock", "set", "web-*", "tcp:7000"}, 1, "host_not_found", ""},
		{"ambiguous_host", []string{"knock", "set", "dup", "tcp:7000"}, 1, "ambiguous_host", "extra:1"},
		{"unknown_flag", []string{"knock", "set", "web-1", "tcp:7000", "--unknown"}, 2, "invalid_usage", ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SSHC_LANG", "en")
			out, diag, code := runKnockCLI(runConfig{lookPath: lookPath}, append(append([]string{}, tc.args...), "--json")...)
			if code != tc.wantExit || diag != "" {
				t.Fatalf("code=%d (want %d) out=%q diag=%q", code, tc.wantExit, out, diag)
			}
			env := decodeEnvelope(t, out)
			if env.OK || env.Error == nil || env.Error.Code != tc.wantCode {
				t.Fatalf("error=%+v want code=%s", env.Error, tc.wantCode)
			}
			if tc.wantSub != "" && !strings.Contains(env.Error.Message, tc.wantSub) {
				t.Fatalf("error message %q missing %q", env.Error.Message, tc.wantSub)
			}
		})
	}
	if !reflect.DeepEqual(before, homeFiles(t, home)) {
		t.Fatal("invalid knock set invocations modified files or created backups")
	}
}

func TestKnockSetMultiAliasDryRunBackupAndConcurrency(t *testing.T) {
	home := isolateCleanEnv(t)
	stateDir := filepath.Join(home, "custom-state")
	t.Setenv("XDG_STATE_HOME", stateDir)
	t.Setenv("SSHC_LANG", "en")
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(home, "real-ssh-config")
	cfgPath := filepath.Join(sshDir, "config")
	orig := "\xef\xbb\xbfHost a b\r\n    HostName 10.0.0.1\r\n\r\nHost c *.corp !d\n    HostName 10.0.0.2\n"
	if err := os.WriteFile(target, []byte(orig), 0640); err != nil {
		t.Fatal(err)
	}
	hasSymlink := false
	if err := os.Symlink(target, cfgPath); err == nil {
		hasSymlink = true
	} else {
		if err := os.WriteFile(cfgPath, []byte(orig), 0640); err != nil {
			t.Fatal(err)
		}
	}
	lookPath := func(string) (string, error) { return "/usr/bin/sshc", nil }

	// 1. Multi-alias without flag -> multi_alias_block (1).
	before := homeFiles(t, home)
	out, diag, code := runKnockCLI(runConfig{lookPath: lookPath}, "knock", "set", "a", "tcp:7000", "--json")
	if code != 1 || diag != "" || decodeEnvelope(t, out).Error.Code != "multi_alias_block" {
		t.Fatalf("multi_alias_block: code=%d out=%q diag=%q", code, out, diag)
	}
	// 2. Wildcard/negated multi-alias with --split -> invalid_usage (2).
	out, diag, code = runKnockCLI(runConfig{lookPath: lookPath}, "knock", "set", "c", "tcp:7000", "--split", "--json")
	if code != 2 || diag != "" || decodeEnvelope(t, out).Error.Code != "invalid_usage" {
		t.Fatalf("wildcard --split: code=%d out=%q diag=%q", code, out, diag)
	}
	// 3. --dry-run produces unified diff with ZERO file/backup side effects.
	out, diag, code = runKnockCLI(runConfig{lookPath: lookPath}, "knock", "set", "a", "tcp:7000", "--split", "--dry-run", "--json")
	if code != 0 || diag != "" {
		t.Fatalf("dry-run JSON: code=%d out=%q diag=%q", code, out, diag)
	}
	env := decodeEnvelope(t, out)
	dm := env.Data.(map[string]any)
	if dm["changed"] != false || dm["dry_run"] != true || dm["backup"] != nil || !strings.Contains(dm["diff"].(string), "@@") {
		t.Fatalf("unexpected dry-run data: %+v", dm)
	}
	// Also test dry-run text output.
	out, diag, code = runKnockCLI(runConfig{lookPath: lookPath}, "knock", "set", "a", "tcp:7000", "--split", "--dry-run")
	if code != 0 || diag != "" || !strings.Contains(out, "Dry run, nothing written") || !strings.Contains(out, "+# sshc: knock=tcp:7000") {
		t.Fatalf("dry-run text: code=%d out=%q diag=%q", code, out, diag)
	}
	if !reflect.DeepEqual(before, homeFiles(t, home)) {
		t.Fatal("dry-run or rejected edits modified files")
	}

	// 4. Commit --split writes backup strictly under XDG_STATE_HOME/sshc/backups (never in .ssh), preserves symlink + mode.
	// Fixture has UTF-8 BOM, so pass --no-verify to test lossless BOM/symlink preservation.
	out, diag, code = runKnockCLI(runConfig{lookPath: lookPath}, "knock", "set", "a", "tcp:7000", "--split", "--no-verify", "--json")
	if code != 0 || diag != "" {
		t.Fatalf("commit --split: code=%d out=%q diag=%q", code, out, diag)
	}
	env = decodeEnvelope(t, out)
	backupPath, _ := env.Data.(map[string]any)["backup"].(string)
	wantBackupDir := filepath.Join(stateDir, "sshc", "backups")
	if !isPathUnderDir(backupPath, wantBackupDir) {
		t.Fatalf("backup %q not under %q", backupPath, wantBackupDir)
	}
	sshEntries, err := os.ReadDir(sshDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(sshEntries) != 1 || sshEntries[0].Name() != "config" {
		t.Fatalf("unexpected extra entries in ~/.ssh: %v", sshEntries)
	}
	if hasSymlink {
		linkTarget, err := os.Readlink(cfgPath)
		if err != nil || linkTarget != target {
			t.Fatalf("symlink broken: target=%q err=%v", linkTarget, err)
		}
		if runtime.GOOS != "windows" {
			st, err := os.Stat(target)
			if err != nil || st.Mode().Perm() != 0640 {
				t.Fatalf("permissions not preserved: mode=%o err=%v", st.Mode().Perm(), err)
			}
		}
	}

	// 5. Concurrent modification -> file_changed (5) preserving external changes.
	tree, err := sc.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	res, err := hosts.Index(tree).PlanKnock(hosts.KnockRequest{
		Command:  "knock-set",
		Alias:    "b",
		Sequence: []string{"udp:8000"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := res.Plan.Capture(); err != nil {
		t.Fatal(err)
	}
	// Simulate concurrent external edit.
	external := string(res.Plan.Before) + "\n# external change\n"
	writeDest := cfgPath
	if hasSymlink {
		writeDest = target
	}
	if err := os.WriteFile(writeDest, []byte(external), 0640); err != nil {
		t.Fatal(err)
	}
	_, commitErr := res.Plan.Commit()
	mapped := mapKnockCommitError("knock set", &options{lang: "en"}, commitErr)
	var ce *cmdError
	if !errors.As(mapped, &ce) || ce.code != "concurrent_modification" || ce.exitCode != 1 {
		t.Fatalf("expected concurrent_modification (1), got %v", mapped)
	}
	afterExternal, _ := os.ReadFile(writeDest)
	if string(afterExternal) != external {
		t.Fatalf("external edit was overwritten:\n%s", string(afterExternal))
	}
}

func TestKnockUnsetRoundTripAndCustomProxy(t *testing.T) {
	home := isolateCleanEnv(t)
	stateDir := filepath.Join(home, "state")
	t.Setenv("XDG_STATE_HOME", stateDir)
	t.Setenv("SSHC_LANG", "en")
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(sshDir, "config")
	orig := "\xef\xbb\xbf# header\r\nHost bare\r\n    HostName 10.0.1.10\r\n\r\n# sshc: tags=prod\r\nHost web-1\r\n    HostName 10.0.1.11\r\n\r\nHost m1 m2\n    HostName 10.0.1.12\n\nHost dup\n    HostName 10.0.1.13\nHost dup\n    HostName 10.0.1.14\n"
	if err := os.WriteFile(cfgPath, []byte(orig), 0600); err != nil {
		t.Fatal(err)
	}
	lookPath := func(string) (string, error) { return "/usr/bin/sshc", nil }

	// 1. Round-trip bare host and tagged host: knock set -> knock unset restores exact original bytes!
	// Fixture has UTF-8 BOM, so pass --no-verify to test lossless BOM round-trip.
	if _, diag, code := runKnockCLI(runConfig{lookPath: lookPath}, "knock", "set", "bare", "tcp:7000", "udp:8000", "--delay", "200ms", "--no-verify"); code != 0 || diag != "" {
		t.Fatalf("knock set bare failed: %d %q", code, diag)
	}
	if _, diag, code := runKnockCLI(runConfig{lookPath: lookPath}, "knock", "set", "web-1", "tcp:7000", "udp:8000", "tcp:9000", "--delay", "200ms", "--no-verify"); code != 0 || diag != "" {
		t.Fatalf("knock set web-1 failed: %d %q", code, diag)
	}

	// Dry-run unset does not change file.
	midBytes, _ := os.ReadFile(cfgPath)
	out, diag, code := runKnockCLI(runConfig{lookPath: lookPath}, "knock", "unset", "web-1", "--dry-run", "--json")
	if code != 0 || diag != "" || decodeEnvelope(t, out).Data.(map[string]any)["changed"] != false {
		t.Fatalf("knock unset dry-run: %d %q %q", code, out, diag)
	}
	if got, _ := os.ReadFile(cfgPath); !bytes.Equal(got, midBytes) {
		t.Fatal("knock unset --dry-run modified file")
	}

	// Commit unset on both hosts -> exact byte-for-byte restoration.
	out, diag, code = runKnockCLI(runConfig{lookPath: lookPath}, "knock", "unset", "web-1", "--no-verify", "--json")
	if code != 0 || diag != "" {
		t.Fatalf("knock unset web-1: %d %q %q", code, out, diag)
	}
	env := decodeEnvelope(t, out)
	backupStr, _ := env.Data.(map[string]any)["backup"].(string)
	if env.Command != "knock unset" || !env.OK || !isPathUnderDir(backupStr, filepath.Join(stateDir, "sshc", "backups")) {
		t.Fatalf("unexpected unset envelope: %+v", env)
	}
	if _, diag, code := runKnockCLI(runConfig{lookPath: lookPath}, "knock", "unset", "bare", "--no-verify"); code != 0 || diag != "" {
		t.Fatalf("knock unset bare: %d %q", code, diag)
	}
	restored, _ := os.ReadFile(cfgPath)
	if string(restored) != orig {
		t.Fatalf("round-trip mismatch:\ngot:  %q\nwant: %q", string(restored), orig)
	}

	// 2. Unset when not set -> knock_not_set (1); dup -> ambiguous_host (1); multi-alias -> multi_alias_block (1).
	out, diag, code = runKnockCLI(runConfig{lookPath: lookPath}, "knock", "unset", "bare", "--json")
	if code != 1 || diag != "" || decodeEnvelope(t, out).Error.Code != "knock_not_set" {
		t.Fatalf("knock_not_set: %d %q %q", code, out, diag)
	}
	out, diag, code = runKnockCLI(runConfig{lookPath: lookPath}, "knock", "unset", "dup", "--json")
	if code != 1 || diag != "" || decodeEnvelope(t, out).Error.Code != "ambiguous_host" {
		t.Fatalf("ambiguous_host: %d %q %q", code, out, diag)
	}
	// Configure m1 m2 with --all-aliases, then unset without flag -> multi_alias_block (1).
	if _, diag, code := runKnockCLI(runConfig{lookPath: lookPath}, "knock", "set", "m1", "tcp:7000", "--all-aliases", "--no-verify"); code != 0 || diag != "" {
		t.Fatalf("knock set m1 --all-aliases: %d %q", code, diag)
	}
	out, diag, code = runKnockCLI(runConfig{lookPath: lookPath}, "knock", "unset", "m1", "--json")
	if code != 1 || diag != "" || decodeEnvelope(t, out).Error.Code != "multi_alias_block" {
		t.Fatalf("unset multi_alias_block: %d %q %q", code, out, diag)
	}
	if _, diag, code := runKnockCLI(runConfig{lookPath: lookPath}, "knock", "unset", "m1", "--all-aliases", "--no-verify"); code != 0 || diag != "" {
		t.Fatalf("unset m1 --all-aliases: %d %q", code, diag)
	}

	// 3. User-customized ProxyCommand is preserved byte-for-byte with bilingual warning.
	customCfg := "# sshc: tags=prod knock=tcp:7000,udp:8000 knock-delay=200ms\nHost custom\n    HostName 10.0.1.99\n    ProxyCommand nc -X 5 -x proxy:1080 %h %p\n"
	if err := os.WriteFile(cfgPath, []byte(customCfg), 0600); err != nil {
		t.Fatal(err)
	}
	// JSON mode warning (EN)
	t.Setenv("SSHC_LANG", "en")
	out, diag, code = runKnockCLI(runConfig{lookPath: lookPath}, "knock", "unset", "custom", "--dry-run", "--json")
	if code != 0 || diag != "" {
		t.Fatalf("custom dry-run JSON: %d %q %q", code, out, diag)
	}
	env = decodeEnvelope(t, out)
	if len(env.Warnings) == 0 || env.Warnings[0].Code != "custom_proxy_command_preserved" || !strings.Contains(env.Warnings[0].Message, "custom ProxyCommand") {
		t.Fatalf("expected custom ProxyCommand warning in JSON, got %v", env.Warnings)
	}
	// Text mode commit (ZH)
	t.Setenv("SSHC_LANG", "zh-CN")
	out, diag, code = runKnockCLI(runConfig{lookPath: lookPath}, "knock", "unset", "custom")
	if code != 0 || !strings.Contains(ui.StripANSI(diag), "自定义的 ProxyCommand") || !strings.Contains(ui.StripANSI(out), "已保留自定义 ProxyCommand") {
		t.Fatalf("custom unset ZH: code=%d out=%q diag=%q", code, out, diag)
	}
	afterCustom, _ := os.ReadFile(cfgPath)
	wantCustom := "# sshc: tags=prod\nHost custom\n    HostName 10.0.1.99\n    ProxyCommand nc -X 5 -x proxy:1080 %h %p\n"
	if string(afterCustom) != wantCustom {
		t.Fatalf("custom ProxyCommand not preserved:\ngot:  %q\nwant: %q", string(afterCustom), wantCustom)
	}
}

func TestKnockExecuteSuccessAndErrors(t *testing.T) {
	home := isolateCleanEnv(t)
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatal(err)
	}

	srv := startFakeKnockServer(t, nil)
	seq := strings.Join(srv.Steps(), ",")
	// Wrong order sequence that will never unlock targetPort.
	wrongSeq := fmt.Sprintf("tcp:%d,tcp:%d,udp:%d", srv.tcp3Port, srv.tcp1Port, srv.udp2Port)

	cfg := fmt.Sprintf(
		"# sshc: knock=%s knock-delay=40ms\nHost web-1\n    HostName web1.example.test\n    Port %d\n\n"+
			"# sshc: knock=%s knock-delay=10ms\nHost bad-seq\n    HostName 127.0.0.1\n    Port %d\n\n"+
			"Host plain\n    HostName 127.0.0.1\n    Port %d\n\n"+
			"# sshc: knock=keyring\nHost secret\n    HostName 127.0.0.1\n    Port %d\n\n"+
			"Host dup\n    HostName 127.0.0.1\nHost dup\n    HostName 127.0.0.2\n",
		seq, srv.targetPort, wrongSeq, srv.targetPort, srv.targetPort, srv.targetPort,
	)
	cfgPath := filepath.Join(sshDir, "config")
	if err := os.WriteFile(cfgPath, []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}

	resolveCalls := 0
	kopts := &knock.Options{
		StepTimeout:  300 * time.Millisecond,
		WaitInterval: 30 * time.Millisecond,
		WaitTimeout:  2 * time.Second,
		ResolveIP: func(_ context.Context, host string) (net.IP, error) {
			resolveCalls++
			return net.ParseIP("127.0.0.1"), nil
		},
	}

	// 1. First verify bad-seq fails BEFORE target is unlocked -> knock_failed (exit 10).
	shortOpts := &knock.Options{
		StepTimeout:  200 * time.Millisecond,
		WaitInterval: 30 * time.Millisecond,
		WaitTimeout:  150 * time.Millisecond,
	}
	t.Setenv("SSHC_LANG", "en")
	out, diag, code := runKnockCLI(runConfig{knockOpts: shortOpts}, "knock", "bad-seq", "--json")
	if code != 10 || diag != "" {
		t.Fatalf("bad-seq JSON: code=%d out=%q diag=%q", code, out, diag)
	}
	if env := decodeEnvelope(t, out); env.OK || env.Error == nil || env.Error.Code != "knock_failed" {
		t.Fatalf("expected knock_failed, got %+v", env)
	}

	// 2. Successful knock (EN text): verifies exact order, interval, and single IP resolution.
	out, diag, code = runKnockCLI(runConfig{knockOpts: kopts}, "knock", "web-1")
	if code != 0 || diag != "" {
		t.Fatalf("knock web-1 EN: code=%d out=%q diag=%q", code, out, diag)
	}
	wantText := fmt.Sprintf("knocked 3 ports on web1.example.test, port %d now open", srv.targetPort)
	if !strings.Contains(ui.StripANSI(out), wantText) {
		t.Fatalf("EN output %q missing %q", out, wantText)
	}
	if resolveCalls != 1 {
		t.Fatalf("expected exactly 1 DNS resolution (single IP pinning), got %d", resolveCalls)
	}
	events := srv.Events()
	if len(events) < 3 {
		t.Fatalf("expected >=3 knock events, got %d", len(events))
	}
	last := events[len(events)-3:]
	if last[0].proto != "tcp" || last[0].port != srv.tcp1Port ||
		last[1].proto != "udp" || last[1].port != srv.udp2Port ||
		last[2].proto != "tcp" || last[2].port != srv.tcp3Port {
		t.Fatalf("unexpected knock order: %+v", last)
	}
	if d1 := last[1].at.Sub(last[0].at); d1 < 25*time.Millisecond {
		t.Fatalf("interval 0->1 too short: %v", d1)
	}
	if d2 := last[2].at.Sub(last[1].at); d2 < 25*time.Millisecond {
		t.Fatalf("interval 1->2 too short: %v", d2)
	}

	// 3. Successful knock (--json and --output json, plus ZH text).
	for _, flagArgs := range [][]string{{"--json"}, {"--output", "json"}} {
		t.Setenv("SSHC_LANG", "zh-CN")
		t.Setenv("CLICOLOR_FORCE", "1")
		args := append([]string{"knock", "web-1"}, flagArgs...)
		out, diag, code = runKnockCLI(runConfig{knockOpts: kopts}, args...)
		if code != 0 || diag != "" {
			t.Fatalf("%v: code=%d out=%q diag=%q", args, code, out, diag)
		}
		env := decodeEnvelope(t, out)
		if env.Command != "knock" || !env.OK {
			t.Fatalf("unexpected envelope: %+v", env)
		}
		dm := env.Data.(map[string]any)
		if dm["alias"] != "web-1" || dm["host"] != "web1.example.test" || dm["ip"] != "127.0.0.1" ||
			int(dm["port"].(float64)) != srv.targetPort || dm["open"] != true || dm["knock_delay"] != "40ms" {
			t.Fatalf("unexpected knock JSON data: %+v", dm)
		}
		km := dm["knock"].(map[string]any)
		if km["store"] != "config" || len(km["sequence"].([]any)) != 3 {
			t.Fatalf("unexpected knock metadata in JSON: %+v", km)
		}
	}
	t.Setenv("SSHC_LANG", "zh-CN")
	out, diag, code = runKnockCLI(runConfig{knockOpts: kopts}, "knock", "web-1")
	if code != 0 || diag != "" || !strings.Contains(ui.StripANSI(out), fmt.Sprintf("端口 %d 现已开放", srv.targetPort)) {
		t.Fatalf("knock web-1 ZH: code=%d out=%q diag=%q", code, out, diag)
	}

	// 4. Error cases: knock_not_set (1), host_not_found (1), ambiguous_host (1), keyring invalid_value (2).
	t.Setenv("SSHC_LANG", "en")
	for _, tc := range []struct {
		args     []string
		wantExit int
		wantCode string
	}{
		{[]string{"knock"}, 2, "invalid_usage"},
		{[]string{"knock", "plain"}, 1, "knock_not_set"},
		{[]string{"knock", "missing"}, 1, "host_not_found"},
		{[]string{"knock", "dup"}, 1, "ambiguous_host"},
		{[]string{"knock", "secret"}, 2, "invalid_value"},
	} {
		out, diag, code = runKnockCLI(runConfig{knockOpts: shortOpts}, append(tc.args, "--json")...)
		if code != tc.wantExit || diag != "" {
			t.Fatalf("%v JSON: code=%d (want %d) out=%q diag=%q", tc.args, code, tc.wantExit, out, diag)
		}
		env := decodeEnvelope(t, out)
		if env.OK || env.Error == nil || env.Error.Code != tc.wantCode {
			t.Fatalf("%v JSON error=%+v want %s", tc.args, env.Error, tc.wantCode)
		}
		// Text exit code must match JSON exit code.
		textOut, textDiag, textCode := runKnockCLI(runConfig{knockOpts: shortOpts}, tc.args...)
		if textCode != tc.wantExit || textOut != "" || textDiag == "" {
			t.Fatalf("%v text: code=%d out=%q diag=%q", tc.args, textCode, textOut, textDiag)
		}
	}
}

func TestProxyRelayFallbackAndValidation(t *testing.T) {
	home := isolateCleanEnv(t)
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatal(err)
	}

	// Echo server that reads until client half-closes write side, then writes all bytes back and closes.
	echoHandler := func(c net.Conn) {
		defer c.Close()
		data, _ := io.ReadAll(c)
		_, _ = c.Write(data)
	}
	srv := startFakeKnockServer(t, echoHandler)

	// Direct loopback echo server for fallback test (no knock required).
	directLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer directLn.Close()
	go func() {
		for {
			c, aErr := directLn.Accept()
			if aErr != nil {
				return
			}
			go echoHandler(c)
		}
	}()
	directPort := directLn.Addr().(*net.TCPAddr).Port

	cfg := fmt.Sprintf(
		"# sshc: knock=%s knock-delay=20ms\nHost web-1\n    HostName 127.0.0.1\n    Port %d\n\n"+
			"# sshc: knock=tcp:%d knock-delay=10ms\nHost wrong\n    HostName 127.0.0.1\n    Port %d\n\n"+
			"# sshc: knock=keyring\nHost secret\n    HostName 127.0.0.1\n    Port %d\n\n"+
			"Host plain\n    HostName 127.0.0.1\n    Port %d\n",
		strings.Join(srv.Steps(), ","), srv.targetPort,
		srv.tcp3Port, srv.targetPort,
		srv.targetPort,
		directPort,
	)
	cfgPath := filepath.Join(sshDir, "config")
	if err := os.WriteFile(cfgPath, []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}

	// 1. Validation & injection rejections (MUST NOT dial network, stdout MUST be empty, stderr has usage_error, exit 2).
	dialed := false
	guardOpts := &knock.Options{
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			dialed = true
			return nil, errors.New("unexpected dial")
		},
	}
	invalidInvocations := [][]string{
		{"proxy"},
		{"proxy", "web-1", "127.0.0.1"},
		{"proxy", "web-1", "127.0.0.1", "22", "extra"},
		{"proxy", "web-1", "127.0.0.1", "0"},
		{"proxy", "web-1", "127.0.0.1", "65536"},
		{"proxy", "web-1", "127.0.0.1", "ssh"},
		{"proxy", "web 1", "127.0.0.1", "22"},
		{"proxy", "web;id", "127.0.0.1", "22"},
		{"proxy", "$(id)", "127.0.0.1", "22"},
		{"proxy", "web`id`", "127.0.0.1", "22"},
		{"proxy", "--", "-flag", "127.0.0.1", "22"},
		{"proxy", "-flag", "127.0.0.1", "22"},
		{"proxy", "--json", "web-1", "127.0.0.1", "22"},
		{"--json", "proxy", "web-1", "127.0.0.1", "22"},
		{"proxy", "--output", "json", "web-1", "127.0.0.1", "22"},
		{"--output=json", "proxy", "web-1", "127.0.0.1", "22"},
		{"proxy", "--unknown-flag", "web-1", "127.0.0.1", "22"},
	}
	for _, args := range invalidInvocations {
		out, diag, code := runKnockCLI(runConfig{knockOpts: guardOpts}, args...)
		if code != 2 || out != "" || !strings.Contains(diag, "invalid_usage") {
			t.Fatalf("%v: code=%d out=%q diag=%q", args, code, out, diag)
		}
	}
	if dialed {
		t.Fatal("invalid proxy invocations triggered network dial")
	}

	// 2. Port never opens & knock=keyring -> stdout empty, clear diagnostic on stderr, exit 1.
	shortOpts := &knock.Options{
		StepTimeout:  150 * time.Millisecond,
		WaitInterval: 25 * time.Millisecond,
		WaitTimeout:  120 * time.Millisecond,
	}
	for _, alias := range []string{"wrong", "secret"} {
		out, diag, code := runKnockCLI(runConfig{knockOpts: shortOpts}, "proxy", alias, "127.0.0.1", fmt.Sprintf("%d", srv.targetPort))
		if code != 1 || out != "" || diag == "" {
			t.Fatalf("proxy %s: code=%d out=%q diag=%q", alias, code, out, diag)
		}
	}

	// 3. Missing sequence fallback -> warning ONLY on stderr, binary payload relayed cleanly on stdout, exit 0.
	payload := make([]byte, 256*1024)
	for i := range payload {
		payload[i] = byte(i % 256)
	}
	// Sprinkle explicit CRLF, NUL, and ANSI sequences to prove zero mangling.
	copy(payload[0:], []byte{0x00, '\r', '\n', '\n', '\r', 0x1b, '[', '3', '1', 'm', 0xff})
	wantSum := sha256.Sum256(payload)

	for _, alias := range []string{"plain", "unlisted-host"} {
		var outBuf, errBuf bytes.Buffer
		code := runWithConfig(
			[]string{"proxy", alias, "127.0.0.1", fmt.Sprintf("%d", directPort)},
			&outBuf,
			&errBuf,
			runConfig{stdin: bytes.NewReader(payload), knockOpts: shortOpts},
		)
		if code != 0 {
			t.Fatalf("proxy fallback %s: code=%d stderr=%q", alias, code, errBuf.String())
		}
		if !strings.Contains(errBuf.String(), "warning:") {
			t.Fatalf("proxy fallback %s missing stderr warning: %q", alias, errBuf.String())
		}
		if sha256.Sum256(outBuf.Bytes()) != wantSum {
			t.Fatalf("proxy fallback %s corrupted binary stream (got %d bytes, want %d)", alias, outBuf.Len(), len(payload))
		}
	}

	// 4. Happy-path proxy: knocks, connects, relays 256KB binary payload with zero stderr/stdout contamination!
	//    Also verify config.toml output = "json" does NOT break proxy binary forwarding, while SSHC_OUTPUT=json still rejects.
	cfgDir := filepath.Join(home, ".config", "sshc")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "config.toml"), []byte("output = \"json\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	{
		t.Setenv("SSHC_OUTPUT", "json")
		pOut, pDiag, pCode := runKnockCLI(runConfig{knockOpts: guardOpts}, "proxy", "web-1", "127.0.0.1", "22")
		if pCode != 2 || pOut != "" || !strings.Contains(pDiag, "invalid_usage") {
			t.Fatalf("proxy with SSHC_OUTPUT=json: code=%d out=%q diag=%q", pCode, pOut, pDiag)
		}
		t.Setenv("SSHC_OUTPUT", "")
	}
	var outBuf, errBuf bytes.Buffer
	code := runWithConfig(
		[]string{"proxy", "web-1", "127.0.0.1", fmt.Sprintf("%d", srv.targetPort)},
		&outBuf,
		&errBuf,
		runConfig{
			stdin: bytes.NewReader(payload),
			knockOpts: &knock.Options{
				StepTimeout:  300 * time.Millisecond,
				WaitInterval: 30 * time.Millisecond,
				WaitTimeout:  2 * time.Second,
			},
		},
	)
	if code != 0 || errBuf.Len() != 0 {
		t.Fatalf("proxy happy path: code=%d stderr=%q", code, errBuf.String())
	}
	if sha256.Sum256(outBuf.Bytes()) != wantSum {
		t.Fatalf("proxy binary relay checksum mismatch (got %d bytes, want %d)", outBuf.Len(), len(payload))
	}
}

func TestConnectExplicitConfigAndReadOnlyFailures(t *testing.T) {
	home := isolateCleanEnv(t)
	spacedDir := filepath.Join(home, "dir with spaces")
	if err := os.MkdirAll(spacedDir, 0700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(spacedDir, "my ssh config")
	cfgBody := "# sshc: knock=tcp:7000,udp:8000,tcp:9000\nHost web-1\n    HostName 10.0.1.11\n    ProxyCommand sshc proxy %n %h %p\n"
	if err := os.WriteFile(cfgPath, []byte(cfgBody), 0600); err != nil {
		t.Fatal(err)
	}

	// 1. cmd --expand with explicit --config containing spaces preserves ProxyCommand and %n alias.
	out, diag, code := invoke("--config", cfgPath, "cmd", "web-1", "--expand", "--json")
	if code != 0 || diag != "" {
		t.Fatalf("cmd --expand: code=%d out=%q diag=%q", code, out, diag)
	}
	if !strings.Contains(out, "ProxyCommand=sshc proxy %n %h %p") || !strings.Contains(out, "HostName=10.0.1.11") {
		t.Fatalf("cmd --expand missing ProxyCommand or HostName: %q", out)
	}

	// 2. Broken syntax -> knock returns read_failed (1) with syntax message in EN/ZH; proxy writes stderr only & exits 1; bytes unchanged.
	brokenPath := filepath.Join(spacedDir, "broken config")
	brokenBody := "Host\n"
	if err := os.WriteFile(brokenPath, []byte(brokenBody), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		lang string
		want string
	}{
		{"en", "syntax error"},
		{"zh-CN", "语法错误"},
	} {
		t.Setenv("SSHC_LANG", tc.lang)
		out, diag, code = invoke("--config", brokenPath, "knock", "web-1", "--json")
		if code != 1 || diag != "" {
			t.Fatalf("broken syntax (%s): code=%d out=%q diag=%q", tc.lang, code, out, diag)
		}
		env := decodeEnvelope(t, out)
		if env.Error == nil || env.Error.Code != "read_failed" || !strings.Contains(env.Error.Message, tc.want) {
			t.Fatalf("broken syntax (%s) unexpected error: %+v", tc.lang, env.Error)
		}
	}
	out, diag, code = invoke("--config", brokenPath, "proxy", "web-1", "127.0.0.1", "22")
	if code != 1 || out != "" || diag == "" {
		t.Fatalf("proxy broken syntax: code=%d out=%q diag=%q", code, out, diag)
	}
	if got, _ := os.ReadFile(brokenPath); string(got) != brokenBody {
		t.Fatal("broken config modified")
	}

	// 3. Missing explicit config / directory -> read_failed (1) for knock, stderr-only exit 1 for proxy.
	missingPath := filepath.Join(spacedDir, "does-not-exist")
	for _, badTarget := range []string{missingPath, spacedDir} {
		t.Setenv("SSHC_LANG", "en")
		out, diag, code = invoke("--config", badTarget, "knock", "web-1", "--json")
		if code != 1 || diag != "" || decodeEnvelope(t, out).Error.Code != "read_failed" {
			t.Fatalf("read_failed (%s): code=%d out=%q diag=%q", badTarget, code, out, diag)
		}
		out, diag, code = invoke("--config", badTarget, "proxy", "web-1", "127.0.0.1", "22")
		if code != 1 || out != "" || diag == "" {
			t.Fatalf("proxy read_failed (%s): code=%d out=%q diag=%q", badTarget, code, out, diag)
		}
	}

	// 4. Unreadable config on Unix -> read_failed (1) with permission message for knock, stderr-only exit 1 for proxy, bytes untouched.
	if runtime.GOOS != "windows" {
		deniedPath := filepath.Join(spacedDir, "denied")
		deniedBody := "Host web-1\n    HostName 127.0.0.1\n"
		if err := os.WriteFile(deniedPath, []byte(deniedBody), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(deniedPath, 0); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(deniedPath, 0600)
		if _, rErr := os.ReadFile(deniedPath); errors.Is(rErr, os.ErrPermission) {
			t.Setenv("SSHC_LANG", "zh-CN")
			out, diag, code = invoke("--config", deniedPath, "knock", "web-1", "--json")
			env := decodeEnvelope(t, out)
			if code != 1 || diag != "" || env.Error == nil || env.Error.Code != "read_failed" || !strings.Contains(env.Error.Message, "权限") {
				t.Fatalf("permission read_failed: code=%d out=%q diag=%q", code, out, diag)
			}
			out, diag, code = invoke("--config", deniedPath, "proxy", "web-1", "127.0.0.1", "22")
			if code != 1 || out != "" || diag == "" {
				t.Fatalf("proxy permission_denied: code=%d out=%q diag=%q", code, out, diag)
			}
			_ = os.Chmod(deniedPath, 0600)
			if got, _ := os.ReadFile(deniedPath); string(got) != deniedBody {
				t.Fatal("denied config modified")
			}
		}
	}
}

func TestKnockScripts(t *testing.T) {
	bin := t.TempDir()
	suffix := ""
	if runtime.GOOS == "windows" {
		suffix = ".exe"
	}
	cmd := exec.Command("go", "build", "-o", filepath.Join(bin, "sshc"+suffix), "../../cmd/sshc")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build sshc: %v %s", err, b)
	}
	testscript.Run(t, testscript.Params{
		Dir: "testdata/knock",
		Setup: func(env *testscript.Env) error {
			hardenTestscriptSSH(env.WorkDir)
			env.Setenv("PATH", bin)
			env.Setenv("HOME", env.WorkDir)
			env.Setenv("USERPROFILE", env.WorkDir)
			env.Setenv("XDG_CONFIG_HOME", filepath.Join(env.WorkDir, "xdg-config"))
			env.Setenv("XDG_STATE_HOME", filepath.Join(env.WorkDir, "xdg-state"))
			env.Setenv("SSHC_LANG", "en")
			return nil
		},
	})
}

func TestKnockReviewEdgeCases(t *testing.T) {
	home := isolateCleanEnv(t)
	t.Setenv("SSHC_LANG", "en")
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(sshDir, "config")
	lookPath := func(string) (string, error) { return "/usr/bin/sshc", nil }

	// 1. Earlier ProxyCommand (including top-level `ProxyCommand none`) above Host web is rejected
	//    even with --force; later Host * ProxyCommand is allowed.
	earlierNoneCfg := "ProxyCommand none\n\nHost top-web\n    HostName 10.0.0.1\n"
	if err := os.WriteFile(cfgPath, []byte(earlierNoneCfg), 0600); err != nil {
		t.Fatal(err)
	}
	out, diag, code := runKnockCLI(runConfig{lookPath: lookPath}, "knock", "set", "top-web", "tcp:7000", "--force", "--json")
	if code != 1 || diag != "" || decodeEnvelope(t, out).Error.Code != "proxy_conflict" {
		t.Fatalf("top-level ProxyCommand none should be rejected even with --force: code=%d out=%q diag=%q", code, out, diag)
	}

	earlierCfg := "Host earlier-*\n    ProxyCommand ssh -W %h:%p earlier-gw\n\nHost earlier-web\n    HostName 10.0.0.1\n\nHost ok-web\n    HostName 10.0.0.2\n\nHost ok-*\n    ProxyCommand ssh -W %h:%p fallback-gw\n"
	if err := os.WriteFile(cfgPath, []byte(earlierCfg), 0600); err != nil {
		t.Fatal(err)
	}
	out, diag, code = runKnockCLI(runConfig{lookPath: lookPath}, "knock", "set", "earlier-web", "tcp:7000", "--force", "--json")
	if code != 1 || diag != "" || decodeEnvelope(t, out).Error.Code != "proxy_conflict" {
		t.Fatalf("earlier ProxyCommand should be rejected even with --force: code=%d out=%q diag=%q", code, out, diag)
	}
	out, diag, code = runKnockCLI(runConfig{lookPath: lookPath}, "knock", "set", "ok-web", "tcp:7000", "--json")
	if code != 0 || diag != "" {
		t.Fatalf("later fallback ProxyCommand should allow knock set on earlier Host: code=%d out=%q diag=%q", code, out, diag)
	}

	// 1b. Ambiguous sibling alias under --all-aliases is rejected with ambiguous_host (1),
	//     while --split on the unique alias still succeeds.
	ambigSiblingCfg := "Host a\n    HostName 10.0.0.5\n\nHost a b\n    HostName 10.0.0.6\n"
	if err := os.WriteFile(cfgPath, []byte(ambigSiblingCfg), 0600); err != nil {
		t.Fatal(err)
	}
	out, diag, code = runKnockCLI(runConfig{lookPath: lookPath}, "knock", "set", "b", "tcp:7000", "--all-aliases", "--json")
	if code != 1 || diag != "" || decodeEnvelope(t, out).Error.Code != "ambiguous_host" {
		t.Fatalf("ambiguous sibling on --all-aliases should return ambiguous_host (1): code=%d out=%q diag=%q", code, out, diag)
	}
	out, diag, code = runKnockCLI(runConfig{lookPath: lookPath}, "knock", "set", "b", "tcp:7000", "--split", "--json")
	if code != 0 || diag != "" {
		t.Fatalf("splitting unique alias b should succeed: code=%d out=%q diag=%q", code, out, diag)
	}

	// 2. Shared knock set --all-aliases rejects sibling ProxyJump (Host b* above Host alpha beta).
	siblingJumpCfg := "Host b*\n    ProxyJump bastion\n\nHost alpha beta\n    HostName 10.0.0.10\n"
	if err := os.WriteFile(cfgPath, []byte(siblingJumpCfg), 0600); err != nil {
		t.Fatal(err)
	}
	out, diag, code = runKnockCLI(runConfig{lookPath: lookPath}, "knock", "set", "alpha", "tcp:7000", "--all-aliases", "--force", "--json")
	if code != 1 || diag != "" || decodeEnvelope(t, out).Error.Code != "proxy_conflict" {
		t.Fatalf("sibling ProxyJump should be rejected on --all-aliases: code=%d out=%q diag=%q", code, out, diag)
	}

	// 3. ProxyUseFdpass yes (local and inherited) is rejected even with --force.
	fdpassCfg := "Host fd-local\n    HostName 10.0.0.20\n    ProxyCommand custom-fdpass\n    ProxyUseFdpass yes\n\nHost fd-inherited\n    HostName 10.0.0.21\n\nHost fd-*\n    ProxyUseFdpass yes\n"
	if err := os.WriteFile(cfgPath, []byte(fdpassCfg), 0600); err != nil {
		t.Fatal(err)
	}
	for _, alias := range []string{"fd-local", "fd-inherited"} {
		out, diag, code = runKnockCLI(runConfig{lookPath: lookPath}, "knock", "set", alias, "tcp:7000", "--force", "--json")
		if code != 1 || diag != "" || decodeEnvelope(t, out).Error.Code != "proxy_conflict" {
			t.Fatalf("%s ProxyUseFdpass yes should be rejected: code=%d out=%q diag=%q", alias, code, out, diag)
		}
	}

	// 4. Ordinary `sshc set --split` preserves knock and knock-delay metadata for both split aliases.
	splitCfg := "Host web-1 web-2\n    HostName 10.0.1.11\n"
	if err := os.WriteFile(cfgPath, []byte(splitCfg), 0600); err != nil {
		t.Fatal(err)
	}
	if out, diag, code := runKnockCLI(runConfig{lookPath: lookPath}, "knock", "set", "web-1", "tcp:7000", "udp:8000", "--delay", "150ms", "--all-aliases"); code != 0 || diag != "" {
		t.Fatalf("knock set --all-aliases: %d %q %q", code, out, diag)
	}
	if out, diag, code := invoke("set", "web-1", "User", "deploy", "--split"); code != 0 || diag != "" {
		t.Fatalf("set --split: %d %q %q", code, out, diag)
	}
	for _, alias := range []string{"web-1", "web-2"} {
		out, diag, code = invoke("show", alias, "--json")
		if code != 0 || diag != "" || !strings.Contains(out, `"sequence":["tcp:7000","udp:8000"]`) || !strings.Contains(out, `"knock_delay":"150ms"`) {
			t.Fatalf("split alias %s lost knock metadata: code=%d out=%q diag=%q", alias, code, out, diag)
		}
	}

	// 5. Proxy resolves knock metadata for wildcard match (db.corp), case variant (WEB), and inherited concrete block (exact.corp).
	echoHandler := func(c net.Conn) {
		defer c.Close()
		data, _ := io.ReadAll(c)
		_, _ = c.Write(data)
	}
	for _, tc := range []struct {
		name      string
		proxyArg  string
		extraHost string
	}{
		{"wildcard_match", "db.corp", ""},
		{"case_variant", "WEB", ""},
		{"concrete_inherits_proxy", "exact.corp", "Host exact.corp\n    User app\n\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := startFakeKnockServer(t, echoHandler)
			body := fmt.Sprintf(
				"%s# sshc: knock=%s knock-delay=15ms\nHost web *.corp\n    HostName 127.0.0.1\n    Port %d\n    ProxyCommand sshc proxy %%n %%h %%p\n",
				tc.extraHost, strings.Join(srv.Steps(), ","), srv.targetPort,
			)
			if err := os.WriteFile(cfgPath, []byte(body), 0600); err != nil {
				t.Fatal(err)
			}
			var outBuf, errBuf bytes.Buffer
			code := runWithConfig(
				[]string{"proxy", tc.proxyArg, "127.0.0.1", fmt.Sprintf("%d", srv.targetPort)},
				&outBuf,
				&errBuf,
				runConfig{
					stdin: strings.NewReader("hello-knock"),
					knockOpts: &knock.Options{
						StepTimeout:  300 * time.Millisecond,
						WaitInterval: 25 * time.Millisecond,
						WaitTimeout:  2 * time.Second,
					},
				},
			)
			if code != 0 || errBuf.Len() != 0 || outBuf.String() != "hello-knock" {
				t.Fatalf("%s: code=%d out=%q err=%q", tc.name, code, outBuf.String(), errBuf.String())
			}
			if len(srv.Events()) < 3 {
				t.Fatalf("%s: expected 3 knock events, got %d", tc.name, len(srv.Events()))
			}
		})
	}

	// 6. CLI knock & proxy honor AddressFamily inet when dual-stack resolver returns IPv6 first,
	//    and proxy direct fallback preserves scoped IPv6 zone.
	dualCfg := "# sshc: knock=tcp:7000 knock-delay=5ms\nHost dual\n    HostName dual.example\n    Port 22\n    AddressFamily inet\n\nHost scoped\n    HostName fe80::1234%eth0\n    Port 22\n"
	if err := os.WriteFile(cfgPath, []byte(dualCfg), 0600); err != nil {
		t.Fatal(err)
	}
	var dialedTargets []string
	dualOpts := &knock.Options{
		StepTimeout:  50 * time.Millisecond,
		WaitInterval: 10 * time.Millisecond,
		WaitTimeout:  200 * time.Millisecond,
		LookupIPAddrs: func(context.Context, string) ([]net.IPAddr, error) {
			return []net.IPAddr{
				{IP: net.ParseIP("2001:db8::1")},
				{IP: net.ParseIP("192.0.2.55")},
			}, nil
		},
		DialContext: func(_ context.Context, _, target string) (net.Conn, error) {
			dialedTargets = append(dialedTargets, target)
			if target == "192.0.2.55:22" || target == "[fe80::1234%eth0]:22" {
				c1, c2 := net.Pipe()
				go func() {
					defer c2.Close()
					buf := make([]byte, 5)
					n, _ := io.ReadFull(c2, buf)
					if n > 0 {
						_, _ = c2.Write(buf[:n])
					}
				}()
				return c1, nil
			}
			return nil, errors.New("refused")
		},
	}
	out, diag, code = runKnockCLI(runConfig{knockOpts: dualOpts}, "knock", "dual", "--json")
	if code != 0 || diag != "" {
		t.Fatalf("knock dual AddressFamily=inet: code=%d out=%q diag=%q", code, out, diag)
	}
	if dm := decodeEnvelope(t, out).Data.(map[string]any); dm["ip"] != "192.0.2.55" {
		t.Fatalf("expected IPv4 192.0.2.55 for AddressFamily=inet, got %v", dm["ip"])
	}
	if len(dialedTargets) < 2 || dialedTargets[0] != "192.0.2.55:7000" || dialedTargets[1] != "192.0.2.55:22" {
		t.Fatalf("unexpected dialed targets for AddressFamily=inet: %v", dialedTargets)
	}

	// Direct fallback on scoped IPv6 preserves %eth0 zone.
	dialedTargets = nil
	var scopedOut, scopedErr bytes.Buffer
	code = runWithConfig([]string{"proxy", "scoped", "fe80::1234%eth0", "22"}, &scopedOut, &scopedErr, runConfig{
		stdin:     strings.NewReader("zoned"),
		knockOpts: dualOpts,
	})
	if code != 0 || scopedOut.String() != "zoned" || len(dialedTargets) != 1 || dialedTargets[0] != "[fe80::1234%eth0]:22" {
		t.Fatalf("scoped IPv6 proxy fallback: code=%d out=%q err=%q targets=%v", code, scopedOut.String(), scopedErr.String(), dialedTargets)
	}
}

func TestKnockMergesConfigWarningsIntoJSONEnvelope(t *testing.T) {
	home := isolateCleanEnv(t)
	writeConfigTOML(t, home, "color = \"bad\"\nfuture_opt = 1\n")

	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sshDir, "config"), []byte("Host web-1\n    HostName 10.0.1.10\n"), 0600); err != nil {
		t.Fatal(err)
	}

	out, diag, code := runKnockCLI(runConfig{
		lookPath: func(string) (string, error) { return "/usr/bin/sshc", nil },
	}, "knock", "set", "web-1", "tcp:7000", "--dry-run", "--json")
	if code != 0 || diag != "" {
		t.Fatalf("knock set --dry-run --json with config warnings: code=%d out=%q diag=%q", code, out, diag)
	}
	env := decodeEnvelope(t, out)
	var warnMsgs []string
	for _, w := range env.Warnings {
		warnMsgs = append(warnMsgs, w.Message)
	}
	joined := strings.Join(warnMsgs, "\n")
	if len(env.Warnings) < 2 || !strings.Contains(joined, "color") || !strings.Contains(joined, "future_opt") {
		t.Fatalf("expected merged config warnings in knock JSON envelope, got %v", env.Warnings)
	}
}
