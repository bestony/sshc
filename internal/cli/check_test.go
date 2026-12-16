package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bestony/sshc/internal/schema"
	"github.com/bestony/sshc/internal/ui"
)

func writeSSHConfig(t *testing.T, home, body string) string {
	t.Helper()
	dir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "config")
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func runCheckTest(args []string, home string, env map[string]string, dial func(context.Context, string, string) (net.Conn, error)) (string, string, int) {
	var out, diag bytes.Buffer
	m := map[string]string{
		"HOME":            home,
		"USERPROFILE":     home,
		"XDG_CONFIG_HOME": filepath.Join(home, "xdg-config"),
		"XDG_STATE_HOME":  filepath.Join(home, "xdg-state"),
		"NO_COLOR":        "1",
		"SSHC_LANG":       "en",
	}
	for k, v := range env {
		m[k] = v
	}
	code := runWithConfig(args, &out, &diag, runConfig{
		getenv:      mapEnv(m),
		userHomeDir: func() (string, error) { return home, nil },
		checkDial:   dial,
	})
	return out.String(), diag.String(), code
}

func startLocalTCPListener(t *testing.T) (int, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, func() { _ = ln.Close() }
}

func closedLocalTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func TestCheckExplicitAliasPortOverrideAndIPv6(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	openPort, closeLn := startLocalTCPListener(t)
	defer closeLn()

	cfgText := fmt.Sprintf(
		"Host db-main\n    HostName 127.0.0.1\n    Port %d\n\nHost web-1\n    HostName 127.0.0.1\n    Port 65001\n\nHost fallback\n\nHost v6-node\n    HostName 2001:db8::1\n    Port 2222\n",
		openPort,
	)
	cfgPath := writeSSHConfig(t, home, cfgText)

	// Real local listener check -> open, exit 0.
	out, diag, code := runCheckTest([]string{"check", "db-main"}, home, nil, nil)
	if code != 0 || diag != "" || !strings.Contains(out, fmt.Sprintf("127.0.0.1:%d", openPort)) || !strings.Contains(out, "open") {
		t.Fatalf("db-main real check: code=%d out=%q diag=%q", code, out, diag)
	}

	// --port overrides configured port on web-1 to hit openPort.
	out, diag, code = runCheckTest([]string{"check", "web-1", "--port", fmt.Sprintf("%d", openPort)}, home, nil, nil)
	if code != 0 || diag != "" || !strings.Contains(out, fmt.Sprintf("127.0.0.1:%d", openPort)) || !strings.Contains(out, "open") {
		t.Fatalf("port override: code=%d out=%q diag=%q", code, out, diag)
	}

	// Fallback (<alias>:22) and IPv6 formatting via injected dialer.
	var mu sync.Mutex
	var dialed []string
	fakeDial := func(_ context.Context, _, addr string) (net.Conn, error) {
		mu.Lock()
		dialed = append(dialed, addr)
		mu.Unlock()
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	}
	out, diag, code = runCheckTest([]string{"check", "fallback", "v6-node"}, home, nil, fakeDial)
	if code != 0 || diag != "" {
		t.Fatalf("fallback+ipv6: code=%d out=%q diag=%q", code, out, diag)
	}
	if !strings.Contains(out, "fallback:22") || !strings.Contains(out, "[2001:db8::1]:2222") {
		t.Fatalf("unexpected fallback/ipv6 output:\n%s", out)
	}
	if !slices.Contains(dialed, "fallback:22") || !slices.Contains(dialed, "[2001:db8::1]:2222") {
		t.Fatalf("unexpected dialed targets: %v", dialed)
	}

	// Config file must remain byte-for-byte unchanged.
	after, err := os.ReadFile(cfgPath)
	if err != nil || string(after) != cfgText {
		t.Fatalf("config modified: err=%v after=%q", err, string(after))
	}
}

func TestCheckFilterTagsGroupAllAndEmpty(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	writeSSHConfig(t, home, strings.Join([]string{
		"# sshc: tags=prod,db group=work",
		"Host db-main",
		"    HostName 10.0.1.10",
		"    Port 2222",
		"# sshc: tags=prod group=work",
		"Host web-1",
		"    HostName 10.0.1.11",
		"# sshc: tags=staging group=ops",
		"Host stage-1",
		"    HostName 10.0.2.10",
		"Host *",
		"    ServerAliveInterval 30",
		"",
	}, "\n"))

	openDial := func(context.Context, string, string) (net.Conn, error) {
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	}

	// Multiple --tag intersection -> only db-main.
	out, diag, code := runCheckTest([]string{"check", "--tag", "prod", "--tag", "db", "--json"}, home, nil, openDial)
	if code != 0 || diag != "" {
		t.Fatalf("tag intersection: code=%d out=%q diag=%q", code, out, diag)
	}
	var payload struct {
		OK   bool `json:"ok"`
		Data struct {
			Results []struct{ Alias string }               `json:"results"`
			Summary struct{ Total, Open, Unreachable int } `json:"summary"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(out), &payload); err != nil || !payload.OK || len(payload.Data.Results) != 1 || payload.Data.Results[0].Alias != "db-main" {
		t.Fatalf("unexpected tag intersection JSON: %s (err=%v)", out, err)
	}

	// --group work -> db-main and web-1.
	out, diag, code = runCheckTest([]string{"check", "--group", "work", "--json"}, home, nil, openDial)
	if code != 0 || diag != "" || json.Unmarshal([]byte(out), &payload) != nil || payload.Data.Summary.Total != 2 {
		t.Fatalf("group filter: code=%d out=%q diag=%q", code, out, diag)
	}

	// No args -> all 3 concrete hosts, excluding Host *.
	out, diag, code = runCheckTest([]string{"check", "--json"}, home, nil, openDial)
	if code != 0 || diag != "" || json.Unmarshal([]byte(out), &payload) != nil || payload.Data.Summary.Total != 3 {
		t.Fatalf("all concrete hosts: code=%d out=%q diag=%q", code, out, diag)
	}

	// Unmatched filter -> empty result, localized warning, exit 0.
	for _, tc := range []struct {
		lang, wantWarn string
	}{
		{"en", "No matching hosts"},
		{"zh-CN", "没有匹配的主机"},
	} {
		out, diag, code = runCheckTest([]string{"check", "--tag", "missing-tag"}, home, map[string]string{"SSHC_LANG": tc.lang}, openDial)
		if code != 0 || out != "" || !strings.Contains(diag, tc.wantWarn) {
			t.Fatalf("empty filter (%s): code=%d out=%q diag=%q", tc.lang, code, out, diag)
		}
	}

	// Missing ~/.ssh/config -> empty result + config_missing warning (no duplicate no_matching_hosts), exit 0.
	emptyHome := t.TempDir()
	out, diag, code = runCheckTest([]string{"check", "--json"}, emptyHome, nil, openDial)
	var emptyEnv struct {
		Schema   string        `json:"schema"`
		Command  string        `json:"command"`
		OK       bool          `json:"ok"`
		Data     schema.CheckData `json:"data"`
		Warnings []WarningItem `json:"warnings"`
	}
	if code != 0 || diag != "" || json.Unmarshal([]byte(out), &emptyEnv) != nil || emptyEnv.Data.Summary.Total != 0 ||
		len(emptyEnv.Warnings) != 1 || emptyEnv.Warnings[0].Code != "config_missing" || !strings.Contains(emptyEnv.Warnings[0].Message, "sshc add") {
		t.Fatalf("missing config json: code=%d out=%q diag=%q", code, out, diag)
	}
	for _, tc := range []struct {
		lang string
		want string
	}{
		{"en", "sshc add"},
		{"zh-CN", "还没有 ~/.ssh/config，用 sshc add 新增第一个主机"},
	} {
		tOut, tDiag, tCode := runCheckTest([]string{"check"}, emptyHome, map[string]string{"SSHC_LANG": tc.lang}, openDial)
		if tCode != 0 || tOut != "" || !strings.Contains(tDiag, tc.want) {
			t.Fatalf("missing config text (%s): code=%d out=%q diag=%q", tc.lang, tCode, tOut, tDiag)
		}
		// Explicit alias on missing default config -> host_not_found (exit 1) with guidance.
		aOut, aDiag, aCode := runCheckTest([]string{"check", "demo"}, emptyHome, map[string]string{"SSHC_LANG": tc.lang}, openDial)
		if aCode != 1 || aOut != "" || !strings.Contains(aDiag, tc.want) {
			t.Fatalf("missing config alias text (%s): code=%d out=%q diag=%q", tc.lang, aCode, aOut, aDiag)
		}
		ajOut, ajDiag, ajCode := runCheckTest([]string{"check", "demo", "--json"}, emptyHome, map[string]string{"SSHC_LANG": tc.lang}, openDial)
		if ajCode != 1 || ajDiag != "" || !strings.Contains(ajOut, `"code":"host_not_found"`) || !strings.Contains(ajOut, tc.want) {
			t.Fatalf("missing config alias json (%s): code=%d out=%q diag=%q", tc.lang, ajCode, ajOut, ajDiag)
		}
	}
	// Explicit missing --config returns read_failed (exit 1).
	if rOut, rDiag, rCode := runCheckTest([]string{"--config", filepath.Join(emptyHome, "nope"), "check", "--json"}, emptyHome, nil, openDial); rCode != 1 || rDiag != "" || !strings.Contains(rOut, `"code":"read_failed"`) {
		t.Fatalf("explicit missing config: code=%d out=%q diag=%q", rCode, rOut, rDiag)
	}
}

func TestCheckInvalidArgsMissingAndConflict(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	writeSSHConfig(t, home, strings.Join([]string{
		"Host dup",
		"    HostName 10.0.0.1",
		"Host dup",
		"    HostName 10.0.0.2",
		"Host web-*",
		"    HostName 10.0.0.3",
		"",
	}, "\n"))

	var dialCalls atomic.Int32
	neverDial := func(context.Context, string, string) (net.Conn, error) {
		dialCalls.Add(1)
		return nil, errors.New("should not dial")
	}

	cases := []struct {
		name     string
		args     []string
		wantCode string
		wantExit int
		wantSub  string
	}{
		{"missing_alias", []string{"check", "nope"}, "host_not_found", 1, "nope"},
		{"pattern_only", []string{"check", "web-1"}, "host_not_found", 1, "web-1"},
		{"duplicate_alias", []string{"check", "dup"}, "ambiguous_host", 1, ":1"},
		{"bad_timeout_text", []string{"check", "--timeout", "abc"}, "invalid_value", 2, "--timeout"},
		{"bad_timeout_zero", []string{"check", "--timeout", "0s"}, "invalid_value", 2, "--timeout"},
		{"bad_timeout_neg", []string{"check", "--timeout", "-1s"}, "invalid_value", 2, "--timeout"},
		{"bad_port_text", []string{"check", "--port", "abc"}, "invalid_value", 2, "--port"},
		{"bad_port_zero", []string{"check", "--port", "0"}, "invalid_value", 2, "--port"},
		{"bad_port_high", []string{"check", "--port", "65536"}, "invalid_value", 2, "--port"},
		{"empty_group", []string{"check", "--group", ""}, "invalid_value", 2, "--group"},
		{"empty_tag", []string{"check", "--tag", ""}, "invalid_value", 2, "--tag"},
		{"mix_alias_tag", []string{"check", "dup", "--tag", "prod"}, "invalid_usage", 2, "--tag"},
		{"mix_alias_group", []string{"check", "dup", "--group", "work"}, "invalid_usage", 2, "--group"},
		{"unknown_flag", []string{"check", "--nope"}, "invalid_usage", 2, "--nope"},
	}

	for _, tc := range cases {
		for _, jsonFlag := range [][]string{nil, {"--json"}, {"--output", "json"}} {
			for _, lang := range []string{"en", "zh-CN"} {
				fullArgs := append(append([]string{}, tc.args...), jsonFlag...)
				out, diag, code := runCheckTest(fullArgs, home, map[string]string{
					"SSHC_LANG":      lang,
					"CLICOLOR_FORCE": "1",
					"NO_COLOR":       "",
				}, neverDial)
				if code != tc.wantExit {
					t.Fatalf("%s (%v, %s): exit=%d, want %d (out=%q diag=%q)", tc.name, jsonFlag, lang, code, tc.wantExit, out, diag)
				}
				if len(jsonFlag) > 0 {
					if diag != "" || strings.Contains(out, "\x1b") {
						t.Fatalf("%s (%v, %s): JSON unexpected diag=%q out=%q", tc.name, jsonFlag, lang, diag, out)
					}
					var env struct {
						Schema  string `json:"schema"`
						Command string `json:"command"`
						OK      bool   `json:"ok"`
						Error   struct {
							Code    string `json:"code"`
							Message string `json:"message"`
						} `json:"error"`
					}
					if err := json.Unmarshal([]byte(out), &env); err != nil {
						t.Fatalf("%s (%v, %s): invalid JSON %q: %v", tc.name, jsonFlag, lang, out, err)
					}
					if env.Schema != "sshc/v1" || env.Command != "check" || env.OK || env.Error.Code != tc.wantCode || !strings.Contains(env.Error.Message, tc.wantSub) {
						t.Fatalf("%s (%v, %s): unexpected JSON %+v", tc.name, jsonFlag, lang, env)
					}
				} else {
					if out != "" || !strings.Contains(ui.StripANSI(diag), tc.wantSub) {
						t.Fatalf("%s (text, %s): out=%q diag=%q", tc.name, lang, out, diag)
					}
				}
			}
		}
	}

	if dialCalls.Load() != 0 {
		t.Fatalf("expected 0 dial calls on validation errors, got %d", dialCalls.Load())
	}
}

func TestCheckReadOnlyCrossPlatformAndConfigErrors(t *testing.T) {
	t.Parallel()

	// 1. Read-only with BOM, mixed CRLF/LF, symlink, Include, empty PATH (no ssh), and no config/state dirs created.
	t.Run("readonly_bom_crlf_symlink_include", func(t *testing.T) {
		home := t.TempDir()
		sshDir := filepath.Join(home, ".ssh")
		if err := os.MkdirAll(sshDir, 0700); err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(sshDir, "real-config")
		inc := filepath.Join(sshDir, "extra")
		rootBytes := []byte("\xef\xbb\xbfInclude extra\r\nHost local-a\r\n    HostName 127.0.0.1\n")
		incBytes := []byte("Host local-b\r\n    HostName 127.0.0.1\r\n")
		if err := os.WriteFile(target, rootBytes, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(inc, incBytes, 0600); err != nil {
			t.Fatal(err)
		}
		cfgLink := filepath.Join(sshDir, "config")
		linked := false
		if err := os.Symlink(target, cfgLink); err == nil {
			linked = true
		} else if runtime.GOOS == "windows" {
			if err := os.WriteFile(cfgLink, rootBytes, 0600); err != nil {
				t.Fatal(err)
			}
		} else {
			t.Fatal(err)
		}
		beforePerm := configPermissions(t, cfgLink)

		openDial := func(context.Context, string, string) (net.Conn, error) {
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		}
		out, diag, code := runCheckTest([]string{"check", "--json"}, home, map[string]string{"PATH": home}, openDial)
		if code != 0 || diag != "" {
			t.Fatalf("readonly check failed: code=%d out=%q diag=%q", code, out, diag)
		}
		if got, err := os.ReadFile(target); err != nil || !bytes.Equal(got, rootBytes) {
			t.Fatalf("root config modified: err=%v", err)
		}
		if got, err := os.ReadFile(inc); err != nil || !bytes.Equal(got, incBytes) {
			t.Fatalf("include config modified: err=%v", err)
		}
		if afterPerm := configPermissions(t, cfgLink); afterPerm != beforePerm {
			t.Fatalf("permissions changed: %q -> %q", beforePerm, afterPerm)
		}
		if linked {
			if linkTarget, err := os.Readlink(cfgLink); err != nil || linkTarget != target {
				t.Fatalf("symlink changed: %q %v", linkTarget, err)
			}
		}
		if _, err := os.Stat(filepath.Join(home, "xdg-config")); !os.IsNotExist(err) {
			t.Fatalf("xdg-config dir should not be created")
		}
		if _, err := os.Stat(filepath.Join(home, "xdg-state")); !os.IsNotExist(err) {
			t.Fatalf("xdg-state dir should not be created")
		}
	})

	// 2. Syntax error -> read_failed (exit 1) with file and line number in message.
	t.Run("syntax_error_read_failed", func(t *testing.T) {
		home := t.TempDir()
		cfgPath := writeSSHConfig(t, home, "Host \"unterminated\n    HostName 127.0.0.1\n")
		for _, lang := range []string{"en", "zh-CN"} {
			out, diag, code := runCheckTest([]string{"check", "--json"}, home, map[string]string{"SSHC_LANG": lang}, nil)
			if code != 1 || diag != "" || !strings.Contains(out, `"code":"read_failed"`) || !strings.Contains(out, filepath.Base(cfgPath)+":1:") {
				t.Fatalf("syntax_error (%s): code=%d out=%q diag=%q", lang, code, out, diag)
			}
		}
	})

	// 3. Directory instead of config file -> read_failed (exit 1).
	t.Run("dir_read_failed", func(t *testing.T) {
		home := t.TempDir()
		if err := os.MkdirAll(filepath.Join(home, ".ssh", "config"), 0700); err != nil {
			t.Fatal(err)
		}
		out, diag, code := runCheckTest([]string{"check", "--json"}, home, nil, nil)
		if code != 1 || diag != "" || !strings.Contains(out, `"code":"read_failed"`) {
			t.Fatalf("dir_read_failed: code=%d out=%q diag=%q", code, out, diag)
		}
	})

	// 4. Unreadable config -> read_failed (exit 1).
	t.Run("permission_read_failed", func(t *testing.T) {
		if runtime.GOOS == "windows" || os.Geteuid() == 0 {
			t.Skip("chmod 0000 permission test requires non-root Unix")
		}
		home := t.TempDir()
		cfg := writeSSHConfig(t, home, "Host a\n    HostName 127.0.0.1\n")
		if err := os.Chmod(cfg, 0000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(cfg, 0600) })

		out, diag, code := runCheckTest([]string{"check", "--json"}, home, nil, nil)
		if code != 1 || diag != "" || !strings.Contains(out, `"code":"read_failed"`) {
			t.Fatalf("permission_read_failed: code=%d out=%q diag=%q", code, out, diag)
		}
	})
}

func TestCheckStatusesOrderingSpecialHostsAndOutputs(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	openPort, closeLn := startLocalTCPListener(t)
	defer closeLn()
	refusedPort := closedLocalTCPPort(t)
	sentinel := filepath.Join(home, "match-exec-ran")

	writeSSHConfig(t, home, strings.Join([]string{
		"# sshc: tags=prod knock=tcp:7000,udp:8000",
		"Host h-open",
		"    HostName 127.0.0.1",
		fmt.Sprintf("    Port %d", openPort),
		"",
		"Host h-refused",
		"    HostName 10.99.99.99",
		"    Port 2200",
		fmt.Sprintf("    ProxyJump 127.0.0.1:%d", refusedPort),
		"",
		"# sshc: knock=keyring",
		"Host h-timeout",
		"    HostName 10.255.255.1",
		"    Port 22",
		"",
		"Host h-dns",
		"    HostName missing.invalid",
		"",
		"Host h-err",
		"    HostName 198.51.100.2",
		"",
		fmt.Sprintf("Match exec \"touch %s\"", sentinel),
		"    Port 2222",
		"",
	}, "\n"))

	// Real dial for open/refused, deterministic dial for timeout/dns/error + inverted timing to prove order.
	mixedDial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		switch {
		case addr == fmt.Sprintf("127.0.0.1:%d", openPort):
			time.Sleep(35 * time.Millisecond)
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		case addr == fmt.Sprintf("127.0.0.1:%d", refusedPort):
			time.Sleep(15 * time.Millisecond)
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		case strings.HasPrefix(addr, "10.255.255.1:"):
			<-ctx.Done()
			return nil, ctx.Err()
		case strings.HasPrefix(addr, "missing.invalid:"):
			return nil, &net.DNSError{Err: "no such host", Name: "missing.invalid", IsNotFound: true}
		default:
			return nil, errors.New("network is unreachable")
		}
	}

	// 1. JSON mode with forced color still emits colorless single JSON object and empty stderr.
	for _, flag := range [][]string{{"--json"}, {"--output", "json"}} {
		args := append([]string{"check", "--timeout", "100ms", "--color=always"}, flag...)
		out, diag, code := runCheckTest(args, home, map[string]string{
			"CLICOLOR_FORCE": "1",
			"NO_COLOR":       "",
		}, mixedDial)
		if code != 10 || diag != "" || strings.Contains(out, "\x1b") {
			t.Fatalf("JSON check (%v): code=%d diag=%q out=%q", flag, code, diag, out)
		}
		var env struct {
			Schema  string `json:"schema"`
			Command string `json:"command"`
			OK      bool   `json:"ok"`
			Data    struct {
				Results []struct {
					Alias           string  `json:"alias"`
					Host            string  `json:"host"`
					Port            int     `json:"port"`
					Status          string  `json:"status"`
					LatencyMS       int64   `json:"latency_ms"`
					Error           *string `json:"error"`
					KnockConfigured bool    `json:"knock_configured"`
					ViaJump         bool    `json:"via_jump"`
					JumpHost        *string `json:"jump_host"`
				} `json:"results"`
				Summary struct {
					Total       int `json:"total"`
					Open        int `json:"open"`
					Unreachable int `json:"unreachable"`
				} `json:"summary"`
			} `json:"data"`
			Warnings []WarningItem `json:"warnings"`
		}
		if err := json.Unmarshal([]byte(out), &env); err != nil {
			t.Fatalf("invalid JSON: %v\n%s", err, out)
		}
		if env.Schema != "sshc/v1" || env.Command != "check" || !env.OK {
			t.Fatalf("unexpected envelope header: %+v", env)
		}
		if env.Data.Summary.Total != 5 || env.Data.Summary.Open != 1 || env.Data.Summary.Unreachable != 4 {
			t.Fatalf("unexpected summary: %+v", env.Data.Summary)
		}
		wantOrder := []struct {
			alias, status string
			knock         bool
			wantErr       bool
		}{
			{"h-open", "open", true, false},
			{"h-refused", "refused", false, true},
			{"h-timeout", "timeout", true, true},
			{"h-dns", "dns_error", false, true},
			{"h-err", "error", false, true},
		}
		for i, w := range wantOrder {
			got := env.Data.Results[i]
			if got.Alias != w.alias || got.Status != w.status || got.KnockConfigured != w.knock || (got.Error != nil) != w.wantErr {
				t.Fatalf("result[%d] = %+v, want %+v", i, got, w)
			}
		}
		if !env.Data.Results[1].ViaJump || env.Data.Results[1].JumpHost == nil || *env.Data.Results[1].JumpHost != fmt.Sprintf("127.0.0.1:%d", refusedPort) {
			t.Fatalf("h-refused should report via_jump=true and jump_host, got %+v", env.Data.Results[1])
		}
		if env.Data.Results[0].ViaJump || env.Data.Results[0].JumpHost != nil {
			t.Fatalf("h-open should report via_jump=false and jump_host=nil, got %+v", env.Data.Results[0])
		}
		// Must include Match warning and NOT emit legacy direct-probe proxy_jump warning.
		var hasProxyJump, hasMatch bool
		for _, w := range env.Warnings {
			if w.Code == "proxy_jump" {
				hasProxyJump = true
			}
			if w.Code == "match_affected" && strings.Contains(w.Message, "Match") {
				hasMatch = true
			}
		}
		if hasProxyJump || !hasMatch {
			t.Fatalf("expected Match warning and no proxy_jump warning, got %+v", env.Warnings)
		}
	}

	// Verify Match exec sentinel was NEVER executed.
	if _, err := os.Stat(sentinel); !os.IsNotExist(err) {
		t.Fatalf("Match exec sentinel should never exist")
	}

	// 2. Multi-host text output (EN + ZH, color vs NO_COLOR).
	outEN, diagEN, codeEN := runCheckTest([]string{"check", "h-open", "h-timeout", "h-refused", "--timeout", "80ms"}, home, map[string]string{
		"SSHC_LANG": "en",
		"NO_COLOR":  "1",
	}, mixedDial)
	if codeEN != 10 || strings.Contains(outEN+diagEN, "\x1b") {
		t.Fatalf("EN text: code=%d out=%q diag=%q", codeEN, outEN, diagEN)
	}
	for _, want := range []string{"ALIAS", "TARGET", "STATUS", "TIME", "h-open", "(knock configured)", "(via jump:", "2 of 3 unreachable"} {
		if !strings.Contains(outEN, want) {
			t.Fatalf("EN text missing %q:\n%s", want, outEN)
		}
	}
	if !strings.Contains(diagEN, "Match") {
		t.Fatalf("EN stderr missing Match warning:\n%s", diagEN)
	}
	// Verify order: h-open appears before h-timeout which appears before h-refused.
	idxOpen := strings.Index(outEN, "h-open")
	idxTimeout := strings.Index(outEN, "h-timeout")
	idxRefused := strings.Index(outEN, "h-refused")
	if !(idxOpen < idxTimeout && idxTimeout < idxRefused) {
		t.Fatalf("text output did not preserve input order:\n%s", outEN)
	}

	// ZH text output with color enabled.
	outZH, diagZH, codeZH := runCheckTest([]string{"check", "h-open", "h-timeout", "--timeout", "80ms", "--color=always"}, home, map[string]string{
		"SSHC_LANG": "zh-CN",
		"NO_COLOR":  "",
	}, mixedDial)
	if codeZH != 10 || !strings.Contains(outZH, "\x1b") {
		t.Fatalf("ZH colored text: code=%d out=%q diag=%q", codeZH, outZH, diagZH)
	}
	plainZH := ui.StripANSI(outZH)
	for _, want := range []string{"别名", "目标", "状态", "耗时", "已设敲门", "2 台中有 1 台不可达"} {
		if !strings.Contains(plainZH, want) {
			t.Fatalf("ZH text missing %q:\n%s", want, plainZH)
		}
	}
	if !strings.Contains(ui.StripANSI(diagZH), "Match") {
		t.Fatalf("ZH stderr missing Match warning:\n%s", diagZH)
	}
}

func TestCheckNamedPortAndExplicitConfig(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	altPath := filepath.Join(home, "custom config")
	if err := os.WriteFile(altPath, []byte("Host svc-https\n    HostName 10.0.1.50\n    Port https\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var gotAddr string
	out, diag, code := runCheckTest([]string{"--config", altPath, "check", "svc-https", "--json"}, home, nil, func(_ context.Context, _, addr string) (net.Conn, error) {
		gotAddr = addr
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	})
	if code != 0 || diag != "" || gotAddr != "10.0.1.50:443" || !strings.Contains(out, `"port":443`) {
		t.Fatalf("named port + --config: code=%d addr=%q out=%q diag=%q", code, gotAddr, out, diag)
	}
}

func TestCheckMergesConfigWarningsIntoJSONEnvelope(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	writeSSHConfig(t, home, "Host web-1\n    HostName 10.0.1.10\n")
	writeConfigTOML(t, home, "color = \"red\"\nunknown_setting = true\n")

	openDial := func(_ context.Context, _, _ string) (net.Conn, error) {
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	}

	// JSON mode merges config.toml warnings into top-level warnings with empty stderr.
	out, diag, code := runCheckTest([]string{"check", "web-1", "--json"}, home, map[string]string{
		"XDG_CONFIG_HOME": "",
		"SSHC_LANG":       "en",
	}, openDial)
	if code != 0 || diag != "" {
		t.Fatalf("check --json with config warnings: code=%d out=%q diag=%q", code, out, diag)
	}
	var env schema.Envelope[schema.CheckData]
	if err := json.Unmarshal([]byte(out), &env); err != nil {
		t.Fatalf("invalid check json %q: %v", out, err)
	}
	var hasColor, hasUnknown bool
	for _, w := range env.Warnings {
		if w.Code == "invalid_value" && strings.Contains(w.Message, "color") {
			hasColor = true
		}
		if w.Code == "unknown_key" && strings.Contains(w.Message, "unknown_setting") {
			hasUnknown = true
		}
	}
	if len(env.Warnings) < 2 || !hasColor || !hasUnknown {
		t.Fatalf("expected merged structured config warnings in check JSON envelope, got %+v", env.Warnings)
	}

	// Text mode emits config warnings to stderr once without breaking normal output.
	outText, diagText, codeText := runCheckTest([]string{"check", "web-1"}, home, map[string]string{
		"XDG_CONFIG_HOME": "",
		"SSHC_LANG":       "zh-CN",
	}, openDial)
	if codeText != 0 || !strings.Contains(outText, "10.0.1.10:22") || !strings.Contains(diagText, "color") || !strings.Contains(diagText, "unknown_setting") {
		t.Fatalf("check text with config warnings: code=%d out=%q diag=%q", codeText, outText, diagText)
	}
}

func TestCheckCaseInsensitiveAndLegacyTagGroupFilters(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	cfgText := strings.Join([]string{
		`# sshc: tags=Prod,db group="Work Team"`,
		"Host db-main",
		"    HostName 10.0.0.10",
		"    Port 2222",
		"# sshc: tags=PROD,Web group=Work",
		"Host web-1",
		"    HostName 10.0.0.11",
		"Host *",
		"    User fallback",
		"",
	}, "\n")
	cfgPath := writeSSHConfig(t, home, cfgText)
	beforeBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}

	openDial := func(_ context.Context, _, _ string) (net.Conn, error) {
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	}

	// Case-insensitive tag intersection: --tag PROD --tag DB matches db-main only.
	out, diag, code := runCheckTest([]string{"check", "--tag", "PROD", "--tag", "DB", "--json"}, home, nil, openDial)
	if code != 0 || diag != "" || !strings.Contains(out, `"alias":"db-main"`) || strings.Contains(out, `"alias":"web-1"`) {
		t.Fatalf("check --tag PROD --tag DB: code=%d out=%q diag=%q", code, out, diag)
	}

	// Case-insensitive legacy group with spaces: --group "work team" matches db-main.
	out, diag, code = runCheckTest([]string{"check", "--group", "work team", "--json"}, home, nil, openDial)
	if code != 0 || diag != "" || !strings.Contains(out, `"alias":"db-main"`) || strings.Contains(out, `"alias":"web-1"`) {
		t.Fatalf("check --group work team: code=%d out=%q diag=%q", code, out, diag)
	}

	// Combined case-insensitive --tag + --group matches web-1 only.
	out, diag, code = runCheckTest([]string{"check", "--tag", "prod", "--group", "WORK", "--json"}, home, nil, openDial)
	if code != 0 || diag != "" || !strings.Contains(out, `"alias":"web-1"`) || strings.Contains(out, `"alias":"db-main"`) {
		t.Fatalf("check --tag prod --group WORK: code=%d out=%q diag=%q", code, out, diag)
	}

	afterBytes, err := os.ReadFile(cfgPath)
	if err != nil || !bytes.Equal(beforeBytes, afterBytes) {
		t.Fatalf("check modified config file")
	}
}

func TestCheckProxyJumpFirstHopRealListenerBilingualAndCycles(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	openPort, closeLn := startLocalTCPListener(t)
	defer closeLn()
	refusedPort := closedLocalTCPPort(t)

	cfgBody := strings.Join([]string{
		"# sshc: knock=tcp:7000",
		"Host web-1",
		"    HostName 10.10.0.5",
		"    Port 2200",
		"    ProxyJump bastion",
		"",
		"Host bastion",
		"    HostName 127.0.0.1",
		fmt.Sprintf("    Port %d", openPort),
		"",
		"Host app-1",
		"    HostName 10.20.0.8",
		"    ProxyJump mid",
		"",
		"Host mid",
		"    HostName 10.20.0.2",
		"    ProxyJump edge",
		"",
		"Host edge",
		"    HostName 203.0.113.10",
		"    Port 2222",
		"",
		"Host comma-1",
		"    HostName 10.30.0.9",
		"    ProxyJump edge,mid",
		"",
		"Host bad-jump",
		"    HostName 10.40.0.1",
		"    ProxyJump missing-hop",
		"",
		"Host loop-a",
		"    HostName 10.50.0.1",
		"    ProxyJump loop-b",
		"",
		"Host loop-b",
		"    HostName 127.0.0.1",
		fmt.Sprintf("    Port %d", refusedPort),
		"    ProxyJump loop-a",
		"",
	}, "\r\n")
	cfgPath := writeSSHConfig(t, home, cfgBody)

	// 1. Real local TCP listener: web-1 probes bastion (127.0.0.1:<openPort>), NOT 10.10.0.5:2200 -> exit 0!
	for _, tc := range []struct {
		lang     string
		wantJump string
		wantKnk  string
	}{
		{"en", "(via jump: bastion)", "(knock configured)"},
		{"zh-CN", "（经跳板：bastion）", "（已设敲门）"},
	} {
		out, diag, code := runCheckTest([]string{"check", "web-1"}, home, map[string]string{"SSHC_LANG": tc.lang}, nil)
		wantAddr := fmt.Sprintf("127.0.0.1:%d", openPort)
		if code != 0 || diag != "" || !strings.Contains(out, wantAddr) || strings.Contains(out, "10.10.0.5") ||
			!strings.Contains(out, tc.wantJump) || !strings.Contains(out, tc.wantKnk) {
			t.Fatalf("single jumped check (%s): code=%d diag=%q out=%q", tc.lang, code, diag, out)
		}
	}

	// 2. Multi-hop nested & comma chains both dial outermost entry hop edge (203.0.113.10:2222).
	var mu sync.Mutex
	var dialed []string
	recordDial := func(_ context.Context, _, addr string) (net.Conn, error) {
		mu.Lock()
		dialed = append(dialed, addr)
		mu.Unlock()
		if strings.HasPrefix(addr, "missing-hop:") {
			return nil, &net.DNSError{Err: "no such host", Name: "missing-hop", IsNotFound: true}
		}
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	}
	out, diag, code := runCheckTest([]string{"check", "app-1", "comma-1", "--json"}, home, nil, recordDial)
	if code != 0 || diag != "" {
		t.Fatalf("multi-hop check: code=%d diag=%q out=%q", code, diag, out)
	}
	var env schema.Envelope[schema.CheckData]
	if err := json.Unmarshal([]byte(out), &env); err != nil || !env.OK || env.Data == nil || len(env.Data.Results) != 2 {
		t.Fatalf("multi-hop json invalid: err=%v out=%q", err, out)
	}
	for _, r := range env.Data.Results {
		if r.Host != "203.0.113.10" || r.Port != 2222 || !r.ViaJump || r.JumpHost == nil || *r.JumpHost != "edge" {
			t.Fatalf("expected outermost hop edge 203.0.113.10:2222, got %+v", r)
		}
	}
	for _, d := range dialed {
		if d != "203.0.113.10:2222" {
			t.Fatalf("unexpected direct dial target %q (should only dial edge)", d)
		}
	}

	// 3. Missing jump alias -> dns_error, exit 10 (NOT exit 1).
	out, diag, code = runCheckTest([]string{"check", "bad-jump", "--json"}, home, nil, recordDial)
	if code != 10 || diag != "" {
		t.Fatalf("bad-jump check: code=%d diag=%q out=%q", code, diag, out)
	}
	var badEnv schema.Envelope[schema.CheckData]
	if err := json.Unmarshal([]byte(out), &badEnv); err != nil || !badEnv.OK || len(badEnv.Data.Results) != 1 ||
		badEnv.Data.Results[0].Host != "missing-hop" || badEnv.Data.Results[0].Port != 22 ||
		!badEnv.Data.Results[0].ViaJump || badEnv.Data.Results[0].Status != "dns_error" {
		t.Fatalf("unexpected bad-jump json: %+v", badEnv)
	}

	// 4. Cyclic jump -> emits jump_cycle warning, falls back to loop-b (refusedPort -> exit 10, NOT exit 1).
	out, diag, code = runCheckTest([]string{"check", "loop-a", "--json"}, home, map[string]string{"SSHC_LANG": "zh-CN"}, nil)
	if code != 10 || diag != "" {
		t.Fatalf("cycle check: code=%d diag=%q out=%q", code, diag, out)
	}
	var cycEnv schema.Envelope[schema.CheckData]
	if err := json.Unmarshal([]byte(out), &cycEnv); err != nil || !cycEnv.OK || len(cycEnv.Data.Results) != 1 ||
		cycEnv.Data.Results[0].Host != "127.0.0.1" || cycEnv.Data.Results[0].Port != refusedPort ||
		!cycEnv.Data.Results[0].ViaJump || cycEnv.Data.Results[0].JumpHost == nil || *cycEnv.Data.Results[0].JumpHost != "loop-b" ||
		len(cycEnv.Warnings) != 1 || cycEnv.Warnings[0].Code != "jump_cycle" {
		t.Fatalf("unexpected cycle check json: %+v", cycEnv)
	}

	// 5. Multi-host ZH text output shows 经跳板.
	outZH, _, codeZH := runCheckTest([]string{"check", "web-1", "app-1"}, home, map[string]string{"SSHC_LANG": "zh-CN"}, recordDial)
	if codeZH != 0 || !strings.Contains(outZH, "（经跳板：bastion）") || !strings.Contains(outZH, "（经跳板：edge）") {
		t.Fatalf("multi-host ZH check: code=%d out=%q", codeZH, outZH)
	}

	// 6. Read-only byte invariance (CRLF untouched).
	if after, err := os.ReadFile(cfgPath); err != nil || string(after) != cfgBody {
		t.Fatalf("check modified CRLF config file")
	}
}
