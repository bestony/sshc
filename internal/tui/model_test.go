package tui

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/bestony/sshc/internal/netprobe"
	"github.com/bestony/sshc/internal/ui"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/muesli/termenv"
)

func english(en, zh string) string { return en }
func chinese(en, zh string) string { return zh }
func testModel(l localize) *model {
	return newModel(l, ui.NewThemeWithProfile(io.Discard, termenv.Ascii))
}
func TestBrowse(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	rows, err := readHosts("")
	if err != nil || len(rows) != 0 {
		t.Fatal(rows, err)
	}
	dir := filepath.Join(home, ".ssh")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"config": "Include extra\nHost a b c d\nHost * !excluded\n", "extra": "Host prod-web\n  HostName sample.org\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	rows, err = readHosts("")
	if err != nil || len(rows) != 5 {
		t.Fatal(rows, err)
	}
	for _, query := range []string{"pweb", "sorg"} {
		matched := filter(rows, query)
		if len(matched) != 1 || matched[0].alias != "prod-web" {
			t.Fatal(query, matched)
		}
	}
	for _, l := range []localize{english, chinese} {
		m := testModel(l)
		m.Update(loaded{})
		if !strings.Contains(m.View(), l("No hosts configured", "尚未配置主机")) {
			t.Fatal(m.View())
		}
		m.resize(40, 11)
		m.Update(loaded{hosts: rows})
		m.Update(tea.KeyMsg{Type: tea.KeyRight})
		if m.hosts.Paginator.Page != 1 {
			t.Fatal("page", m.View())
		}
		m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("/")})
		m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("zzz")})
		m.Update(tea.WindowSizeMsg{Width: 25, Height: 12})
		if !strings.Contains(m.View(), l("No matching hosts", "没有匹配的主机")) || !strings.Contains(m.View(), "zzz") || strings.Contains(m.View(), "\x1b") {
			t.Fatal(m.View())
		}
		m.Update(tea.KeyMsg{Type: tea.KeyEsc})
		if len(m.hosts.Items()) != len(rows) || m.hosts.Index() != 0 {
			t.Fatal(m.View())
		}
	}
}
func TestDraft(t *testing.T) {
	d := draft{alias: "demo", address: "example.org", port: "2222"}
	if got := d.preview(); got != "Host demo\n    HostName example.org\n    Port 2222" {
		t.Fatal(got)
	}
	for _, l := range []localize{english, chinese} {
		m := testModel(l)
		m.loading = false
		m.draft = &d
		if !strings.Contains(m.View(), l("Preview (not saved)", "配置预览（未保存）")) {
			t.Fatal(m.View())
		}
		m.Update(tea.KeyMsg{Type: tea.KeyEnter})
		if m.draft != nil || len(m.all) != 0 {
			t.Fatal("preview persisted")
		}
		m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("a")})
		m.Update(tea.KeyMsg{Type: tea.KeyEsc})
		if m.draft != nil || m.form != nil {
			t.Fatal("cancel retained form")
		}
		for _, pair := range [][2]string{{"Host", ""}, {"Host", "web*"}, {"HostName", ""}, {"User", "x\ny"}, {"Host", "two words"}, {"Port", "0"}, {"Port", "65536"}} {
			if validateField(pair[0], pair[1], l) == nil {
				t.Fatal(pair)
			}
		}
		for _, port := range []string{"1", "65535", ""} {
			if err := validateField("Port", port, l); err != nil {
				t.Fatal(err)
			}
		}
	}
	if !slices.Equal(filter([]host{{alias: "prod1"}, {alias: "prod2"}}, "prd"), []host{{alias: "prod1"}, {alias: "prod2"}}) {
		t.Fatal("unstable ranking")
	}
}

func TestConnectionSelection(t *testing.T) {
	m := testModel(english)
	m.loading = false
	enter := tea.KeyMsg{Type: tea.KeyEnter}
	if _, cmd := m.Update(enter); cmd != nil {
		t.Fatal("empty selection launched")
	}
	m.config = filepath.Join(t.TempDir(), "config")
	if e := os.WriteFile(m.config, []byte("Host db\nHost db\n"), 0600); e != nil {
		t.Fatal(e)
	}
	m.Update(loaded{hosts: []host{{alias: "db"}}})
	m.search.Focus()
	m.Update(enter)
	if m.status != "" || m.search.Focused() {
		t.Fatal(m.View())
	}
	_, cmd := m.Update(enter)
	if cmd != nil || !strings.Contains(m.status, ":1") || !strings.Contains(m.status, ":2") {
		t.Fatal(m.status)
	}
	_, cmd = m.Update(connectionEnded{})
	if cmd == nil || !strings.Contains(m.status, "status 0") {
		t.Fatal(m.status)
	}
}

func runBatchCmd(cmd tea.Cmd) []tea.Msg {
	if cmd == nil {
		return nil
	}
	msg := cmd()
	if batch, ok := msg.(tea.BatchMsg); ok {
		var out []tea.Msg
		for _, sub := range batch {
			if sub != nil {
				out = append(out, sub())
			}
		}
		return out
	}
	return []tea.Msg{msg}
}

func TestTUIPortCheckAndStatusDots(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	sshDir := filepath.Join(home, ".ssh")
	if err := os.Mkdir(sshDir, 0700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(sshDir, "config")
	cfgBytes := []byte(strings.Join([]string{
		"# sshc: tags=prod knock=tcp:7000,udp:8000",
		"Host web-1",
		"    HostName 10.0.1.11",
		"    Port 22",
		"Host web-2",
		"    HostName 10.0.1.12",
		"    Port 2222",
		"Host db-main",
		"    HostName db.internal",
		"    Port 5432",
		"",
	}, "\n"))
	if err := os.WriteFile(cfgPath, cfgBytes, 0600); err != nil {
		t.Fatal(err)
	}

	rows, err := readHosts("")
	if err != nil || len(rows) != 3 {
		t.Fatalf("readHosts = %+v, err=%v", rows, err)
	}
	if !rows[0].knockConfigured || rows[1].knockConfigured {
		t.Fatalf("expected knockConfigured only on web-1: %+v", rows)
	}

	for _, tc := range []struct {
		name    string
		l       localize
		profile termenv.Profile
	}{
		{"en_color", english, termenv.ANSI},
		{"en_plain", english, termenv.Ascii},
		{"zh_color", chinese, termenv.ANSI},
		{"zh_plain", chinese, termenv.Ascii},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newModel(tc.l, ui.NewThemeWithProfile(io.Discard, tc.profile))
			m.resize(100, 24)
			var probedAliases []string
			m.probeFn = func(_ context.Context, targets []netprobe.Target) []netprobe.Result {
				probedAliases = nil
				res := make([]netprobe.Result, 0, len(targets))
				for _, tgt := range targets {
					probedAliases = append(probedAliases, tgt.Alias)
					switch tgt.Alias {
					case "web-1":
						res = append(res, netprobe.Result{Alias: tgt.Alias, Host: tgt.Host, Port: tgt.Port, Status: netprobe.StatusOpen, LatencyMS: 12, KnockConfigured: tgt.KnockConfigured})
					case "web-2":
						msg := "no response within 3s"
						res = append(res, netprobe.Result{Alias: tgt.Alias, Host: tgt.Host, Port: tgt.Port, Status: netprobe.StatusTimeout, LatencyMS: 2000, Error: &msg})
					default:
						msg := "connection refused"
						res = append(res, netprobe.Result{Alias: tgt.Alias, Host: tgt.Host, Port: tgt.Port, Status: netprobe.StatusRefused, LatencyMS: 4, Error: &msg})
					}
				}
				return res
			}
			m.Update(loaded{hosts: rows})

			// Filter to only "web" so db-main is NOT probed when pressing c.
			m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("/")})
			for _, r := range "web" {
				m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
			}
			m.Update(tea.KeyMsg{Type: tea.KeyEnter})

			_, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("c")})
			if !m.checking || cmd == nil {
				t.Fatalf("expected active port check command")
			}
			for _, msg := range runBatchCmd(cmd) {
				if done, ok := msg.(checkDone); ok {
					m.Update(done)
				}
			}
			if !slices.Equal(probedAliases, []string{"web-1", "web-2"}) {
				t.Fatalf("probedAliases = %v, want [web-1 web-2]", probedAliases)
			}

			view := m.View()
			if tc.profile == termenv.Ascii && strings.Contains(view, "\x1b") {
				t.Fatalf("plain mode emitted ANSI: %q", view)
			}
			if tc.profile == termenv.ANSI && !strings.Contains(view, "\x1b") {
				t.Fatalf("color mode missing ANSI: %q", view)
			}
			plain := ui.StripANSI(view)
			for _, want := range []string{
				"●", "○",
				"open (12ms)",
				tc.l("c check", "c 检查端口"),
				tc.l("knock configured", "已设敲门"),
			} {
				if !strings.Contains(plain, want) {
					t.Fatalf("view missing %q:\n%s", want, plain)
				}
			}

			// Clear search and check all visible including refused (×).
			m.Update(tea.KeyMsg{Type: tea.KeyEsc})
			_, cmd = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("c")})
			for _, msg := range runBatchCmd(cmd) {
				if done, ok := msg.(checkDone); ok {
					m.Update(done)
				}
			}
			if !strings.Contains(ui.StripANSI(m.View()), "×") {
				t.Fatalf("expected refused status symbol ×:\n%s", ui.StripANSI(m.View()))
			}
		})
	}

	// Verify zero file writes.
	after, err := os.ReadFile(cfgPath)
	if err != nil || !bytes.Equal(after, cfgBytes) {
		t.Fatalf("TUI port check modified config: err=%v", err)
	}
}

func TestTUIPortCheckEdgeCasesAndCancellation(t *testing.T) {
	t.Parallel()

	var probeCalls atomic.Int32
	m := testModel(english)
	m.probeFn = func(_ context.Context, targets []netprobe.Target) []netprobe.Result {
		probeCalls.Add(1)
		return nil
	}

	// 1. Empty list: pressing c starts no probe.
	m.Update(loaded{hosts: nil})
	if _, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("c")}); cmd != nil || m.checking {
		t.Fatalf("empty list should not start check")
	}

	// 2. Load hosts, then filter to zero matches: pressing c starts no probe.
	sample := []host{{alias: "web-1", rawHost: "127.0.0.1", address: "127.0.0.1", port: "22", portNum: 22}}
	m.Update(loaded{hosts: sample})
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("/")})
	// Typing 'c' in search input updates query and does NOT trigger check.
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("c")})
	if m.search.Value() != "c" || m.checking {
		t.Fatalf("search input failed to capture 'c': val=%q checking=%v", m.search.Value(), m.checking)
	}
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if len(m.hosts.Items()) != 0 {
		t.Fatalf("expected zero matches for query 'c'")
	}
	if _, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("c")}); cmd != nil || m.checking {
		t.Fatalf("zero matches should not start check")
	}

	// 3. In add-host form and preview page, pressing c must not start check.
	m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("a")})
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("c")})
	if m.checking {
		t.Fatalf("form mode should not start check")
	}
	m.form = nil // preview page
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("c")})
	if m.checking {
		t.Fatalf("preview mode should not start check")
	}
	m.draft = nil

	if probeCalls.Load() != 0 {
		t.Fatalf("expected 0 probe calls so far, got %d", probeCalls.Load())
	}

	// 4. Repeated c cancels prior batch and ignores stale checkDone.
	var firstCanceled, secondCanceled atomic.Bool
	m.probeFn = func(ctx context.Context, targets []netprobe.Target) []netprobe.Result {
		return []netprobe.Result{{Alias: targets[0].Alias, Status: netprobe.StatusOpen}}
	}
	_, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("c")})
	gen1 := m.checkGen
	prevCancel := m.checkCancel
	m.checkCancel = func() {
		firstCanceled.Store(true)
		if prevCancel != nil {
			prevCancel()
		}
	}

	// Second press supersedes gen1 and cancels it.
	_, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("c")})
	gen2 := m.checkGen
	if !firstCanceled.Load() || gen2 != gen1+1 {
		t.Fatalf("second c did not supersede first: canceled=%v gen1=%d gen2=%d", firstCanceled.Load(), gen1, gen2)
	}
	prevCancel2 := m.checkCancel
	m.checkCancel = func() {
		secondCanceled.Store(true)
		if prevCancel2 != nil {
			prevCancel2()
		}
	}

	// Delivering stale gen1 result must be ignored.
	m.Update(checkDone{gen: gen1, results: []netprobe.Result{{Alias: "web-1", Status: netprobe.StatusRefused}}})
	if _, exists := m.checks["web-1"]; exists || !m.checking {
		t.Fatalf("stale gen1 result was not ignored: checks=%+v checking=%v", m.checks, m.checking)
	}

	// Pressing q cancels in-flight gen2.
	_, quitCmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("q")})
	if !secondCanceled.Load() || m.checking || quitCmd == nil {
		t.Fatalf("q did not cancel in-flight check: canceled=%v checking=%v", secondCanceled.Load(), m.checking)
	}

	// Delivering valid gen2 after starting fresh check updates results; Ctrl+C also cancels.
	_, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("c")})
	gen3 := m.checkGen
	var thirdCanceled atomic.Bool
	prevCancel3 := m.checkCancel
	m.checkCancel = func() {
		thirdCanceled.Store(true)
		if prevCancel3 != nil {
			prevCancel3()
		}
	}
	_, ctrlCCmd := m.Update(tea.KeyMsg{Type: tea.KeyCtrlC})
	if !thirdCanceled.Load() || ctrlCCmd == nil {
		t.Fatalf("ctrl+c did not cancel in-flight check")
	}

	// Verify fresh gen4 completion stores result cleanly.
	_, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("c")})
	gen4 := m.checkGen
	if gen4 != gen3+1 {
		t.Fatalf("unexpected gen4=%d after gen3=%d", gen4, gen3)
	}
	m.Update(checkDone{gen: gen4, results: []netprobe.Result{{Alias: "web-1", Status: netprobe.StatusOpen, LatencyMS: 9}}})
	if got, ok := m.checks["web-1"]; !ok || got.Status != netprobe.StatusOpen || m.checking {
		t.Fatalf("gen4 result not stored: got=%+v ok=%v checking=%v", got, ok, m.checking)
	}
}

func TestTUINamedAndInvalidConfiguredPort(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(cfg, []byte("Host svc\n    HostName 10.0.1.50\n    Port https\nHost badport\n    HostName 10.0.1.51\n    Port not-a-port-99999\n"), 0600); err != nil {
		t.Fatal(err)
	}
	rows, err := readHosts(cfg)
	if err != nil || len(rows) != 2 {
		t.Fatalf("readHosts = %+v, err=%v", rows, err)
	}
	if rows[0].portNum != 443 || rows[0].portErr != "" {
		t.Fatalf("expected https -> 443, got %+v", rows[0])
	}
	if rows[1].portNum != 0 || rows[1].portErr == "" {
		t.Fatalf("expected invalid port error without fallback to 22, got %+v", rows[1])
	}

	m := testModel(english)
	var probed []netprobe.Target
	m.probeFn = func(_ context.Context, targets []netprobe.Target) []netprobe.Result {
		probed = append([]netprobe.Target(nil), targets...)
		return []netprobe.Result{{Alias: targets[0].Alias, Host: targets[0].Host, Port: targets[0].Port, Status: netprobe.StatusOpen, LatencyMS: 5}}
	}
	m.Update(loaded{hosts: rows})
	_, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("c")})
	for _, msg := range runBatchCmd(cmd) {
		if done, ok := msg.(checkDone); ok {
			m.Update(done)
		}
	}
	if len(probed) != 1 || probed[0].Alias != "svc" || probed[0].Port != 443 {
		t.Fatalf("unexpected probed targets: %+v", probed)
	}
	if got := m.checks["badport"]; got.Status != netprobe.StatusError || got.Error == nil {
		t.Fatalf("expected badport error status, got %+v", got)
	}
}
