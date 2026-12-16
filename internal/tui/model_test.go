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

	"github.com/bestony/sshc/internal/hosts"
	"github.com/bestony/sshc/internal/netprobe"
	"github.com/bestony/sshc/internal/settings"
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
	rows, total, err := readHosts("", hosts.Filter{})
	if err != nil || len(rows) != 0 || total != 0 {
		t.Fatal(rows, total, err)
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
	rows, total, err = readHosts("", hosts.Filter{})
	if err != nil || len(rows) != 5 || total != 5 {
		t.Fatal(rows, total, err)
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
		sel, ok := m.hosts.SelectedItem().(host)
		if !ok || sel.alias != rows[0].alias {
			t.Fatalf("after esc selected=%#v view=%s", m.hosts.SelectedItem(), m.View())
		}
	}
}
func TestDraft(t *testing.T) {
	for _, l := range []localize{english, chinese} {
		m := testModel(l)
		m.loading = false
		m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("a")})
		if m.mode != modeAdd || m.addEd == nil {
			t.Fatal("expected modeAdd")
		}
		m.Update(tea.KeyMsg{Type: tea.KeyEsc})
		if m.mode != modeBrowse || m.addEd != nil {
			t.Fatal("cancel retained form")
		}
	}
	got := filter([]host{{alias: "prod1"}, {alias: "prod2"}}, "prd")
	if len(got) != 2 || got[0].alias != "prod1" || got[1].alias != "prod2" {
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

	rows, _, err := readHosts("", hosts.Filter{})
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

	// 3. In add-host form and diff-confirm page, pressing c must not start check.
	m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("a")})
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("c")})
	if m.checking {
		t.Fatalf("form mode should not start check")
	}
	m.confirm = newDiffConfirm(&hosts.Plan{Command: "add", Alias: "demo", File: "config", After: []byte("Host demo\n")}, modeAdd, m.theme, m.width, m.height)
	m.mode = modeDiffConfirm
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("c")})
	if m.checking {
		t.Fatalf("confirm mode should not start check")
	}
	m.clearEditState()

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
	rows, _, err := readHosts(cfg, hosts.Filter{})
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

func TestTUIGroupingTagSearchAndInitialFilters(t *testing.T) {
	cfgDir := t.TempDir()
	cfgPath := filepath.Join(cfgDir, "config")
	cfgBytes := []byte(strings.Join([]string{
		`# sshc: tags=prod,api group="Work Team"`,
		"Host alpha-01",
		"    HostName 10.0.1.10",
		"    User deploy",
		`# sshc: tags=staging group="work team"`,
		"Host beta-02",
		"    HostName 10.0.1.20",
		"# sshc: tags=A,b,prod group=Ops",
		"Host gamma-03",
		"    HostName 10.0.2.30",
		"# sshc: tags=home",
		"Host solo-nas",
		"    HostName 192.168.1.5",
		"Host *",
		"    Port 22",
		"",
	}, "\n"))
	if err := os.WriteFile(cfgPath, cfgBytes, 0600); err != nil {
		t.Fatal(err)
	}

	// 1. Read all hosts, verify grouping order (named groups alphabetically, ungrouped at end)
	// and navigation skipping group headers.
	rows, total, err := readHosts(cfgPath, hosts.Filter{})
	if err != nil || len(rows) != 4 || total != 4 {
		t.Fatalf("readHosts all = %+v total=%d err=%v", rows, total, err)
	}

	for _, l := range []localize{english, chinese} {
		m := testModel(l)
		m.resize(100, 24)
		m.Update(loaded{hosts: rows, totalConfigured: total})

		items := m.hosts.Items()
		// Groups: Ops (gamma-03), Work Team (alpha-01, beta-02), Ungrouped (solo-nas) => 3 headers + 4 hosts = 7 items
		if len(items) != 7 {
			t.Fatalf("grouped items len = %d, want 7: %#v", len(items), items)
		}
		if hdr, ok := items[0].(groupHeader); !ok || hdr.name != "Ops" {
			t.Fatalf("first header = %#v, want Ops", items[0])
		}
		if hdr, ok := items[5].(groupHeader); !ok || hdr.name != l("Ungrouped", "未分组") {
			t.Fatalf("last header = %#v, want ungrouped", items[5])
		}

		// Initial selection skips header 0 and selects gamma-03.
		if h, ok := m.hosts.SelectedItem().(host); !ok || h.alias != "gamma-03" {
			t.Fatalf("initial selected = %#v, want gamma-03", m.hosts.SelectedItem())
		}
		// Pressing Up at first host stays on gamma-03 (never lands on header 0).
		m.Update(tea.KeyMsg{Type: tea.KeyUp})
		if h, ok := m.hosts.SelectedItem().(host); !ok || h.alias != "gamma-03" {
			t.Fatalf("after up at top = %#v, want gamma-03", m.hosts.SelectedItem())
		}
		// Pressing Down crosses into Work Team, skipping its header to land directly on alpha-01.
		m.Update(tea.KeyMsg{Type: tea.KeyDown})
		if h, ok := m.hosts.SelectedItem().(host); !ok || h.alias != "alpha-01" {
			t.Fatalf("after down across group = %#v, want alpha-01", m.hosts.SelectedItem())
		}
		// View shows group headers, details Tags & Group, and zero ANSI in plain mode.
		view := m.View()
		if strings.Contains(view, "\x1b") {
			t.Fatalf("plain mode emitted ANSI: %q", view)
		}
		for _, want := range []string{"▸ Ops", "▸ Work Team", "▸ " + l("Ungrouped", "未分组"), "prod,api", "Work Team"} {
			if !strings.Contains(view, want) {
				t.Fatalf("view missing %q:\n%s", want, view)
			}
		}

		// Acceptance #3: typing /prod matches hosts carrying tag "prod" (alpha-01, gamma-03)
		// even though neither alias nor HostName contains "prod".
		m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("/")})
		for _, r := range "prod" {
			m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
		}
		m.Update(tea.KeyMsg{Type: tea.KeyEnter})

		var visibleAliases []string
		for _, it := range m.hosts.Items() {
			if h, ok := it.(host); ok {
				visibleAliases = append(visibleAliases, h.alias)
			}
		}
		if !slices.Equal(visibleAliases, []string{"gamma-03", "alpha-01"}) {
			t.Fatalf("/prod matched aliases = %v, want [gamma-03 alpha-01]", visibleAliases)
		}
		// Empty group (Ungrouped) is hidden while filtered.
		if strings.Contains(m.View(), "▸ "+l("Ungrouped", "未分组")) {
			t.Fatalf("empty group should be hidden during /prod filter:\n%s", m.View())
		}
	}

	// 2. Startup --tag and --group pre-filtering (case-insensitive & legacy spaced group).
	preFiltered, total2, err := readHosts(cfgPath, hosts.Filter{Tags: []string{"a", "B"}, Group: "ops"})
	if err != nil || total2 != 4 || len(preFiltered) != 1 || preFiltered[0].alias != "gamma-03" {
		t.Fatalf("startup filter = %+v total=%d err=%v", preFiltered, total2, err)
	}
	legacyFiltered, _, err := readHosts(cfgPath, hosts.Filter{Group: "work team"})
	if err != nil || len(legacyFiltered) != 2 || legacyFiltered[0].alias != "alpha-01" || legacyFiltered[1].alias != "beta-02" {
		t.Fatalf("legacy group startup filter = %+v err=%v", legacyFiltered, err)
	}

	// Empty startup filter result shows "No matching hosts" rather than "No hosts configured".
	emptyFiltered, total3, err := readHosts(cfgPath, hosts.Filter{Tags: []string{"nonexistent"}})
	if err != nil || len(emptyFiltered) != 0 || total3 != 4 {
		t.Fatalf("empty startup filter = %+v total=%d err=%v", emptyFiltered, total3, err)
	}
	mEmpty := testModel(english)
	mEmpty.initialFilter = hosts.Filter{Tags: []string{"nonexistent"}}
	mEmpty.Update(loaded{hosts: emptyFiltered, totalConfigured: total3})
	viewEmpty := mEmpty.View()
	if !strings.Contains(viewEmpty, "No matching hosts") || !strings.Contains(viewEmpty, "[tag:nonexistent]") {
		t.Fatalf("empty startup filter view unexpected:\n%s", viewEmpty)
	}

	// Verify zero file writes.
	after, err := os.ReadFile(cfgPath)
	if err != nil || !bytes.Equal(after, cfgBytes) {
		t.Fatalf("TUI modified config file: %v", err)
	}
}

func TestTUIConnectUsesConfiguredSSHAndReportsMissingSetting(t *testing.T) {
	home := t.TempDir()
	cfgPath := filepath.Join(home, "config")
	if err := os.WriteFile(cfgPath, []byte("Host db\n  HostName db.internal\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	missingPath := filepath.Join(home, "missing-ssh")
	configToml := filepath.Join(home, "config.toml")

	for _, tc := range []struct {
		name string
		l    localize
	}{
		{"en", english},
		{"zh", chinese},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := testModel(tc.l)
			m.loading = false
			m.config = cfgPath
			m.sshSpec = settings.SSHSpec{Value: missingPath, Source: configToml, SourceType: settings.SourceFile}
			m.userHomeDir = func() (string, error) { return home, nil }
			m.Update(loaded{hosts: []host{{alias: "db"}}})

			_, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
			if cmd != nil {
				t.Fatalf("expected nil cmd when custom ssh is missing")
			}
			if !strings.Contains(m.status, missingPath) || !strings.Contains(m.status, "ssh") || !strings.Contains(m.status, "config.toml") {
				t.Fatalf("status = %q, want missing ssh path and config.toml attribution", m.status)
			}
		})
	}
}
