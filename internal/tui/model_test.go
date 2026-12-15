package tui

import (
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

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
