package tui

import (
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/bestony/sshc/internal/hosts"
	"github.com/bestony/sshc/internal/sshconfig"
	"github.com/bestony/sshc/internal/ui"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/muesli/termenv"
)

func TestPickerOrderPrefilterAndTUIFilterParity(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(home, "match-exec-sentinel")
	mainCfg := strings.Join([]string{
		"Include extra",
		`# sshc: tags=Prod,web group="work team"`,
		"Host prod-web prod-api",
		"    HostName sample.org",
		"# sshc: tags=staging,qa group=ops",
		"Host qa-box",
		"    HostName 10.20.30.40",
		"Host * !excluded",
		"    User fallback",
		`Match exec "touch ` + filepath.ToSlash(sentinel) + `"`,
		"    User bad",
		"",
	}, "\n")
	extraCfg := strings.Join([]string{
		"# sshc: tags=db,prod group=data",
		"Host db-primary",
		"    HostName db.internal",
		"",
	}, "\n")
	if err := os.WriteFile(filepath.Join(sshDir, "config"), []byte(mainCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sshDir, "extra"), []byte(extraCfg), 0o600); err != nil {
		t.Fatal(err)
	}

	tree, err := sshconfig.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	cat := hosts.Index(tree)

	// 1. Unfiltered picker order matches ls (Include expansion order) and excludes pure pattern blocks.
	pickerRows := buildHostRows(tree, cat, hosts.Filter{}, false)
	lsRows := cat.FilteredRows(hosts.Context(), hosts.Filter{})
	var pickerAliases, lsAliases []string
	for _, r := range pickerRows {
		pickerAliases = append(pickerAliases, r.alias)
	}
	for _, r := range lsRows {
		lsAliases = append(lsAliases, r.Alias)
	}
	wantOrder := []string{"db-primary", "prod-web", "prod-api", "qa-box"}
	if !reflect.DeepEqual(pickerAliases, wantOrder) || !reflect.DeepEqual(pickerAliases, lsAliases) {
		t.Fatalf("order mismatch: picker=%v ls=%v want=%v", pickerAliases, lsAliases, wantOrder)
	}
	if _, err := os.Stat(sentinel); !os.IsNotExist(err) {
		t.Fatalf("Match exec was executed while building picker rows")
	}

	// 2. Fuzzy filter results match TUI's filter() identically across alias, HostName, and tags queries.
	tuiRows, _, err := readHosts("", hosts.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	for _, query := range []string{"", "pweb", "sorg", "10.20", "qa", "prod", "db", "zzz"} {
		wantFiltered := filter(tuiRows, query)
		pm := newPickerModel(english, ui.NewThemeWithProfile(io.Discard, termenv.Ascii), pickerRows, hosts.Filter{})
		if query != "" {
			pm.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(query)})
		}
		var gotAliases, wantAliases []string
		for _, r := range pm.filtered {
			gotAliases = append(gotAliases, r.alias)
		}
		for _, r := range wantFiltered {
			wantAliases = append(wantAliases, r.alias)
		}
		if !reflect.DeepEqual(gotAliases, wantAliases) {
			t.Fatalf("query %q mismatch: picker=%v tui=%v", query, gotAliases, wantAliases)
		}
	}

	// 3. Case-insensitive --tag intersection & --group pre-filtering (including legacy spaces).
	tagFiltered := buildHostRows(tree, cat, hosts.Filter{Tags: []string{"PROD", "WEB"}}, false)
	if len(tagFiltered) != 2 || tagFiltered[0].alias != "prod-web" || tagFiltered[1].alias != "prod-api" {
		t.Fatalf("tag pre-filter = %+v", tagFiltered)
	}
	groupFiltered := buildHostRows(tree, cat, hosts.Filter{Group: "WORK TEAM"}, false)
	if len(groupFiltered) != 2 || groupFiltered[0].alias != "prod-web" || groupFiltered[1].alias != "prod-api" {
		t.Fatalf("group pre-filter = %+v", groupFiltered)
	}
}

func TestPickerInteractionsCancelDuplicateAndNarrowView(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sshDir, "config"), []byte(
		"# sshc: tags=prod\nHost dup-box\n  HostName 10.0.0.1\nInclude extra\nHost qa-host\n  HostName qa.example.com\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sshDir, "extra"), []byte(
		"# sshc: tags=backup\nHost dup-box\n  HostName 10.0.0.2\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}
	tree, err := sshconfig.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	cat := hosts.Index(tree)
	rows := buildHostRows(tree, cat, hosts.Filter{}, false)
	if len(rows) != 3 {
		t.Fatalf("expected 3 rows (2 duplicate + 1 unique), got %d: %+v", len(rows), rows)
	}
	if !rows[0].ambiguous || !rows[1].ambiguous || rows[2].ambiguous {
		t.Fatalf("unexpected ambiguous flags: %+v", rows)
	}
	if rows[0].line != 2 || rows[1].line != 2 || rows[0].file == rows[1].file {
		t.Fatalf("expected distinct file:line for duplicates: [0]=%s:%d [1]=%s:%d", rows[0].file, rows[0].line, rows[1].file, rows[1].line)
	}

	// 1. Typing 'q' filters (does NOT quit), up/down selects, Enter confirms.
	asciiTheme := ui.NewThemeWithProfile(io.Discard, termenv.Ascii)
	pm := newPickerModel(english, asciiTheme, rows, hosts.Filter{})
	pm.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("q")})
	if pm.cancelled || len(pm.filtered) != 1 || pm.filtered[0].alias != "qa-host" {
		t.Fatalf("typing 'q' should filter to qa-host, cancelled=%v filtered=%+v", pm.cancelled, pm.filtered)
	}
	_, cmd := pm.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if cmd == nil || pm.selected != "qa-host" || pm.cancelled {
		t.Fatalf("enter on qa-host: selected=%q cancelled=%v cmd=%v", pm.selected, pm.cancelled, cmd)
	}

	// 2. Empty match ignores Enter; deleting characters restores candidates.
	pm2 := newPickerModel(chinese, asciiTheme, rows, hosts.Filter{})
	pm2.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("zzz")})
	if _, cmd := pm2.Update(tea.KeyMsg{Type: tea.KeyEnter}); cmd != nil || pm2.selected != "" {
		t.Fatalf("enter on empty match should be ignored: selected=%q cmd=%v", pm2.selected, cmd)
	}
	viewZH := pm2.View()
	if !strings.Contains(viewZH, "没有匹配的主机") || !strings.Contains(viewZH, "选择 SSH 主机") || strings.Contains(viewZH, "\x1b") {
		t.Fatalf("unexpected zh no-match colorless view:\n%s", viewZH)
	}
	for range 3 {
		pm2.Update(tea.KeyMsg{Type: tea.KeyBackspace})
	}
	if len(pm2.filtered) != 3 {
		t.Fatalf("expected candidates restored after backspace, got %d", len(pm2.filtered))
	}

	// 3. Down/Up selection chooses second entry (duplicate in extra) cleanly.
	pm2.Update(tea.KeyMsg{Type: tea.KeyDown})
	pm2.Update(tea.KeyMsg{Type: tea.KeyDown})
	pm2.Update(tea.KeyMsg{Type: tea.KeyUp})
	if h, ok := pm2.hosts.SelectedItem().(host); !ok || h.file != rows[1].file {
		t.Fatalf("expected second dup entry selected, got %#v", pm2.hosts.SelectedItem())
	}

	// 4. Esc and Ctrl-C cancel immediately even when filter query is non-empty.
	for _, key := range []tea.KeyMsg{{Type: tea.KeyEsc}, {Type: tea.KeyCtrlC}} {
		pmCancel := newPickerModel(english, asciiTheme, rows, hosts.Filter{})
		pmCancel.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("dup")})
		_, quitCmd := pmCancel.Update(key)
		if !pmCancel.cancelled || pmCancel.selected != "" || quitCmd == nil {
			t.Fatalf("key %v did not cancel immediately: cancelled=%v selected=%q cmd=%v", key, pmCancel.cancelled, pmCancel.selected, quitCmd)
		}
	}

	// 5. Duplicate aliases show distinct file:line locations, including on narrow terminals and colorless/colored modes.
	for _, width := range []int{90, 42} {
		pmView := newPickerModel(english, asciiTheme, rows, hosts.Filter{Tags: []string{"prod"}})
		pmView.Update(tea.WindowSizeMsg{Width: width, Height: 20})
		out := pmView.View()
		if strings.Contains(out, "\x1b") {
			t.Fatalf("colorless view contained ANSI escapes:\n%q", out)
		}
		if !strings.Contains(out, "~/.ssh/config:2") || !strings.Contains(out, "~/.ssh/extra:2") {
			t.Fatalf("width=%d missing duplicate file locations:\n%s", width, out)
		}
		if !strings.Contains(out, "> dup-box") {
			t.Fatalf("width=%d missing clear non-color selection mark:\n%s", width, out)
		}
	}

	// 6. Colored theme renders ANSI styling without corrupting text; control characters are sanitized.
	colorTheme := ui.NewThemeWithProfile(io.Discard, termenv.ANSI)
	dirtyRows := []host{{alias: "bad\x1b[31mhost", address: display("10.0\x07.1"), tags: []string{"prod"}}}
	pmColor := newPickerModel(english, colorTheme, dirtyRows, hosts.Filter{})
	coloredOut := pmColor.View()
	if !strings.Contains(coloredOut, "\x1b[") {
		t.Fatalf("expected ANSI sequences when color enabled")
	}
	if strings.Contains(coloredOut, "\x07") {
		t.Fatalf("control char was not sanitized in view")
	}
}
