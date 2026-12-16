package tui

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/bestony/sshc/internal/hosts"
	"github.com/bestony/sshc/internal/netprobe"
	"github.com/bestony/sshc/internal/ui"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/muesli/termenv"
)

func setupTUIEnv(t *testing.T, files map[string]string) (home, sshDir, stateDir string) {
	t.Helper()
	home = t.TempDir()
	stateDir = filepath.Join(home, "state")
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_STATE_HOME", stateDir)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "cfg"))
	sshDir = filepath.Join(home, ".ssh")
	if len(files) > 0 {
		if err := os.MkdirAll(sshDir, 0700); err != nil {
			t.Fatal(err)
		}
		for name, content := range files {
			full := filepath.Join(sshDir, name)
			if err := os.MkdirAll(filepath.Dir(full), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(full, []byte(content), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	return home, sshDir, stateDir
}

func newLoadedModel(t *testing.T, l localize, profile termenv.Profile, config string) *model {
	t.Helper()
	m := newModel(l, ui.NewThemeWithProfile(io.Discard, profile))
	m.config = config
	m.resize(110, 32)
	msg := m.reload()
	m.Update(msg)
	if m.err != nil {
		t.Fatalf("reload failed: %v", m.err)
	}
	return m
}

func sendKeys(m *model, keys ...tea.KeyMsg) tea.Cmd {
	var last tea.Cmd
	for _, k := range keys {
		_, last = m.Update(k)
	}
	return last
}

func sendText(m *model, s string) {
	for _, r := range s {
		m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
	}
}

func keyRune(r rune) tea.KeyMsg { return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}} }
func keyEnter() tea.KeyMsg      { return tea.KeyMsg{Type: tea.KeyEnter} }
func keyEsc() tea.KeyMsg        { return tea.KeyMsg{Type: tea.KeyEsc} }
func keyTab() tea.KeyMsg        { return tea.KeyMsg{Type: tea.KeyTab} }
func keyUp() tea.KeyMsg         { return tea.KeyMsg{Type: tea.KeyUp} }
func keyDown() tea.KeyMsg       { return tea.KeyMsg{Type: tea.KeyDown} }
func keyCtrlS() tea.KeyMsg      { return tea.KeyMsg{Type: tea.KeyCtrlS} }
func keyCtrlC() tea.KeyMsg      { return tea.KeyMsg{Type: tea.KeyCtrlC} }
func runReload(m *model, c tea.Cmd) {
	if c == nil {
		return
	}
	if msg := c(); msg != nil {
		m.Update(msg)
	}
}

func backupJSONCount(t *testing.T, stateDir string) int {
	t.Helper()
	dir := filepath.Join(stateDir, "sshc", "backups")
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return 0
	}
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".json") {
			n++
		}
	}
	return n
}

func selectAlias(t *testing.T, m *model, alias string) {
	t.Helper()
	for i, item := range m.hosts.Items() {
		if h, ok := item.(host); ok && h.alias == alias {
			m.hosts.Select(i)
			return
		}
	}
	t.Fatalf("alias %q not found in list", alias)
}

// Task 4.1 — Scenario: 核对配置块
func TestTUIAddSave(t *testing.T) {
	// Build a default config with Host * at line 40 preceded by a comment.
	var prefixLines []string
	prefixLines = append(prefixLines, "Host base-1", "    HostName 10.0.0.1")
	for len(prefixLines) < 38 {
		prefixLines = append(prefixLines, "# filler comment")
	}
	prefixLines = append(prefixLines, "# default fallback prelude")
	prefixLines = append(prefixLines, "Host *", "    ServerAliveCountMax 3")
	initialCfg := strings.Join(prefixLines, "\n") + "\n"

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
			_, sshDir, stateDir := setupTUIEnv(t, map[string]string{"config": initialCfg})
			m := newLoadedModel(t, tc.l, tc.profile, "")

			sendKeys(m, keyRune('a'))
			if m.mode != modeAdd {
				t.Fatalf("expected modeAdd, got %v", m.mode)
			}
			// Fill Host=demo, HostName=example.org, leave User empty, Port=2222, leave IdentityFile empty, Tags=prod,web, Group=work
			sendText(m, "demo")
			sendKeys(m, keyEnter())
			sendText(m, "example.org")
			sendKeys(m, keyEnter()) // -> User (skip)
			sendKeys(m, keyEnter()) // -> Port
			sendText(m, "2222")
			sendKeys(m, keyEnter()) // -> IdentityFile (skip)
			sendKeys(m, keyEnter()) // -> Tags
			sendText(m, "prod,web")
			sendKeys(m, keyEnter()) // -> Group
			sendText(m, "work")
			sendKeys(m, keyEnter()) // -> [+ Add SSH option]

			// Add extra option ServerAliveInterval=30 via keyword completion
			sendKeys(m, keyEnter())
			sendText(m, "ServerAliveInt")
			sendKeys(m, keyTab(), keyEnter())
			sendText(m, "30")
			sendKeys(m, keyEnter())

			// Submit via Ctrl+S -> modeDiffConfirm
			sendKeys(m, keyCtrlS())
			if m.mode != modeDiffConfirm || m.confirm == nil {
				t.Fatalf("expected modeDiffConfirm, got mode=%v err=%q", m.mode, m.addEd.errMsg)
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
				"~/.ssh/config",
				"40",
				"+# sshc: tags=prod,web group=work",
				"+Host demo",
				"+    HostName example.org",
				"+    Port 2222",
				"+    ServerAliveInterval 30",
			} {
				if !strings.Contains(plain, want) {
					t.Fatalf("diff view missing %q:\n%s", want, plain)
				}
			}
			if strings.Contains(plain, "User ") {
				t.Fatalf("diff view unexpectedly included empty User:\n%s", plain)
			}

			// Confirm save with 'y'
			cmd := sendKeys(m, keyRune('y'))
			runReload(m, cmd)

			if m.mode != modeBrowse {
				t.Fatalf("expected modeBrowse after commit, got %v", m.mode)
			}
			afterBytes, err := os.ReadFile(filepath.Join(sshDir, "config"))
			if err != nil {
				t.Fatal(err)
			}
			after := string(afterBytes)
			idxDemo := strings.Index(after, "# sshc: tags=prod,web group=work\nHost demo\n    HostName example.org\n    Port 2222\n    ServerAliveInterval 30\n")
			idxStarPrelude := strings.Index(after, "# default fallback prelude\nHost *\n    ServerAliveCountMax 3\n")
			if idxDemo < 0 || idxStarPrelude < 0 || idxDemo >= idxStarPrelude {
				t.Fatalf("new block not inserted before Host * prelude:\n%s", after)
			}
			if backupJSONCount(t, stateDir) != 1 {
				t.Fatalf("expected 1 backup in XDG_STATE_HOME, got %d", backupJSONCount(t, stateDir))
			}
			// Selected host is demo and status contains success symbol ✓
			sel, ok := m.hosts.SelectedItem().(host)
			if !ok || sel.alias != "demo" {
				t.Fatalf("expected demo selected after reload, got %+v", sel)
			}
			if !strings.Contains(ui.StripANSI(m.status), ui.SymbolSuccess) {
				t.Fatalf("expected success status, got %q", m.status)
			}
		})
	}

	// Missing ~/.ssh/config and ~/.ssh auto-created on confirm, with undo recording BeforeExists=false.
	t.Run("missing_config_auto_created", func(t *testing.T) {
		_, sshDir, stateDir := setupTUIEnv(t, nil)
		m := newLoadedModel(t, english, termenv.Ascii, "")
		sendKeys(m, keyRune('a'))
		sendText(m, "first")
		sendKeys(m, keyEnter())
		sendText(m, "10.1.2.3")
		sendKeys(m, keyCtrlS())
		if m.mode != modeDiffConfirm || !strings.Contains(m.View(), "new file") {
			t.Fatalf("expected new file notice in diff confirm:\n%s", m.View())
		}
		cmd := sendKeys(m, keyRune('y'))
		runReload(m, cmd)

		cfgPath := filepath.Join(sshDir, "config")
		data, err := os.ReadFile(cfgPath)
		if err != nil || !strings.Contains(string(data), "Host first\n    HostName 10.1.2.3\n") {
			t.Fatalf("created config = %q err=%v", string(data), err)
		}
		if runtime.GOOS != "windows" {
			if st, err := os.Stat(sshDir); err != nil || st.Mode().Perm() != 0700 {
				t.Fatalf(".ssh mode = %v err=%v", st, err)
			}
			if st, err := os.Stat(cfgPath); err != nil || st.Mode().Perm() != 0600 {
				t.Fatalf("config mode = %v err=%v", st, err)
			}
		}
		if backupJSONCount(t, stateDir) != 1 {
			t.Fatalf("expected 1 backup")
		}
	})
}

// Task 4.2 — Scenario: 修正输入或取消
func TestTUIAddValidationAndCancel(t *testing.T) {
	cfg := "Include extra\nHost root-host\n    HostName 10.0.0.1\n"
	extra := "Host inc-host\n    HostName 10.0.0.2\n"
	_, sshDir, stateDir := setupTUIEnv(t, map[string]string{"config": cfg, "extra": extra})
	m := newLoadedModel(t, english, termenv.Ascii, "")

	sendKeys(m, keyRune('a'))
	// 1. Empty alias rejected while preserving HostName
	sendKeys(m, keyEnter())
	sendText(m, "valid.example.org")
	sendKeys(m, keyCtrlS())
	if m.mode != modeAdd || m.addEd.errMsg == "" || m.addEd.inputs[addFieldHostName].Value() != "valid.example.org" {
		t.Fatalf("empty alias did not fail or lost HostName: mode=%v err=%q hn=%q", m.mode, m.addEd.errMsg, m.addEd.inputs[addFieldHostName].Value())
	}

	// 2. Wildcard / space / negated / control-char alias rejected
	for _, badAlias := range []string{"web*", "!neg", "two words", "bad\nalias"} {
		m.addEd.inputs[addFieldAlias].SetValue(badAlias)
		sendKeys(m, keyCtrlS())
		if m.mode != modeAdd || m.addEd.errMsg == "" {
			t.Fatalf("expected rejection for alias %q", badAlias)
		}
	}

	// 3. Embedded newline paste rejected immediately
	m.addEd.setCursor(addFieldUser)
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("a\nb")})
	if m.addEd.errMsg == "" {
		t.Fatal("expected single-line error on newline paste")
	}

	// 4. Empty HostName, invalid Port, invalid Tags rejected
	m.addEd.inputs[addFieldAlias].SetValue("good-host")
	m.addEd.inputs[addFieldHostName].SetValue("")
	sendKeys(m, keyCtrlS())
	if m.mode != modeAdd || !strings.Contains(m.addEd.errMsg, "HostName") {
		t.Fatalf("expected HostName error, got %q", m.addEd.errMsg)
	}
	m.addEd.inputs[addFieldHostName].SetValue("10.0.0.9")

	for _, badPort := range []string{"0", "65536", "abc"} {
		m.addEd.inputs[addFieldPort].SetValue(badPort)
		sendKeys(m, keyCtrlS())
		if m.mode != modeAdd || !strings.Contains(m.addEd.errMsg, "Port") {
			t.Fatalf("expected Port error for %q, got %q", badPort, m.addEd.errMsg)
		}
	}
	m.addEd.inputs[addFieldPort].SetValue("2222")

	m.addEd.inputs[addFieldTags].SetValue("prod,,web")
	sendKeys(m, keyCtrlS())
	if m.mode != modeAdd || !strings.Contains(m.addEd.errMsg, "Tags") {
		t.Fatalf("expected Tags error, got %q", m.addEd.errMsg)
	}
	m.addEd.inputs[addFieldTags].SetValue("prod")

	// 5. Unknown / control SSH option rejected in picker
	m.addEd.setCursor(m.addEd.addOptionRow())
	sendKeys(m, keyEnter())
	for _, badKey := range []string{"Host", "Include", "Match", "UnknownOptionXYZ"} {
		m.addEd.picker.keyInput.SetValue(badKey)
		sendKeys(m, keyEnter())
		if m.addEd.picker.step != pickerStepKey || m.addEd.picker.errMsg == "" {
			t.Fatalf("expected option rejection for %q", badKey)
		}
	}
	sendKeys(m, keyEsc()) // exit picker

	// 6. Alias conflict with root or Include host rejected while keeping entered values
	for _, existing := range []string{"root-host", "inc-host"} {
		m.addEd.inputs[addFieldAlias].SetValue(existing)
		sendKeys(m, keyCtrlS())
		if m.mode != modeAdd || !strings.Contains(strings.ToLower(m.addEd.errMsg), "already exists") {
			t.Fatalf("expected host_exists for %q, got mode=%v err=%q", existing, m.mode, m.addEd.errMsg)
		}
		if m.addEd.inputs[addFieldPort].Value() != "2222" {
			t.Fatal("form inputs were not preserved after conflict")
		}
	}

	// 7. Fix alias -> reaches diff preview -> Esc cancels cleanly with zero writes
	m.addEd.inputs[addFieldAlias].SetValue("fresh-host")
	sendKeys(m, keyCtrlS())
	if m.mode != modeDiffConfirm {
		t.Fatalf("expected modeDiffConfirm after fix, got %v err=%q", m.mode, m.addEd.errMsg)
	}
	// Go back with 'b' keeps draft, then cancel from diff with Esc
	sendKeys(m, keyRune('b'))
	if m.mode != modeAdd || m.addEd.inputs[addFieldAlias].Value() != "fresh-host" {
		t.Fatal("back from diff lost form state")
	}
	sendKeys(m, keyCtrlS(), keyEsc())
	if m.mode != modeBrowse || m.addEd != nil || m.confirm != nil {
		t.Fatal("Esc in diff did not return cleanly to browse")
	}

	// 8. Ctrl+C in add form quits cleanly with zero writes
	sendKeys(m, keyRune('a'))
	sendText(m, "aborted")
	quitCmd := sendKeys(m, keyCtrlC())
	if quitCmd == nil {
		t.Fatal("expected quit cmd on Ctrl+C")
	}

	gotCfg, _ := os.ReadFile(filepath.Join(sshDir, "config"))
	gotExtra, _ := os.ReadFile(filepath.Join(sshDir, "extra"))
	if string(gotCfg) != cfg || string(gotExtra) != extra {
		t.Fatal("cancelled flows modified config files")
	}
	if _, err := os.Stat(stateDir); !os.IsNotExist(err) {
		t.Fatalf("cancelled flows created state dir: %v", err)
	}
}

// Task 4.3 — Scenario: 所有路径零写入
func TestTUIZeroWrite(t *testing.T) {
	home := t.TempDir()
	stateDir := filepath.Join(home, "state")
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_STATE_HOME", stateDir)
	t.Setenv("PATH", "") // no system ssh

	sshDir := filepath.Join(home, ".ssh")
	if err := os.Mkdir(sshDir, 0700); err != nil {
		t.Fatal(err)
	}
	sourceBody := "\ufeffInclude extra\r\nMatch exec \"exit 1\"\r\n"
	extraBody := "Host existing\n  HostName 127.0.0.1\n  Port 22\n"
	sourcePath := filepath.Join(sshDir, "source")
	extraPath := filepath.Join(sshDir, "extra")
	cfgPath := filepath.Join(sshDir, "config")
	if err := os.WriteFile(sourcePath, []byte(sourceBody), 0400); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(extraPath, []byte(extraBody), 0400); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(sourcePath, 0600)
		_ = os.Chmod(extraPath, 0600)
	})
	linked := false
	if err := os.Symlink(sourcePath, cfgPath); err == nil {
		linked = true
	} else {
		if err := os.WriteFile(cfgPath, []byte(sourceBody), 0400); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(cfgPath, 0600) })
	}

	// Browse, filter, check, open add form & cancel, open diff & cancel, and test read-only --config path.
	for _, cfgArg := range []string{"", cfgPath} {
		m := newLoadedModel(t, english, termenv.Ascii, cfgArg)
		m.probeFn = func(_ context.Context, targets []netprobe.Target) []netprobe.Result {
			return []netprobe.Result{{Alias: targets[0].Alias, Status: netprobe.StatusOpen, LatencyMS: 3}}
		}
		sendKeys(m, keyRune('/'))
		sendText(m, "exist")
		sendKeys(m, keyEnter())
		_, chkCmd := m.Update(keyRune('c'))
		for _, msg := range runBatchCmd(chkCmd) {
			if done, ok := msg.(checkDone); ok {
				m.Update(done)
			}
		}
		if cfgArg == "" {
			sendKeys(m, keyRune('a'))
			sendText(m, "tmp")
			sendKeys(m, keyEnter())
			sendText(m, "10.0.0.1")
			sendKeys(m, keyCtrlS(), keyEsc())
			sendKeys(m, keyRune('d'), keyEsc())
		} else {
			sendKeys(m, keyRune('a'), keyRune('e'), keyRune('d'), keyRune('u'))
		}
		sendKeys(m, keyRune('q'))
	}

	if got, _ := os.ReadFile(sourcePath); string(got) != sourceBody {
		t.Fatalf("source modified: %q", string(got))
	}
	if got, _ := os.ReadFile(extraPath); string(got) != extraBody {
		t.Fatalf("extra modified: %q", string(got))
	}
	if linked {
		if dst, err := os.Readlink(cfgPath); err != nil || dst != sourcePath {
			t.Fatalf("symlink changed: %q err=%v", dst, err)
		}
	}
	if _, err := os.Stat(stateDir); !os.IsNotExist(err) {
		t.Fatalf("state dir created on zero-write path: %v", err)
	}
}

// Task 4.4 — Scenario: 同一次会话组合修改、新增与删除选项
func TestTUIEditMultiOpRoundTrip(t *testing.T) {
	extraBefore := "\ufeff# sshc: tags=prod,db group=work\r\n" +
		"Host db-main\r\n" +
		"  HostName db.internal\r\n" +
		"  User admin\r\n" +
		"  Port 22  # keep comment\r\n" +
		"  IdentityFile ~/.ssh/id_a\r\n" +
		"  IdentityFile ~/.ssh/id_b\r\n" +
		"  Compression yes\r\n" +
		"  # keep indented comment\r\n" +
		"  UnknownOpt raw-val\r\n"
	_, sshDir, stateDir := setupTUIEnv(t, map[string]string{
		"config": "Include extra\n",
		"extra":  extraBefore,
	})
	extraPath := filepath.Join(sshDir, "extra")
	m := newLoadedModel(t, english, termenv.Ascii, "")
	// Fixture deliberately tests UTF-8 BOM + UnknownOpt lossless preservation; disable post-write ssh -G here.
	m.verifyOpts = hosts.VerifyOptions{Disabled: true}
	selectAlias(t, m, "db-main")

	// 1. No net change -> "No change", zero writes, zero backups.
	sendKeys(m, keyRune('e'), keyRune('s'))
	if m.mode != modeBrowse || !strings.Contains(ui.StripANSI(m.status), "No change") {
		t.Fatalf("expected No change on noop edit, mode=%v status=%q", m.mode, m.status)
	}
	if backupJSONCount(t, stateDir) != 0 {
		t.Fatal("noop edit created a backup")
	}

	// 2. Single session: edit Port -> 2223, autocomplete add ServerAliveInterval -> 60, enum pick ForwardAgent -> yes, delete Compression.
	sendKeys(m, keyRune('e'))
	if m.mode != modeEdit || m.editEd == nil {
		t.Fatalf("expected modeEdit, got %v", m.mode)
	}
	// Row 2 is Port (0=HostName, 1=User, 2=Port)
	sendKeys(m, keyDown(), keyDown(), keyEnter())
	m.editEd.picker.valInput.SetValue("2223")
	sendKeys(m, keyEnter())

	// Add ServerAliveInterval=60 via keyword completion
	sendKeys(m, keyRune('n'))
	sendText(m, "ServerAliveInt")
	sendKeys(m, keyTab(), keyEnter())
	sendText(m, "60")
	sendKeys(m, keyEnter())

	// Add ForwardAgent=yes via enum choice (sorted ["no", "yes"]: two downs select "yes")
	sendKeys(m, keyRune('n'))
	sendText(m, "ForwardAgent")
	sendKeys(m, keyEnter(), keyDown(), keyDown(), keyEnter())

	// Mark Compression (index 5) deleted with 'x'
	m.editEd.cursor = 5
	sendKeys(m, keyRune('x'))

	// Preview diff
	sendKeys(m, keyRune('s'))
	if m.mode != modeDiffConfirm || m.confirm == nil {
		t.Fatalf("expected modeDiffConfirm, got %v", m.mode)
	}
	diffView := ui.StripANSI(m.View())
	for _, want := range []string{
		"-  Port 22  # keep comment",
		"+  Port 2223  # keep comment",
		"-  Compression yes",
		"+  ServerAliveInterval 60",
		"+  ForwardAgent yes",
	} {
		if !strings.Contains(diffView, want) {
			t.Fatalf("edit diff missing %q:\n%s", want, diffView)
		}
	}

	// Confirm save -> single atomic commit & single backup
	cmd := sendKeys(m, keyRune('y'))
	runReload(m, cmd)

	wantAfter := "\ufeff# sshc: tags=prod,db group=work\r\n" +
		"Host db-main\r\n" +
		"  HostName db.internal\r\n" +
		"  User admin\r\n" +
		"  Port 2223  # keep comment\r\n" +
		"  IdentityFile ~/.ssh/id_a\r\n" +
		"  IdentityFile ~/.ssh/id_b\r\n" +
		"  # keep indented comment\r\n" +
		"  UnknownOpt raw-val\r\n" +
		"  ServerAliveInterval 60\r\n" +
		"  ForwardAgent yes\r\n"
	gotAfter, err := os.ReadFile(extraPath)
	if err != nil || string(gotAfter) != wantAfter {
		t.Fatalf("extra after edit mismatch:\ngot:  %q\nwant: %q", string(gotAfter), wantAfter)
	}
	if backupJSONCount(t, stateDir) != 1 {
		t.Fatalf("expected exactly 1 backup, got %d", backupJSONCount(t, stateDir))
	}
	sel := m.hosts.SelectedItem().(host)
	if sel.port != "2223" {
		t.Fatalf("reloaded host port = %q, want 2223", sel.port)
	}
}

// Task 4.5 — Scenario: 多别名块显式选择、歧义主机与非法值拦截
func TestTUIEditGuardsAndMultiAlias(t *testing.T) {
	// 1. Empty list / no-match list -> 'e' is no-op
	setupTUIEnv(t, nil)
	mEmpty := newLoadedModel(t, english, termenv.Ascii, "")
	sendKeys(mEmpty, keyRune('e'))
	if mEmpty.mode != modeBrowse || mEmpty.status != "" {
		t.Fatalf("empty list e triggered mode=%v status=%q", mEmpty.mode, mEmpty.status)
	}

	cfg := "Include extra\n" +
		"# sshc: tags=prod group=work desc=\"web tier\" knock=tcp:7000 auth=password x-id=42\n" +
		"Host web-1 web-2\n" +
		"    HostName 10.0.1.10\n" +
		"    Port 22\n" +
		"Host wild-1 web-*\n" +
		"    HostName 10.0.1.20\n" +
		"Host dup\n" +
		"    HostName 10.0.1.99\n"
	extra := "Host dup\n    HostName 10.0.1.100\n"
	_, sshDir, stateDir := setupTUIEnv(t, map[string]string{"config": cfg, "extra": extra})
	m := newLoadedModel(t, english, termenv.Ascii, "")

	// 2. Zero search matches -> 'e' is no-op
	sendKeys(m, keyRune('/'))
	sendText(m, "zzzz")
	sendKeys(m, keyEnter(), keyRune('e'))
	if m.mode != modeBrowse {
		t.Fatalf("no-match e entered mode %v", m.mode)
	}
	sendKeys(m, keyEsc())

	// 3. Ambiguous host rejected with all file:line locations
	selectAlias(t, m, "dup")
	sendKeys(m, keyRune('e'))
	if m.mode != modeBrowse || !strings.Contains(m.status, "config:8") || !strings.Contains(m.status, "extra:1") {
		t.Fatalf("ambiguous edit did not list both locations: mode=%v status=%q", m.mode, m.status)
	}

	// 4. Wildcard shared block disables split and explains why
	selectAlias(t, m, "wild-1")
	sendKeys(m, keyRune('e'))
	if m.mode != modeScopeSelect || m.scopeSel == nil || m.scopeSel.info.Splittable {
		t.Fatalf("expected non-splittable modeScopeSelect for wild-1")
	}
	scopeView := ui.StripANSI(m.View())
	if !strings.Contains(scopeView, "wildcard") || strings.Contains(scopeView, "Split this alias") {
		t.Fatalf("wildcard scope view unexpected:\n%s", scopeView)
	}
	sendKeys(m, keyEsc())

	// 5. Concrete multi-alias block -> choose Split -> only web-1 changes + organizational metadata copied
	selectAlias(t, m, "web-1")
	sendKeys(m, keyRune('e'))
	if m.mode != modeScopeSelect || !m.scopeSel.info.Splittable {
		t.Fatalf("expected splittable modeScopeSelect for web-1")
	}
	// First option is Split -> Enter
	sendKeys(m, keyEnter())
	if m.mode != modeEdit || !m.editEd.split {
		t.Fatalf("expected split modeEdit")
	}

	// Invalid values rejected inline inside edit picker (invalid Port, control keyword, inline comment)
	m.editEd.cursor = 1 // Port
	sendKeys(m, keyEnter())
	for _, bad := range []string{"0", "65536", "abc", "22 # comment"} {
		m.editEd.picker.valInput.SetValue(bad)
		sendKeys(m, keyEnter())
		if m.editEd.picker == nil || m.editEd.picker.errMsg == "" {
			t.Fatalf("expected inline error for Port=%q", bad)
		}
	}
	m.editEd.picker.valInput.SetValue("2222")
	sendKeys(m, keyEnter())

	// Control keyword rejected when adding option
	sendKeys(m, keyRune('n'))
	for _, ctrlKey := range []string{"Host", "Match", "Include", "IgnoreUnknown"} {
		m.editEd.picker.keyInput.SetValue(ctrlKey)
		sendKeys(m, keyEnter())
		if m.editEd.picker.step != pickerStepKey || m.editEd.picker.errMsg == "" {
			t.Fatalf("expected rejection for control keyword %q", ctrlKey)
		}
	}
	sendKeys(m, keyEsc()) // exit picker

	// Confirm split save
	sendKeys(m, keyRune('s'))
	cmd := sendKeys(m, keyRune('y'))
	runReload(m, cmd)

	afterBytes, _ := os.ReadFile(filepath.Join(sshDir, "config"))
	after := string(afterBytes)
	if !strings.Contains(after, "Host web-2\n    HostName 10.0.1.10\n    Port 22\n") {
		t.Fatalf("web-2 not preserved after split:\n%s", after)
	}
	if !strings.Contains(after, "# sshc: tags=prod group=work desc=\"web tier\" knock=tcp:7000\nHost web-1\n    HostName 10.0.1.10\n    Port 2222\n") {
		t.Fatalf("split web-1 block or metadata mismatch:\n%s", after)
	}
	if backupJSONCount(t, stateDir) != 1 {
		t.Fatalf("expected 1 backup after split save")
	}
}

// Task 4.6 — Scenario: 确认删除唯一主机与取消删除
func TestTUIDeleteConfirmAndCancel(t *testing.T) {
	extraBefore := "# ordinary comment before staging\n" +
		"# sshc: tags=old\n" +
		"# sshc: tags=staging group=qa\n" +
		"Host staging\n" +
		"    HostName 10.2.0.10\n" +
		"    Port 22\n" +
		"# sshc: tags=keep\n" +
		"Host keeper\n" +
		"    HostName 10.2.0.20\n"
	_, sshDir, stateDir := setupTUIEnv(t, map[string]string{
		"config": "Include extra\n",
		"extra":  extraBefore,
	})
	extraPath := filepath.Join(sshDir, "extra")
	m := newLoadedModel(t, chinese, termenv.Ascii, "")
	selectAlias(t, m, "staging")

	// Press 'd' -> diff confirm; bare Enter must NOT delete; Esc cancels with zero writes.
	sendKeys(m, keyRune('d'))
	if m.mode != modeDiffConfirm {
		t.Fatalf("expected modeDiffConfirm on delete")
	}
	view := ui.StripANSI(m.View())
	for _, want := range []string{"staging", "~/.ssh/extra", "-Host staging"} {
		if !strings.Contains(view, want) {
			t.Fatalf("delete confirm missing %q:\n%s", want, view)
		}
	}
	// Bare Enter does not confirm (default cancel/safe)
	sendKeys(m, keyEnter())
	if m.mode != modeDiffConfirm {
		t.Fatal("bare Enter should not confirm delete")
	}
	sendKeys(m, keyEsc())
	if m.mode != modeBrowse {
		t.Fatal("Esc did not cancel delete")
	}
	if got, _ := os.ReadFile(extraPath); string(got) != extraBefore {
		t.Fatal("cancelled delete modified file")
	}
	if _, err := os.Stat(stateDir); !os.IsNotExist(err) {
		t.Fatal("cancelled delete created state dir")
	}

	// Re-enter 'd' and confirm with 'y'
	sendKeys(m, keyRune('d'))
	cmd := sendKeys(m, keyRune('y'))
	runReload(m, cmd)

	wantAfter := "# ordinary comment before staging\n" +
		"# sshc: tags=keep\n" +
		"Host keeper\n" +
		"    HostName 10.2.0.20\n"
	if got, _ := os.ReadFile(extraPath); string(got) != wantAfter {
		t.Fatalf("extra after delete mismatch:\ngot:  %q\nwant: %q", string(got), wantAfter)
	}
	if backupJSONCount(t, stateDir) != 1 {
		t.Fatal("expected backup after delete")
	}
	if len(m.all) != 1 || m.all[0].alias != "keeper" {
		t.Fatalf("list did not remove staging: %+v", m.all)
	}
	if !strings.Contains(ui.StripANSI(m.status), "备份") {
		t.Fatalf("expected backup notice in zh status, got %q", m.status)
	}
}

// Task 4.7 — Scenario: 共享多别名块、歧义定义与空列表拒绝删除
func TestTUIDeleteRejections(t *testing.T) {
	setupTUIEnv(t, nil)
	mEmpty := newLoadedModel(t, english, termenv.Ascii, "")
	sendKeys(mEmpty, keyRune('d'))
	if mEmpty.mode != modeBrowse || mEmpty.status != "" {
		t.Fatalf("empty delete unexpected: mode=%v status=%q", mEmpty.mode, mEmpty.status)
	}

	cfg := "Include extra\nHost a b\n    HostName 10.0.0.1\nHost dup\n    HostName 10.0.0.2\n"
	extra := "Host dup\n    HostName 10.0.0.3\n"
	_, sshDir, stateDir := setupTUIEnv(t, map[string]string{"config": cfg, "extra": extra})
	m := newLoadedModel(t, english, termenv.Ascii, "")

	// Zero search matches
	sendKeys(m, keyRune('/'))
	sendText(m, "nomatch")
	sendKeys(m, keyEnter(), keyRune('d'))
	if m.mode != modeBrowse {
		t.Fatal("zero-match delete opened confirm")
	}
	sendKeys(m, keyEsc())

	// Shared block rejected
	selectAlias(t, m, "a")
	sendKeys(m, keyRune('d'))
	if m.mode != modeBrowse || !strings.Contains(m.status, "Shared Host block") {
		t.Fatalf("shared block delete not rejected cleanly: mode=%v status=%q", m.mode, m.status)
	}

	// Ambiguous host rejected listing all locations
	selectAlias(t, m, "dup")
	sendKeys(m, keyRune('d'))
	if m.mode != modeBrowse || !strings.Contains(m.status, "config:4") || !strings.Contains(m.status, "extra:1") {
		t.Fatalf("ambiguous delete missing locations: mode=%v status=%q", m.mode, m.status)
	}

	if got, _ := os.ReadFile(filepath.Join(sshDir, "config")); string(got) != cfg {
		t.Fatal("rejected delete modified config")
	}
	if _, err := os.Stat(stateDir); !os.IsNotExist(err) {
		t.Fatal("rejected delete created state dir")
	}
}

// Task 4.8 — Scenario: 确认撤销单步及连续撤销
func TestTUIUndoLifecycle(t *testing.T) {
	initial := "Host app\n    HostName 10.3.0.1\n    Port 22\n"
	_, sshDir, _ := setupTUIEnv(t, map[string]string{"config": initial})
	cfgPath := filepath.Join(sshDir, "config")
	m := newLoadedModel(t, english, termenv.Ascii, "")

	// Step 1: edit Port 22 -> 2222
	sendKeys(m, keyRune('e'))
	m.editEd.cursor = 1
	sendKeys(m, keyEnter())
	m.editEd.picker.valInput.SetValue("2222")
	sendKeys(m, keyEnter(), keyRune('s'))
	runReload(m, sendKeys(m, keyRune('y')))
	afterEditBytes, _ := os.ReadFile(cfgPath)

	// Step 2: delete app
	sendKeys(m, keyRune('d'))
	runReload(m, sendKeys(m, keyRune('y')))
	if len(m.all) != 0 {
		t.Fatalf("expected 0 hosts after delete, got %d", len(m.all))
	}

	// Press 'u', cancel with Esc -> unchanged
	sendKeys(m, keyRune('u'))
	if m.mode != modeDiffConfirm || !strings.Contains(ui.StripANSI(m.View()), "rm") {
		t.Fatalf("expected undo confirm for rm:\n%s", m.View())
	}
	sendKeys(m, keyEsc())
	if len(m.all) != 0 {
		t.Fatal("cancelled undo changed state")
	}

	// First confirmed undo restores deleted host (afterEditBytes)
	sendKeys(m, keyRune('u'))
	runReload(m, sendKeys(m, keyRune('y')))
	if got, _ := os.ReadFile(cfgPath); !bytes.Equal(got, afterEditBytes) {
		t.Fatalf("first undo mismatch:\ngot:  %q\nwant: %q", string(got), string(afterEditBytes))
	}

	// Second confirmed undo restores original bytes
	sendKeys(m, keyRune('u'))
	runReload(m, sendKeys(m, keyRune('y')))
	if got, _ := os.ReadFile(cfgPath); string(got) != initial {
		t.Fatalf("second undo mismatch:\ngot:  %q\nwant: %q", string(got), initial)
	}

	// Undo creating a previously non-existent ~/.ssh/config removes it
	_, sshDir2, _ := setupTUIEnv(t, nil)
	m2 := newLoadedModel(t, english, termenv.Ascii, "")
	sendKeys(m2, keyRune('a'))
	sendText(m2, "brandnew")
	sendKeys(m2, keyEnter())
	sendText(m2, "10.9.9.9")
	sendKeys(m2, keyCtrlS())
	runReload(m2, sendKeys(m2, keyRune('y')))
	sendKeys(m2, keyRune('u'))
	if m2.mode != modeDiffConfirm || !strings.Contains(ui.StripANSI(m2.View()), "remove newly created file") {
		t.Fatalf("expected remove newly created file hint:\n%s", m2.View())
	}
	runReload(m2, sendKeys(m2, keyRune('y')))
	if _, err := os.Stat(filepath.Join(sshDir2, "config")); !os.IsNotExist(err) {
		t.Fatalf("expected config removed after undoing creation, err=%v", err)
	}
}

// Task 4.9 — Scenario: 无可撤销记录或外部并发修改冲突
func TestTUIUndoErrorsAndConflict(t *testing.T) {
	initial := "Host app\n    HostName 10.4.0.1\n    Port 22\n"
	_, sshDir, _ := setupTUIEnv(t, map[string]string{"config": initial})
	cfgPath := filepath.Join(sshDir, "config")
	m := newLoadedModel(t, chinese, termenv.Ascii, "")

	// 1. Empty history -> nothing_to_undo
	sendKeys(m, keyRune('u'))
	if m.mode != modeBrowse || !strings.Contains(ui.StripANSI(m.status), "没有可撤销的修改") {
		t.Fatalf("expected nothing_to_undo notice, mode=%v status=%q", m.mode, m.status)
	}

	// 2. Make one edit, then externally tamper file -> 'u' reports conflict and preserves external edit
	sendKeys(m, keyRune('e'))
	m.editEd.cursor = 1
	sendKeys(m, keyEnter())
	m.editEd.picker.valInput.SetValue("2200")
	sendKeys(m, keyEnter(), keyRune('s'))
	runReload(m, sendKeys(m, keyRune('y')))

	external := "Host app\n    HostName 10.4.0.99\n    Port 9999\n"
	if err := os.WriteFile(cfgPath, []byte(external), 0600); err != nil {
		t.Fatal(err)
	}
	sendKeys(m, keyRune('u'))
	if m.mode != modeBrowse || !strings.Contains(ui.StripANSI(m.status), "外部更改") {
		t.Fatalf("expected conflict notice on undo, mode=%v status=%q", m.mode, m.status)
	}
	if got, _ := os.ReadFile(cfgPath); string(got) != external {
		t.Fatalf("undo conflict overwrote external edit: %q", string(got))
	}

	// 3. Symlink target switched externally -> 'u' reports conflict and preserves symlink target
	_, sshDir2, _ := setupTUIEnv(t, map[string]string{
		"targetA": "Host linked\n    HostName 10.4.1.1\n    Port 22\n",
		"targetB": "Host linked\n    HostName 10.4.1.2\n    Port 22\n",
	})
	cfg2 := filepath.Join(sshDir2, "config")
	targetA := filepath.Join(sshDir2, "targetA")
	targetB := filepath.Join(sshDir2, "targetB")
	if err := os.Symlink(targetA, cfg2); err == nil {
		m2 := newLoadedModel(t, english, termenv.Ascii, "")
		sendKeys(m2, keyRune('e'))
		m2.editEd.cursor = 1
		sendKeys(m2, keyEnter())
		m2.editEd.picker.valInput.SetValue("2201")
		sendKeys(m2, keyEnter(), keyRune('s'))
		runReload(m2, sendKeys(m2, keyRune('y')))

		_ = os.Remove(cfg2)
		if err := os.Symlink(targetB, cfg2); err != nil {
			t.Fatal(err)
		}
		sendKeys(m2, keyRune('u'))
		if m2.mode != modeBrowse || !strings.Contains(strings.ToLower(ui.StripANSI(m2.status)), "changed externally") {
			t.Fatalf("expected conflict on switched symlink undo: mode=%v status=%q", m2.mode, m2.status)
		}
		if dst, _ := os.Readlink(cfg2); dst != targetB {
			t.Fatalf("symlink target was modified on conflict: %q", dst)
		}
	}
}

// Task 4.10 — Scenario: 跨平台无损保存、安全备份与并发冲突拦截
func TestTUICrossPlatformAndConcurrency(t *testing.T) {
	t.Setenv("PATH", "") // verify no system ssh needed
	targetBody := "\ufeff# sshc: tags=prod\r\nMatch exec \"exit 1\"\r\nHost box\r\n  HostName 10.5.0.1\n  Port 22  # keep\r\n"
	_, sshDir, stateDir := setupTUIEnv(t, map[string]string{
		"config":     "Include sub/work\n",
		"sub/target": targetBody,
	})
	subDir := filepath.Join(sshDir, "sub")
	targetPath := filepath.Join(subDir, "target")
	linkPath := filepath.Join(subDir, "work")
	linked := false
	if err := os.Symlink(targetPath, linkPath); err == nil {
		linked = true
	} else {
		if err := os.WriteFile(linkPath, []byte(targetBody), 0600); err != nil {
			t.Fatal(err)
		}
		targetPath = linkPath
	}

	m := newLoadedModel(t, english, termenv.Ascii, "")
	selectAlias(t, m, "box")

	// 1. Save through symlink with BOM + mixed CRLF/LF + Match exec -> preserves symlink, BOM, line endings, safe backup location.
	sendKeys(m, keyRune('e'))
	m.editEd.cursor = 1 // Port
	sendKeys(m, keyEnter())
	m.editEd.picker.valInput.SetValue("2222")
	sendKeys(m, keyEnter(), keyRune('s'))
	runReload(m, sendKeys(m, keyRune('y')))

	wantAfter := strings.Replace(targetBody, "Port 22", "Port 2222", 1)
	if got, _ := os.ReadFile(targetPath); string(got) != wantAfter {
		t.Fatalf("lossless symlink save mismatch:\ngot:  %q\nwant: %q", string(got), wantAfter)
	}
	if linked {
		if dst, err := os.Readlink(linkPath); err != nil || dst != targetPath {
			t.Fatalf("symlink broken: %q err=%v", dst, err)
		}
	}
	// Verify backup is strictly inside XDG_STATE_HOME/sshc/backups and NEVER inside .ssh or sub/
	if backupJSONCount(t, stateDir) != 1 {
		t.Fatalf("expected 1 backup in XDG_STATE_HOME/sshc/backups")
	}
	for _, forbiddenDir := range []string{sshDir, subDir} {
		entries, _ := os.ReadDir(forbiddenDir)
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ".json") || strings.HasSuffix(e.Name(), ".pending") || strings.HasPrefix(e.Name(), ".sshc-") {
				t.Fatalf("unexpected backup/temp artifact %q in %s", e.Name(), forbiddenDir)
			}
		}
	}

	// 2. Concurrent modification AFTER opening diff confirm and BEFORE pressing 'y' -> blocked, external edit preserved, no new backup.
	sendKeys(m, keyRune('e'))
	m.editEd.cursor = 1
	sendKeys(m, keyEnter())
	m.editEd.picker.valInput.SetValue("2223")
	sendKeys(m, keyEnter(), keyRune('s'))
	if m.mode != modeDiffConfirm {
		t.Fatalf("expected modeDiffConfirm")
	}
	external := strings.Replace(wantAfter, "Port 2222", "Port 2299", 1)
	if err := os.WriteFile(targetPath, []byte(external), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := sendKeys(m, keyRune('y'))
	runReload(m, cmd)

	if m.mode != modeBrowse || !strings.Contains(strings.ToLower(ui.StripANSI(m.status)), "changed externally") {
		t.Fatalf("expected concurrent modification notice, mode=%v status=%q", m.mode, m.status)
	}
	if got, _ := os.ReadFile(targetPath); string(got) != external {
		t.Fatalf("external edit was overwritten: %q", string(got))
	}
	if backupJSONCount(t, stateDir) != 1 {
		t.Fatalf("failed concurrent commit must not add undoable backup, got %d", backupJSONCount(t, stateDir))
	}
}

// Task 4.11 — Scenario: 自定义 --config 完整可写、提示栏与输入态隔离
func TestTUIReadOnlyAndInputIsolation(t *testing.T) {
	customDir := t.TempDir()
	customCfg := filepath.Join(customDir, "custom_ssh_config")
	body := "Host alpha\n    HostName 10.6.0.1\n"
	if err := os.WriteFile(customCfg, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	_, sshDir, stateDir := setupTUIEnv(t, map[string]string{"config": "Host def\n    HostName 10.7.0.1\n"})
	defCfg := filepath.Join(sshDir, "config")

	// 1. Custom config is writable (no read-only badge; shows full edit hints in EN & zh-CN, color & plain).
	for _, tc := range []struct {
		l       localize
		profile termenv.Profile
		noBadge string
	}{
		{english, termenv.Ascii, "[Read-Only]"},
		{chinese, termenv.Ascii, "[只读]"},
		{english, termenv.ANSI, "[Read-Only]"},
		{chinese, termenv.ANSI, "[只读]"},
	} {
		m := newLoadedModel(t, tc.l, tc.profile, customCfg)
		v := m.View()
		if tc.profile == termenv.Ascii && strings.Contains(v, "\x1b") {
			t.Fatalf("plain custom-config view emitted ANSI")
		}
		plain := ui.StripANSI(v)
		if strings.Contains(plain, tc.noBadge) {
			t.Fatalf("custom-config view unexpectedly shows read-only badge %q:\n%s", tc.noBadge, plain)
		}
		for _, want := range []string{
			tc.l("a add", "a 新增"),
			tc.l("e edit", "e 编辑"),
			tc.l("d delete", "d 删除"),
			tc.l("u undo", "u 撤销"),
		} {
			if !strings.Contains(plain, want) {
				t.Fatalf("custom-config hint missing %q:\n%s", want, plain)
			}
		}
	}

	// Verify add + commit + undo directly edits customCfg without touching default ~/.ssh/config.
	mCustom := newLoadedModel(t, english, termenv.Ascii, customCfg)
	mCustom.verifyOpts.Disabled = true
	sendKeys(mCustom, keyRune('a'))
	if mCustom.mode != modeAdd {
		t.Fatalf("expected modeAdd on custom config, got %v", mCustom.mode)
	}
	sendText(mCustom, "beta")
	sendKeys(mCustom, keyTab())
	sendText(mCustom, "10.6.0.2")
	sendKeys(mCustom, keyCtrlS())
	if mCustom.mode != modeDiffConfirm {
		t.Fatalf("expected modeDiffConfirm after add submit, got %v (err=%q)", mCustom.mode, mCustom.addEd.errMsg)
	}
	runReload(mCustom, sendKeys(mCustom, keyRune('y')))
	afterAdd, err := os.ReadFile(customCfg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(afterAdd), "Host beta") {
		t.Fatalf("customCfg missing added host beta:\n%s", string(afterAdd))
	}
	if gotDef, _ := os.ReadFile(defCfg); string(gotDef) != "Host def\n    HostName 10.7.0.1\n" {
		t.Fatalf("default ~/.ssh/config was unexpectedly modified:\n%s", string(gotDef))
	}
	if _, err := os.Stat(stateDir); err != nil {
		t.Fatalf("expected backup state dir created on commit: %v", err)
	}
	// Undo in TUI restores customCfg back to original bytes.
	sendKeys(mCustom, keyRune('u'))
	if mCustom.mode != modeDiffConfirm {
		t.Fatalf("expected modeDiffConfirm for undo, got %v (status=%q)", mCustom.mode, mCustom.status)
	}
	runReload(mCustom, sendKeys(mCustom, keyRune('y')))
	afterUndo, err := os.ReadFile(customCfg)
	if err != nil || string(afterUndo) != body {
		t.Fatalf("customCfg after undo mismatch: err=%v got=%q want=%q", err, string(afterUndo), body)
	}

	// 2. Writable mode hint bar & input-state isolation across search, modeAdd, picker, and modeDiffConfirm.
	for _, l := range []localize{english, chinese} {
		m := newLoadedModel(t, l, termenv.Ascii, "")
		browseView := m.View()
		if strings.Contains(browseView, "\x1b") {
			t.Fatal("plain browse view emitted ANSI")
		}
		for _, want := range []string{
			l("a add", "a 新增"),
			l("e edit", "e 编辑"),
			l("d delete", "d 删除"),
			l("u undo", "u 撤销"),
		} {
			if !strings.Contains(browseView, want) {
				t.Fatalf("browse hint missing %q:\n%s", want, browseView)
			}
		}

		// Search input captures a/e/d/u/c/q without triggering actions or quitting
		quitPtr := reflect.ValueOf(tea.Quit).Pointer()
		isQuitCmd := func(c tea.Cmd) bool {
			return c != nil && reflect.ValueOf(c).Pointer() == quitPtr
		}
		sendKeys(m, keyRune('/'))
		for _, r := range "aedcuq" {
			_, cmd := m.Update(keyRune(r))
			if m.mode != modeBrowse || m.checking || isQuitCmd(cmd) {
				t.Fatalf("search input reacted on %q: mode=%v checking=%v", string(r), m.mode, m.checking)
			}
		}
		if m.search.Value() != "aedcuq" {
			t.Fatalf("search value = %q, want aedcuq", m.search.Value())
		}
		sendKeys(m, keyEsc())

		// modeAdd text input captures a/e/d/u/c/q
		sendKeys(m, keyRune('a'))
		for _, r := range "aedcuq" {
			_, cmd := m.Update(keyRune(r))
			if m.mode != modeAdd || m.checking || isQuitCmd(cmd) {
				t.Fatalf("modeAdd left form or quit on %q", string(r))
			}
		}
		if m.addEd.inputs[addFieldAlias].Value() != "aedcuq" {
			t.Fatalf("add alias = %q, want aedcuq", m.addEd.inputs[addFieldAlias].Value())
		}

		// modeDiffConfirm ignores a/e/d/u/c/q
		m.addEd.inputs[addFieldHostName].SetValue("10.8.8.8")
		sendKeys(m, keyCtrlS())
		if m.mode != modeDiffConfirm {
			t.Fatalf("expected modeDiffConfirm")
		}
		for _, r := range "aedcuq" {
			_, cmd := m.Update(keyRune(r))
			if m.mode != modeDiffConfirm || m.checking || cmd != nil {
				t.Fatalf("modeDiffConfirm reacted to %q", string(r))
			}
		}
		sendKeys(m, keyEsc())
	}
}

func TestTUIPostWriteVerifyRollbackSkipAndRootDelete(t *testing.T) {
	t.Run("config_rejected_rolls_back_skips_undo_and_stays_interactive", func(t *testing.T) {
		orig := "Host web-1\n    HostName 10.0.0.1\n    Port 22\n"
		_, sshDir, stateDir := setupTUIEnv(t, map[string]string{"config": orig})
		cfgPath := filepath.Join(sshDir, "config")

		for _, tc := range []struct {
			name    string
			loc     localize
			wantSub string
		}{
			{"en", english, "original file restored (line 3)"},
			{"zh", chinese, "已自动恢复原文件（第 3 行）"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				m := newLoadedModel(t, tc.loc, termenv.Ascii, "")
				calls := 0
				m.verifyOpts = hosts.VerifyOptions{
					RunSSH: func(context.Context, string, []string) ([]byte, error) {
						calls++
						return []byte(cfgPath + " line 3: Bad configuration option: bad\n"), errors.New("exit status 255")
					},
				}
				selectAlias(t, m, "web-1")
				// Delete web-1 -> confirm -> rejected by ssh -G -> rolled back byte-for-byte.
				sendKeys(m, keyRune('d'))
				if m.mode != modeDiffConfirm {
					t.Fatalf("expected modeDiffConfirm, got %v", m.mode)
				}
				sendKeys(m, keyRune('y'))
				if calls != 1 {
					t.Fatalf("expected 1 ssh call, got %d", calls)
				}
				if m.mode != modeBrowse {
					t.Fatalf("expected TUI back in interactive modeBrowse, got %v", m.mode)
				}
				plainStatus := ui.StripANSI(m.status)
				if !strings.Contains(plainStatus, tc.wantSub) || !strings.Contains(plainStatus, "Bad configuration option: bad") {
					t.Fatalf("unexpected status bar (%s): %q", tc.name, plainStatus)
				}
				if got, _ := os.ReadFile(cfgPath); string(got) != orig {
					t.Fatalf("config not restored byte-for-byte: got=%q want=%q", string(got), orig)
				}
				if backupJSONCount(t, stateDir) != 0 {
					t.Fatalf("rejected commit entered undo history: count=%d", backupJSONCount(t, stateDir))
				}
			})
		}
	})

	t.Run("verify_skipped_warning_shown_in_status_and_save_succeeds", func(t *testing.T) {
		orig := "Host web-1\n    HostName 10.0.0.1\n"
		_, sshDir, stateDir := setupTUIEnv(t, map[string]string{"config": orig})
		m := newLoadedModel(t, chinese, termenv.Ascii, "")
		m.verifyOpts = hosts.VerifyOptions{
			LookPath: func(string) (string, error) { return "", exec.ErrNotFound },
		}
		sendKeys(m, keyRune('a'))
		m.addEd.inputs[addFieldAlias].SetValue("web-2")
		m.addEd.inputs[addFieldHostName].SetValue("10.0.0.2")
		sendKeys(m, keyCtrlS())
		cmd := sendKeys(m, keyRune('y'))
		runReload(m, cmd)

		plainStatus := ui.StripANSI(m.status)
		if !strings.Contains(plainStatus, "verify_skipped") {
			t.Fatalf("expected verify_skipped in status bar, got %q", plainStatus)
		}
		if backupJSONCount(t, stateDir) != 1 {
			t.Fatalf("expected 1 backup after skipped-verify save, got %d", backupJSONCount(t, stateDir))
		}
		if got, _ := os.ReadFile(filepath.Join(sshDir, "config")); !strings.Contains(string(got), "Host web-2") {
			t.Fatalf("web-2 not saved: %q", string(got))
		}
	})

	t.Run("verify_write_false_and_undo_deleting_root_skip_ssh_silently", func(t *testing.T) {
		setupTUIEnv(t, nil)
		m := newLoadedModel(t, english, termenv.Ascii, "")
		calls := 0
		m.verifyOpts = hosts.VerifyOptions{
			Disabled: true,
			RunSSH: func(context.Context, string, []string) ([]byte, error) {
				calls++
				return nil, nil
			},
		}
		sendKeys(m, keyRune('a'))
		m.addEd.inputs[addFieldAlias].SetValue("first")
		m.addEd.inputs[addFieldHostName].SetValue("10.0.0.1")
		sendKeys(m, keyCtrlS())
		cmd := sendKeys(m, keyRune('y'))
		runReload(m, cmd)
		if calls != 0 || strings.Contains(ui.StripANSI(m.status), "verify_skipped") {
			t.Fatalf("Disabled verify should make 0 calls without warning: calls=%d status=%q", calls, m.status)
		}

		// Enable verify, then undo deleting root ~/.ssh/config -> auto-skips silently without calling ssh.
		m.verifyOpts.Disabled = false
		sendKeys(m, keyRune('u'))
		if m.mode != modeDiffConfirm {
			t.Fatalf("expected modeDiffConfirm for undo, got %v", m.mode)
		}
		cmd = sendKeys(m, keyRune('y'))
		runReload(m, cmd)
		if calls != 0 || strings.Contains(ui.StripANSI(m.status), "verify_skipped") {
			t.Fatalf("undo deleting root should skip verify silently: calls=%d status=%q", calls, m.status)
		}
	})

	t.Run("formatHostError_renders_rollback_failed_backup_paths", func(t *testing.T) {
		rbErr := &hosts.RollbackFailedError{
			SSHOutput:   "config line 1: bad",
			RollbackErr: errors.New("disk full"),
			BackupPaths: []string{"/tmp/state/sshc/backups/0000000000000001.pending"},
		}
		en := formatHostError(english, rbErr)
		zh := formatHostError(chinese, rbErr)
		if !strings.Contains(en, "0000000000000001.pending") || !strings.Contains(en, "disk full") {
			t.Fatalf("unexpected EN rollback error: %q", en)
		}
		if !strings.Contains(zh, "0000000000000001.pending") || !strings.Contains(zh, "disk full") {
			t.Fatalf("unexpected ZH rollback error: %q", zh)
		}
	})
}
