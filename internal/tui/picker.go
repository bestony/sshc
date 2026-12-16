package tui

import (
	"fmt"
	"io"
	"strings"

	"github.com/bestony/sshc/internal/hosts"
	"github.com/bestony/sshc/internal/sshconfig"
	"github.com/bestony/sshc/internal/ui"
	"github.com/charmbracelet/bubbles/list"
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
	"github.com/muesli/termenv"
)

// PickHost launches an interactive host picker reusing TUI's fuzzy matching over concrete
// hosts in ls (Include expansion) order. Duplicate alias definitions are displayed with
// their file:line locations. On exit, Bubble Tea restores the terminal state before returning.
func PickHost(
	in io.Reader,
	out io.Writer,
	l localize,
	theme *ui.Theme,
	tree *sshconfig.ConfigTree,
	cat *hosts.Catalog,
	initialFilter hosts.Filter,
) (alias string, cancelled bool, err error) {
	if theme == nil {
		theme = ui.NewThemeWithProfile(io.Discard, termenv.Ascii)
	}
	rows := buildHostRows(tree, cat, initialFilter, false)
	pm := newPickerModel(l, theme, rows, initialFilter)
	_, runErr := tea.NewProgram(pm, tea.WithInput(in), tea.WithOutput(out), tea.WithAltScreen()).Run()
	if runErr != nil {
		return "", false, &Error{"terminal_error", fmt.Errorf("%s: %w", l("Terminal error", "终端错误"), runErr)}
	}
	if pm.cancelled {
		return "", true, nil
	}
	return pm.selected, false, nil
}

type pickerDelegate struct {
	theme *ui.Theme
}

func (pickerDelegate) Height() int                         { return 1 }
func (pickerDelegate) Spacing() int                        { return 0 }
func (pickerDelegate) Update(tea.Msg, *list.Model) tea.Cmd { return nil }

func (d pickerDelegate) Render(w io.Writer, m list.Model, i int, item list.Item) {
	it, ok := item.(host)
	if !ok {
		return
	}
	mark := "  "
	if i == m.Index() {
		mark = "> "
	}
	aliasPart := d.theme.Alias(display(it.alias))
	left := mark + aliasPart + "  " + it.address
	if len(it.tags) > 0 {
		left += "  " + d.theme.TagText(display(strings.Join(it.tags, ",")))
	}
	width := max(1, m.Width())
	if !it.ambiguous || it.file == "" {
		fmt.Fprint(w, ansi.Truncate(left, width, "…"))
		return
	}

	locText := fmt.Sprintf("%s:%d", display(prettyPath(it.file)), it.line)
	locPart := d.theme.SourceText(locText)
	full := left + "  " + locPart
	if ansi.StringWidth(full) <= width {
		fmt.Fprint(w, full)
		return
	}
	// On narrow terminals, preserve alias and file:line location first.
	suffix := "  " + locPart
	avail := width - ansi.StringWidth(suffix)
	aliasPrefix := mark + aliasPart
	if avail >= ansi.StringWidth(aliasPrefix)+2 {
		fmt.Fprint(w, ansi.Truncate(left, avail, "…")+suffix)
		return
	}
	fmt.Fprint(w, ansi.Truncate(aliasPrefix+suffix, width, "…"))
}

type pickerModel struct {
	l             localize
	theme         *ui.Theme
	initialFilter hosts.Filter
	all           []host
	filtered      []host
	hosts         list.Model
	input         textinput.Model
	selected      string
	cancelled     bool
	width, height int
}

func newPickerModel(l localize, theme *ui.Theme, rows []host, initialFilter hosts.Filter) *pickerModel {
	if theme == nil {
		theme = ui.NewThemeWithProfile(io.Discard, termenv.Ascii)
	}
	hostsList := list.New(nil, pickerDelegate{theme: theme}, 80, 14)
	hostsList.SetFilteringEnabled(false)
	hostsList.SetShowTitle(false)
	hostsList.SetShowStatusBar(false)
	hostsList.SetShowHelp(false)
	hostsList.SetShowPagination(false)
	hostsList.DisableQuitKeybindings()

	input := textinput.New()
	input.Prompt = "> "
	input.Placeholder = l("Type to filter hosts", "输入关键字过滤主机")
	input.Width = 77
	input.Focus()

	m := &pickerModel{
		l:             l,
		theme:         theme,
		initialFilter: initialFilter,
		all:           rows,
		hosts:         hostsList,
		input:         input,
		width:         80,
		height:        24,
	}
	m.applyFilter()
	return m
}

func (m *pickerModel) Init() tea.Cmd { return nil }

func (m *pickerModel) resize(w, h int) {
	m.width = max(1, w)
	m.height = max(1, h)
	m.hosts.SetSize(m.width, max(1, m.height-6))
	m.input.Width = max(1, m.width-3)
}

func (m *pickerModel) applyFilter() {
	m.filtered = filter(m.all, m.input.Value())
	items := make([]list.Item, len(m.filtered))
	for i, h := range m.filtered {
		items[i] = h
	}
	m.hosts.SetItems(items)
	m.hosts.Select(0)
}

func (m *pickerModel) filterBadge() string {
	var parts []string
	if len(m.initialFilter.Tags) > 0 {
		parts = append(parts, m.l("tag:", "标签:")+display(strings.Join(m.initialFilter.Tags, ",")))
	}
	if m.initialFilter.Group != "" {
		parts = append(parts, m.l("group:", "分组:")+display(m.initialFilter.Group))
	}
	if len(parts) == 0 {
		return ""
	}
	return "[" + strings.Join(parts, " ") + "]"
}

func (m *pickerModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch v := msg.(type) {
	case tea.WindowSizeMsg:
		m.resize(v.Width, v.Height)
		return m, nil
	case tea.KeyMsg:
		switch v.String() {
		case "esc", "ctrl+c":
			m.cancelled = true
			return m, tea.Quit
		case "enter":
			if len(m.filtered) == 0 {
				return m, nil
			}
			if h, ok := m.hosts.SelectedItem().(host); ok {
				m.selected = h.alias
				return m, tea.Quit
			}
			return m, nil
		case "up", "ctrl+p":
			var cmd tea.Cmd
			m.hosts, cmd = m.hosts.Update(tea.KeyMsg{Type: tea.KeyUp})
			return m, cmd
		case "down", "ctrl+n":
			var cmd tea.Cmd
			m.hosts, cmd = m.hosts.Update(tea.KeyMsg{Type: tea.KeyDown})
			return m, cmd
		case "pgup":
			var cmd tea.Cmd
			m.hosts, cmd = m.hosts.Update(tea.KeyMsg{Type: tea.KeyPgUp})
			return m, cmd
		case "pgdown":
			var cmd tea.Cmd
			m.hosts, cmd = m.hosts.Update(tea.KeyMsg{Type: tea.KeyPgDown})
			return m, cmd
		}
		old := m.input.Value()
		var cmd tea.Cmd
		m.input, cmd = m.input.Update(msg)
		if m.input.Value() != old {
			m.applyFilter()
		}
		return m, cmd
	}
	var cmd tea.Cmd
	m.input, cmd = m.input.Update(msg)
	return m, cmd
}

func (m *pickerModel) View() string {
	view := m.view()
	if !m.theme.Enabled() {
		return ansi.Strip(view)
	}
	return view
}

func (m *pickerModel) view() string {
	l := m.l
	header := m.theme.HeadingText(l("Select SSH host", "选择 SSH 主机"))
	if badge := m.filterBadge(); badge != "" {
		header += "  " + m.theme.TagText(badge)
	}
	content := m.hosts.View()
	if len(m.filtered) == 0 {
		content = l("No matching hosts", "没有匹配的主机")
	}
	page := fmt.Sprintf("%d/%d  (%d)", m.hosts.Paginator.Page+1, max(1, m.hosts.Paginator.TotalPages), len(m.filtered))
	hint := l(
		"↑↓ select · Type to filter · Enter connect · Esc cancel",
		"↑↓ 选择 · 输入过滤 · 回车连接 · Esc 取消",
	)
	return strings.Join([]string{
		header,
		m.input.View(),
		content,
		page,
		lipgloss.NewStyle().Width(m.width).Render(hint),
	}, "\n")
}
