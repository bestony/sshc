// Package tui browses the static SSH configuration and previews an in-memory draft.
package tui

import (
	"errors"
	"fmt"
	"github.com/bestony/sshc/internal/connect"
	"io"
	"os/exec"
	"strings"

	"github.com/bestony/sshc/internal/terminal"
	"github.com/bestony/sshc/internal/ui"
	"github.com/charmbracelet/bubbles/list"
	"github.com/charmbracelet/bubbles/spinner"
	"github.com/charmbracelet/bubbles/table"
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/huh"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
)

type Error struct {
	Code string
	Err  error
}

func (e *Error) Error() string { return e.Err.Error() }
func Run(in io.Reader, out io.Writer, l localize, theme *ui.Theme, config string) error {
	if !terminal.IsTerminal(in) || !terminal.IsTerminal(out) {
		return &Error{"tty_required", errors.New(l("--tui requires interactive input and output", "--tui 需要交互终端输入和输出"))}
	}
	m := newModel(l, theme)
	m.config = config
	_, err := tea.NewProgram(m, tea.WithInput(in), tea.WithOutput(out), tea.WithAltScreen()).Run()
	if err != nil {
		return &Error{"terminal_error", fmt.Errorf("%s: %w", l("Terminal error", "终端错误"), err)}
	}
	if m.err != nil {
		return &Error{"file_read_error", fmt.Errorf("%s: %w", l("Cannot read SSH configuration", "无法读取 SSH 配置"), m.err)}
	}
	return nil
}

type rowDelegate struct{ theme *ui.Theme }

func (rowDelegate) Height() int                         { return 1 }
func (rowDelegate) Spacing() int                        { return 0 }
func (rowDelegate) Update(tea.Msg, *list.Model) tea.Cmd { return nil }
func (d rowDelegate) Render(w io.Writer, m list.Model, i int, item list.Item) {
	h := item.(host)
	mark := "  "
	if i == m.Index() {
		mark = "> "
	}
	fmt.Fprint(w, ansi.Truncate(mark+d.theme.Alias(display(h.alias))+"  "+h.address, m.Width(), "…"))
}

type loaded struct {
	hosts []host
	err   error
}
type connectionEnded struct{ err error }
type model struct {
	config, status string
	l              localize
	theme          *ui.Theme
	all            []host
	hosts          list.Model
	search         textinput.Model
	spin           spinner.Model
	loading        bool
	err            error
	width, height  int
	draft          *draft
	form           *huh.Form
	fieldError     string
}

func newModel(l localize, theme *ui.Theme) *model {
	hosts := list.New(nil, rowDelegate{theme}, 40, 10)
	hosts.SetFilteringEnabled(false)
	hosts.SetShowTitle(false)
	hosts.SetShowStatusBar(false)
	hosts.SetShowHelp(false)
	hosts.SetShowPagination(false)
	hosts.DisableQuitKeybindings()
	search := textinput.New()
	search.Prompt = "/ "
	search.Placeholder = l("Search hosts", "搜索主机")
	return &model{l: l, theme: theme, hosts: hosts, search: search, spin: spinner.New(), loading: true, width: 80, height: 24}
}
func (m *model) Init() tea.Cmd {
	return tea.Batch(m.spin.Tick, m.reload)
}
func (m *model) reload() tea.Msg { rows, err := readHosts(m.config); return loaded{rows, err} }
func (m *model) connectSelected() tea.Cmd {
	h, ok := m.hosts.SelectedItem().(host)
	if !ok {
		return nil
	}
	launch, _, err := connect.Prepare(h.alias, m.config, nil)
	if err == nil {
		var cmd *exec.Cmd
		cmd, err = launch.Command()
		if err == nil {
			return tea.ExecProcess(cmd, func(e error) tea.Msg { return connectionEnded{e} })
		}
	}
	m.status = m.l("Connection failed", "连接失败") + " · " + display(err.Error())
	return nil
}
func (m *model) refresh() {
	rows := filter(m.all, m.search.Value())
	items := make([]list.Item, len(rows))
	for i := range rows {
		items[i] = rows[i]
	}
	m.hosts.SetItems(items)
	m.hosts.Select(0)
}
func (m *model) resize(w, h int) {
	m.width = max(1, w)
	m.height = max(1, h)
	width := m.width
	if width >= 72 {
		width /= 2
	}
	m.hosts.SetSize(width, max(1, h-9))
	m.search.Width = max(1, w-3)
	if m.form != nil {
		m.form.WithWidth(m.width).WithHeight(max(1, h-3))
	}
}
func (m *model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	var cmd tea.Cmd
	switch v := msg.(type) {
	case tea.WindowSizeMsg:
		m.resize(v.Width, v.Height)
		return m, nil
	case connectionEnded:
		status := 0
		var exited *exec.ExitError
		if errors.As(v.err, &exited) {
			status = exited.ExitCode()
		} else if v.err != nil {
			m.status = display(v.err.Error())
			return m, m.reload
		}
		m.status = fmt.Sprintf(m.l("ssh exited with status %d", "ssh 退出码 %d"), status)
		return m, m.reload
	case loaded:
		m.loading = false
		m.err = v.err
		if v.err != nil {
			return m, tea.Quit
		}
		m.all = v.hosts
		m.refresh()
		return m, nil
	case spinner.TickMsg:
		if m.loading {
			m.spin, cmd = m.spin.Update(v)
		}
		return m, cmd
	case tea.KeyMsg:
		k := v.String()
		if k == "ctrl+c" {
			return m, tea.Quit
		}
		if m.draft != nil {
			m.fieldError = ""
			if m.form != nil && v.Type == tea.KeyRunes && strings.ContainsAny(string(v.Runes), "\r\n") {
				m.fieldError = m.form.GetFocusedField().GetKey() + ": " + m.l("Enter a single line", "请输入单行内容")
				return m, nil
			}
			if k == "esc" || (m.form == nil && k == "enter") {
				m.form = nil
				m.draft = nil
				return m, nil
			}
		} else if m.search.Focused() {
			if k == "enter" || k == "esc" {
				if k == "esc" {
					m.search.Reset()
					m.refresh()
				}
				m.search.Blur()
				return m, nil
			}
		} else {
			switch k {
			case "enter":
				return m, m.connectSelected()
			case "q":
				return m, tea.Quit
			case "/":
				return m, m.search.Focus()
			case "esc":
				m.search.Reset()
				m.refresh()
				return m, nil
			case "a":
				m.draft = &draft{}
				m.form = m.draft.form(m.l)
				m.resize(m.width, m.height)
				return m, m.form.Init()
			}
		}
	}
	if m.form != nil {
		_, cmd = m.form.Update(msg)
		if m.form.State == huh.StateCompleted {
			m.form = nil
			return m, nil
		}
	} else if m.draft == nil {
		if m.search.Focused() {
			old := m.search.Value()
			m.search, cmd = m.search.Update(msg)
			if m.search.Value() != old {
				m.refresh()
			}
		} else {
			m.hosts, cmd = m.hosts.Update(msg)
		}
	}
	return m, cmd
}
func (m *model) View() string {
	view := m.view()
	if !m.theme.Enabled() {
		return ansi.Strip(view)
	}
	return view
}
func (m *model) view() string {
	l := m.l
	if m.form != nil {
		body := m.form.View()
		if m.fieldError != "" {
			body += "\n" + m.theme.ErrorText(m.fieldError)
		}
		return body + "\n" + l("Enter next · Esc cancel", "Enter 下一项 · Esc 取消")
	}
	if m.draft != nil {
		return m.theme.HeadingText(l("Preview (not saved)", "配置预览（未保存）")) + "\n\n" + m.draft.preview() + "\n\n" + l("Enter / Esc back", "Enter / Esc 返回")
	}
	if m.loading {
		return m.spin.View() + " " + l("Reading SSH configuration…", "正在读取 SSH 配置…")
	}
	content := m.hosts.View()
	if len(m.hosts.Items()) == 0 {
		content = l("No matching hosts", "没有匹配的主机")
		if len(m.all) == 0 {
			content = l("No hosts configured", "尚未配置主机")
		}
	} else if h, ok := m.hosts.SelectedItem().(host); ok {
		details := m.details(h)
		if m.width >= 72 {
			content = lipgloss.JoinHorizontal(lipgloss.Top, lipgloss.NewStyle().Width(m.width/2).Render(content), details)
		} else {
			content += "\n" + details
		}
	}
	page := fmt.Sprintf("%d/%d", m.hosts.Paginator.Page+1, max(1, m.hosts.Paginator.TotalPages))
	hint := l("Enter connect · ↑↓ select · ←→ page · / search · a preview · q quit", "回车连接 · ↑↓ 选择 · ←→ 翻页 · / 搜索 · a 预览 · q 退出")
	if m.search.Focused() {
		hint = l("Enter apply · Esc clear", "Enter 应用 · Esc 清空")
	}
	return strings.Join([]string{m.theme.HeadingText(l("SSH hosts", "SSH 主机")), m.search.View(), content, page, m.status, lipgloss.NewStyle().Width(m.width).Render(hint)}, "\n")
}
func (m *model) details(h host) string {
	title := m.l("Static configuration", "静态配置")
	if m.width < 72 {
		return title + "\n" + ansi.Truncate(h.user+"@"+h.address+"  Port "+h.port, m.width, "…")
	}
	cols := []table.Column{{Title: title, Width: 20}, {Title: m.l("Value", "值"), Width: max(5, m.width/2-25)}}
	t := table.New(table.WithColumns(cols), table.WithRows([]table.Row{{"HostName", h.address}, {"User", h.user}, {"Port", h.port}}), table.WithHeight(4), table.WithWidth(m.width/2))
	t.SetStyles(table.Styles{Header: lipgloss.NewStyle(), Cell: lipgloss.NewStyle(), Selected: lipgloss.NewStyle()})
	return t.View()
}
