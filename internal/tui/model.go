// Package tui browses, checks, connects, and losslessly edits SSH configuration.
package tui

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"time"

	"github.com/bestony/sshc/internal/connect"
	"github.com/bestony/sshc/internal/hosts"
	"github.com/bestony/sshc/internal/netprobe"
	"github.com/bestony/sshc/internal/settings"
	"github.com/bestony/sshc/internal/terminal"
	"github.com/bestony/sshc/internal/ui"
	"github.com/charmbracelet/bubbles/list"
	"github.com/charmbracelet/bubbles/spinner"
	"github.com/charmbracelet/bubbles/table"
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
)

type Error struct {
	Code string
	Err  error
}

func (e *Error) Error() string { return e.Err.Error() }
// RunOptions passes runtime settings and test hooks into the TUI session.
type RunOptions struct {
	SSH         settings.SSHSpec
	BackupKeep  int
	Verify      hosts.VerifyOptions
	UserHomeDir func() (string, error)
	LookPath    func(string) (string, error)
	TargetOS    string
}

func Run(in io.Reader, out io.Writer, l localize, theme *ui.Theme, config string, initialFilter hosts.Filter) error {
	return RunWithOptions(in, out, l, theme, config, initialFilter, RunOptions{})
}

func RunWithOptions(in io.Reader, out io.Writer, l localize, theme *ui.Theme, config string, initialFilter hosts.Filter, opts RunOptions) error {
	if !terminal.IsTerminal(in) || !terminal.IsTerminal(out) {
		return &Error{"tty_required", errors.New(l("--tui requires interactive input and output", "--tui 需要交互终端输入和输出"))}
	}
	m := newModel(l, theme)
	m.config = config
	m.readOnly = config != ""
	m.initialFilter = initialFilter
	m.verifyOpts = opts.Verify
	m.sshSpec = opts.SSH.Normalized()
	m.backupKeep = opts.BackupKeep
	m.userHomeDir = opts.UserHomeDir
	m.lookPath = opts.LookPath
	m.targetOS = opts.TargetOS
	defer m.cancelCheck()
	_, err := tea.NewProgram(m, tea.WithInput(in), tea.WithOutput(out), tea.WithAltScreen()).Run()
	if err != nil {
		return &Error{"terminal_error", fmt.Errorf("%s: %w", l("Terminal error", "终端错误"), err)}
	}
	if m.err != nil {
		return &Error{"file_read_error", fmt.Errorf("%s: %w", l("Cannot read SSH configuration", "无法读取 SSH 配置"), m.err)}
	}
	return nil
}

type viewMode uint8

const (
	modeBrowse viewMode = iota
	modeAdd
	modeScopeSelect
	modeEdit
	modeDiffConfirm
)

type rowDelegate struct {
	theme  *ui.Theme
	lookup func(alias string) (netprobe.Result, bool)
}

func (rowDelegate) Height() int                         { return 1 }
func (rowDelegate) Spacing() int                        { return 0 }
func (rowDelegate) Update(tea.Msg, *list.Model) tea.Cmd { return nil }
func (d rowDelegate) Render(w io.Writer, m list.Model, i int, item list.Item) {
	switch it := item.(type) {
	case groupHeader:
		fmt.Fprint(w, ansi.Truncate(d.theme.HeadingText("▸ "+display(it.name)), m.Width(), "…"))
		return
	case host:
		mark := "    "
		if i == m.Index() {
			mark = "  > "
		}
		dot := ""
		if d.lookup != nil {
			if r, ok := d.lookup(it.alias); ok {
				dot = renderStatusDot(d.theme, r.Status) + " "
			}
		}
		line := mark + dot + d.theme.Alias(display(it.alias)) + "  " + it.address
		if len(it.tags) > 0 {
			line += "  " + d.theme.TagText(display(strings.Join(it.tags, ",")))
		}
		fmt.Fprint(w, ansi.Truncate(line, m.Width(), "…"))
	}
}

func renderStatusDot(theme *ui.Theme, st netprobe.Status) string {
	switch st {
	case netprobe.StatusOpen:
		return theme.Render(theme.Success, "●")
	case netprobe.StatusTimeout:
		return theme.Render(theme.Warning, "○")
	default:
		return theme.Render(theme.Error, "×")
	}
}

type loaded struct {
	hosts           []host
	totalConfigured int
	err             error
}
type connectionEnded struct{ err error }
type checkDone struct {
	gen     uint64
	results []netprobe.Result
}

type model struct {
	config, status    string
	readOnly          bool
	initialFilter     hosts.Filter
	verifyOpts        hosts.VerifyOptions
	totalConfigured   int
	l                 localize
	theme             *ui.Theme
	mode              viewMode
	all               []host
	hosts             list.Model
	search            textinput.Model
	spin              spinner.Model
	loading           bool
	checking          bool
	checkGen          uint64
	checkCancel       context.CancelFunc
	checks            map[string]netprobe.Result
	probeFn           func(ctx context.Context, targets []netprobe.Target) []netprobe.Result
	err               error
	width, height     int
	addEd             *addEditor
	scopeSel          *scopeSelect
	editEd            *editEditor
	confirm           *diffConfirm
	selectAfterReload string
	sshSpec           settings.SSHSpec
	backupKeep        int
	userHomeDir       func() (string, error)
	lookPath          func(string) (string, error)
	targetOS          string
}

func defaultProbe(ctx context.Context, targets []netprobe.Target) []netprobe.Result {
	return netprobe.CheckAll(ctx, targets, netprobe.Options{
		Timeout:        netprobe.DefaultTimeout,
		MaxConcurrency: netprobe.DefaultMaxConcurrency,
	})
}

func newModel(l localize, theme *ui.Theme) *model {
	m := &model{
		l:       l,
		theme:   theme,
		mode:    modeBrowse,
		checks:  make(map[string]netprobe.Result),
		probeFn: defaultProbe,
		spin:    spinner.New(),
		loading: true,
		width:   80,
		height:  24,
	}
	delegate := rowDelegate{
		theme: theme,
		lookup: func(alias string) (netprobe.Result, bool) {
			r, ok := m.checks[alias]
			return r, ok
		},
	}
	hostsList := list.New(nil, delegate, 40, 10)
	hostsList.SetFilteringEnabled(false)
	hostsList.SetShowTitle(false)
	hostsList.SetShowStatusBar(false)
	hostsList.SetShowHelp(false)
	hostsList.SetShowPagination(false)
	hostsList.DisableQuitKeybindings()
	search := textinput.New()
	search.Prompt = "/ "
	search.Placeholder = l("Search hosts", "搜索主机")
	m.hosts = hostsList
	m.search = search
	return m
}

func (m *model) isReadOnly() bool { return m.readOnly || m.config != "" }

func (m *model) Init() tea.Cmd {
	return tea.Batch(m.spin.Tick, m.reload)
}
func (m *model) reload() tea.Msg {
	rows, total, err := readHosts(m.config, m.initialFilter)
	return loaded{hosts: rows, totalConfigured: total, err: err}
}
func (m *model) cancelCheck() {
	if m.checkCancel != nil {
		m.checkCancel()
		m.checkCancel = nil
	}
	m.checking = false
}

func (m *model) clearEditState() {
	m.mode = modeBrowse
	m.addEd = nil
	m.scopeSel = nil
	m.editEd = nil
	m.confirm = nil
}

func (m *model) startCheck() tea.Cmd {
	items := m.hosts.Items()
	if m.loading || len(items) == 0 {
		return nil
	}
	var targets []netprobe.Target
	var immediate []netprobe.Result
	for _, item := range items {
		h, ok := item.(host)
		if !ok {
			continue
		}
		targetHost := h.rawHost
		if targetHost == "" {
			targetHost = h.address
		}
		if h.portErr != "" {
			errMsg := h.portErr
			immediate = append(immediate, netprobe.Result{
				Alias:           h.alias,
				Host:            targetHost,
				Port:            0,
				Status:          netprobe.StatusError,
				Error:           &errMsg,
				KnockConfigured: h.knockConfigured,
			})
			continue
		}
		port := h.portNum
		if port == 0 {
			port = 22
		}
		targets = append(targets, netprobe.Target{
			Alias:           h.alias,
			Host:            targetHost,
			Port:            port,
			KnockConfigured: h.knockConfigured,
		})
	}
	if len(targets) == 0 && len(immediate) == 0 {
		return nil
	}
	m.cancelCheck()
	m.checkGen++
	gen := m.checkGen
	if len(targets) == 0 {
		return func() tea.Msg { return checkDone{gen: gen, results: immediate} }
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.checkCancel = cancel
	m.checking = true
	probe := m.probeFn
	if probe == nil {
		probe = defaultProbe
	}
	return tea.Batch(m.spin.Tick, func() tea.Msg {
		defer cancel()
		results := probe(ctx, targets)
		if len(immediate) > 0 {
			results = append(results, immediate...)
		}
		return checkDone{gen: gen, results: results}
	})
}

func (m *model) connectSelected() tea.Cmd {
	h, ok := m.hosts.SelectedItem().(host)
	if !ok {
		return nil
	}
	m.cancelCheck()
	launch, _, err := connect.Prepare(h.alias, m.config, nil, connect.ConfigEnvHook(m.config))
	if err == nil {
		launch = launch.WithSSH(m.sshSpec, m.lookPath, m.userHomeDir)
		var cmd *exec.Cmd
		cmd, err = launch.Command()
		if err == nil {
			return tea.ExecProcess(cmd, func(e error) tea.Msg { return connectionEnded{e} })
		}
	}
	var nfe *settings.SSHNotFoundError
	if errors.As(err, &nfe) && nfe.Spec.FromConfig() {
		msg := m.l(
			fmt.Sprintf(`Configured ssh binary "%s" (set by "ssh" in config.toml) not found`, nfe.Spec.Value),
			fmt.Sprintf(`找不到 config.toml 中 ssh 设置指定的程序 "%s"`, nfe.Spec.Value),
		)
		m.status = m.l("Connection failed", "连接失败") + " · " + display(msg)
		return nil
	}
	m.status = m.l("Connection failed", "连接失败") + " · " + display(err.Error())
	return nil
}

func (m *model) guardWritable() bool {
	if m.isReadOnly() {
		m.status = m.theme.WarnText(m.l(
			"Read-only mode: editing is only supported for the default ~/.ssh/config",
			"只读模式：仅默认 ~/.ssh/config 支持写入",
		))
		return false
	}
	return true
}

func (m *model) startAdd() tea.Cmd {
	if !m.guardWritable() {
		return nil
	}
	m.cancelCheck()
	m.status = ""
	m.addEd = newAddEditor(m.l, m.width, m.height)
	m.mode = modeAdd
	return nil
}

func (m *model) loadDefaultCatalog() (*hosts.Catalog, error) {
	cat, err := loadDefaultCatalog()
	if err != nil {
		return nil, err
	}
	cat.BackupKeep = m.backupKeep
	return cat, nil
}

func (m *model) submitAdd() tea.Cmd {
	if m.addEd == nil {
		return nil
	}
	req, err := m.addEd.buildRequest(m.l)
	if err != nil {
		m.addEd.errMsg = err.Error()
		return nil
	}
	cat, err := m.loadDefaultCatalog()
	if err != nil {
		m.addEd.errMsg = formatHostError(m.l, err)
		return nil
	}
	plan, err := cat.Plan(req)
	if err != nil {
		m.addEd.errMsg = formatHostError(m.l, err)
		return nil
	}
	if err := plan.Capture(); err != nil {
		m.addEd.errMsg = formatHostError(m.l, err)
		return nil
	}
	m.addEd.errMsg = ""
	m.confirm = newDiffConfirm(plan, modeAdd, m.theme, m.width, m.height)
	m.mode = modeDiffConfirm
	return nil
}

func (m *model) startEdit() tea.Cmd {
	if !m.guardWritable() {
		return nil
	}
	h, ok := m.hosts.SelectedItem().(host)
	if !ok {
		return nil
	}
	m.cancelCheck()
	cat, err := m.loadDefaultCatalog()
	if err != nil {
		m.status = m.theme.ErrorText(formatHostError(m.l, err))
		return nil
	}
	info, err := cat.InspectBlock(h.alias)
	if err != nil {
		m.status = m.theme.ErrorText(formatHostError(m.l, err))
		return nil
	}
	m.status = ""
	if info.Shared {
		m.scopeSel = newScopeSelect(info)
		m.mode = modeScopeSelect
		return nil
	}
	m.editEd = newEditEditor(info, false, false, m.width, m.height)
	m.mode = modeEdit
	return nil
}

func (m *model) submitEdit() tea.Cmd {
	if m.editEd == nil {
		return nil
	}
	req := m.editEd.buildRequest()
	cat, err := m.loadDefaultCatalog()
	if err != nil {
		m.editEd.errMsg = formatHostError(m.l, err)
		return nil
	}
	plan, err := cat.PlanEdit(req)
	if err != nil {
		m.editEd.errMsg = formatHostError(m.l, err)
		return nil
	}
	if plan.Diff() == "" {
		m.clearEditState()
		m.status = m.theme.WarnText(m.l("No change", "无更改"))
		return nil
	}
	if err := plan.Capture(); err != nil {
		m.editEd.errMsg = formatHostError(m.l, err)
		return nil
	}
	m.editEd.errMsg = ""
	m.confirm = newDiffConfirm(plan, modeEdit, m.theme, m.width, m.height)
	m.mode = modeDiffConfirm
	return nil
}

func (m *model) startDelete() tea.Cmd {
	if !m.guardWritable() {
		return nil
	}
	h, ok := m.hosts.SelectedItem().(host)
	if !ok {
		return nil
	}
	m.cancelCheck()
	cat, err := m.loadDefaultCatalog()
	if err != nil {
		m.status = m.theme.ErrorText(formatHostError(m.l, err))
		return nil
	}
	plan, err := cat.Plan(hosts.Request{Command: "rm", Alias: h.alias})
	if err != nil {
		m.status = m.theme.ErrorText(formatHostError(m.l, err))
		return nil
	}
	if err := plan.Capture(); err != nil {
		m.status = m.theme.ErrorText(formatHostError(m.l, err))
		return nil
	}
	m.status = ""
	m.confirm = newDiffConfirm(plan, modeBrowse, m.theme, m.width, m.height)
	m.mode = modeDiffConfirm
	return nil
}

func (m *model) startUndo() tea.Cmd {
	if !m.guardWritable() {
		return nil
	}
	m.cancelCheck()
	cat, err := m.loadDefaultCatalog()
	if err != nil {
		m.status = m.theme.ErrorText(formatHostError(m.l, err))
		return nil
	}
	plan, err := cat.UndoPlan()
	if err != nil {
		m.status = m.theme.ErrorText(formatHostError(m.l, err))
		return nil
	}
	if err := plan.Capture(); err != nil {
		m.status = m.theme.ErrorText(formatHostError(m.l, err))
		return nil
	}
	m.status = ""
	m.confirm = newDiffConfirm(plan, modeBrowse, m.theme, m.width, m.height)
	m.mode = modeDiffConfirm
	return nil
}

func (m *model) commitConfirm() tea.Cmd {
	if m.confirm == nil || m.confirm.plan == nil {
		m.clearEditState()
		return nil
	}
	plan := m.confirm.plan
	plan.Verify = m.verifyOpts
	allAliases := m.editEd != nil && m.editEd.allAliases
	backup, err := plan.Commit()
	m.clearEditState()
	if err != nil {
		m.status = m.theme.ErrorText(formatHostError(m.l, err))
		var he *hosts.Error
		if errors.As(err, &he) && he.Code == "concurrent_modification" {
			return m.reload
		}
		return nil
	}
	if plan.Command == "undo" || allAliases {
		m.checks = make(map[string]netprobe.Result)
	} else if plan.Alias != "" {
		delete(m.checks, plan.Alias)
	}
	if backup == "" {
		m.status = m.theme.WarnText(m.l("No change", "无更改"))
	} else {
		msg := m.theme.SuccessText(formatCommitSuccess(m.l, plan, backup))
		if warnText := formatVerifyWarningTUI(m.l, plan.VerifyWarnings); warnText != "" {
			msg += " · " + m.theme.WarnText(warnText)
		}
		m.status = msg
	}
	if plan.Command == "add" || plan.Command == "edit" {
		m.selectAfterReload = plan.Alias
	}
	return m.reload
}

func (m *model) refresh() {
	rows := filter(m.all, m.search.Value())
	items := buildGroupedItems(rows, m.l)
	m.hosts.SetItems(items)
	if m.selectAfterReload != "" {
		for i, item := range items {
			if h, ok := item.(host); ok && h.alias == m.selectAfterReload {
				m.hosts.Select(i)
				m.selectAfterReload = ""
				return
			}
		}
		m.selectAfterReload = ""
	}
	m.hosts.Select(0)
	m.ensureHostSelected(1)
}
func (m *model) ensureHostSelected(dir int) {
	items := m.hosts.Items()
	if len(items) == 0 {
		return
	}
	idx := m.hosts.Index()
	if idx >= 0 && idx < len(items) {
		if _, ok := items[idx].(host); ok {
			return
		}
	}
	if dir == 0 {
		dir = 1
	}
	for j := idx + dir; j >= 0 && j < len(items); j += dir {
		if _, ok := items[j].(host); ok {
			m.hosts.Select(j)
			return
		}
	}
	for j := idx - dir; j >= 0 && j < len(items); j -= dir {
		if _, ok := items[j].(host); ok {
			m.hosts.Select(j)
			return
		}
	}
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
	if m.addEd != nil {
		m.addEd.resize(m.width, m.height)
	}
	if m.editEd != nil {
		m.editEd.resize(m.width, m.height)
	}
	if m.confirm != nil {
		m.confirm.resize(m.width, m.height, m.theme)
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
			m.cancelCheck()
			return m, tea.Quit
		}
		m.all = v.hosts
		if v.totalConfigured > 0 || len(v.hosts) == 0 {
			m.totalConfigured = v.totalConfigured
		} else {
			m.totalConfigured = len(v.hosts)
		}
		m.refresh()
		return m, nil
	case checkDone:
		if v.gen != m.checkGen {
			return m, nil
		}
		m.checking = false
		m.checkCancel = nil
		if m.checks == nil {
			m.checks = make(map[string]netprobe.Result, len(v.results))
		}
		for _, r := range v.results {
			m.checks[r.Alias] = r
		}
		return m, nil
	case spinner.TickMsg:
		if m.loading || m.checking {
			m.spin, cmd = m.spin.Update(v)
		}
		return m, cmd
	case tea.KeyMsg:
		if v.String() == "ctrl+c" {
			m.cancelCheck()
			m.clearEditState()
			return m, tea.Quit
		}
	}

	switch m.mode {
	case modeAdd:
		if m.addEd == nil {
			m.clearEditState()
			return m, nil
		}
		act, edCmd := m.addEd.update(msg, m.l)
		switch act {
		case addActionCancel:
			m.clearEditState()
			return m, nil
		case addActionSubmit:
			return m, m.submitAdd()
		}
		return m, edCmd

	case modeScopeSelect:
		if m.scopeSel == nil {
			m.clearEditState()
			return m, nil
		}
		choice, done := m.scopeSel.update(msg)
		if done {
			info := m.scopeSel.info
			m.scopeSel = nil
			switch choice {
			case scopeChoiceSplit:
				m.editEd = newEditEditor(info, true, false, m.width, m.height)
				m.mode = modeEdit
			case scopeChoiceAllAliases:
				m.editEd = newEditEditor(info, false, true, m.width, m.height)
				m.mode = modeEdit
			default:
				m.clearEditState()
			}
		}
		return m, nil

	case modeEdit:
		if m.editEd == nil {
			m.clearEditState()
			return m, nil
		}
		act, edCmd := m.editEd.update(msg, m.l)
		switch act {
		case editActionCancel:
			m.clearEditState()
			return m, nil
		case editActionSubmit:
			return m, m.submitEdit()
		}
		return m, edCmd

	case modeDiffConfirm:
		if m.confirm == nil {
			m.clearEditState()
			return m, nil
		}
		if keyMsg, ok := msg.(tea.KeyMsg); ok {
			switch keyMsg.String() {
			case "y", "Y":
				return m, m.commitConfirm()
			case "n", "N", "esc":
				m.clearEditState()
				return m, nil
			case "b", "B":
				if m.confirm.returnMode == modeAdd && m.addEd != nil {
					m.confirm = nil
					m.mode = modeAdd
					return m, nil
				}
				if m.confirm.returnMode == modeEdit && m.editEd != nil {
					m.confirm = nil
					m.mode = modeEdit
					return m, nil
				}
				return m, nil
			case "up", "down", "k", "j", "pgup", "pgdown", "home", "end":
				return m, m.confirm.updateScroll(msg)
			default:
				// Ignore other keys (including bare Enter, a/e/d/u/c/q) for default-safe confirmation.
				return m, nil
			}
		}
		return m, m.confirm.updateScroll(msg)
	}

	// modeBrowse
	if keyMsg, ok := msg.(tea.KeyMsg); ok {
		k := keyMsg.String()
		if m.search.Focused() {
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
				m.cancelCheck()
				return m, tea.Quit
			case "/":
				return m, m.search.Focus()
			case "esc":
				m.search.Reset()
				m.refresh()
				return m, nil
			case "c":
				return m, m.startCheck()
			case "a":
				return m, m.startAdd()
			case "e":
				return m, m.startEdit()
			case "d":
				return m, m.startDelete()
			case "u":
				return m, m.startUndo()
			}
		}
	}
	if m.search.Focused() {
		old := m.search.Value()
		m.search, cmd = m.search.Update(msg)
		if m.search.Value() != old {
			m.refresh()
		}
	} else {
		navDir := 1
		if km, ok := msg.(tea.KeyMsg); ok {
			switch km.String() {
			case "up", "k", "pgup", "b", "ctrl+u", "end", "G":
				navDir = -1
			}
		}
		m.hosts, cmd = m.hosts.Update(msg)
		m.ensureHostSelected(navDir)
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
	switch m.mode {
	case modeAdd:
		if m.addEd != nil {
			return m.addEd.view(l, m.theme)
		}
	case modeScopeSelect:
		if m.scopeSel != nil {
			return m.scopeSel.view(l, m.theme)
		}
	case modeEdit:
		if m.editEd != nil {
			return m.editEd.view(l, m.theme)
		}
	case modeDiffConfirm:
		if m.confirm != nil {
			return m.confirm.view(l, m.theme, m.width)
		}
	}

	if m.loading {
		return m.spin.View() + " " + l("Reading SSH configuration…", "正在读取 SSH 配置…")
	}

	heading := l("SSH hosts", "SSH 主机")
	if m.isReadOnly() {
		heading += " " + l("[Read-Only]", "[只读]")
	}

	content := m.hosts.View()
	if len(m.hosts.Items()) == 0 {
		content = l("No matching hosts", "没有匹配的主机")
		if m.totalConfigured == 0 && len(m.all) == 0 {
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
	if m.checking {
		page += "  " + m.spin.View() + " " + l("Checking ports…", "正在检查端口…")
	}

	var hint string
	if m.search.Focused() {
		hint = l("Enter apply · Esc clear", "Enter 应用 · Esc 清空")
	} else if m.isReadOnly() {
		hint = l("Enter connect · ↑↓ select · ←→ page · / search · c check · [read-only] · q quit", "回车连接 · ↑↓ 选择 · ←→ 翻页 · / 搜索 · c 检查端口 · [只读] · q 退出")
	} else {
		hint = l("Enter connect · ↑↓ select · ←→ page · / search · c check · a add · e edit · d delete · u undo · q quit", "回车连接 · ↑↓ 选择 · ←→ 翻页 · / 搜索 · c 检查端口 · a 新增 · e 编辑 · d 删除 · u 撤销 · q 退出")
	}
	header := m.theme.HeadingText(heading)
	if badge := m.filterBadge(); badge != "" {
		header += "  " + m.theme.TagText(badge)
	}
	return strings.Join([]string{
		header,
		m.search.View(),
		content,
		page,
		m.status,
		lipgloss.NewStyle().Width(m.width).Render(hint),
	}, "\n")
}

func (m *model) filterBadge() string {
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

func (m *model) details(h host) string {
	title := m.l("Static configuration", "静态配置")
	r, checked := m.checks[h.alias]
	statusVal := ""
	if checked {
		if r.Status == netprobe.StatusError && r.Error != nil && r.Port == 0 {
			statusVal = fmt.Sprintf("%s (%s)", r.Status, display(*r.Error))
		} else {
			dur := netprobe.FormatDuration(time.Duration(r.LatencyMS) * time.Millisecond)
			statusVal = fmt.Sprintf("%s (%s)", r.Status, dur)
		}
	}
	knockVal := ""
	if h.knockConfigured {
		knockVal = m.l("knock configured", "已设敲门")
	}
	tagsVal := display(strings.Join(h.tags, ","))
	groupVal := display(h.group)
	if m.width < 72 {
		line := h.user + "@" + h.address + "  Port " + h.port
		if groupVal != "" {
			line += "  [" + groupVal + "]"
		}
		if tagsVal != "" {
			line += "  #" + tagsVal
		}
		if statusVal != "" {
			line += "  " + statusVal
		}
		if knockVal != "" {
			line += "  (" + knockVal + ")"
		}
		return title + "\n" + ansi.Truncate(line, m.width, "…")
	}
	rows := []table.Row{
		{"HostName", h.address},
		{"User", h.user},
		{"Port", h.port},
	}
	if h.file != "" {
		rows = append(rows, table.Row{m.l("File", "文件"), fmt.Sprintf("%s:%d", display(prettyPath(h.file)), h.line)})
	}
	if groupVal != "" {
		rows = append(rows, table.Row{m.l("Group", "分组"), groupVal})
	}
	if tagsVal != "" {
		rows = append(rows, table.Row{m.l("Tags", "标签"), tagsVal})
	}
	if statusVal != "" {
		rows = append(rows, table.Row{m.l("Status", "状态"), statusVal})
	}
	if knockVal != "" {
		rows = append(rows, table.Row{m.l("Knock", "敲门"), knockVal})
	}
	cols := []table.Column{{Title: title, Width: 20}, {Title: m.l("Value", "值"), Width: max(5, m.width/2-25)}}
	t := table.New(table.WithColumns(cols), table.WithRows(rows), table.WithHeight(1+len(rows)), table.WithWidth(m.width/2))
	t.SetStyles(table.Styles{Header: lipgloss.NewStyle(), Cell: lipgloss.NewStyle(), Selected: lipgloss.NewStyle()})
	return t.View()
}
