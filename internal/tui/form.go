package tui

import (
	"fmt"
	"strings"

	"github.com/bestony/sshc/internal/hosts"
	"github.com/bestony/sshc/internal/ui"
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
)

type localize func(string, string) string

const (
	addFieldAlias = iota
	addFieldHostName
	addFieldUser
	addFieldPort
	addFieldIdentityFile
	addFieldTags
	addFieldGroup
	addCoreFieldCount
)

type addEditor struct {
	inputs     [addCoreFieldCount]textinput.Model
	extras     []hosts.Setting
	cursor     int // 0..6 inputs, 7..7+len(extras)-1 extra options, +0 add option, +1 review diff
	picker     *optionPicker
	pickerEdit int // -1 when adding new extra option, >=0 when editing extras[pickerEdit]
	errMsg     string
	width      int
	height     int
}

func newAddEditor(l localize, width, height int) *addEditor {
	placeholders := [addCoreFieldCount]struct{ en, zh string }{
		{"e.g. demo", "例如 demo"},
		{"e.g. example.org", "例如 example.org"},
		{"optional", "可选"},
		{"optional (1–65535)", "可选（1–65535）"},
		{"optional (e.g. ~/.ssh/id_ed25519)", "可选（如 ~/.ssh/id_ed25519）"},
		{"optional, comma-separated (e.g. prod,web)", "可选，逗号分隔（如 prod,web）"},
		{"optional (e.g. work)", "可选（如 work）"},
	}
	ed := &addEditor{
		pickerEdit: -1,
		width:      max(20, width),
		height:     max(10, height),
	}
	for i := 0; i < addCoreFieldCount; i++ {
		ti := textinput.New()
		ti.Prompt = ""
		ti.Placeholder = l(placeholders[i].en, placeholders[i].zh)
		ti.Width = max(16, ed.width-24)
		ed.inputs[i] = ti
	}
	ed.inputs[0].Focus()
	return ed
}

func (e *addEditor) resize(w, h int) {
	e.width = max(20, w)
	e.height = max(10, h)
	inputW := max(16, e.width-24)
	for i := range e.inputs {
		e.inputs[i].Width = inputW
	}
	if e.picker != nil {
		e.picker.resize(e.width)
	}
}

func (e *addEditor) totalRows() int {
	return addCoreFieldCount + len(e.extras) + 2
}

func (e *addEditor) addOptionRow() int  { return addCoreFieldCount + len(e.extras) }
func (e *addEditor) reviewDiffRow() int { return addCoreFieldCount + len(e.extras) + 1 }

func (e *addEditor) setCursor(idx int) {
	total := e.totalRows()
	if idx < 0 {
		idx = 0
	}
	if idx >= total {
		idx = total - 1
	}
	for i := range e.inputs {
		e.inputs[i].Blur()
	}
	e.cursor = idx
	if e.cursor < addCoreFieldCount {
		e.inputs[e.cursor].Focus()
	}
}

func (e *addEditor) fieldLabel(idx int, l localize) string {
	switch idx {
	case addFieldAlias:
		return l("Host alias", "主机别名")
	case addFieldHostName:
		return "HostName"
	case addFieldUser:
		return l("User (optional)", "User（可选）")
	case addFieldPort:
		return l("Port (optional)", "Port（可选）")
	case addFieldIdentityFile:
		return l("IdentityFile (optional)", "IdentityFile（可选）")
	case addFieldTags:
		return l("Tags (optional)", "Tags（可选）")
	case addFieldGroup:
		return l("Group (optional)", "Group（可选）")
	default:
		return ""
	}
}

func (e *addEditor) applyExtraOption(key, value string) {
	if e.pickerEdit >= 0 && e.pickerEdit < len(e.extras) {
		if value == "" {
			e.extras = append(e.extras[:e.pickerEdit], e.extras[e.pickerEdit+1:]...)
			e.setCursor(min(e.cursor, e.totalRows()-1))
		} else {
			e.extras[e.pickerEdit].Value = value
		}
		e.pickerEdit = -1
		return
	}
	switch key {
	case "HostName":
		e.inputs[addFieldHostName].SetValue(value)
		return
	case "User":
		e.inputs[addFieldUser].SetValue(value)
		return
	case "Port":
		e.inputs[addFieldPort].SetValue(value)
		return
	case "IdentityFile":
		e.inputs[addFieldIdentityFile].SetValue(value)
		return
	}
	for i := range e.extras {
		if strings.EqualFold(e.extras[i].Key, key) {
			e.extras[i].Key = key
			e.extras[i].Value = value
			return
		}
	}
	e.extras = append(e.extras, hosts.Setting{Key: key, Value: value})
}

func (e *addEditor) buildRequest(l localize) (hosts.Request, error) {
	alias := strings.TrimSpace(e.inputs[addFieldAlias].Value())
	if alias == "" {
		return hosts.Request{}, fmt.Errorf("%s: %s", l("Host alias", "主机别名"), l("value is required", "值不能为空"))
	}
	if err := hosts.ValidateAlias(alias); err != nil {
		return hosts.Request{}, fmt.Errorf("%s: %s", l("Host alias", "主机别名"), l("must be a concrete alias without spaces or wildcards", "必须为不含空白或通配符的具体别名"))
	}

	hostName := strings.TrimSpace(e.inputs[addFieldHostName].Value())
	if hostName == "" {
		return hosts.Request{}, fmt.Errorf("HostName: %s", l("value is required", "值不能为空"))
	}
	settings := make([]hosts.Setting, 0, 4+len(e.extras))
	hnSetting, err := hosts.ValidateSetting(hosts.Setting{Key: "HostName", Value: hostName}, false, false)
	if err != nil {
		return hosts.Request{}, fmt.Errorf("HostName: %s", formatHostError(l, err))
	}
	settings = append(settings, hnSetting)

	for _, pair := range []struct {
		idx int
		key string
	}{
		{addFieldUser, "User"},
		{addFieldPort, "Port"},
		{addFieldIdentityFile, "IdentityFile"},
	} {
		val := strings.TrimSpace(e.inputs[pair.idx].Value())
		if val == "" {
			continue
		}
		v, verr := hosts.ValidateSetting(hosts.Setting{Key: pair.key, Value: val}, false, false)
		if verr != nil {
			return hosts.Request{}, fmt.Errorf("%s: %s", pair.key, formatHostError(l, verr))
		}
		settings = append(settings, v)
	}

	var tags []string
	rawTags := strings.TrimSpace(e.inputs[addFieldTags].Value())
	if rawTags != "" {
		for _, part := range strings.Split(rawTags, ",") {
			tag := strings.TrimSpace(part)
			if err := hosts.ValidateTag(tag); err != nil {
				return hosts.Request{}, fmt.Errorf("Tags: %s", l("invalid or empty tag item", "标签包含空项或无效字符"))
			}
			tags = append(tags, tag)
		}
	}

	group := strings.TrimSpace(e.inputs[addFieldGroup].Value())
	if err := hosts.ValidateGroup(group); err != nil {
		return hosts.Request{}, fmt.Errorf("Group: %s", l("invalid group value", "分组值无效"))
	}

	seen := map[string]bool{}
	for _, s := range settings {
		seen[s.Key] = true
	}
	for _, extra := range e.extras {
		v, verr := hosts.ValidateSetting(extra, false, false)
		if verr != nil {
			return hosts.Request{}, fmt.Errorf("%s: %s", display(extra.Key), formatHostError(l, verr))
		}
		if seen[v.Key] {
			return hosts.Request{}, fmt.Errorf("%s: %s", v.Key, l("duplicate option", "重复选项"))
		}
		seen[v.Key] = true
		settings = append(settings, v)
	}

	return hosts.Request{
		Command:  "add",
		Alias:    alias,
		Tags:     tags,
		Group:    group,
		Settings: settings,
	}, nil
}

type addAction uint8

const (
	addActionNone addAction = iota
	addActionCancel
	addActionSubmit
)

func (e *addEditor) update(msg tea.Msg, l localize) (addAction, tea.Cmd) {
	if e.picker != nil {
		res, cmd := e.picker.update(msg, l)
		if res.cancelled {
			e.picker = nil
			e.pickerEdit = -1
			return addActionNone, nil
		}
		if res.submitted {
			e.applyExtraOption(res.key, res.value)
			e.picker = nil
			e.errMsg = ""
			return addActionNone, nil
		}
		return addActionNone, cmd
	}

	if keyMsg, ok := msg.(tea.KeyMsg); ok {
		k := keyMsg.String()
		if e.cursor < addCoreFieldCount && keyMsg.Type == tea.KeyRunes && strings.ContainsAny(string(keyMsg.Runes), "\r\n") {
			e.errMsg = e.fieldLabel(e.cursor, l) + ": " + l("Enter a single line", "请输入单行内容")
			return addActionNone, nil
		}
		switch k {
		case "esc":
			return addActionCancel, nil
		case "ctrl+s":
			return addActionSubmit, nil
		case "up", "shift+tab":
			e.setCursor(e.cursor - 1)
			return addActionNone, nil
		case "down", "tab":
			e.setCursor(e.cursor + 1)
			return addActionNone, nil
		case "enter":
			switch {
			case e.cursor < addCoreFieldCount:
				e.setCursor(e.cursor + 1)
				return addActionNone, nil
			case e.cursor >= addCoreFieldCount && e.cursor < e.addOptionRow():
				idx := e.cursor - addCoreFieldCount
				e.pickerEdit = idx
				e.picker = newValueOptionPicker(l, e.extras[idx].Key, e.extras[idx].Value, true, e.width)
				return addActionNone, nil
			case e.cursor == e.addOptionRow():
				e.pickerEdit = -1
				e.picker = newKeyOptionPicker(l, l("Add SSH option", "新增 SSH 选项"), e.width)
				return addActionNone, nil
			case e.cursor == e.reviewDiffRow():
				return addActionSubmit, nil
			}
		case "delete", "backspace", "x":
			if e.cursor >= addCoreFieldCount && e.cursor < e.addOptionRow() {
				idx := e.cursor - addCoreFieldCount
				e.extras = append(e.extras[:idx], e.extras[idx+1:]...)
				e.setCursor(min(e.cursor, e.totalRows()-1))
				e.errMsg = ""
				return addActionNone, nil
			}
		}
		if e.cursor < addCoreFieldCount {
			old := e.inputs[e.cursor].Value()
			var cmd tea.Cmd
			e.inputs[e.cursor], cmd = e.inputs[e.cursor].Update(msg)
			if e.inputs[e.cursor].Value() != old {
				e.errMsg = ""
			}
			return addActionNone, cmd
		}
		return addActionNone, nil
	}

	if e.cursor < addCoreFieldCount {
		var cmd tea.Cmd
		e.inputs[e.cursor], cmd = e.inputs[e.cursor].Update(msg)
		return addActionNone, cmd
	}
	return addActionNone, nil
}

func (e *addEditor) view(l localize, theme *ui.Theme) string {
	if e.picker != nil {
		return e.picker.view(l, theme)
	}
	var b strings.Builder
	b.WriteString(theme.HeadingText(l("Add SSH host", "新增 SSH 主机")))
	b.WriteString("\n\n")

	for i := 0; i < addCoreFieldCount; i++ {
		mark := "  "
		if i == e.cursor {
			mark = "> "
		}
		label := e.fieldLabel(i, l)
		fmt.Fprintf(&b, "%s%-22s %s\n", mark, label, e.inputs[i].View())
	}

	if len(e.extras) > 0 {
		b.WriteString("\n" + theme.SourceText(l("Extra SSH options (Enter edit · x remove):", "额外 SSH 选项（Enter 修改 · x 删除）：")) + "\n")
		for i, extra := range e.extras {
			rowIdx := addCoreFieldCount + i
			mark := "  "
			if rowIdx == e.cursor {
				mark = "> "
			}
			fmt.Fprintf(&b, "%s%-22s %s\n", mark, display(extra.Key), display(extra.Value))
		}
	}

	b.WriteByte('\n')
	addMark := "  "
	if e.cursor == e.addOptionRow() {
		addMark = "> "
	}
	fmt.Fprintf(&b, "%s[%s]\n", addMark, l("+ Add SSH option", "+ 新增 SSH 选项"))

	reviewMark := "  "
	if e.cursor == e.reviewDiffRow() {
		reviewMark = "> "
	}
	fmt.Fprintf(&b, "%s[%s]\n", reviewMark, l("Review diff & save", "预览变更并保存"))

	if e.errMsg != "" {
		b.WriteString("\n" + theme.ErrorText(e.errMsg) + "\n")
	}
	b.WriteString("\n" + l("↑↓ / Tab navigate · Enter next/select · Ctrl+S preview diff · Esc cancel", "↑↓ / Tab 切换 · Enter 下一项/选择 · Ctrl+S 预览变更 · Esc 取消"))
	return b.String()
}
