package tui

import (
	"fmt"
	"slices"
	"strings"

	"github.com/bestony/sshc/internal/hosts"
	"github.com/bestony/sshc/internal/sshconfig"
	"github.com/bestony/sshc/internal/ui"
	tea "github.com/charmbracelet/bubbletea"
)

type scopeChoice uint8

const (
	scopeChoiceSplit scopeChoice = iota
	scopeChoiceAllAliases
	scopeChoiceCancel
)

type scopeSelect struct {
	info    *hosts.BlockInfo
	options []scopeChoice
	cursor  int
}

func newScopeSelect(info *hosts.BlockInfo) *scopeSelect {
	opts := []scopeChoice{}
	if info.Splittable {
		opts = append(opts, scopeChoiceSplit)
	}
	opts = append(opts, scopeChoiceAllAliases, scopeChoiceCancel)
	return &scopeSelect{
		info:    info,
		options: opts,
		cursor:  0,
	}
}

func (s *scopeSelect) update(msg tea.Msg) (scopeChoice, bool) {
	keyMsg, ok := msg.(tea.KeyMsg)
	if !ok {
		return scopeChoiceCancel, false
	}
	switch keyMsg.String() {
	case "esc":
		return scopeChoiceCancel, true
	case "up", "k":
		s.cursor = (s.cursor - 1 + len(s.options)) % len(s.options)
	case "down", "j":
		s.cursor = (s.cursor + 1) % len(s.options)
	case "enter":
		return s.options[s.cursor], true
	}
	return scopeChoiceCancel, false
}

func (s *scopeSelect) view(l localize, theme *ui.Theme) string {
	var b strings.Builder
	b.WriteString(theme.HeadingText(l("Shared Host block", "多别名共享主机块")))
	b.WriteString("\n\n")
	fmt.Fprintf(&b, "%s  %s:%d\n", theme.Alias("Host "+display(strings.Join(s.info.Patterns, " "))), theme.SourceText(display(prettyPath(s.info.File))), s.info.Line)
	b.WriteByte('\n')
	if !s.info.Splittable {
		b.WriteString(theme.WarnText(l("This block contains wildcards or negated patterns, so splitting this alias is not allowed.", "此共享块包含通配或否定模式，不允许拆分当前别名。")))
		b.WriteString("\n\n")
	} else {
		b.WriteString(l("Choose how to edit this shared Host block:", "请选择修改此共享主机块的方式："))
		b.WriteString("\n\n")
	}
	for i, opt := range s.options {
		mark := "  "
		if i == s.cursor {
			mark = "> "
		}
		var label string
		switch opt {
		case scopeChoiceSplit:
			label = fmt.Sprintf(l("Split this alias only (%s)", "仅拆分当前别名（%s）"), display(s.info.Alias))
		case scopeChoiceAllAliases:
			label = l("Edit entire shared block", "修改整个共享块")
		case scopeChoiceCancel:
			label = l("Cancel", "取消")
		}
		b.WriteString(mark + label + "\n")
	}
	b.WriteString("\n" + l("↑↓ select · Enter confirm · Esc cancel", "↑↓ 选择 · Enter 确认 · Esc 取消"))
	return b.String()
}

var editCoreKeys = []string{"HostName", "User", "Port", "IdentityFile"}

type editDirectiveRow struct {
	entry        hosts.DirectiveEntry
	currentValue string
	deleted      bool
}

type editRowKind uint8

const (
	editRowExisting editRowKind = iota
	editRowUnsetCore
	editRowAdded
	editRowAddAction
	editRowReviewAction
)

type editRowRef struct {
	kind editRowKind
	idx  int
	key  string
}

type editAction uint8

const (
	editActionNone editAction = iota
	editActionCancel
	editActionSubmit
)

type editEditor struct {
	info       *hosts.BlockInfo
	split      bool
	allAliases bool
	existing   []editDirectiveRow
	added      []hosts.Setting
	cursor     int
	picker     *optionPicker
	pickerRef  *editRowRef
	errMsg     string
	width      int
	height     int
}

func newEditEditor(info *hosts.BlockInfo, split, allAliases bool, width, height int) *editEditor {
	existing := make([]editDirectiveRow, len(info.Directives))
	for i, d := range info.Directives {
		existing[i] = editDirectiveRow{
			entry:        d,
			currentValue: d.RawValue,
		}
	}
	return &editEditor{
		info:       info,
		split:      split,
		allAliases: allAliases,
		existing:   existing,
		width:      max(20, width),
		height:     max(10, height),
	}
}

func (e *editEditor) resize(w, h int) {
	e.width = max(20, w)
	e.height = max(10, h)
	if e.picker != nil {
		e.picker.resize(e.width)
	}
}

func (e *editEditor) rows() []editRowRef {
	out := make([]editRowRef, 0, len(e.existing)+len(editCoreKeys)+len(e.added)+2)
	presentKeys := make(map[string]bool)
	for i, row := range e.existing {
		out = append(out, editRowRef{kind: editRowExisting, idx: i, key: row.entry.CanonicalKey})
		if !row.deleted {
			presentKeys[strings.ToLower(row.entry.CanonicalKey)] = true
		}
	}
	for i, s := range e.added {
		out = append(out, editRowRef{kind: editRowAdded, idx: i, key: s.Key})
		presentKeys[strings.ToLower(s.Key)] = true
	}
	for _, core := range editCoreKeys {
		if !presentKeys[strings.ToLower(core)] {
			out = append(out, editRowRef{kind: editRowUnsetCore, key: core})
		}
	}
	out = append(out, editRowRef{kind: editRowAddAction})
	out = append(out, editRowRef{kind: editRowReviewAction})
	return out
}

func (e *editEditor) clampCursor() {
	rows := e.rows()
	if e.cursor < 0 {
		e.cursor = 0
	}
	if e.cursor >= len(rows) {
		e.cursor = len(rows) - 1
	}
}

func (e *editEditor) applyPickedOption(key, value string) {
	if e.pickerRef != nil {
		ref := *e.pickerRef
		e.pickerRef = nil
		switch ref.kind {
		case editRowExisting:
			if value == "" {
				e.existing[ref.idx].deleted = true
			} else {
				e.existing[ref.idx].currentValue = value
				e.existing[ref.idx].deleted = false
			}
			return
		case editRowAdded:
			if value == "" {
				e.added = append(e.added[:ref.idx], e.added[ref.idx+1:]...)
				e.clampCursor()
			} else {
				e.added[ref.idx].Value = value
			}
			return
		case editRowUnsetCore:
			if value == "" {
				return
			}
			// Fall through to upsert logic so if a deleted existing row has this key, we restore it in-place or add cleanly.
		}
	}

	spec, _ := sshconfig.LookupDirective(key)
	isMulti := spec.Kind == sshconfig.ValueAccumulate || spec.Kind == sshconfig.ValueSendEnv
	if !isMulti {
		for i := range e.existing {
			if strings.EqualFold(e.existing[i].entry.CanonicalKey, key) {
				e.existing[i].currentValue = value
				e.existing[i].deleted = false
				return
			}
		}
		for i := range e.added {
			if strings.EqualFold(e.added[i].Key, key) {
				e.added[i].Key = key
				e.added[i].Value = value
				return
			}
		}
	}
	e.added = append(e.added, hosts.Setting{Key: key, Value: value})
}

func (e *editEditor) buildRequest() hosts.EditRequest {
	var changes []hosts.DirectiveChange
	for _, row := range e.existing {
		switch {
		case row.deleted:
			changes = append(changes, hosts.DirectiveChange{
				Index: row.entry.Index,
				Op:    hosts.PatchDelete,
			})
		case row.currentValue != row.entry.RawValue:
			changes = append(changes, hosts.DirectiveChange{
				Index: row.entry.Index,
				Op:    hosts.PatchUpdate,
				Value: row.currentValue,
			})
		}
	}
	return hosts.EditRequest{
		Alias:      e.info.Alias,
		Changes:    changes,
		Add:        slices.Clone(e.added),
		Split:      e.split,
		AllAliases: e.allAliases,
	}
}

func (e *editEditor) update(msg tea.Msg, l localize) (editAction, tea.Cmd) {
	if e.picker != nil {
		res, cmd := e.picker.update(msg, l)
		if res.cancelled {
			e.picker = nil
			e.pickerRef = nil
			return editActionNone, nil
		}
		if res.submitted {
			e.applyPickedOption(res.key, res.value)
			e.picker = nil
			e.errMsg = ""
			e.clampCursor()
			return editActionNone, nil
		}
		return editActionNone, cmd
	}

	keyMsg, ok := msg.(tea.KeyMsg)
	if !ok {
		return editActionNone, nil
	}
	rows := e.rows()
	e.clampCursor()
	cur := rows[e.cursor]

	switch keyMsg.String() {
	case "esc":
		return editActionCancel, nil
	case "ctrl+s", "s":
		return editActionSubmit, nil
	case "up", "k":
		if e.cursor > 0 {
			e.cursor--
		}
	case "down", "j":
		if e.cursor < len(rows)-1 {
			e.cursor++
		}
	case "n":
		e.pickerRef = nil
		e.picker = newKeyOptionPicker(l, l("Add SSH option", "新增 SSH 选项"), e.width)
		e.errMsg = ""
	case "x", "delete", "backspace":
		switch cur.kind {
		case editRowExisting:
			e.existing[cur.idx].deleted = !e.existing[cur.idx].deleted
			e.errMsg = ""
		case editRowAdded:
			e.added = append(e.added[:cur.idx], e.added[cur.idx+1:]...)
			e.clampCursor()
			e.errMsg = ""
		}
	case "enter":
		switch cur.kind {
		case editRowExisting:
			row := e.existing[cur.idx]
			if row.entry.Unknown {
				e.errMsg = l("Unknown directive is preserved verbatim; press x to delete it", "未知关键字将按原文保留，可按 x 删除")
				return editActionNone, nil
			}
			ref := cur
			e.pickerRef = &ref
			e.picker = newValueOptionPicker(l, row.entry.CanonicalKey, row.currentValue, true, e.width)
			e.errMsg = ""
		case editRowUnsetCore:
			ref := cur
			e.pickerRef = &ref
			e.picker = newValueOptionPicker(l, cur.key, "", true, e.width)
			e.errMsg = ""
		case editRowAdded:
			ref := cur
			e.pickerRef = &ref
			e.picker = newValueOptionPicker(l, e.added[cur.idx].Key, e.added[cur.idx].Value, true, e.width)
			e.errMsg = ""
		case editRowAddAction:
			e.pickerRef = nil
			e.picker = newKeyOptionPicker(l, l("Add SSH option", "新增 SSH 选项"), e.width)
			e.errMsg = ""
		case editRowReviewAction:
			return editActionSubmit, nil
		}
	}
	return editActionNone, nil
}

func (e *editEditor) view(l localize, theme *ui.Theme) string {
	if e.picker != nil {
		return e.picker.view(l, theme)
	}
	var b strings.Builder
	heading := fmt.Sprintf(l("Edit Host %s", "编辑主机 %s"), display(e.info.Alias))
	if e.split {
		heading += l(" [split]", " [拆分当前别名]")
	} else if e.allAliases {
		heading += l(" [all aliases]", " [整个共享块]")
	}
	b.WriteString(theme.HeadingText(heading))
	b.WriteByte('\n')
	fmt.Fprintf(&b, "%s:%d\n\n", theme.SourceText(display(prettyPath(e.info.File))), e.info.Line)

	rows := e.rows()
	e.clampCursor()
	for i, ref := range rows {
		mark := "  "
		if i == e.cursor {
			mark = "> "
		}
		switch ref.kind {
		case editRowExisting:
			row := e.existing[ref.idx]
			key := display(row.entry.RawKeyword)
			if !row.entry.Unknown {
				key = display(row.entry.CanonicalKey)
			}
			val := display(row.currentValue)
			tag := ""
			if row.deleted {
				tag = " " + theme.ErrorText(l("[DEL]", "[待删]"))
			} else if row.currentValue != row.entry.RawValue {
				tag = " " + theme.WarnText(l("[MOD]", "[已改]"))
			} else if row.entry.Unknown {
				tag = " " + theme.SourceText(l("(unknown)", "（未知）"))
			}
			fmt.Fprintf(&b, "%s%-22s %s%s\n", mark, key, val, tag)
		case editRowAdded:
			s := e.added[ref.idx]
			fmt.Fprintf(&b, "%s%-22s %s %s\n", mark, display(s.Key), display(s.Value), theme.SuccessText(l("[NEW]", "[新增]")))
		case editRowUnsetCore:
			fmt.Fprintf(&b, "%s%-22s %s\n", mark, ref.key, theme.SourceText(l("(not set)", "（未设置）")))
		case editRowAddAction:
			fmt.Fprintf(&b, "\n%s[%s]\n", mark, l("+ Add SSH option", "+ 新增 SSH 选项"))
		case editRowReviewAction:
			fmt.Fprintf(&b, "%s[%s]\n", mark, l("Review diff & save", "预览变更并保存"))
		}
	}

	if e.errMsg != "" {
		b.WriteString("\n" + theme.ErrorText(e.errMsg) + "\n")
	}
	b.WriteString("\n" + l("↑↓ select · Enter edit · n add option · x delete · s preview diff · Esc cancel", "↑↓ 选择 · Enter 编辑 · n 新增选项 · x 删除 · s 预览变更 · Esc 取消"))
	return b.String()
}
