package tui

import (
	"fmt"
	"strings"

	"github.com/bestony/sshc/internal/hosts"
	"github.com/bestony/sshc/internal/sshconfig"
	"github.com/bestony/sshc/internal/ui"
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/sahilm/fuzzy"
)

type pickerStep uint8

const (
	pickerStepKey pickerStep = iota
	pickerStepValue
)

type pickerResult struct {
	submitted bool
	cancelled bool
	key       string
	value     string
}

type optionPicker struct {
	step       pickerStep
	allowEmpty bool // true when editing an existing optional directive where blank means delete
	title      string
	keyInput   textinput.Model
	valInput   textinput.Model
	directives []sshconfig.DirectiveSpec
	matches    []sshconfig.DirectiveSpec
	matchIdx   int
	canonical  string
	enumValues []string
	enumOpen   bool
	enumIdx    int
	errMsg     string
}

func newKeyOptionPicker(l localize, title string, width int) *optionPicker {
	ki := textinput.New()
	ki.Prompt = "> "
	ki.Placeholder = l("Option name (e.g. ServerAliveInterval)", "选项名（如 ServerAliveInterval）")
	ki.Width = max(16, width-6)
	ki.Focus()

	vi := textinput.New()
	vi.Prompt = "> "
	vi.Placeholder = l("Option value", "选项值")
	vi.Width = max(16, width-6)

	p := &optionPicker{
		step:       pickerStepKey,
		title:      title,
		keyInput:   ki,
		valInput:   vi,
		directives: sshconfig.EditableDirectives(),
		enumIdx:    -1,
	}
	p.refreshMatches()
	return p
}

func newValueOptionPicker(l localize, canonicalKey, currentVal string, allowEmpty bool, width int) *optionPicker {
	vi := textinput.New()
	vi.Prompt = "> "
	vi.Placeholder = l("Option value", "选项值")
	if allowEmpty {
		vi.Placeholder = l("Value (leave empty to unset)", "选项值（留空则删除该选项）")
	}
	vi.SetValue(currentVal)
	vi.Width = max(16, width-6)
	vi.Focus()

	p := &optionPicker{
		step:       pickerStepValue,
		allowEmpty: allowEmpty,
		title:      canonicalKey,
		valInput:   vi,
		canonical:  canonicalKey,
		enumIdx:    -1,
	}
	p.loadEnum(canonicalKey, currentVal)
	return p
}

func (p *optionPicker) loadEnum(key, current string) {
	p.enumValues = nil
	p.enumOpen = false
	p.enumIdx = -1
	if spec, ok := sshconfig.LookupDirective(key); ok && len(spec.EnumValues) > 0 {
		p.enumValues = spec.EnumValues
		p.enumOpen = spec.EnumOpen
		for i, v := range p.enumValues {
			if strings.EqualFold(v, current) {
				p.enumIdx = i
				break
			}
		}
	}
}

func (p *optionPicker) resize(w int) {
	p.keyInput.Width = max(16, w-6)
	p.valInput.Width = max(16, w-6)
}

func (p *optionPicker) refreshMatches() {
	q := strings.TrimSpace(p.keyInput.Value())
	if q == "" {
		limit := min(8, len(p.directives))
		p.matches = p.directives[:limit]
		p.matchIdx = 0
		return
	}
	lq := strings.ToLower(q)
	var prefixMatches []sshconfig.DirectiveSpec
	names := make([]string, len(p.directives))
	seen := make(map[string]bool)
	for i, spec := range p.directives {
		names[i] = spec.CanonicalName
		if strings.HasPrefix(strings.ToLower(spec.CanonicalName), lq) {
			prefixMatches = append(prefixMatches, spec)
			seen[spec.CanonicalName] = true
		}
	}
	out := prefixMatches
	for _, m := range fuzzy.Find(q, names) {
		spec := p.directives[m.Index]
		if !seen[spec.CanonicalName] {
			seen[spec.CanonicalName] = true
			out = append(out, spec)
		}
	}
	if len(out) > 8 {
		out = out[:8]
	}
	p.matches = out
	if p.matchIdx >= len(p.matches) {
		p.matchIdx = 0
	}
}

func (p *optionPicker) update(msg tea.Msg, l localize) (pickerResult, tea.Cmd) {
	if keyMsg, ok := msg.(tea.KeyMsg); ok {
		k := keyMsg.String()
		if keyMsg.Type == tea.KeyRunes && strings.ContainsAny(string(keyMsg.Runes), "\r\n") {
			p.errMsg = l("Enter a single line", "请输入单行内容")
			return pickerResult{}, nil
		}
		switch k {
		case "esc":
			return pickerResult{cancelled: true}, nil
		}

		if p.step == pickerStepKey {
			switch k {
			case "up":
				if len(p.matches) > 0 {
					p.matchIdx = (p.matchIdx - 1 + len(p.matches)) % len(p.matches)
				}
				return pickerResult{}, nil
			case "down":
				if len(p.matches) > 0 {
					p.matchIdx = (p.matchIdx + 1) % len(p.matches)
				}
				return pickerResult{}, nil
			case "tab":
				if len(p.matches) > 0 && p.matchIdx < len(p.matches) {
					p.keyInput.SetValue(p.matches[p.matchIdx].CanonicalName)
					p.keyInput.CursorEnd()
					p.refreshMatches()
					p.errMsg = ""
				}
				return pickerResult{}, nil
			case "enter":
				rawKey := strings.TrimSpace(p.keyInput.Value())
				if rawKey == "" && len(p.matches) > 0 && p.matchIdx < len(p.matches) {
					rawKey = p.matches[p.matchIdx].CanonicalName
				}
				spec, ok := sshconfig.LookupDirective(rawKey)
				if !ok || spec.Kind == sshconfig.ValueControl {
					p.errMsg = fmt.Sprintf(l("Unsupported or unknown SSH option: %s", "不支持或未知的 SSH 选项：%s"), display(rawKey))
					return pickerResult{}, nil
				}
				p.canonical = spec.EffectiveCanonical()
				p.loadEnum(p.canonical, "")
				p.keyInput.Blur()
				p.valInput.SetValue("")
				p.valInput.Focus()
				p.step = pickerStepValue
				p.errMsg = ""
				return pickerResult{}, nil
			}
			old := p.keyInput.Value()
			var cmd tea.Cmd
			p.keyInput, cmd = p.keyInput.Update(msg)
			if p.keyInput.Value() != old {
				p.errMsg = ""
				p.matchIdx = 0
				p.refreshMatches()
			}
			return pickerResult{}, cmd
		}

		// pickerStepValue
		switch k {
		case "up":
			if len(p.enumValues) > 0 {
				if p.enumIdx <= 0 {
					p.enumIdx = len(p.enumValues) - 1
				} else {
					p.enumIdx--
				}
				p.valInput.SetValue(p.enumValues[p.enumIdx])
				p.valInput.CursorEnd()
				p.errMsg = ""
				return pickerResult{}, nil
			}
		case "down", "tab":
			if len(p.enumValues) > 0 {
				p.enumIdx = (p.enumIdx + 1) % len(p.enumValues)
				p.valInput.SetValue(p.enumValues[p.enumIdx])
				p.valInput.CursorEnd()
				p.errMsg = ""
				return pickerResult{}, nil
			}
		case "enter":
			val := strings.TrimSpace(p.valInput.Value())
			if val == "" {
				if p.allowEmpty {
					return pickerResult{submitted: true, key: p.canonical, value: ""}, nil
				}
				p.errMsg = fmt.Sprintf("%s: %s", p.canonical, l("value is required", "值不能为空"))
				return pickerResult{}, nil
			}
			validated, err := hosts.ValidateSetting(hosts.Setting{Key: p.canonical, Value: val}, false, false)
			if err != nil {
				p.errMsg = formatHostError(l, err)
				return pickerResult{}, nil
			}
			return pickerResult{submitted: true, key: validated.Key, value: validated.Value}, nil
		}
		old := p.valInput.Value()
		var cmd tea.Cmd
		p.valInput, cmd = p.valInput.Update(msg)
		if p.valInput.Value() != old {
			p.errMsg = ""
		}
		return pickerResult{}, cmd
	}

	var cmd tea.Cmd
	if p.step == pickerStepKey {
		p.keyInput, cmd = p.keyInput.Update(msg)
	} else {
		p.valInput, cmd = p.valInput.Update(msg)
	}
	return pickerResult{}, cmd
}

func (p *optionPicker) view(l localize, theme *ui.Theme) string {
	var b strings.Builder
	if p.step == pickerStepKey {
		b.WriteString(theme.HeadingText(p.title))
		b.WriteString("\n\n")
		b.WriteString(l("SSH option name:", "SSH 选项名："))
		b.WriteByte('\n')
		b.WriteString(p.keyInput.View())
		b.WriteByte('\n')
		if len(p.matches) > 0 {
			b.WriteByte('\n')
			b.WriteString(theme.SourceText(l("Suggestions (↑↓ select · Tab autocomplete):", "候选项（↑↓ 选择 · Tab 补全）：")))
			b.WriteByte('\n')
			for i, spec := range p.matches {
				prefix := "  "
				if i == p.matchIdx {
					prefix = "> "
				}
				line := prefix + spec.CanonicalName
				if len(spec.EnumValues) > 0 {
					line += "  [" + strings.Join(spec.EnumValues, "|") + "]"
				}
				b.WriteString(line)
				b.WriteByte('\n')
			}
		} else {
			b.WriteString("\n" + theme.SourceText(l("No matching SSH option", "无匹配的 SSH 选项")) + "\n")
		}
		if p.errMsg != "" {
			b.WriteString("\n" + theme.ErrorText(p.errMsg) + "\n")
		}
		b.WriteString("\n" + l("Tab complete · Enter next · Esc cancel", "Tab 补全 · Enter 下一步 · Esc 取消"))
		return b.String()
	}

	b.WriteString(theme.HeadingText(fmt.Sprintf(l("Set %s", "设置 %s"), p.canonical)))
	b.WriteString("\n\n")
	b.WriteString(p.valInput.View())
	b.WriteByte('\n')
	if len(p.enumValues) > 0 {
		b.WriteByte('\n')
		hint := l("Choices (↑↓ / Tab select):", "候选值（↑↓ / Tab 选择）：")
		if p.enumOpen {
			hint = l("Suggested values (↑↓ / Tab select, or type custom):", "推荐值（↑↓ / Tab 选择，也可自定义输入）：")
		}
		b.WriteString(theme.SourceText(hint))
		b.WriteByte('\n')
		parts := make([]string, len(p.enumValues))
		for i, v := range p.enumValues {
			if i == p.enumIdx {
				parts[i] = "[" + v + "]"
			} else {
				parts[i] = v
			}
		}
		b.WriteString("  " + strings.Join(parts, "  "))
		b.WriteByte('\n')
	}
	if p.errMsg != "" {
		b.WriteString("\n" + theme.ErrorText(p.errMsg) + "\n")
	}
	b.WriteString("\n" + l("Enter apply · Esc cancel", "Enter 应用 · Esc 取消"))
	return b.String()
}
