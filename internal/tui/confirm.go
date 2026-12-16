package tui

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/bestony/sshc/internal/hosts"
	"github.com/bestony/sshc/internal/ui"
	"github.com/charmbracelet/bubbles/viewport"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

type diffConfirm struct {
	plan       *hosts.Plan
	returnMode viewMode
	viewport   viewport.Model
	diffRaw    string
}

func newDiffConfirm(plan *hosts.Plan, returnMode viewMode, theme *ui.Theme, width, height int) *diffConfirm {
	dc := &diffConfirm{
		plan:       plan,
		returnMode: returnMode,
		diffRaw:    plan.Diff(),
	}
	dc.resize(width, height, theme)
	return dc
}

func (dc *diffConfirm) resize(w, h int, theme *ui.Theme) {
	vpHeight := max(3, h-6)
	vpWidth := max(20, w)
	if dc.viewport.Width == 0 && dc.viewport.Height == 0 {
		dc.viewport = viewport.New(vpWidth, vpHeight)
	} else {
		dc.viewport.Width = vpWidth
		dc.viewport.Height = vpHeight
	}
	dc.viewport.SetContent(renderDiffLines(dc.diffRaw, theme))
}

func renderDiffLines(diff string, theme *ui.Theme) string {
	if diff == "" {
		return ""
	}
	var out strings.Builder
	lines := strings.Split(strings.TrimSuffix(diff, "\n"), "\n")
	for i, raw := range lines {
		clean := display(strings.TrimSuffix(raw, "\r"))
		switch {
		case strings.HasPrefix(clean, "+") && !strings.HasPrefix(clean, "+++"):
			clean = theme.DiffAddLine(clean)
		case strings.HasPrefix(clean, "-") && !strings.HasPrefix(clean, "---"):
			clean = theme.DiffDelLine(clean)
		case strings.HasPrefix(clean, "@@"):
			clean = theme.SourceText(clean)
		}
		if i > 0 {
			out.WriteByte('\n')
		}
		out.WriteString(clean)
	}
	return out.String()
}

func (dc *diffConfirm) updateScroll(msg tea.Msg) tea.Cmd {
	var cmd tea.Cmd
	dc.viewport, cmd = dc.viewport.Update(msg)
	return cmd
}

func (dc *diffConfirm) view(l localize, theme *ui.Theme, width int) string {
	p := dc.plan
	file := display(prettyPath(p.File))
	var heading, meta, hint string
	switch p.Command {
	case "add":
		heading = fmt.Sprintf(l("Confirm add Host %s", "确认新增主机 %s"), display(p.Alias))
		meta = fmt.Sprintf(l("Target: %s", "目标文件：%s"), file)
		if p.BeforeStar > 0 {
			meta += fmt.Sprintf(l(" (insert before Host * at line %d)", "（将插入在第 %d 行 Host * 之前）"), p.BeforeStar)
		} else if !p.Existed {
			meta += l(" (will create new file)", "（将自动创建新文件）")
		}
		hint = l("y confirm save · b back to edit · n / Esc cancel · ↑↓ scroll", "y 确认保存 · b 返回编辑 · n / Esc 取消 · ↑↓ 滚动")
	case "edit":
		heading = fmt.Sprintf(l("Confirm edit Host %s", "确认修改主机 %s"), display(p.Alias))
		meta = fmt.Sprintf(l("Target: %s", "目标文件：%s"), file)
		hint = l("y confirm save · b back to edit · n / Esc cancel · ↑↓ scroll", "y 确认保存 · b 返回编辑 · n / Esc 取消 · ↑↓ 滚动")
	case "rm":
		heading = fmt.Sprintf(l("Confirm delete Host %s", "确认删除主机 %s"), display(p.Alias))
		meta = fmt.Sprintf(l("Target: %s (%d lines)", "目标文件：%s（共 %d 行）"), file, p.Lines)
		hint = l("y confirm delete · n / Esc cancel (default) · ↑↓ scroll", "y 确认删除 · n / Esc 取消（默认） · ↑↓ 滚动")
	case "undo":
		heading = fmt.Sprintf(l("Confirm undo %s %s", "确认撤销 %s %s"), display(p.Target), display(p.Alias))
		meta = fmt.Sprintf(l("Restore file: %s", "恢复文件：%s"), file)
		if p.Delete {
			meta += l(" (will remove newly created file)", "（将删除首次新建的文件）")
		}
		hint = l("y confirm restore · n / Esc cancel · ↑↓ scroll", "y 确认撤销 · n / Esc 取消 · ↑↓ 滚动")
	default:
		heading = l("Confirm changes", "确认修改")
		meta = file
		hint = l("y confirm · n / Esc cancel · ↑↓ scroll", "y 确认 · n / Esc 取消 · ↑↓ 滚动")
	}

	return strings.Join([]string{
		theme.HeadingText(heading),
		theme.SourceText(meta),
		dc.viewport.View(),
		lipgloss.NewStyle().Width(max(1, width)).Render(hint),
	}, "\n")
}

func formatHostError(l localize, err error) string {
	var rejected *hosts.ConfigRejectedError
	if errors.As(err, &rejected) {
		var b strings.Builder
		if rejected.MultiFile {
			b.WriteString(l(
				"ssh rejected the updated configuration; original files restored",
				"ssh 拒绝了写入后的配置，已自动恢复原文件",
			))
		} else {
			b.WriteString(l(
				"ssh rejected the updated configuration; original file restored",
				"ssh 拒绝了写入后的配置，已自动恢复原文件",
			))
		}
		if rejected.Line > 0 {
			b.WriteString(fmt.Sprintf(l(" (line %d)", "（第 %d 行）"), rejected.Line))
		}
		if rejected.SSHOutput != "" {
			b.WriteString(l(": ", "：") + display(rejected.SSHOutput))
		}
		return b.String()
	}
	var rbFailed *hosts.RollbackFailedError
	if errors.As(err, &rbFailed) {
		backups := strings.Join(rbFailed.BackupPaths, ", ")
		return fmt.Sprintf(
			l(
				"ssh rejected configuration and rollback failed (%s); backup retained at %s",
				"ssh 拒绝配置且自动回滚失败（%s）；备份保留在 %s",
			),
			display(rbFailed.RollbackErr.Error()),
			display(backups),
		)
	}
	var he *hosts.Error
	if !errors.As(err, &he) {
		return display(err.Error())
	}
	messages := map[string]struct{ en, zh string }{
		"invalid_value":           {"Invalid value", "值无效"},
		"invalid_usage":           {"Invalid arguments", "参数无效"},
		"host_exists":             {"Host already exists", "主机已存在"},
		"multi_alias_block":       {"Shared Host block cannot be deleted as a whole", "多别名共享主机块不可整块删除"},
		"nothing_to_undo":         {"No change to undo", "没有可撤销的修改"},
		"write_failed":            {"Cannot save configuration or backup", "无法保存配置或备份"},
		"concurrent_modification": {"Configuration changed externally since inspection; external changes preserved", "配置在读取后已被外部更改，已保留外部改动"},
		"host_not_found":          {"Host not found", "找不到主机"},
		"ambiguous_host":          {"Multiple definitions for host", "主机存在多处定义"},
		"read_failed":             {"Cannot read configuration", "无法读取配置"},
	}
	if he.Code == "invalid_value" && he.Detail == "Port" {
		return l("Port must be 1–65535", "Port 必须为 1–65535")
	}
	msg, ok := messages[he.Code]
	if !ok {
		return display(err.Error())
	}
	text := l(msg.en, msg.zh)
	if he.Detail != "" {
		text += ": " + display(he.Detail)
	}
	return text
}

func formatCommitSuccess(l localize, p *hosts.Plan, backup string) string {
	file := display(prettyPath(p.File))
	if backup == "" {
		return l("No change", "无更改")
	}
	backupDir := display(prettyPath(filepath.Dir(backup)))
	switch p.Command {
	case "add":
		s := fmt.Sprintf(l("Added Host %s to %s", "已将主机 %s 添加到 %s"), display(p.Alias), file)
		if p.BeforeStar > 0 {
			s += fmt.Sprintf(l(" (before Host * at line %d)", "（位于第 %d 行 Host * 之前）"), p.BeforeStar)
		}
		return s + fmt.Sprintf(l(" · backup in %s", " · 备份保存在 %s"), backupDir)
	case "edit":
		return fmt.Sprintf(l("Updated Host %s in %s · backup in %s", "已更新主机 %s（%s）· 备份保存在 %s"), display(p.Alias), file, backupDir)
	case "rm":
		return fmt.Sprintf(l("Removed Host %s from %s · backup in %s", "已删除主机 %s（%s）· 备份保存在 %s"), display(p.Alias), file, backupDir)
	case "undo":
		return fmt.Sprintf(l("Restored %s (undid %s %s)", "已恢复 %s（已撤销 %s %s）"), file, display(p.Target), display(p.Alias))
	default:
		return fmt.Sprintf(l("Saved %s", "已保存 %s"), file)
	}
}

func formatVerifyWarningTUI(l localize, warns []hosts.VerifyWarning) string {
	if len(warns) == 0 {
		return ""
	}
	w := warns[0]
	switch w.Reason {
	case hosts.VerifySkipSSHNotFound:
		return l("verify_skipped: ssh not found", "已跳过写后校验（verify_skipped）：未找到 ssh")
	case hosts.VerifySkipMatchExec:
		return l("verify_skipped: Match exec without allow_exec", "已跳过写后校验（verify_skipped）：含 Match exec 且未开启 allow_exec")
	case hosts.VerifySkipTimeout:
		return l("verify_skipped: ssh -G timed out", "已跳过写后校验（verify_skipped）：ssh -G 超时")
	default:
		return l("verify_skipped", "已跳过写后校验（verify_skipped）")
	}
}
