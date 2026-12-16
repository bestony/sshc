package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/bestony/sshc/internal/hosts"
	"github.com/bestony/sshc/internal/schema"
	"github.com/bestony/sshc/internal/templates"
	"github.com/bestony/sshc/internal/terminal"
	"github.com/spf13/cobra"
)

type editFlags struct {
	dry, yes, noVerify      bool
	hostname, user, port    string
	templateName, likeAlias string
	options                 []string
}

type addSource struct {
	templateName string
	likeAlias    string
	copiedCount  int
}

func editCommands(o *options, w io.Writer, validate func(*cobra.Command) error, prober terminal.Prober, userHomeDir func() (string, error)) []*cobra.Command {
	var commands []*cobra.Command
	for _, def := range []struct{ use, en, zh string }{
		{"add ALIAS", "Add a host", "新增主机"},
		{"set ALIAS [KEY VALUE]", "Set host options", "设置主机选项"},
		{"unset ALIAS KEY", "Remove a host option", "删除主机选项"},
		{"rm ALIAS", "Remove a host", "删除主机"},
		{"rename ALIAS NEW", "Rename a host", "重命名主机"},
		{"cp ALIAS NEW", "Copy a host", "复制主机"},
		{"tag ALIAS", "Show or update host tags", "查看或修改主机标签"},
		{"group ALIAS [GROUP]", "Set or clear host group", "设置或清除主机分组"},
		{"undo", "Undo the last change", "撤销最近的修改"},
	} {
		cmd := &cobra.Command{Use: def.use, Short: def.en, Annotations: map[string]string{"zh": def.zh}}
		r := hosts.Request{Command: cmd.Name()}
		var f editFlags
		flags := cmd.Flags()
		flags.BoolVar(&f.dry, "dry-run", false, "Preview without writing")
		flags.BoolVar(&f.noVerify, "no-verify", false, noVerifyFlagUsage)
		switch r.Command {
		case "add":
			flags.StringVar(&f.user, "user", "", "SSH user")
			flags.StringVar(&f.port, "port", "", "SSH port")
			flags.StringArrayVar(&r.Tags, "tag", nil, "Host tag")
			flags.StringVar(&r.Group, "group", "", "Host group")
			flags.StringVar(&r.Desc, "desc", "", "Host description")
			flags.StringVar(&r.TargetFile, "file", "", "Target SSH config file in the Include tree")
			flags.StringVar(&f.templateName, "template", "", "Apply a named or built-in template")
			flags.StringVar(&f.likeAlias, "like", "", "Copy options from an existing host")
		case "rm":
			flags.BoolVar(&f.yes, "yes", false, "Confirm removal")
		case "set":
			flags.BoolVar(&r.Force, "force", false, "Overwrite conflicting template options or write a value outside the allowed range")
			flags.StringVar(&f.templateName, "template", "", "Apply a named or built-in template (adds missing options only unless --force)")
		case "tag":
			flags.StringArrayVar(&r.AddTags, "add", nil, "Add a host tag (repeatable)")
			flags.StringArrayVar(&r.RemoveTags, "rm", nil, "Remove a host tag (repeatable)")
		case "group":
			flags.BoolVar(&r.UnsetGroup, "unset", false, "Clear host group")
		}
		if r.Command == "cp" || r.Command == "add" {
			flags.StringVar(&f.hostname, "hostname", "", "SSH host name")
		}
		if r.Command == "set" || r.Command == "add" {
			flags.StringArrayVarP(&f.options, "option", "o", nil, "Set Key=Value")
		}
		if r.Command == "set" || r.Command == "unset" || r.Command == "tag" || r.Command == "group" {
			flags.BoolVar(&r.Split, "split", false, "Edit just this alias")
			flags.BoolVar(&r.AllAliases, "all-aliases", false, "Edit the entire shared block")
		}
		cmd.RunE = func(cmd *cobra.Command, args []string) error {
			if e := validate(cmd); e != nil {
				return e
			}
			usage := func() error { return fmt.Errorf("%s: sshc %s", o.local("Usage", "用法"), cmd.Use) }
			if r.Command == "tag" && !flags.Changed("add") && !flags.Changed("rm") {
				if len(args) != 1 || f.dry || f.noVerify || r.Split || r.AllAliases {
					return usage()
				}
				c, e := loadCatalogRaw(o)
				if e != nil {
					return e
				}
				b, e := c.Find(args[0])
				if e != nil {
					return e
				}
				tags := schema.NonNilSlice(b.Tags)
				if o.jsonMode() {
					return writeEnvelopeOK(w, o, "tag", schema.TagData{
						Alias: args[0],
						File:  b.Doc.Path,
						Tags:  tags,
					}, formatMetaWarningItems(*o, c.Warnings))
				}
				emitMetaWarnings(cmd.ErrOrStderr(), o, c.Warnings)
				if len(tags) == 0 {
					_, e = fmt.Fprintf(w, o.local("%s: no tags\n", "%s：暂无标签\n"), o.outTheme.Alias(args[0]))
					return e
				}
				_, e = fmt.Fprintf(w, o.local("%s tags: %s\n", "%s 标签：%s\n"), o.outTheme.Alias(args[0]), o.outTheme.TagText(strings.Join(tags, ",")))
				return e
			}
			if o.config != "" {
				return fmt.Errorf("%s", o.local("Custom SSH configuration is supported only for read-only commands and connections", "自定义 SSH 配置仅适用于只读命令和连接"))
			}
			switch r.Command {
			case "undo":
				if len(args) != 0 {
					return usage()
				}
			case "rename", "cp", "unset":
				if len(args) != 2 {
					return usage()
				}
			case "set":
				if len(args) != 3 && !(len(args) == 1 && (len(f.options) > 0 || flags.Changed("template"))) {
					return usage()
				}
			case "group":
				if r.UnsetGroup {
					if len(args) != 1 {
						return usage()
					}
				} else if len(args) != 2 {
					return usage()
				}
			default:
				if len(args) != 1 {
					return usage()
				}
			}
			if len(args) > 0 {
				r.Alias = args[0]
			}
			switch r.Command {
			case "rename", "cp":
				r.Target = args[1]
			case "unset":
				r.Settings = append(r.Settings, hosts.Setting{Key: args[1]})
			case "set":
				if len(args) == 3 {
					r.Settings = append(r.Settings, hosts.Setting{Key: args[1], Value: args[2]})
				}
			case "group":
				if !r.UnsetGroup {
					r.Group = args[1]
					r.GroupSet = true
				}
			}
			for _, v := range []struct{ flag, key, val string }{{"hostname", "HostName", f.hostname}, {"user", "User", f.user}, {"port", "Port", f.port}} {
				if flags.Changed(v.flag) {
					r.Settings = append(r.Settings, hosts.Setting{Key: v.key, Value: v.val})
				}
			}
			for _, v := range f.options {
				k, value, ok := strings.Cut(v, "=")
				if !ok {
					return usage()
				}
				r.Settings = append(r.Settings, hosts.Setting{Key: k, Value: value})
			}
			var src addSource
			hasTpl := (r.Command == "add" || r.Command == "set") && flags.Changed("template")
			if r.Command == "add" {
				r.GroupSet = flags.Changed("group")
				r.DescSet = flags.Changed("desc")
				r.TargetFileSet = flags.Changed("file")
				r.HomeDir = o.homeDir()
				r.TargetOS = o.targetOS()
				hasLike := flags.Changed("like")
				if hasTpl && hasLike {
					return &hosts.Error{Code: "invalid_usage", Detail: "--template / --like"}
				}
				if hasLike {
					r.LikeAlias = f.likeAlias
					r.LikeSet = true
					src.likeAlias = f.likeAlias
				}
			}
			if hasTpl {
				if err := hosts.ValidateAlias(r.Alias); err != nil {
					return err
				}
				if err := templates.ValidateName(f.templateName); err != nil {
					return &hosts.Error{Code: "invalid_value", Detail: "--template"}
				}
				if err := templates.CheckPlatformSupport(f.templateName, o.targetOS()); err != nil {
					var te *templates.Error
					if errors.As(err, &te) {
						return &hosts.Error{Code: te.Code, Detail: te.Detail}
					}
					return &hosts.Error{Code: "unsupported_platform", Detail: f.templateName}
				}
				src.templateName = f.templateName
			}
			c, e := loadCatalogRaw(o)
			if e != nil {
				return e
			}
			if !o.jsonMode() && r.Command != "add" && r.Command != "set" {
				emitMetaWarnings(cmd.ErrOrStderr(), o, c.Warnings)
			}
			metaWarnings := formatMetaWarningItems(*o, c.Warnings)
			if hasTpl {
				snap, err := templates.Load(o.getenv, userHomeDir)
				if err != nil {
					var te *templates.Error
					if errors.As(err, &te) {
						return &hosts.Error{Code: te.Code, Detail: te.Detail}
					}
					return &hosts.Error{Code: "read_failed", Detail: err.Error()}
				}
				tpl, err := snap.Get(f.templateName)
				if err != nil {
					var te *templates.Error
					if errors.As(err, &te) {
						return &hosts.Error{Code: te.Code, Detail: te.Detail}
					}
					return &hosts.Error{Code: "read_failed", Detail: err.Error()}
				}
				r.BaseSettings = make([]hosts.Setting, len(tpl.Options))
				for i, opt := range tpl.Options {
					r.BaseSettings[i] = hosts.Setting{Key: opt.Key, Value: opt.Value}
				}
				if r.Command == "set" {
					r.TemplateSet = true
				}
			}
			var p *hosts.Plan
			if r.Command == "undo" {
				p, e = c.UndoPlan()
			} else {
				p, e = c.Plan(r)
			}
			if e != nil {
				return e
			}
			if e = p.Capture(); e != nil {
				return e
			}
			var planWarnings []WarningItem
			if p.Command == "add" {
				src.copiedCount = p.CopiedCount
			}
			if p.Command == "add" || p.Command == "set" {
				planWarnings = formatEditPlanWarnings(*o, p, o.homeDir())
			}
			allWarnings := append(metaWarnings, planWarnings...)
			if f.dry {
				diff := p.Diff()
				if o.jsonMode() {
					return writeEditEnvelopeOK(w, o, p, false, "", &diff, true, allWarnings)
				}
				if p.Command == "add" || p.Command == "set" {
					emitMetaWarnings(cmd.ErrOrStderr(), o, c.Warnings)
					emitMoveWarnings(cmd.ErrOrStderr(), o, planWarnings)
				}
				for line := range strings.SplitAfterSeq(diff, "\n") {
					body := strings.TrimSuffix(line, "\n")
					ending := line[len(body):]
					switch {
					case strings.HasPrefix(body, "+") && !strings.HasPrefix(body, "+++"):
						body = o.outTheme.DiffAddLine(body)
					case strings.HasPrefix(body, "-") && !strings.HasPrefix(body, "---"):
						body = o.outTheme.DiffDelLine(body)
					}
					fmt.Fprint(w, body, ending)
				}
				_, e = fmt.Fprintln(w, o.local("Dry run, nothing written", "预览完成，未写入文件"))
				return e
			}
			if r.Command == "rm" && !f.yes {
				stdin := cmd.InOrStdin()
				if o.jsonMode() || !(prober.IsTerminal(stdin) || prober.IsCygwinTerminal(stdin)) {
					return &hosts.Error{Code: "confirmation_required", Detail: "--yes"}
				}
				if o.settings.ConfirmRM {
					fmt.Fprintf(cmd.ErrOrStderr(), o.local("Remove Host %s from %s (%d lines)? [y/N] ", "删除主机 %s（%s，共 %d 行）？[y/N] "), p.Alias, prettyPath(p.File), p.Lines)
					answer, readErr := bufio.NewReader(stdin).ReadString('\n')
					if readErr != nil || (!strings.EqualFold(strings.TrimSpace(answer), "y") && !strings.EqualFold(strings.TrimSpace(answer), "yes")) {
						_, e = fmt.Fprintln(w, o.local("Cancelled", "已取消"))
						return e
					}
				}
			}
			p.Verify = o.buildVerifyOptions(f.noVerify)
			backup, e := p.Commit()
			if e != nil {
				return e
			}
			verifyWarnings := formatVerifyWarnings(*o, p.VerifyWarnings)
			allWarnings = append(allWarnings, verifyWarnings...)
			changed := backup != ""
			if o.jsonMode() {
				return writeEditEnvelopeOK(w, o, p, changed, backup, nil, false, allWarnings)
			}
			if p.Command == "add" || p.Command == "set" {
				emitMetaWarnings(cmd.ErrOrStderr(), o, c.Warnings)
				emitMoveWarnings(cmd.ErrOrStderr(), o, planWarnings)
			}
			emitTextWarnings(cmd.ErrOrStderr(), o, verifyWarnings)
			_, e = fmt.Fprintln(w, o.outTheme.SuccessText(changeMessage(*o, p, backup, src)))
			return e
		}
		commands = append(commands, cmd)
	}
	return commands
}
func formatEditPlanWarnings(o options, p *hosts.Plan, home string) []WarningItem {
	if p == nil || len(p.Warnings) == 0 {
		return nil
	}
	items := make([]WarningItem, 0, len(p.Warnings))
	for _, w := range p.Warnings {
		switch w.Code {
		case "same_hostname":
			msg := fmt.Sprintf("Host %s points to the same HostName (%s) as %s; pass --hostname to override", w.Alias, w.HostName, w.Source)
			if o.chinese() {
				msg = fmt.Sprintf("新主机 %s 与源主机 %s 指向同一地址（HostName %s），如需修改请传入 --hostname", w.Alias, w.Source, w.HostName)
			}
			items = append(items, WarningItem{Code: w.Code, Message: msg})
		case "conditional_include":
			items = append(items, WarningItem{
				Code: w.Code,
				Message: fmt.Sprintf(
					o.local(
						"Target file %s is only matched by a conditional Include (inside a Host or Match block) and may not apply unconditionally",
						"目标文件 %s 仅由条件 Include（位于 Host 或 Match 块内）匹配，可能不会无条件生效",
					),
					prettyPathWithHome(w.File, home),
				),
			})
		case "option_preserved":
			msg := fmt.Sprintf(
				"Kept existing %s %q on host %s (template specifies %q; pass --force to overwrite)",
				w.Key, w.ExistingValue, w.Alias, w.TemplateValue,
			)
			if o.chinese() {
				msg = fmt.Sprintf(
					"已保留主机 %s 原有的 %s %q（模板值为 %q，如需覆盖请传入 --force）",
					w.Alias, w.Key, w.ExistingValue, w.TemplateValue,
				)
			}
			items = append(items, WarningItem{Code: w.Code, Message: msg})
		}
	}
	return items
}

func writeEditEnvelopeOK(w io.Writer, o *options, p *hosts.Plan, changed bool, backup string, diff *string, dryRun bool, warnings []WarningItem) error {
	var backupPtr *string
	if backup != "" {
		b := backup
		backupPtr = &b
	}
	switch p.Command {
	case "tag":
		ch := changed
		return writeEnvelopeOK(w, o, "tag", schema.TagData{
			Alias:   p.Alias,
			File:    p.File,
			Tags:    schema.NonNilSlice(p.ResultTags),
			Changed: &ch,
			Backup:  schema.FromPtr(backupPtr),
			Diff:    diff,
		}, warnings)
	case "group":
		return writeEnvelopeOK(w, o, "group", schema.GroupData{
			Alias:   p.Alias,
			File:    p.File,
			Changed: changed,
			Backup:  backupPtr,
			Group:   p.ResultGroup,
			Diff:    diff,
		}, warnings)
	case "undo":
		var aliasPtr *string
		if p.Alias != "" {
			a := p.Alias
			aliasPtr = &a
		}
		var files []schema.UndoFileResult
		if len(p.UndoFiles) > 0 {
			files = make([]schema.UndoFileResult, 0, len(p.UndoFiles))
			for i, uf := range p.UndoFiles {
				var fb *string
				if !dryRun && i < len(p.UndoBackups) && p.UndoBackups[i] != "" {
					s := p.UndoBackups[i]
					fb = &s
				}
				var fd *string
				if dryRun {
					d := uf.Diff()
					fd = &d
				}
				files = append(files, schema.UndoFileResult{
					Role:   uf.Role,
					File:   uf.File,
					Backup: fb,
					Diff:   fd,
				})
			}
		}
		return writeEnvelopeOK(w, o, "undo", schema.UndoData{
			Alias:   aliasPtr,
			File:    p.File,
			Changed: changed,
			Backup:  backupPtr,
			Diff:    diff,
			Files:   files,
		}, warnings)
	default:
		return writeEnvelopeOK(w, o, p.Command, schema.EditData{
			Alias:   p.Alias,
			File:    p.File,
			Changed: changed,
			Backup:  backupPtr,
			Diff:    diff,
		}, warnings)
	}
}
func changeMessage(o options, p *hosts.Plan, backup string, src addSource) string {
	file := prettyPathWithHome(p.File, o.homeDir())
	if backup == "" {
		return o.local("No change", "无更改")
	}
	switch p.Command {
	case "add":
		var s string
		switch {
		case src.templateName != "":
			s = fmt.Sprintf("Added Host %s from template %s to %s", p.Alias, src.templateName, file)
			if o.chinese() {
				s = fmt.Sprintf("已使用模板 %s 将主机 %s 添加到 %s", src.templateName, p.Alias, file)
			}
		case src.likeAlias != "":
			s = fmt.Sprintf("Added Host %s to %s (copied %d options from %s)", p.Alias, file, src.copiedCount, src.likeAlias)
			if o.chinese() {
				s = fmt.Sprintf("已将主机 %s 添加到 %s（从 %s 复制了 %d 个选项）", p.Alias, file, src.likeAlias, src.copiedCount)
			}
		default:
			s = fmt.Sprintf(o.local("Added Host %s to %s", "已将主机 %s 添加到 %s"), p.Alias, file)
		}
		if p.BeforeStar > 0 {
			s += fmt.Sprintf(o.local(" (before Host * at line %d)", "（位于第 %d 行 Host * 之前）"), p.BeforeStar)
		}
		return s
	case "rm":
		return fmt.Sprintf(o.local("Removed. Backup saved in %s", "已删除。备份保存在 %s"), prettyPath(filepath.Dir(backup)))
	case "rename":
		return fmt.Sprintf(o.local("Renamed %s -> %s in %s", "已将 %s 重命名为 %s（%s）"), p.Alias, p.Target, file)
	case "cp":
		s := fmt.Sprintf("Created %s from %s in %s", p.Target, p.Alias, file)
		if o.chinese() {
			s = fmt.Sprintf("已从 %s 复制到 %s（%s）", p.Alias, p.Target, file)
		}
		if len(p.Changes) > 0 {
			s += o.local(" (HostName changed)", "（已修改 HostName）")
		}
		return s
	case "undo":
		if len(p.UndoFiles) == 2 && p.Alias != "" {
			return fmt.Sprintf(
				o.local("Restored %s and %s from the backup before %s %s", "已从备份恢复 %s 与 %s（操作 %s %s）"),
				prettyPath(p.UndoFiles[0].File),
				prettyPath(p.UndoFiles[1].File),
				p.Target,
				p.Alias,
			)
		}
		if len(p.UndoFiles) >= 2 {
			paths := make([]string, len(p.UndoFiles))
			for i, uf := range p.UndoFiles {
				paths[i] = prettyPathWithHome(uf.File, o.homeDir())
			}
			if p.Alias == "" {
				return fmt.Sprintf(
					o.local("Restored %s from the backup before %s", "已从备份恢复 %s（操作 %s）"),
					strings.Join(paths, o.local(", ", "、")),
					p.Target,
				)
			}
			return fmt.Sprintf(
				o.local("Restored %s from the backup before %s %s", "已从备份恢复 %s（操作 %s %s）"),
				strings.Join(paths, o.local(", ", "、")),
				p.Target,
				p.Alias,
			)
		}
		if p.Alias == "" {
			return fmt.Sprintf(o.local("Restored %s from the backup before %s", "已从 %s 的备份恢复（操作 %s）"), file, p.Target)
		}
		return fmt.Sprintf(o.local("Restored %s from the backup before %s %s", "已从 %s 的备份恢复（操作 %s %s）"), file, p.Target, p.Alias)
	case "unset":
		return fmt.Sprintf(o.local("Removed %s from %s in %s", "已删除 %s（主机 %s，文件 %s）"), p.Changes[0].Key, p.Alias, file)
	case "tag":
		if len(p.ResultTags) == 0 {
			return fmt.Sprintf(o.local("%s tags: (none)", "%s 标签：无"), p.Alias)
		}
		return fmt.Sprintf(o.local("%s tags: %s", "%s 标签：%s"), p.Alias, strings.Join(p.ResultTags, ","))
	case "group":
		if p.ResultGroup == "" {
			return fmt.Sprintf(o.local("%s group cleared", "已清除 %s 的分组"), p.Alias)
		}
		return fmt.Sprintf(o.local("%s group: %s", "%s 分组：%s"), p.Alias, p.ResultGroup)
	default:
		var lines []string
		for i, v := range p.Changes {
			if p.Old[i] == "" {
				lines = append(lines, fmt.Sprintf(o.local("Added %s %s to %s in %s", "已添加 %s %s（主机 %s，文件 %s）"), v.Key, v.Value, p.Alias, file))
			} else {
				lines = append(lines, fmt.Sprintf(o.local("Updated %s in %s: %s %s -> %s (backup saved)", "已更新 %s（%s）：%s %s -> %s（已备份）"), p.Alias, file, v.Key, p.Old[i], v.Value))
			}
		}
		return strings.Join(lines, "\n")
	}
}
