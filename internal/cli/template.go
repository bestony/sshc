package cli

import (
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/bestony/sshc/internal/hosts"
	"github.com/bestony/sshc/internal/schema"
	sc "github.com/bestony/sshc/internal/sshconfig"
	"github.com/bestony/sshc/internal/templates"
	"github.com/spf13/cobra"
)

func templateCommand(
	o *options,
	stdout io.Writer,
	validate func(*cobra.Command) error,
	userHomeDir func() (string, error),
) *cobra.Command {
	validateTemplate := func(cmd *cobra.Command, _ string) error {
		return validate(cmd)
	}

	root := &cobra.Command{
		Use:         "template",
		Short:       "Manage named host templates",
		Annotations: map[string]string{"zh": "管理命名主机模板"},
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := validateTemplate(cmd, "template"); err != nil {
				return err
			}
			if len(args) > 0 {
				return &cmdError{
					command:  "template",
					code:     "invalid_usage",
					message:  fmt.Sprintf("%s %q", o.local("Unknown subcommand", "未知子命令"), args[0]),
					exitCode: exitInvalidUsage,
				}
			}
			return o.help(cmd, stdout)
		},
	}

	// template save NAME --from ALIAS [--force] [--dry-run]
	var fromAlias string
	var forceSave, drySave bool
	saveCmd := &cobra.Command{
		Use:         "save NAME --from ALIAS",
		Short:       "Save a host's options as a named template",
		Annotations: map[string]string{"zh": "将主机选项保存为命名模板"},
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := validateTemplate(cmd, "template save"); err != nil {
				return err
			}
			if len(args) != 1 || fromAlias == "" {
				return &cmdError{
					command:  "template save",
					code:     "invalid_usage",
					message:  fmt.Sprintf("%s: sshc template save NAME --from ALIAS [--force] [--dry-run]", o.local("Usage", "用法")),
					exitCode: exitInvalidUsage,
				}
			}
			name := args[0]
			if err := templates.ValidateName(name); err != nil {
				return mapTemplateError(*o, "template save", err)
			}

			snap, err := templates.Load(o.getenv, userHomeDir)
			if err != nil {
				return mapTemplateError(*o, "template save", err)
			}
			if templates.IsBuiltin(name) {
				return mapTemplateError(*o, "template save", &templates.Error{Code: "template_exists", Detail: name})
			}

			cat, err := loadTemplateHostCatalog(o, userHomeDir)
			if err != nil {
				return mapTemplateHostError(*o, "template save", err)
			}
			extracted, err := cat.ExtractTemplateOptions(fromAlias)
			if err != nil {
				return mapTemplateHostError(*o, "template save", err)
			}

			tplOpts := make([]templates.Option, len(extracted))
			for i, s := range extracted {
				tplOpts[i] = templates.Option{Key: s.Key, Value: s.Value}
			}

			plan, err := snap.PlanSave(name, tplOpts, forceSave)
			if err != nil {
				return mapTemplateError(*o, "template save", err)
			}

			if drySave {
				diff := plan.Diff()
				if o.jsonMode() {
					return writeEnvelopeOK(stdout, o, "template save", schema.TemplateSaveData{
						Name:        name,
						From:        fromAlias,
						File:        snap.Path,
						Options:     schema.NonNilSlice(tplOpts),
						Overwritten: plan.Overwritten,
						Changed:     false,
						DryRun:      true,
						Diff:        diff,
					}, nil)
				}
				if diff != "" {
					emitUnifiedDiff(stdout, o, diff)
				}
				_, err = fmt.Fprintln(stdout, o.local("Dry run, nothing written", "预览完成，未写入文件"))
				return err
			}

			changed, err := plan.Commit()
			if err != nil {
				return mapTemplateError(*o, "template save", err)
			}
			if o.jsonMode() {
				return writeEnvelopeOK(stdout, o, "template save", schema.TemplateSaveData{
					Name:        name,
					From:        fromAlias,
					File:        snap.Path,
					Options:     schema.NonNilSlice(tplOpts),
					Overwritten: plan.Overwritten,
					Changed:     changed,
					DryRun:      false,
					Diff:        "",
				}, nil)
			}

			msg := formatTemplateSaveMessage(*o, name, tplOpts)
			if o.outTheme != nil {
				msg = o.outTheme.SuccessText(msg)
			}
			_, err = fmt.Fprintln(stdout, msg)
			return err
		},
	}
	saveCmd.Flags().StringVar(&fromAlias, "from", "", "Source host alias")
	saveCmd.Flags().BoolVar(&forceSave, "force", false, "Overwrite an existing template")
	saveCmd.Flags().BoolVar(&drySave, "dry-run", false, "Preview without writing")

	// template ls
	lsCmd := &cobra.Command{
		Use:         "ls",
		Short:       "List saved templates",
		Annotations: map[string]string{"zh": "列出已保存的模板"},
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := validateTemplate(cmd, "template ls"); err != nil {
				return err
			}
			if len(args) > 0 {
				return &cmdError{
					command:  "template ls",
					code:     "invalid_usage",
					message:  fmt.Sprintf("%s %q", o.local("Unknown argument", "未知参数"), args[0]),
					exitCode: exitInvalidUsage,
				}
			}
			snap, err := templates.Load(o.getenv, userHomeDir)
			if err != nil {
				return mapTemplateError(*o, "template ls", err)
			}
			list := snap.List()
			if o.jsonMode() {
				return writeEnvelopeOK(stdout, o, "template ls", schema.TemplateListData{
					File:      snap.Path,
					Exists:    snap.Existed,
					Templates: schema.NonNilSlice(list),
				}, nil)
			}
			return renderTemplateListText(stdout, o, list)
		},
	}

	// template show NAME
	showCmd := &cobra.Command{
		Use:         "show NAME",
		Short:       "Show options stored in a template",
		Annotations: map[string]string{"zh": "查看模板中保存的选项"},
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := validateTemplate(cmd, "template show"); err != nil {
				return err
			}
			if len(args) != 1 {
				return &cmdError{
					command:  "template show",
					code:     "invalid_usage",
					message:  fmt.Sprintf("%s: sshc template show NAME", o.local("Usage", "用法")),
					exitCode: exitInvalidUsage,
				}
			}
			name := args[0]
			if err := templates.ValidateName(name); err != nil {
				return mapTemplateError(*o, "template show", err)
			}
			snap, err := templates.Load(o.getenv, userHomeDir)
			if err != nil {
				return mapTemplateError(*o, "template show", err)
			}
			tpl, err := snap.Get(name)
			if err != nil {
				return mapTemplateError(*o, "template show", err)
			}
			if o.jsonMode() {
				file := snap.Path
				if tpl.Builtin {
					file = ""
				}
				return writeEnvelopeOK(stdout, o, "template show", schema.TemplateShowData{
					Name:    tpl.Name,
					File:    file,
					Builtin: tpl.Builtin,
					Options: schema.NonNilSlice(tpl.Options),
				}, nil)
			}
			return renderTemplateShowText(stdout, o, tpl)
		},
	}

	// template rm NAME [--dry-run]
	var dryRm bool
	rmCmd := &cobra.Command{
		Use:         "rm NAME",
		Short:       "Remove a saved template",
		Annotations: map[string]string{"zh": "删除已保存的模板"},
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := validateTemplate(cmd, "template rm"); err != nil {
				return err
			}
			if len(args) != 1 {
				return &cmdError{
					command:  "template rm",
					code:     "invalid_usage",
					message:  fmt.Sprintf("%s: sshc template rm NAME [--dry-run]", o.local("Usage", "用法")),
					exitCode: exitInvalidUsage,
				}
			}
			name := args[0]
			if err := templates.ValidateName(name); err != nil {
				return mapTemplateError(*o, "template rm", err)
			}
			snap, err := templates.Load(o.getenv, userHomeDir)
			if err != nil {
				return mapTemplateError(*o, "template rm", err)
			}
			plan, err := snap.PlanRemove(name)
			if err != nil {
				return mapTemplateError(*o, "template rm", err)
			}

			if dryRm {
				diff := plan.Diff()
				if o.jsonMode() {
					return writeEnvelopeOK(stdout, o, "template rm", schema.TemplateRemoveData{
						Name:    name,
						File:    snap.Path,
						Changed: false,
						DryRun:  true,
						Diff:    diff,
					}, nil)
				}
				if diff != "" {
					emitUnifiedDiff(stdout, o, diff)
				}
				_, err = fmt.Fprintln(stdout, o.local("Dry run, nothing written", "预览完成，未写入文件"))
				return err
			}

			changed, err := plan.Commit()
			if err != nil {
				return mapTemplateError(*o, "template rm", err)
			}
			if o.jsonMode() {
				return writeEnvelopeOK(stdout, o, "template rm", schema.TemplateRemoveData{
					Name:    name,
					File:    snap.Path,
					Changed: changed,
					DryRun:  false,
					Diff:    "",
				}, nil)
			}
			msg := fmt.Sprintf(o.local("Removed template %s", "已删除模板 %s"), name)
			if o.outTheme != nil {
				msg = o.outTheme.SuccessText(msg)
			}
			_, err = fmt.Fprintln(stdout, msg)
			return err
		},
	}
	rmCmd.Flags().BoolVar(&dryRm, "dry-run", false, "Preview without writing")

	root.AddCommand(saveCmd, lsCmd, showCmd, rmCmd)
	return root
}

func loadTemplateHostCatalog(o *options, userHomeDir func() (string, error)) (*hosts.Catalog, error) {
	var loadOpts []sc.LoadOption
	if userHomeDir != nil {
		if home, err := userHomeDir(); err == nil && home != "" {
			loadOpts = append(loadOpts, sc.WithHomeDir(home))
		}
	}
	var tree *sc.ConfigTree
	var err error
	if cfg := o.effectiveConfig(); cfg != "" {
		tree, err = sc.LoadFile(cfg, loadOpts...)
	} else {
		tree, err = sc.LoadDefault(loadOpts...)
	}
	if err != nil {
		return nil, &hosts.Error{Code: "read_failed", Detail: err.Error()}
	}
	return hosts.Index(tree), nil
}

func formatTemplateSaveMessage(o options, name string, opts []templates.Option) string {
	if len(opts) == 0 {
		return fmt.Sprintf(o.local("Saved template %s (0 options)", "已保存模板 %s（0 个选项）"), name)
	}
	seen := make(map[string]bool, len(opts))
	keys := make([]string, 0, len(opts))
	for _, opt := range opts {
		lk := strings.ToLower(opt.Key)
		if seen[lk] {
			continue
		}
		seen[lk] = true
		keys = append(keys, opt.Key)
	}
	joined := strings.Join(keys, ", ")
	return fmt.Sprintf(o.local("Saved template %s (%s)", "已保存模板 %s（%s）"), name, joined)
}

func renderTemplateListText(w io.Writer, o *options, list []templates.Template) error {
	if len(list) == 0 {
		_, err := fmt.Fprintln(w, o.local("No templates saved", "尚未保存任何模板"))
		return err
	}
	nameHead := o.local("NAME", "名称")
	optHead := o.local("OPTIONS", "选项数")
	srcHead := o.local("SOURCE", "来源")
	sourceLabel := func(builtin bool) string {
		if builtin {
			return o.local("built-in", "内置")
		}
		return o.local("user", "自定义")
	}

	nameW := displayWidth(nameHead)
	optW := displayWidth(optHead)
	for _, item := range list {
		nameW = max(nameW, displayWidth(item.Name))
		optW = max(optW, displayWidth(strconv.Itoa(item.OptionCount)))
	}
	pad := func(s string, width int) string {
		gap := max(width-displayWidth(s), 0)
		return s + strings.Repeat(" ", gap)
	}

	if _, err := fmt.Fprintf(w, "%s  %s  %s\n", pad(nameHead, nameW), pad(optHead, optW), srcHead); err != nil {
		return err
	}
	for _, item := range list {
		cell := pad(item.Name, nameW)
		if o.outTheme != nil {
			cell = o.outTheme.Alias(item.Name) + strings.Repeat(" ", max(nameW-displayWidth(item.Name), 0))
		}
		src := sourceLabel(item.Builtin)
		if item.Builtin && o.outTheme != nil {
			src = o.outTheme.SourceText(src)
		}
		if _, err := fmt.Fprintf(w, "%s  %s  %s\n", cell, pad(strconv.Itoa(item.OptionCount), optW), src); err != nil {
			return err
		}
	}
	return nil
}

func renderTemplateShowText(w io.Writer, o *options, tpl templates.Template) error {
	title := o.local("Template:", "模板：")
	name := tpl.Name
	if o.outTheme != nil {
		title = o.outTheme.HeadingText(title)
		name = o.outTheme.Alias(name)
	}
	suffix := ""
	if tpl.Builtin {
		tag := o.local("(built-in)", "（内置）")
		if o.outTheme != nil {
			tag = o.outTheme.SourceText(tag)
		}
		if o.chinese() {
			suffix = tag
		} else {
			suffix = " " + tag
		}
	}
	if _, err := fmt.Fprintf(w, "%s %s%s\n", title, name, suffix); err != nil {
		return err
	}
	if len(tpl.Options) == 0 {
		_, err := fmt.Fprintln(w, o.local("  (no options)", "  （无选项）"))
		return err
	}
	keyW := 0
	for _, opt := range tpl.Options {
		keyW = max(keyW, displayWidth(opt.Key))
	}
	for _, opt := range tpl.Options {
		gap := max(keyW-displayWidth(opt.Key), 0)
		if _, err := fmt.Fprintf(w, "  %s%s  %s\n", opt.Key, strings.Repeat(" ", gap), opt.Value); err != nil {
			return err
		}
	}
	return nil
}

func mapTemplateError(o options, command string, err error) *cmdError {
	var te *templates.Error
	if !errors.As(err, &te) {
		return &cmdError{
			command:  command,
			code:     "read_failed",
			message:  err.Error(),
			exitCode: exitError,
		}
	}
	msg := templateErrorMessage(o, te.Code, te.Detail)
	status := exitError
	if te.Code == "invalid_usage" || te.Code == "invalid_value" {
		status = exitInvalidUsage
	}
	return &cmdError{
		command:  command,
		code:     te.Code,
		message:  msg,
		exitCode: status,
	}
}

func mapTemplateHostError(o options, command string, err error) *cmdError {
	var he *hosts.Error
	if !errors.As(err, &he) {
		return &cmdError{
			command:  command,
			code:     "read_failed",
			message:  err.Error(),
			exitCode: exitError,
		}
	}
	m := hostMessages[he.Code]
	status := exitError
	if he.Code == "invalid_usage" || he.Code == "invalid_value" {
		status = exitInvalidUsage
	}
	return &cmdError{
		command:  command,
		code:     he.Code,
		message:  strings.TrimSpace(o.local(m.en, m.zh) + " " + he.Detail),
		exitCode: status,
	}
}

func templateErrorMessage(o options, code, detail string) string {
	switch code {
	case "template_exists":
		if templates.IsBuiltin(detail) {
			return fmt.Sprintf(
				o.local(
					"Template %q is a built-in read-only template and cannot be saved or overwritten",
					"模板 %q 是内置只读模板，不能保存或覆盖",
				),
				detail,
			)
		}
		return strings.TrimSpace(o.local("Template already exists", "模板已存在") + " " + detail)
	case "template_readonly":
		return fmt.Sprintf(
			o.local(
				"Template %q is a built-in read-only template and cannot be removed",
				"模板 %q 是内置只读模板，不能删除",
			),
			detail,
		)
	case "unsupported_platform":
		return unsupportedTemplatePlatformMessage(o, detail)
	case "template_not_found":
		return strings.TrimSpace(o.local("Template not found", "找不到模板") + " " + detail)
	case "invalid_value":
		return strings.TrimSpace(o.local("Invalid template name", "模板名称无效") + " " + detail)
	case "invalid_usage":
		return strings.TrimSpace(o.local("Invalid template name or arguments", "模板名称或参数无效") + " " + detail)
	case "concurrent_modification":
		return strings.TrimSpace(o.local("Templates file changed since inspection", "模板文件在读取后已更改") + " " + detail)
	case "write_failed":
		return strings.TrimSpace(o.local("Cannot save templates", "无法保存模板") + " " + detail)
	default:
		return strings.TrimSpace(o.local("Cannot read templates", "无法读取模板") + " " + detail)
	}
}

func unsupportedTemplatePlatformMessage(o options, name string) string {
	return fmt.Sprintf(
		o.local(
			"Template %q is not supported on Windows (Windows OpenSSH does not support ControlMaster connection multiplexing)",
			"模板 %q 不支持 Windows 平台（Windows 版 OpenSSH 不支持 ControlMaster 连接复用）",
		),
		name,
	)
}
