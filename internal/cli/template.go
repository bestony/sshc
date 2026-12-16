package cli

import (
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/bestony/sshc/internal/deprecation"
	"github.com/bestony/sshc/internal/hosts"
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
	validateTemplate := func(cmd *cobra.Command, label string) error {
		err := validate(cmd)
		if err == nil {
			return nil
		}
		var depErr *deprecation.DeprecatedOptionError
		if errors.As(err, &depErr) {
			return err
		}
		return &cmdError{
			command:  label,
			code:     "invalid_usage",
			message:  err.Error(),
			exitCode: exitInvalidUsage,
		}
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

			snap, err := templates.Load(o.getenv, userHomeDir)
			if err != nil {
				return mapTemplateError(*o, "template save", err)
			}
			plan, err := snap.PlanSave(name, tplOpts, forceSave)
			if err != nil {
				return mapTemplateError(*o, "template save", err)
			}

			if drySave {
				diff := plan.Diff()
				if o.jsonMode() {
					return writeEnvelopeJSON(stdout, o, "template save", map[string]any{
						"name":        name,
						"from":        fromAlias,
						"file":        snap.Path,
						"options":     tplOpts,
						"overwritten": plan.Overwritten,
						"changed":     false,
						"dry_run":     true,
						"diff":        diff,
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
				return writeEnvelopeJSON(stdout, o, "template save", map[string]any{
					"name":        name,
					"from":        fromAlias,
					"file":        snap.Path,
					"options":     tplOpts,
					"overwritten": plan.Overwritten,
					"changed":     changed,
					"dry_run":     false,
					"diff":        "",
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
				return writeEnvelopeJSON(stdout, o, "template ls", map[string]any{
					"file":      snap.Path,
					"exists":    snap.Existed,
					"templates": list,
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
				return writeEnvelopeJSON(stdout, o, "template show", map[string]any{
					"name":    tpl.Name,
					"file":    snap.Path,
					"options": tpl.Options,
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
					return writeEnvelopeJSON(stdout, o, "template rm", map[string]any{
						"name":    name,
						"file":    snap.Path,
						"changed": false,
						"dry_run": true,
						"diff":    diff,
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
				return writeEnvelopeJSON(stdout, o, "template rm", map[string]any{
					"name":    name,
					"file":    snap.Path,
					"changed": changed,
					"dry_run": false,
					"diff":    "",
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
	if o.config != "" {
		tree, err = sc.LoadFile(o.config, loadOpts...)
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

	nameW := displayWidth(nameHead)
	for _, item := range list {
		nameW = max(nameW, displayWidth(item.Name))
	}
	pad := func(s string, width int) string {
		gap := max(width-displayWidth(s), 0)
		return s + strings.Repeat(" ", gap)
	}

	if _, err := fmt.Fprintf(w, "%s  %s\n", pad(nameHead, nameW), optHead); err != nil {
		return err
	}
	for _, item := range list {
		cell := pad(item.Name, nameW)
		if o.outTheme != nil {
			cell = o.outTheme.Alias(item.Name) + strings.Repeat(" ", max(nameW-displayWidth(item.Name), 0))
		}
		if _, err := fmt.Fprintf(w, "%s  %s\n", cell, strconv.Itoa(item.OptionCount)); err != nil {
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
	if _, err := fmt.Fprintf(w, "%s %s\n", title, name); err != nil {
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
	var en, zh string
	switch code {
	case "template_not_found":
		en, zh = "Template not found", "找不到模板"
	case "template_exists":
		en, zh = "Template already exists", "模板已存在"
	case "invalid_value":
		en, zh = "Invalid template name", "模板名称无效"
	case "invalid_usage":
		en, zh = "Invalid template name or arguments", "模板名称或参数无效"
	case "concurrent_modification":
		en, zh = "Templates file changed since inspection", "模板文件在读取后已更改"
	case "write_failed":
		en, zh = "Cannot save templates", "无法保存模板"
	default:
		en, zh = "Cannot read templates", "无法读取模板"
	}
	return strings.TrimSpace(o.local(en, zh) + " " + detail)
}
