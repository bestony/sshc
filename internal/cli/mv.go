package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/bestony/sshc/internal/deprecation"
	"github.com/bestony/sshc/internal/hosts"
	"github.com/bestony/sshc/internal/ui"
	"github.com/bestony/sshc/internal/version"
	"github.com/spf13/cobra"
)

type mvFileResult struct {
	Role    string           `json:"role"`
	File    string           `json:"file"`
	Backup  *string          `json:"backup"`
	Changes []hosts.ChangeOp `json:"changes"`
	Diff    *string          `json:"diff,omitempty"`
}

type mvData struct {
	Alias   string         `json:"alias"`
	From    string         `json:"from"`
	To      string         `json:"to"`
	Changed bool           `json:"changed"`
	DryRun  bool           `json:"dry_run"`
	Files   []mvFileResult `json:"files"`
}

func mvCommand(
	o *options,
	w io.Writer,
	validate func(*cobra.Command) error,
) *cobra.Command {
	var (
		targetFile string
		fromFile   string
		split      bool
		dryRun     bool
	)

	cmd := &cobra.Command{
		Use:         "mv ALIAS --file FILE",
		Short:       "Move a host to another file",
		Annotations: map[string]string{"zh": "在文件间移动主机"},
		Args:        cobra.ArbitraryArgs,
	}

	flags := cmd.Flags()
	flags.StringVar(&targetFile, "file", "", "Target SSH config file in the Include tree")
	flags.StringVar(&fromFile, "from", "", "Source file when alias is defined multiple times")
	flags.BoolVar(&split, "split", false, "Move only this alias from a multi-alias block")
	flags.BoolVar(&dryRun, "dry-run", false, "Preview without writing")

	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		if err := validate(cmd); err != nil {
			var depErr *deprecation.DeprecatedOptionError
			if errors.As(err, &depErr) {
				return err
			}
			return &cmdError{
				command:  "mv",
				code:     "invalid_usage",
				message:  err.Error(),
				exitCode: exitInvalidUsage,
			}
		}
		if o.effectiveConfig() != "" {
			return &cmdError{
				command: "mv",
				code:    "invalid_usage",
				message: o.local(
					"Custom SSH configuration is supported only for read-only commands and connections",
					"自定义 SSH 配置仅适用于只读命令和连接",
				),
				exitCode: exitInvalidUsage,
			}
		}
		if len(args) != 1 || !flags.Changed("file") {
			return &cmdError{
				command:  "mv",
				code:     "invalid_usage",
				message:  fmt.Sprintf("%s: sshc mv ALIAS --file FILE [--from FILE] [--split] [--dry-run]", o.local("Usage", "用法")),
				exitCode: exitInvalidUsage,
			}
		}

		c, err := loadCatalogRaw(o)
		if err != nil {
			return mapMoveError(*o, err)
		}

		req := hosts.MoveRequest{
			Alias:      args[0],
			TargetFile: targetFile,
			FromFile:   fromFile,
			FromSet:    flags.Changed("from"),
			Split:      split,
			HomeDir:    o.homeDir(),
			TargetOS:   o.targetOS(),
		}
		plan, err := c.PlanMove(req)
		if err != nil {
			return mapMoveError(*o, err)
		}
		if err := plan.Capture(); err != nil {
			return mapMoveError(*o, err)
		}

		home := o.homeDir()
		moveWarnings := formatMoveWarningItems(*o, plan, home)

		if dryRun {
			srcDiff, dstDiff := plan.Diffs()
			if o.jsonMode() {
				warnings := o.structuredConfigWarnings()
				warnings = append(warnings, formatMetaWarningItems(*o, c.Warnings)...)
				warnings = append(warnings, moveWarnings...)
				return json.NewEncoder(w).Encode(structuredEnvelope{
					Schema:  version.SchemaVersion,
					Command: "mv",
					OK:      true,
					Data: mvData{
						Alias:   plan.Alias,
						From:    plan.From,
						To:      plan.To,
						Changed: false,
						DryRun:  true,
						Files: []mvFileResult{
							{
								Role:    "source",
								File:    plan.Source.File,
								Backup:  nil,
								Changes: nonNilChangeOps(plan.Source.Changes),
								Diff:    &srcDiff,
							},
							{
								Role:    "target",
								File:    plan.Target.File,
								Backup:  nil,
								Changes: nonNilChangeOps(plan.Target.Changes),
								Diff:    &dstDiff,
							},
						},
					},
					Warnings: warnings,
				})
			}
			emitMetaWarnings(cmd.ErrOrStderr(), o, c.Warnings)
			emitMoveWarnings(cmd.ErrOrStderr(), o, moveWarnings)
			printColoredDiff(w, o, plan.CombinedDiff())
			_, err = fmt.Fprintln(w, o.local("Dry run, nothing written", "预览完成，未写入文件"))
			return err
		}

		res, err := plan.Commit()
		if err != nil {
			return mapMoveError(*o, err)
		}

		if o.jsonMode() {
			warnings := o.structuredConfigWarnings()
			warnings = append(warnings, formatMetaWarningItems(*o, c.Warnings)...)
			warnings = append(warnings, moveWarnings...)
			var srcBackup, dstBackup *string
			if res.Changed {
				sb, tb := res.SourceBackup, res.TargetBackup
				srcBackup, dstBackup = &sb, &tb
			}
			return json.NewEncoder(w).Encode(structuredEnvelope{
				Schema:  version.SchemaVersion,
				Command: "mv",
				OK:      true,
				Data: mvData{
					Alias:   plan.Alias,
					From:    plan.From,
					To:      plan.To,
					Changed: res.Changed,
					DryRun:  false,
					Files: []mvFileResult{
						{
							Role:    "source",
							File:    plan.Source.File,
							Backup:  srcBackup,
							Changes: nonNilChangeOps(plan.Source.Changes),
						},
						{
							Role:    "target",
							File:    plan.Target.File,
							Backup:  dstBackup,
							Changes: nonNilChangeOps(plan.Target.Changes),
						},
					},
				},
				Warnings: warnings,
			})
		}

		emitMetaWarnings(cmd.ErrOrStderr(), o, c.Warnings)
		emitMoveWarnings(cmd.ErrOrStderr(), o, moveWarnings)
		if !res.Changed {
			_, err = fmt.Fprintln(w, o.outTheme.SuccessText(o.local("No change", "无更改")))
			return err
		}
		msg := fmt.Sprintf(
			o.local("Moved %s from %s to %s", "已将 %s 从 %s 移至 %s"),
			plan.Alias,
			prettyPathWithHome(plan.From, home),
			prettyPathWithHome(plan.To, home),
		)
		_, err = fmt.Fprintln(w, o.outTheme.SuccessText(msg))
		return err
	}

	return cmd
}

func nonNilChangeOps(ops []hosts.ChangeOp) []hosts.ChangeOp {
	if ops == nil {
		return []hosts.ChangeOp{}
	}
	return ops
}

func printColoredDiff(w io.Writer, o *options, diff string) {
	if diff == "" {
		return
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
		_, _ = fmt.Fprint(w, body, ending)
	}
}

func formatMoveWarningItems(o options, plan *hosts.MovePlan, home string) []WarningItem {
	if plan == nil || len(plan.Warnings) == 0 {
		return nil
	}
	items := make([]WarningItem, 0, len(plan.Warnings))
	for _, code := range plan.Warnings {
		switch code {
		case "conditional_include":
			items = append(items, WarningItem{
				Code: code,
				Message: fmt.Sprintf(
					o.local(
						"Target file %s is only matched by a conditional Include (inside a Host or Match block) and may not apply unconditionally",
						"目标文件 %s 仅由条件 Include（位于 Host 或 Match 块内）匹配，可能不会无条件生效",
					),
					prettyPathWithHome(plan.To, home),
				),
			})
		}
	}
	return items
}

func emitMoveWarnings(stderr io.Writer, o *options, warnings []WarningItem) {
	for _, item := range warnings {
		if o.errTheme != nil {
			_, _ = fmt.Fprintln(stderr, o.errTheme.WarnText(item.Message))
		} else {
			_, _ = fmt.Fprintln(stderr, ui.SymbolWarning+" "+item.Message)
		}
	}
}

func mapMoveError(o options, err error) error {
	var he *hosts.Error
	if !errors.As(err, &he) {
		return &cmdError{
			command:  "mv",
			code:     "write_failed",
			message:  err.Error(),
			exitCode: exitError,
		}
	}

	home := o.homeDir()
	exitCode := exitError
	if he.Code == "invalid_usage" || he.Code == "invalid_value" {
		exitCode = exitInvalidUsage
	}

	var msg string
	switch {
	case he.Code == "invalid_value" && strings.HasPrefix(he.Detail, "target_not_included:"):
		target := strings.TrimPrefix(he.Detail, "target_not_included:")
		msg = fmt.Sprintf(
			o.local(
				"Target file %s is not in the Include tree of ~/.ssh/config; run \"sshc include add\" first",
				"目标文件 %s 不在 ~/.ssh/config 的 Include 树内，请先运行 \"sshc include add\" 将其纳入配置树",
			),
			prettyPathWithHome(target, home),
		)
	case he.Code == "invalid_value" && strings.HasPrefix(he.Detail, "target_is_directory:"):
		target := strings.TrimPrefix(he.Detail, "target_is_directory:")
		msg = fmt.Sprintf(
			o.local(
				"Target path %s is a directory, not a configuration file",
				"目标路径 %s 是目录而非配置文件",
			),
			prettyPathWithHome(target, home),
		)
	case he.Code == "invalid_value" && (he.Detail == "--file" || he.Detail == "--from"):
		msg = fmt.Sprintf(
			o.local(
				"Invalid value for %s: path must not be empty",
				"%s 的值无效：路径不能为空",
			),
			he.Detail,
		)
	case he.Code == "invalid_usage" && he.Detail == "--split":
		msg = o.local(
			"--split cannot be used on Host blocks containing wildcards or negated patterns",
			"包含通配符或否定模式的 Host 块不能使用 --split",
		)
	default:
		base := hostMessages[he.Code]
		msg = strings.TrimSpace(o.local(base.en, base.zh) + " " + he.Detail)
	}

	return &cmdError{
		command:  "mv",
		code:     he.Code,
		message:  msg,
		exitCode: exitCode,
	}
}
