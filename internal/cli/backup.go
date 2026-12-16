package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/bestony/sshc/internal/hosts"
	"github.com/bestony/sshc/internal/schema"
	"github.com/bestony/sshc/internal/terminal"
	"github.com/spf13/cobra"
)

func backupCommand(
	o *options,
	stdout io.Writer,
	validate func(*cobra.Command) error,
	prober terminal.Prober,
	userHomeDir func() (string, error),
	onBeforeRestoreCommit func(),
) *cobra.Command {
	root := &cobra.Command{
		Use:         "backup",
		Short:       "List, inspect, and restore SSH configuration backups",
		Annotations: map[string]string{"zh": "查看、对比并恢复 SSH 配置备份"},
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) > 0 {
				return &cmdError{
					command:  "backup",
					code:     "invalid_usage",
					message:  fmt.Sprintf("%s %q", o.local("Unknown subcommand", "未知子命令"), args[0]),
					exitCode: exitInvalidUsage,
				}
			}
			if err := validate(cmd); err != nil {
				return err
			}
			return o.help(cmd, stdout)
		},
	}

	backupOpts := func() hosts.BackupOptions {
		return hosts.BackupOptions{
			Getenv:      o.getenv,
			UserHomeDir: userHomeDir,
			BackupKeep:  o.settings.Backup,
		}
	}

	// backup ls [FILE]
	lsCmd := &cobra.Command{
		Use:         "ls [FILE]",
		Short:       "List SSH configuration backups",
		Annotations: map[string]string{"zh": "列出 SSH 配置备份"},
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := validate(cmd); err != nil {
				return err
			}
			if len(args) > 1 {
				return &cmdError{
					command:  "backup ls",
					code:     "invalid_usage",
					message:  fmt.Sprintf("%s: sshc backup ls [FILE]", o.local("Usage", "用法")),
					exitCode: exitInvalidUsage,
				}
			}
			filterFile := ""
			if len(args) == 1 {
				if strings.TrimSpace(args[0]) == "" {
					return &cmdError{
						command:  "backup ls",
						code:     "invalid_value",
						message:  o.local("Invalid file path: path must not be empty", "文件路径无效：路径不能为空"),
						exitCode: exitInvalidUsage,
					}
				}
				filterFile = args[0]
			}

			res, err := hosts.ListBackups(filterFile, backupOpts())
			if err != nil {
				return mapBackupError(*o, "backup ls", err)
			}

			if o.jsonMode() {
				var filePtr *string
				if res.File != "" {
					f := res.File
					filePtr = &f
				}
				items := make([]schema.BackupItem, 0, len(res.Backups))
				for _, b := range res.Backups {
					items = append(items, toSchemaBackupItem(b))
				}
				return writeEnvelopeOK(stdout, o, "backup ls", schema.BackupListData{
					Dir:     res.Dir,
					File:    filePtr,
					Backups: schema.NonNilSlice(items),
				}, nil)
			}

			return renderBackupListText(stdout, o, res)
		},
	}

	// backup show ID
	showCmd := &cobra.Command{
		Use:         "show ID",
		Short:       "Show diff between a backup and the current file",
		Annotations: map[string]string{"zh": "显示备份与当前文件的差异"},
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := validate(cmd); err != nil {
				return err
			}
			if len(args) != 1 {
				return &cmdError{
					command:  "backup show",
					code:     "invalid_usage",
					message:  fmt.Sprintf("%s: sshc backup show ID", o.local("Usage", "用法")),
					exitCode: exitInvalidUsage,
				}
			}

			res, err := hosts.ShowBackup(args[0], backupOpts())
			if err != nil {
				return mapBackupError(*o, "backup show", err)
			}

			if o.jsonMode() {
				var aliasPtr *string
				if res.Summary.Alias != "" {
					a := res.Summary.Alias
					aliasPtr = &a
				}
				return writeEnvelopeOK(stdout, o, "backup show", schema.BackupShowData{
					ID:            res.Summary.ID,
					CreatedAt:     res.Summary.CreatedAt.UTC().Format(time.RFC3339Nano),
					Size:          res.Summary.Size,
					Existed:       res.Summary.Existed,
					CurrentExists: res.CurrentExists,
					File:          res.Summary.File,
					Command:       res.Summary.Command,
					Alias:         aliasPtr,
					Identical:     res.Identical,
					Diff:          res.Diff,
				}, nil)
			}

			return renderBackupShowText(stdout, o, res)
		},
	}

	// backup restore ID [--yes] [--dry-run] [--no-verify]
	var restoreYes, restoreDry, restoreNoVerify bool
	restoreCmd := &cobra.Command{
		Use:         "restore ID",
		Short:       "Restore a file from a backup snapshot",
		Annotations: map[string]string{"zh": "从备份快照恢复配置文件"},
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := validate(cmd); err != nil {
				return err
			}
			if o.config != "" {
				return &cmdError{
					command:  "backup restore",
					code:     "invalid_usage",
					message:  o.local("Custom SSH configuration is supported only for read-only commands and connections", "自定义 SSH 配置仅适用于只读命令和连接"),
					exitCode: exitInvalidUsage,
				}
			}
			if len(args) != 1 {
				return &cmdError{
					command:  "backup restore",
					code:     "invalid_usage",
					message:  fmt.Sprintf("%s: sshc backup restore ID [--yes] [--dry-run]", o.local("Usage", "用法")),
					exitCode: exitInvalidUsage,
				}
			}

			restoreOpts := backupOpts()
			restoreOpts.Verify = o.buildVerifyOptions(restoreNoVerify)
			plan, err := hosts.PlanRestoreBackup(args[0], restoreOpts)
			if err != nil {
				return mapBackupError(*o, "backup restore", err)
			}
			sum := plan.Summary()

			if restoreDry {
				diff := plan.Diff()
				if o.jsonMode() {
					return writeEnvelopeOK(stdout, o, "backup restore", schema.BackupRestoreData{
						ID:       sum.ID,
						File:     sum.File,
						Changed:  false,
						DryRun:   true,
						Backup:   nil,
						BackupID: nil,
						Diff:     &diff,
					}, nil)
				}
				if diff != "" {
					emitUnifiedDiff(stdout, o, diff)
				} else {
					_, _ = fmt.Fprintln(stdout, o.local("No change", "无更改"))
				}
				_, err = fmt.Fprintln(stdout, o.local("Dry run, nothing written", "预览完成，未写入文件"))
				return err
			}

			if !plan.Changed() {
				if o.jsonMode() {
					return writeEnvelopeOK(stdout, o, "backup restore", schema.BackupRestoreData{
						ID:       sum.ID,
						File:     sum.File,
						Changed:  false,
						DryRun:   false,
						Backup:   nil,
						BackupID: nil,
					}, nil)
				}
				_, err = fmt.Fprintln(stdout, o.local("No change", "无更改"))
				return err
			}

			if !restoreYes {
				stdin := cmd.InOrStdin()
				if o.jsonMode() || !(prober.IsTerminal(stdin) || prober.IsCygwinTerminal(stdin)) {
					return &cmdError{
						command:  "backup restore",
						code:     "confirmation_required",
						message:  o.local("Confirmation required: pass --yes in non-interactive or JSON mode", "需要确认：非交互或 JSON 模式下请传入 --yes"),
						exitCode: exitError,
					}
				}
				displayFile := prettyPathWithHome(sum.File, o.homeDir())
				displayTime := sum.CreatedAt.Local().Format("2006-01-02 15:04:05")
				if !sum.Existed {
					fmt.Fprintf(cmd.ErrOrStderr(), o.local(
						"Restore backup #%s (%s) by removing %s? [y/N] ",
						"从备份 #%s（%s）恢复并删除 %s？[y/N] ",
					), sum.ID, displayTime, displayFile)
				} else {
					fmt.Fprintf(cmd.ErrOrStderr(), o.local(
						"Restore %s from backup #%s (%s)? [y/N] ",
						"从备份 #%s（%s）恢复 %s？[y/N] ",
					), displayFile, sum.ID, displayTime)
				}
				answer, readErr := bufio.NewReader(stdin).ReadString('\n')
				trimmed := strings.TrimSpace(answer)
				if (readErr != nil && !errors.Is(readErr, io.EOF)) || (!strings.EqualFold(trimmed, "y") && !strings.EqualFold(trimmed, "yes")) {
					_, err = fmt.Fprintln(stdout, o.local("Cancelled", "已取消"))
					return err
				}
			}

			if onBeforeRestoreCommit != nil {
				onBeforeRestoreCommit()
			}

			res, err := plan.Commit()
			if err != nil {
				return mapBackupError(*o, "backup restore", err)
			}
			verifyWarnings := formatVerifyWarnings(*o, res.VerifyWarnings)

			var backupPtr, backupIDPtr *string
			if res.BackupPath != "" {
				b := res.BackupPath
				backupPtr = &b
			}
			if res.BackupID != "" {
				id := res.BackupID
				backupIDPtr = &id
			}

			if o.jsonMode() {
				return writeEnvelopeOK(stdout, o, "backup restore", schema.BackupRestoreData{
					ID:       sum.ID,
					File:     sum.File,
					Changed:  res.Changed,
					DryRun:   false,
					Backup:   backupPtr,
					BackupID: backupIDPtr,
				}, verifyWarnings)
			}

			emitTextWarnings(cmd.ErrOrStderr(), o, verifyWarnings)

			displayFile := prettyPathWithHome(sum.File, o.homeDir())
			var msg string
			if o.chinese() {
				msg = fmt.Sprintf("已从备份 #%s 恢复 %s（恢复前状态已保存为备份 #%s）", sum.ID, displayFile, res.BackupID)
			} else {
				msg = fmt.Sprintf("Restored %s from backup #%s (previous state saved as backup #%s)", displayFile, sum.ID, res.BackupID)
			}
			if o.outTheme != nil {
				msg = o.outTheme.SuccessText(msg)
			}
			_, err = fmt.Fprintln(stdout, msg)
			return err
		},
	}
	restoreCmd.Flags().BoolVar(&restoreYes, "yes", false, "Confirm restore without prompting")
	restoreCmd.Flags().BoolVar(&restoreDry, "dry-run", false, "Preview without writing")
	restoreCmd.Flags().BoolVar(&restoreNoVerify, "no-verify", false, noVerifyFlagUsage)

	root.AddCommand(lsCmd, showCmd, restoreCmd)
	return root
}

func toSchemaBackupItem(b hosts.BackupSummary) schema.BackupItem {
	var aliasPtr *string
	if b.Alias != "" {
		a := b.Alias
		aliasPtr = &a
	}
	return schema.BackupItem{
		ID:        b.ID,
		CreatedAt: b.CreatedAt.UTC().Format(time.RFC3339Nano),
		Size:      b.Size,
		Existed:   b.Existed,
		File:      b.File,
		Command:   b.Command,
		Alias:     aliasPtr,
	}
}

func formatBackupAction(b hosts.BackupSummary) string {
	if b.Alias == "" {
		return b.Command
	}
	return b.Command + " " + b.Alias
}

func formatByteSize(n int64) string {
	const (
		kb = 1024
		mb = 1024 * kb
		gb = 1024 * mb
	)
	switch {
	case n < kb:
		return fmt.Sprintf("%d B", n)
	case n < mb:
		return fmt.Sprintf("%.1f KB", float64(n)/float64(kb))
	case n < gb:
		return fmt.Sprintf("%.1f MB", float64(n)/float64(mb))
	default:
		return fmt.Sprintf("%.1f GB", float64(n)/float64(gb))
	}
}

func renderBackupListText(w io.Writer, o *options, res *hosts.BackupListResult) error {
	if len(res.Backups) == 0 {
		if res.File != "" {
			_, err := fmt.Fprintln(w, o.local(
				fmt.Sprintf("No backups found for %s", prettyPathWithHome(res.File, o.homeDir())),
				fmt.Sprintf("未找到 %s 的备份记录", prettyPathWithHome(res.File, o.homeDir())),
			))
			return err
		}
		_, err := fmt.Fprintln(w, o.local("No backups found", "暂无备份记录"))
		return err
	}

	idHead := o.local("ID", "编号")
	timeHead := o.local("TIME", "时间")
	sizeHead := o.local("SIZE", "大小")
	actionHead := o.local("ACTION", "操作")
	fileHead := o.local("FILE", "文件")

	idW := displayWidth(idHead)
	timeW := displayWidth(timeHead)
	sizeW := displayWidth(sizeHead)
	actionW := displayWidth(actionHead)

	type rowText struct {
		id, ts, size, action, file string
	}
	rows := make([]rowText, len(res.Backups))
	home := o.homeDir()
	for i, b := range res.Backups {
		r := rowText{
			id:     b.ID,
			ts:     b.CreatedAt.Local().Format("2006-01-02 15:04:05"),
			size:   formatByteSize(b.Size),
			action: formatBackupAction(b),
			file:   prettyPathWithHome(b.File, home),
		}
		rows[i] = r
		idW = max(idW, displayWidth(r.id))
		timeW = max(timeW, displayWidth(r.ts))
		sizeW = max(sizeW, displayWidth(r.size))
		actionW = max(actionW, displayWidth(r.action))
	}

	pad := func(s string, width int) string {
		gap := max(width-displayWidth(s), 0)
		return s + strings.Repeat(" ", gap)
	}

	if _, err := fmt.Fprintf(w, "%s  %s  %s  %s  %s\n",
		pad(idHead, idW), pad(timeHead, timeW), pad(sizeHead, sizeW), pad(actionHead, actionW), fileHead); err != nil {
		return err
	}
	for _, r := range rows {
		idCell := pad(r.id, idW)
		if o.outTheme != nil {
			idCell = o.outTheme.Alias(r.id) + strings.Repeat(" ", max(idW-displayWidth(r.id), 0))
		}
		fileCell := r.file
		if o.outTheme != nil {
			fileCell = o.outTheme.SourceText(r.file)
		}
		if _, err := fmt.Fprintf(w, "%s  %s  %s  %s  %s\n",
			idCell, pad(r.ts, timeW), pad(r.size, sizeW), pad(r.action, actionW), fileCell); err != nil {
			return err
		}
	}
	return nil
}

func renderBackupShowText(w io.Writer, o *options, res *hosts.BackupShowResult) error {
	b := res.Summary
	headerLabel := o.local("Backup", "备份")
	idText := "#" + b.ID
	fileText := prettyPathWithHome(b.File, o.homeDir())
	if o.outTheme != nil {
		headerLabel = o.outTheme.HeadingText(headerLabel)
		idText = o.outTheme.Alias(idText)
		fileText = o.outTheme.SourceText(fileText)
	}
	ts := b.CreatedAt.Local().Format("2006-01-02 15:04:05")
	size := formatByteSize(b.Size)
	action := formatBackupAction(b)
	if _, err := fmt.Fprintf(w, "%s %s  %s  %s  %s  %s\n", headerLabel, idText, ts, size, action, fileText); err != nil {
		return err
	}
	if res.Identical {
		_, err := fmt.Fprintln(w, o.local(
			fmt.Sprintf("No differences between current file and backup #%s", b.ID),
			fmt.Sprintf("当前文件与备份 #%s 内容完全一致", b.ID),
		))
		return err
	}
	emitUnifiedDiff(w, o, res.Diff)
	return nil
}

func mapBackupError(o options, command string, err error) *cmdError {
	if mapped, ok := mapVerifyError(o, command, err); ok {
		return mapped
	}
	var he *hosts.Error
	if !errors.As(err, &he) {
		return &cmdError{
			command:  command,
			code:     "read_failed",
			message:  err.Error(),
			exitCode: exitError,
		}
	}
	switch he.Code {
	case "backup_not_found":
		return &cmdError{
			command:  command,
			code:     "backup_not_found",
			message:  strings.TrimSpace(o.local("Backup not found", "找不到备份") + " " + he.Detail),
			exitCode: exitError,
		}
	case "invalid_value":
		return &cmdError{
			command:  command,
			code:     "invalid_value",
			message:  strings.TrimSpace(o.local("Invalid backup ID or path", "备份编号或路径无效") + " " + he.Detail),
			exitCode: exitInvalidUsage,
		}
	case "invalid_usage":
		return &cmdError{
			command:  command,
			code:     "invalid_usage",
			message:  strings.TrimSpace(o.local("Invalid arguments", "参数无效") + " " + he.Detail),
			exitCode: exitInvalidUsage,
		}
	case "concurrent_modification":
		detail := he.Detail
		if detail != "" {
			detail = prettyPathWithHome(detail, o.homeDir())
		}
		return &cmdError{
			command:  command,
			code:     "concurrent_modification",
			message:  strings.TrimSpace(o.local("File changed concurrently since inspection", "文件在读取后已被外部修改") + " " + detail),
			exitCode: exitError,
		}
	case "write_failed":
		return &cmdError{
			command:  command,
			code:     "write_failed",
			message:  strings.TrimSpace(o.local("Cannot save configuration or backup", "无法保存配置或备份") + " " + he.Detail),
			exitCode: exitError,
		}
	default:
		return &cmdError{
			command:  command,
			code:     "read_failed",
			message:  strings.TrimSpace(o.local("Cannot read backup or target file", "无法读取备份或目标文件") + " " + he.Detail),
			exitCode: exitError,
		}
	}
}
