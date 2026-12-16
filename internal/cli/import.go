package cli

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/bestony/sshc/internal/hosts"
	"github.com/bestony/sshc/internal/schema"
	"github.com/spf13/cobra"
)

func importCommand(
	o *options,
	stdout io.Writer,
	validate func(*cobra.Command) error,
	userHomeDir func() (string, error),
	beforeCommit func(),
) *cobra.Command {
	root := &cobra.Command{
		Use:     "import",
		Short:   "Import hosts into SSH configuration",
		Long:    "Import hosts and # sshc: metadata into SSH configuration files from external formats.",
		Example: "sshc import json prod-hosts.json\nsshc export --tag prod | sshc import json - --file ~/.ssh/config.d/work",
		Annotations: map[string]string{
			"zh":      "将主机导入 SSH 配置",
			"long_zh": "从外部格式将主机及其 # sshc: 元数据无损导入 SSH 配置文件。",
		},
		Args: cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := validate(cmd); err != nil {
				return err
			}
			if len(args) > 0 {
				return &cmdError{
					command:  "import",
					code:     "invalid_usage",
					message:  fmt.Sprintf("%s %q", o.local("Unknown subcommand", "未知子命令"), args[0]),
					exitCode: exitInvalidUsage,
				}
			}
			return o.help(cmd, stdout)
		},
	}

	var (
		targetFile string
		overwrite  bool
		dryRun     bool
		noVerify   bool
	)
	jsonCmd := &cobra.Command{
		Use:     "json FILE|-",
		Short:   "Import hosts from JSON",
		Long:    "Import hosts exported by \"sshc export\" or \"sshc ls --json\" (or a bare JSON array of host objects) from a file or stdin (-). Existing aliases are skipped unless --overwrite is set, passwords are never imported, and all hosts are validated before any file is written.",
		Example: "sshc import json prod-hosts.json\nsshc export --tag prod | sshc import json - --file ~/.ssh/config.d/work\nsshc import json hosts.json --overwrite --dry-run",
		Annotations: map[string]string{
			"zh":      "从 JSON 导入主机",
			"long_zh": "从文件或标准输入（-）导入由 sshc export、sshc ls --json 导出的 sshc/v1 信封或裸主机数组。默认跳过已存在别名，使用 --overwrite 在原文件原位置替换，不导入密码，且先全量校验全部主机再写入。",
		},
		Args: cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := validate(cmd); err != nil {
				return err
			}
			if o.effectiveConfig() != "" {
				return &cmdError{
					command: "import json",
					code:    "invalid_usage",
					message: o.local(
						"Custom SSH configuration is supported only for read-only commands and connections",
						"自定义 SSH 配置仅适用于只读命令和连接",
					),
					exitCode: exitInvalidUsage,
				}
			}
			if len(args) != 1 {
				return &cmdError{
					command:  "import json",
					code:     "invalid_usage",
					message:  fmt.Sprintf("%s: sshc import json FILE|- [--file TARGET_FILE] [--overwrite] [--dry-run] [--no-verify]", o.local("Usage", "用法")),
					exitCode: exitInvalidUsage,
				}
			}

			home := o.homeDir()
			rawJSON, err := readImportInput(args[0], cmd.InOrStdin(), home, o.targetOS(), *o)
			if err != nil {
				return err
			}

			c, err := loadCatalogForEnvelopeCommand(o, "import json")
			if err != nil {
				return err
			}

			plan, err := c.PlanImport(hosts.ImportRequest{
				RawJSON:       rawJSON,
				TargetFile:    targetFile,
				TargetFileSet: cmd.Flags().Changed("file"),
				Overwrite:     overwrite,
				HomeDir:       home,
				TargetOS:      o.targetOS(),
				Getenv:        o.getenv,
				UserHomeDir:   userHomeDir,
			})
			if err != nil {
				return mapImportError(*o, err)
			}

			metaWarnings := formatMetaWarningItems(*o, c.Warnings)
			importWarnings := formatImportPlanWarnings(*o, plan, home)
			allWarnings := append(metaWarnings, importWarnings...)

			if dryRun {
				combinedDiff := plan.Diff()
				fileResults := make([]schema.ImportFileResult, 0, len(plan.Files))
				for _, f := range plan.Files {
					d := f.Diff()
					fileResults = append(fileResults, schema.ImportFileResult{
						File:   f.File,
						Backup: nil,
						Diff:   &d,
					})
				}
				if o.jsonMode() {
					return writeEnvelopeOK(stdout, o, "import json", schema.ImportJSONData{
						File:        plan.TargetFile,
						Added:       schema.NonNilSlice(plan.Added),
						Overwritten: schema.NonNilSlice(plan.Overwritten),
						Skipped:     schema.NonNilSlice(plan.Skipped),
						Changed:     false,
						DryRun:      true,
						Backup:      nil,
						Diff:        &combinedDiff,
						Files:       schema.NonNilSlice(fileResults),
					}, allWarnings)
				}
				emitMetaWarnings(cmd.ErrOrStderr(), o, c.Warnings)
				emitMoveWarnings(cmd.ErrOrStderr(), o, importWarnings)
				if combinedDiff != "" {
					printColoredDiff(stdout, o, combinedDiff)
				} else {
					_, _ = fmt.Fprintln(stdout, formatImportTextSummary(*o, plan, false))
				}
				_, err = fmt.Fprintln(stdout, o.local("Dry run, nothing written", "预览完成，未写入文件"))
				return err
			}

			var res hosts.ImportCommitResult
			if plan.Changed {
				plan.Verify = o.buildVerifyOptions(noVerify)
				if err := plan.Capture(); err != nil {
					return mapImportError(*o, err)
				}
				if beforeCommit != nil {
					beforeCommit()
				}
				res, err = plan.Commit()
				if err != nil {
					return mapImportError(*o, err)
				}
			}
			verifyWarnings := formatVerifyWarnings(*o, res.VerifyWarnings)
			allWarnings = append(allWarnings, verifyWarnings...)

			var backupPtr *string
			fileResults := make([]schema.ImportFileResult, 0, len(plan.Files))
			if res.Changed {
				if len(res.Backups) > 0 && res.Backups[0] != "" {
					b := res.Backups[0]
					backupPtr = &b
				}
				for i, f := range plan.Files {
					var fb *string
					if i < len(res.Backups) && res.Backups[i] != "" {
						b := res.Backups[i]
						fb = &b
					}
					fileResults = append(fileResults, schema.ImportFileResult{
						File:   f.File,
						Backup: fb,
					})
				}
			}

			if o.jsonMode() {
				return writeEnvelopeOK(stdout, o, "import json", schema.ImportJSONData{
					File:        plan.TargetFile,
					Added:       schema.NonNilSlice(plan.Added),
					Overwritten: schema.NonNilSlice(plan.Overwritten),
					Skipped:     schema.NonNilSlice(plan.Skipped),
					Changed:     res.Changed,
					DryRun:      false,
					Backup:      backupPtr,
					Files:       schema.NonNilSlice(fileResults),
				}, allWarnings)
			}

			emitMetaWarnings(cmd.ErrOrStderr(), o, c.Warnings)
			emitMoveWarnings(cmd.ErrOrStderr(), o, importWarnings)
			emitTextWarnings(cmd.ErrOrStderr(), o, verifyWarnings)
			summary := formatImportTextSummary(*o, plan, res.Changed)
			if res.Changed && o.outTheme != nil {
				summary = o.outTheme.SuccessText(summary)
			}
			_, err = fmt.Fprintln(stdout, summary)
			return err
		},
	}

	flags := jsonCmd.Flags()
	flags.StringVar(&targetFile, "file", "", "Target SSH config file in the Include tree for new hosts")
	flags.BoolVar(&overwrite, "overwrite", false, "Overwrite existing host definitions in place")
	flags.BoolVar(&dryRun, "dry-run", false, "Preview without writing")
	flags.BoolVar(&noVerify, "no-verify", false, noVerifyFlagUsage)

	root.AddCommand(jsonCmd)
	return root
}

func readImportInput(arg string, stdin io.Reader, home, targetOS string, o options) ([]byte, error) {
	if arg == "-" {
		if stdin == nil {
			stdin = os.Stdin
		}
		raw, err := io.ReadAll(stdin)
		if err != nil {
			return nil, &cmdError{
				command: "import json",
				code:    "read_failed",
				message: o.local(
					fmt.Sprintf("Cannot read JSON from standard input: %v", err),
					fmt.Sprintf("无法从标准输入读取 JSON：%v", err),
				),
				exitCode: exitError,
			}
		}
		return raw, nil
	}
	if arg == "" {
		return nil, &cmdError{
			command:  "import json",
			code:     "read_failed",
			message:  o.local("Cannot read input file: path is empty", "无法读取输入文件：路径为空"),
			exitCode: exitError,
		}
	}

	resolved := arg
	if home != "" {
		switch {
		case arg == "~":
			resolved = home
		case strings.HasPrefix(arg, "~/"):
			resolved = filepath.Join(home, filepath.FromSlash(arg[2:]))
		case targetOS == "windows" && strings.HasPrefix(arg, `~\`):
			resolved = filepath.Join(home, filepath.FromSlash(strings.ReplaceAll(arg[2:], `\`, "/")))
		}
	}
	info, err := os.Stat(resolved)
	if err != nil {
		if errors.Is(err, fs.ErrPermission) {
			return nil, &cmdError{
				command: "import json",
				code:    "read_failed",
				message: o.local(
					fmt.Sprintf("Permission denied reading input file %s: %v", arg, err),
					fmt.Sprintf("读取输入文件 %s 权限不足：%v", arg, err),
				),
				exitCode: exitError,
			}
		}
		return nil, &cmdError{
			command: "import json",
			code:    "read_failed",
			message: o.local(
				fmt.Sprintf("Cannot read input file %s: %v", arg, err),
				fmt.Sprintf("无法读取输入文件 %s：%v", arg, err),
			),
			exitCode: exitError,
		}
	}
	if info.IsDir() {
		return nil, &cmdError{
			command: "import json",
			code:    "read_failed",
			message: o.local(
				fmt.Sprintf("Cannot read input file %s: path is a directory", arg),
				fmt.Sprintf("无法读取输入文件 %s：路径是目录", arg),
			),
			exitCode: exitError,
		}
	}
	raw, err := os.ReadFile(resolved)
	if err != nil {
		if errors.Is(err, fs.ErrPermission) {
			return nil, &cmdError{
				command: "import json",
				code:    "read_failed",
				message: o.local(
					fmt.Sprintf("Permission denied reading input file %s: %v", arg, err),
					fmt.Sprintf("读取输入文件 %s 权限不足：%v", arg, err),
				),
				exitCode: exitError,
			}
		}
		return nil, &cmdError{
			command: "import json",
			code:    "read_failed",
			message: o.local(
				fmt.Sprintf("Cannot read input file %s: %v", arg, err),
				fmt.Sprintf("无法读取输入文件 %s：%v", arg, err),
			),
			exitCode: exitError,
		}
	}
	return raw, nil
}

func formatImportPlanWarnings(o options, plan *hosts.ImportPlan, home string) []WarningItem {
	if plan == nil || len(plan.Warnings) == 0 {
		return nil
	}
	items := make([]WarningItem, 0, len(plan.Warnings))
	for _, w := range plan.Warnings {
		switch w.Code {
		case "password_not_imported":
			items = append(items, WarningItem{
				Code: w.Code,
				Message: fmt.Sprintf(
					o.local(
						"Password for host %s was not imported; configure it on this machine if needed",
						"主机 %s 的密码未导入，如需使用请在本机重新设置密码",
					),
					w.Alias,
				),
			})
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
		}
	}
	return items
}

func formatImportTextSummary(o options, plan *hosts.ImportPlan, changed bool) string {
	added := len(plan.Added)
	overwritten := len(plan.Overwritten)
	skipped := len(plan.Skipped)

	if added == 0 && overwritten == 0 && skipped == 0 {
		return o.local("No hosts to import (no change)", "没有待导入的主机（无更改）")
	}

	var parts []string
	if o.chinese() {
		if added > 0 {
			parts = append(parts, fmt.Sprintf("已新增 %d 台主机", added))
		}
		if overwritten > 0 {
			parts = append(parts, fmt.Sprintf("已覆盖 %d 台主机", overwritten))
		}
		if skipped > 0 {
			parts = append(parts, fmt.Sprintf("已跳过 %d 台（%s）", skipped, strings.Join(plan.Skipped, "、")))
		}
		msg := strings.Join(parts, "，")
		if !changed && added == 0 && overwritten == 0 {
			msg += "（无更改）"
		}
		return msg
	}

	pluralHost := func(n int) string {
		if n == 1 {
			return "1 host"
		}
		return fmt.Sprintf("%d hosts", n)
	}
	if added > 0 {
		parts = append(parts, "Added "+pluralHost(added))
	}
	if overwritten > 0 {
		verb := "overwritten"
		if len(parts) == 0 {
			verb = "Overwritten"
		}
		parts = append(parts, verb+" "+pluralHost(overwritten))
	}
	if skipped > 0 {
		verb := "skipped"
		if len(parts) == 0 {
			verb = "Skipped"
		}
		parts = append(parts, fmt.Sprintf("%s %d (%s)", verb, skipped, strings.Join(plan.Skipped, ", ")))
	}
	msg := strings.Join(parts, ", ")
	if !changed && added == 0 && overwritten == 0 {
		msg += " (no change)"
	}
	return msg
}

func mapImportError(o options, err error) error {
	if ce, ok := mapVerifyError(o, "import json", err); ok {
		return ce
	}
	var he *hosts.Error
	if !errors.As(err, &he) {
		return &cmdError{
			command:  "import json",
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
	case he.Code == "invalid_value" && he.Detail == "--file":
		msg = o.local(
			"Invalid value for --file: path must not be empty",
			"--file 的值无效：路径不能为空",
		)
	case he.Code == "invalid_value":
		msg = strings.TrimSpace(o.local("Invalid import JSON:", "导入 JSON 无效：") + " " + he.Detail)
	default:
		base := hostMessages[he.Code]
		msg = strings.TrimSpace(o.local(base.en, base.zh) + " " + he.Detail)
	}

	return &cmdError{
		command:  "import json",
		code:     he.Code,
		message:  msg,
		exitCode: exitCode,
	}
}
