package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/bestony/sshc/internal/deprecation"
	"github.com/bestony/sshc/internal/hosts"
	sc "github.com/bestony/sshc/internal/sshconfig"
	"github.com/bestony/sshc/internal/version"
	"github.com/spf13/cobra"
)

func includeCommand(
	o *options,
	stdout io.Writer,
	validate func(*cobra.Command) error,
	userHomeDir func() (string, error),
	extraLoadOpts []sc.LoadOption,
	beforeCommit func(),
) *cobra.Command {
	validateInclude := func(cmd *cobra.Command, label string) error {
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
		Use:         "include",
		Short:       "Manage SSH Include directives",
		Annotations: map[string]string{"zh": "管理 SSH Include 指令"},
		Args:        cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := validateInclude(cmd, "include"); err != nil {
				return err
			}
			if len(args) > 0 {
				return &cmdError{
					command:  "include",
					code:     "invalid_usage",
					message:  fmt.Sprintf("%s %q", o.local("Unknown subcommand", "未知子命令"), args[0]),
					exitCode: exitInvalidUsage,
				}
			}
			return o.help(cmd, stdout)
		},
	}

	var targetFile string
	var dryRun bool
	addCmd := &cobra.Command{
		Use:         "add PATH_OR_GLOB",
		Short:       "Add an Include directive to the top of SSH config",
		Annotations: map[string]string{"zh": "向 SSH 配置顶部添加 Include 指令"},
		Args:        cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := validateInclude(cmd, "include add"); err != nil {
				return err
			}
			if o.config != "" {
				return &cmdError{
					command: "include add",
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
					command:  "include add",
					code:     "invalid_usage",
					message:  fmt.Sprintf("%s: sshc include add PATH_OR_GLOB [--file FILE] [--dry-run]", o.local("Usage", "用法")),
					exitCode: exitInvalidUsage,
				}
			}
			if cmd.Flags().Changed("file") && strings.TrimSpace(targetFile) == "" {
				return &cmdError{
					command:  "include add",
					code:     "invalid_value",
					message:  o.local("--file requires a non-empty file path in the Include tree", "--file 需要位于当前 Include 树内的非空文件路径"),
					exitCode: exitInvalidUsage,
				}
			}

			home := ""
			var loadOpts []sc.LoadOption
			if userHomeDir != nil {
				h, err := userHomeDir()
				if err != nil {
					return &cmdError{
						command: "include add",
						code:    "read_failed",
						message: o.local(
							fmt.Sprintf("Cannot determine user home directory: %v", err),
							fmt.Sprintf("无法确定用户主目录：%v", err),
						),
						exitCode: exitError,
					}
				}
				home = h
				loadOpts = append(loadOpts, sc.WithHomeDir(h))
			} else if h, err := os.UserHomeDir(); err == nil {
				home = h
			}
			if o.goos != "" {
				loadOpts = append(loadOpts, sc.WithTargetOS(o.goos))
			}
			loadOpts = append(loadOpts, extraLoadOpts...)

			tree, err := sc.LoadDefault(loadOpts...)
			if err != nil {
				return mapIncludeLoadError(*o, tree, err)
			}

			req := hosts.IncludeAddRequest{
				Pattern:   args[0],
				File:      targetFile,
				HomeDir:   home,
				TargetOS:  o.goos,
				ExtraOpts: extraLoadOpts,
			}
			res, err := hosts.Index(tree).PlanIncludeAdd(req)
			if err != nil {
				return mapIncludeHostError(*o, err)
			}

			warnings := buildIncludeWarnings(*o, res.WarningCodes, res.Pattern)
			changes := res.Changes
			if changes == nil {
				changes = []hosts.IncludeChange{}
			}

			if dryRun {
				diff := res.Plan.Diff()
				if o.jsonMode() {
					return json.NewEncoder(stdout).Encode(structuredEnvelope{
						Schema:  version.SchemaVersion,
						Command: "include add",
						OK:      true,
						Data: map[string]any{
							"file":    res.File,
							"changed": false,
							"dry_run": true,
							"backup":  nil,
							"diff":    diff,
							"changes": changes,
						},
						Warnings: warnings,
					})
				}
				emitIncludeWarningsText(cmd.ErrOrStderr(), o, res.WarningCodes, res.Pattern)
				if diff != "" {
					emitUnifiedDiff(stdout, o, diff)
				} else if res.AlreadyIncluded {
					_, _ = fmt.Fprintf(stdout, "%s\n", formatIncludeAlreadyMessage(*o, res.File, home, res.Pattern))
				}
				_, err = fmt.Fprintln(stdout, o.local("Dry run, nothing written", "预览完成，未写入文件"))
				return err
			}

			changed := false
			var backupVal any
			if !res.AlreadyIncluded {
				if err := res.Plan.Capture(); err != nil {
					return mapIncludeHostError(*o, err)
				}
				if beforeCommit != nil {
					beforeCommit()
				}
				backup, err := res.Plan.Commit()
				if err != nil {
					return mapIncludeHostError(*o, err)
				}
				if backup != "" {
					changed = true
					backupVal = backup
				}
			}

			if o.jsonMode() {
				return json.NewEncoder(stdout).Encode(structuredEnvelope{
					Schema:  version.SchemaVersion,
					Command: "include add",
					OK:      true,
					Data: map[string]any{
						"file":    res.File,
						"changed": changed,
						"dry_run": false,
						"backup":  backupVal,
						"changes": changes,
					},
					Warnings: warnings,
				})
			}

			emitIncludeWarningsText(cmd.ErrOrStderr(), o, res.WarningCodes, res.Pattern)
			if !changed {
				_, err = fmt.Fprintln(stdout, formatIncludeAlreadyMessage(*o, res.File, home, res.Pattern))
				return err
			}
			msg := formatIncludeAddedMessage(*o, res.File, home, res.Pattern, res.Line)
			if o.outTheme != nil {
				msg = o.outTheme.SuccessText(msg)
			}
			_, err = fmt.Fprintln(stdout, msg)
			return err
		},
	}

	addCmd.Flags().StringVar(&targetFile, "file", "", "Target config file (must already be in the Include tree)")
	addCmd.Flags().BoolVar(&dryRun, "dry-run", false, "Preview without writing")

	root.AddCommand(addCmd)
	return root
}

func buildIncludeWarnings(o options, codes []string, pattern string) []WarningItem {
	out := o.structuredConfigWarnings()
	for _, code := range codes {
		if code == "include_no_match" {
			out = append(out, WarningItem{
				Code:    "include_no_match",
				Message: formatIncludeNoMatchMessage(o, pattern),
			})
		}
	}
	return out
}

func emitIncludeWarningsText(stderr io.Writer, o *options, codes []string, pattern string) {
	for _, code := range codes {
		if code == "include_no_match" {
			msg := formatIncludeNoMatchMessage(*o, pattern)
			if o.errTheme != nil {
				_, _ = fmt.Fprintln(stderr, o.errTheme.WarnText(msg))
			} else {
				_, _ = fmt.Fprintln(stderr, "! "+msg)
			}
		}
	}
}

func formatIncludeNoMatchMessage(o options, pattern string) string {
	return o.local(
		fmt.Sprintf("Include %q currently matches no files", pattern),
		fmt.Sprintf("Include %q 当前未匹配到任何文件", pattern),
	)
}

func formatIncludeAddedMessage(o options, file, home, pattern string, line int) string {
	display := prettyPathWithHome(file, home)
	if o.chinese() {
		return fmt.Sprintf("已将 \"Include %s\" 添加到 %s（第 %d 行）", pattern, display, line)
	}
	return fmt.Sprintf("Added \"Include %s\" to %s (line %d)", pattern, display, line)
}

func formatIncludeAlreadyMessage(o options, file, home, pattern string) string {
	display := prettyPathWithHome(file, home)
	if o.chinese() {
		return fmt.Sprintf("已在 %s 中包含等价的 Include：%s（无更改）", display, pattern)
	}
	return fmt.Sprintf("Already included in %s: %s (no change)", display, pattern)
}

func mapIncludeLoadError(o options, tree *sc.ConfigTree, err error) *cmdError {
	if isPermissionErr(err, err.Error()) || hasDiagnosticCode(tree, sc.ErrFilePermissionDenied) {
		return &cmdError{
			command: "include add",
			code:    "read_failed",
			message: o.local(
				fmt.Sprintf("Permission denied reading SSH configuration: %v", err),
				fmt.Sprintf("读取 SSH 配置权限不足：%v", err),
			),
			exitCode: exitError,
		}
	}
	return &cmdError{
		command: "include add",
		code:    "read_failed",
		message: o.local(
			fmt.Sprintf("Cannot read SSH configuration: %v", err),
			fmt.Sprintf("无法读取 SSH 配置：%v", err),
		),
		exitCode: exitError,
	}
}

func mapIncludeHostError(o options, err error) *cmdError {
	var he *hosts.Error
	if !errors.As(err, &he) {
		return &cmdError{
			command:  "include add",
			code:     "write_failed",
			message:  o.local(fmt.Sprintf("Cannot save configuration: %v", err), fmt.Sprintf("无法保存配置：%v", err)),
			exitCode: exitError,
		}
	}
	switch he.Code {
	case "invalid_usage":
		return &cmdError{
			command:  "include add",
			code:     "invalid_usage",
			message:  strings.TrimSpace(o.local("Invalid arguments", "参数无效") + " " + he.Detail),
			exitCode: exitInvalidUsage,
		}
	case "invalid_value":
		return &cmdError{
			command:  "include add",
			code:     "invalid_value",
			message:  strings.TrimSpace(o.local("Invalid value", "值无效") + ": " + he.Detail),
			exitCode: exitInvalidUsage,
		}
	case "concurrent_modification":
		return &cmdError{
			command:  "include add",
			code:     "concurrent_modification",
			message:  strings.TrimSpace(o.local("Configuration changed since inspection", "配置在读取后已更改") + " " + he.Detail),
			exitCode: exitError,
		}
	case "read_failed":
		if isPermissionErr(err, he.Detail) {
			return &cmdError{
				command:  "include add",
				code:     "read_failed",
				message:  strings.TrimSpace(o.local("Permission denied reading SSH configuration", "读取 SSH 配置权限不足") + ": " + he.Detail),
				exitCode: exitError,
			}
		}
		return &cmdError{
			command:  "include add",
			code:     "read_failed",
			message:  strings.TrimSpace(o.local("Cannot read SSH configuration", "无法读取 SSH 配置") + ": " + he.Detail),
			exitCode: exitError,
		}
	default:
		if isPermissionErr(err, he.Detail) {
			return &cmdError{
				command:  "include add",
				code:     "write_failed",
				message:  strings.TrimSpace(o.local("Permission denied saving configuration or backup", "保存配置或备份权限不足") + ": " + he.Detail),
				exitCode: exitError,
			}
		}
		return &cmdError{
			command:  "include add",
			code:     "write_failed",
			message:  strings.TrimSpace(o.local("Cannot save configuration or backup", "无法保存配置或备份") + ": " + he.Detail),
			exitCode: exitError,
		}
	}
}
