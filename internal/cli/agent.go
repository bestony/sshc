package cli

import (
	"fmt"
	"io"
	"strings"

	"github.com/bestony/sshc/internal/schema"
	"github.com/bestony/sshc/internal/sshagent"
	"github.com/spf13/cobra"
)

func agentCommand(
	o *options,
	stdout io.Writer,
	validate func(*cobra.Command) error,
	userHomeDir func() (string, error),
	baseOpts sshagent.ListOptions,
) *cobra.Command {
	root := &cobra.Command{
		Use:         "agent",
		Short:       "Inspect SSH agents and configure IdentityAgent",
		Annotations: map[string]string{"zh": "检测 SSH Agent 并配置 IdentityAgent"},
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) > 0 {
				return &cmdError{
					command:  "agent",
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

	buildListOpts := func() sshagent.ListOptions {
		opts := baseOpts
		if opts.Getenv == nil {
			opts.Getenv = o.getenv
		}
		if opts.UserHomeDir == nil {
			opts.UserHomeDir = userHomeDir
		}
		return opts
	}

	// agent ls
	lsCmd := &cobra.Command{
		Use:         "ls",
		Short:       "List available SSH agents and key counts",
		Annotations: map[string]string{"zh": "列出可用的 SSH Agent 状态与密钥数"},
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := validate(cmd); err != nil {
				return err
			}
			if len(args) != 0 {
				return &cmdError{
					command:  "agent ls",
					code:     "invalid_usage",
					message:  fmt.Sprintf("%s: sshc agent ls", o.local("Usage", "用法")),
					exitCode: exitInvalidUsage,
				}
			}
			res, err := sshagent.List(buildListOpts())
			if err != nil {
				return err
			}
			warnings := formatAgentWarnings(o, res.Warnings)
			if o.jsonMode() {
				out := *res
				out.Agents = schema.NonNilSlice(out.Agents)
				return writeEnvelopeOK(stdout, o, "agent ls", out, warnings)
			}
			emitTextWarnings(cmd.ErrOrStderr(), o, warnings)
			return renderAgentListText(stdout, o, res)
		},
	}

	// agent use system|1password (--host <alias> | --global) [--dry-run] [--split] [--all-aliases] [--no-verify]
	var useHost string
	var useGlobal, useDry, useSplit, useAllAliases, useNoVerify bool
	useCmd := &cobra.Command{
		Use:         "use AGENT",
		Short:       "Configure IdentityAgent for a host or Host *",
		Annotations: map[string]string{"zh": "为主机或 Host * 配置 IdentityAgent"},
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := validate(cmd); err != nil {
				return err
			}
			if o.config != "" {
				return &cmdError{
					command:  "agent use",
					code:     "invalid_usage",
					message:  o.local("Custom SSH configuration is supported only for read-only commands and connections", "自定义 SSH 配置仅适用于只读命令和连接"),
					exitCode: exitInvalidUsage,
				}
			}
			if len(args) != 1 {
				return &cmdError{
					command:  "agent use",
					code:     "invalid_usage",
					message:  fmt.Sprintf("%s: sshc agent use system|1password (--host ALIAS | --global) [--dry-run]", o.local("Usage", "用法")),
					exitCode: exitInvalidUsage,
				}
			}

			tree, _, err := loadConfigTreeForCommand(o, "agent use", userHomeDir, nil)
			if err != nil {
				return err
			}

			res, err := sshagent.Use(tree, sshagent.UseRequest{
				Agent:       args[0],
				Host:        useHost,
				Global:      useGlobal,
				DryRun:      useDry,
				Split:       useSplit,
				AllAliases:  useAllAliases,
				Verify:      o.buildVerifyOptions(useNoVerify),
				BackupKeep:  o.settings.Backup,
				ListOptions: buildListOpts(),
			})
			if err != nil {
				return err
			}

			warnings := append(formatAgentWarnings(o, res.Warnings), formatVerifyWarnings(*o, res.VerifyWarnings)...)
			if o.jsonMode() {
				return writeEnvelopeOK(stdout, o, "agent use", *res, warnings)
			}

			emitTextWarnings(cmd.ErrOrStderr(), o, warnings)
			if res.DryRun {
				if res.Diff != "" {
					emitUnifiedDiff(stdout, o, res.Diff)
				}
				_, err = fmt.Fprintln(stdout, o.local("Dry run, nothing written", "预览完成，未写入文件"))
				return err
			}
			if !res.Changed {
				_, err = fmt.Fprintln(stdout, o.local("No change", "无更改"))
				return err
			}

			var msg string
			if res.Scope == "global" {
				msg = o.local(
					fmt.Sprintf("Set IdentityAgent in Host * (%s:%d)", prettyPath(res.File), res.Line),
					fmt.Sprintf("已在 Host *（%s:%d）设置 IdentityAgent", prettyPath(res.File), res.Line),
				)
			} else {
				agentLabel := o.local("the system agent", "系统 agent")
				if res.Agent == sshagent.Agent1Password {
					agentLabel = o.local("the 1Password agent", "1Password agent")
				}
				msg = o.local(
					fmt.Sprintf("Set IdentityAgent for %s to %s", *res.Alias, agentLabel),
					fmt.Sprintf("已为主机 %s 设置 IdentityAgent 为 %s", *res.Alias, agentLabel),
				)
			}
			if o.outTheme != nil {
				msg = o.outTheme.SuccessText(msg)
			}
			_, err = fmt.Fprintln(stdout, msg)
			return err
		},
	}
	useCmd.Flags().StringVar(&useHost, "host", "", "Target host alias")
	useCmd.Flags().BoolVar(&useGlobal, "global", false, "Configure global Host * block in ~/.ssh/config")
	useCmd.Flags().BoolVar(&useDry, "dry-run", false, "Preview without writing")
	useCmd.Flags().BoolVar(&useSplit, "split", false, "Edit just this alias from a shared block")
	useCmd.Flags().BoolVar(&useAllAliases, "all-aliases", false, "Edit the entire shared block")
	useCmd.Flags().BoolVar(&useNoVerify, "no-verify", false, noVerifyFlagUsage)

	root.AddCommand(lsCmd, useCmd)
	return root
}

func renderAgentListText(w io.Writer, o *options, res *sshagent.ListResult) error {
	agentHead := o.local("AGENT", "代理")
	pathHead := o.local("PATH", "路径")
	statusHead := o.local("STATUS", "状态")

	agentW := displayWidth(agentHead)
	pathW := displayWidth(pathHead)

	type row struct {
		name, path, status, rawStatus string
	}
	rows := make([]row, len(res.Agents))
	for i, a := range res.Agents {
		p := a.DisplayPath
		if p == "" {
			if a.Path != nil {
				p = prettyPath(*a.Path)
			} else {
				p = "-"
			}
		}
		st := formatAgentStatus(o, a)
		rows[i] = row{name: a.Name, path: p, status: st, rawStatus: a.Status}
		agentW = max(agentW, displayWidth(a.Name))
		pathW = max(pathW, displayWidth(p))
	}

	pad := func(s string, width int) string {
		gap := max(width-displayWidth(s), 0)
		return s + strings.Repeat(" ", gap)
	}

	fmt.Fprintf(w, "%s  %s  %s\n", pad(agentHead, agentW), pad(pathHead, pathW), statusHead)
	for _, r := range rows {
		stText := r.status
		if o.outTheme != nil && o.outTheme.Enabled() {
			switch r.rawStatus {
			case sshagent.StatusRunning:
				stText = o.outTheme.Render(o.outTheme.Success, stText)
			case sshagent.StatusPermissionDenied:
				stText = o.outTheme.Render(o.outTheme.Error, stText)
			default:
				stText = o.outTheme.Render(o.outTheme.Warning, stText)
			}
		}
		fmt.Fprintf(w, "%s  %s  %s\n", pad(r.name, agentW), pad(r.path, pathW), stText)
	}
	return nil
}

func formatAgentStatus(o *options, a sshagent.AgentInfo) string {
	switch a.Status {
	case sshagent.StatusRunning:
		n := 0
		if a.Keys != nil {
			n = *a.Keys
		}
		unit := "keys"
		if n == 1 {
			unit = "key"
		}
		return o.local(
			fmt.Sprintf("running, %d %s", n, unit),
			fmt.Sprintf("运行中，%d 把密钥", n),
		)
	case sshagent.StatusNotRunning:
		return o.local("not running", "未运行")
	case sshagent.StatusPermissionDenied:
		return o.local("permission denied", "权限不足")
	default:
		if a.Path == nil {
			return o.local("not configured", "未配置")
		}
		return o.local("unavailable", "不可用")
	}
}

func formatAgentWarnings(o *options, warnings []sshagent.Warning) []WarningItem {
	out := make([]WarningItem, 0, len(warnings))
	for _, w := range warnings {
		var msg string
		switch w.Code {
		case "windows_shared_pipe":
			msg = o.local(
				fmt.Sprintf("Windows built-in ssh-agent service and 1Password share %s; only one can run at a time", w.Detail),
				fmt.Sprintf("Windows 内置 ssh-agent 服务与 1Password 共用命名管道 %s，同一时间只能运行其一", w.Detail),
			)
		case "windows_1password_shared_pipe":
			msg = o.local(
				fmt.Sprintf("On Windows, 1Password uses %s; ensure the built-in Windows 'OpenSSH Authentication Agent' (ssh-agent) service is stopped/disabled", w.Detail),
				fmt.Sprintf("在 Windows 上，1Password 使用命名管道 %s；请确认已停止并禁用系统内置的 OpenSSH Authentication Agent（ssh-agent）服务", w.Detail),
			)
		case "agent_not_running":
			msg = o.local(
				fmt.Sprintf("Selected agent %q does not appear to be running right now; configuration was still prepared", w.Detail),
				fmt.Sprintf("所选 agent %q 当前未在运行；仍将继续配置 IdentityAgent", w.Detail),
			)
		case "multiple_global_host_blocks":
			msg = o.local(
				fmt.Sprintf("Multiple Host * blocks found in %s; updating the first matching block", prettyPath(w.Detail)),
				fmt.Sprintf("%s 中存在多个 Host * 块；将更新首个生效块", prettyPath(w.Detail)),
			)
		default:
			msg = fmt.Sprintf("%s [%s]", w.Detail, w.Code)
		}
		code := w.Code
		if code == "" {
			code = "warning"
		}
		out = append(out, WarningItem{Code: code, Message: msg})
	}
	return out
}

func mapAgentError(o options, command string, err *sshagent.Error) *cmdError {
	if command == "" {
		command = "agent"
	}
	switch err.Code {
	case "invalid_usage":
		return &cmdError{command: command, code: "invalid_usage", message: strings.TrimSpace(o.local("Invalid arguments:", "参数无效：") + " " + err.Detail), exitCode: exitInvalidUsage}
	case "host_not_found":
		return &cmdError{command: command, code: "host_not_found", message: strings.TrimSpace(o.local("Host not found", "找不到主机") + " " + err.Detail), exitCode: exitError}
	case "invalid_value":
		return &cmdError{
			command: command,
			code:    "invalid_value",
			message: o.local(
				fmt.Sprintf("Unsupported agent %q: expected system or 1password", err.Detail),
				fmt.Sprintf("不支持的 agent %q：仅支持 system 或 1password", err.Detail),
			),
			exitCode: exitInvalidUsage,
		}
	case "ambiguous_host":
		return &cmdError{command: command, code: "ambiguous_host", message: strings.TrimSpace(o.local("Multiple definitions for host", "主机存在多处定义") + " " + err.Detail), exitCode: exitError}
	case "multi_alias_block":
		return &cmdError{command: command, code: "multi_alias_block", message: strings.TrimSpace(o.local("Shared Host block (use --split or --all-aliases)", "多个别名共享主机块（请使用 --split 或 --all-aliases）") + " " + err.Detail), exitCode: exitError}
	case "concurrent_modification":
		return &cmdError{command: command, code: "concurrent_modification", message: strings.TrimSpace(o.local("Configuration changed concurrently", "配置文件在读取后已被外部修改") + " " + prettyPath(err.Detail)), exitCode: exitError}
	case "read_failed":
		if isPermissionErr(err, err.Detail) {
			return &cmdError{command: command, code: "read_failed", message: strings.TrimSpace(o.local("Permission denied reading configuration", "读取配置权限不足") + " " + prettyPath(err.Detail)), exitCode: exitError}
		}
		return &cmdError{command: command, code: "read_failed", message: strings.TrimSpace(o.local("Cannot read configuration", "无法读取配置") + " " + err.Detail), exitCode: exitError}
	case "write_failed":
		if isPermissionErr(err, err.Detail) {
			return &cmdError{command: command, code: "write_failed", message: strings.TrimSpace(o.local("Permission denied writing configuration", "写入配置权限不足") + " " + prettyPath(err.Detail)), exitCode: exitError}
		}
		return &cmdError{command: command, code: "write_failed", message: strings.TrimSpace(o.local("Cannot write configuration", "无法写入配置") + " " + err.Detail), exitCode: exitError}
	default:
		return &cmdError{command: command, code: "internal_error", message: err.Error(), exitCode: exitError}
	}
}
