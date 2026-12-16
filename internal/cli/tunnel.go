package cli

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/bestony/sshc/internal/connect"
	"github.com/bestony/sshc/internal/hosts"
	"github.com/bestony/sshc/internal/schema"
	"github.com/spf13/cobra"
)

func tunnelCommand(o *options, in io.Reader, stdout, stderr io.Writer, validate func(*cobra.Command) error, lookPath func(string) (string, error)) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "tunnel ALIAS NAME [-- SSH_ARGS...]",
		Short: "Manage or start named SSH port forwarding presets",
		Long: "Start a saved port forwarding preset in the foreground using system ssh -N -L|-R|-D <spec> <alias> (Ctrl-C to stop; exit code is passed through verbatim from ssh). " +
			"Presets are stored in the host's # sshc: metadata line (e.g. tunnel.db=L:5432:localhost:5432) without modifying Host directives, so plain ssh logins are unaffected. " +
			"Pass extra ssh options after -- (for example -- -o ExitOnForwardFailure=yes). Rejects --json when starting a tunnel.",
		Example: "sshc tunnel add prod-db db -L 5432:localhost:5432\n" +
			"sshc tunnel prod-db db\n" +
			"sshc tunnel prod-db db -- -v -o ExitOnForwardFailure=yes\n" +
			"sshc tunnel ls\n" +
			"sshc tunnel rm prod-db db",
		Annotations: map[string]string{
			"zh": "管理或前台启动命名 SSH 端口转发预设",
			"long_zh": "按已保存的端口转发预设在前台运行系统 ssh -N -L|-R|-D <规格> <别名>（按 Ctrl-C 结束；退出码与 connect 一样原样透传 ssh）。" +
				"预设保存在目标主机的 # sshc: 元数据行（如 tunnel.db=L:5432:localhost:5432），不修改 Host 块指令，不影响普通 ssh 登录。" +
				"可在 -- 后透传额外 ssh 参数（如 -- -o ExitOnForwardFailure=yes）。启动隧道模式不支持 --json。",
		},
		Args: cobra.ArbitraryArgs,
	}

	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		if err := validate(cmd); err != nil {
			return err
		}
		if o.jsonMode() {
			return &cmdError{
				command: "tunnel",
				code:    "invalid_usage",
				message: o.local(
					"sshc tunnel does not support JSON output",
					"sshc tunnel 启动模式不支持 JSON 输出",
				),
				exitCode: exitInvalidUsage,
			}
		}
		dash := cmd.ArgsLenAtDash()
		n := len(args)
		var tail []string
		if dash >= 0 {
			n = dash
			tail = args[dash:]
		}
		if n != 2 {
			return &cmdError{
				command:  "tunnel",
				code:     "invalid_usage",
				message:  fmt.Sprintf("%s: sshc tunnel ALIAS NAME [-- SSH_ARGS...]", o.local("Usage", "用法")),
				exitCode: exitInvalidUsage,
			}
		}

		alias, name := args[0], args[1]
		hooks := []connect.Hook{connect.ConfigEnvHook(o.config)}
		launch, _, _, err := connect.PrepareTunnelWithOptions(alias, name, o.config, tail, connectLoadOptions(o), hooks...)
		if err != nil {
			return err
		}
		launch = launch.WithSSH(o.settings.SSHSpec(), lookPath, o.userHomeDir)
		child, err := launch.Command()
		if err != nil {
			return err
		}
		stdinStream := in
		if stdinStream == nil {
			stdinStream = os.Stdin
		}
		child.Stdin = stdinStream
		child.Stdout = stdout
		child.Stderr = stderr
		status, err := connect.Run(child)
		if err != nil {
			return err
		}
		if status != 0 {
			return sshExit(status)
		}
		return nil
	}

	cmd.AddCommand(
		tunnelAddCommand(o, stdout, validate),
		tunnelListCommand(o, stdout, validate),
		tunnelRemoveCommand(o, stdout, validate),
	)
	return cmd
}

func tunnelAddCommand(o *options, w io.Writer, validate func(*cobra.Command) error) *cobra.Command {
	var localSpecs, remoteSpecs, dynamicSpecs []string
	var force, dryRun, split, allAliases, noVerify bool

	cmd := &cobra.Command{
		Use:     "add ALIAS NAME",
		Short:   "Add or overwrite a port forwarding preset on a host",
		Example: "sshc tunnel add prod-db db -L 5432:localhost:5432\nsshc tunnel add web-1 preview -R 8080:localhost:3000\nsshc tunnel add bastion socks -D 1080",
		Annotations: map[string]string{
			"zh": "为主机添加或覆盖端口转发预设",
		},
		Args: cobra.ArbitraryArgs,
	}

	flags := cmd.Flags()
	flags.StringArrayVarP(&localSpecs, "local", "L", nil, "Local port forward ([bind_address:]port:host:hostport)")
	flags.StringArrayVarP(&remoteSpecs, "remote", "R", nil, "Remote port forward ([bind_address:]port:host:hostport)")
	flags.StringArrayVarP(&dynamicSpecs, "dynamic", "D", nil, "Dynamic SOCKS forward ([bind_address:]port)")
	flags.BoolVar(&force, "force", false, "Overwrite an existing tunnel preset with the same name")
	flags.BoolVar(&dryRun, "dry-run", false, "Preview without writing")
	flags.BoolVar(&split, "split", false, "Edit just this alias")
	flags.BoolVar(&allAliases, "all-aliases", false, "Edit the entire shared block")
	flags.BoolVar(&noVerify, "no-verify", false, noVerifyFlagUsage)

	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		if err := validate(cmd); err != nil {
			return err
		}
		if o.config != "" {
			return &cmdError{
				command: "tunnel add",
				code:    "invalid_usage",
				message: o.local(
					"Custom SSH configuration is supported only for read-only commands and connections",
					"自定义 SSH 配置仅适用于只读命令和连接",
				),
				exitCode: exitInvalidUsage,
			}
		}
		if len(args) != 2 {
			return &cmdError{
				command:  "tunnel add",
				code:     "invalid_usage",
				message:  fmt.Sprintf("%s: sshc tunnel add ALIAS NAME -L|-R|-D SPEC", o.local("Usage", "用法")),
				exitCode: exitInvalidUsage,
			}
		}
		if split && allAliases {
			return &cmdError{
				command: "tunnel add",
				code:    "invalid_usage",
				message: o.local(
					"--split and --all-aliases cannot be used together",
					"--split 和 --all-aliases 不能同时使用",
				),
				exitCode: exitInvalidUsage,
			}
		}

		totalSpecs := len(localSpecs) + len(remoteSpecs) + len(dynamicSpecs)
		if totalSpecs == 0 {
			return &cmdError{
				command: "tunnel add",
				code:    "invalid_usage",
				message: o.local(
					"Specify one forwarding option: -L, -R, or -D",
					"请指定一个转发选项：-L、-R 或 -D",
				),
				exitCode: exitInvalidUsage,
			}
		}
		if totalSpecs > 1 {
			return &cmdError{
				command: "tunnel add",
				code:    "invalid_usage",
				message: o.local(
					"-L, -R, and -D are mutually exclusive and may be specified only once",
					"-L、-R 和 -D 互斥且只能指定一次",
				),
				exitCode: exitInvalidUsage,
			}
		}

		var typ hosts.TunnelType
		var rawSpec string
		switch {
		case len(localSpecs) == 1:
			typ, rawSpec = hosts.TunnelLocal, localSpecs[0]
		case len(remoteSpecs) == 1:
			typ, rawSpec = hosts.TunnelRemote, remoteSpecs[0]
		default:
			typ, rawSpec = hosts.TunnelDynamic, dynamicSpecs[0]
		}

		alias, name := args[0], args[1]
		if err := hosts.ValidateAlias(alias); err != nil {
			return mapTunnelHostError("tunnel add", o, err)
		}
		if err := hosts.ValidateTunnelName(name); err != nil {
			return mapTunnelHostError("tunnel add", o, err)
		}
		if _, err := hosts.ParseTunnelSpec(typ, rawSpec); err != nil {
			return mapTunnelHostError("tunnel add", o, err)
		}

		cat, err := loadCatalogForEnvelopeCommand(o, "tunnel add")
		if err != nil {
			return err
		}

		res, err := cat.PlanTunnel(hosts.TunnelRequest{
			Command:    "tunnel-add",
			Alias:      alias,
			Name:       name,
			Type:       typ,
			Spec:       rawSpec,
			Force:      force,
			Split:      split,
			AllAliases: allAliases,
		})
		if err != nil {
			return mapTunnelHostError("tunnel add", o, err)
		}

		if err := res.Plan.Capture(); err != nil {
			return mapTunnelCommitError("tunnel add", o, err)
		}

		warnings := formatMetaWarningItems(*o, cat.Warnings)
		if dryRun {
			diff := res.Plan.Diff()
			if o.jsonMode() {
				return writeEnvelopeOK(w, o, "tunnel add", schema.TunnelAddData{
					Alias:       res.Plan.Alias,
					Name:        res.Tunnel.Name,
					Type:        res.Tunnel.Type,
					Spec:        res.Tunnel.Spec,
					File:        res.Plan.File,
					Overwritten: res.Overwritten,
					Changed:     false,
					DryRun:      true,
					Backup:      nil,
					Diff:        &diff,
				}, warnings)
			}
			emitTextWarnings(cmd.ErrOrStderr(), o, warnings)
			writeColoredDiff(w, o, diff)
			_, err := fmt.Fprintln(w, o.local("Dry run, nothing written", "预览完成，未写入文件"))
			return err
		}

		res.Plan.Verify = o.buildVerifyOptions(noVerify)
		backup, err := res.Plan.Commit()
		if err != nil {
			return mapTunnelCommitError("tunnel add", o, err)
		}
		warnings = append(warnings, formatVerifyWarnings(*o, res.Plan.VerifyWarnings)...)
		changed := backup != ""
		var backupPtr *string
		if backup != "" {
			b := backup
			backupPtr = &b
		}
		overwritten := res.Overwritten && changed

		if o.jsonMode() {
			return writeEnvelopeOK(w, o, "tunnel add", schema.TunnelAddData{
				Alias:       res.Plan.Alias,
				Name:        res.Tunnel.Name,
				Type:        res.Tunnel.Type,
				Spec:        res.Tunnel.Spec,
				File:        res.Plan.File,
				Overwritten: overwritten,
				Changed:     changed,
				DryRun:      false,
				Backup:      backupPtr,
			}, warnings)
		}

		emitTextWarnings(cmd.ErrOrStderr(), o, warnings)
		var msg string
		file := prettyPathWithHome(res.Plan.File, o.homeDir())
		switch {
		case !changed:
			msg = o.local("No change", "无更改")
		case overwritten:
			msg = o.local(
				fmt.Sprintf("Updated tunnel %s (-%s %s) on %s in %s", res.Tunnel.Name, res.Tunnel.Type, res.Tunnel.Spec, res.Plan.Alias, file),
				fmt.Sprintf("已更新 %s 的隧道预设 %s（-%s %s，文件 %s）", res.Plan.Alias, res.Tunnel.Name, res.Tunnel.Type, res.Tunnel.Spec, file),
			)
		default:
			msg = o.local(
				fmt.Sprintf("Added tunnel %s (-%s %s) to %s in %s", res.Tunnel.Name, res.Tunnel.Type, res.Tunnel.Spec, res.Plan.Alias, file),
				fmt.Sprintf("已为 %s 添加隧道预设 %s（-%s %s，文件 %s）", res.Plan.Alias, res.Tunnel.Name, res.Tunnel.Type, res.Tunnel.Spec, file),
			)
		}
		if o.outTheme != nil && changed {
			msg = o.outTheme.SuccessText(msg)
		}
		_, err = fmt.Fprintln(w, msg)
		return err
	}

	return cmd
}

func tunnelListCommand(o *options, w io.Writer, validate func(*cobra.Command) error) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "ls [ALIAS]",
		Short:   "List configured port forwarding presets",
		Example: "sshc tunnel ls\nsshc tunnel ls prod-db\nsshc tunnel ls --json",
		Annotations: map[string]string{
			"zh": "列出已配置的端口转发预设",
		},
		Args: cobra.ArbitraryArgs,
	}

	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		if err := validate(cmd); err != nil {
			return err
		}
		if len(args) > 1 {
			return &cmdError{
				command:  "tunnel ls",
				code:     "invalid_usage",
				message:  fmt.Sprintf("%s: sshc tunnel ls [ALIAS]", o.local("Usage", "用法")),
				exitCode: exitInvalidUsage,
			}
		}
		if len(args) == 1 && (args[0] == "" || strings.HasPrefix(args[0], "-")) {
			return &cmdError{
				command:  "tunnel ls",
				code:     "invalid_usage",
				message:  fmt.Sprintf("%s %q", o.local("Invalid host alias", "无效的主机别名"), args[0]),
				exitCode: exitInvalidUsage,
			}
		}

		cat, err := loadCatalogForEnvelopeCommand(o, "tunnel ls")
		if err != nil {
			return err
		}
		missingDefault := isDefaultConfigMissing(o, cat.Tree)

		if len(args) == 1 {
			alias := args[0]
			entries, err := cat.HostTunnels(alias)
			if err != nil {
				var he *hosts.Error
				if errors.As(err, &he) && he.Code == "host_not_found" && missingDefault {
					detail := o.local(
						fmt.Sprintf("%s (%s)", alias, configMissingMessage(*o)),
						fmt.Sprintf("%s（%s）", alias, configMissingMessage(*o)),
					)
					return mapTunnelHostError("tunnel ls", o, &hosts.Error{Code: "host_not_found", Detail: detail})
				}
				return mapTunnelHostError("tunnel ls", o, err)
			}
			warnings := formatMetaWarningItems(*o, cat.Warnings)
			if o.jsonMode() {
				return writeEnvelopeOK(w, o, "tunnel ls", schema.TunnelListData{
					Alias:   &alias,
					Tunnels: schema.NonNilSlice(entries),
				}, warnings)
			}
			emitMetaWarnings(cmd.ErrOrStderr(), o, cat.Warnings)
			if len(entries) == 0 {
				_, err = fmt.Fprintln(w, o.local(
					fmt.Sprintf("No tunnel presets for %s", alias),
					fmt.Sprintf("主机 %s 暂无端口转发预设", alias),
				))
				return err
			}
			return renderTunnelTable(w, o, entries)
		}

		entries := cat.Tunnels()
		warnings := collectCatalogWarnings(o, cat, missingDefault)
		if o.jsonMode() {
			return writeEnvelopeOK(w, o, "tunnel ls", schema.TunnelListData{
				Alias:   nil,
				Tunnels: schema.NonNilSlice(entries),
			}, warnings)
		}
		emitMetaWarnings(cmd.ErrOrStderr(), o, cat.Warnings)
		if missingDefault {
			_, err = fmt.Fprintln(w, configMissingMessage(*o))
			return err
		}
		if len(entries) == 0 {
			_, err = fmt.Fprintln(w, o.local("No tunnel presets configured", "暂无端口转发预设"))
			return err
		}
		return renderTunnelTable(w, o, entries)
	}

	return cmd
}

func renderTunnelTable(w io.Writer, o *options, entries []hosts.TunnelEntry) error {
	table := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(table, o.local("ALIAS\tNAME\tTYPE\tSPEC\tFILE", "别名\t名称\t类型\t转发规则\t文件"))
	home := o.homeDir()
	for _, e := range entries {
		aliasText := e.Alias
		fileText := prettyPathWithHome(e.File, home)
		if o.outTheme != nil {
			aliasText = o.outTheme.Alias(aliasText)
			fileText = o.outTheme.SourceText(fileText)
		}
		fmt.Fprintf(table, "%s\t%s\t-%s\t%s\t%s\n", aliasText, e.Name, e.Type, e.Spec, fileText)
	}
	return table.Flush()
}

func tunnelRemoveCommand(o *options, w io.Writer, validate func(*cobra.Command) error) *cobra.Command {
	var dryRun, split, allAliases, noVerify bool

	cmd := &cobra.Command{
		Use:     "rm ALIAS NAME",
		Short:   "Remove a port forwarding preset from a host",
		Example: "sshc tunnel rm prod-db db\nsshc tunnel rm prod-db db --dry-run",
		Annotations: map[string]string{
			"zh": "移除主机的端口转发预设",
		},
		Args: cobra.ArbitraryArgs,
	}

	flags := cmd.Flags()
	flags.BoolVar(&dryRun, "dry-run", false, "Preview without writing")
	flags.BoolVar(&split, "split", false, "Edit just this alias")
	flags.BoolVar(&allAliases, "all-aliases", false, "Edit the entire shared block")
	flags.BoolVar(&noVerify, "no-verify", false, noVerifyFlagUsage)

	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		if err := validate(cmd); err != nil {
			return err
		}
		if o.config != "" {
			return &cmdError{
				command: "tunnel rm",
				code:    "invalid_usage",
				message: o.local(
					"Custom SSH configuration is supported only for read-only commands and connections",
					"自定义 SSH 配置仅适用于只读命令和连接",
				),
				exitCode: exitInvalidUsage,
			}
		}
		if len(args) != 2 {
			return &cmdError{
				command:  "tunnel rm",
				code:     "invalid_usage",
				message:  fmt.Sprintf("%s: sshc tunnel rm ALIAS NAME", o.local("Usage", "用法")),
				exitCode: exitInvalidUsage,
			}
		}
		if split && allAliases {
			return &cmdError{
				command: "tunnel rm",
				code:    "invalid_usage",
				message: o.local(
					"--split and --all-aliases cannot be used together",
					"--split 和 --all-aliases 不能同时使用",
				),
				exitCode: exitInvalidUsage,
			}
		}

		alias, name := args[0], args[1]
		if err := hosts.ValidateAlias(alias); err != nil {
			return mapTunnelHostError("tunnel rm", o, err)
		}
		if err := hosts.ValidateTunnelName(name); err != nil {
			return mapTunnelHostError("tunnel rm", o, err)
		}

		cat, err := loadCatalogForEnvelopeCommand(o, "tunnel rm")
		if err != nil {
			return err
		}

		res, err := cat.PlanTunnel(hosts.TunnelRequest{
			Command:    "tunnel-rm",
			Alias:      alias,
			Name:       name,
			Split:      split,
			AllAliases: allAliases,
		})
		if err != nil {
			return mapTunnelHostError("tunnel rm", o, err)
		}

		if err := res.Plan.Capture(); err != nil {
			return mapTunnelCommitError("tunnel rm", o, err)
		}

		warnings := formatMetaWarningItems(*o, cat.Warnings)
		if dryRun {
			diff := res.Plan.Diff()
			if o.jsonMode() {
				return writeEnvelopeOK(w, o, "tunnel rm", schema.TunnelRemoveData{
					Alias:   res.Plan.Alias,
					Name:    name,
					File:    res.Plan.File,
					Changed: false,
					DryRun:  true,
					Backup:  nil,
					Diff:    &diff,
				}, warnings)
			}
			emitTextWarnings(cmd.ErrOrStderr(), o, warnings)
			writeColoredDiff(w, o, diff)
			_, err := fmt.Fprintln(w, o.local("Dry run, nothing written", "预览完成，未写入文件"))
			return err
		}

		res.Plan.Verify = o.buildVerifyOptions(noVerify)
		backup, err := res.Plan.Commit()
		if err != nil {
			return mapTunnelCommitError("tunnel rm", o, err)
		}
		warnings = append(warnings, formatVerifyWarnings(*o, res.Plan.VerifyWarnings)...)
		changed := backup != ""
		var backupPtr *string
		if backup != "" {
			b := backup
			backupPtr = &b
		}

		if o.jsonMode() {
			return writeEnvelopeOK(w, o, "tunnel rm", schema.TunnelRemoveData{
				Alias:   res.Plan.Alias,
				Name:    name,
				File:    res.Plan.File,
				Changed: changed,
				DryRun:  false,
				Backup:  backupPtr,
			}, warnings)
		}

		emitTextWarnings(cmd.ErrOrStderr(), o, warnings)
		file := prettyPathWithHome(res.Plan.File, o.homeDir())
		msg := o.local(
			fmt.Sprintf("Removed tunnel %s from %s in %s", name, res.Plan.Alias, file),
			fmt.Sprintf("已从 %s 移除隧道预设 %s（文件 %s）", res.Plan.Alias, name, file),
		)
		if o.outTheme != nil {
			msg = o.outTheme.SuccessText(msg)
		}
		_, err = fmt.Fprintln(w, msg)
		return err
	}

	return cmd
}

func mapTunnelHostError(command string, o *options, err error) error {
	var he *hosts.Error
	if !errors.As(err, &he) {
		return err
	}
	switch he.Code {
	case "tunnel_exists":
		return &cmdError{
			command: command,
			code:    "tunnel_exists",
			message: o.local(
				fmt.Sprintf("Tunnel preset %s already exists (use --force to overwrite)", he.Detail),
				fmt.Sprintf("端口转发预设 %s 已存在（如需覆盖请加 --force）", he.Detail),
			),
			exitCode: exitError,
		}
	case "tunnel_not_found":
		return &cmdError{
			command: command,
			code:    "tunnel_not_found",
			message: o.local(
				fmt.Sprintf("Tunnel preset %s not found", he.Detail),
				fmt.Sprintf("找不到端口转发预设 %s", he.Detail),
			),
			exitCode: exitError,
		}
	case "host_not_found":
		return &cmdError{
			command:  command,
			code:     "host_not_found",
			message:  strings.TrimSpace(o.local("Host not found", "找不到主机") + " " + he.Detail),
			exitCode: exitError,
		}
	case "ambiguous_host":
		return &cmdError{
			command:  command,
			code:     "ambiguous_host",
			message:  strings.TrimSpace(o.local("Multiple definitions for host", "主机存在多处定义") + " " + he.Detail),
			exitCode: exitError,
		}
	case "multi_alias_block":
		return &cmdError{
			command: command,
			code:    "multi_alias_block",
			message: o.local(
				fmt.Sprintf("Shared Host block %s; pass --split or --all-aliases", he.Detail),
				fmt.Sprintf("多个别名共享主机块 %s；请指定 --split 或 --all-aliases", he.Detail),
			),
			exitCode: exitError,
		}
	case "invalid_meta":
		return &cmdError{
			command:  command,
			code:     "invalid_meta",
			message:  strings.TrimSpace(o.local("Invalid host metadata", "无效的主机元数据") + " " + he.Detail),
			exitCode: exitError,
		}
	case "invalid_value":
		return &cmdError{
			command:  command,
			code:     "invalid_value",
			message:  strings.TrimSpace(o.local("Invalid value", "值无效") + " " + he.Detail),
			exitCode: exitInvalidUsage,
		}
	case "invalid_usage":
		return &cmdError{
			command: command,
			code:    "invalid_usage",
			message: o.local(
				fmt.Sprintf("Invalid arguments: %s", he.Detail),
				fmt.Sprintf("参数无效：%s", he.Detail),
			),
			exitCode: exitInvalidUsage,
		}
	default:
		return &cmdError{
			command:  command,
			code:     "read_failed",
			message:  he.Error(),
			exitCode: exitError,
		}
	}
}

func mapTunnelCommitError(command string, o *options, err error) error {
	if mapped, ok := mapVerifyError(*o, command, err); ok {
		return mapped
	}
	var he *hosts.Error
	if errors.As(err, &he) {
		switch he.Code {
		case "concurrent_modification":
			return &cmdError{
				command: command,
				code:    "concurrent_modification",
				message: o.local(
					fmt.Sprintf("Configuration file changed before writing (%s)", he.Detail),
					fmt.Sprintf("写入前配置文件已被外部修改（%s）", he.Detail),
				),
				exitCode: exitError,
			}
		case "write_failed":
			return &cmdError{
				command: command,
				code:    "write_failed",
				message: o.local(
					fmt.Sprintf("Cannot save SSH configuration or backup: %s", he.Detail),
					fmt.Sprintf("无法保存 SSH 配置或备份：%s", he.Detail),
				),
				exitCode: exitError,
			}
		}
	}
	if errors.Is(err, fs.ErrPermission) {
		return &cmdError{
			command: command,
			code:    "write_failed",
			message: o.local(
				fmt.Sprintf("Permission denied writing SSH configuration: %v", err),
				fmt.Sprintf("写入 SSH 配置权限不足：%v", err),
			),
			exitCode: exitError,
		}
	}
	return &cmdError{
		command: command,
		code:    "write_failed",
		message: o.local(
			fmt.Sprintf("Cannot save SSH configuration or backup: %v", err),
			fmt.Sprintf("无法保存 SSH 配置或备份：%v", err),
		),
		exitCode: exitError,
	}
}
