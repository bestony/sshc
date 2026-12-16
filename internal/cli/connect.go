package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/bestony/sshc/internal/connect"
	"github.com/bestony/sshc/internal/hosts"
	"github.com/bestony/sshc/internal/schema"
	"github.com/bestony/sshc/internal/settings"
	sc "github.com/bestony/sshc/internal/sshconfig"
	"github.com/bestony/sshc/internal/terminal"
	"github.com/bestony/sshc/internal/tui"
	"github.com/bestony/sshc/internal/ui"
	"github.com/spf13/cobra"
)

type sshExit int

func (e sshExit) Error() string { return fmt.Sprintf("ssh: %d", e) }

func failureText(o options, e *connect.Failure) (string, int) {
	var text string
	code := 1
	switch e.Code {
	case "invalid_usage":
		code = 2
		text = o.local("Invalid connection arguments", "连接参数有误")
	case "invalid_value":
		code = 2
		text = o.local("Invalid value", "值无效")
	case "host_not_found":
		text = o.local("Host not found", "找不到主机")
	case "ssh_not_found":
		code = 127
		var nfe *settings.SSHNotFoundError
		if errors.As(e, &nfe) && nfe.Spec.FromConfig() {
			return missingSSHMessage(o, nfe.Spec, o.targetOS()), code
		}
		if o.settings.SSHSpec().FromConfig() {
			return missingSSHMessage(o, o.settings.SSHSpec(), o.targetOS()), code
		}
		text = missingSSHHint(o, o.targetOS())
	case "ambiguous_host":
		text = o.local("Conflicting host definitions", "主机定义冲突")
	case "invalid_meta":
		text = o.local("Invalid host metadata", "无效的主机元数据")
	case "tunnel_not_found":
		text = o.local("Tunnel preset not found", "找不到端口转发预设")
	case "cancelled":
		text = o.local("Connection cancelled", "已取消连接")
	default:
		text = o.local("Cannot access SSH client or configuration", "无法访问 SSH 客户端或配置")
	}
	if e.Detail != "" {
		text += ": " + e.Detail
	}
	return text, code
}

func connectLoadOptions(o *options) []sc.LoadOption {
	if o == nil || o.userHomeDir == nil {
		return nil
	}
	if home, err := o.userHomeDir(); err == nil && home != "" {
		return []sc.LoadOption{sc.WithHomeDir(home)}
	}
	return nil
}

func formatSSHTooOldWarning(o options, version string) string {
	return o.local(
		fmt.Sprintf("OpenSSH %s is older than 8.4 and does not support SSH_ASKPASS_REQUIRE; automatic password fill is disabled. Please upgrade OpenSSH to 8.4 or newer (ssh_too_old).", version),
		fmt.Sprintf("本机 OpenSSH %s 低于 8.4，不支持 SSH_ASKPASS_REQUIRE，已禁用自动填密码；请升级 OpenSSH 至 8.4 及以上版本（ssh_too_old）。", version),
	)
}

func emitStyledWarning(o *options, stderr io.Writer, msg string) {
	if o != nil && o.errTheme != nil {
		_, _ = fmt.Fprintln(stderr, o.errTheme.WarnText(msg))
		return
	}
	_, _ = fmt.Fprintln(stderr, ui.SymbolWarning+" "+msg)
}

func executeConnect(ctx context.Context, alias string, o *options, rc runConfig, tail []string, in io.Reader, stdout, stderr io.Writer) error {
	detectVer := rc.detectSSHVersion
	if detectVer == nil {
		sshSpec := o.settings.SSHSpec()
		resolveOpts := settings.ResolveSSHOptions{
			LookPath:    rc.lookPath,
			UserHomeDir: o.userHomeDir,
		}
		detectVer = func(c context.Context) (hosts.OpenSSHVersion, bool) {
			return hosts.DetectOpenSSHVersion(c, sshSpec, resolveOpts)
		}
	}
	cfgPath := o.effectiveConfig()
	hooks := []connect.Hook{
		connect.ConfigEnvHook(cfgPath),
		connect.AskpassEnvHook(connect.AskpassHookOptions{
			Context:          ctx,
			Executable:       rc.askpassExecutable,
			DetectSSHVersion: detectVer,
			OnTooOld: func(ver hosts.OpenSSHVersion) {
				emitStyledWarning(o, stderr, formatSSHTooOldWarning(*o, ver.String()))
			},
		}),
	}
	launch, _, err := connect.PrepareWithOptions(alias, cfgPath, tail, connectLoadOptions(o), hooks...)
	if err != nil {
		return err
	}
	launch = launch.WithSSH(o.settings.SSHSpec(), rc.lookPath, o.userHomeDir)
	child, e := launch.Command()
	if e != nil {
		return e
	}
	if in == nil {
		in = os.Stdin
	}
	child.Stdin = in
	child.Stdout = stdout
	child.Stderr = stderr
	status, e := connect.Run(child)
	if e != nil {
		return e
	}
	if status != 0 {
		return sshExit(status)
	}
	return nil
}

func connectionCommands(o *options, in io.Reader, stdout, stderr io.Writer, prober terminal.Prober, validate func(*cobra.Command) error, rc runConfig) []*cobra.Command {
	var connectTags []string
	var connectGroup string
	run := &cobra.Command{
		Use:     "connect [ALIAS] [-- SSH_ARGS...]",
		Short:   "Connect using system ssh",
		Long:    "Connect to a configured SSH host using system ssh. When ALIAS is omitted in an interactive terminal, opens a fuzzy-filtered host picker (optionally narrowed by --tag and --group) and runs the same connection flow after selection. Requires interactive stdin and stdout when ALIAS is omitted; rejects --json.",
		Example: "sshc connect web-1\nsshc connect web-1 -- -L 8080:localhost:80\nsshc connect --tag prod --group work\nsshc connect -- -L 8080:localhost:80",
		Annotations: map[string]string{
			"zh":      "使用系统 ssh 连接",
			"long_zh": "使用系统 ssh 连接到已配置的主机。在交互终端中省略 ALIAS 时进入模糊过滤主机列表（可用 --tag 与 --group 预筛选），选中后走与带别名连接完全一致的流程；非终端省略 ALIAS 或使用 --json 时直接报错退出。",
		},
	}
	run.Flags().StringArrayVar(&connectTags, "tag", nil, "Pre-filter interactive host picker by tag (repeatable, AND; only without ALIAS)")
	run.Flags().StringVar(&connectGroup, "group", "", "Pre-filter interactive host picker by group (only without ALIAS)")

	printCmd := &cobra.Command{
		Use:         "cmd ALIAS [--expand]",
		Short:       "Print the SSH command (shell fallback: POSIX on Unix, PowerShell on Windows)",
		Annotations: map[string]string{"zh": "打印 SSH 命令（无法识别 shell 时，Unix 使用 POSIX，Windows 使用 PowerShell）"},
	}
	expand := printCmd.Flags().Bool("expand", false, "Expand explicit SSH options")

	run.RunE = func(cmd *cobra.Command, args []string) error {
		if err := validate(cmd); err != nil {
			return err
		}
		if o.jsonMode() {
			return &connect.Failure{Code: "invalid_usage", Detail: cmd.Use}
		}
		dash := cmd.ArgsLenAtDash()
		n := len(args)
		if dash >= 0 {
			n = dash
		}
		if n > 1 {
			return &connect.Failure{Code: "invalid_usage", Detail: cmd.Use}
		}
		hasFilter := cmd.Flags().Changed("tag") || cmd.Flags().Changed("group")
		if n == 1 {
			if hasFilter {
				return &connect.Failure{
					Code:   "invalid_usage",
					Detail: o.local("--tag and --group cannot be combined with an explicit alias", "--tag 和 --group 不能与显式别名同时使用"),
				}
			}
			return executeConnect(cmd.Context(), args[0], o, rc, args[1:], in, stdout, stderr)
		}

		// Alias omitted: interactive picker mode.
		var tail []string
		if dash >= 0 {
			tail = args[dash:]
		}
		for _, tag := range connectTags {
			if err := hosts.ValidateFilterTag(tag); err != nil {
				return err
			}
		}
		if cmd.Flags().Changed("group") {
			if err := hosts.ValidateFilterGroup(connectGroup); err != nil {
				return err
			}
		}
		stdinStream := in
		if stdinStream == nil {
			stdinStream = os.Stdin
		}
		if !prober.IsTerminal(stdinStream) || !prober.IsTerminal(stdout) {
			if prober.IsCygwinTerminal(stdinStream) || prober.IsCygwinTerminal(stdout) {
				return &connect.Failure{
					Code: "invalid_usage",
					Detail: o.local(
						`interactive host selection requires a native terminal (use Windows Terminal, run "winpty sshc connect", or pass an explicit alias)`,
						`交互选择主机需要原生终端（请改用 Windows Terminal、运行 "winpty sshc connect" 或显式指定别名）`,
					),
				}
			}
			return &connect.Failure{
				Code: "invalid_usage",
				Detail: o.local(
					"interactive host selection requires a terminal on stdin and stdout; pass an explicit alias",
					"交互选择主机要求 stdin 和 stdout 均为终端；请显式指定主机别名",
				),
			}
		}

		tree, err := connect.LoadChecked(o.effectiveConfig(), connectLoadOptions(o)...)
		if err != nil {
			return err
		}
		cat := hosts.Index(tree)
		if len(cat.Entries) == 0 {
			if isDefaultConfigMissing(o, tree) {
				return &connect.Failure{Code: "host_not_found", Detail: configMissingMessage(*o)}
			}
			return &connect.Failure{
				Code: "host_not_found",
				Detail: o.local(
					`no hosts configured; run "sshc add" to add a host`,
					"没有可用主机，请使用 sshc add 新增主机",
				),
			}
		}
		filter := hosts.Filter{Tags: connectTags, Group: connectGroup}
		if len(cat.FilterEntries(filter)) == 0 {
			return &connect.Failure{
				Code: "host_not_found",
				Detail: o.local(
					"no hosts match the specified --tag/--group filter",
					"没有符合指定 --tag/--group 筛选条件的主机",
				),
			}
		}
		selected, cancelled, err := tui.PickHost(stdinStream, stdout, o.local, o.outTheme, tree, cat, filter)
		if err != nil {
			return err
		}
		if cancelled || selected == "" {
			return &connect.Failure{Code: "cancelled"}
		}
		return executeConnect(cmd.Context(), selected, o, rc, tail, stdinStream, stdout, stderr)
	}

	printCmd.RunE = func(cmd *cobra.Command, args []string) error {
		if err := validate(cmd); err != nil {
			return err
		}
		dash := cmd.ArgsLenAtDash()
		n := len(args)
		if dash >= 0 {
			n = dash
		}
		if n != 1 || dash >= 0 {
			return &connect.Failure{Code: "invalid_usage", Detail: cmd.Use}
		}
		alias := args[0]
		launch, tree, err := connect.PrepareWithOptions(alias, o.effectiveConfig(), args[1:], connectLoadOptions(o))
		if err != nil {
			return err
		}
		var warning bool
		if *expand {
			launch, warning = connect.ExpandWithSSH(tree, alias, o.settings.SSHSpec(), o.userHomeDir)
		} else {
			launch = launch.WithSSH(o.settings.SSHSpec(), rc.lookPath, o.userHomeDir)
		}
		argv := append([]string{launch.Path}, launch.Args...)
		command := connect.Render(argv)
		message := o.local("Match rules may affect this connection; showing static options", "Match 规则可能影响此连接，当前仅展开静态选项")
		if o.jsonMode() {
			var warnings []WarningItem
			if warning {
				warnings = append(warnings, WarningItem{
					Code:    "match_affected",
					Message: message,
				})
			}
			return writeEnvelopeOK(stdout, o, "cmd", schema.CmdData{
				Alias:    alias,
				Expanded: *expand,
				Command:  command,
				Argv:     schema.NonNilSlice(argv),
			}, warnings)
		}
		if warning {
			fmt.Fprintln(stderr, message)
		}
		_, err = fmt.Fprintln(stdout, command)
		return err
	}

	return []*cobra.Command{run, printCmd}
}

func connectionError(err error, o options) (string, string, int, bool) {
	var failure *connect.Failure
	if errors.As(err, &failure) {
		text, code := failureText(o, failure)
		return failure.Code, text, code, true
	}
	return "", "", 0, false
}
