package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/bestony/sshc/internal/hostexec"
	"github.com/bestony/sshc/internal/hosts"
	"github.com/bestony/sshc/internal/schema"
	"github.com/bestony/sshc/internal/settings"
	"github.com/bestony/sshc/internal/terminal"
	"github.com/bestony/sshc/internal/ui"
	"github.com/spf13/cobra"
)

func execCommand(
	o *options,
	w io.Writer,
	validate func(*cobra.Command) error,
	prober terminal.Prober,
	rc runConfig,
) *cobra.Command {
	var tags []string
	var group string
	var parallelStr string
	var timeoutStr string
	var yes bool

	cmd := &cobra.Command{
		Use:   "exec [ALIAS...] -- COMMAND [ARGS...]",
		Short: "Run a non-interactive command on one or more hosts",
		Long: "Run the same non-interactive command concurrently across one or more SSH hosts using system ssh (-T, BatchMode=yes, no pseudo-terminal allocation). " +
			"Select targets either by explicit aliases or by --tag/--group filters (repeatable --tag AND-matched, combinable with --group, case-insensitive). " +
			"When more than one host is selected, lists target hosts and prompts for confirmation in an interactive terminal; non-interactive or --json invocations require --yes. " +
			"Exit codes: 0 when all hosts succeed, 1 when any host fails (remote_command_failed), 10 when all hosts are unreachable, 127 when system ssh is not found. " +
			"Note: OpenSSH uses exit code 255 for transport, authentication, and host-key failures, so a remote command exiting 255 is also classified as unreachable.",
		Example: "sshc exec web-1 -- uptime\n" +
			"sshc exec web-1 web-2 --yes -- uname -a\n" +
			"sshc exec --tag prod --group work --parallel 4 --timeout 15s --yes -- df -h\n" +
			"sshc exec --tag prod --yes --json -- hostname",
		Annotations: map[string]string{
			"zh": "在多台主机上并发执行非交互远端命令",
			"long_zh": "调用系统 ssh（-T、BatchMode=yes、不分配伪终端）在单台或多台 SSH 主机上并发执行同一条非交互远端命令。" +
				"支持通过显式别名或 --tag/--group 筛选目标主机（--tag 可重复取交集并可与 --group 组合，不区分大小写）。" +
				"选中多于 1 台主机时，在交互文本终端先列出目标主机并询问确认；非交互或 --json 模式必须显式传入 --yes。" +
				"退出码：全部成功为 0；至少一台失败为 1（remote_command_failed）；全部连不上为 10（unreachable）；系统缺少 ssh 为 127（ssh_not_found）。" +
				"注意：OpenSSH 将连接、认证与主机密钥错误统一返回 255，因此远端命令主动 exit 255 同样归类为不可达。",
		},
		Args: cobra.ArbitraryArgs,
	}

	flags := cmd.Flags()
	flags.StringArrayVar(&tags, "tag", nil, "Filter hosts by tag (repeatable, AND)")
	flags.StringVar(&group, "group", "", "Filter hosts by group")
	flags.StringVar(&parallelStr, "parallel", strconv.Itoa(hostexec.DefaultParallel), "Maximum concurrent hosts (default 8)")
	flags.StringVar(&timeoutStr, "timeout", hostexec.DefaultTimeout.String(), "Per-host execution timeout (e.g. 30s, 5s)")
	flags.BoolVar(&yes, "yes", false, "Skip multi-host confirmation prompt")

	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		if err := validate(cmd); err != nil {
			return err
		}

		parallel, parseErr := strconv.Atoi(parallelStr)
		if parseErr != nil || parallel < 1 {
			return &cmdError{
				command: "exec",
				code:    "invalid_value",
				message: o.local(
					fmt.Sprintf("Invalid --parallel value %q: expected a positive integer", parallelStr),
					fmt.Sprintf("--parallel 的值无效 %q：需要大于 0 的整数", parallelStr),
				),
				exitCode: exitInvalidUsage,
			}
		}

		timeout, err := time.ParseDuration(timeoutStr)
		if err != nil || timeout <= 0 {
			return &cmdError{
				command: "exec",
				code:    "invalid_value",
				message: o.local(
					fmt.Sprintf("Invalid --timeout value %q: expected a positive duration such as 30s or 5s", timeoutStr),
					fmt.Sprintf("--timeout 的值无效 %q：需要正时长（如 30s、5s）", timeoutStr),
				),
				exitCode: exitInvalidUsage,
			}
		}

		for _, tag := range tags {
			if err := hosts.ValidateFilterTag(tag); err != nil {
				return mapHostsEnvelopeError(*o, "exec", err)
			}
		}
		if flags.Changed("group") {
			if err := hosts.ValidateFilterGroup(group); err != nil {
				return mapHostsEnvelopeError(*o, "exec", err)
			}
		}

		dash := cmd.ArgsLenAtDash()
		if dash < 0 {
			return &cmdError{
				command: "exec",
				code:    "invalid_usage",
				message: o.local(
					"Missing remote command separator: use `sshc exec (ALIAS... | --tag TAG | --group GROUP) -- COMMAND`",
					"缺少远端命令分隔符：请使用 `sshc exec (别名... | --tag 标签 | --group 分组) -- <命令>`",
				),
				exitCode: exitInvalidUsage,
			}
		}

		aliases := args[:dash]
		remoteCmd := args[dash:]
		if len(remoteCmd) == 0 || (len(remoteCmd) == 1 && strings.TrimSpace(remoteCmd[0]) == "") {
			return &cmdError{
				command: "exec",
				code:    "invalid_usage",
				message: o.local(
					"Missing remote command after `--`",
					"`--` 之后缺少要执行的远端命令",
				),
				exitCode: exitInvalidUsage,
			}
		}

		hasAliases := len(aliases) > 0
		hasFilter := len(tags) > 0 || flags.Changed("group")
		if hasAliases && hasFilter {
			return &cmdError{
				command: "exec",
				code:    "invalid_usage",
				message: o.local(
					"Explicit host aliases cannot be combined with --tag or --group",
					"显式主机别名不能与 --tag 或 --group 同时使用",
				),
				exitCode: exitInvalidUsage,
			}
		}
		if !hasAliases && !hasFilter {
			return &cmdError{
				command: "exec",
				code:    "invalid_usage",
				message: o.local(
					"Specify at least one host alias, --tag, or --group",
					"请至少指定一个主机别名、--tag 或 --group",
				),
				exitCode: exitInvalidUsage,
			}
		}
		for _, alias := range aliases {
			if alias == "" || strings.HasPrefix(alias, "-") || strings.IndexFunc(alias, unicode.IsControl) >= 0 {
				return &cmdError{
					command: "exec",
					code:    "invalid_usage",
					message: o.local(
						fmt.Sprintf("Invalid host alias %q", alias),
						fmt.Sprintf("主机别名无效 %q", alias),
					),
					exitCode: exitInvalidUsage,
				}
			}
		}

		cat, err := loadCatalogForEnvelopeCommand(o, "exec")
		if err != nil {
			return err
		}
		missingDefault := isDefaultConfigMissing(o, cat.Tree)

		sel, err := cat.SelectExecTargets(aliases, hosts.Filter{Tags: tags, Group: group})
		if err != nil {
			return mapExecHostError(o, err, missingDefault)
		}

		warnings := collectExecWarnings(o, cat.Warnings, sel.Warnings)
		stderr := cmd.ErrOrStderr()

		// Multi-host confirmation contract (aligned with `rm`).
		if len(sel.Entries) > 1 && !yes {
			stdin := cmd.InOrStdin()
			if o.jsonMode() || !(prober.IsTerminal(stdin) || prober.IsCygwinTerminal(stdin)) {
				return &cmdError{
					command: "exec",
					code:    "confirmation_required",
					message: o.local(
						fmt.Sprintf("Confirmation required to execute on %d hosts; pass --yes to proceed", len(sel.Entries)),
						fmt.Sprintf("在 %d 台主机上执行需要确认，请传入 --yes 继续", len(sel.Entries)),
					),
					exitCode: exitError,
				}
			}
			hostList := make([]string, len(sel.Entries))
			for i, entry := range sel.Entries {
				hostList[i] = entry.Alias
			}
			cmdPreview := strings.Join(remoteCmd, " ")
			fmt.Fprintf(
				stderr,
				o.local(
					"Execute on %d hosts (%s):\n  %s\nProceed? [y/N] ",
					"将在 %d 台主机上执行命令（%s）：\n  %s\n是否继续？[y/N] ",
				),
				len(hostList),
				strings.Join(hostList, ", "),
				cmdPreview,
			)
			answer, readErr := bufio.NewReader(stdin).ReadString('\n')
			trimmed := strings.TrimSpace(answer)
			if (readErr != nil && !errors.Is(readErr, io.EOF)) || (!strings.EqualFold(trimmed, "y") && !strings.EqualFold(trimmed, "yes")) {
				_, err = fmt.Fprintln(w, o.local("Cancelled", "已取消"))
				return err
			}
		}

		targets := make([]hostexec.Target, len(sel.Entries))
		for i, entry := range sel.Entries {
			targets[i] = hostexec.Target{Alias: entry.Alias}
		}

		execOpts := hostexec.Options{
			ConfigPath:   o.effectiveConfig(),
			Command:      remoteCmd,
			Parallel:     parallel,
			Timeout:      timeout,
			SSH:          o.settings.SSHSpec(),
			LookPath:     rc.lookPath,
			UserHomeDir:  o.userHomeDir,
			BaseEnv:      rc.execBaseEnv,
			BuildCommand: rc.execBuildCommand,
		}

		if !o.jsonMode() {
			for _, warn := range warnings {
				if o.errTheme != nil {
					_, _ = fmt.Fprintln(stderr, o.errTheme.WarnText(warn.Message))
				} else {
					_, _ = fmt.Fprintln(stderr, "! "+warn.Message)
				}
			}
			execOpts.OnLine = func(ev hostexec.LineEvent) {
				switch ev.Stream {
				case hostexec.StreamStderr:
					prefix := formatExecPrefix(ev.Alias, o.errTheme)
					_, _ = fmt.Fprintf(stderr, "%s%s\n", prefix, ev.Line)
				default:
					prefix := formatExecPrefix(ev.Alias, o.outTheme)
					_, _ = fmt.Fprintf(w, "%s%s\n", prefix, ev.Line)
				}
			}
		}

		res, err := hostexec.Run(cmd.Context(), targets, execOpts)
		if err != nil {
			var execErr *hostexec.Error
			if errors.As(err, &execErr) && execErr.Code == "ssh_not_found" {
				spec := o.settings.SSHSpec()
				var nfe *settings.SSHNotFoundError
				if errors.As(err, &nfe) {
					spec = nfe.Spec
				}
				return &cmdError{
					command:  "exec",
					code:     "ssh_not_found",
					message:  missingSSHMessage(*o, spec, o.targetOS()),
					exitCode: exitToolNotFound,
				}
			}
			return &cmdError{
				command:  "exec",
				code:     "read_failed",
				message:  err.Error(),
				exitCode: exitError,
			}
		}

		var failMsg string
		switch res.ErrorCode {
		case "unreachable":
			failMsg = o.local(
				fmt.Sprintf("All %d host(s) unreachable", res.Summary.Total),
				fmt.Sprintf("全部 %d 台主机无法连接", res.Summary.Total),
			)
		case "remote_command_failed":
			failMsg = o.local(
				fmt.Sprintf("%d of %d host(s) failed", res.Summary.Failed, res.Summary.Total),
				fmt.Sprintf("%d 台中有 %d 台执行失败", res.Summary.Total, res.Summary.Failed),
			)
		}

		if o.jsonMode() {
			data := schema.ExecData{
				Command: schema.NonNilSlice(res.Command),
				Results: schema.NonNilSlice(res.Results),
				Summary: res.Summary,
			}
			if res.ExitCode == 0 {
				return writeEnvelopeOK(w, o, "exec", data, warnings)
			}
			if err := writeEnvelopeErrorWithData(w, o, "exec", data, res.ErrorCode, failMsg, warnings); err != nil {
				return err
			}
			return &silentExitError{code: res.ExitCode}
		}

		// In text mode, emit a clear per-host line for silent timeouts or start failures.
		for _, r := range res.Results {
			if r.Status == hostexec.StatusTimeout {
				prefix := formatExecPrefix(r.Alias, o.errTheme)
				msg := o.local(
					fmt.Sprintf("timed out after %s", timeout),
					fmt.Sprintf("执行超时（%s）", timeout),
				)
				_, _ = fmt.Fprintf(stderr, "%s%s\n", prefix, msg)
			} else if r.Status == hostexec.StatusUnreachable && strings.TrimSpace(r.Stderr) == "" && r.Error != nil {
				prefix := formatExecPrefix(r.Alias, o.errTheme)
				_, _ = fmt.Fprintf(stderr, "%s%s\n", prefix, *r.Error)
			}
		}

		if res.ExitCode != 0 {
			if o.errTheme != nil {
				_, _ = fmt.Fprintln(stderr, o.errTheme.ErrorText(failMsg))
			} else {
				_, _ = fmt.Fprintln(stderr, failMsg)
			}
			return &silentExitError{code: res.ExitCode}
		}
		return nil
	}

	return cmd
}

func formatExecPrefix(alias string, theme *ui.Theme) string {
	tag := "[" + alias + "]"
	if theme != nil && theme.Enabled() {
		return theme.Alias(tag) + " "
	}
	return tag + " "
}

func mapExecHostError(o *options, err error, missingDefault bool) error {
	var he *hosts.Error
	if !errors.As(err, &he) {
		return err
	}
	switch he.Code {
	case "no_hosts_matched":
		msg := o.local(
			"No hosts matched the specified --tag/--group filter",
			"没有符合指定 --tag/--group 筛选条件的主机",
		)
		if missingDefault {
			msg = o.local(
				fmt.Sprintf("No hosts matched (%s)", configMissingMessage(*o)),
				fmt.Sprintf("没有匹配的主机（%s）", configMissingMessage(*o)),
			)
		}
		return &cmdError{
			command:  "exec",
			code:     "no_hosts_matched",
			message:  msg,
			exitCode: exitError,
		}
	case "host_not_found":
		msg := strings.TrimSpace(o.local("Host not found", "找不到主机") + " " + he.Detail)
		if missingDefault {
			msg = formatHostNotFoundWithMissingConfig(*o, he.Detail)
		}
		return &cmdError{
			command:  "exec",
			code:     "host_not_found",
			message:  msg,
			exitCode: exitError,
		}
	case "ambiguous_host":
		return &cmdError{
			command:  "exec",
			code:     "ambiguous_host",
			message:  strings.TrimSpace(o.local("Multiple definitions for host", "主机存在多处定义") + " " + he.Detail),
			exitCode: exitError,
		}
	case "invalid_value":
		return &cmdError{
			command:  "exec",
			code:     "invalid_value",
			message:  strings.TrimSpace(o.local("Invalid value", "值无效") + " " + he.Detail),
			exitCode: exitInvalidUsage,
		}
	case "invalid_usage":
		return &cmdError{
			command:  "exec",
			code:     "invalid_usage",
			message:  strings.TrimSpace(o.local("Invalid arguments", "参数无效") + " " + he.Detail),
			exitCode: exitInvalidUsage,
		}
	default:
		return &cmdError{
			command:  "exec",
			code:     "read_failed",
			message:  he.Error(),
			exitCode: exitError,
		}
	}
}

func collectExecWarnings(o *options, metaWarnings []hosts.MetaWarning, selWarnings []hosts.ExecWarning) []WarningItem {
	out := make([]WarningItem, 0, len(metaWarnings)+len(selWarnings))
	out = append(out, formatMetaWarningItems(*o, metaWarnings)...)
	for _, sw := range selWarnings {
		if sw.Code == "duplicate_alias" {
			out = append(out, WarningItem{
				Code: "duplicate_alias",
				Message: o.local(
					fmt.Sprintf("Host %s is defined multiple times (%s); executing once using the first definition", sw.Alias, sw.Detail),
					fmt.Sprintf("主机 %s 存在多处定义（%s）；将按首次定义仅执行一次", sw.Alias, sw.Detail),
				),
			})
		}
	}
	return out
}
