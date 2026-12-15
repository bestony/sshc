package cli

import (
	"errors"
	"fmt"
	"github.com/bestony/sshc/internal/connect"
	"github.com/spf13/cobra"
	"io"
	"os"
	"runtime"
	"strings"
)

type sshExit int

func (e sshExit) Error() string { return fmt.Sprintf("ssh: %d", e) }
func failureText(o options, e *connect.Failure) (string, int) {
	var text string
	code := 6
	switch e.Code {
	case "usage_error":
		code = 2
		text = o.local("Invalid connection arguments", "连接参数有误")
	case "host_not_found":
		code = 3
		text = o.local("Host not found", "找不到主机")
	case "ssh_not_found":
		code = 3
		text = o.local("System ssh not found in PATH", "在 PATH 中找不到系统 ssh")
		if runtime.GOOS == "windows" {
			text += o.local(". Install OpenSSH Client in Optional features", "。请在可选功能中安装 OpenSSH 客户端")
		}
	case "parse_error":
		code = 4
		text = o.local("Cannot parse SSH configuration", "无法解析 SSH 配置")
	case "host_conflict":
		code = 5
		text = o.local("Conflicting host definitions", "主机定义冲突")
	case "permission_denied":
		text = o.local("Permission denied", "权限不足")
	default:
		text = o.local("Cannot access SSH client or configuration", "无法访问 SSH 客户端或配置")
	}
	if e.Detail != "" {
		text += ": " + e.Detail
	}
	return text, code
}
func connectionCommands(o *options, stdout, stderr io.Writer, validate func(*cobra.Command) error) []*cobra.Command {
	run := &cobra.Command{Use: "connect ALIAS [-- SSH_ARGS...]", Short: "Connect using system ssh", Annotations: map[string]string{"zh": "使用系统 ssh 连接"}}
	printCmd := &cobra.Command{Use: "cmd ALIAS [--expand]", Short: "Print the SSH command (shell fallback: POSIX on Unix, PowerShell on Windows)", Annotations: map[string]string{"zh": "打印 SSH 命令（无法识别 shell 时，Unix 使用 POSIX，Windows 使用 PowerShell）"}}
	expand := printCmd.Flags().Bool("expand", false, "Expand explicit SSH options")
	for _, cmd := range []*cobra.Command{run, printCmd} {
		cmd.ValidArgsFunction = func(_ *cobra.Command, args []string, prefix string) ([]string, cobra.ShellCompDirective) {
			var matches []string
			if len(args) == 0 {
				tree, e := connect.Load(o.config)
				if e == nil {
					for _, s := range tree.HostAliases() {
						if strings.HasPrefix(s, prefix) {
							matches = append(matches, s)
						}
					}
				}
			}
			return matches, cobra.ShellCompDirectiveNoFileComp
		}
		cmd.RunE = func(cmd *cobra.Command, args []string) error {
			if err := validate(cmd); err != nil {
				return err
			}
			dash := cmd.ArgsLenAtDash()
			n := len(args)
			if dash >= 0 {
				n = dash
			}
			if n != 1 || cmd == printCmd && dash >= 0 || cmd == run && o.jsonMode() {
				return &connect.Failure{Code: "usage_error", Detail: cmd.Use}
			}
			alias := args[0]
			launch, tree, err := connect.Prepare(alias, o.config, args[1:])
			if err != nil {
				return err
			}
			if cmd == run {
				child, e := launch.Command()
				if e != nil {
					return e
				}
				child.Stdin = os.Stdin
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
			var warning bool
			if *expand {
				launch, warning = connect.Expand(tree, alias)
			}
			argv := append([]string{launch.Path}, launch.Args...)
			command := connect.Render(argv)
			message := o.local("Match rules may affect this connection; showing static options", "Match 规则可能影响此连接，当前仅展开静态选项")
			if o.jsonMode() {
				data := map[string]any{"alias": alias, "expanded": *expand, "command": command, "argv": argv}
				if warning {
					data["warnings"] = []string{message}
				}
				return result(stdout, map[string]any{"data": data})
			}
			if warning {
				fmt.Fprintln(stderr, message)
			}
			_, err = fmt.Fprintln(stdout, command)
			return err
		}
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
