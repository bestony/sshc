package cli

import (
	"fmt"
	"io"

	"github.com/bestony/sshc/internal/connect"
	"github.com/bestony/sshc/internal/schema"
	"github.com/spf13/cobra"
)

func formatCodeWarning(o options, w connect.CodeWarning) string {
	switch w.Code {
	case "custom_config_not_passed_to_vscode":
		display := prettyPathWithHome(w.Detail, o.homeDir())
		if display == "" {
			display = w.Detail
		}
		return o.local(
			fmt.Sprintf("Custom SSH config %s is not passed to VS Code via -F; VS Code Remote - SSH reads its remote.SSH.configFile setting (default ~/.ssh/config). SSHC_CONFIG was exported to the code child process for sshc proxy.", display),
			fmt.Sprintf("自定义 SSH 配置 %s 不会通过 -F 传给 VS Code；VS Code Remote - SSH 读取其 remote.SSH.configFile 设置（默认 ~/.ssh/config）。已向 code 子进程注入 SSHC_CONFIG 供 sshc proxy 使用。", display),
		)
	case "sshc_not_in_path":
		return o.local(
			`sshc was not found in PATH; port knocking ProxyCommand ("sshc proxy %n %h %p") may fail when VS Code connects.`,
			`在 PATH 中找不到 sshc；VS Code 连接时，端口敲门 ProxyCommand（"sshc proxy %n %h %p"）可能无法启动。`,
		)
	default:
		return w.Detail
	}
}

func codeCommand(o *options, stdout, stderr io.Writer, validate func(*cobra.Command) error, rc runConfig) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "code ALIAS [REMOTE_PATH]",
		Short:   "Open a host in VS Code Remote - SSH",
		Long:    "Open a configured SSH host (and optional remote directory or file path) in VS Code Remote - SSH using \"code --remote ssh-remote+<ALIAS> [REMOTE_PATH]\". Hosts configured with sshc port knocking (ProxyCommand sshc proxy %n %h %p) trigger knocking automatically. Strictly read-only; supports --json.",
		Example: "sshc code web-1\nsshc code web-1 /srv/app\nsshc code web-1 \"/var/www/my app\"\nsshc code web-1 ~/proj --json",
		Annotations: map[string]string{
			"zh":      "使用 VS Code Remote - SSH 打开主机",
			"long_zh": "通过 code --remote ssh-remote+<ALIAS> [REMOTE_PATH] 在 VS Code Remote - SSH 中打开已配置的 SSH 主机及可选远端目录或文件。已配置 sshc 端口敲门（ProxyCommand sshc proxy %n %h %p）的主机可自动触发敲门。严格只读，支持 --json。",
		},
	}

	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		if err := validate(cmd); err != nil {
			return err
		}
		if len(args) == 0 || len(args) > 2 {
			return &connect.Failure{Code: "invalid_usage", Detail: cmd.Use}
		}
		alias := args[0]
		var remotePath string
		hasRemotePath := false
		if len(args) == 2 {
			remotePath = args[1]
			hasRemotePath = true
		}

		plan, _, err := connect.PrepareCodeLaunch(alias, remotePath, hasRemotePath, connect.CodeOptions{
			GOOS:        o.targetOS(),
			LookPath:    rc.lookPath,
			UserHomeDir: o.userHomeDir,
			ConfigPath:  o.effectiveConfig(),
			LoadOptions: connectLoadOptions(o),
		})
		if err != nil {
			return err
		}
		if rc.launchCode != nil {
			err = rc.launchCode(plan)
		} else {
			err = connect.RunCodeLaunch(plan)
		}
		if err != nil {
			return err
		}

		argv := append([]string{plan.Executable}, plan.Launch.Args...)
		command := connect.Render(argv)

		warnings := make([]WarningItem, 0, len(plan.Warnings))
		for _, w := range plan.Warnings {
			warnings = append(warnings, WarningItem{
				Code:    w.Code,
				Message: formatCodeWarning(*o, w),
			})
		}

		if o.jsonMode() {
			var pathPtr *string
			if plan.HasPath {
				p := plan.Path
				pathPtr = &p
			}
			return writeEnvelopeOK(stdout, o, "code", schema.CodeData{
				Alias:      plan.Alias,
				Remote:     plan.Remote,
				Path:       pathPtr,
				Executable: plan.Executable,
				Argv:       schema.NonNilSlice(argv),
				Command:    command,
			}, warnings)
		}

		for _, w := range warnings {
			emitStyledWarning(o, stderr, w.Message)
		}
		var msg string
		if plan.HasPath {
			msg = o.local(
				fmt.Sprintf("Opened %s:%s in VS Code (%s)", plan.Alias, plan.Path, plan.Remote),
				fmt.Sprintf("已在 VS Code 中打开 %s:%s（%s）", plan.Alias, plan.Path, plan.Remote),
			)
		} else {
			msg = o.local(
				fmt.Sprintf("Opened %s in VS Code (%s)", plan.Alias, plan.Remote),
				fmt.Sprintf("已在 VS Code 中打开 %s（%s）", plan.Alias, plan.Remote),
			)
		}
		if o.outTheme != nil {
			msg = o.outTheme.SuccessText(msg)
		}
		_, err = fmt.Fprintln(stdout, msg)
		return err
	}

	return cmd
}
