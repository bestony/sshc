package cli

import (
	"context"
	"fmt"
	"io"
	"runtime"
	"strings"
	"time"

	"github.com/bestony/sshc/internal/sshkey"
	"github.com/bestony/sshc/internal/terminal"
	"github.com/spf13/cobra"
)

type keyHooks struct {
	runKeygen func(ctx context.Context, args []string, interactive bool, stdin io.Reader, stderr io.Writer) ([]byte, error)
	runSSH    func(ctx context.Context, args []string, stdin io.Reader, interactiveStderr io.Writer) ([]byte, []byte, error)
}

func keyCommand(
	o *options,
	stdout io.Writer,
	validate func(*cobra.Command) error,
	prober terminal.Prober,
	userHomeDir func() (string, error),
	hooks keyHooks,
) *cobra.Command {
	root := &cobra.Command{
		Use:         "key",
		Short:       "Generate and install SSH keys",
		Annotations: map[string]string{"zh": "生成并部署 SSH 密钥"},
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) > 0 {
				return &cmdError{
					command:  "key",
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

	// key gen ALIAS [--type ed25519|rsa|ecdsa] [--out <path>] [--no-passphrase] [--dry-run] [--split] [--all-aliases] [--force]
	var genType, genOut string
	var genNoPass, genDry, genSplit, genAllAliases, genForce bool
	genCmd := &cobra.Command{
		Use:         "gen ALIAS",
		Short:       "Generate an SSH key pair and bind IdentityFile to a host",
		Annotations: map[string]string{"zh": "生成 SSH 密钥对并绑定主机的 IdentityFile"},
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := validate(cmd); err != nil {
				return err
			}
			if o.config != "" {
				return &cmdError{
					command:  "key gen",
					code:     "invalid_usage",
					message:  o.local("Custom SSH configuration is supported only for read-only commands and connections", "自定义 SSH 配置仅适用于只读命令和连接"),
					exitCode: exitInvalidUsage,
				}
			}
			if len(args) != 1 {
				return &cmdError{
					command:  "key gen",
					code:     "invalid_usage",
					message:  fmt.Sprintf("%s: sshc key gen ALIAS [--type ed25519|rsa|ecdsa] [--out PATH] [--no-passphrase] [--dry-run]", o.local("Usage", "用法")),
					exitCode: exitInvalidUsage,
				}
			}

			tree, _, err := loadConfigTreeForCommand(o, "key gen", userHomeDir, nil)
			if err != nil {
				return err
			}

			res, err := sshkey.Generate(cmd.Context(), tree, sshkey.GenRequest{
				Alias:        args[0],
				Type:         genType,
				Out:          genOut,
				NoPassphrase: genNoPass,
				DryRun:       genDry,
				Split:        genSplit,
				AllAliases:   genAllAliases,
				Force:        genForce,
				JSONMode:     o.jsonMode(),
				Stdin:        cmd.InOrStdin(),
				Stderr:       cmd.ErrOrStderr(),
				Prober:       prober,
				UserHomeDir:  userHomeDir,
				RunKeygen:    hooks.runKeygen,
			})
			if err != nil {
				return err
			}

			if o.jsonMode() {
				return writeEnvelopeJSON(stdout, o, "key gen", res, nil)
			}

			if res.DryRun {
				fmt.Fprintf(stdout, "%s\n", o.local(
					fmt.Sprintf("Would create %s (%s)", prettyPath(res.KeyPath), res.KeyType),
					fmt.Sprintf("将生成密钥 %s（%s）", prettyPath(res.KeyPath), res.KeyType),
				))
				if res.Diff != "" {
					emitUnifiedDiff(stdout, o, res.Diff)
				}
				_, err = fmt.Fprintln(stdout, o.local("Dry run, nothing written", "预览完成，未写入文件"))
				return err
			}

			passDesc := o.local("passphrase set via ssh-keygen", "已由 ssh-keygen 询问口令")
			if res.PassphraseMode == "empty" {
				passDesc = o.local("no passphrase", "无口令")
			}
			line1 := o.local(
				fmt.Sprintf("Created %s (%s), %s", prettyPath(res.KeyPath), res.KeyType, passDesc),
				fmt.Sprintf("已生成密钥 %s（%s，%s）", prettyPath(res.KeyPath), res.KeyType, passDesc),
			)
			line2 := o.local(
				fmt.Sprintf("Set IdentityFile %s for %s", prettyPath(res.KeyPath), res.Alias),
				fmt.Sprintf("已为主机 %s 设置 IdentityFile %s", res.Alias, prettyPath(res.KeyPath)),
			)
			if o.outTheme != nil {
				line1 = o.outTheme.SuccessText(line1)
				line2 = o.outTheme.SuccessText(line2)
			}
			_, err = fmt.Fprintf(stdout, "%s\n%s\n", line1, line2)
			return err
		},
	}
	genCmd.Flags().StringVar(&genType, "type", "ed25519", "Key algorithm (ed25519, rsa, ecdsa)")
	genCmd.Flags().StringVar(&genOut, "out", "", "Output private key path (default ~/.ssh/id_<alias>)")
	genCmd.Flags().BoolVar(&genNoPass, "no-passphrase", false, "Generate key with empty passphrase (required in non-interactive/JSON mode)")
	genCmd.Flags().BoolVar(&genDry, "dry-run", false, "Preview without generating keys or writing config")
	genCmd.Flags().BoolVar(&genSplit, "split", false, "Edit just this alias from a shared block")
	genCmd.Flags().BoolVar(&genAllAliases, "all-aliases", false, "Edit the entire shared block")
	genCmd.Flags().BoolVar(&genForce, "force", false, "Replace an existing IdentityFile on the host block")

	// key copy ALIAS [--key <pubkey>] [--dry-run] [--timeout 15s]
	var copyKeyPath, copyTimeoutStr string
	var copyDry bool
	copyCmd := &cobra.Command{
		Use:         "copy ALIAS",
		Short:       "Install a public key to remote authorized_keys and test login",
		Annotations: map[string]string{"zh": "将公钥部署到远端 authorized_keys 并验证登录"},
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := validate(cmd); err != nil {
				return err
			}
			if len(args) != 1 {
				return &cmdError{
					command:  "key copy",
					code:     "invalid_usage",
					message:  fmt.Sprintf("%s: sshc key copy ALIAS [--key PUBKEY] [--dry-run] [--timeout 15s]", o.local("Usage", "用法")),
					exitCode: exitInvalidUsage,
				}
			}
			timeout, err := time.ParseDuration(copyTimeoutStr)
			if err != nil || timeout <= 0 {
				return &cmdError{
					command: "key copy",
					code:    "invalid_value",
					message: o.local(
						fmt.Sprintf("Invalid --timeout value %q: expected a positive duration such as 15s", copyTimeoutStr),
						fmt.Sprintf("--timeout 的值无效 %q：需要正时长（如 15s）", copyTimeoutStr),
					),
					exitCode: exitInvalidUsage,
				}
			}

			tree, _, err := loadConfigTreeForCommand(o, "key copy", userHomeDir, nil)
			if err != nil {
				return err
			}
			evalCtx := evalContextForCommand(o, userHomeDir)

			res, err := sshkey.Copy(cmd.Context(), tree, evalCtx, sshkey.CopyRequest{
				Alias:       args[0],
				ConfigPath:  o.config,
				KeyPath:     copyKeyPath,
				DryRun:      copyDry,
				Timeout:     timeout,
				JSONMode:    o.jsonMode(),
				Stdin:       cmd.InOrStdin(),
				Stderr:      cmd.ErrOrStderr(),
				Prober:      prober,
				UserHomeDir: userHomeDir,
				RunSSH:      hooks.runSSH,
			})
			if err != nil {
				return err
			}

			if o.jsonMode() {
				return writeEnvelopeJSON(stdout, o, "key copy", res, nil)
			}

			target := fmt.Sprintf("%s@%s", res.User, res.Host)
			if res.User == "" {
				target = res.Host
			}
			if res.DryRun {
				fmt.Fprintf(stdout, "%s\n", o.local(
					fmt.Sprintf("Would install %s (%s) to %s:~/.ssh/authorized_keys", prettyPath(res.PublicKeyPath), res.Fingerprint, target),
					fmt.Sprintf("将安装公钥 %s（%s）到 %s:~/.ssh/authorized_keys", prettyPath(res.PublicKeyPath), res.Fingerprint, target),
				))
				_, err = fmt.Fprintln(stdout, o.local("Dry run, nothing executed", "预览完成，未执行远端操作"))
				return err
			}

			var line1 string
			if res.AlreadyPresent {
				line1 = o.local(
					fmt.Sprintf("Public key %s is already present in %s:~/.ssh/authorized_keys", prettyPath(res.PublicKeyPath), target),
					fmt.Sprintf("公钥 %s 已存在于 %s:~/.ssh/authorized_keys", prettyPath(res.PublicKeyPath), target),
				)
			} else {
				line1 = o.local(
					fmt.Sprintf("Appended %s to %s:~/.ssh/authorized_keys", prettyPath(res.PublicKeyPath), target),
					fmt.Sprintf("已将 %s 追加到 %s:~/.ssh/authorized_keys", prettyPath(res.PublicKeyPath), target),
				)
			}
			line2 := o.local("Test login with key: ok", "密钥试登录：通过")
			if o.outTheme != nil {
				line1 = o.outTheme.SuccessText(line1)
				line2 = o.outTheme.SuccessText(line2)
			}
			_, err = fmt.Fprintf(stdout, "%s\n%s\n", line1, line2)
			return err
		},
	}
	copyCmd.Flags().StringVar(&copyKeyPath, "key", "", "Public key (.pub) path to install")
	copyCmd.Flags().BoolVar(&copyDry, "dry-run", false, "Preview without running ssh")
	copyCmd.Flags().StringVar(&copyTimeoutStr, "timeout", "15s", "SSH connect timeout (e.g. 15s)")

	root.AddCommand(genCmd, copyCmd)
	return root
}

func mapKeyError(o options, command string, err *sshkey.Error) *cmdError {
	if command == "" {
		command = "key"
	}
	switch err.Code {
	case "invalid_usage":
		return &cmdError{command: command, code: "invalid_usage", message: strings.TrimSpace(o.local("Invalid arguments", "参数无效") + " " + err.Detail), exitCode: exitInvalidUsage}
	case "tty_required":
		if err.Detail == "mintty" {
			return &cmdError{
				command: command,
				code:    "tty_required",
				message: o.local(
					`Cannot prompt for passphrase in Git Bash (mintty) / Cygwin; use Windows Terminal, run "winpty sshc ...", or pass --no-passphrase`,
					`无法在 Git Bash（mintty）或 Cygwin 中交互输入口令；请改用 Windows Terminal、执行 "winpty sshc ..." 或显式传入 --no-passphrase`,
				),
				exitCode: exitError,
			}
		}
		return &cmdError{
			command: command,
			code:    "tty_required",
			message: o.local(
				"Interactive terminal required to prompt for passphrase; pass --no-passphrase in non-interactive or JSON mode",
				"询问密钥口令需要交互终端；非交互或 JSON 模式下请显式传入 --no-passphrase",
			),
			exitCode: exitError,
		}
	case "host_not_found":
		return &cmdError{command: command, code: "host_not_found", message: strings.TrimSpace(o.local("Host not found", "找不到主机") + " " + err.Detail), exitCode: exitError}
	case "key_not_found":
		return &cmdError{
			command: command,
			code:    "key_not_found",
			message: o.local(
				fmt.Sprintf("No public key found for %s (run 'sshc key gen' or pass --key)", err.Detail),
				fmt.Sprintf("找不到 %s 可用的公钥（请运行 'sshc key gen' 或传入 --key）", err.Detail),
			),
			exitCode: exitError,
		}
	case "invalid_value":
		return &cmdError{command: command, code: "invalid_value", message: strings.TrimSpace(o.local("Invalid value", "值无效") + " " + err.Detail), exitCode: exitInvalidUsage}
	case "ambiguous_host":
		return &cmdError{command: command, code: "ambiguous_host", message: strings.TrimSpace(o.local("Multiple definitions for host", "主机存在多处定义") + " " + err.Detail), exitCode: exitError}
	case "multi_alias_block":
		return &cmdError{command: command, code: "multi_alias_block", message: strings.TrimSpace(o.local("Shared Host block (use --split or --all-aliases)", "多个别名共享主机块（请使用 --split 或 --all-aliases）") + " " + err.Detail), exitCode: exitError}
	case "file_exists":
		return &cmdError{command: command, code: "file_exists", message: strings.TrimSpace(o.local("Key file already exists:", "密钥文件已存在：") + " " + prettyPath(err.Detail)), exitCode: exitError}
	case "identity_conflict":
		return &cmdError{command: command, code: "identity_conflict", message: strings.TrimSpace(o.local("Host already defines IdentityFile (use --force to replace):", "主机已配置 IdentityFile（使用 --force 替换）：") + " " + err.Detail), exitCode: exitError}
	case "concurrent_modification":
		msg := o.local(
			fmt.Sprintf("Configuration changed concurrently (%s)", prettyPath(err.Detail)),
			fmt.Sprintf("配置文件在读取后已被外部修改（%s）", prettyPath(err.Detail)),
		)
		if err.KeyPath != "" {
			msg += o.local(
				fmt.Sprintf("; generated key kept at %s", prettyPath(err.KeyPath)),
				fmt.Sprintf("；已生成的密钥保留在 %s", prettyPath(err.KeyPath)),
			)
		}
		return &cmdError{command: command, code: "concurrent_modification", message: msg, exitCode: exitError}
	case "read_failed":
		if isPermissionErr(err, err.Detail) {
			return &cmdError{command: command, code: "read_failed", message: strings.TrimSpace(o.local("Permission denied reading file", "读取文件权限不足") + " " + prettyPath(err.Detail)), exitCode: exitError}
		}
		return &cmdError{command: command, code: "read_failed", message: strings.TrimSpace(o.local("Cannot read file", "无法读取文件") + " " + err.Detail), exitCode: exitError}
	case "write_failed":
		if isPermissionErr(err, err.Detail) {
			return &cmdError{command: command, code: "write_failed", message: strings.TrimSpace(o.local("Permission denied writing file", "写入文件权限不足") + " " + prettyPath(err.Detail)), exitCode: exitError}
		}
		return &cmdError{command: command, code: "write_failed", message: strings.TrimSpace(o.local("Cannot write file", "无法写入文件") + " " + err.Detail), exitCode: exitError}
	case "ssh_keygen_not_found":
		msg := o.local("System ssh-keygen not found in PATH", "在 PATH 中找不到系统 ssh-keygen")
		if runtime.GOOS == "windows" {
			msg += o.local(". Install OpenSSH Client in Optional features", "。请在可选功能中安装 OpenSSH 客户端")
		}
		return &cmdError{command: command, code: "ssh_keygen_not_found", message: msg, exitCode: exitToolNotFound}
	case "ssh_not_found":
		msg := o.local("System ssh not found in PATH", "在 PATH 中找不到系统 ssh")
		if runtime.GOOS == "windows" {
			msg += o.local(". Install OpenSSH Client in Optional features", "。请在可选功能中安装 OpenSSH 客户端")
		}
		return &cmdError{command: command, code: "ssh_not_found", message: msg, exitCode: exitToolNotFound}
	case "keygen_failed":
		return &cmdError{command: command, code: "keygen_failed", message: strings.TrimSpace(o.local("ssh-keygen failed:", "ssh-keygen 执行失败：") + " " + err.Detail), exitCode: exitError}
	case "key_copy_failed":
		return &cmdError{command: command, code: "key_copy_failed", message: strings.TrimSpace(o.local("Failed to install public key:", "部署公钥失败：") + " " + err.Detail), exitCode: exitError}
	case "test_login_failed":
		return &cmdError{
			command: command,
			code:    "test_login_failed",
			message: strings.TrimSpace(o.local(
				"Public key was installed, but verification login failed:",
				"公钥已部署，但密钥试登录失败：",
			) + " " + err.Detail),
			exitCode: exitError,
		}
	default:
		return &cmdError{command: command, code: "internal_error", message: err.Error(), exitCode: exitError}
	}
}
