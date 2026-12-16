package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/bestony/sshc/internal/deprecation"
	"github.com/bestony/sshc/internal/hosts"
	"github.com/bestony/sshc/internal/schema"
	"github.com/bestony/sshc/internal/settings"
	"github.com/bestony/sshc/internal/sshagent"
	sc "github.com/bestony/sshc/internal/sshconfig"
	"github.com/bestony/sshc/internal/sshkey"
	"github.com/bestony/sshc/internal/terminal"
	"github.com/spf13/cobra"
)

type keyHooks struct {
	runKeygen                  func(ctx context.Context, args []string, interactive bool, stdin io.Reader, stderr io.Writer) ([]byte, error)
	runSSH                     func(ctx context.Context, args []string, stdin io.Reader, interactiveStderr io.Writer) ([]byte, []byte, error)
	runRevokeSession           sshkey.RevokeSessionRunner
	lookPath                   func(string) (string, error)
	rotateNow                  func() time.Time
	onBeforeRotateConfigCommit func()
}

func keyCommand(
	o *options,
	stdout io.Writer,
	validate func(*cobra.Command) error,
	prober terminal.Prober,
	userHomeDir func() (string, error),
	hooks keyHooks,
	baseAgentOpts sshagent.ListOptions,
	extraLoadOpts []sc.LoadOption,
) *cobra.Command {
	root := &cobra.Command{
		Use:         "key",
		Short:       "List, generate, install, revoke, and rotate SSH keys (ssh-copy-id)",
		Annotations: map[string]string{"zh": "列出、生成、部署、撤销并轮换 SSH 密钥（含 ssh-copy-id）"},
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

	// key ls
	lsCmd := &cobra.Command{
		Use:   "ls",
		Short: "List local, configured, and agent SSH keys",
		Long: "List SSH keys from ~/.ssh, ssh_config IdentityFile directives, and running SSH agents (including 1Password) in read-only mode.\n" +
			"Computes SHA256 fingerprints matching ssh-keygen -lf without invoking ssh -G, executing Match exec, or prompting for passphrases.",
		Annotations: map[string]string{
			"zh": "列出本地、配置与 Agent 中的 SSH 密钥",
			"long_zh": "以只读方式合并列出 ~/.ssh 下的密钥对、ssh_config 中 IdentityFile 引用的密钥以及运行中的 SSH Agent（含 1Password）身份。\n" +
				"计算与 ssh-keygen -lf 一致的 SHA256 指纹，不调用 ssh -G、不执行 Match exec，也不提示输入口令。",
		},
		ValidArgsFunction: func(_ *cobra.Command, _ []string, _ string) ([]string, cobra.ShellCompDirective) {
			return nil, cobra.ShellCompDirectiveNoFileComp
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := validate(cmd); err != nil {
				var depErr *deprecation.DeprecatedOptionError
				if errors.As(err, &depErr) {
					return err
				}
				return &cmdError{
					command:  "key ls",
					code:     "invalid_usage",
					message:  err.Error(),
					exitCode: exitInvalidUsage,
				}
			}
			if len(args) != 0 {
				return &cmdError{
					command:  "key ls",
					code:     "invalid_usage",
					message:  fmt.Sprintf("%s: sshc key ls", o.local("Usage", "用法")),
					exitCode: exitInvalidUsage,
				}
			}

			tree, _, err := loadConfigTreeForCommand(o, "key ls", userHomeDir, extraLoadOpts)
			if err != nil {
				return err
			}
			evalCtx := evalContextForCommand(o, userHomeDir)
			home := o.homeDir()
			if home == "" {
				home = evalCtx.HomeDir
			}
			sshDir := ""
			if home != "" {
				sshDir = filepath.Join(home, ".ssh")
			}

			agentOpts := baseAgentOpts
			if agentOpts.TargetOS == "" {
				agentOpts.TargetOS = o.targetOS()
			}
			if agentOpts.Getenv == nil {
				agentOpts.Getenv = o.getenv
			}
			if agentOpts.UserHomeDir == nil {
				agentOpts.UserHomeDir = userHomeDir
			}

			res, err := sshkey.List(tree, sshkey.ListOptions{
				HomeDir:      home,
				SSHDir:       sshDir,
				TargetOS:     o.targetOS(),
				EvalCtx:      evalCtx,
				HasEvalCtx:   true,
				AgentOptions: agentOpts,
			})
			if err != nil {
				return err
			}

			missingDefault := isDefaultConfigMissing(o, tree)
			structuredWarns := formatKeyListWarnings(o, res.Warnings, home, missingDefault)
			if o.jsonMode() {
				return writeEnvelopeOK(stdout, o, "key ls", *res, structuredWarns)
			}

			if len(structuredWarns) > 0 {
				emitTextWarnings(cmd.ErrOrStderr(), o, structuredWarns)
			}
			return renderKeyListText(stdout, o, res, home)
		},
	}

	// key gen ALIAS [--type ed25519|rsa|ecdsa] [--out <path>] [--no-passphrase] [--dry-run] [--split] [--all-aliases] [--force] [--no-verify]
	var genType, genOut string
	var genNoPass, genDry, genSplit, genAllAliases, genForce, genNoVerify bool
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
				BackupKeep:   o.settings.Backup,
				RunKeygen:    hooks.runKeygen,
				Verify:       o.buildVerifyOptions(genNoVerify),
			})
			if err != nil {
				return err
			}

			verifyWarns := formatVerifyWarnings(*o, res.VerifyWarnings)
			if o.jsonMode() {
				return writeEnvelopeOK(stdout, o, "key gen", *res, verifyWarns)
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

			emitTextWarnings(cmd.ErrOrStderr(), o, verifyWarns)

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
	genCmd.Flags().BoolVar(&genNoVerify, "no-verify", false, noVerifyFlagUsage)

	// key copy [TARGET] [--key <pubkey>] [--bind [--split|--all-aliases] [--force] [--no-verify]] [--tag TAG]... [--group GROUP] [-p|--port PORT] [--dry-run] [--timeout 15s]
	var copyKeyPath, copyTimeoutStr, copyGroup, copyPortStr string
	var copyTags []string
	var copyBind, copySplit, copyAllAliases, copyForce, copyDry, copyNoVerify bool
	copyCmd := &cobra.Command{
		Use:   "copy [TARGET]",
		Short: "Install a public key to remote authorized_keys and test login (ssh-copy-id)",
		Long: "Install an OpenSSH public key into remote ~/.ssh/authorized_keys and verify login with public-key authentication (equivalent to ssh-copy-id across Windows, macOS, and Linux).\n" +
			"TARGET may be a configured host alias or an ad-hoc user@host destination (pass -p/--port without modifying ssh_config).\n" +
			"When a host has no IdentityFile configured and --key is omitted, falls back to ~/.ssh/id_ed25519.pub, ~/.ssh/id_ecdsa.pub, and ~/.ssh/id_rsa.pub in order; ssh_config is not modified unless --bind is specified.\n" +
			"Use --tag and/or --group to deploy sequentially across matching configured hosts.",
		Example: "sshc key copy db-main\nsshc key copy db-main --bind\nsshc key copy --tag prod --group work\nsshc key copy alice@10.0.0.5 -p 2222",
		Annotations: map[string]string{
			"zh": "将公钥部署到远端 authorized_keys 并验证登录（等同 ssh-copy-id）",
			"long_zh": "将 OpenSSH 公钥幂等追加到远端 ~/.ssh/authorized_keys，并以非交互公钥认证试登录一次验证生效（等同 ssh-copy-id，跨 Windows、macOS 与 Linux 可用）。\n" +
				"TARGET 可为配置中的主机别名，或不在配置中的临时 user@host 目标（支持 -p/--port 指定端口，绝不改写 ssh_config）。\n" +
				"当主机未配置 IdentityFile 且未传 --key 时，按 ~/.ssh/id_ed25519.pub、~/.ssh/id_ecdsa.pub、~/.ssh/id_rsa.pub 顺序选用首个存在的公钥；默认不修改 ssh_config，传入 --bind 才在安装验证成功后无损写入 IdentityFile。\n" +
				"可通过 --tag 和/或 --group 对匹配的配置主机逐台批量部署并报告结果。",
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := validate(cmd); err != nil {
				return err
			}
			flags := cmd.Flags()
			hasFilter := flags.Changed("tag") || flags.Changed("group")
			if len(args) > 1 {
				return &cmdError{
					command:  "key copy",
					code:     "invalid_usage",
					message:  fmt.Sprintf("%s: sshc key copy [TARGET] [--key PUBKEY] [--bind] [--tag TAG]... [--group GROUP] [-p PORT] [--dry-run] [--timeout 15s]", o.local("Usage", "用法")),
					exitCode: exitInvalidUsage,
				}
			}
			if len(args) == 1 && hasFilter {
				return &cmdError{
					command: "key copy",
					code:    "invalid_usage",
					message: o.local(
						"Explicit target cannot be combined with --tag or --group",
						"显式目标不能与 --tag 或 --group 同时使用",
					),
					exitCode: exitInvalidUsage,
				}
			}
			if len(args) == 0 && !hasFilter {
				return &cmdError{
					command:  "key copy",
					code:     "invalid_usage",
					message:  fmt.Sprintf("%s: sshc key copy [TARGET] [--key PUBKEY] [--bind] [--tag TAG]... [--group GROUP] [-p PORT] [--dry-run] [--timeout 15s]", o.local("Usage", "用法")),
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

			portOverride := 0
			if flags.Changed("port") {
				n, parseErr := strconv.Atoi(strings.TrimSpace(copyPortStr))
				if parseErr != nil || n < 1 || n > 65535 {
					return &cmdError{
						command: "key copy",
						code:    "invalid_value",
						message: o.local(
							fmt.Sprintf("Invalid --port value %q: expected an integer between 1 and 65535", copyPortStr),
							fmt.Sprintf("--port 的值无效 %q：需要 1 至 65535 之间的整数", copyPortStr),
						),
						exitCode: exitInvalidUsage,
					}
				}
				portOverride = n
			}

			for _, tag := range copyTags {
				if err := hosts.ValidateFilterTag(tag); err != nil {
					return &cmdError{
						command: "key copy",
						code:    "invalid_value",
						message: o.local(
							fmt.Sprintf("Invalid --tag value %q", tag),
							fmt.Sprintf("--tag 的值无效 %q", tag),
						),
						exitCode: exitInvalidUsage,
					}
				}
			}
			if flags.Changed("group") {
				if err := hosts.ValidateFilterGroup(copyGroup); err != nil {
					return &cmdError{
						command: "key copy",
						code:    "invalid_value",
						message: o.local(
							fmt.Sprintf("Invalid --group value %q", copyGroup),
							fmt.Sprintf("--group 的值无效 %q", copyGroup),
						),
						exitCode: exitInvalidUsage,
					}
				}
			}

			if (copySplit || copyAllAliases || copyForce) && !copyBind {
				return &cmdError{
					command: "key copy",
					code:    "invalid_usage",
					message: o.local(
						"--split, --all-aliases, and --force require --bind",
						"--split、--all-aliases 与 --force 仅配合 --bind 使用",
					),
					exitCode: exitInvalidUsage,
				}
			}
			if copyNoVerify && !copyBind {
				return &cmdError{
					command: "key copy",
					code:    "invalid_usage",
					message: o.local(
						"--no-verify requires --bind",
						"--no-verify 仅配合 --bind 使用",
					),
					exitCode: exitInvalidUsage,
				}
			}
			if copySplit && copyAllAliases {
				return &cmdError{
					command: "key copy",
					code:    "invalid_usage",
					message: o.local(
						"--split and --all-aliases cannot be used together",
						"--split 与 --all-aliases 不能同时使用",
					),
					exitCode: exitInvalidUsage,
				}
			}
			if copyBind && o.config != "" {
				return &cmdError{
					command:  "key copy",
					code:     "invalid_usage",
					message:  o.local("Custom SSH configuration is supported only for read-only commands and connections", "自定义 SSH 配置仅适用于只读命令和连接"),
					exitCode: exitInvalidUsage,
				}
			}

			tree, _, err := loadConfigTreeForCommand(o, "key copy", userHomeDir, nil)
			if err != nil {
				return err
			}
			evalCtx := evalContextForCommand(o, userHomeDir)
			home := o.homeDir()
			if home == "" {
				home = evalCtx.HomeDir
			}

			if hasFilter {
				batchRes, err := sshkey.CopyBatch(cmd.Context(), tree, evalCtx, sshkey.CopyBatchRequest{
					Tags:        copyTags,
					Group:       copyGroup,
					ConfigPath:  o.config,
					KeyPath:     copyKeyPath,
					Port:        portOverride,
					Bind:        copyBind,
					Split:       copySplit,
					AllAliases:  copyAllAliases,
					Force:       copyForce,
					DryRun:      copyDry,
					Timeout:     timeout,
					JSONMode:    o.jsonMode(),
					Stdin:       cmd.InOrStdin(),
					Stderr:      cmd.ErrOrStderr(),
					Prober:      prober,
					UserHomeDir: userHomeDir,
					BackupKeep:  o.settings.Backup,
					SSH:         o.settings.SSHSpec(),
					LookPath:    hooks.lookPath,
					ReloadTree: func() (*sc.ConfigTree, error) {
						t, _, loadErr := loadConfigTreeForCommand(o, "key copy", userHomeDir, nil)
						return t, loadErr
					},
					RunSSH: hooks.runSSH,
					Verify: o.buildVerifyOptions(copyNoVerify),
					FormatError: func(ke *sshkey.Error) string {
						return mapKeyError(*o, "key copy", ke).message
					},
					FormatVerifyError: func(verr error) (string, string, bool) {
						if ce, ok := mapVerifyError(*o, "key copy", verr); ok {
							return ce.code, ce.message, true
						}
						return "", "", false
					},
				})
				if err != nil {
					return err
				}
				batchRes.Results = schema.NonNilSlice(batchRes.Results)
				verifyWarns := formatVerifyWarnings(*o, batchRes.VerifyWarnings)
				if o.jsonMode() {
					if err := writeEnvelopeOK(stdout, o, "key copy", *batchRes, verifyWarns); err != nil {
						return err
					}
					if batchRes.Summary.Failed > 0 {
						return &silentExitError{code: exitError}
					}
					return nil
				}
				emitTextWarnings(cmd.ErrOrStderr(), o, verifyWarns)
				if err := renderKeyCopyBatchText(stdout, o, batchRes, home); err != nil {
					return err
				}
				if batchRes.Summary.Failed > 0 {
					return &silentExitError{code: exitError}
				}
				return nil
			}

			res, err := sshkey.Copy(cmd.Context(), tree, evalCtx, sshkey.CopyRequest{
				Alias:       args[0],
				Target:      args[0],
				ConfigPath:  o.config,
				KeyPath:     copyKeyPath,
				Port:        portOverride,
				Bind:        copyBind,
				Split:       copySplit,
				AllAliases:  copyAllAliases,
				Force:       copyForce,
				DryRun:      copyDry,
				Timeout:     timeout,
				JSONMode:    o.jsonMode(),
				Stdin:       cmd.InOrStdin(),
				Stderr:      cmd.ErrOrStderr(),
				Prober:      prober,
				UserHomeDir: userHomeDir,
				BackupKeep:  o.settings.Backup,
				SSH:         o.settings.SSHSpec(),
				LookPath:    hooks.lookPath,
				RunSSH:      hooks.runSSH,
				Verify:      o.buildVerifyOptions(copyNoVerify),
			})
			if err != nil {
				return err
			}

			verifyWarns := formatVerifyWarnings(*o, res.VerifyWarnings)
			if o.jsonMode() {
				return writeEnvelopeOK(stdout, o, "key copy", *res, verifyWarns)
			}

			emitTextWarnings(cmd.ErrOrStderr(), o, verifyWarns)
			return renderKeyCopySingleText(stdout, o, res, home)
		},
	}
	copyCmd.Flags().StringVar(&copyKeyPath, "key", "", "Public key (.pub) path to install")
	copyCmd.Flags().BoolVar(&copyBind, "bind", false, "Write IdentityFile to the configured host block after install and verification")
	copyCmd.Flags().BoolVar(&copySplit, "split", false, "Edit just this alias from a shared block (requires --bind)")
	copyCmd.Flags().BoolVar(&copyAllAliases, "all-aliases", false, "Edit the entire shared block (requires --bind)")
	copyCmd.Flags().BoolVar(&copyForce, "force", false, "Replace an existing IdentityFile on the host block (requires --bind)")
	copyCmd.Flags().BoolVar(&copyNoVerify, "no-verify", false, "Skip post-write ssh -G verification (requires --bind)")
	copyCmd.Flags().StringArrayVar(&copyTags, "tag", nil, "Copy key to configured hosts matching tag (repeatable, AND)")
	copyCmd.Flags().StringVar(&copyGroup, "group", "", "Copy key to configured hosts in group")
	copyCmd.Flags().StringVarP(&copyPortStr, "port", "p", "", "Override SSH port (1-65535) without modifying config")
	copyCmd.Flags().BoolVar(&copyDry, "dry-run", false, "Preview without running ssh or writing config")
	copyCmd.Flags().StringVar(&copyTimeoutStr, "timeout", "15s", "SSH connect timeout (e.g. 15s)")

	// key revoke (ALIAS | --tag TAG...) [--key <pubkey>] [--yes] [--force] [--dry-run] [--timeout 15s]
	var revokeTags []string
	var revokeKeyPath, revokeTimeoutStr string
	var revokeYes, revokeForce, revokeDry bool
	revokeCmd := &cobra.Command{
		Use:   "revoke [ALIAS]",
		Short: "Revoke a public key from remote authorized_keys",
		Long: "Remove matching public key entries from remote ~/.ssh/authorized_keys over system ssh.\n" +
			"Select either a single host ALIAS or one or more --tag filters (case-insensitive AND). " +
			"Only lines matching both key type and base64 key content are removed; other keys, comments, and 0600 permissions are preserved via atomic temp-file replacement. " +
			"Refuses to remove the key used for the current SSH connection unless --force is passed. Requires confirmation (interactive [y/N] or --yes in non-interactive/JSON mode).",
		Example: "sshc key revoke db-main\nsshc key revoke db-main --key ~/.ssh/old_ed25519.pub --yes\nsshc key revoke --tag prod --key ~/.ssh/old_ed25519.pub --yes\nsshc key revoke db-main --dry-run",
		Annotations: map[string]string{
			"zh": "从远端 authorized_keys 撤销公钥",
			"long_zh": "通过系统 ssh 从远端 ~/.ssh/authorized_keys 删除指定公钥。\n" +
				"支持指定单个主机别名或可重复 --tag 筛选（不区分大小写交集）；仅删除类型与 base64 内容均匹配的行，通过远端点前缀临时文件原子替换保留其他行、注释与 0600 权限。" +
				"若待删公钥正是本次连接所用密钥，需传入 --force 放行；修改远端文件前需要确认（非交互或 JSON 模式需 --yes）。",
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := validate(cmd); err != nil {
				return err
			}
			hasTagFlag := cmd.Flags().Changed("tag") || len(revokeTags) > 0
			if len(args) > 1 || (len(args) == 0 && !hasTagFlag) || (len(args) > 0 && hasTagFlag) {
				return &cmdError{
					command:  "key revoke",
					code:     "invalid_usage",
					message:  fmt.Sprintf("%s: sshc key revoke (ALIAS | --tag TAG...) [--key PUBKEY] [--yes] [--force] [--dry-run] [--timeout 15s]", o.local("Usage", "用法")),
					exitCode: exitInvalidUsage,
				}
			}
			timeout, err := time.ParseDuration(revokeTimeoutStr)
			if err != nil || timeout <= 0 {
				return &cmdError{
					command: "key revoke",
					code:    "invalid_value",
					message: o.local(
						fmt.Sprintf("Invalid --timeout value %q: expected a positive duration such as 15s", revokeTimeoutStr),
						fmt.Sprintf("--timeout 的值无效 %q：需要正时长（如 15s）", revokeTimeoutStr),
					),
					exitCode: exitInvalidUsage,
				}
			}
			for _, tag := range revokeTags {
				if strings.TrimSpace(tag) == "" || strings.Contains(tag, ",") || strings.IndexFunc(tag, unicode.IsControl) >= 0 {
					return &cmdError{
						command: "key revoke",
						code:    "invalid_value",
						message: o.local(
							fmt.Sprintf("Invalid --tag value %q: tag must be non-empty without commas or control characters", tag),
							fmt.Sprintf("--tag 的值无效 %q：标签不能为空，且不能包含逗号或控制字符", tag),
						),
						exitCode: exitInvalidUsage,
					}
				}
			}
			if cmd.Flags().Changed("key") && strings.TrimSpace(revokeKeyPath) == "" {
				return &cmdError{
					command: "key revoke",
					code:    "invalid_value",
					message: o.local(
						`Invalid --key value "": public key path must not be empty`,
						`--key 的值无效 ""：公钥路径不能为空`,
					),
					exitCode: exitInvalidUsage,
				}
			}

			tree, _, err := loadConfigTreeForCommand(o, "key revoke", userHomeDir, extraLoadOpts)
			if err != nil {
				return err
			}
			missingDefault := isDefaultConfigMissing(o, tree)
			evalCtx := evalContextForCommand(o, userHomeDir)
			home := o.homeDir()
			if home == "" {
				home = evalCtx.HomeDir
			}

			planReq := sshkey.RevokePlanRequest{
				KeyPath:     revokeKeyPath,
				KeyPathSet:  cmd.Flags().Changed("key"),
				UserHomeDir: userHomeDir,
			}
			if len(args) == 1 {
				planReq.Alias = args[0]
			} else {
				planReq.Tags = revokeTags
			}

			plan, err := sshkey.PlanRevoke(tree, evalCtx, planReq)
			if err != nil {
				var ke *sshkey.Error
				if errors.As(err, &ke) && ke.Code == "host_not_found" && missingDefault {
					return &cmdError{
						command:  "key revoke",
						code:     "host_not_found",
						message:  formatHostNotFoundWithMissingConfig(*o, ke.Detail),
						exitCode: exitError,
					}
				}
				return err
			}

			// 0 matching hosts under --tag: exit 0 without confirmation or ssh.
			if len(plan.Targets) == 0 {
				emptyRes := sshkey.RevokeResult{
					Changed: false,
					DryRun:  revokeDry,
					Results: []sshkey.RevokeHostResult{},
					Summary: sshkey.RevokeSummary{},
				}
				structuredWarns := formatKeyRevokeWarnings(o, plan.Warnings, home, missingDefault)
				if o.jsonMode() {
					return writeEnvelopeOK(stdout, o, "key revoke", emptyRes, structuredWarns)
				}
				emitTextWarnings(cmd.ErrOrStderr(), o, structuredWarns)
				_, err = fmt.Fprintln(stdout, o.local("No matching hosts", "没有匹配的主机"))
				return err
			}

			if revokeDry {
				res, execErr := sshkey.ExecuteRevoke(cmd.Context(), plan, sshkey.RevokeExecRequest{
					ConfigPath: o.config,
					Force:      revokeForce,
					DryRun:     true,
					Timeout:    timeout,
				})
				if execErr != nil {
					return execErr
				}
				structuredWarns := formatKeyRevokeWarnings(o, res.Warnings, home, false)
				if o.jsonMode() {
					return writeEnvelopeOK(stdout, o, "key revoke", *res, structuredWarns)
				}
				emitTextWarnings(cmd.ErrOrStderr(), o, structuredWarns)
				return renderKeyRevokeText(stdout, cmd.ErrOrStderr(), o, res, home)
			}

			if !revokeYes {
				stdin := cmd.InOrStdin()
				if o.jsonMode() || !(prober.IsTerminal(stdin) || prober.IsCygwinTerminal(stdin)) {
					return &cmdError{
						command:  "key revoke",
						code:     "confirmation_required",
						message:  o.local("Confirmation required: pass --yes in non-interactive or JSON mode", "需要确认：非交互或 JSON 模式下请传入 --yes"),
						exitCode: exitError,
					}
				}
				fmt.Fprint(cmd.ErrOrStderr(), formatKeyRevokeConfirmPrompt(o, plan.Targets, home))
				answer, readErr := bufio.NewReader(stdin).ReadString('\n')
				if readErr != nil || (!strings.EqualFold(strings.TrimSpace(answer), "y") && !strings.EqualFold(strings.TrimSpace(answer), "yes")) {
					_, err = fmt.Fprintln(stdout, o.local("Cancelled", "已取消"))
					return err
				}
			}

			res, err := sshkey.ExecuteRevoke(cmd.Context(), plan, sshkey.RevokeExecRequest{
				ConfigPath:  o.config,
				Force:       revokeForce,
				DryRun:      false,
				Timeout:     timeout,
				JSONMode:    o.jsonMode(),
				Stdin:       cmd.InOrStdin(),
				Prober:      prober,
				SSH:         o.settings.SSHSpec(),
				LookPath:    hooks.lookPath,
				UserHomeDir: userHomeDir,
				RunSession:  hooks.runRevokeSession,
			})
			if err != nil {
				return err
			}

			localizeKeyRevokeResults(o, res)
			structuredWarns := formatKeyRevokeWarnings(o, res.Warnings, home, false)
			exitCode := keyRevokeExitCode(res.Summary)

			if o.jsonMode() {
				if err := writeEnvelopeOK(stdout, o, "key revoke", *res, structuredWarns); err != nil {
					return err
				}
				if exitCode != exitOK {
					return &silentExitError{code: exitCode}
				}
				return nil
			}

			emitTextWarnings(cmd.ErrOrStderr(), o, structuredWarns)
			if err := renderKeyRevokeText(stdout, cmd.ErrOrStderr(), o, res, home); err != nil {
				return err
			}
			if exitCode != exitOK {
				return &silentExitError{code: exitCode}
			}
			return nil
		},
	}
	revokeCmd.Flags().StringArrayVar(&revokeTags, "tag", nil, "Filter hosts by tag (repeatable, AND; cannot be combined with ALIAS)")
	revokeCmd.Flags().StringVar(&revokeKeyPath, "key", "", "Public key (.pub) path to revoke (default: host's first IdentityFile .pub)")
	revokeCmd.Flags().BoolVar(&revokeYes, "yes", false, "Confirm remote modification without prompting (required in non-interactive/JSON mode)")
	revokeCmd.Flags().BoolVar(&revokeForce, "force", false, "Allow revoking the public key used by the current SSH connection")
	revokeCmd.Flags().BoolVar(&revokeDry, "dry-run", false, "Preview without running ssh")
	revokeCmd.Flags().StringVar(&revokeTimeoutStr, "timeout", "15s", "SSH connect timeout (e.g. 15s)")

	// key rotate ALIAS [--type ed25519|rsa|ecdsa] [--out <path>] [--no-passphrase] [--yes] [--dry-run] [--split] [--no-verify] [--timeout 15s]
	var rotateType, rotateOut, rotateTimeoutStr string
	var rotateNoPass, rotateYes, rotateDry, rotateSplit, rotateNoVerify bool
	rotateCmd := &cobra.Command{
		Use:   "rotate ALIAS",
		Short: "Rotate a host's SSH key safely without locking yourself out",
		Long: "Safely rotate the SSH key of a single configured host in four ordered steps:\n" +
			"  1. gen    - generate a new key pair (default ~/.ssh/id_<alias>_<YYYYMMDD>, ed25519) via ssh-keygen\n" +
			"  2. copy   - install the new public key to remote ~/.ssh/authorized_keys and verify login with the new key\n" +
			"  3. config - losslessly update the host's IdentityFile in ssh_config (saving a backup under $XDG_STATE_HOME/sshc/backups)\n" +
			"  4. revoke - connect using the new key and atomically remove the old public key from remote authorized_keys\n\n" +
			"If any step fails, rotation stops immediately without reverting completed steps, keeping the old key working (or both keys working after config update) and printing where it stopped and how to continue. " +
			"Local old private keys are never deleted; if other configured hosts still use the old key, only ALIAS is updated and those hosts are listed. " +
			"Requires confirmation (interactive [y/N] or --yes in non-interactive/JSON mode) and follows the same passphrase rules as key gen.",
		Example: "sshc key rotate db-main\nsshc key rotate db-main --type rsa --out ~/.ssh/id_db_new --no-passphrase --yes\nsshc key rotate db-main --dry-run\nsshc key rotate web-1 --split --no-passphrase --yes",
		Annotations: map[string]string{
			"zh": "安全轮换单台主机的 SSH 密钥（中途出错不自锁）",
			"long_zh": "按固定安全顺序用一条命令轮换单台配置主机的 SSH 密钥：\n" +
				"  1. gen    - 通过 ssh-keygen 生成新密钥对（默认 ~/.ssh/id_<别名>_<YYYYMMDD>，类型 ed25519）\n" +
				"  2. copy   - 将新公钥幂等装入远端 ~/.ssh/authorized_keys 并强制用新钥试登录验证\n" +
				"  3. config - 无损替换目标主机的 IdentityFile（备份存至 $XDG_STATE_HOME/sshc/backups）\n" +
				"  4. revoke - 强制用新钥登录并从远端 authorized_keys 原子撤销旧公钥\n\n" +
				"任一步失败立即中止且不撤回已完成步骤，始终保证旧钥仍可登录（更新配置后新旧两钥均可登录），并输出停在哪一步与具体续作命令。" +
				"本地旧私钥绝不删除，仅提示保留路径；若旧钥还被其他主机共用，只替换当前主机并列出其余主机。" +
				"修改远端与本地文件前需确认（非交互或 JSON 须传 --yes），口令规则与 key gen 一致。",
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := validate(cmd); err != nil {
				return err
			}
			if o.config != "" {
				return &cmdError{
					command:  "key rotate",
					code:     "invalid_usage",
					message:  o.local("Custom SSH configuration is supported only for read-only commands and connections", "自定义 SSH 配置仅适用于只读命令和连接"),
					exitCode: exitInvalidUsage,
				}
			}
			if len(args) != 1 {
				return &cmdError{
					command:  "key rotate",
					code:     "invalid_usage",
					message:  fmt.Sprintf("%s: sshc key rotate ALIAS [--type ed25519|rsa|ecdsa] [--out PATH] [--no-passphrase] [--yes] [--dry-run] [--split] [--timeout 15s]", o.local("Usage", "用法")),
					exitCode: exitInvalidUsage,
				}
			}
			timeout, err := time.ParseDuration(rotateTimeoutStr)
			if err != nil || timeout <= 0 {
				return &cmdError{
					command: "key rotate",
					code:    "invalid_value",
					message: o.local(
						fmt.Sprintf("Invalid --timeout value %q: expected a positive duration such as 15s", rotateTimeoutStr),
						fmt.Sprintf("--timeout 的值无效 %q：需要正时长（如 15s）", rotateTimeoutStr),
					),
					exitCode: exitInvalidUsage,
				}
			}

			tree, _, err := loadConfigTreeForCommand(o, "key rotate", userHomeDir, nil)
			if err != nil {
				return err
			}
			missingDefault := isDefaultConfigMissing(o, tree)
			evalCtx := evalContextForCommand(o, userHomeDir)
			home := o.homeDir()
			if home == "" {
				home = evalCtx.HomeDir
			}

			plan, err := sshkey.PlanRotate(tree, evalCtx, sshkey.RotatePlanRequest{
				Alias:        args[0],
				Type:         rotateType,
				Out:          rotateOut,
				OutSet:       cmd.Flags().Changed("out"),
				NoPassphrase: rotateNoPass,
				Split:        rotateSplit,
				TargetOS:     o.targetOS(),
				UserHomeDir:  userHomeDir,
				BackupKeep:   o.settings.Backup,
				Now:          hooks.rotateNow,
			})
			if err != nil {
				var ke *sshkey.Error
				if errors.As(err, &ke) && ke.Code == "host_not_found" && missingDefault {
					return &cmdError{
						command:  "key rotate",
						code:     "host_not_found",
						message:  formatHostNotFoundWithMissingConfig(*o, ke.Detail),
						exitCode: exitError,
					}
				}
				return err
			}

			if rotateDry {
				res, execErr := sshkey.ExecuteRotate(cmd.Context(), plan, sshkey.RotateExecRequest{
					NoPassphrase: rotateNoPass,
					DryRun:       true,
					Timeout:      timeout,
				})
				if execErr != nil {
					return execErr
				}
				res.OtherHosts = schema.NonNilSlice(res.OtherHosts)
				res.ContinueCommands = schema.NonNilSlice(res.ContinueCommands)
				res.Steps = schema.NonNilSlice(res.Steps)
				if o.jsonMode() {
					return writeEnvelopeOK(stdout, o, "key rotate", *res, nil)
				}
				return renderKeyRotateDryRunText(stdout, o, res, home)
			}

			stdin := cmd.InOrStdin()
			// Reject mintty before prompting when interactive passphrase entry would be impossible.
			if !rotateNoPass && !o.jsonMode() && !prober.IsTerminal(stdin) && prober.IsCygwinTerminal(stdin) {
				return &sshkey.Error{Code: "tty_required", Detail: "mintty"}
			}

			if !rotateYes {
				if o.jsonMode() || !(prober.IsTerminal(stdin) || prober.IsCygwinTerminal(stdin)) {
					return &cmdError{
						command:  "key rotate",
						code:     "confirmation_required",
						message:  o.local("Confirmation required: pass --yes in non-interactive or JSON mode", "需要确认：非交互或 JSON 模式下请传入 --yes"),
						exitCode: exitError,
					}
				}
				fmt.Fprint(cmd.ErrOrStderr(), formatKeyRotateConfirmPrompt(o, plan, home))
				answer, readErr := bufio.NewReader(stdin).ReadString('\n')
				trimmed := strings.TrimSpace(answer)
				if (readErr != nil && !errors.Is(readErr, io.EOF)) || (!strings.EqualFold(trimmed, "y") && !strings.EqualFold(trimmed, "yes")) {
					_, err = fmt.Fprintln(stdout, o.local("Cancelled", "已取消"))
					return err
				}
			}

			if !rotateNoPass {
				if o.jsonMode() {
					return &sshkey.Error{Code: "tty_required", Detail: "not_tty"}
				}
				if !prober.IsTerminal(stdin) {
					if prober.IsCygwinTerminal(stdin) {
						return &sshkey.Error{Code: "tty_required", Detail: "mintty"}
					}
					return &sshkey.Error{Code: "tty_required", Detail: "not_tty"}
				}
			}

			// Check required OpenSSH binaries before step 1 so a missing ssh binary never leaves an unused new key behind.
			lp := hooks.lookPath
			if lp == nil {
				lp = exec.LookPath
			}
			if hooks.runKeygen == nil {
				if _, lpErr := lp("ssh-keygen"); lpErr != nil {
					if errors.Is(lpErr, exec.ErrNotFound) {
						return &sshkey.Error{Code: "ssh_keygen_not_found", Detail: "ssh-keygen", Err: lpErr}
					}
					return &sshkey.Error{Code: "read_failed", Detail: lpErr.Error(), Err: lpErr}
				}
			}
			if hooks.runSSH == nil || hooks.runRevokeSession == nil {
				if _, sshErr := settings.ResolveSSH(o.settings.SSHSpec(), settings.ResolveSSHOptions{
					LookPath:    hooks.lookPath,
					UserHomeDir: userHomeDir,
				}); sshErr != nil {
					var nfe *settings.SSHNotFoundError
					if errors.As(sshErr, &nfe) {
						return &sshkey.Error{Code: "ssh_not_found", Detail: nfe.Spec.Normalized().Value, Err: nfe}
					}
					return &sshkey.Error{Code: "read_failed", Detail: sshErr.Error(), Err: sshErr}
				}
			}

			res, execErr := sshkey.ExecuteRotate(cmd.Context(), plan, sshkey.RotateExecRequest{
				NoPassphrase:         rotateNoPass,
				DryRun:               false,
				Timeout:              timeout,
				JSONMode:             o.jsonMode(),
				Stdin:                stdin,
				Stderr:               cmd.ErrOrStderr(),
				Prober:               prober,
				SSH:                  o.settings.SSHSpec(),
				LookPath:             hooks.lookPath,
				UserHomeDir:          userHomeDir,
				RunKeygen:            hooks.runKeygen,
				RunSSH:               hooks.runSSH,
				RunRevokeSession:     hooks.runRevokeSession,
				OnBeforeConfigCommit: hooks.onBeforeRotateConfigCommit,
				Verify:               o.buildVerifyOptions(rotateNoVerify),
			})
			var verifyWarnings []WarningItem
			if res != nil {
				res.OtherHosts = schema.NonNilSlice(res.OtherHosts)
				res.ContinueCommands = schema.NonNilSlice(res.ContinueCommands)
				res.Steps = schema.NonNilSlice(res.Steps)
				verifyWarnings = formatVerifyWarnings(*o, res.VerifyWarnings)
			}
			if execErr != nil {
				var mapped *cmdError
				if ve, ok := mapVerifyError(*o, "key rotate", execErr); ok {
					mapped = ve
				} else {
					var ke *sshkey.Error
					if !errors.As(execErr, &ke) {
						ke = &sshkey.Error{Code: "internal_error", Detail: execErr.Error(), Err: execErr}
					}
					mapped = mapKeyError(*o, "key rotate", ke)
				}
				if res != nil && res.StoppedAt != nil {
					hint := localizeKeyRotateContinueHint(o, res, home)
					res.ContinueHint = &hint
					if o.jsonMode() {
						if wErr := writeEnvelopeErrorWithData(stdout, o, "key rotate", *res, mapped.code, mapped.message, verifyWarnings); wErr != nil {
							return wErr
						}
						return &silentExitError{code: mapped.exitCode}
					}
					emitTextWarnings(cmd.ErrOrStderr(), o, verifyWarnings)
					if wErr := renderKeyRotateFailureText(cmd.ErrOrStderr(), o, res, mapped.message, home); wErr != nil {
						return wErr
					}
					return &silentExitError{code: mapped.exitCode}
				}
				return mapped
			}

			if o.jsonMode() {
				return writeEnvelopeOK(stdout, o, "key rotate", *res, verifyWarnings)
			}
			emitTextWarnings(cmd.ErrOrStderr(), o, verifyWarnings)
			return renderKeyRotateSuccessText(stdout, o, res, home)
		},
	}
	rotateCmd.Flags().StringVar(&rotateType, "type", "ed25519", "New key algorithm (ed25519, rsa, ecdsa)")
	rotateCmd.Flags().StringVar(&rotateOut, "out", "", "Output new private key path (default ~/.ssh/id_<alias>_<YYYYMMDD>)")
	rotateCmd.Flags().BoolVar(&rotateNoPass, "no-passphrase", false, "Generate new key with empty passphrase (required in non-interactive/JSON mode)")
	rotateCmd.Flags().BoolVar(&rotateYes, "yes", false, "Confirm remote and config modifications without prompting (required in non-interactive/JSON mode)")
	rotateCmd.Flags().BoolVar(&rotateDry, "dry-run", false, "Preview rotation plan without generating files, editing config, or connecting")
	rotateCmd.Flags().BoolVar(&rotateSplit, "split", false, "Split and rotate only this alias from a shared multi-alias Host block")
	rotateCmd.Flags().BoolVar(&rotateNoVerify, "no-verify", false, noVerifyFlagUsage)
	rotateCmd.Flags().StringVar(&rotateTimeoutStr, "timeout", "15s", "SSH connect timeout (e.g. 15s)")

	root.AddCommand(lsCmd, genCmd, copyCmd, revokeCmd, rotateCmd)
	return root
}

func formatCopyTarget(user, host string, port int) string {
	target := host
	if user != "" {
		target = fmt.Sprintf("%s@%s", user, host)
	}
	if port > 0 && port != 22 {
		target = fmt.Sprintf("%s:%d", target, port)
	}
	return target
}

func renderKeyCopySingleText(stdout io.Writer, o *options, res *sshkey.CopyResult, home string) error {
	target := formatCopyTarget(res.User, res.Host, res.Port)
	pubDisplay := prettyPathWithHome(res.PublicKeyPath, home)

	if res.KeySource == sshkey.KeySourceDefault {
		fmt.Fprintf(stdout, "%s\n", o.local(
			fmt.Sprintf("Using default key %s", pubDisplay),
			fmt.Sprintf("使用默认公钥 %s", pubDisplay),
		))
	}

	if res.DryRun {
		fmt.Fprintf(stdout, "%s\n", o.local(
			fmt.Sprintf("Would install %s (%s) to %s:~/.ssh/authorized_keys", pubDisplay, res.Fingerprint, target),
			fmt.Sprintf("将安装公钥 %s（%s）到 %s:~/.ssh/authorized_keys", pubDisplay, res.Fingerprint, target),
		))
		if res.Diff != "" {
			emitUnifiedDiff(stdout, o, res.Diff)
		}
		_, err := fmt.Fprintln(stdout, o.local("Dry run, nothing executed", "预览完成，未执行远端操作"))
		return err
	}

	var line1 string
	if res.AlreadyPresent {
		line1 = o.local(
			fmt.Sprintf("Public key %s is already present in %s:~/.ssh/authorized_keys", pubDisplay, target),
			fmt.Sprintf("公钥 %s 已存在于 %s:~/.ssh/authorized_keys", pubDisplay, target),
		)
	} else {
		line1 = o.local(
			fmt.Sprintf("Appended %s to %s:~/.ssh/authorized_keys", pubDisplay, target),
			fmt.Sprintf("已将 %s 追加到 %s:~/.ssh/authorized_keys", pubDisplay, target),
		)
	}
	line2 := o.local("Test login with key: ok", "密钥试登录：通过")
	if o.outTheme != nil {
		line1 = o.outTheme.SuccessText(line1)
		line2 = o.outTheme.SuccessText(line2)
	}
	if _, err := fmt.Fprintf(stdout, "%s\n%s\n", line1, line2); err != nil {
		return err
	}
	if res.Bound {
		var bindLine string
		if res.BindChanged {
			bindLine = o.local(
				fmt.Sprintf("Bound IdentityFile for %s", res.Alias),
				fmt.Sprintf("已为主机 %s 写入 IdentityFile", res.Alias),
			)
		} else {
			bindLine = o.local(
				fmt.Sprintf("IdentityFile already bound for %s", res.Alias),
				fmt.Sprintf("主机 %s 已绑定该 IdentityFile", res.Alias),
			)
		}
		if o.outTheme != nil {
			bindLine = o.outTheme.SuccessText(bindLine)
		}
		if _, err := fmt.Fprintln(stdout, bindLine); err != nil {
			return err
		}
	}
	return nil
}

func renderKeyCopyBatchText(stdout io.Writer, o *options, res *sshkey.CopyBatchResult, home string) error {
	for _, item := range res.Results {
		target := formatCopyTarget(item.User, item.Host, item.Port)
		aliasLabel := item.Alias
		if o.outTheme != nil {
			aliasLabel = o.outTheme.Alias(item.Alias)
		}
		if !item.OK {
			errMsg := ""
			if item.Error != nil {
				errMsg = item.Error.Message
			}
			status := o.local("failed", "失败")
			if item.Error != nil && item.Error.Code == "unreachable" {
				status = o.local("unreachable", "不可达")
			}
			line := fmt.Sprintf("%s (%s): %s - %s", aliasLabel, target, status, errMsg)
			if o.outTheme != nil {
				line = o.outTheme.ErrorText(fmt.Sprintf("%s (%s): %s - %s", item.Alias, target, status, errMsg))
			}
			if _, err := fmt.Fprintln(stdout, line); err != nil {
				return err
			}
			continue
		}

		pubDisplay := prettyPathWithHome(item.PublicKeyPath, home)
		keyDesc := pubDisplay
		if item.KeySource == sshkey.KeySourceDefault {
			keyDesc = o.local(
				fmt.Sprintf("%s (default)", pubDisplay),
				fmt.Sprintf("%s（默认）", pubDisplay),
			)
		}

		var detail string
		switch {
		case item.DryRun:
			detail = o.local(
				fmt.Sprintf("would install %s", keyDesc),
				fmt.Sprintf("将安装 %s", keyDesc),
			)
		case item.AlreadyPresent:
			detail = o.local(
				fmt.Sprintf("already present (%s), test login: ok", keyDesc),
				fmt.Sprintf("已存在（%s），试登录：通过", keyDesc),
			)
		default:
			detail = o.local(
				fmt.Sprintf("installed %s, test login: ok", keyDesc),
				fmt.Sprintf("已安装 %s，试登录：通过", keyDesc),
			)
		}
		if item.Bound {
			if item.BindChanged {
				detail += o.local(", bound IdentityFile", "，已写入 IdentityFile")
			} else {
				detail += o.local(", IdentityFile already bound", "，IdentityFile 已绑定")
			}
		}

		line := fmt.Sprintf("%s (%s): %s", aliasLabel, target, detail)
		if !item.DryRun && o.outTheme != nil {
			line = o.outTheme.SuccessText(fmt.Sprintf("%s (%s): %s", item.Alias, target, detail))
		}
		if _, err := fmt.Fprintln(stdout, line); err != nil {
			return err
		}
		if item.DryRun && item.Diff != "" {
			emitUnifiedDiff(stdout, o, item.Diff)
		}
	}

	var summaryLine string
	switch {
	case len(res.Results) > 0 && res.Results[0].DryRun && res.Summary.Failed == 0:
		summaryLine = o.local(
			fmt.Sprintf("Dry run: %d host(s) planned, nothing executed", res.Summary.Total),
			fmt.Sprintf("预览完成：共计划 %d 台主机，未执行远端操作", res.Summary.Total),
		)
	case res.Summary.Failed > 0:
		if res.Summary.Unreachable > 0 {
			summaryLine = o.local(
				fmt.Sprintf("%d of %d succeeded, %d failed (%d unreachable)", res.Summary.Succeeded, res.Summary.Total, res.Summary.Failed, res.Summary.Unreachable),
				fmt.Sprintf("共 %d 台：%d 台成功，%d 台失败（%d 台不可达）", res.Summary.Total, res.Summary.Succeeded, res.Summary.Failed, res.Summary.Unreachable),
			)
		} else {
			summaryLine = o.local(
				fmt.Sprintf("%d of %d succeeded, %d failed", res.Summary.Succeeded, res.Summary.Total, res.Summary.Failed),
				fmt.Sprintf("共 %d 台：%d 台成功，%d 台失败", res.Summary.Total, res.Summary.Succeeded, res.Summary.Failed),
			)
		}
	default:
		summaryLine = o.local(
			fmt.Sprintf("%d of %d succeeded", res.Summary.Succeeded, res.Summary.Total),
			fmt.Sprintf("%d 台全部成功", res.Summary.Total),
		)
	}
	_, err := fmt.Fprintln(stdout, summaryLine)
	return err
}

func formatKeyListWarnings(o *options, warnings []sshkey.ListWarning, home string, missingDefault bool) []WarningItem {
	out := make([]WarningItem, 0, len(warnings)+1)
	if missingDefault {
		out = append(out, configMissingWarning(*o))
	}
	for _, w := range warnings {
		var msg string
		switch w.Code {
		case sshkey.CodeMissingIdentityFile:
			p := prettyPathWithHome(w.Target, home)
			if w.Detail != "" {
				msg = o.local(
					fmt.Sprintf("IdentityFile %s does not exist (used by %s)", p, w.Detail),
					fmt.Sprintf("IdentityFile %s 不存在（被 %s 引用）", p, w.Detail),
				)
			} else {
				msg = o.local(
					fmt.Sprintf("IdentityFile %s does not exist", p),
					fmt.Sprintf("IdentityFile %s 不存在", p),
				)
			}
		case "agent_permission_denied":
			label := keyAgentDisplayName(o, w.Target)
			msg = o.local(
				fmt.Sprintf("Permission denied connecting to %s SSH agent; listing remaining keys", label),
				fmt.Sprintf("连接 %s SSH Agent 权限不足，其余密钥照常列出", label),
			)
		case "agent_unavailable":
			if w.Target == "" {
				msg = o.local(
					"Cannot connect to a running SSH agent; listing local and configured keys only",
					"无法连接到运行中的 SSH Agent，仅列出本地与配置中的密钥",
				)
			} else {
				label := keyAgentDisplayName(o, w.Target)
				msg = o.local(
					fmt.Sprintf("Cannot connect to %s SSH agent; listing remaining keys", label),
					fmt.Sprintf("无法连接 %s SSH Agent，其余密钥照常列出", label),
				)
			}
		case "key_unreadable":
			p := prettyPathWithHome(w.Target, home)
			msg = o.local(
				fmt.Sprintf("Cannot read or parse SSH key %s: %s", p, w.Detail),
				fmt.Sprintf("无法读取或解析 SSH 密钥 %s：%s", p, w.Detail),
			)
		case "windows_shared_pipe":
			msg = o.local(
				fmt.Sprintf("Windows built-in ssh-agent service and 1Password share %s; only one can run at a time", w.Detail),
				fmt.Sprintf("Windows 内置 ssh-agent 服务与 1Password 共用命名管道 %s，同一时间只能运行其一", w.Detail),
			)
		default:
			msg = strings.TrimSpace(w.Detail)
			if msg == "" {
				msg = w.Code
			}
		}
		out = append(out, WarningItem{Code: w.Code, Message: msg})
	}
	return out
}

func keyAgentDisplayName(o *options, name string) string {
	switch name {
	case sshagent.AgentSystem:
		return o.local("system", "系统")
	case sshagent.Agent1Password:
		return "1Password"
	default:
		return name
	}
}

func renderKeyListText(w io.Writer, o *options, res *sshkey.ListResult, home string) error {
	if res == nil || len(res.Keys) == 0 {
		_, err := fmt.Fprintln(w, o.local("No SSH keys found", "未找到 SSH 密钥"))
		return err
	}

	pathHead := o.local("PATH", "路径")
	typeHead := o.local("TYPE", "类型")
	fpHead := o.local("FINGERPRINT", "指纹")
	usedHead := o.local("USED BY", "使用主机")
	agentHead := o.local("AGENT", "代理")
	statusHead := o.local("STATUS", "状态")

	pathW := displayWidth(pathHead)
	typeW := displayWidth(typeHead)
	fpW := displayWidth(fpHead)
	usedW := displayWidth(usedHead)
	agentW := displayWidth(agentHead)

	type row struct {
		path, typ, fp, used, agent, status string
		rawStatus                          sshkey.KeyStatus
		passphraseReq, unreadable          bool
	}
	rows := make([]row, len(res.Keys))
	for i, k := range res.Keys {
		p := ""
		if k.Path != nil {
			p = prettyPathWithHome(*k.Path, home)
		} else if len(k.AgentNames) > 0 {
			p = fmt.Sprintf("%s (%s)", o.local("agent", "代理"), strings.Join(k.AgentNames, ", "))
		} else {
			p = o.local("agent", "代理")
		}

		typ := "-"
		if k.Type != nil && k.Bits != nil {
			typ = fmt.Sprintf("%s %d", *k.Type, *k.Bits)
		} else if k.Type != nil {
			typ = *k.Type
		}

		fp := "-"
		switch {
		case k.Fingerprint != nil:
			fp = *k.Fingerprint
		case k.PassphraseRequired:
			fp = o.local("passphrase required", "需要口令")
		case k.Unreadable:
			fp = o.local("unreadable", "不可读")
		}

		used := "-"
		if len(k.UsedBy) > 0 {
			used = strings.Join(k.UsedBy, ", ")
		}

		ag := "-"
		if k.InAgent {
			if len(k.AgentNames) > 0 {
				ag = strings.Join(k.AgentNames, ",")
			} else {
				ag = o.local("yes", "是")
			}
		}

		var st string
		switch k.Status {
		case sshkey.KeyStatusMissing:
			st = o.local("missing", "缺失")
		case sshkey.KeyStatusUnused:
			st = o.local("unused", "未使用")
		case sshkey.KeyStatusInUse:
			st = o.local("in use", "使用中")
		case sshkey.KeyStatusAgent:
			st = o.local("agent", "代理")
		default:
			st = string(k.Status)
		}

		rows[i] = row{
			path:          p,
			typ:           typ,
			fp:            fp,
			used:          used,
			agent:         ag,
			status:        st,
			rawStatus:     k.Status,
			passphraseReq: k.PassphraseRequired,
			unreadable:    k.Unreadable,
		}
		pathW = max(pathW, displayWidth(p))
		typeW = max(typeW, displayWidth(typ))
		fpW = max(fpW, displayWidth(fp))
		usedW = max(usedW, displayWidth(used))
		agentW = max(agentW, displayWidth(ag))
	}

	pad := func(s string, width int) string {
		gap := max(width-displayWidth(s), 0)
		return s + strings.Repeat(" ", gap)
	}

	fmt.Fprintf(w, "%s  %s  %s  %s  %s  %s\n",
		pad(pathHead, pathW),
		pad(typeHead, typeW),
		pad(fpHead, fpW),
		pad(usedHead, usedW),
		pad(agentHead, agentW),
		statusHead,
	)

	for _, r := range rows {
		fpCell := pad(r.fp, fpW)
		stCell := r.status
		if o.outTheme != nil && o.outTheme.Enabled() {
			if r.passphraseReq || r.unreadable {
				fpCell = o.outTheme.Render(o.outTheme.Warning, r.fp) + strings.Repeat(" ", max(fpW-displayWidth(r.fp), 0))
			}
			switch r.rawStatus {
			case sshkey.KeyStatusMissing:
				stCell = o.outTheme.Render(o.outTheme.Error, r.status)
			case sshkey.KeyStatusUnused:
				stCell = o.outTheme.Render(o.outTheme.Warning, r.status)
			case sshkey.KeyStatusInUse:
				stCell = o.outTheme.Render(o.outTheme.Success, r.status)
			case sshkey.KeyStatusAgent:
				stCell = o.outTheme.Render(o.outTheme.Source, r.status)
			}
		}
		fmt.Fprintf(w, "%s  %s  %s  %s  %s  %s\n",
			pad(r.path, pathW),
			pad(r.typ, typeW),
			fpCell,
			pad(r.used, usedW),
			pad(r.agent, agentW),
			stCell,
		)
	}
	return nil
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
		if err.Detail == "no_matching_hosts" {
			return &cmdError{
				command: command,
				code:    "host_not_found",
				message: o.local(
					"No hosts match the specified --tag/--group filter",
					"没有符合指定 --tag/--group 筛选条件的主机",
				),
				exitCode: exitError,
			}
		}
		return &cmdError{command: command, code: "host_not_found", message: strings.TrimSpace(o.local("Host not found", "找不到主机") + " " + err.Detail), exitCode: exitError}
	case "key_not_found":
		if command == "key rotate" {
			return &cmdError{
				command: command,
				code:    "key_not_found",
				message: o.local(
					fmt.Sprintf("No configured IdentityFile public key (.pub) found for %s (configure IdentityFile or run 'sshc key gen')", err.Detail),
					fmt.Sprintf("主机 %s 未配置可用的 IdentityFile 公钥（.pub）（请先配置 IdentityFile 或运行 'sshc key gen'）", err.Detail),
				),
				exitCode: exitError,
			}
		}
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
		if command == "key rotate" {
			return &cmdError{command: command, code: "multi_alias_block", message: strings.TrimSpace(o.local("Shared Host block (pass --split to rotate only this alias)", "多个别名共享主机块（请传入 --split 仅轮换此别名）") + " " + err.Detail), exitCode: exitError}
		}
		return &cmdError{command: command, code: "multi_alias_block", message: strings.TrimSpace(o.local("Shared Host block (use --split or --all-aliases)", "多个别名共享主机块（请使用 --split 或 --all-aliases）") + " " + err.Detail), exitCode: exitError}
	case "file_exists":
		if command == "key rotate" {
			return &cmdError{
				command: command,
				code:    "file_exists",
				message: o.local(
					fmt.Sprintf("Key file already exists: %s (pass --out to specify another path)", prettyPath(err.Detail)),
					fmt.Sprintf("密钥文件已存在：%s（请传入 --out 指定其他路径）", prettyPath(err.Detail)),
				),
				exitCode: exitError,
			}
		}
		return &cmdError{command: command, code: "file_exists", message: strings.TrimSpace(o.local("Key file already exists:", "密钥文件已存在：") + " " + prettyPath(err.Detail)), exitCode: exitError}
	case "identity_conflict":
		return &cmdError{command: command, code: "identity_conflict", message: strings.TrimSpace(o.local("Host already defines IdentityFile (use --force to replace):", "主机已配置 IdentityFile（使用 --force 替换）：") + " " + err.Detail), exitCode: exitError}
	case "concurrent_modification":
		msg := o.local(
			fmt.Sprintf("Configuration changed concurrently (%s)", prettyPathWithHome(err.Detail, o.homeDir())),
			fmt.Sprintf("配置文件在读取后已被外部修改（%s）", prettyPathWithHome(err.Detail, o.homeDir())),
		)
		if err.KeyPath != "" {
			switch command {
			case "key copy":
				msg += o.local(
					fmt.Sprintf("; public key %s was installed remotely, but local ssh_config was not modified", prettyPathWithHome(err.KeyPath, o.homeDir())),
					fmt.Sprintf("；公钥 %s 已部署到远端，但本地 ssh_config 未修改", prettyPathWithHome(err.KeyPath, o.homeDir())),
				)
			case "key rotate":
				msg += o.local(
					fmt.Sprintf("; new key kept at %s and installed remotely, but local ssh_config was not modified", prettyPathWithHome(err.KeyPath, o.homeDir())),
					fmt.Sprintf("；新密钥保留在 %s 且已部署到远端，但本地 ssh_config 未修改", prettyPathWithHome(err.KeyPath, o.homeDir())),
				)
			default:
				msg += o.local(
					fmt.Sprintf("; generated key kept at %s", prettyPathWithHome(err.KeyPath, o.homeDir())),
					fmt.Sprintf("；已生成的密钥保留在 %s", prettyPathWithHome(err.KeyPath, o.homeDir())),
				)
			}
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
		if o.targetOS() == "windows" || runtime.GOOS == "windows" {
			msg += o.local(". Install OpenSSH Client in Optional features", "。请在可选功能中安装 OpenSSH 客户端")
		}
		return &cmdError{command: command, code: "ssh_keygen_not_found", message: msg, exitCode: exitToolNotFound}
	case "ssh_not_found":
		spec := o.settings.SSHSpec()
		var nfe *settings.SSHNotFoundError
		if errors.As(err, &nfe) {
			spec = nfe.Spec
		}
		goos := o.targetOS()
		if runtime.GOOS == "windows" {
			goos = "windows"
		}
		return &cmdError{command: command, code: "ssh_not_found", message: missingSSHMessage(o, spec, goos), exitCode: exitToolNotFound}
	case "keygen_failed":
		return &cmdError{command: command, code: "keygen_failed", message: strings.TrimSpace(o.local("ssh-keygen failed:", "ssh-keygen 执行失败：") + " " + err.Detail), exitCode: exitError}
	case "key_copy_failed":
		if err.Detail == sshkey.RemoteWindowsUnsupportedDetail {
			if command == "key rotate" {
				return &cmdError{
					command: command,
					code:    "key_copy_failed",
					message: o.local(
						"Remote Windows servers are not supported by key rotate in this version (remote host lacks POSIX sh)",
						"当前版本不支持对 Windows 远端服务器轮换公钥（远端缺少 POSIX sh 环境）",
					),
					exitCode: exitError,
				}
			}
			return &cmdError{
				command: command,
				code:    "key_copy_failed",
				message: o.local(
					"Remote Windows servers are not supported by key copy in this version (remote host lacks POSIX sh)",
					"当前版本不支持向 Windows 远端服务器部署公钥（远端缺少 POSIX sh 环境）",
				),
				exitCode: exitError,
			}
		}
		return &cmdError{command: command, code: "key_copy_failed", message: strings.TrimSpace(o.local("Failed to install public key:", "部署公钥失败：") + " " + err.Detail), exitCode: exitError}
	case "confirmation_required":
		return &cmdError{
			command:  command,
			code:     "confirmation_required",
			message:  o.local("Confirmation required: pass --yes in non-interactive or JSON mode", "需要确认：非交互或 JSON 模式下请传入 --yes"),
			exitCode: exitError,
		}
	case "self_lockout":
		if command == "key rotate" {
			return &cmdError{
				command: command,
				code:    "self_lockout",
				message: o.local(
					"Refused to revoke the old key because the SSH connection authenticated with it instead of the new key; remote authorized_keys was left unchanged",
					"检测到本次连接仍使用旧密钥而非新密钥认证，已中止撤销以免自锁；远端 authorized_keys 未修改",
				),
				exitCode: exitError,
			}
		}
		return &cmdError{
			command: command,
			code:    "self_lockout",
			message: o.local(
				"Revoking the key used for this SSH connection may lock you out; pass --force to proceed",
				"待撤销的公钥正是本次连接所用密钥，删完可能登不上；确认继续请传入 --force",
			),
			exitCode: exitError,
		}
	case "key_revoke_failed":
		return &cmdError{command: command, code: "key_revoke_failed", message: strings.TrimSpace(o.local("Failed to revoke public key:", "撤销公钥失败：") + " " + err.Detail), exitCode: exitError}
	case "unreachable":
		if command == "key copy" {
			return &cmdError{command: command, code: "unreachable", message: strings.TrimSpace(o.local("Remote host unreachable:", "无法连接远端主机：") + " " + err.Detail), exitCode: exitUnreachable}
		}
		return &cmdError{command: command, code: "unreachable", message: strings.TrimSpace(o.local("Host unreachable:", "主机无法连接：") + " " + err.Detail), exitCode: exitUnreachable}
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

func keyRevokeExitCode(sum sshkey.RevokeSummary) int {
	if sum.Blocked > 0 || sum.Failed > 0 {
		return exitError
	}
	if sum.Unreachable > 0 {
		return exitUnreachable
	}
	return exitOK
}

func formatKeyRevokeTarget(user, host string) string {
	if user == "" {
		return host
	}
	return fmt.Sprintf("%s@%s", user, host)
}

func formatKeyRevokeConfirmPrompt(o *options, targets []sshkey.RevokeTarget, home string) string {
	if len(targets) == 1 {
		t := targets[0]
		pub := prettyPathWithHome(t.PublicKey.Path, home)
		dest := formatKeyRevokeTarget(t.User, t.Host)
		return o.local(
			fmt.Sprintf("Revoke public key %s (%s) from %s (%s:~/.ssh/authorized_keys)? [y/N] ", pub, t.PublicKey.FingerprintSHA256, t.Alias, dest),
			fmt.Sprintf("从 %s（%s:~/.ssh/authorized_keys）撤销公钥 %s（%s）？[y/N] ", t.Alias, dest, pub, t.PublicKey.FingerprintSHA256),
		)
	}
	aliases := make([]string, len(targets))
	sameKey := true
	firstPath := targets[0].PublicKey.Path
	for i, t := range targets {
		aliases[i] = t.Alias
		if t.PublicKey.Path != firstPath {
			sameKey = false
		}
	}
	if sameKey {
		pub := prettyPathWithHome(firstPath, home)
		return o.local(
			fmt.Sprintf("Revoke public key %s (%s) from %d hosts (%s)? [y/N] ", pub, targets[0].PublicKey.FingerprintSHA256, len(targets), strings.Join(aliases, ", ")),
			fmt.Sprintf("从 %d 台主机（%s）撤销公钥 %s（%s）？[y/N] ", len(targets), strings.Join(aliases, ", "), pub, targets[0].PublicKey.FingerprintSHA256),
		)
	}
	return o.local(
		fmt.Sprintf("Revoke configured public keys from %d hosts (%s)? [y/N] ", len(targets), strings.Join(aliases, ", ")),
		fmt.Sprintf("从 %d 台主机（%s）撤销各自配置的公钥？[y/N] ", len(targets), strings.Join(aliases, ", ")),
	)
}

func localizeKeyRevokeResults(o *options, res *sshkey.RevokeResult) {
	if res == nil {
		return
	}
	for i := range res.Results {
		r := &res.Results[i]
		if r.ErrorCode == nil {
			continue
		}
		switch *r.ErrorCode {
		case "self_lockout":
			msg := o.local(
				"Revoking the key used for this connection may lock you out; pass --force to proceed",
				"待撤销的公钥正是本次连接所用密钥，删完可能登不上；确认继续请传入 --force",
			)
			r.Error = &msg
		case "unreachable":
			if r.Error == nil || strings.TrimSpace(*r.Error) == "" {
				msg := o.local("Host unreachable", "主机无法连接")
				r.Error = &msg
			}
		case "key_revoke_failed":
			if r.Error == nil || strings.TrimSpace(*r.Error) == "" {
				msg := o.local("Failed to revoke public key", "撤销公钥失败")
				r.Error = &msg
			}
		}
	}
}

func formatKeyRevokeWarnings(o *options, warnings []sshkey.RevokeWarning, home string, missingDefault bool) []WarningItem {
	out := make([]WarningItem, 0, len(warnings)+1)
	if missingDefault {
		out = append(out, configMissingWarning(*o))
	}
	for _, w := range warnings {
		var msg string
		switch w.Code {
		case "no_matching_hosts":
			if missingDefault {
				continue
			}
			msg = o.local("No matching hosts found for the specified --tag filter", "未找到符合 --tag 筛选条件的主机")
		case "duplicate_alias":
			msg = o.local(
				fmt.Sprintf("Host %s is defined multiple times (%s); using first matching configuration", w.Alias, w.Detail),
				fmt.Sprintf("主机 %s 在配置中存在多处定义（%s）；将按首个匹配配置处理", w.Alias, w.Detail),
			)
		case "self_lockout_forced":
			msg = o.local(
				fmt.Sprintf("Revoked the public key (%s) used for the current SSH connection to %s because --force was passed; verify you can still log in", w.Detail, w.Alias),
				fmt.Sprintf("已按 --force 强制撤销当前连接 %s 所用的公钥（%s）；请确认仍可通过其他方式登录", w.Alias, w.Detail),
			)
		default:
			msg = strings.TrimSpace(w.Detail)
			if msg == "" {
				msg = w.Code
			}
		}
		_ = home
		out = append(out, WarningItem{Code: w.Code, Message: msg})
	}
	return out
}

func renderKeyRevokeText(stdout, stderr io.Writer, o *options, res *sshkey.RevokeResult, home string) error {
	if res == nil || len(res.Results) == 0 {
		_, err := fmt.Fprintln(stdout, o.local("No matching hosts", "没有匹配的主机"))
		return err
	}

	// Single-host concise output (mirrors key copy style).
	if len(res.Results) == 1 {
		r := res.Results[0]
		pub := prettyPathWithHome(r.PublicKeyPath, home)
		target := formatKeyRevokeTarget(r.User, r.Host)
		switch r.Status {
		case sshkey.RevokeStatusDryRun:
			fmt.Fprintf(stdout, "%s\n", o.local(
				fmt.Sprintf("Would revoke %s (%s) from %s:~/.ssh/authorized_keys", pub, r.Fingerprint, target),
				fmt.Sprintf("将从 %s:~/.ssh/authorized_keys 撤销公钥 %s（%s）", target, pub, r.Fingerprint),
			))
			_, err := fmt.Fprintln(stdout, o.local("Dry run, nothing executed", "预览完成，未执行远端操作"))
			return err
		case sshkey.RevokeStatusRevoked:
			line := o.local(
				fmt.Sprintf("Revoked %s (%d line(s)) from %s:~/.ssh/authorized_keys", pub, r.Removed, target),
				fmt.Sprintf("已从 %s:~/.ssh/authorized_keys 撤销公钥 %s（删除 %d 行）", target, pub, r.Removed),
			)
			if o.outTheme != nil {
				line = o.outTheme.SuccessText(line)
			}
			_, err := fmt.Fprintln(stdout, line)
			return err
		case sshkey.RevokeStatusAlreadyAbsent:
			_, err := fmt.Fprintf(stdout, "%s\n", o.local(
				fmt.Sprintf("Public key %s is not present in %s:~/.ssh/authorized_keys (unchanged)", pub, target),
				fmt.Sprintf("远端 %s:~/.ssh/authorized_keys 本就不包含公钥 %s（无变更）", target, pub),
			))
			return err
		case sshkey.RevokeStatusBlocked:
			msg := ""
			if r.Error != nil {
				msg = *r.Error
			}
			line := o.local(
				fmt.Sprintf("%s: %s", r.Alias, msg),
				fmt.Sprintf("%s：%s", r.Alias, msg),
			)
			if o.errTheme != nil {
				line = o.errTheme.ErrorText(line)
			}
			_, err := fmt.Fprintln(stderr, line)
			return err
		case sshkey.RevokeStatusUnreachable:
			detail := ""
			if r.Error != nil {
				detail = *r.Error
			}
			line := o.local(
				fmt.Sprintf("Host %s (%s) unreachable: %s", r.Alias, target, detail),
				fmt.Sprintf("主机 %s（%s）无法连接：%s", r.Alias, target, detail),
			)
			if o.errTheme != nil {
				line = o.errTheme.ErrorText(line)
			}
			_, err := fmt.Fprintln(stderr, line)
			return err
		default:
			detail := ""
			if r.Error != nil {
				detail = *r.Error
			}
			line := o.local(
				fmt.Sprintf("Failed to revoke public key on %s (%s): %s", r.Alias, target, detail),
				fmt.Sprintf("在 %s（%s）撤销公钥失败：%s", r.Alias, target, detail),
			)
			if o.errTheme != nil {
				line = o.errTheme.ErrorText(line)
			}
			_, err := fmt.Fprintln(stderr, line)
			return err
		}
	}

	// Multi-host (--tag) table output + summary line.
	aliasHead := o.local("ALIAS", "别名")
	targetHead := o.local("TARGET", "目标")
	keyHead := o.local("KEY", "公钥")
	statusHead := o.local("STATUS", "状态")
	detailHead := o.local("DETAIL", "说明")

	aliasW := displayWidth(aliasHead)
	targetW := displayWidth(targetHead)
	keyW := displayWidth(keyHead)
	statusW := displayWidth(statusHead)

	type row struct {
		alias, target, key, status, detail string
		rawStatus                          sshkey.RevokeStatus
	}
	rows := make([]row, len(res.Results))
	for i, r := range res.Results {
		target := formatKeyRevokeTarget(r.User, r.Host)
		pub := prettyPathWithHome(r.PublicKeyPath, home)
		var st, detail string
		switch r.Status {
		case sshkey.RevokeStatusDryRun:
			st = o.local("dry-run", "预览")
			detail = r.Fingerprint
		case sshkey.RevokeStatusRevoked:
			st = o.local("revoked", "已撤销")
			detail = o.local(fmt.Sprintf("%d removed", r.Removed), fmt.Sprintf("删除 %d 行", r.Removed))
		case sshkey.RevokeStatusAlreadyAbsent:
			st = o.local("absent", "不存在")
			detail = o.local("unchanged", "无变更")
		case sshkey.RevokeStatusBlocked:
			st = o.local("blocked", "已拦截")
			if r.Error != nil {
				detail = *r.Error
			}
		case sshkey.RevokeStatusUnreachable:
			st = o.local("unreachable", "不可达")
			if r.Error != nil {
				detail = *r.Error
			}
		default:
			st = o.local("failed", "失败")
			if r.Error != nil {
				detail = *r.Error
			}
		}
		rows[i] = row{alias: r.Alias, target: target, key: pub, status: st, detail: detail, rawStatus: r.Status}
		aliasW = max(aliasW, displayWidth(r.Alias))
		targetW = max(targetW, displayWidth(target))
		keyW = max(keyW, displayWidth(pub))
		statusW = max(statusW, displayWidth(st))
	}

	pad := func(s string, width int) string {
		gap := max(width-displayWidth(s), 0)
		return s + strings.Repeat(" ", gap)
	}

	fmt.Fprintf(stdout, "%s  %s  %s  %s  %s\n",
		pad(aliasHead, aliasW),
		pad(targetHead, targetW),
		pad(keyHead, keyW),
		pad(statusHead, statusW),
		detailHead,
	)

	for _, r := range rows {
		stCell := pad(r.status, statusW)
		if o.outTheme != nil && o.outTheme.Enabled() {
			gap := strings.Repeat(" ", max(statusW-displayWidth(r.status), 0))
			switch r.rawStatus {
			case sshkey.RevokeStatusRevoked:
				stCell = o.outTheme.Render(o.outTheme.Success, r.status) + gap
			case sshkey.RevokeStatusAlreadyAbsent, sshkey.RevokeStatusDryRun:
				stCell = o.outTheme.Render(o.outTheme.Source, r.status) + gap
			case sshkey.RevokeStatusBlocked, sshkey.RevokeStatusUnreachable:
				stCell = o.outTheme.Render(o.outTheme.Warning, r.status) + gap
			default:
				stCell = o.outTheme.Render(o.outTheme.Error, r.status) + gap
			}
		}
		fmt.Fprintf(stdout, "%s  %s  %s  %s  %s\n",
			pad(r.alias, aliasW),
			pad(r.target, targetW),
			pad(r.key, keyW),
			stCell,
			r.detail,
		)
	}

	if res.DryRun {
		_, err := fmt.Fprintln(stdout, o.local(
			fmt.Sprintf("Dry run: %d host(s) planned, nothing executed", res.Summary.DryRun),
			fmt.Sprintf("预览完成：共 %d 台主机，未执行远端操作", res.Summary.DryRun),
		))
		return err
	}

	sum := res.Summary
	_, err := fmt.Fprintln(stdout, o.local(
		fmt.Sprintf("Summary: %d total, %d revoked, %d absent, %d blocked, %d unreachable, %d failed",
			sum.Total, sum.Revoked, sum.AlreadyAbsent, sum.Blocked, sum.Unreachable, sum.Failed),
		fmt.Sprintf("汇总：共 %d 台，已撤销 %d，不存在 %d，已拦截 %d，不可达 %d，失败 %d",
			sum.Total, sum.Revoked, sum.AlreadyAbsent, sum.Blocked, sum.Unreachable, sum.Failed),
	))
	return err
}

func formatKeyRotateConfirmPrompt(o *options, plan *sshkey.RotatePlan, home string) string {
	target := formatCopyTarget(plan.User, plan.Host, plan.Port)
	newKey := prettyPathWithHome(plan.NewKeyPath, home)
	oldPub := prettyPathWithHome(plan.OldPublicKey.Path, home)

	var b strings.Builder
	fmt.Fprintf(&b, "%s\n", o.local(
		fmt.Sprintf("Rotate SSH key for %s (%s):", plan.Alias, target),
		fmt.Sprintf("准备为主机 %s（%s）轮换 SSH 密钥：", plan.Alias, target),
	))
	fmt.Fprintf(&b, "  %s\n", o.local(
		fmt.Sprintf("New key: %s (%s)", newKey, plan.KeyType),
		fmt.Sprintf("新密钥：%s（%s）", newKey, plan.KeyType),
	))
	fmt.Fprintf(&b, "  %s\n", o.local(
		fmt.Sprintf("Revoke old key remotely: %s (%s)", oldPub, plan.OldPublicKey.FingerprintSHA256),
		fmt.Sprintf("远端撤销旧公钥：%s（%s）", oldPub, plan.OldPublicKey.FingerprintSHA256),
	))
	if plan.OldKeyPath != nil {
		fmt.Fprintf(&b, "  %s\n", o.local(
			fmt.Sprintf("Local old private key kept (not deleted): %s", prettyPathWithHome(*plan.OldKeyPath, home)),
			fmt.Sprintf("本地旧私钥保留（不会删除）：%s", prettyPathWithHome(*plan.OldKeyPath, home)),
		))
	}
	if len(plan.OtherHosts) > 0 {
		fmt.Fprintf(&b, "  %s\n", o.local(
			fmt.Sprintf("Note: old key is still used by other host(s): %s (only %s will be updated)", strings.Join(plan.OtherHosts, ", "), plan.Alias),
			fmt.Sprintf("提示：旧密钥仍被其他主机使用：%s（仅更换 %s）", strings.Join(plan.OtherHosts, ", "), plan.Alias),
		))
	}
	b.WriteString(o.local("Proceed? [y/N] ", "确认继续？[y/N] "))
	return b.String()
}

func renderKeyRotateDryRunText(stdout io.Writer, o *options, res *sshkey.RotateResult, home string) error {
	target := formatCopyTarget(res.User, res.Host, res.Port)
	newKey := prettyPathWithHome(res.NewKeyPath, home)
	newPub := prettyPathWithHome(res.NewPublicKeyPath, home)
	oldPub := prettyPathWithHome(res.OldPublicKeyPath, home)

	fmt.Fprintf(stdout, "%s\n", o.local(
		fmt.Sprintf("Rotation plan for %s (%s):", res.Alias, target),
		fmt.Sprintf("主机 %s（%s）密钥轮换预览：", res.Alias, target),
	))
	fmt.Fprintf(stdout, "  1. %s\n", o.local(
		fmt.Sprintf("Would generate new key %s (%s)", newKey, res.KeyType),
		fmt.Sprintf("将生成新密钥 %s（%s）", newKey, res.KeyType),
	))
	fmt.Fprintf(stdout, "  2. %s\n", o.local(
		fmt.Sprintf("Would install %s to %s:~/.ssh/authorized_keys and verify login", newPub, target),
		fmt.Sprintf("将安装公钥 %s 到 %s:~/.ssh/authorized_keys 并试登录验证", newPub, target),
	))
	fmt.Fprintf(stdout, "  3. %s\n", o.local(
		fmt.Sprintf("Would update IdentityFile for %s in %s", res.Alias, prettyPathWithHome(res.File, home)),
		fmt.Sprintf("将在 %s 中更新 %s 的 IdentityFile", prettyPathWithHome(res.File, home), res.Alias),
	))
	fmt.Fprintf(stdout, "  4. %s\n", o.local(
		fmt.Sprintf("Would log in with the new key and revoke old public key %s (%s)", oldPub, res.OldFingerprint),
		fmt.Sprintf("将用新密钥登录并撤销远端旧公钥 %s（%s）", oldPub, res.OldFingerprint),
	))
	if res.OldKeyPath != nil {
		fmt.Fprintf(stdout, "%s\n", o.local(
			fmt.Sprintf("Old private key will be kept at %s (not deleted)", prettyPathWithHome(*res.OldKeyPath, home)),
			fmt.Sprintf("本地旧私钥将保留在 %s（不会删除）", prettyPathWithHome(*res.OldKeyPath, home)),
		))
	}
	if len(res.OtherHosts) > 0 {
		fmt.Fprintf(stdout, "%s\n", o.local(
			fmt.Sprintf("Note: old key is still used by other host(s): %s (only %s will be updated)", strings.Join(res.OtherHosts, ", "), res.Alias),
			fmt.Sprintf("提示：旧密钥仍被其他主机使用：%s（仅更换 %s）", strings.Join(res.OtherHosts, ", "), res.Alias),
		))
	}
	if res.Diff != "" {
		emitUnifiedDiff(stdout, o, res.Diff)
	}
	_, err := fmt.Fprintln(stdout, o.local("Dry run, nothing generated, written, or connected", "预览完成，未生成文件、未修改配置、未连接服务器"))
	return err
}

func renderKeyRotateSuccessText(stdout io.Writer, o *options, res *sshkey.RotateResult, home string) error {
	target := formatCopyTarget(res.User, res.Host, res.Port)
	newKey := prettyPathWithHome(res.NewKeyPath, home)
	oldPub := prettyPathWithHome(res.OldPublicKeyPath, home)

	passDesc := o.local("passphrase set via ssh-keygen", "已由 ssh-keygen 询问口令")
	if res.PassphraseMode == "empty" {
		passDesc = o.local("no passphrase", "无口令")
	}

	line1 := o.local(
		fmt.Sprintf("1. Generated new key %s (%s, %s)", newKey, res.KeyType, passDesc),
		fmt.Sprintf("1. 已生成新密钥 %s（%s，%s）", newKey, res.KeyType, passDesc),
	)
	line2 := o.local(
		fmt.Sprintf("2. Installed new public key on %s and verified login: ok", target),
		fmt.Sprintf("2. 已将新公钥装上 %s 并试登录验证：通过", target),
	)
	line3 := o.local(
		fmt.Sprintf("3. Updated IdentityFile for %s to %s", res.Alias, newKey),
		fmt.Sprintf("3. 已将主机 %s 的 IdentityFile 更新为 %s", res.Alias, newKey),
	)
	var line4 string
	if res.OldKeyAlreadyAbsent {
		line4 = o.local(
			fmt.Sprintf("4. Old public key %s was already absent from %s:~/.ssh/authorized_keys (unchanged)", oldPub, target),
			fmt.Sprintf("4. 远端 %s:~/.ssh/authorized_keys 本就不含旧公钥 %s（无变更）", target, oldPub),
		)
	} else {
		line4 = o.local(
			fmt.Sprintf("4. Revoked old public key %s (%d line(s)) from %s:~/.ssh/authorized_keys", oldPub, res.RevokedLines, target),
			fmt.Sprintf("4. 已用新密钥登录并从 %s:~/.ssh/authorized_keys 撤销旧公钥 %s（删除 %d 行）", target, oldPub, res.RevokedLines),
		)
	}
	if o.outTheme != nil {
		line1 = o.outTheme.SuccessText(line1)
		line2 = o.outTheme.SuccessText(line2)
		line3 = o.outTheme.SuccessText(line3)
		line4 = o.outTheme.SuccessText(line4)
	}
	if _, err := fmt.Fprintf(stdout, "%s\n%s\n%s\n%s\n", line1, line2, line3, line4); err != nil {
		return err
	}

	if res.OldKeyPath != nil {
		if _, err := fmt.Fprintf(stdout, "%s\n", o.local(
			fmt.Sprintf("Old private key kept at %s (not deleted)", prettyPathWithHome(*res.OldKeyPath, home)),
			fmt.Sprintf("本地旧私钥未删除，保留在 %s", prettyPathWithHome(*res.OldKeyPath, home)),
		)); err != nil {
			return err
		}
	} else {
		if _, err := fmt.Fprintf(stdout, "%s\n", o.local(
			fmt.Sprintf("Old public key kept at %s (not deleted)", oldPub),
			fmt.Sprintf("本地旧公钥未删除，保留在 %s", oldPub),
		)); err != nil {
			return err
		}
	}

	if len(res.OtherHosts) > 0 {
		if _, err := fmt.Fprintf(stdout, "%s\n", o.local(
			fmt.Sprintf("Note: old key is still used by other host(s): %s (only %s was updated)", strings.Join(res.OtherHosts, ", "), res.Alias),
			fmt.Sprintf("提示：旧密钥仍被其他主机使用：%s（仅更换了 %s）", strings.Join(res.OtherHosts, ", "), res.Alias),
		)); err != nil {
			return err
		}
	}
	return nil
}

func localizeKeyRotateContinueHint(o *options, res *sshkey.RotateResult, home string) string {
	if res == nil || res.StoppedAt == nil {
		return ""
	}
	newKey := prettyPathWithHome(res.NewKeyPath, home)
	switch *res.StoppedAt {
	case sshkey.RotateStepGen:
		return o.local(
			"Stopped at step gen. No remote changes or ssh_config edits were made; your old key still works. Fix the issue and re-run key rotate.",
			"停在 gen 步。未修改远端文件也未修改 ssh_config，旧密钥仍可正常登录。请排查问题后重新运行轮换命令。",
		)
	case sshkey.RotateStepCopy:
		if res.NewKeyInstalled {
			return o.local(
				fmt.Sprintf("Stopped at step copy (verification login failed). New key is kept at %s and was appended remotely, ssh_config was not modified, and your old key still works. Diagnose why the new key failed login, then update IdentityFile and revoke the old key.", newKey),
				fmt.Sprintf("停在 copy 步（新密钥试登录失败）。新密钥已保留在 %s 且公钥已装上远端，本地 ssh_config 未修改，旧密钥仍可正常登录。请先排查新密钥无法登录的原因，再更新配置并撤销旧公钥。", newKey),
			)
		}
		return o.local(
			fmt.Sprintf("Stopped at step copy. New key is kept at %s, ssh_config was not modified, and your old key still works. Once connectivity/auth is fixed, copy/bind the new key and revoke the old key.", newKey),
			fmt.Sprintf("停在 copy 步。新密钥已保留在 %s，本地 ssh_config 未修改，旧密钥仍可正常登录。网络或认证恢复后，请继续部署并绑定新密钥，再撤销旧公钥。", newKey),
		)
	case sshkey.RotateStepConfig:
		return o.local(
			fmt.Sprintf("Stopped at step config. New key at %s is installed and verified remotely, ssh_config was not modified, and your old key still works. Resolve the local config issue, then set IdentityFile and revoke the old key.", newKey),
			fmt.Sprintf("停在 config 步。新密钥 %s 已装上远端并试登录通过，本地 ssh_config 未修改，旧密钥仍可正常登录。请先解决本地配置冲突或权限问题，再更新 IdentityFile 并撤销旧公钥。", newKey),
		)
	case sshkey.RotateStepRevoke:
		return o.local(
			fmt.Sprintf("Stopped at step revoke. New key at %s is installed and verified, ssh_config now points to the new key, and both old and new keys remain authorized remotely. Run sshc key revoke to remove the old public key.", newKey),
			fmt.Sprintf("停在 revoke 步。新密钥 %s 已装上并试登录通过，ssh_config 已切换到新密钥，远端仍同时保留新旧两把公钥（新旧钥均可登录）。请执行 sshc key revoke 删除旧公钥完成收尾。", newKey),
		)
	default:
		return ""
	}
}

func renderKeyRotateFailureText(stderr io.Writer, o *options, res *sshkey.RotateResult, errMsg, home string) error {
	line := errMsg
	if o.errTheme != nil {
		line = o.errTheme.ErrorText(errMsg)
	}
	if _, err := fmt.Fprintln(stderr, line); err != nil {
		return err
	}
	if res == nil || res.StoppedAt == nil {
		return nil
	}
	if _, err := fmt.Fprintf(stderr, "%s\n", o.local(
		fmt.Sprintf("Stopped at step: %s", *res.StoppedAt),
		fmt.Sprintf("停在步骤：%s", *res.StoppedAt),
	)); err != nil {
		return err
	}
	if res.ContinueHint != nil && *res.ContinueHint != "" {
		if _, err := fmt.Fprintln(stderr, *res.ContinueHint); err != nil {
			return err
		}
	}
	if res.OldKeyPath != nil {
		if _, err := fmt.Fprintf(stderr, "%s\n", o.local(
			fmt.Sprintf("Local old private key kept at %s (not deleted)", prettyPathWithHome(*res.OldKeyPath, home)),
			fmt.Sprintf("本地旧私钥未删除，保留在 %s", prettyPathWithHome(*res.OldKeyPath, home)),
		)); err != nil {
			return err
		}
	}
	if len(res.OtherHosts) > 0 {
		if _, err := fmt.Fprintf(stderr, "%s\n", o.local(
			fmt.Sprintf("Other host(s) still using the old key: %s", strings.Join(res.OtherHosts, ", ")),
			fmt.Sprintf("其他仍在使用旧密钥的主机：%s", strings.Join(res.OtherHosts, ", ")),
		)); err != nil {
			return err
		}
	}
	if len(res.ContinueCommands) > 0 {
		if _, err := fmt.Fprintln(stderr, o.local("How to continue:", "继续步骤：")); err != nil {
			return err
		}
		for _, c := range res.ContinueCommands {
			if _, err := fmt.Fprintf(stderr, "  %s\n", c); err != nil {
				return err
			}
		}
	}
	return nil
}
