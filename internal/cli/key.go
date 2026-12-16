package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/bestony/sshc/internal/deprecation"
	"github.com/bestony/sshc/internal/sshagent"
	sc "github.com/bestony/sshc/internal/sshconfig"
	"github.com/bestony/sshc/internal/sshkey"
	"github.com/bestony/sshc/internal/terminal"
	"github.com/bestony/sshc/internal/version"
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
	baseAgentOpts sshagent.ListOptions,
	extraLoadOpts []sc.LoadOption,
) *cobra.Command {
	root := &cobra.Command{
		Use:         "key",
		Short:       "List, generate, and install SSH keys",
		Annotations: map[string]string{"zh": "列出、生成并部署 SSH 密钥"},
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
				merged := append(o.structuredConfigWarnings(), structuredWarns...)
				if merged == nil {
					merged = []WarningItem{}
				}
				return json.NewEncoder(stdout).Encode(structuredEnvelope{
					Schema:   version.SchemaVersion,
					Command:  "key ls",
					OK:       true,
					Data:     res,
					Warnings: merged,
				})
			}

			if len(structuredWarns) > 0 {
				msgs := make([]string, len(structuredWarns))
				for i, w := range structuredWarns {
					msgs[i] = w.Message
				}
				emitTextWarnings(cmd.ErrOrStderr(), o, msgs)
			}
			return renderKeyListText(stdout, o, res, home)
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
				return writeEnvelopeOK(stdout, o, "key gen", *res, nil)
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
				return writeEnvelopeOK(stdout, o, "key copy", *res, nil)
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

	root.AddCommand(lsCmd, genCmd, copyCmd)
	return root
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
