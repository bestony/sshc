package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/bestony/sshc/internal/askpass"
	"github.com/bestony/sshc/internal/hosts"
	"github.com/bestony/sshc/internal/schema"
	"github.com/bestony/sshc/internal/settings"
	"github.com/bestony/sshc/internal/terminal"
	"github.com/spf13/cobra"
)

type askpassError struct {
	message  string
	exitCode int
}

func (e *askpassError) Error() string { return e.message }

func isAskpassInvocation(args []string) bool {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			return false
		}
		switch arg {
		case "--config", "--color", "--output", "--lang", "--schema":
			i++
			continue
		}
		if strings.HasPrefix(arg, "-") {
			continue
		}
		return arg == "__askpass"
	}
	return false
}

// isKnownRootSubcommand guards direct OpenSSH SSH_ASKPASS callback detection against
// ever hijacking a real sshc subcommand.
func isKnownRootSubcommand(name string) bool {
	switch name {
	case "ls", "export", "import", "show", "add", "set", "unset", "rm", "rename", "cp", "mv",
		"undo", "backup", "tag", "group", "tags", "files", "include", "template",
		"connect", "code", "cmd", "exec", "tunnel", "check", "doctor", "knock", "known",
		"key", "agent", "askpass", "pass", "completion", "settings", "schema", "help", "man",
		"version", "proxy", "__askpass", "__update-check", "__complete", "__completeNoDesc":
		return true
	default:
		return false
	}
}

// detectAskpassCallback determines whether sshc was invoked directly by OpenSSH via
// SSH_ASKPASS=<path-to-sshc> "<prompt>". It requires strong OpenSSH invocation signals
// so normal unknown CLI subcommands (e.g. `sshc unknown-command`) still return invalid_usage (2)
// even when the user's shell has exported SSH_ASKPASS and SSH_ASKPASS_REQUIRE=force.
func detectAskpassCallback(args []string, stdout io.Writer, getenv func(string) string, rc runConfig) (string, bool) {
	if len(args) != 1 {
		return "", false
	}
	prompt := args[0]
	if prompt == "" || strings.HasPrefix(prompt, "-") || isKnownRootSubcommand(prompt) {
		return "", false
	}
	envAskpass := getenv(askpass.EnvAskpass)
	if envAskpass == "" {
		return "", false
	}
	currentExe, _ := askpass.ResolveExecutable(rc.askpassExecutable)
	if !askpass.MatchesCurrentExecutable(envAskpass, currentExe) {
		return "", false
	}
	if getenv(askpass.EnvAskpassPrompt) != "" {
		return prompt, true
	}
	inspector := rc.askpassInspector
	if inspector == nil {
		inspector = askpass.DefaultInspector()
	}
	parent := inspector.InspectParent()
	prober := rc.streamOpts.Prober
	if parent.IsOpenSSHClient() && !prober.IsTerminal(stdout) {
		return prompt, true
	}
	return "", false
}

func formatAskpassWarning(o options, w askpass.Warning) string {
	switch w.Code {
	case askpass.WarnSSHTooOld:
		return formatSSHTooOldWarning(o, w.Version)
	case askpass.WarnAmbiguousHost:
		ports := make([]string, len(w.Ports))
		for i, p := range w.Ports {
			ports[i] = strconv.Itoa(p)
		}
		return o.local(
			fmt.Sprintf("sshc askpass: warning: %s@%s matches multiple aliases (%s) or ports (%s); skipping automatic password fill (%s)",
				w.User, w.Host, strings.Join(w.Aliases, ", "), strings.Join(ports, ", "), w.Code),
			fmt.Sprintf("sshc askpass: 警告：%s@%s 对应多个别名（%s）或端口（%s），跳过自动填密码（%s）",
				w.User, w.Host, strings.Join(w.Aliases, "、"), strings.Join(ports, "、"), w.Code),
		)
	case askpass.WarnSecretReadFailed:
		return o.local(
			fmt.Sprintf("sshc askpass: warning: failed to read saved password: %s", w.Detail),
			fmt.Sprintf("sshc askpass: 警告：读取已保存密码失败：%s", w.Detail),
		)
	default:
		return o.local(
			fmt.Sprintf("sshc askpass: warning: %s", w.Code),
			fmt.Sprintf("sshc askpass: 警告：%s", w.Code),
		)
	}
}

func defaultAskpassSecretReader() askpass.SecretReader {
	// Integration seam for the prerequisite `pass` credential store change (`internal/secrets`).
	// Once `internal/secrets` is merged, wire its resolved store here.
	return nil
}

func runAskpassDirect(ctx context.Context, prompt string, o options, stdout, stderr io.Writer, rc runConfig) int {
	if o.settings.ConfigSource == "" {
		o.settings = settings.Load(o.getenv, o.userHomeDir).Settings
	}
	secrets := rc.askpassSecretReader
	if secrets == nil {
		secrets = defaultAskpassSecretReader()
	}
	state := askpass.StateStore{TTL: askpass.MarkerTTL}
	if rc.askpassStateStore != nil {
		state = *rc.askpassStateStore
	}
	prompter := rc.askpassPrompter
	if prompter == nil {
		prompter = askpass.DefaultPrompter(rc.streamOpts.Prober)
	}

	h := &askpass.Handler{
		Getenv:           o.getenv,
		UserHomeDir:      o.userHomeDir,
		ConfigPath:       o.effectiveConfig(),
		DetectSSHVersion: rc.detectSSHVersion,
		Inspector:        rc.askpassInspector,
		Secrets:          secrets,
		State:            state,
		Prompter:         prompter,
		OnWarning: func(w askpass.Warning) {
			_, _ = fmt.Fprintln(stderr, formatAskpassWarning(o, w))
		},
	}

	res, err := h.Handle(ctx, prompt)
	defer clear(res.Answer)
	if err != nil {
		var ttyErr *terminal.TTYRequiredError
		switch {
		case errors.As(err, &ttyErr):
			_, _ = fmt.Fprintln(stderr, FormatTTYRequiredError(o.chinese(), ttyErr))
		case errors.Is(err, askpass.ErrCancelled):
			_, _ = fmt.Fprintln(stderr, o.local("sshc askpass: cancelled", "sshc askpass: 已取消"))
		default:
			_, _ = fmt.Fprintln(stderr, o.local(
				fmt.Sprintf("sshc askpass: %v", err),
				fmt.Sprintf("sshc askpass: %v", err),
			))
		}
		return exitError
	}

	if _, err := stdout.Write(res.Answer); err != nil {
		return exitError
	}
	if _, err := io.WriteString(stdout, "\n"); err != nil {
		return exitError
	}
	return exitOK
}

func askpassCommand(o *options, stdout, stderr io.Writer, validate func(*cobra.Command) error, rc runConfig) *cobra.Command {
	root := &cobra.Command{
		Use:   "askpass",
		Short: "Configure OpenSSH SSH_ASKPASS automatic password filling",
		Long: "Configure OpenSSH SSH_ASKPASS integration so direct ssh, scp, git, and VS Code Remote connections can automatically fill saved passwords for hosts tagged with # sshc: auth=password (requires OpenSSH 8.4+).\n" +
			"Known limitation: when invoking ssh -F <file> directly, OpenSSH does not pass the -F path to SSH_ASKPASS, so sshc reads the default SSH config unless SSHC_CONFIG is set or you run sshc --config <file> connect <alias>.",
		Example: "sshc askpass init\nsshc askpass init --shell zsh\nsshc askpass init --shell powershell",
		Annotations: map[string]string{
			"zh": "配置 OpenSSH SSH_ASKPASS 自动填密码",
			"long_zh": "配置 OpenSSH SSH_ASKPASS 接入，使直接运行的 ssh、scp、git 与 VS Code Remote 也能为带 # sshc: auth=password 标记的主机自动填充已保存密码（需要 OpenSSH 8.4 及以上版本）。\n" +
				"已知限制：直接运行 ssh -F <文件> 时，OpenSSH 不会将 -F 路径透传给 SSH_ASKPASS，sshc 会读取默认配置；请设置 SSHC_CONFIG 或改用 sshc --config <文件> connect <别名>。",
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) > 0 {
				return &cmdError{
					command:  "askpass",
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

	var shellFlag string
	initCmd := &cobra.Command{
		Use:   "init",
		Short: "Print SSH_ASKPASS environment variables for your shell configuration",
		Long: "Print two lines setting SSH_ASKPASS (pointing to sshc) and SSH_ASKPASS_REQUIRE=force for your shell profile. sshc never modifies any shell configuration files. Requires OpenSSH 8.4+.",
		Example: "sshc askpass init\nsshc askpass init --shell bash\nsshc askpass init --shell fish\nsshc askpass init --shell powershell",
		Annotations: map[string]string{
			"zh":      "打印供 shell 配置使用的 SSH_ASKPASS 环境变量",
			"long_zh": "输出两行设置 SSH_ASKPASS（指向 sshc）与 SSH_ASKPASS_REQUIRE=force 的环境变量语句，由用户自行加入 shell 配置；sshc 绝不自动修改任何 shell 配置文件。需要 OpenSSH 8.4 及以上版本。",
		},
		Args: cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := validate(cmd); err != nil {
				return err
			}
			if len(args) > 0 {
				return &cmdError{
					command:  "askpass init",
					code:     "invalid_usage",
					message:  fmt.Sprintf("%s: sshc askpass init [--shell bash|zsh|fish|powershell]", o.local("Usage", "用法")),
					exitCode: exitInvalidUsage,
				}
			}

			var targetShell askpass.Shell
			if cmd.Flags().Changed("shell") {
				parsed, err := askpass.ParseShell(shellFlag)
				if err != nil {
					return &cmdError{
						command: "askpass init",
						code:    "invalid_value",
						message: o.local(
							fmt.Sprintf("Invalid --shell value %q: supported values: bash, zsh, fish, powershell", shellFlag),
							fmt.Sprintf("--shell 的值无效 %q：支持 bash、zsh、fish、powershell", shellFlag),
						),
						exitCode: exitInvalidUsage,
					}
				}
				targetShell = parsed
			} else {
				inspector := rc.askpassInspector
				if inspector == nil {
					inspector = askpass.DefaultInspector()
				}
				parent := inspector.InspectParent()
				targetShell = askpass.DetectShell(parent.Name, o.env, o.targetOS())
			}

			exe, err := askpass.ResolveExecutable(rc.askpassExecutable)
			if err != nil {
				return &cmdError{
					command: "askpass init",
					code:    "read_failed",
					message: o.local(
						fmt.Sprintf("Cannot determine sshc executable path: %v", err),
						fmt.Sprintf("无法确定 sshc 可执行文件路径：%v", err),
					),
					exitCode: exitError,
				}
			}

			res, err := askpass.RenderInit(targetShell, exe)
			if err != nil {
				return &cmdError{
					command:  "askpass init",
					code:     "invalid_value",
					message:  err.Error(),
					exitCode: exitInvalidUsage,
				}
			}

			var warnings []WarningItem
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
			if ver, ok := detectVer(cmd.Context()); ok && askpass.IsOpenSSHTooOld(ver) {
				msg := formatSSHTooOldWarning(*o, ver.String())
				warnings = append(warnings, WarningItem{
					Code:    string(askpass.WarnSSHTooOld),
					Message: msg,
				})
			}

			if o.jsonMode() {
				return writeEnvelopeOK(stdout, o, "askpass init", schema.AskpassInitData{
					Shell:      string(res.Shell),
					Executable: res.Executable,
					Env: schema.AskpassEnvData{
						SSHAskpass:        res.Env[askpass.EnvAskpass],
						SSHAskpassRequire: res.Env[askpass.EnvAskpassRequire],
					},
					Lines:  schema.NonNilSlice(res.Lines),
					Script: res.Script,
				}, warnings)
			}

			for _, w := range warnings {
				emitStyledWarning(o, stderr, w.Message)
			}
			_, err = io.WriteString(stdout, res.Script)
			return err
		},
	}
	initCmd.Flags().StringVar(&shellFlag, "shell", "", "Target shell syntax (bash, zsh, fish, powershell)")

	root.AddCommand(initCmd)
	return root
}

func hiddenAskpassCommand(o *options, stdout, stderr io.Writer, rc runConfig) *cobra.Command {
	cmd := &cobra.Command{
		Use:           "__askpass PROMPT",
		Short:         "Internal OpenSSH SSH_ASKPASS handler",
		Hidden:        true,
		Args:          cobra.ArbitraryArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		explicitJSON := cmd.Flags().Changed("json") ||
			(cmd.Flags().Changed("output") && o.output == "json")
		if explicitJSON {
			return &askpassError{
				message: o.local(
					"invalid_usage: sshc __askpass does not support --json or --output json",
					"invalid_usage: sshc __askpass 不支持 --json 或 --output json",
				),
				exitCode: exitInvalidUsage,
			}
		}
		if len(args) != 1 || args[0] == "" {
			return &askpassError{
				message: o.local(
					"invalid_usage: sshc __askpass requires exactly one prompt argument",
					"invalid_usage: sshc __askpass 需要且仅需要 1 个提示文本参数",
				),
				exitCode: exitInvalidUsage,
			}
		}
		code := runAskpassDirect(cmd.Context(), args[0], *o, stdout, stderr, rc)
		if code != exitOK {
			return &silentExitError{code: code}
		}
		return nil
	}

	return cmd
}
