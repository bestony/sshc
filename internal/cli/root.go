package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/bestony/sshc/internal/settings"
	"github.com/bestony/sshc/internal/terminal"
	"github.com/bestony/sshc/internal/tui"
	"github.com/bestony/sshc/internal/ui"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

const (
	exitOK            = 0
	exitError         = 1
	exitInvalidUsage  = 2
	exitInvalidConfig = 3
)

type options struct {
	lang, output, color string
	colorSet            bool
	json                bool
	getenv              func(string) string
}

func (o options) jsonMode() bool { return o.json || o.output == "json" }

func (o options) env(key string) string {
	if o.getenv != nil {
		return o.getenv(key)
	}
	return os.Getenv(key)
}

func (o options) chinese() bool {
	for _, locale := range []string{o.lang, o.env("SSHC_LANG"), o.env("LC_ALL"), o.env("LC_MESSAGES"), o.env("LANG")} {
		if locale != "" {
			base, _, _ := strings.Cut(strings.ToLower(locale), ".")
			base = strings.ReplaceAll(base, "_", "-")
			return base == "zh" || base == "zh-cn" || base == "zh-sg" || strings.HasPrefix(base, "zh-hans")
		}
	}
	return false
}

func (o options) local(en, zh string) string {
	if o.chinese() {
		return zh
	}
	return en
}

func (o options) colorPolicy(cfg settings.Settings) ui.PolicyInput {
	var cliMode settings.ColorMode
	cliSet := false
	if o.colorSet {
		if parsed, ok := settings.ParseColorMode(o.color); ok {
			cliMode = parsed
			cliSet = true
		}
	}
	return ui.PolicyInput{
		JSONMode:   o.jsonMode(),
		CLIFlag:    cliMode,
		CLIFlagSet: cliSet,
		ConfigMode: cfg.Color,
		Env:        o.env,
	}
}

type runConfig struct {
	getenv      func(string) string
	userHomeDir func() (string, error)
	streamOpts  ui.StreamOptions
	onRootRun   func(opts options, outTheme, errTheme *ui.Theme) error
}

// Run executes a single invocation with isolated flags, settings, and output streams.
func Run(args []string, stdout, stderr io.Writer) int {
	return runWithConfig(args, stdout, stderr, runConfig{})
}

func runWithConfig(args []string, stdout, stderr io.Writer, rc runConfig) int {
	getenv := rc.getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	userHomeDir := rc.userHomeDir
	if userHomeDir == nil {
		userHomeDir = os.UserHomeDir
	}

	pre := prescanOptions(args, getenv)

	cfg, err := settings.Load(getenv, userHomeDir)
	if err != nil {
		errTheme, restoreErr := ui.NewStreamTheme(stderr, pre.jsonMode(), pre.colorPolicy(settings.Default()), rc.streamOpts)
		if restoreErr != nil {
			defer restoreErr()
		}
		if errTheme.Enabled() {
			if restoreOut := ui.GuardConsoleMode(stdout, rc.streamOpts); restoreOut != nil {
				defer restoreOut()
			}
		}
		return writeConfigError(pre, stdout, stderr, errTheme, err)
	}

	opts := options{getenv: getenv}
	root := &cobra.Command{Use: "sshc", SilenceUsage: true, SilenceErrors: true}
	root.CompletionOptions.DisableDefaultCmd = true
	root.SetArgs(args)
	root.SetOut(stdout)
	root.SetErr(stderr)

	flags := root.PersistentFlags()
	flags.BoolVar(&opts.json, "json", false, "Write JSON output")
	flags.StringVar(&opts.output, "output", "text", "Output format (text, json)")
	flags.StringVar(&opts.lang, "lang", "", "Language (en, zh-CN)")
	flags.StringVar(&opts.color, "color", string(settings.ColorAuto), "Color output (auto, always, never)")
	interactive := root.Flags().Bool("tui", false, "Browse hosts and preview configuration")
	root.Flags().BoolP("help", "h", false, "Show help")

	var outTheme, errTheme *ui.Theme
	var restoreOut, restoreErr func()
	defer func() {
		if restoreOut != nil {
			restoreOut()
		}
		if restoreErr != nil {
			restoreErr()
		}
	}()

	initThemes := func(o options) {
		if restoreOut != nil {
			restoreOut()
			restoreOut = nil
		}
		if restoreErr != nil {
			restoreErr()
			restoreErr = nil
		}
		policy := o.colorPolicy(cfg)
		outTheme, restoreOut = ui.NewStreamTheme(stdout, o.jsonMode(), policy, rc.streamOpts)
		errTheme, restoreErr = ui.NewStreamTheme(stderr, o.jsonMode(), policy, rc.streamOpts)
	}

	var helpErr error
	show := func(cmd *cobra.Command, positional []string, help bool) error {
		opts.colorSet = flags.Changed("color")
		if len(positional) > 0 {
			return fmt.Errorf("%s %q", opts.local("Unknown argument", "未知参数"), positional[0])
		}
		if opts.output != "text" && opts.output != "json" {
			return fmt.Errorf("%s %q", opts.local("Invalid --output value", "--output 的值无效"), opts.output)
		}
		if flags.Changed("lang") && opts.lang != "en" && opts.lang != "zh-CN" {
			return fmt.Errorf("%s %q", opts.local("Invalid --lang value", "--lang 的值无效"), opts.lang)
		}
		if _, ok := settings.ParseColorMode(opts.color); !ok {
			return fmt.Errorf("%s %q", opts.local("Invalid --color value", "--color 的值无效"), opts.color)
		}
		initThemes(opts)
		if *interactive && !help {
			if opts.jsonMode() {
				return errors.New(opts.local("--tui is incompatible with JSON output", "--tui 与 JSON 输出不兼容"))
			}
			return tui.Run(os.Stdin, stdout, opts.local, outTheme)
		}
		if rc.onRootRun != nil {
			return rc.onRootRun(opts, outTheme, errTheme)
		}
		return opts.help(cmd, stdout, outTheme)
	}
	root.RunE = func(cmd *cobra.Command, args []string) error { return show(cmd, args, false) }
	root.SetHelpFunc(func(cmd *cobra.Command, _ []string) {
		helpErr = show(cmd, cmd.Flags().Args(), true)
	})
	root.SetFlagErrorFunc(func(_ *cobra.Command, err error) error {
		return mergeOptions(opts, pre, flags).flagError(err)
	})

	err = root.Execute()
	if err == nil {
		err = helpErr
	}
	if err == nil {
		return exitOK
	}

	errOpts := mergeOptions(opts, pre, flags)
	initThemes(errOpts)

	var tuiErr *tui.Error
	if errors.As(err, &tuiErr) {
		return writeError(errOpts, stdout, stderr, errTheme, tuiErr.Code, tuiErr.Error(), exitError)
	}
	var ttyErr *terminal.TTYRequiredError
	if errors.As(err, &ttyErr) {
		return writeError(errOpts, stdout, stderr, errTheme, "tty_required", FormatTTYRequiredError(errOpts.chinese(), ttyErr), exitError)
	}
	var cfgErr *settings.InvalidConfigError
	if errors.As(err, &cfgErr) {
		return writeConfigError(errOpts, stdout, stderr, errTheme, cfgErr)
	}
	return writeError(errOpts, stdout, stderr, errTheme, "invalid_usage", err.Error(), exitInvalidUsage)
}

func mergeOptions(parsed, pre options, flags *pflag.FlagSet) options {
	merged := parsed
	if flags == nil || !flags.Changed("json") {
		merged.json = pre.json
	}
	if flags == nil || !flags.Changed("output") {
		merged.output = pre.output
	}
	if flags == nil || !flags.Changed("lang") {
		merged.lang = pre.lang
	}
	if flags != nil && flags.Changed("color") {
		merged.colorSet = true
	} else if pre.colorSet {
		merged.color = pre.color
		merged.colorSet = true
	}
	return merged
}

func prescanOptions(args []string, getenv func(string) string) options {
	pre := options{output: "text", color: string(settings.ColorAuto), getenv: getenv}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			break
		}
		switch {
		case arg == "--json":
			pre.json = true
		case strings.HasPrefix(arg, "--json="):
			val := strings.TrimPrefix(arg, "--json=")
			pre.json = val == "true" || val == "1"
		case arg == "--output" && i+1 < len(args):
			i++
			pre.output = args[i]
		case strings.HasPrefix(arg, "--output="):
			pre.output = strings.TrimPrefix(arg, "--output=")
		case arg == "--lang" && i+1 < len(args):
			i++
			pre.lang = args[i]
		case strings.HasPrefix(arg, "--lang="):
			pre.lang = strings.TrimPrefix(arg, "--lang=")
		case arg == "--color" && i+1 < len(args):
			i++
			pre.color = args[i]
			pre.colorSet = true
		case strings.HasPrefix(arg, "--color="):
			pre.color = strings.TrimPrefix(arg, "--color=")
			pre.colorSet = true
		}
	}
	return pre
}

// FormatTTYRequiredError renders the localized error message for terminal.TTYRequiredError.
func FormatTTYRequiredError(chinese bool, err *terminal.TTYRequiredError) string {
	if err != nil && err.Reason == terminal.ReasonMintty {
		if chinese {
			return `无法在 Git Bash（mintty）或 Cygwin 中无回显读取密码，请改用 Windows Terminal 或执行 "winpty sshc ..."。`
		}
		return `Cannot read password without echo in Git Bash (mintty) / Cygwin; use Windows Terminal or run "winpty sshc ..." instead.`
	}
	if chinese {
		return "非交互终端下无法无回显读取密码，请在交互终端中运行。"
	}
	return "Cannot read password without an interactive terminal."
}

func writeConfigError(opts options, stdout, stderr io.Writer, errTheme *ui.Theme, err error) int {
	var cfgErr *settings.InvalidConfigError
	if !errors.As(err, &cfgErr) {
		return writeError(opts, stdout, stderr, errTheme, "invalid_config", err.Error(), exitInvalidConfig)
	}
	var msg string
	switch cfgErr.Reason {
	case "path":
		msg = opts.local(
			fmt.Sprintf("Unable to resolve config path: %v", cfgErr.Err),
			fmt.Sprintf("无法解析配置文件路径: %v", cfgErr.Err),
		)
	case "read":
		msg = opts.local(
			fmt.Sprintf("Unable to read config %q: %v", cfgErr.Path, cfgErr.Err),
			fmt.Sprintf("无法读取配置文件 %q: %v", cfgErr.Path, cfgErr.Err),
		)
	case "syntax":
		msg = opts.local(
			fmt.Sprintf("Invalid TOML syntax in %q: %v", cfgErr.Path, cfgErr.Err),
			fmt.Sprintf("配置文件 %q 的 TOML 语法无效: %v", cfgErr.Path, cfgErr.Err),
		)
	case "type":
		msg = opts.local(
			fmt.Sprintf("Invalid type for %q in %q", cfgErr.Key, cfgErr.Path),
			fmt.Sprintf("配置文件 %q 中的 %q 字段类型无效", cfgErr.Path, cfgErr.Key),
		)
	case "value":
		msg = opts.local(
			fmt.Sprintf("Invalid value %q for %q in %q", cfgErr.Value, cfgErr.Key, cfgErr.Path),
			fmt.Sprintf("配置文件 %q 中的 %q 值无效: %q", cfgErr.Path, cfgErr.Key, cfgErr.Value),
		)
	default:
		msg = opts.local("Invalid sshc configuration", "无效的 sshc 配置")
	}
	return writeError(opts, stdout, stderr, errTheme, "invalid_config", msg, exitInvalidConfig)
}

func writeError(opts options, stdout, stderr io.Writer, errTheme *ui.Theme, code, message string, exitCode int) int {
	if opts.jsonMode() {
		_ = json.NewEncoder(stdout).Encode(map[string]any{
			"error": map[string]string{
				"code":    code,
				"message": message,
			},
		})
	} else {
		_, _ = fmt.Fprintln(stderr, errTheme.ErrorText(message))
	}
	return exitCode
}

func (o options) flagError(err error) error {
	var unknown *pflag.NotExistError
	var missing *pflag.ValueRequiredError
	var invalid *pflag.InvalidValueError
	var syntax *pflag.InvalidSyntaxError
	switch {
	case errors.As(err, &unknown):
		name := "--" + unknown.GetSpecifiedName()
		if short := unknown.GetSpecifiedShortnames(); short != "" {
			name = "-" + short
		}
		return fmt.Errorf("%s %q", o.local("Unknown option", "未知选项"), name)
	case errors.As(err, &missing):
		return fmt.Errorf("%s --%s", o.local("Missing value for", "选项缺少值"), missing.GetSpecifiedName())
	case errors.As(err, &invalid):
		return fmt.Errorf("%s --%s=%q", o.local("Invalid value for", "选项值无效"), invalid.GetFlag().Name, invalid.GetValue())
	case errors.As(err, &syntax):
		return fmt.Errorf("%s %q", o.local("Invalid option", "选项格式无效"), syntax.GetSpecifiedFlag())
	}
	return err
}

func (o options) help(cmd *cobra.Command, out io.Writer, theme *ui.Theme) error {
	usage := cmd.Name() + o.local(" [flags]", " [选项]")
	var names []string
	var lines strings.Builder
	descriptions := map[string]string{
		"color":  "颜色输出 (auto, always, never)",
		"tui":    "浏览主机并预览配置",
		"help":   "显示帮助",
		"json":   "输出 JSON",
		"lang":   "语言 (en, zh-CN)",
		"output": "输出格式 (text, json)",
	}
	cmd.Flags().VisitAll(func(f *pflag.Flag) {
		name := "--" + f.Name
		if f.Shorthand != "" {
			names = append(names, "-"+f.Shorthand)
			name = "-" + f.Shorthand + ", " + name
		}
		names = append(names, "--"+f.Name)
		if f.Value.Type() == "string" {
			name += o.local(" <value>", " <值>")
		}
		fmt.Fprintf(&lines, "  %-18s %s\n", name, o.local(f.Usage, descriptions[f.Name]))
	})
	if o.jsonMode() {
		return json.NewEncoder(out).Encode(map[string]any{"name": cmd.Name(), "usage": usage, "flags": names})
	}
	_, err := fmt.Fprintf(out, "%s\n\n%s %s\n\n%s\n%s",
		o.local("Manage SSH configuration.", "管理 SSH 配置。"),
		theme.HeadingText(o.local("Usage:", "用法:")), usage,
		theme.HeadingText(o.local("Options:", "选项:")), lines.String())
	return err
}
