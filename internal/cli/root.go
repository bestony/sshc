package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/bestony/sshc/internal/deprecation"
	"github.com/bestony/sshc/internal/hosts"
	"github.com/bestony/sshc/internal/settings"
	"github.com/bestony/sshc/internal/version"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

const (
	exitOK            = 0
	exitInvalidUsage  = 2
	exitInvalidConfig = 3
)

type options struct {
	lang, output string
	json         bool
	showVersion  bool
	getenv       func(string) string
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

type runConfig struct {
	version      *version.SemVer
	getenv       func(string) string
	userHomeDir  func() (string, error)
	deprecations []deprecatedBinding
	onAction     func(cmdName string)
}

type helpPayload struct {
	Schema   string   `json:"schema"`
	Name     string   `json:"name"`
	Usage    string   `json:"usage"`
	Commands []string `json:"commands,omitempty"`
	Flags    []string `json:"flags"`
}

type errorPayload struct {
	Schema string      `json:"schema"`
	Error  errorDetail `json:"error"`
}

type errorDetail struct {
	Code    string `json:"code"`
	Message string `json:"message"`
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

	var currentVer version.SemVer
	if rc.version != nil {
		currentVer = *rc.version
	} else {
		parsed, err := version.Current()
		if err != nil {
			return writeError(pre, stdout, stderr, "invalid_config",
				pre.local(fmt.Sprintf("Invalid build version: %v", err), fmt.Sprintf("无效的构建版本号: %v", err)),
				exitInvalidConfig)
		}
		currentVer = parsed
	}

	cfg, err := settings.Load(getenv, userHomeDir)
	if err != nil {
		return writeConfigError(pre, stdout, stderr, err)
	}

	opts := options{getenv: getenv}
	tracker := deprecation.NewTracker()

	root := &cobra.Command{Use: "sshc", Args: cobra.ArbitraryArgs, SilenceUsage: true, SilenceErrors: true}
	root.CompletionOptions.DisableDefaultCmd = true
	root.SetHelpCommand(&cobra.Command{Hidden: true})
	root.SetArgs(args)
	root.SetOut(stdout)
	root.SetErr(stderr)

	flags := root.PersistentFlags()
	flags.BoolVar(&opts.json, "json", false, "Write JSON output")
	flags.StringVar(&opts.output, "output", "text", "Output format (text, json)")
	flags.StringVar(&opts.lang, "lang", "", "Language (en, zh-CN)")
	root.Flags().BoolP("help", "h", false, "Show help")
	root.Flags().BoolVar(&opts.showVersion, "version", false, "Show version")

	versionCmd := newVersionCommand()
	root.AddCommand(versionCmd)

	activeDeps := bindDeprecations(root, versionCmd, currentVer, cfg, rc.deprecations)

	validateAndCheck := func(cmd *cobra.Command) error {
		if opts.output != "text" && opts.output != "json" {
			return fmt.Errorf("%s %q", opts.local("Invalid --output value", "--output 的值无效"), opts.output)
		}
		if flags.Changed("lang") && opts.lang != "en" && opts.lang != "zh-CN" {
			return fmt.Errorf("%s %q", opts.local("Invalid --lang value", "--lang 的值无效"), opts.lang)
		}
		return checkDeprecations(cmd, activeDeps, cfg, tracker, &opts, stderr)
	}

	root.AddCommand(listCommand(&opts, stdout, validateAndCheck), showCommand(&opts, stdout, validateAndCheck))
	root.AddCommand(editCommands(&opts, stdout, validateAndCheck)...)
	var helpErr error
	runHelp := func(cmd *cobra.Command, positional []string) error {
		if len(positional) > 0 {
			return fmt.Errorf("%s %q", opts.local("Unknown argument", "未知参数"), positional[0])
		}
		if err := validateAndCheck(cmd); err != nil {
			return err
		}
		if rc.onAction != nil {
			rc.onAction(cmd.Name())
		}
		return opts.help(cmd, stdout)
	}

	root.RunE = func(cmd *cobra.Command, positional []string) error {
		if len(positional) > 0 {
			return fmt.Errorf("%s %q", opts.local("Unknown argument", "未知参数"), positional[0])
		}
		if err := validateAndCheck(cmd); err != nil {
			return err
		}
		if opts.showVersion {
			if rc.onAction != nil {
				rc.onAction("version")
			}
			return opts.renderVersion(currentVer, stdout)
		}
		if rc.onAction != nil {
			rc.onAction(cmd.Name())
		}
		return opts.help(cmd, stdout)
	}

	versionCmd.RunE = func(cmd *cobra.Command, positional []string) error {
		if len(positional) > 0 {
			return fmt.Errorf("%s %q", opts.local("Unknown argument", "未知参数"), positional[0])
		}
		if err := validateAndCheck(cmd); err != nil {
			return err
		}
		if rc.onAction != nil {
			rc.onAction("version")
		}
		return opts.renderVersion(currentVer, stdout)
	}

	helpFunc := func(cmd *cobra.Command, _ []string) {
		helpErr = runHelp(cmd, cmd.Flags().Args())
	}
	root.SetHelpFunc(helpFunc)
	versionCmd.SetHelpFunc(helpFunc)

	flagParseFailed := false
	flagErrFunc := func(_ *cobra.Command, err error) error {
		flagParseFailed = true
		eff := opts
		if !flags.Changed("lang") && pre.lang != "" {
			eff.lang = pre.lang
		}
		return eff.flagError(err)
	}
	root.SetFlagErrorFunc(flagErrFunc)
	versionCmd.SetFlagErrorFunc(flagErrFunc)

	err = root.Execute()
	if err == nil {
		err = helpErr
	}
	if err == nil {
		return exitOK
	}

	errOpts := opts
	if flagParseFailed {
		if pre.jsonMode() {
			errOpts.json = true
		}
		if !flags.Changed("lang") && pre.lang != "" {
			errOpts.lang = pre.lang
		}
	}

	var he *hosts.Error
	if errors.As(err, &he) {
		en, zh := hostMessages[he.Code].en, hostMessages[he.Code].zh
		if he.Code == "invalid_value" && he.Detail == "Port" {
			en = "Port expects a number between 1 and 65535 (use --force with set to write anyway)"
			zh = "Port 要求 1 至 65535 的数字（set 可使用 --force 强制写入）"
			he.Detail = ""
		}
		status := 1
		if he.Code == "invalid_value" || he.Code == "invalid_usage" {
			status = 2
		}
		return writeError(errOpts, stdout, stderr, he.Code, strings.TrimSpace(errOpts.local(en, zh)+" "+he.Detail), status)
	}
	var depErr *deprecation.DeprecatedOptionError
	if errors.As(err, &depErr) {
		return writeError(errOpts, stdout, stderr, "deprecated_option", formatDeprecatedError(errOpts, depErr), exitInvalidUsage)
	}
	var cfgErr *settings.InvalidConfigError
	if errors.As(err, &cfgErr) {
		return writeConfigError(errOpts, stdout, stderr, cfgErr)
	}
	return writeError(errOpts, stdout, stderr, "invalid_usage", err.Error(), exitInvalidUsage)
}

func writeError(opts options, stdout, stderr io.Writer, code, message string, exitCode int) int {
	if opts.jsonMode() {
		_ = json.NewEncoder(stdout).Encode(errorPayload{
			Schema: version.SchemaVersion,
			Error: errorDetail{
				Code:    code,
				Message: message,
			},
		})
	} else {
		_, _ = fmt.Fprintln(stderr, message)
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

func (o options) help(cmd *cobra.Command, out io.Writer) error {
	visibleCmds := visibleSubcommands(cmd)
	var cmdNames []string
	var cmdLines strings.Builder
	cmdDescriptions := map[string]struct{ en, zh string }{
		"version": {en: "Show version information", zh: "显示版本信息"},
	}
	for _, sub := range visibleCmds {
		cmdNames = append(cmdNames, sub.Name())
		desc := cmdDescriptions[sub.Name()]
		if sub.Short != "" && sub.Annotations["zh"] != "" {
			desc.en = sub.Short
			desc.zh = sub.Annotations["zh"]
		}
		fmt.Fprintf(&cmdLines, "  %-18s %s\n", sub.Name(), o.local(desc.en, desc.zh))
	}

	var usage string
	if cmd.Parent() == nil {
		if len(visibleCmds) > 0 {
			usage = cmd.Name() + o.local(" [command] [flags]", " [命令] [选项]")
		} else {
			usage = cmd.Name() + o.local(" [flags]", " [选项]")
		}
	} else {
		usage = cmd.Parent().CommandPath() + " " + cmd.Use + o.local(" [flags]", " [选项]")
	}

	visibleFlags := collectVisibleFlags(cmd)
	var flagNames []string
	var flagLines strings.Builder
	descriptions := map[string]string{
		"all": "显示模式块", "allow-exec": "允许 OpenSSH 计算 Match exec", "dry-run": "预览差异", "yes": "确认删除", "hostName": "主机名", "hostname": "主机名", "port": "端口", "user": "登录用户", "tag": "标签", "group": "分组", "force": "允许超出范围的值", "option": "设置 Key=Value", "split": "拆分当前别名", "all-aliases": "编辑整个共享块",
		"help":    "显示帮助",
		"json":    "输出 JSON",
		"lang":    "语言 (en, zh-CN)",
		"output":  "输出格式 (text, json)",
		"version": "显示版本",
	}
	for _, f := range visibleFlags {
		name := "--" + f.Name
		if f.Shorthand != "" {
			flagNames = append(flagNames, "-"+f.Shorthand)
			name = "-" + f.Shorthand + ", " + name
		}
		flagNames = append(flagNames, "--"+f.Name)
		if f.Value.Type() == "string" {
			name += o.local(" <value>", " <值>")
		}
		fmt.Fprintf(&flagLines, "  %-18s %s\n", name, o.local(f.Usage, descriptions[f.Name]))
	}

	if o.jsonMode() {
		return json.NewEncoder(out).Encode(helpPayload{
			Schema:   version.SchemaVersion,
			Name:     cmd.Name(),
			Usage:    usage,
			Commands: cmdNames,
			Flags:    flagNames,
		})
	}

	summary := o.local("Manage SSH configuration.", "管理 SSH 配置。")
	if cmd.Short != "" && cmd.Annotations["zh"] != "" {
		summary = o.local(cmd.Short, cmd.Annotations["zh"])
	}
	if cmd.Name() == "version" {
		summary = o.local("Show version information.", "显示版本信息。")
	}

	var b strings.Builder
	fmt.Fprintf(&b, "%s\n\n%s: %s\n", summary, o.local("Usage", "用法"), usage)
	if len(cmdNames) > 0 {
		fmt.Fprintf(&b, "\n%s:\n%s", o.local("Commands", "命令"), cmdLines.String())
	}
	fmt.Fprintf(&b, "\n%s:\n%s", o.local("Options", "选项"), flagLines.String())
	_, err := io.WriteString(out, b.String())
	return err
}

func visibleSubcommands(cmd *cobra.Command) []*cobra.Command {
	var subs []*cobra.Command
	for _, sub := range cmd.Commands() {
		if sub.Hidden {
			continue
		}
		subs = append(subs, sub)
	}
	sort.Slice(subs, func(i, j int) bool { return subs[i].Name() < subs[j].Name() })
	return subs
}

func collectVisibleFlags(cmd *cobra.Command) []*pflag.Flag {
	byName := make(map[string]*pflag.Flag)
	addSet := func(fs *pflag.FlagSet) {
		if fs == nil {
			return
		}
		fs.VisitAll(func(f *pflag.Flag) {
			if f.Hidden {
				return
			}
			byName[f.Name] = f
		})
	}
	addSet(cmd.InheritedFlags())
	addSet(cmd.PersistentFlags())
	addSet(cmd.LocalFlags())

	names := make([]string, 0, len(byName))
	for name := range byName {
		names = append(names, name)
	}
	sort.Strings(names)

	flags := make([]*pflag.Flag, 0, len(names))
	for _, name := range names {
		flags = append(flags, byName[name])
	}
	return flags
}
