package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"strings"

	"github.com/bestony/sshc/internal/connect"
	"github.com/bestony/sshc/internal/deprecation"
	"github.com/bestony/sshc/internal/hosts"
	"github.com/bestony/sshc/internal/knock"
	"github.com/bestony/sshc/internal/knownhosts"
	"github.com/bestony/sshc/internal/safewrite"
	"github.com/bestony/sshc/internal/settings"
	"github.com/bestony/sshc/internal/sshagent"
	sc "github.com/bestony/sshc/internal/sshconfig"
	"github.com/bestony/sshc/internal/sshkey"
	"github.com/bestony/sshc/internal/terminal"
	"github.com/bestony/sshc/internal/tui"
	"github.com/bestony/sshc/internal/ui"
	"github.com/bestony/sshc/internal/version"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

const (
	exitError         = 1
	exitOK            = 0
	exitInvalidUsage  = 2
	exitInvalidConfig = 3
	exitToolNotFound  = 127
)

type options struct {
	config                string
	configFlagSet         bool
	color                 string
	colorSet              bool
	outTheme, errTheme    *ui.Theme
	lang, output          string
	json                  bool
	showVersion           bool
	getenv                func(string) string
	userHomeDir           func() (string, error)
	goos                  string
	configWarnings        []settings.Warning
	configWarningsEmitted bool
	permWarningsEmitted   bool
}

func (o options) formattedConfigWarnings() []string {
	return formatSettingsWarnings(o, o.configWarnings)
}

func (o *options) emitConfigWarnings(stderr io.Writer) {
	if o.configWarningsEmitted || len(o.configWarnings) == 0 {
		return
	}
	o.configWarningsEmitted = true
	for _, msg := range o.formattedConfigWarnings() {
		if o.errTheme != nil {
			_, _ = fmt.Fprintln(stderr, o.errTheme.WarnText(msg))
		} else {
			_, _ = fmt.Fprintln(stderr, ui.SymbolWarning+" "+msg)
		}
	}
}

func isEnvelopeJSONCommand(cmd *cobra.Command) bool {
	if cmd == nil {
		return false
	}
	if _, ok := envelopeCommandLabel(cmd); ok {
		return true
	}
	switch cmd.CommandPath() {
	case "sshc ls", "sshc export", "sshc doctor", "sshc files", "sshc include", "sshc include add", "sshc mv", "sshc settings", "sshc settings set", "sshc settings unset", "sshc knock", "sshc knock set", "sshc knock unset",
		"sshc template", "sshc template save", "sshc template ls", "sshc template show", "sshc template rm":
		return true
	default:
		return false
	}
}

func (o options) jsonMode() bool { return o.json || o.output == "json" }

func (o options) effectiveConfig() string {
	if o.config != "" {
		return o.config
	}
	return o.env("SSHC_CONFIG")
}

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
	streamOpts            ui.StreamOptions
	onRootRun             func(options, *ui.Theme, *ui.Theme) error
	version               *version.SemVer
	getenv                func(string) string
	userHomeDir           func() (string, error)
	checkDial             func(ctx context.Context, network, address string) (net.Conn, error)
	stdin                 io.Reader
	lookPath              func(string) (string, error)
	detectSSHVersion      func(context.Context) (hosts.OpenSSHVersion, bool)
	auditPermissions      func(sshDir string, files []string, homeDir string) []safewrite.PermissionIssue
	knockOpts             *knock.Options
	knownLoadOpts         []sc.LoadOption
	filesLoadOpts         []sc.LoadOption
	onBeforeIncludeCommit func()
	runKeyscan            func(ctx context.Context, args []string) ([]byte, []byte, error)
	keyHooks              keyHooks
	agentListOpts         sshagent.ListOptions
	deprecations          []deprecatedBinding
	onAction              func(cmdName string)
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
	pre.userHomeDir = userHomeDir
	pre.goos = rc.streamOpts.GOOS
	proxyMode := isProxyInvocation(args)
	doctorMode := isDoctorInvocation(args)

	var currentVer version.SemVer
	if rc.version != nil {
		currentVer = *rc.version
	} else {
		parsed, err := version.Current()
		if err != nil {
			if proxyMode {
				_, _ = fmt.Fprintln(stderr, pre.local(fmt.Sprintf("Invalid build version: %v", err), fmt.Sprintf("无效的构建版本号: %v", err)))
				return exitInvalidConfig
			}
			return writeError(pre, stdout, stderr, "invalid_config",
				pre.local(fmt.Sprintf("Invalid build version: %v", err), fmt.Sprintf("无效的构建版本号: %v", err)),
				exitInvalidConfig)
		}
		currentVer = parsed
	}

	compReq := isCompletionRequest(args)
	envOutput := settings.OutputText
	if rawOut := getenv("SSHC_OUTPUT"); rawOut != "" {
		if mode, ok := settings.ParseOutputMode(rawOut); ok {
			envOutput = mode
		} else if !compReq {
			msg := pre.local(
				fmt.Sprintf("Invalid SSHC_OUTPUT value %q", rawOut),
				fmt.Sprintf("环境变量 SSHC_OUTPUT 的值无效 %q", rawOut),
			)
			if proxyMode {
				_, _ = fmt.Fprintln(stderr, msg)
				return exitError
			}
			errTheme, restoreErr := ui.NewStreamTheme(stderr, pre.jsonMode(), pre.colorPolicy(settings.Default()), rc.streamOpts)
			if restoreErr != nil {
				defer restoreErr()
			}
			if errTheme.Enabled() {
				if restoreOut := ui.GuardConsoleMode(stdout, rc.streamOpts); restoreOut != nil {
					defer restoreOut()
				}
			}
			pre.errTheme = errTheme
			if !doctorMode {
				pre.emitPermissionWarnings(stderr)
			}
			return writeError(pre, stdout, stderr, "invalid_config", msg, exitInvalidConfig)
		}
	}
	baseSettings := settings.Load(getenv, userHomeDir)
	cfg := baseSettings.Settings
	cfg.Output = envOutput

	opts := options{getenv: getenv, userHomeDir: userHomeDir, goos: rc.streamOpts.GOOS}
	if !compReq {
		opts.configWarnings = baseSettings.Warnings
	}
	tracker := deprecation.NewTracker()

	root := &cobra.Command{
		Use:           "sshc",
		Short:         "Manage SSH configuration.",
		Annotations:   map[string]string{"zh": "管理 SSH 配置。"},
		Args:          cobra.ArbitraryArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.CompletionOptions.DisableDefaultCmd = true
	root.CompletionOptions.SetDefaultShellCompDirective(cobra.ShellCompDirectiveNoFileComp)
	root.SetHelpCommand(&cobra.Command{Hidden: true})
	root.SetArgs(args)
	if rc.stdin != nil {
		root.SetIn(rc.stdin)
	}
	root.SetOut(stdout)
	root.SetErr(stderr)

	flags := root.PersistentFlags()
	flags.StringVar(&opts.config, "config", "", "SSH configuration for read-only commands and connections")
	flags.BoolVar(&opts.json, "json", false, "Write JSON output")
	flags.StringVar(&opts.output, "output", string(settings.OutputText), "Output format (text, json)")
	flags.StringVar(&opts.lang, "lang", "", "Language (en, zh-CN)")
	flags.StringVar(&opts.color, "color", string(settings.ColorAuto), "Color output (auto, always, never)")
	// Apply env defaults after flag registration so Cobra flag DefValue stays static for docs.
	opts.config = getenv("SSHC_CONFIG")
	opts.output = string(cfg.Output)
	root.Flags().BoolP("help", "h", false, "Show help")
	_ = root.Flags().SetAnnotation("help", cobra.FlagSetByCobraAnnotation, []string{"true"})
	interactive := root.Flags().Bool("tui", false, "Browse, check, connect, and edit hosts")
	tuiTags := root.Flags().StringArray("tag", nil, "Filter TUI hosts by tag (repeatable, AND; requires --tui)")
	tuiGroup := root.Flags().String("group", "", "Filter TUI hosts by group (requires --tui)")
	root.Flags().BoolVar(&opts.showVersion, "version", false, "Show version")
	_ = root.Flags().SetAnnotation("version", cobra.FlagSetByCobraAnnotation, []string{"true"})

	versionCmd := newVersionCommand()
	_ = versionCmd.Flags().SetAnnotation("help", cobra.FlagSetByCobraAnnotation, []string{"true"})
	root.AddCommand(versionCmd)

	activeDeps := bindDeprecations(root, versionCmd, currentVer, cfg, rc.deprecations)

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

	validateFlagsAndDeps := func(cmd *cobra.Command, emitStderrWarnings bool) error {
		opts.configFlagSet = flags.Changed("config")
		if opts.configFlagSet && opts.config == "" {
			return fmt.Errorf("%s", opts.local("--config requires a path", "--config 需要路径"))
		}
		if opts.output != "text" && opts.output != "json" {
			return fmt.Errorf("%s %q", opts.local("Invalid --output value", "--output 的值无效"), opts.output)
		}
		if flags.Changed("lang") && opts.lang != "en" && opts.lang != "zh-CN" {
			return fmt.Errorf("%s %q", opts.local("Invalid --lang value", "--lang 的值无效"), opts.lang)
		}
		opts.colorSet = flags.Changed("color")
		if _, ok := settings.ParseColorMode(opts.color); !ok {
			return fmt.Errorf("%s %q", opts.local("Invalid --color value", "--color 的值无效"), opts.color)
		}
		initThemes(opts)
		opts.outTheme = outTheme
		opts.errTheme = errTheme
		if err := checkDeprecations(cmd, activeDeps, cfg, tracker, &opts, stderr); err != nil {
			return err
		}
		if !compReq && !proxyMode && !doctorMode {
			opts.emitPermissionWarnings(stderr)
		}
		if emitStderrWarnings {
			opts.emitConfigWarnings(stderr)
		}
		return nil
	}
	validateAndCheck := func(cmd *cobra.Command) error {
		return validateFlagsAndDeps(cmd, !suppressesStderrConfigWarnings(cmd, opts.jsonMode()))
	}

	root.AddCommand(connectionCommands(&opts, stdout, stderr, validateAndCheck)...)
	root.AddCommand(listCommand(&opts, stdout, validateAndCheck), exportCommand(&opts, stdout, validateAndCheck), showCommand(&opts, stdout, validateAndCheck), tagsCommand(&opts, stdout, validateAndCheck))
	root.AddCommand(filesCommand(&opts, stdout, validateAndCheck, rc.userHomeDir, rc.filesLoadOpts))
	root.AddCommand(includeCommand(&opts, stdout, validateAndCheck, rc.userHomeDir, rc.filesLoadOpts, rc.onBeforeIncludeCommit))
	root.AddCommand(mvCommand(&opts, stdout, validateAndCheck))
	root.AddCommand(checkCommand(&opts, stdout, validateAndCheck, rc.userHomeDir, rc.checkDial))
	root.AddCommand(doctorCommand(&opts, stdout, validateAndCheck, rc))
	root.AddCommand(knockCommand(&opts, stdout, validateAndCheck, rc))
	root.AddCommand(proxyCommand(&opts, stdout, stderr, rc))
	root.AddCommand(knownCommand(&opts, stdout, validateAndCheck, rc.streamOpts.Prober, rc.userHomeDir, rc.knownLoadOpts, rc.runKeyscan))
	root.AddCommand(keyCommand(&opts, stdout, validateAndCheck, rc.streamOpts.Prober, rc.userHomeDir, rc.keyHooks))
	root.AddCommand(agentCommand(&opts, stdout, validateAndCheck, rc.userHomeDir, rc.agentListOpts))
	root.AddCommand(templateCommand(&opts, stdout, validateAndCheck, rc.userHomeDir))
	root.AddCommand(editCommands(&opts, stdout, validateAndCheck, rc.streamOpts.Prober, rc.userHomeDir)...)
	root.AddCommand(settingsCommand(&opts, stdout, validateAndCheck, getenv, userHomeDir))
	completionCmd := completionCommand(root, &opts, stdout, validateAndCheck)
	root.AddCommand(completionCmd)
	root.AddCommand(helpCommand(root, &opts, stdout, validateAndCheck))
	root.AddCommand(manCommand(root, &opts, stdout, currentVer, validateAndCheck))
	registerCompletions(root, &opts, userHomeDir)
	var helpErr error
	runHelp := func(cmd *cobra.Command, positional []string) error {
		if len(positional) > 0 {
			return fmt.Errorf("%s %q", opts.local("Unknown argument", "未知参数"), positional[0])
		}
		if err := validateFlagsAndDeps(cmd, true); err != nil {
			return err
		}
		if rc.onAction != nil {
			rc.onAction(cmd.Name())
		}
		if rc.onRootRun != nil && cmd == root {
			return rc.onRootRun(opts, outTheme, errTheme)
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
		hasTUIFilter := root.Flags().Changed("tag") || root.Flags().Changed("group")
		if *interactive {
			if opts.jsonMode() {
				return errors.New(opts.local("--tui is incompatible with JSON output", "--tui 与 JSON 输出不兼容"))
			}
			for _, tag := range *tuiTags {
				if err := hosts.ValidateFilterTag(tag); err != nil {
					return err
				}
			}
			if root.Flags().Changed("group") {
				if err := hosts.ValidateFilterGroup(*tuiGroup); err != nil {
					return err
				}
			}
			return tui.Run(os.Stdin, stdout, opts.local, outTheme, opts.config, hosts.Filter{Tags: *tuiTags, Group: *tuiGroup})
		}
		if hasTUIFilter {
			return &hosts.Error{
				Code:   "invalid_usage",
				Detail: opts.local("--tag and --group on root require --tui", "根级 --tag 和 --group 仅配合 --tui 使用"),
			}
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
		if rc.onRootRun != nil && cmd == root {
			return rc.onRootRun(opts, outTheme, errTheme)
		}
		if !opts.jsonMode() {
			return opts.shortHelp(stdout)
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
	flagErrFunc := func(cmd *cobra.Command, err error) error {
		flagParseFailed = true
		eff := opts
		if !flags.Changed("lang") && pre.lang != "" {
			eff.lang = pre.lang
		}
		if cmd.Name() == "connect" || cmd.Name() == "cmd" {
			return &connect.Failure{Code: "invalid_usage", Detail: eff.flagError(err).Error()}
		}
		return eff.flagError(err)
	}
	root.SetFlagErrorFunc(flagErrFunc)
	versionCmd.SetFlagErrorFunc(flagErrFunc)

	executedCmd, err := root.ExecuteC()
	if err == nil {
		err = helpErr
	}
	if err == nil {
		return exitOK
	}
	var silentErr *silentExitError
	if errors.As(err, &silentErr) {
		return silentErr.code
	}

	var status sshExit
	if errors.As(err, &status) {
		return int(status)
	}
	var pe *proxyError
	if errors.As(err, &pe) {
		_, _ = fmt.Fprintln(stderr, pe.message)
		return pe.exitCode
	}
	if proxyMode || (executedCmd != nil && executedCmd.Name() == "proxy") {
		msg := err.Error()
		if flagParseFailed {
			msg = "invalid_usage: " + msg
		}
		_, _ = fmt.Fprintln(stderr, msg)
		if flagParseFailed {
			return exitInvalidUsage
		}
		return exitError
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

	errOpts = mergeOptions(errOpts, pre, flags)
	initThemes(errOpts)
	errOpts.errTheme = errTheme
	if !compReq && !proxyMode && !doctorMode && !isHiddenInternalCommand(executedCmd) {
		errOpts.emitPermissionWarnings(stderr)
	}
	if code, text, status, ok := connectionError(err, errOpts); ok {
		return writeError(errOpts, stdout, stderr, code, text, status)
	}
	var ce *cmdError
	if errors.As(err, &ce) {
		return writeCommandError(errOpts, stdout, stderr, ce)
	}
	if executedCmd != nil && flagParseFailed {
		switch executedCmd.CommandPath() {
		case "sshc ls", "sshc export", "sshc check", "sshc doctor", "sshc files", "sshc include", "sshc include add", "sshc mv", "sshc settings set", "sshc settings unset", "sshc knock", "sshc knock set", "sshc knock unset",
			"sshc template", "sshc template save", "sshc template ls", "sshc template show", "sshc template rm":
			cmdName := strings.TrimPrefix(executedCmd.CommandPath(), "sshc ")
			return writeCommandError(errOpts, stdout, stderr, &cmdError{
				command:  cmdName,
				code:     "invalid_usage",
				message:  err.Error(),
				exitCode: exitInvalidUsage,
			})
		case "sshc settings":
			return writeCommandError(errOpts, stdout, stderr, &cmdError{
				command:  "settings",
				code:     "invalid_usage",
				message:  err.Error(),
				exitCode: exitInvalidUsage,
			})
		case "sshc man":
			return writeCommandError(errOpts, stdout, stderr, &cmdError{
				command:  "man",
				code:     "invalid_usage",
				message:  err.Error(),
				exitCode: exitInvalidUsage,
			})
		default:
			if label, ok := envelopeCommandLabel(executedCmd); ok {
				return writeCommandError(errOpts, stdout, stderr, &cmdError{
					command:  label,
					code:     "invalid_usage",
					message:  err.Error(),
					exitCode: exitInvalidUsage,
				})
			}
		}
	}
	var khErr *knownhosts.Error
	if errors.As(err, &khErr) {
		return writeCommandError(errOpts, stdout, stderr, mapKnownError(errOpts, commandPathLabel(executedCmd), khErr))
	}
	var keyErr *sshkey.Error
	if errors.As(err, &keyErr) {
		return writeCommandError(errOpts, stdout, stderr, mapKeyError(errOpts, commandPathLabel(executedCmd), keyErr))
	}
	var agentErr *sshagent.Error
	if errors.As(err, &agentErr) {
		return writeCommandError(errOpts, stdout, stderr, mapAgentError(errOpts, commandPathLabel(executedCmd), agentErr))
	}
	var tuiErr *tui.Error
	if errors.As(err, &tuiErr) {
		return writeError(errOpts, stdout, stderr, tuiErr.Code, tuiErr.Error(), exitError)
	}
	var ttyErr *terminal.TTYRequiredError
	if errors.As(err, &ttyErr) {
		return writeError(errOpts, stdout, stderr, "tty_required", FormatTTYRequiredError(errOpts.chinese(), ttyErr), exitError)
	}
	var he *hosts.Error
	if errors.As(err, &he) {
		status := exitError
		if he.Code == "invalid_value" || he.Code == "invalid_usage" {
			status = exitInvalidUsage
		}
		switch {
		case he.Code == "invalid_value" && strings.HasPrefix(he.Detail, "target_not_included:"):
			target := strings.TrimPrefix(he.Detail, "target_not_included:")
			msg := fmt.Sprintf(
				errOpts.local(
					"Target file %s is not in the Include tree of ~/.ssh/config; run \"sshc include add\" first",
					"目标文件 %s 不在 ~/.ssh/config 的 Include 树内，请先运行 \"sshc include add\" 将其纳入配置树",
				),
				prettyPathWithHome(target, errOpts.homeDir()),
			)
			return writeError(errOpts, stdout, stderr, he.Code, msg, status)
		case he.Code == "invalid_value" && strings.HasPrefix(he.Detail, "target_is_directory:"):
			target := strings.TrimPrefix(he.Detail, "target_is_directory:")
			msg := fmt.Sprintf(
				errOpts.local(
					"Target path %s is a directory, not a configuration file",
					"目标路径 %s 是目录而非配置文件",
				),
				prettyPathWithHome(target, errOpts.homeDir()),
			)
			return writeError(errOpts, stdout, stderr, he.Code, msg, status)
		}
		message := hostMessages[he.Code]
		detail := he.Detail
		en, zh := message.en, message.zh
		if he.Code == "invalid_value" && he.Detail == "Port" {
			en = "Port expects a number between 1 and 65535 (use --force with set to write anyway)"
			zh = "Port 要求 1 至 65535 的数字（set 可使用 --force 强制写入）"
			detail = ""
		}
		return writeError(errOpts, stdout, stderr, he.Code, strings.TrimSpace(errOpts.local(en, zh)+" "+detail), status)
	}
	var depErr *deprecation.DeprecatedOptionError
	if errors.As(err, &depErr) {
		return writeError(errOpts, stdout, stderr, "deprecated_option", formatDeprecatedError(errOpts, depErr), exitInvalidUsage)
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
		if opts.errTheme != nil {
			message = opts.errTheme.ErrorText(message)
		}
		_, _ = fmt.Fprintln(stderr, message)
	}
	return exitCode
}

func writeCommandError(opts options, stdout, stderr io.Writer, ce *cmdError) int {
	if opts.jsonMode() {
		if usesStructuredWarningsName(ce.command) {
			warnings := []WarningItem{}
			if !opts.configWarningsEmitted && len(opts.configWarnings) > 0 && ce.command != "settings set" && ce.command != "settings unset" {
				warnings = opts.structuredConfigWarnings()
			}
			_ = json.NewEncoder(stdout).Encode(structuredEnvelope{
				Schema:  version.SchemaVersion,
				Command: ce.command,
				OK:      false,
				Data:    nil,
				Error: &errorDetail{
					Code:    ce.code,
					Message: ce.message,
				},
				Warnings: warnings,
			})
			return ce.exitCode
		}
		warnings := []string{}
		if !opts.configWarningsEmitted && len(opts.configWarnings) > 0 {
			warnings = opts.formattedConfigWarnings()
		}
		_ = json.NewEncoder(stdout).Encode(commandEnvelope{
			Schema:  version.SchemaVersion,
			Command: ce.command,
			OK:      false,
			Data:    nil,
			Error: &errorDetail{
				Code:    ce.code,
				Message: ce.message,
			},
			Warnings: warnings,
		})
	} else {
		msg := ce.message
		if opts.errTheme != nil {
			msg = opts.errTheme.ErrorText(msg)
		}
		_, _ = fmt.Fprintln(stderr, msg)
	}
	return ce.exitCode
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
	cmd.InitDefaultHelpFlag()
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
		"all": "显示模式块", "config": "只读命令和连接使用的 SSH 配置", "expand": "展开显式 SSH 选项",
		"allow-exec":    "允许 OpenSSH 计算 Match exec",
		"delay":         "敲门间隔时长",
		"dir":           "生成 man 手册页的目标根目录（包含 man1 和 man5）",
		"dry-run":       "预览差异",
		"store":         "序列存储位置 (config, keyring)",
		"strict":        "将 warn 级诊断也视为失败（退出码 1）",
		"yes":           "免询问确认",
		"replace":       "替换该主机的旧指纹条目",
		"type":          "密钥算法 (ed25519, rsa, ecdsa)",
		"out":           "私钥输出路径",
		"no-passphrase": "使用空口令生成密钥",
		"key":           "待部署的公钥 (.pub) 路径",
		"host":          "目标主机别名",
		"global":        "写入 ~/.ssh/config 的全局 Host * 块",
		"hostname":      "主机名",
		"port":          "端口",
		"timeout":       "超时时长",
		"user":          "登录用户",
		"add":           "添加主机标签（可重复）",
		"rm":            "移除主机标签（可重复）",
		"unset":         "清除主机分组",
		"tag":           "标签",
		"group":         "分组",
		"desc":          "主机说明",
		"file":          "目标配置文件路径",
		"from":          "源主机别名",
		"template":      "套用已保存的命名模板",
		"like":          "复制已有主机的选项",
		"force":         "强制覆盖或允许超出范围的值",
		"option":        "设置 Key=Value",
		"split":         "拆分当前别名",
		"all-aliases":   "编辑整个共享块",
		"tui":           "浏览、检查、连接和编辑主机",
		"color":         "颜色输出 (auto, always, never)",
		"help":          "显示帮助",
		"json":          "输出 JSON",
		"lang":          "语言 (en, zh-CN)",
		"output":        "输出格式 (text, json)",
		"version":       "显示版本",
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
		zhDesc := descriptions[f.Name]
		if cmd.CommandPath() == "sshc knock set" && f.Name == "force" {
			zhDesc = "覆盖已有的 ProxyCommand（ProxyJump 一律拒绝）"
		}
		if cmd.CommandPath() == "sshc man" && f.Name == "dry-run" {
			zhDesc = "预览将生成的文件而不写入磁盘"
		}
		if cmd.CommandPath() == "sshc template save" && f.Name == "force" {
			zhDesc = "覆盖已存在的同名模板"
		}
		if cmd.CommandPath() == "sshc add" && f.Name == "file" {
			zhDesc = "Include 树中的目标配置文件路径"
		}
		if cmd.CommandPath() == "sshc include add" && f.Name == "file" {
			zhDesc = "目标配置文件（须已在 Include 树中）"
		}
		if cmd.CommandPath() == "sshc mv" {
			switch f.Name {
			case "file":
				zhDesc = "Include 树中的目标配置文件路径"
			case "from":
				zhDesc = "多处定义时指定源配置文件路径"
			case "split":
				zhDesc = "从多别名块中仅拆移当前别名"
			}
		}
		if cmd.CommandPath() == "sshc ls" || cmd.CommandPath() == "sshc export" {
			if f.Name == "tag" {
				zhDesc = "按标签筛选主机（可重复，取交集）"
			}
			if f.Name == "group" {
				zhDesc = "按分组筛选主机"
			}
		}
		if cmd.Parent() == nil && f.Name == "tag" {
			zhDesc = "按标签预筛选 TUI 主机（可重复，取交集；需配合 --tui）"
		}
		if cmd.Parent() == nil && f.Name == "group" {
			zhDesc = "按分组预筛选 TUI 主机（需配合 --tui）"
		}
		fmt.Fprintf(&flagLines, "  %-18s %s\n", name, o.local(f.Usage, zhDesc))
	}

	if o.jsonMode() {
		if cmd.Parent() == nil {
			resolved := o.resolveSSHConfig()
			var cfgFile *string
			if resolved.Path != "" {
				p := resolved.Path
				cfgFile = &p
			}
			return json.NewEncoder(out).Encode(rootHelpPayload{
				Schema:       version.SchemaVersion,
				Name:         cmd.Name(),
				Usage:        usage,
				Commands:     cmdNames,
				Flags:        flagNames,
				ConfigFile:   cfgFile,
				ConfigSource: string(resolved.Source),
			})
		}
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
	fmt.Fprintf(&b, "%s\n\n%s %s\n", summary, o.outTheme.HeadingText(o.local("Usage:", "用法:")), usage)
	if len(cmdNames) > 0 {
		fmt.Fprintf(&b, "\n%s\n%s", o.outTheme.HeadingText(o.local("Commands:", "命令:")), cmdLines.String())
	}
	fmt.Fprintf(&b, "\n%s\n%s", o.outTheme.HeadingText(o.local("Options:", "选项:")), flagLines.String())
	if cmd.Long != "" {
		note := cmd.Long
		if zhLong := cmd.Annotations["long_zh"]; zhLong != "" {
			note = o.local(cmd.Long, zhLong)
		}
		fmt.Fprintf(&b, "\n%s\n", note)
	}
	if cmd.Example != "" {
		fmt.Fprintf(&b, "\n%s\n", o.outTheme.HeadingText(o.local("Examples:", "示例:")))
		for _, line := range strings.Split(cmd.Example, "\n") {
			fmt.Fprintf(&b, "  %s\n", line)
		}
	}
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

func isHiddenInternalCommand(cmd *cobra.Command) bool {
	if cmd == nil {
		return false
	}
	switch cmd.Name() {
	case "proxy", "__complete", "__completeNoDesc":
		return true
	default:
		return false
	}
}

func mergeOptions(parsed, pre options, flags *pflag.FlagSet) options {
	merged := parsed
	merged.permWarningsEmitted = parsed.permWarningsEmitted || pre.permWarningsEmitted
	if merged.userHomeDir == nil {
		merged.userHomeDir = pre.userHomeDir
	}
	if merged.goos == "" {
		merged.goos = pre.goos
	}
	if flags != nil && flags.Changed("config") {
		merged.configFlagSet = true
	} else if pre.configFlagSet {
		merged.config = pre.config
		merged.configFlagSet = true
	}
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
