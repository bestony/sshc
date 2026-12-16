package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/bestony/sshc/internal/askpass"
	"github.com/bestony/sshc/internal/connect"
	"github.com/bestony/sshc/internal/deprecation"
	"github.com/bestony/sshc/internal/hosts"
	"github.com/bestony/sshc/internal/knock"
	"github.com/bestony/sshc/internal/knownhosts"
	"github.com/bestony/sshc/internal/safewrite"
	"github.com/bestony/sshc/internal/schema"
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
	configFlag            string
	configFlagSet         bool
	color                 string
	colorSet              bool
	schema                string
	schemaSet             bool
	outTheme, errTheme    *ui.Theme
	lang, output          string
	langSet               bool
	outputSet             bool
	json                  bool
	showVersion           bool
	getenv                func(string) string
	userHomeDir           func() (string, error)
	goos                  string
	settings              settings.Settings
	verifyLookPath        func(string) (string, error)
	verifyRunSSH          func(ctx context.Context, bin string, args []string) ([]byte, error)
	verifyTimeout         time.Duration
	configWarnings        []settings.Warning
	configWarningsEmitted bool
	permWarningsEmitted   bool
	compAfterDash         bool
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

func (o options) jsonMode() bool { return o.json || o.output == "json" }

func (o options) effectiveConfig() string {
	resolved := o.resolveSSHConfig()
	if resolved.Source == ConfigSourceDefault {
		return ""
	}
	return resolved.Path
}

func (o options) env(key string) string {
	if o.getenv != nil {
		return o.getenv(key)
	}
	return os.Getenv(key)
}

func (o options) chinese() bool {
	mode := o.settings.Lang
	if mode == "" {
		mode = settings.LangAuto
	}
	if parsed, ok := settings.ParseLangFlag(o.lang); ok {
		mode = parsed
	} else if raw := o.env("SSHC_LANG"); raw != "" {
		if parsed, ok := settings.ParseLangMode(raw); ok {
			mode = parsed
		}
	}
	return settings.EffectiveLang(mode, o.env) == settings.LangZHCN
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
	streamOpts                  ui.StreamOptions
	onRootRun                   func(options, *ui.Theme, *ui.Theme) error
	version                     *version.SemVer
	versionCheckOpts            *version.CheckOptions
	updateCheckNow              func() time.Time
	updateCheckSpawn            func(exe string, args []string) error
	updateCheckExe              func() (string, error)
	updateCheckDetect           *version.ChannelDetectOptions
	getenv                      func(string) string
	userHomeDir                 func() (string, error)
	checkDial                   func(ctx context.Context, network, address string) (net.Conn, error)
	stdin                       io.Reader
	lookPath                    func(string) (string, error)
	terminalStat                func(string) (os.FileInfo, error)
	launchTerminal              func(connect.TerminalPlan) error
	launchCode                  func(connect.CodePlan) error
	verifyLookPath              func(string) (string, error)
	verifyRunSSH                func(ctx context.Context, bin string, args []string) ([]byte, error)
	verifyTimeout               time.Duration
	detectSSHVersion            func(context.Context) (hosts.OpenSSHVersion, bool)
	askpassExecutable           func() (string, error)
	askpassSecretReader         askpass.SecretReader
	askpassInspector            askpass.ProcessInspector
	askpassPrompter             askpass.TerminalPrompter
	askpassStateStore           *askpass.StateStore
	auditPermissions            func(sshDir string, files []string, homeDir string) []safewrite.PermissionIssue
	knockOpts                   *knock.Options
	knownLoadOpts               []sc.LoadOption
	filesLoadOpts               []sc.LoadOption
	onBeforeIncludeCommit       func()
	onBeforeBackupRestoreCommit func()
	onBeforeImportCommit        func()
	runKeyscan                  func(ctx context.Context, args []string) ([]byte, []byte, error)
	execBaseEnv                 []string
	execBuildCommand            func(ctx context.Context, path string, args, env []string) *exec.Cmd
	keyHooks                    keyHooks
	passHooks                   passHooks
	agentListOpts               sshagent.ListOptions
	deprecations                []deprecatedBinding
	onAction                    func(cmdName string)
	onCommandTree               func(*cobra.Command)
	inspectOnly                 bool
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

	// Load settings strictly read-only at the very start so even the earliest
	// diagnostics (e.g. invalid SSHC_OUTPUT, invalid build version, flag errors,
	// and direct askpass callbacks) honor config.toml's lang and color settings.
	var baseSettings settings.Result
	var cfg settings.Settings
	if rc.inspectOnly {
		cfg = settings.Default()
	} else {
		baseSettings = settings.Load(getenv, userHomeDir)
		cfg = baseSettings.Settings
	}

	compReq := isCompletionRequest(args)
	pre := prescanOptions(args, getenv)
	pre.userHomeDir = userHomeDir
	pre.goos = rc.streamOpts.GOOS
	pre.settings = cfg
	if cbPrompt, ok := detectAskpassCallback(args, stdout, getenv, rc); ok {
		return runAskpassDirect(context.Background(), cbPrompt, pre, stdout, stderr, rc)
	}
	proxyMode := isProxyInvocation(args)
	askpassMode := isAskpassInvocation(args)
	updateCheckMode := isUpdateCheckInvocation(args)
	doctorMode := isDoctorInvocation(args)
	if !compReq && !proxyMode && !askpassMode && !updateCheckMode {
		pre.configWarnings = baseSettings.Warnings
	}

	var currentVer version.SemVer
	if rc.version != nil {
		currentVer = *rc.version
	} else {
		parsed, err := version.Current()
		if err != nil {
			if updateCheckMode {
				return exitOK
			}
			if proxyMode || askpassMode {
				_, _ = fmt.Fprintln(stderr, pre.local(fmt.Sprintf("Invalid build version: %v", err), fmt.Sprintf("无效的构建版本号: %v", err)))
				return exitInvalidConfig
			}
			return writeEnvelopeError(pre, stdout, stderr, "sshc", "invalid_config",
				pre.local(fmt.Sprintf("Invalid build version: %v", err), fmt.Sprintf("无效的构建版本号: %v", err)),
				exitInvalidConfig)
		}
		currentVer = parsed
	}

	if updateCheckMode {
		return runHiddenUpdateCheck(currentVer, getenv, userHomeDir, rc)
	}
	if rawOut := getenv("SSHC_OUTPUT"); rawOut != "" {
		if _, ok := settings.ParseOutputMode(rawOut); !ok && !compReq && !askpassMode {
			msg := pre.local(
				fmt.Sprintf("Invalid SSHC_OUTPUT value %q", rawOut),
				fmt.Sprintf("环境变量 SSHC_OUTPUT 的值无效 %q", rawOut),
			)
			if proxyMode {
				_, _ = fmt.Fprintln(stderr, msg)
				return exitError
			}
			errTheme, restoreErr := ui.NewStreamTheme(stderr, pre.jsonMode(), pre.colorPolicy(cfg), rc.streamOpts)
			if restoreErr != nil {
				defer restoreErr()
			}
			if errTheme.Enabled() {
				if restoreOut := ui.GuardConsoleMode(stdout, rc.streamOpts); restoreOut != nil {
					defer restoreOut()
				}
			}
			pre.errTheme = errTheme
			if len(pre.configWarnings) > 0 {
				filtered := make([]settings.Warning, 0, len(pre.configWarnings))
				for _, w := range pre.configWarnings {
					if w.Code == settings.WarnInvalidEnv && w.EnvVar == "SSHC_OUTPUT" {
						continue
					}
					filtered = append(filtered, w)
				}
				pre.configWarnings = filtered
			}
			if !doctorMode {
				pre.emitPermissionWarnings(stderr)
			}
			return writeEnvelopeError(pre, stdout, stderr, "sshc", "invalid_config", msg, exitInvalidConfig)
		}
	}
	if !pre.outputSet && !pre.json {
		pre.output = string(cfg.Output)
	}

	opts := options{
		schema:         schema.VersionV1,
		getenv:         getenv,
		userHomeDir:    userHomeDir,
		goos:           rc.streamOpts.GOOS,
		settings:       cfg,
		verifyLookPath: rc.verifyLookPath,
		verifyRunSSH:   rc.verifyRunSSH,
		verifyTimeout:  rc.verifyTimeout,
	}
	if compReq && len(args) > 1 {
		opts.compAfterDash = slices.Contains(args[1:len(args)-1], "--")
	}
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
	flags.StringVar(&opts.configFlag, "config", "", "SSH configuration file path")
	flags.BoolVar(&opts.json, "json", false, "Write JSON output")
	flags.StringVar(&opts.output, "output", string(settings.OutputText), "Output format (text, json)")
	flags.StringVar(&opts.lang, "lang", "", "Language (en, zh-CN)")
	flags.StringVar(&opts.color, "color", string(settings.ColorAuto), "Color output (auto, always, never)")
	flags.StringVar(&opts.schema, "schema", schema.VersionV1, "JSON schema version (v1)")
	// Apply env/config defaults after flag registration so Cobra flag DefValue stays static for docs.
	opts.output = string(cfg.Output)
	root.Flags().BoolP("help", "h", false, "Show help")
	_ = root.Flags().SetAnnotation("help", cobra.FlagSetByCobraAnnotation, []string{"true"})
	interactive := root.Flags().Bool("tui", false, "Browse, check, connect, and edit hosts")
	tuiTags := root.Flags().StringArray("tag", nil, "Filter TUI hosts by tag (repeatable, AND; requires --tui)")
	tuiGroup := root.Flags().String("group", "", "Filter TUI hosts by group (requires --tui)")
	root.Flags().BoolVar(&opts.showVersion, "version", false, "Show version")
	_ = root.Flags().SetAnnotation("version", cobra.FlagSetByCobraAnnotation, []string{"true"})

	var checkUpdate bool
	versionCmd := newVersionCommand(&checkUpdate)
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

	validateFlagsAndDeps := func(cmd *cobra.Command, isHelp bool) error {
		cmdLabel := errorCommandLabel(cmd)
		opts.configFlagSet = flags.Changed("config")
		if opts.configFlagSet && opts.configFlag == "" {
			return &cmdError{
				command:  cmdLabel,
				code:     "invalid_usage",
				message:  opts.local("--config requires a path", "--config 需要路径"),
				exitCode: exitInvalidUsage,
			}
		}
		opts.outputSet = flags.Changed("output")
		if opts.output != "text" && opts.output != "json" {
			return &cmdError{
				command:  cmdLabel,
				code:     "invalid_usage",
				message:  fmt.Sprintf("%s %q", opts.local("Invalid --output value", "--output 的值无效"), opts.output),
				exitCode: exitInvalidUsage,
			}
		}
		opts.langSet = flags.Changed("lang")
		if opts.langSet {
			if _, ok := settings.ParseLangFlag(opts.lang); !ok {
				return &cmdError{
					command:  cmdLabel,
					code:     "invalid_usage",
					message:  fmt.Sprintf("%s %q", opts.local("Invalid --lang value", "--lang 的值无效"), opts.lang),
					exitCode: exitInvalidUsage,
				}
			}
		}
		opts.colorSet = flags.Changed("color")
		if _, ok := settings.ParseColorMode(opts.color); !ok {
			return &cmdError{
				command:  cmdLabel,
				code:     "invalid_usage",
				message:  fmt.Sprintf("%s %q", opts.local("Invalid --color value", "--color 的值无效"), opts.color),
				exitCode: exitInvalidUsage,
			}
		}
		opts.schemaSet = flags.Changed("schema")
		if !schema.SupportedVersion(opts.schema) {
			return &cmdError{
				command:  cmdLabel,
				code:     "invalid_value",
				message:  invalidSchemaVersionMessage(opts, opts.schema),
				exitCode: exitInvalidUsage,
			}
		}
		initThemes(opts)
		opts.outTheme = outTheme
		opts.errTheme = errTheme
		if err := checkDeprecations(cmd, activeDeps, cfg, tracker, &opts, stderr); err != nil {
			return err
		}
		if !compReq && !proxyMode && !askpassMode && !doctorMode {
			opts.emitPermissionWarnings(stderr)
		}
		emitStderrWarnings := !suppressesStderrConfigWarnings(cmd, opts.jsonMode())
		if isHelp {
			emitStderrWarnings = !opts.jsonMode()
		}
		if emitStderrWarnings {
			opts.emitConfigWarnings(stderr)
		}
		return nil
	}
	validateAndCheck := func(cmd *cobra.Command) error {
		return validateFlagsAndDeps(cmd, false)
	}

	root.AddCommand(connectionCommands(&opts, rc.stdin, stdout, stderr, rc.streamOpts.Prober, validateAndCheck, rc)...)
	root.AddCommand(codeCommand(&opts, stdout, stderr, validateAndCheck, rc))
	root.AddCommand(tunnelCommand(&opts, rc.stdin, stdout, stderr, validateAndCheck, rc.lookPath))
	root.AddCommand(listCommand(&opts, stdout, validateAndCheck), exportCommand(&opts, stdout, validateAndCheck), importCommand(&opts, stdout, validateAndCheck, userHomeDir, rc.onBeforeImportCommit), showCommand(&opts, stdout, validateAndCheck, rc.lookPath), tagsCommand(&opts, stdout, validateAndCheck))
	root.AddCommand(filesCommand(&opts, stdout, validateAndCheck, rc.userHomeDir, rc.filesLoadOpts))
	root.AddCommand(includeCommand(&opts, stdout, validateAndCheck, rc.userHomeDir, rc.filesLoadOpts, rc.onBeforeIncludeCommit))
	root.AddCommand(mvCommand(&opts, stdout, validateAndCheck))
	root.AddCommand(execCommand(&opts, stdout, validateAndCheck, rc.streamOpts.Prober, rc))
	root.AddCommand(checkCommand(&opts, stdout, validateAndCheck, rc.userHomeDir, rc.checkDial))
	root.AddCommand(doctorCommand(&opts, stdout, validateAndCheck, rc))
	root.AddCommand(knockCommand(&opts, stdout, validateAndCheck, rc))
	root.AddCommand(proxyCommand(&opts, stdout, stderr, rc))
	root.AddCommand(knownCommand(&opts, stdout, validateAndCheck, rc.streamOpts.Prober, rc.userHomeDir, rc.knownLoadOpts, rc.runKeyscan))
	kh := rc.keyHooks
	if kh.lookPath == nil {
		kh.lookPath = rc.lookPath
	}
	root.AddCommand(keyCommand(&opts, stdout, validateAndCheck, rc.streamOpts.Prober, rc.userHomeDir, kh, rc.agentListOpts, rc.filesLoadOpts))
	root.AddCommand(agentCommand(&opts, stdout, validateAndCheck, rc.userHomeDir, rc.agentListOpts))
	root.AddCommand(askpassCommand(&opts, stdout, stderr, validateAndCheck, rc))
	root.AddCommand(hiddenAskpassCommand(&opts, stdout, stderr, rc))
	root.AddCommand(hiddenUpdateCheckCommand())
	root.AddCommand(passCommand(&opts, rc.stdin, stdout, stderr, validateAndCheck, rc.streamOpts.Prober, cfg.SecretStore, rc))
	root.AddCommand(templateCommand(&opts, stdout, validateAndCheck, rc.userHomeDir))
	root.AddCommand(editCommands(&opts, stdout, validateAndCheck, rc.streamOpts.Prober, rc.userHomeDir)...)
	root.AddCommand(backupCommand(&opts, stdout, validateAndCheck, rc.streamOpts.Prober, userHomeDir, rc.onBeforeBackupRestoreCommit))
	root.AddCommand(settingsCommand(&opts, stdout, validateAndCheck, getenv, userHomeDir))
	root.AddCommand(schemaCommand(&opts, stdout, validateAndCheck))
	completionCmd := completionCommand(root, &opts, stdout, validateAndCheck)
	root.AddCommand(completionCmd)
	root.AddCommand(helpCommand(root, &opts, stdout, validateAndCheck))
	root.AddCommand(manCommand(root, &opts, stdout, currentVer, validateAndCheck))
	registerCompletions(root, &opts, userHomeDir)
	if compReq {
		localizeCommandTreeForCompletion(root, pre.chinese())
	}
	if rc.onCommandTree != nil {
		rc.onCommandTree(root)
	}
	if rc.inspectOnly {
		return exitOK
	}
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
			return tui.RunWithOptions(os.Stdin, stdout, opts.local, outTheme, opts.effectiveConfig(), hosts.Filter{Tags: *tuiTags, Group: *tuiGroup}, tui.RunOptions{
				SSH:         opts.settings.SSHSpec(),
				BackupKeep:  opts.settings.Backup,
				Verify:      opts.buildVerifyOptions(false),
				UserHomeDir: userHomeDir,
				LookPath:    rc.lookPath,
				TargetOS:    opts.targetOS(),
			})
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
		if checkUpdate {
			var checkOpts version.CheckOptions
			if rc.versionCheckOpts != nil {
				checkOpts = *rc.versionCheckOpts
			}
			res, err := version.CheckLatest(context.Background(), currentVer, checkOpts)
			if err != nil {
				return mapVersionCheckError(opts, err)
			}
			var upgradeCmd string
			if !opts.jsonMode() && res.UpdateAvailable != nil && *res.UpdateAvailable {
				hint := detectCLIUpgradeHint(res.ReleaseURL, opts, getenv, userHomeDir, rc)
				upgradeCmd = hint.Command
			}
			return opts.renderVersionCheck(res, upgradeCmd, stdout)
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
		if cmd.Name() == "connect" || cmd.Name() == "cmd" || cmd.Name() == "code" || cmd.Name() == "tunnel" {
			return &connect.Failure{Code: "invalid_usage", Detail: eff.flagError(err).Error()}
		}
		return eff.flagError(err)
	}
	root.SetFlagErrorFunc(flagErrFunc)
	versionCmd.SetFlagErrorFunc(flagErrFunc)

	if !compReq && cfg.Output == settings.OutputJSON && cfg.OutputSource == settings.SourceFile && isInteractiveNonJSONTarget(root, args) {
		opts.output = string(settings.OutputText)
		if !pre.outputSet && !pre.json {
			pre.output = string(settings.OutputText)
		}
	}

	executedCmd, err := root.ExecuteC()
	if err == nil {
		err = helpErr
	}
	finish := func(o options, code int) int {
		maybeRunBackgroundUpdateCheck(updateCheckPostRun{
			opts:            o,
			currentVer:      currentVer,
			executedCmd:     executedCmd,
			exitCode:        code,
			flagParseFailed: flagParseFailed,
			interactive:     *interactive,
			compReq:         compReq,
			proxyMode:       proxyMode,
			askpassMode:     askpassMode,
			updateCheckMode: updateCheckMode,
			stderr:          stderr,
			getenv:          getenv,
			userHomeDir:     userHomeDir,
			rc:              rc,
		})
		return code
	}
	if err == nil {
		return finish(opts, exitOK)
	}
	var silentErr *silentExitError
	if errors.As(err, &silentErr) {
		return finish(opts, silentErr.code)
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
	var ae *askpassError
	if errors.As(err, &ae) {
		_, _ = fmt.Fprintln(stderr, ae.message)
		return ae.exitCode
	}
	if proxyMode || askpassMode || (executedCmd != nil && (executedCmd.Name() == "proxy" || executedCmd.Name() == "__askpass")) {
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
	if !compReq && !proxyMode && !askpassMode && !doctorMode && !isHiddenInternalCommand(executedCmd) {
		errOpts.emitPermissionWarnings(stderr)
	}
	cmdLabel := errorCommandLabel(executedCmd)
	if code, text, status, ok := connectionError(err, errOpts); ok {
		return finish(errOpts, writeEnvelopeError(errOpts, stdout, stderr, cmdLabel, code, text, status))
	}
	var ce *cmdError
	if errors.As(err, &ce) {
		return finish(errOpts, writeEnvelopeError(errOpts, stdout, stderr, ce.command, ce.code, ce.message, ce.exitCode))
	}
	if executedCmd != nil && flagParseFailed {
		return writeEnvelopeError(errOpts, stdout, stderr, cmdLabel, "invalid_usage", err.Error(), exitInvalidUsage)
	}
	var khErr *knownhosts.Error
	if errors.As(err, &khErr) {
		mapped := mapKnownError(errOpts, cmdLabel, khErr)
		return finish(errOpts, writeEnvelopeError(errOpts, stdout, stderr, mapped.command, mapped.code, mapped.message, mapped.exitCode))
	}
	var keyErr *sshkey.Error
	if errors.As(err, &keyErr) {
		mapped := mapKeyError(errOpts, cmdLabel, keyErr)
		return finish(errOpts, writeEnvelopeError(errOpts, stdout, stderr, mapped.command, mapped.code, mapped.message, mapped.exitCode))
	}
	var agentErr *sshagent.Error
	if errors.As(err, &agentErr) {
		mapped := mapAgentError(errOpts, cmdLabel, agentErr)
		return finish(errOpts, writeEnvelopeError(errOpts, stdout, stderr, mapped.command, mapped.code, mapped.message, mapped.exitCode))
	}
	var tuiErr *tui.Error
	if errors.As(err, &tuiErr) {
		return finish(errOpts, writeEnvelopeError(errOpts, stdout, stderr, cmdLabel, tuiErr.Code, tuiErr.Error(), exitError))
	}
	var ttyErr *terminal.TTYRequiredError
	if errors.As(err, &ttyErr) {
		return writeEnvelopeError(errOpts, stdout, stderr, cmdLabel, "invalid_usage", FormatTTYRequiredError(errOpts.chinese(), ttyErr), exitInvalidUsage)
	}
	if mapped, ok := mapVerifyError(errOpts, cmdLabel, err); ok {
		return finish(errOpts, writeEnvelopeError(errOpts, stdout, stderr, mapped.command, mapped.code, mapped.message, mapped.exitCode))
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
			rootDisplay := prettyPathWithHome(errOpts.resolveSSHConfig().Path, errOpts.homeDir())
			if rootDisplay == "" {
				rootDisplay = "~/.ssh/config"
			}
			msg := fmt.Sprintf(
				errOpts.local(
					"Target file %s is not in the Include tree of %s; run \"sshc include add\" first",
					"目标文件 %s 不在 %s 的 Include 树内，请先运行 \"sshc include add\" 将其纳入配置树",
				),
				prettyPathWithHome(target, errOpts.homeDir()),
				rootDisplay,
			)
			return finish(errOpts, writeEnvelopeError(errOpts, stdout, stderr, cmdLabel, he.Code, msg, status))
		case he.Code == "invalid_value" && strings.HasPrefix(he.Detail, "target_is_directory:"):
			target := strings.TrimPrefix(he.Detail, "target_is_directory:")
			msg := fmt.Sprintf(
				errOpts.local(
					"Target path %s is a directory, not a configuration file",
					"目标路径 %s 是目录而非配置文件",
				),
				prettyPathWithHome(target, errOpts.homeDir()),
			)
			return finish(errOpts, writeEnvelopeError(errOpts, stdout, stderr, cmdLabel, he.Code, msg, status))
		case he.Code == "unsupported_platform":
			return finish(errOpts, writeEnvelopeError(errOpts, stdout, stderr, cmdLabel, he.Code, unsupportedTemplatePlatformMessage(errOpts, he.Detail), status))
		}
		message := hostMessages[he.Code]
		detail := he.Detail
		en, zh := message.en, message.zh
		if he.Code == "invalid_value" && he.Detail == "Port" {
			en = "Port expects a number between 1 and 65535 (use --force with set to write anyway)"
			zh = "Port 要求 1 至 65535 的数字（set 可使用 --force 强制写入）"
			detail = ""
		}
		return finish(errOpts, writeEnvelopeError(errOpts, stdout, stderr, cmdLabel, he.Code, strings.TrimSpace(errOpts.local(en, zh)+" "+detail), status))
	}
	var depErr *deprecation.DeprecatedOptionError
	if errors.As(err, &depErr) {
		return writeEnvelopeError(errOpts, stdout, stderr, cmdLabel, "deprecated_option", formatDeprecatedError(errOpts, depErr), exitInvalidUsage)
	}
	return writeEnvelopeError(errOpts, stdout, stderr, cmdLabel, "invalid_usage", err.Error(), exitInvalidUsage)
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

func commandSummaryZH(cmd *cobra.Command) string {
	if cmd == nil {
		return ""
	}
	if zh := cmd.Annotations["zh"]; zh != "" {
		return zh
	}
	if cmd.Name() == "version" {
		return "显示版本信息"
	}
	return ""
}

var defaultFlagDescriptionsZH = map[string]string{
	"all":           "显示模式块",
	"check":         "检查 GitHub 上的最新正式发布（不自动升级）",
	"config":        "SSH 配置文件路径",
	"expand":        "展开显式 SSH 选项",
	"allow-exec":    "允许 OpenSSH 计算 Match exec",
	"no-effective":  "仅查看配置文件中写入的选项，不调用 ssh",
	"no-verify":     "跳过写后 ssh -G 校验",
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
	"bind":          "安装并验证成功后向主机写入 IdentityFile",
	"host":          "目标主机别名",
	"global":        "写入 ~/.ssh/config 的全局 Host * 块",
	"hostname":      "主机名",
	"parallel":      "最大并发主机数（默认 8）",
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
	"template":      "套用内置或自定义命名模板",
	"like":          "复制已有主机的选项",
	"local":         "本地端口转发 ([bind_address:]port:host:hostport)",
	"remote":        "远端端口转发 ([bind_address:]port:host:hostport)",
	"dynamic":       "动态 SOCKS 端口转发 ([bind_address:]port)",
	"force":         "强制覆盖或允许超出范围的值",
	"overwrite":     "在原文件原位置覆盖已存在的同名主机",
	"option":        "设置 Key=Value",
	"split":         "拆分当前别名",
	"all-aliases":   "编辑整个共享块",
	"new-window":    "在系统默认终端的新窗口中建立连接",
	"terminal":      "在指定终端的新窗口中建立连接（terminal、iterm2、windows-terminal、gnome-terminal、wezterm、kitty）",
	"tui":           "浏览、检查、连接和编辑主机",
	"color":         "颜色输出 (auto, always, never)",
	"help":          "显示帮助",
	"json":          "输出 JSON",
	"lang":          "语言 (en, zh-CN)",
	"output":        "输出格式 (text, json)",
	"schema":        "JSON schema 版本 (v1)",
	"shell":         "目标 shell 类型 (bash, zsh, fish, powershell)",
	"version":       "显示版本",
}

func flagDescriptionZH(cmd *cobra.Command, f *pflag.Flag) string {
	if f == nil {
		return ""
	}
	zhDesc := defaultFlagDescriptionsZH[f.Name]
	if cmd == nil {
		return zhDesc
	}
	path := cmd.CommandPath()
	switch path {
	case "sshc knock set":
		if f.Name == "force" {
			return "覆盖已有的 ProxyCommand（ProxyJump 一律拒绝）"
		}
	case "sshc man":
		if f.Name == "dry-run" {
			return "预览将生成的文件而不写入磁盘"
		}
	case "sshc template save":
		if f.Name == "force" {
			return "覆盖已存在的同名模板"
		}
	case "sshc tunnel add":
		if f.Name == "force" {
			return "覆盖已存在的同名端口转发预设"
		}
	case "sshc set":
		switch f.Name {
		case "template":
			return "套用内置或自定义命名模板（默认仅补齐缺失选项，传 --force 覆盖冲突项）"
		case "force":
			return "覆盖冲突的模板选项或允许写入超出范围的值"
		}
	case "sshc add":
		if f.Name == "file" {
			return "Include 树中的目标配置文件路径"
		}
	case "sshc include add":
		if f.Name == "file" {
			return "目标配置文件（须已在 Include 树中）"
		}
	case "sshc import json":
		switch f.Name {
		case "file":
			return "新增主机的目标配置文件（须位于 Include 树内）"
		case "overwrite":
			return "在原文件原位置覆盖已存在的同名主机"
		case "dry-run":
			return "预览导入差异，不写入文件"
		}
	case "sshc mv":
		switch f.Name {
		case "file":
			return "Include 树中的目标配置文件路径"
		case "from":
			return "多处定义时指定源配置文件路径"
		case "split":
			return "从多别名块中仅拆移当前别名"
		}
	case "sshc connect":
		switch f.Name {
		case "tag":
			return "按标签预筛选交互列表主机（可重复，取交集；仅无别名时生效）"
		case "group":
			return "按分组预筛选交互列表主机（仅无别名时生效）"
		}
	case "sshc key copy":
		switch f.Name {
		case "tag":
			return "按标签批量选择配置主机（可重复，取交集）"
		case "group":
			return "按分组批量选择配置主机"
		case "port":
			return "临时覆盖 SSH 端口（1-65535，不修改配置）"
		case "split":
			return "从共享块中仅拆分绑定当前别名（需配合 --bind）"
		case "all-aliases":
			return "对整个共享块写入 IdentityFile（需配合 --bind）"
		case "force":
			return "覆盖主机块已有的 IdentityFile（需配合 --bind）"
		case "dry-run":
			return "预览待安装公钥与配置差异，不执行 ssh 或写入文件"
		case "no-verify":
			return "跳过写后 ssh -G 校验（需配合 --bind）"
		}
	case "sshc ls", "sshc export":
		switch f.Name {
		case "tag":
			return "按标签筛选主机（可重复，取交集）"
		case "group":
			return "按分组筛选主机"
		}
	case "sshc exec":
		switch f.Name {
		case "tag":
			return "按标签筛选主机（可重复，取交集）"
		case "group":
			return "按分组筛选主机"
		case "parallel":
			return "最大并发主机数（默认 8）"
		case "timeout":
			return "单机执行超时时长（如 30s、5s）"
		case "yes":
			return "跳过多主机执行前的交互确认"
		}
	case "sshc backup restore":
		switch f.Name {
		case "yes":
			return "免询问确认恢复"
		case "dry-run":
			return "预览恢复差异，不写入文件"
		}
	case "sshc pass set":
		if f.Name == "dry-run" {
			return "预览 auth=password 差异，不询问密码也不写入"
		}
	case "sshc pass rm":
		if f.Name == "dry-run" {
			return "预览删除差异，不修改凭据库或配置文件"
		}
	}
	if cmd.Parent() == nil {
		switch f.Name {
		case "tag":
			return "按标签预筛选 TUI 主机（可重复，取交集；需配合 --tui）"
		case "group":
			return "按分组预筛选 TUI 主机（需配合 --tui）"
		}
	}
	return zhDesc
}

func (o options) help(cmd *cobra.Command, out io.Writer) error {
	cmd.InitDefaultHelpFlag()
	visibleCmds := visibleSubcommands(cmd)
	var cmdNames []string
	var cmdLines strings.Builder
	for _, sub := range visibleCmds {
		cmdNames = append(cmdNames, sub.Name())
		enDesc := sub.Short
		zhDesc := commandSummaryZH(sub)
		if enDesc == "" && sub.Name() == "version" {
			enDesc = "Show version information"
		}
		if zhDesc == "" {
			zhDesc = enDesc
		}
		fmt.Fprintf(&cmdLines, "  %-18s %s\n", sub.Name(), o.local(enDesc, zhDesc))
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
		zhDesc := flagDescriptionZH(cmd, f)
		if zhDesc == "" {
			zhDesc = f.Usage
		}
		fmt.Fprintf(&flagLines, "  %-18s %s\n", name, o.local(f.Usage, zhDesc))
	}

	if o.jsonMode() {
		data := schema.CommandHelpData{
			Name:     cmd.Name(),
			Usage:    usage,
			Commands: cmdNames,
			Flags:    schema.NonNilSlice(flagNames),
		}
		if cmd.Parent() == nil {
			resolved := o.resolveSSHConfig()
			var cfgFile *string
			if resolved.Path != "" {
				p := resolved.Path
				cfgFile = &p
			}
			data.ConfigFile = schema.FromPtr(cfgFile)
			data.ConfigSource = string(resolved.Source)
		}
		return writeEnvelopeOK(out, &o, "help", data, nil)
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
	case "proxy", "__askpass", "__update-check", "__complete", "__completeNoDesc":
		return true
	default:
		return false
	}
}

// isInteractiveNonJSONTarget reports whether Cobra resolves args to an interactive or
// binary-stream command that does not support JSON output (connect, --tui, foreground
// tunnel, or hidden proxy), excluding help requests (-h/--help).
func isInteractiveNonJSONTarget(root *cobra.Command, args []string) bool {
	target, cmdArgs, _ := root.Find(args)
	if target == nil {
		return false
	}
	var isRootTUI bool
	switch target.CommandPath() {
	case root.CommandPath():
		isRootTUI = true
	case "sshc connect", "sshc tunnel", "sshc proxy":
		// Interactive or binary-stream target unless help is requested.
	default:
		return false
	}

	cmdFlags := target.Flags()
	sawTUI := false
	for i := 0; i < len(cmdArgs); i++ {
		arg := cmdArgs[i]
		if arg == "--" {
			break
		}
		if arg == "-h" || arg == "--help" {
			return false
		}
		if strings.HasPrefix(arg, "--help=") {
			if b, err := strconv.ParseBool(strings.TrimPrefix(arg, "--help=")); err == nil && b {
				return false
			}
			continue
		}
		if strings.HasPrefix(arg, "-h=") {
			if b, err := strconv.ParseBool(strings.TrimPrefix(arg, "-h=")); err == nil && b {
				return false
			}
			continue
		}
		if isRootTUI {
			if arg == "--tui" {
				sawTUI = true
				continue
			}
			if strings.HasPrefix(arg, "--tui=") {
				if b, err := strconv.ParseBool(strings.TrimPrefix(arg, "--tui=")); err == nil {
					sawTUI = b
				}
				continue
			}
		}
		if strings.HasPrefix(arg, "--") && len(arg) > 2 && !strings.Contains(arg, "=") {
			if f := cmdFlags.Lookup(arg[2:]); f != nil && f.NoOptDefVal == "" {
				i++
			}
			continue
		}
		if strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "--") && len(arg) == 2 {
			if f := cmdFlags.ShorthandLookup(arg[1:2]); f != nil && f.NoOptDefVal == "" {
				i++
			}
			continue
		}
	}
	if isRootTUI {
		return sawTUI
	}
	return true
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
	if merged.settings.Lang == "" && pre.settings.Lang != "" {
		merged.settings = pre.settings
	}
	if flags != nil && flags.Changed("config") {
		merged.configFlagSet = true
	} else if pre.configFlagSet {
		merged.configFlag = pre.configFlag
		merged.configFlagSet = true
	}
	if flags == nil || !flags.Changed("json") {
		merged.json = pre.json
	}
	if flags != nil && flags.Changed("output") {
		merged.outputSet = true
	} else {
		merged.output = pre.output
		merged.outputSet = pre.outputSet
	}
	if flags != nil && flags.Changed("lang") {
		merged.langSet = true
	} else if pre.langSet {
		merged.lang = pre.lang
		merged.langSet = true
	}
	if flags != nil && flags.Changed("color") {
		merged.colorSet = true
	} else if pre.colorSet {
		merged.color = pre.color
		merged.colorSet = true
	}
	if flags != nil && flags.Changed("schema") {
		merged.schemaSet = true
	} else if pre.schemaSet {
		merged.schema = pre.schema
		merged.schemaSet = true
	}
	if merged.schema == "" && !merged.schemaSet {
		merged.schema = schema.VersionV1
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
