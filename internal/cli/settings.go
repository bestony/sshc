package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/bestony/sshc/internal/deprecation"
	"github.com/bestony/sshc/internal/settings"
	"github.com/bestony/sshc/internal/ui"
	"github.com/bestony/sshc/internal/version"
	"github.com/spf13/cobra"
)

type settingsItemJSON struct {
	Key        string `json:"key"`
	Value      any    `json:"value"`
	Default    any    `json:"default"`
	Source     string `json:"source"`
	SourceType string `json:"source_type"`
	Invalid    bool   `json:"invalid"`
}

type settingsDataJSON struct {
	ConfigFile   *string            `json:"config_file"`
	ConfigExists bool               `json:"config_exists"`
	Items        []settingsItemJSON `json:"items"`
	UnknownKeys  []string           `json:"unknown_keys"`
}

type settingsEditDataJSON struct {
	Key     string  `json:"key"`
	Old     any     `json:"old"`
	New     any     `json:"new"`
	File    string  `json:"file"`
	Changed bool    `json:"changed"`
	DryRun  bool    `json:"dry_run"`
	Backup  *string `json:"backup"`
	Diff    *string `json:"diff,omitempty"`
}

func settingsCommand(
	o *options,
	w io.Writer,
	validate func(*cobra.Command) error,
	getenv func(string) string,
	userHomeDir func() (string, error),
) *cobra.Command {
	validateSub := func(cmd *cobra.Command, label string) error {
		o.configWarnings = nil
		o.configWarningsEmitted = true
		err := validate(cmd)
		if err == nil {
			return nil
		}
		var depErr *deprecation.DeprecatedOptionError
		if errors.As(err, &depErr) {
			return err
		}
		return &cmdError{
			command:  label,
			code:     "invalid_usage",
			message:  err.Error(),
			exitCode: exitInvalidUsage,
		}
	}

	buildCLIOverrides := func() settings.CLIOverrides {
		var cliOverrides settings.CLIOverrides
		if o.colorSet {
			if parsed, ok := settings.ParseColorMode(o.color); ok {
				cliOverrides.Color = parsed
				cliOverrides.ColorSet = true
			}
		}
		return cliOverrides
	}

	cmd := &cobra.Command{
		Use:               "settings",
		Short:             "Show effective sshc settings and their sources",
		Annotations:       map[string]string{"zh": "查看当前生效的 sshc 设置与来源"},
		Args:              cobra.ArbitraryArgs,
		ValidArgsFunction: cobra.NoFileCompletions,
		SilenceUsage:      true,
		SilenceErrors:     true,
	}

	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		if err := validate(cmd); err != nil {
			var depErr *deprecation.DeprecatedOptionError
			if errors.As(err, &depErr) {
				return err
			}
			return &cmdError{
				command:  "settings",
				code:     "invalid_usage",
				message:  err.Error(),
				exitCode: exitInvalidUsage,
			}
		}
		if len(args) > 0 {
			return &cmdError{
				command: "settings",
				code:    "invalid_usage",
				message: fmt.Sprintf(
					"%s %q (%s: sshc settings [set|unset])",
					o.local("Unknown argument", "未知参数"),
					args[0],
					o.local("Usage", "用法"),
				),
				exitCode: exitInvalidUsage,
			}
		}

		res := settings.Resolve(getenv, userHomeDir, buildCLIOverrides())
		warnings := formatSettingsWarnings(*o, res.Warnings)

		if o.jsonMode() {
			var cfgFile *string
			if res.ConfigPath != "" {
				p := res.ConfigPath
				cfgFile = &p
			}
			items := make([]settingsItemJSON, 0, len(res.Items))
			for _, item := range res.Items {
				items = append(items, settingsItemJSON{
					Key:        item.Key,
					Value:      item.Value,
					Default:    item.Default,
					Source:     item.Source,
					SourceType: string(item.SourceType),
					Invalid:    item.Invalid,
				})
			}
			unknownKeys := res.UnknownKeys
			if unknownKeys == nil {
				unknownKeys = []string{}
			}
			env := commandEnvelope{
				Schema:  version.SchemaVersion,
				Command: "settings",
				OK:      true,
				Data: settingsDataJSON{
					ConfigFile:   cfgFile,
					ConfigExists: res.ConfigExists,
					Items:        items,
					UnknownKeys:  unknownKeys,
				},
				Warnings: warnings,
			}
			return json.NewEncoder(w).Encode(env)
		}

		return renderSettingsText(w, *o, res)
	}

	var setDryRun bool
	setCmd := &cobra.Command{
		Use:           "set KEY VALUE",
		Short:         "Set an sshc setting in config.toml",
		Annotations:   map[string]string{"zh": "修改 config.toml 中的 sshc 设置"},
		Args:          cobra.ArbitraryArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := validateSub(cmd, "settings set"); err != nil {
				return err
			}
			if len(args) != 2 {
				return &cmdError{
					command:  "settings set",
					code:     "invalid_usage",
					message:  fmt.Sprintf("%s: sshc settings set KEY VALUE [--dry-run]", o.local("Usage", "用法")),
					exitCode: exitInvalidUsage,
				}
			}

			plan, err := settings.PlanSet(args[0], args[1], getenv, userHomeDir, buildCLIOverrides())
			if err != nil {
				return mapSettingsError(*o, "settings set", err)
			}
			return executeSettingsEditPlan(cmd, w, o, "settings set", plan, setDryRun)
		},
	}
	setCmd.Flags().BoolVar(&setDryRun, "dry-run", false, "Preview without writing")

	var unsetDryRun bool
	unsetCmd := &cobra.Command{
		Use:           "unset KEY",
		Short:         "Remove an sshc setting from config.toml to restore its default",
		Annotations:   map[string]string{"zh": "从 config.toml 移除 sshc 设置以恢复默认值"},
		Args:          cobra.ArbitraryArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := validateSub(cmd, "settings unset"); err != nil {
				return err
			}
			if len(args) != 1 {
				return &cmdError{
					command:  "settings unset",
					code:     "invalid_usage",
					message:  fmt.Sprintf("%s: sshc settings unset KEY [--dry-run]", o.local("Usage", "用法")),
					exitCode: exitInvalidUsage,
				}
			}

			plan, err := settings.PlanUnset(args[0], getenv, userHomeDir, buildCLIOverrides())
			if err != nil {
				return mapSettingsError(*o, "settings unset", err)
			}
			return executeSettingsEditPlan(cmd, w, o, "settings unset", plan, unsetDryRun)
		},
	}
	unsetCmd.Flags().BoolVar(&unsetDryRun, "dry-run", false, "Preview without writing")

	cmd.AddCommand(setCmd, unsetCmd)
	return cmd
}

func executeSettingsEditPlan(
	cmd *cobra.Command,
	w io.Writer,
	o *options,
	command string,
	plan *settings.Plan,
	dryRun bool,
) error {
	warnings := make([]WarningItem, 0, 1)
	if plan.Override != nil {
		warnings = append(warnings, WarningItem{
			Code:    "setting_overridden",
			Message: formatSettingsOverrideNotice(*o, plan.Override),
		})
	}

	if dryRun {
		diff := plan.Diff()
		if o.jsonMode() {
			return json.NewEncoder(w).Encode(structuredEnvelope{
				Schema:  version.SchemaVersion,
				Command: command,
				OK:      true,
				Data: settingsEditDataJSON{
					Key:     plan.Key,
					Old:     plan.Old,
					New:     plan.New,
					File:    plan.Snapshot.Path,
					Changed: false,
					DryRun:  true,
					Backup:  nil,
					Diff:    &diff,
				},
				Warnings: warnings,
			})
		}
		if diff != "" {
			emitUnifiedDiff(w, o, diff)
		} else {
			_, _ = fmt.Fprintln(w, formatSettingsNoChangeMessage(*o, plan))
		}
		if _, err := fmt.Fprintln(w, o.local("Dry run, nothing written", "预览完成，未写入文件")); err != nil {
			return err
		}
		emitSettingsEditTextWarnings(cmd.ErrOrStderr(), o, warnings)
		return nil
	}

	res, err := plan.Commit()
	if err != nil {
		return mapSettingsError(*o, command, err)
	}

	var backupPtr *string
	if res.Backup != "" {
		b := res.Backup
		backupPtr = &b
	}

	if o.jsonMode() {
		return json.NewEncoder(w).Encode(structuredEnvelope{
			Schema:  version.SchemaVersion,
			Command: command,
			OK:      true,
			Data: settingsEditDataJSON{
				Key:     plan.Key,
				Old:     plan.Old,
				New:     plan.New,
				File:    plan.Snapshot.Path,
				Changed: res.Changed,
				DryRun:  false,
				Backup:  backupPtr,
			},
			Warnings: warnings,
		})
	}

	if !res.Changed {
		if _, err := fmt.Fprintln(w, formatSettingsNoChangeMessage(*o, plan)); err != nil {
			return err
		}
	} else {
		msg := formatSettingsEditSuccessMessage(*o, plan)
		if o.outTheme != nil {
			msg = o.outTheme.SuccessText(msg)
		} else {
			msg = ui.SymbolSuccess + " " + msg
		}
		if _, err := fmt.Fprintln(w, msg); err != nil {
			return err
		}
	}
	emitSettingsEditTextWarnings(cmd.ErrOrStderr(), o, warnings)
	return nil
}

func emitSettingsEditTextWarnings(stderr io.Writer, o *options, warnings []WarningItem) {
	if len(warnings) == 0 {
		return
	}
	msgs := make([]string, len(warnings))
	for i, w := range warnings {
		msgs[i] = w.Message
	}
	emitTextWarnings(stderr, o, msgs)
}

func formatSettingsOverrideNotice(o options, ov *settings.OverrideInfo) string {
	return o.local(
		fmt.Sprintf("Effective value of %s is still %v (overridden by %s)", ov.Key, ov.Value, ov.Source),
		fmt.Sprintf("%s 当前生效值仍为 %v（仍由 %s 决定）", ov.Key, ov.Value, ov.Source),
	)
}

func formatSettingsEditSuccessMessage(o options, plan *settings.Plan) string {
	displayPath := prettyPathWithHome(plan.Snapshot.Path, o.homeDir())
	if plan.Action == "unset" {
		desc, _ := settings.LookupDescriptor(plan.Key)
		return o.local(
			fmt.Sprintf("Unset %s in %s (restored default: %v)", plan.Key, displayPath, desc.DefaultValue),
			fmt.Sprintf("已从 %s 移除 %s（已恢复默认值：%v）", displayPath, plan.Key, desc.DefaultValue),
		)
	}
	return o.local(
		fmt.Sprintf("Set %s = %v in %s", plan.Key, plan.New, displayPath),
		fmt.Sprintf("已将 %s 中的 %s 设为 %v", displayPath, plan.Key, plan.New),
	)
}

func formatSettingsNoChangeMessage(o options, plan *settings.Plan) string {
	displayPath := prettyPathWithHome(plan.Snapshot.Path, o.homeDir())
	if plan.Action == "unset" {
		return o.local(
			fmt.Sprintf("No change: %s is not set in %s", plan.Key, displayPath),
			fmt.Sprintf("无变更：%s 中未设置 %s", displayPath, plan.Key),
		)
	}
	return o.local(
		fmt.Sprintf("No change: %s is already %v in %s", plan.Key, plan.New, displayPath),
		fmt.Sprintf("无变更：%s 中的 %s 已为 %v", displayPath, plan.Key, plan.New),
	)
}

func mapSettingsError(o options, command string, err error) *cmdError {
	var se *settings.Error
	if !errors.As(err, &se) {
		return &cmdError{
			command:  command,
			code:     "write_failed",
			message:  err.Error(),
			exitCode: exitError,
		}
	}

	switch se.Code {
	case "invalid_value":
		if _, known := settings.LookupDescriptor(se.Key); !known {
			allowed := strings.Join(se.Allowed, ", ")
			return &cmdError{
				command: command,
				code:    "invalid_value",
				message: o.local(
					fmt.Sprintf("Unknown setting key %q (available keys: %s)", se.Key, allowed),
					fmt.Sprintf("不认识或尚未接入的设置键 %q（可用键：%s）", se.Key, allowed),
				),
				exitCode: exitInvalidUsage,
			}
		}
		allowed := strings.Join(se.Allowed, ", ")
		return &cmdError{
			command: command,
			code:    "invalid_value",
			message: o.local(
				fmt.Sprintf("Invalid value %q for %q (allowed: %s)", se.Value, se.Key, allowed),
				fmt.Sprintf("设置项 %q 的取值无效 %q（允许值：%s）", se.Key, se.Value, allowed),
			),
			exitCode: exitInvalidUsage,
		}
	case "invalid_config":
		path := se.Path
		if path == "" {
			path = "config.toml"
		}
		if se.Line > 0 {
			return &cmdError{
				command: command,
				code:    "invalid_config",
				message: o.local(
					fmt.Sprintf("Invalid TOML syntax in %q at line %d; fix the file before editing settings", path, se.Line),
					fmt.Sprintf("配置文件 %q 第 %d 行存在 TOML 语法错误，请先手动修复文件后再修改设置", path, se.Line),
				),
				exitCode: exitInvalidConfig,
			}
		}
		if se.Key != "" {
			return &cmdError{
				command: command,
				code:    "invalid_config",
				message: o.local(
					fmt.Sprintf("Setting %q in %q is defined as a TOML table or dotted key and cannot be edited losslessly; fix the file manually", se.Key, path),
					fmt.Sprintf("配置文件 %q 中的 %q 被定义为 TOML 表或点分键，无法无损单行修改，请先手动修复文件", path, se.Key),
				),
				exitCode: exitInvalidConfig,
			}
		}
		return &cmdError{
			command: command,
			code:    "invalid_config",
			message: o.local(
				fmt.Sprintf("Invalid TOML syntax in %q; fix the file before editing settings", path),
				fmt.Sprintf("配置文件 %q 存在 TOML 语法错误，请先手动修复文件后再修改设置", path),
			),
			exitCode: exitInvalidConfig,
		}
	case "read_failed":
		if se.Path != "" {
			return &cmdError{
				command: command,
				code:    "read_failed",
				message: o.local(
					fmt.Sprintf("Unable to read settings file %q: %s", se.Path, se.Detail),
					fmt.Sprintf("无法读取配置文件 %q：%s", se.Path, se.Detail),
				),
				exitCode: exitError,
			}
		}
		return &cmdError{
			command: command,
			code:    "read_failed",
			message: o.local(
				fmt.Sprintf("Unable to resolve settings file path: %s", se.Detail),
				fmt.Sprintf("无法解析配置文件路径：%s", se.Detail),
			),
			exitCode: exitError,
		}
	case "concurrent_modification":
		path := se.Path
		if path == "" {
			path = "config.toml"
		}
		return &cmdError{
			command: command,
			code:    "concurrent_modification",
			message: o.local(
				fmt.Sprintf("Settings file %q was modified concurrently; please retry", path),
				fmt.Sprintf("配置文件 %q 在写入前被并发修改，请重试", path),
			),
			exitCode: exitError,
		}
	default:
		path := se.Path
		if path != "" {
			return &cmdError{
				command: command,
				code:    "write_failed",
				message: o.local(
					fmt.Sprintf("Failed to write settings file %q: %s", path, se.Detail),
					fmt.Sprintf("写入配置文件 %q 失败：%s", path, se.Detail),
				),
				exitCode: exitError,
			}
		}
		return &cmdError{
			command: command,
			code:    "write_failed",
			message: o.local(
				fmt.Sprintf("Failed to write settings file: %s", se.Detail),
				fmt.Sprintf("写入配置文件失败：%s", se.Detail),
			),
			exitCode: exitError,
		}
	}
}

func renderSettingsText(w io.Writer, o options, res settings.Result) error {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	styleSource := func(label string) string {
		if o.outTheme != nil {
			return o.outTheme.SourceText(label)
		}
		return label
	}
	styleWarn := func(msg string) string {
		if o.outTheme != nil {
			return o.outTheme.WarnText(msg)
		}
		return ui.SymbolWarning + " " + msg
	}

	for _, item := range res.Items {
		srcLabel := formatSourceLabel(o, item.SourceType, item.Source)
		if item.Invalid {
			note := formatItemIssueNote(o, item)
			fmt.Fprintf(tw, "%s\t%v\t%s\t%s\n", item.Key, item.Value, styleSource(srcLabel), styleWarn(note))
		} else {
			fmt.Fprintf(tw, "%s\t%v\t%s\n", item.Key, item.Value, styleSource(srcLabel))
		}
	}

	for _, key := range res.UnknownKeys {
		note := o.local("unknown key, ignored", "不认识的键，已忽略")
		fmt.Fprintf(tw, "%s\t-\t%s\t%s\n", key, styleSource("(config.toml)"), styleWarn(note))
	}

	return tw.Flush()
}

func formatSourceLabel(o options, sourceType settings.SourceType, source string) string {
	switch sourceType {
	case settings.SourceDefault:
		return o.local("(default)", "(默认值)")
	case settings.SourceFile:
		return "(config.toml)"
	default:
		return "(" + source + ")"
	}
}

func formatItemIssueNote(o options, item settings.ResolvedItem) string {
	var parts []string
	for _, issue := range item.Issues {
		switch issue.Code {
		case settings.WarnInvalidType:
			if item.SourceType == settings.SourceDefault {
				parts = append(parts, o.local("invalid type in config.toml, using default", "config.toml 中类型无效，已使用默认值"))
			} else {
				parts = append(parts, o.local("invalid type in config.toml", "config.toml 中类型无效"))
			}
		case settings.WarnInvalidValue:
			if item.SourceType == settings.SourceDefault {
				parts = append(parts, o.local("invalid value in config.toml, using default", "config.toml 中取值无效，已使用默认值"))
			} else {
				parts = append(parts, o.local("invalid value in config.toml", "config.toml 中取值无效"))
			}
		case settings.WarnInvalidEnv:
			parts = append(parts, o.local(
				fmt.Sprintf("invalid %s, ignored", issue.EnvVar),
				fmt.Sprintf("环境变量 %s 无效，已忽略", issue.EnvVar),
			))
		}
	}
	if len(parts) == 0 {
		return o.local("invalid setting", "设置无效")
	}
	return strings.Join(parts, "; ")
}

func formatSettingsWarnings(o options, warnings []settings.Warning) []string {
	out := make([]string, 0, len(warnings))
	for _, w := range warnings {
		out = append(out, formatSettingsWarning(o, w))
	}
	return out
}

func formatSettingsWarning(o options, w settings.Warning) string {
	path := w.Path
	if path == "" {
		path = "config.toml"
	}
	switch w.Code {
	case settings.WarnConfigRead:
		return o.local(
			fmt.Sprintf("Unable to read config %q (%s); using defaults", path, w.Detail),
			fmt.Sprintf("无法读取配置文件 %q（%s），已使用默认值", path, w.Detail),
		)
	case settings.WarnConfigSyntax:
		if w.Line > 0 {
			return o.local(
				fmt.Sprintf("Invalid TOML syntax in %q at line %d; using defaults", path, w.Line),
				fmt.Sprintf("配置文件 %q 第 %d 行存在无效 TOML 语法，已使用默认值", path, w.Line),
			)
		}
		return o.local(
			fmt.Sprintf("Invalid TOML syntax in %q; using defaults", path),
			fmt.Sprintf("配置文件 %q 存在无效 TOML 语法，已使用默认值", path),
		)
	case settings.WarnUnknownKey:
		return o.local(
			fmt.Sprintf("Unknown setting %q in %q; ignored", w.Key, path),
			fmt.Sprintf("配置文件 %q 中存在不认识的键 %q，已忽略", path, w.Key),
		)
	case settings.WarnInvalidType:
		return o.local(
			fmt.Sprintf("Invalid type for %q in %q; using default", w.Key, path),
			fmt.Sprintf("配置文件 %q 中的 %q 类型无效，已使用默认值", path, w.Key),
		)
	case settings.WarnInvalidValue:
		return o.local(
			fmt.Sprintf("Invalid value %q for %q in %q; using default", w.Value, w.Key, path),
			fmt.Sprintf("配置文件 %q 中的 %q 取值无效 %q，已使用默认值", path, w.Key, w.Value),
		)
	case settings.WarnInvalidEnv:
		return o.local(
			fmt.Sprintf("Invalid %s value %q; ignored", w.EnvVar, w.Value),
			fmt.Sprintf("环境变量 %s 的值无效 %q，已忽略", w.EnvVar, w.Value),
		)
	default:
		return o.local("Invalid sshc configuration; using defaults", "sshc 配置存在问题，已使用默认值")
	}
}
