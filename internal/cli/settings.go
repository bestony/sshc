package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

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

func settingsCommand(
	o *options,
	w io.Writer,
	validate func(*cobra.Command) error,
	getenv func(string) string,
	userHomeDir func() (string, error),
) *cobra.Command {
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
			return err
		}
		if len(args) > 0 {
			return &cmdError{
				command: "settings",
				code:    "invalid_usage",
				message: fmt.Sprintf(
					"%s %q (%s: sshc settings)",
					o.local("Unknown argument", "未知参数"),
					args[0],
					o.local("Usage", "用法"),
				),
				exitCode: exitInvalidUsage,
			}
		}

		var cliOverrides settings.CLIOverrides
		if o.colorSet {
			if parsed, ok := settings.ParseColorMode(o.color); ok {
				cliOverrides.Color = parsed
				cliOverrides.ColorSet = true
			}
		}

		res := settings.Resolve(getenv, userHomeDir, cliOverrides)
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

	return cmd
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
