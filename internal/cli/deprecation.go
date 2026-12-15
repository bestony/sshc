package cli

import (
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/bestony/sshc/internal/deprecation"
	"github.com/bestony/sshc/internal/settings"
	"github.com/bestony/sshc/internal/version"
	"github.com/spf13/cobra"
)

type deprecatedBinding struct {
	spec      deprecation.Spec
	targetCmd string // "" or "sshc" for root, "version" for version subcommand
	isBool    bool
	apply     func(opts *options, values []string)
}

type activeDeprecation struct {
	binding deprecatedBinding
	eval    deprecation.Evaluation
	cmd     *cobra.Command
	value   *deprecatedFlagValue
}

type deprecatedFlagValue struct {
	isBool bool
	values []string
}

func (d *deprecatedFlagValue) String() string {
	return strings.Join(d.values, ",")
}

func (d *deprecatedFlagValue) Set(v string) error {
	d.values = append(d.values, v)
	return nil
}

func (d *deprecatedFlagValue) Type() string {
	if d.isBool {
		return "bool"
	}
	return "string"
}

func bindDeprecations(root, versionCmd *cobra.Command, current version.SemVer, cfg settings.Settings, bindings []deprecatedBinding) []*activeDeprecation {
	var active []*activeDeprecation
	for _, b := range bindings {
		eval := deprecation.Evaluate(current, cfg, b.spec)
		if !eval.Active {
			continue
		}
		target := root
		if b.targetCmd == "version" {
			target = versionCmd
		}
		val := &deprecatedFlagValue{isBool: b.isBool}
		flagName := strings.TrimPrefix(b.spec.Flag, "--")
		f := target.Flags().VarPF(val, flagName, "", "")
		if b.isBool {
			f.NoOptDefVal = "true"
		}
		f.Hidden = true
		active = append(active, &activeDeprecation{
			binding: b,
			eval:    eval,
			cmd:     target,
			value:   val,
		})
	}
	return active
}

func checkDeprecations(cmd *cobra.Command, active []*activeDeprecation, cfg settings.Settings, tracker *deprecation.Tracker, opts *options, stderr io.Writer) error {
	for _, item := range active {
		if item.cmd != cmd || len(item.value.values) == 0 {
			continue
		}
		for range item.value.values {
			shouldWarn, err := tracker.Check(item.binding.spec, item.eval, cfg.Deprecated)
			if err != nil {
				return err
			}
			if shouldWarn {
				_, _ = fmt.Fprintln(stderr, formatDeprecatedWarning(*opts, item.binding.spec, item.eval))
			}
		}
	}
	for _, item := range active {
		if item.cmd != cmd || len(item.value.values) == 0 {
			continue
		}
		if item.binding.apply != nil {
			item.binding.apply(opts, item.value.values)
		}
	}
	return nil
}

func formatDeprecatedWarning(opts options, spec deprecation.Spec, eval deprecation.Evaluation) string {
	if eval.ViaCompat {
		return opts.local(
			fmt.Sprintf("Warning: %s was removed in v%d and is accepted via compat=%d; use %s instead.",
				spec.Option(), spec.RemovedInMajor, spec.DeprecatedIn.Major, spec.Replacement),
			fmt.Sprintf("警告: %s 已在 v%d 移除，当前通过 compat=%d 兼容启用；请改用 %s。",
				spec.Option(), spec.RemovedInMajor, spec.DeprecatedIn.Major, spec.Replacement),
		)
	}
	return opts.local(
		fmt.Sprintf("Warning: %s is deprecated and will be removed in v%d; use %s instead.",
			spec.Option(), spec.RemovedInMajor, spec.Replacement),
		fmt.Sprintf("警告: %s 已弃用，将在 v%d 移除；请改用 %s。",
			spec.Option(), spec.RemovedInMajor, spec.Replacement),
	)
}

func formatDeprecatedError(opts options, err *deprecation.DeprecatedOptionError) string {
	if err.ViaCompat {
		return opts.local(
			fmt.Sprintf("Removed option %s (compat=%d) is not allowed when deprecated=error; use %s instead",
				err.Spec.Option(), err.Spec.DeprecatedIn.Major, err.Spec.Replacement),
			fmt.Sprintf("策略 deprecated=error 禁止使用已移除选项 %s（compat=%d）；请改用 %s",
				err.Spec.Option(), err.Spec.DeprecatedIn.Major, err.Spec.Replacement),
		)
	}
	return opts.local(
		fmt.Sprintf("Deprecated option %s is not allowed when deprecated=error; use %s instead",
			err.Spec.Option(), err.Spec.Replacement),
		fmt.Sprintf("策略 deprecated=error 禁止使用已弃用选项 %s；请改用 %s",
			err.Spec.Option(), err.Spec.Replacement),
	)
}

func writeConfigError(opts options, stdout, stderr io.Writer, err error) int {
	var cfgErr *settings.InvalidConfigError
	if !errors.As(err, &cfgErr) {
		return writeError(opts, stdout, stderr, "invalid_config", err.Error(), exitInvalidConfig)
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
			fmt.Sprintf("Invalid TOML syntax in %q", cfgErr.Path),
			fmt.Sprintf("配置文件 %q 存在无效 TOML 语法", cfgErr.Path),
		)
	case "type":
		msg = opts.local(
			fmt.Sprintf("Invalid type for %q in %q", cfgErr.Key, cfgErr.Path),
			fmt.Sprintf("配置文件 %q 中的 %q 类型无效", cfgErr.Path, cfgErr.Key),
		)
	case "value":
		if cfgErr.Source == "env" {
			msg = opts.local(
				fmt.Sprintf("Invalid %s value %q", cfgErr.Key, cfgErr.Value),
				fmt.Sprintf("环境变量 %s 的值无效 %q", cfgErr.Key, cfgErr.Value),
			)
		} else {
			msg = opts.local(
				fmt.Sprintf("Invalid value %q for %q in %q", cfgErr.Value, cfgErr.Key, cfgErr.Path),
				fmt.Sprintf("配置文件 %q 中的 %q 取值无效 %q", cfgErr.Path, cfgErr.Key, cfgErr.Value),
			)
		}
	default:
		msg = opts.local("Invalid sshc configuration", "sshc 配置无效")
	}
	return writeError(opts, stdout, stderr, "invalid_config", msg, exitInvalidConfig)
}

// prescanOptions extracts --json, --output, and --lang before settings.Load so
// invalid_config errors honor the caller's requested output format and language.
func prescanOptions(args []string, getenv func(string) string) options {
	opts := options{output: "text", getenv: getenv}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			break
		}
		switch {
		case arg == "--config" && i+1 < len(args):
			i++
		case arg == "--color" && i+1 < len(args):
			i++
			opts.color = args[i]
			opts.colorSet = true
		case strings.HasPrefix(arg, "--color="):
			opts.color = strings.TrimPrefix(arg, "--color=")
			opts.colorSet = true
		case arg == "--json":
			opts.json = true
		case strings.HasPrefix(arg, "--json="):
			v := strings.TrimPrefix(arg, "--json=")
			if b, err := strconv.ParseBool(v); err == nil {
				opts.json = b
			}
		case arg == "--output" && i+1 < len(args):
			i++
			opts.output = args[i]
		case strings.HasPrefix(arg, "--output="):
			opts.output = strings.TrimPrefix(arg, "--output=")
		case arg == "--lang" && i+1 < len(args):
			i++
			if args[i] == "en" || args[i] == "zh-CN" {
				opts.lang = args[i]
			}
		case strings.HasPrefix(arg, "--lang="):
			v := strings.TrimPrefix(arg, "--lang=")
			if v == "en" || v == "zh-CN" {
				opts.lang = v
			}
		}
	}
	return opts
}
