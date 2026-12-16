package cli

import (
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/bestony/sshc/internal/deprecation"
	"github.com/bestony/sshc/internal/schema"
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

// prescanOptions extracts --json, --output, --lang, and --color before flag parsing so
// early errors honor the caller's requested output format and language.
func prescanOptions(args []string, getenv func(string) string) options {
	defaultOut := string(settings.OutputText)
	if getenv != nil {
		if parsed, ok := settings.ParseOutputMode(getenv("SSHC_OUTPUT")); ok {
			defaultOut = string(parsed)
		}
	}
	opts := options{output: defaultOut, schema: schema.VersionV1, getenv: getenv}
	if getenv != nil {
		opts.config = getenv("SSHC_CONFIG")
	}
	scanArgs := args
	if isCompletionRequest(args) {
		if len(args) <= 2 {
			scanArgs = nil
		} else {
			scanArgs = args[1 : len(args)-1]
		}
	}
	for i := 0; i < len(scanArgs); i++ {
		arg := scanArgs[i]
		if arg == "--" {
			break
		}
		switch {
		case arg == "--config" && i+1 < len(scanArgs):
			i++
			opts.config = scanArgs[i]
			opts.configFlagSet = true
		case strings.HasPrefix(arg, "--config="):
			opts.config = strings.TrimPrefix(arg, "--config=")
			opts.configFlagSet = true
		case arg == "--dir" && i+1 < len(scanArgs):
			i++
		case arg == "--color" && i+1 < len(scanArgs):
			i++
			opts.color = scanArgs[i]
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
		case arg == "--output" && i+1 < len(scanArgs):
			i++
			opts.output = scanArgs[i]
			opts.outputSet = true
		case strings.HasPrefix(arg, "--output="):
			opts.output = strings.TrimPrefix(arg, "--output=")
			opts.outputSet = true
		case arg == "--lang" && i+1 < len(scanArgs):
			i++
			if _, ok := settings.ParseLangFlag(scanArgs[i]); ok {
				opts.lang = scanArgs[i]
				opts.langSet = true
			}
		case strings.HasPrefix(arg, "--lang="):
			v := strings.TrimPrefix(arg, "--lang=")
			if _, ok := settings.ParseLangFlag(v); ok {
				opts.lang = v
				opts.langSet = true
			}
		case arg == "--schema" && i+1 < len(scanArgs):
			i++
			opts.schema = scanArgs[i]
			opts.schemaSet = true
		case strings.HasPrefix(arg, "--schema="):
			opts.schema = strings.TrimPrefix(arg, "--schema=")
			opts.schemaSet = true
		}
	}
	return opts
}
