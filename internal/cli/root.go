package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

type options struct {
	lang, output string
	json         bool
}

func (o options) jsonMode() bool { return o.json || o.output == "json" }

func (o options) chinese() bool {
	for _, locale := range []string{o.lang, os.Getenv("SSHC_LANG"), os.Getenv("LC_ALL"), os.Getenv("LC_MESSAGES"), os.Getenv("LANG")} {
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

// Run executes a single invocation with isolated flags and output streams.
func Run(args []string, stdout, stderr io.Writer) int {
	var opts options
	root := &cobra.Command{Use: "sshc", SilenceUsage: true, SilenceErrors: true}
	root.CompletionOptions.DisableDefaultCmd = true
	root.SetArgs(args)
	root.SetOut(stdout)
	root.SetErr(stderr)
	flags := root.PersistentFlags()
	flags.BoolVar(&opts.json, "json", false, "Write JSON output")
	flags.StringVar(&opts.output, "output", "text", "Output format (text, json)")
	flags.StringVar(&opts.lang, "lang", "", "Language (en, zh-CN)")
	root.Flags().BoolP("help", "h", false, "Show help")

	var helpErr error
	show := func(cmd *cobra.Command, args []string) error {
		if len(args) > 0 {
			return fmt.Errorf("%s %q", opts.local("Unknown argument", "未知参数"), args[0])
		}
		if opts.output != "text" && opts.output != "json" {
			return fmt.Errorf("%s %q", opts.local("Invalid --output value", "--output 的值无效"), opts.output)
		}
		if flags.Changed("lang") && opts.lang != "en" && opts.lang != "zh-CN" {
			return fmt.Errorf("%s %q", opts.local("Invalid --lang value", "--lang 的值无效"), opts.lang)
		}
		return opts.help(cmd, stdout)
	}
	root.RunE = show
	root.SetHelpFunc(func(cmd *cobra.Command, _ []string) {
		helpErr = show(cmd, cmd.Flags().Args())
	})
	root.SetFlagErrorFunc(func(_ *cobra.Command, err error) error {
		return opts.flagError(err)
	})

	err := root.Execute()
	if err == nil {
		err = helpErr
	}
	if err == nil {
		return 0
	}
	if opts.jsonMode() {
		json.NewEncoder(stdout).Encode(map[string]any{"error": map[string]string{"code": "invalid_usage", "message": err.Error()}})
	} else {
		fmt.Fprintln(stderr, err)
	}
	return 2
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
	usage := cmd.Name() + o.local(" [flags]", " [选项]")
	var names []string
	var lines strings.Builder
	descriptions := map[string]string{
		"help": "显示帮助", "json": "输出 JSON", "lang": "语言 (en, zh-CN)", "output": "输出格式 (text, json)",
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
	_, err := fmt.Fprintf(out, "%s\n\n%s: %s\n\n%s:\n%s", o.local("Manage SSH configuration.", "管理 SSH 配置。"),
		o.local("Usage", "用法"), usage, o.local("Options", "选项"), lines.String())
	return err
}
