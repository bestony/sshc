package cli

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/bestony/sshc/internal/schema"
	"github.com/spf13/cobra"
)

func schemaCommand(
	o *options,
	w io.Writer,
	validate func(*cobra.Command) error,
) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "schema [COMMAND [SUBCOMMAND]]",
		Short:   "Output JSON Schema for command --json responses",
		Long:    "Output JSON Schema (Draft 2020-12) definitions for sshc --json responses. Without arguments, outputs an object mapping every JSON-capable command name to its schema; with a command (and optional subcommand), outputs that command's schema document directly without an sshc/v1 wrapper.",
		Example: "sshc schema\nsshc schema ls\nsshc schema knock set\nsshc --schema v1 schema mv",
		Annotations: map[string]string{
			"zh":      "输出各命令 --json 结果的 JSON Schema",
			"long_zh": "输出各命令 --json 结果的 JSON Schema（Draft 2020-12）定义。不传命令时输出以命令名为键的全量对象；指定命令（及可选子命令）时仅输出该命令的单份文档，外层不包裹 sshc/v1 信封。",
		},
		Args: cobra.ArbitraryArgs,
	}

	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		if err := validate(cmd); err != nil {
			return err
		}
		if len(args) > 2 {
			return &cmdError{
				command:  "schema",
				code:     "invalid_usage",
				message:  fmt.Sprintf("%s: sshc schema [COMMAND [SUBCOMMAND]]", o.local("Usage", "用法")),
				exitCode: exitInvalidUsage,
			}
		}
		if len(args) == 0 {
			raw, err := schema.All(o.schema)
			if err != nil {
				return &cmdError{
					command:  "schema",
					code:     "invalid_value",
					message:  invalidSchemaVersionMessage(*o, o.schema),
					exitCode: exitInvalidUsage,
				}
			}
			o.emitConfigWarnings(cmd.ErrOrStderr())
			_, err = w.Write(raw)
			return err
		}

		for _, arg := range args {
			if arg == "" || strings.ContainsAny(arg, " \t\r\n") {
				return &cmdError{
					command: "schema",
					code:    "invalid_usage",
					message: o.local(
						fmt.Sprintf("Unknown or unsupported command %q", strings.Join(args, " ")),
						fmt.Sprintf("未知或不支持的命令 %q", strings.Join(args, " ")),
					),
					exitCode: exitInvalidUsage,
				}
			}
		}

		key := strings.Join(args, " ")
		raw, ok, err := schema.Get(o.schema, key)
		if err != nil {
			return &cmdError{
				command:  "schema",
				code:     "invalid_value",
				message:  invalidSchemaVersionMessage(*o, o.schema),
				exitCode: exitInvalidUsage,
			}
		}
		if !ok {
			return &cmdError{
				command:  "schema",
				code:     "invalid_usage",
				message:  schemaLookupErrorMessage(*o, key),
				exitCode: exitInvalidUsage,
			}
		}
		o.emitConfigWarnings(cmd.ErrOrStderr())
		_, err = w.Write(raw)
		return err
	}

	return cmd
}

func invalidSchemaVersionMessage(o options, ver string) string {
	return o.local(
		fmt.Sprintf("Invalid --schema value %q: supported versions: %s", ver, schema.VersionV1),
		fmt.Sprintf("--schema 的值无效 %q：支持的版本为 %s", ver, schema.VersionV1),
	)
}

func schemaLookupErrorMessage(o options, key string) string {
	switch key {
	case "connect", "tunnel", "tui", "--tui":
		return o.local(
			fmt.Sprintf("%q does not produce JSON output and has no JSON schema", key),
			fmt.Sprintf("%q 没有 JSON 输出，不提供 JSON Schema", key),
		)
	case "schema":
		return o.local(
			`"schema" outputs raw JSON Schema documents and has no sshc/v1 envelope schema`,
			`"schema" 直接输出 JSON Schema 文档，不提供 sshc/v1 信封 schema`,
		)
	case "agent", "askpass", "backup", "import", "include", "key", "known", "pass", "template":
		return o.local(
			fmt.Sprintf("%q is a command group; specify a subcommand (e.g. \"sshc schema %s <subcommand>\")", key, key),
			fmt.Sprintf("%q 是命令组，请指定具体子命令（例如 \"sshc schema %s <子命令>\"）", key, key),
		)
	default:
		return o.local(
			fmt.Sprintf("Unknown command or command without JSON output: %q", key),
			fmt.Sprintf("未知命令或没有 JSON 输出的命令：%q", key),
		)
	}
}

func schemaArgsCompletion() cobra.CompletionFunc {
	return func(_ *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		names, err := schema.Names(schema.VersionV1)
		if err != nil {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		switch len(args) {
		case 0:
			seen := make(map[string]bool)
			var matches []string
			for _, name := range names {
				first, _, _ := strings.Cut(name, " ")
				if seen[first] {
					continue
				}
				seen[first] = true
				if strings.HasPrefix(first, toComplete) {
					matches = append(matches, first)
				}
			}
			sort.Strings(matches)
			return matches, cobra.ShellCompDirectiveNoFileComp
		case 1:
			prefix := args[0] + " "
			var matches []string
			for _, name := range names {
				if rest, ok := strings.CutPrefix(name, prefix); ok && strings.HasPrefix(rest, toComplete) {
					matches = append(matches, rest)
				}
			}
			sort.Strings(matches)
			return matches, cobra.ShellCompDirectiveNoFileComp
		default:
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
	}
}
