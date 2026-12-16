package cli

import (
	"bytes"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/bestony/sshc/internal/askpass"
	"github.com/bestony/sshc/internal/connect"
	"github.com/bestony/sshc/internal/hosts"
	"github.com/bestony/sshc/internal/schema"
	"github.com/bestony/sshc/internal/settings"
	sc "github.com/bestony/sshc/internal/sshconfig"
	"github.com/bestony/sshc/internal/templates"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

var supportedCompletionShells = []string{"bash", "zsh", "fish", "powershell"}

func isCompletionRequest(args []string) bool {
	return len(args) > 0 && (args[0] == cobra.ShellCompRequestCmd || args[0] == cobra.ShellCompNoDescRequestCmd)
}

// localizeCommandTreeForCompletion updates visible subcommand Short summaries and non-hidden
// flag Usage strings to Simplified Chinese when executing __complete / __completeNoDesc under
// a Chinese UI language. It is invoked exclusively for completion requests so `sshc man`
// always reads untouched English command definitions.
func localizeCommandTreeForCompletion(root *cobra.Command, chinese bool) {
	if root == nil || !chinese {
		return
	}
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		if c.Hidden {
			return
		}
		c.InitDefaultHelpFlag()
		if zh := commandSummaryZH(c); zh != "" {
			c.Short = zh
		}
		localizeFlags := func(fs *pflag.FlagSet) {
			if fs == nil {
				return
			}
			fs.VisitAll(func(f *pflag.Flag) {
				if f.Hidden {
					return
				}
				if zh := flagDescriptionZH(c, f); zh != "" {
					f.Usage = zh
				}
			})
		}
		localizeFlags(c.PersistentFlags())
		localizeFlags(c.LocalFlags())
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	walk(root)
}

func completionCommand(root *cobra.Command, o *options, w io.Writer, validate func(*cobra.Command) error) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "completion SHELL",
		Short:   "Generate shell completion script (bash, zsh, fish, powershell)",
		Long:    "Generate shell completion script for bash, zsh, fish, or PowerShell. Dynamic candidates (host aliases, tags, groups, ssh_config options and values, and file paths) are read live from your current SSH configuration without caching.",
		Example: "sshc completion bash > ~/.local/share/bash-completion/completions/sshc\nsshc completion zsh > \"${fpath[1]}/_sshc\"\nsshc completion fish > ~/.config/fish/completions/sshc.fish\nsshc completion fish | source\nsshc completion powershell | Out-String | Invoke-Expression",
		Annotations: map[string]string{
			"zh":      "生成 shell 补全脚本（bash、zsh、fish、powershell）",
			"long_zh": "为 bash、zsh、fish 或 PowerShell 生成 shell 补全脚本。主机别名、标签、分组、ssh_config 选项名与值及文件路径等动态候选项会在补全时现读当前 SSH 配置生成，无需缓存。",
		},
		ValidArgs:     append([]string(nil), supportedCompletionShells...),
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		if err := validate(cmd); err != nil {
			return err
		}
		if len(args) != 1 {
			return &cmdError{
				command:  "completion",
				code:     "invalid_usage",
				message:  fmt.Sprintf("%s: sshc completion bash|zsh|fish|powershell", o.local("Usage", "用法")),
				exitCode: exitInvalidUsage,
			}
		}
		shell := args[0]
		var buf bytes.Buffer
		var err error
		switch shell {
		case "bash":
			err = root.GenBashCompletionV2(&buf, true)
		case "zsh":
			err = root.GenZshCompletion(&buf)
		case "fish":
			err = root.GenFishCompletion(&buf, true)
		case "powershell":
			err = root.GenPowerShellCompletionWithDesc(&buf)
		default:
			return &cmdError{
				command: "completion",
				code:    "invalid_value",
				message: fmt.Sprintf(
					"%s %q (%s)",
					o.local("Unsupported shell", "不支持的 shell"),
					shell,
					o.local("supported: bash, zsh, fish, powershell", "支持：bash、zsh、fish、powershell"),
				),
				exitCode: exitInvalidUsage,
			}
		}
		if err != nil {
			return err
		}
		if o.jsonMode() {
			return writeEnvelopeOK(w, o, "completion", schema.CompletionData{
				Shell:  shell,
				Script: buf.String(),
			}, nil)
		}
		_, err = w.Write(buf.Bytes())
		return err
	}
	return cmd
}

func filePathCompletion(_ *cobra.Command, _ []string, _ string) ([]string, cobra.ShellCompDirective) {
	return nil, cobra.ShellCompDirectiveDefault
}

func fixedPrefixCompletions(choices []string) cobra.CompletionFunc {
	return func(_ *cobra.Command, _ []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		var matches []string
		for _, choice := range choices {
			if strings.HasPrefix(choice, toComplete) {
				matches = append(matches, choice)
			}
		}
		return matches, cobra.ShellCompDirectiveNoFileComp
	}
}

func hasFoldPrefix(s, prefix string) bool {
	return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}

func loadCompletionCatalog(o *options, userHomeDir func() (string, error)) *hosts.Catalog {
	var loadOpts []sc.LoadOption
	if userHomeDir != nil {
		if home, err := userHomeDir(); err == nil && home != "" {
			loadOpts = append(loadOpts, sc.WithHomeDir(home))
		}
	}
	var (
		tree *sc.ConfigTree
		err  error
	)
	if cfg := o.effectiveConfig(); cfg != "" {
		tree, err = sc.LoadFile(cfg, loadOpts...)
	} else {
		tree, err = sc.LoadDefault(loadOpts...)
	}
	if tree == nil || tree.Root == nil {
		if err != nil {
			return nil
		}
		return nil
	}
	return hosts.Index(tree)
}

func completeAliases(o *options, userHomeDir func() (string, error), toComplete string, exclude []string) []string {
	cat := loadCompletionCatalog(o, userHomeDir)
	if cat == nil {
		return nil
	}
	var matches []string
	for _, alias := range cat.Aliases() {
		if slices.Contains(exclude, alias) {
			continue
		}
		if strings.HasPrefix(alias, toComplete) {
			matches = append(matches, alias)
		}
	}
	return matches
}

func completeHostTunnels(o *options, userHomeDir func() (string, error), alias, toComplete string) []string {
	cat := loadCompletionCatalog(o, userHomeDir)
	if cat == nil {
		return nil
	}
	var matches []string
	for _, name := range cat.HostTunnelNames(alias) {
		if strings.HasPrefix(name, toComplete) {
			matches = append(matches, name)
		}
	}
	return matches
}

func tunnelArgsCompletion(o *options, userHomeDir func() (string, error)) cobra.CompletionFunc {
	return func(_ *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		switch len(args) {
		case 0:
			return completeAliases(o, userHomeDir, toComplete, nil), cobra.ShellCompDirectiveNoFileComp
		case 1:
			return completeHostTunnels(o, userHomeDir, args[0], toComplete), cobra.ShellCompDirectiveNoFileComp
		default:
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
	}
}

func firstArgAliasCompletion(o *options, userHomeDir func() (string, error)) cobra.CompletionFunc {
	return func(_ *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		if len(args) > 0 {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		return completeAliases(o, userHomeDir, toComplete, nil), cobra.ShellCompDirectiveNoFileComp
	}
}

func checkArgsCompletion(o *options, userHomeDir func() (string, error)) cobra.CompletionFunc {
	return func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		if cmd.Flags().Changed("tag") || cmd.Flags().Changed("group") {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		return completeAliases(o, userHomeDir, toComplete, args), cobra.ShellCompDirectiveNoFileComp
	}
}

func execArgsCompletion(o *options, userHomeDir func() (string, error)) cobra.CompletionFunc {
	return func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		if o.compAfterDash || cmd.Flags().Changed("tag") || cmd.Flags().Changed("group") {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		return completeAliases(o, userHomeDir, toComplete, args), cobra.ShellCompDirectiveNoFileComp
	}
}

func connectArgsCompletion(o *options, userHomeDir func() (string, error)) cobra.CompletionFunc {
	return func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		if len(args) > 0 || cmd.Flags().Changed("tag") || cmd.Flags().Changed("group") {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		return completeAliases(o, userHomeDir, toComplete, nil), cobra.ShellCompDirectiveNoFileComp
	}
}

func completeOptionKeys(toComplete string) []string {
	var matches []string
	for _, spec := range sc.CompletableDirectives() {
		if hasFoldPrefix(spec.CanonicalName, toComplete) {
			matches = append(matches, spec.CanonicalName)
		}
	}
	return matches
}

func completeOptionValues(o *options, userHomeDir func() (string, error), key, toComplete string) ([]string, cobra.ShellCompDirective) {
	spec, ok := sc.LookupEffectiveDirective(key)
	if !ok {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	switch spec.CompletionKind {
	case sc.ValueCompleteEnum:
		var matches []string
		for _, v := range spec.EnumValues {
			if hasFoldPrefix(v, toComplete) {
				matches = append(matches, v)
			}
		}
		return matches, cobra.ShellCompDirectiveNoFileComp
	case sc.ValueCompleteFile:
		return nil, cobra.ShellCompDirectiveDefault
	case sc.ValueCompleteHostOrNone:
		var matches []string
		if hasFoldPrefix("none", toComplete) {
			matches = append(matches, "none")
		}
		for _, alias := range completeAliases(o, userHomeDir, toComplete, []string{"none"}) {
			matches = append(matches, alias)
		}
		return matches, cobra.ShellCompDirectiveNoFileComp
	default:
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
}

func setArgsCompletion(o *options, userHomeDir func() (string, error)) cobra.CompletionFunc {
	return func(_ *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		switch len(args) {
		case 0:
			return completeAliases(o, userHomeDir, toComplete, nil), cobra.ShellCompDirectiveNoFileComp
		case 1:
			return completeOptionKeys(toComplete), cobra.ShellCompDirectiveNoFileComp
		case 2:
			return completeOptionValues(o, userHomeDir, args[1], toComplete)
		default:
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
	}
}

func unsetArgsCompletion(o *options, userHomeDir func() (string, error)) cobra.CompletionFunc {
	return func(_ *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		switch len(args) {
		case 0:
			return completeAliases(o, userHomeDir, toComplete, nil), cobra.ShellCompDirectiveNoFileComp
		case 1:
			cat := loadCompletionCatalog(o, userHomeDir)
			if cat == nil {
				return nil, cobra.ShellCompDirectiveNoFileComp
			}
			var matches []string
			for _, key := range cat.HostOptionKeys(args[0]) {
				if hasFoldPrefix(key, toComplete) {
					matches = append(matches, key)
				}
			}
			return matches, cobra.ShellCompDirectiveNoFileComp
		default:
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
	}
}

func optionFlagCompletion(o *options, userHomeDir func() (string, error)) cobra.CompletionFunc {
	return func(_ *cobra.Command, _ []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		key, valPrefix, hasEq := strings.Cut(toComplete, "=")
		if !hasEq {
			keys := completeOptionKeys(toComplete)
			matches := make([]string, len(keys))
			for i, k := range keys {
				matches[i] = k + "="
			}
			return matches, cobra.ShellCompDirectiveNoSpace | cobra.ShellCompDirectiveNoFileComp
		}
		vals, dir := completeOptionValues(o, userHomeDir, key, valPrefix)
		if dir == cobra.ShellCompDirectiveDefault && len(vals) == 0 {
			return nil, cobra.ShellCompDirectiveDefault
		}
		matches := make([]string, len(vals))
		for i, v := range vals {
			matches[i] = key + "=" + v
		}
		return matches, dir
	}
}

func tagFlagCompletion(o *options, userHomeDir func() (string, error)) cobra.CompletionFunc {
	return func(cmd *cobra.Command, _ []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		cat := loadCompletionCatalog(o, userHomeDir)
		if cat == nil {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		var selected []string
		if vals, err := cmd.Flags().GetStringArray("tag"); err == nil {
			selected = vals
		} else if f := cmd.Flags().Lookup("tag"); f != nil {
			if sv, ok := f.Value.(cobra.SliceValue); ok {
				selected = sv.GetSlice()
			}
		}
		var matches []string
		for _, tag := range cat.AllTags() {
			if slices.Contains(selected, tag) {
				continue
			}
			if strings.HasPrefix(tag, toComplete) {
				matches = append(matches, tag)
			}
		}
		return matches, cobra.ShellCompDirectiveNoFileComp
	}
}

func groupFlagCompletion(o *options, userHomeDir func() (string, error)) cobra.CompletionFunc {
	return func(_ *cobra.Command, _ []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		cat := loadCompletionCatalog(o, userHomeDir)
		if cat == nil {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		var matches []string
		for _, group := range cat.AllGroups() {
			if strings.HasPrefix(group, toComplete) {
				matches = append(matches, group)
			}
		}
		return matches, cobra.ShellCompDirectiveNoFileComp
	}
}

func settingsSetArgsCompletion() cobra.CompletionFunc {
	return func(_ *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		switch len(args) {
		case 0:
			return prefixMatchStrings(settings.ActiveKeys(), toComplete), cobra.ShellCompDirectiveNoFileComp
		case 1:
			desc, ok := settings.LookupDescriptor(args[0])
			if !ok {
				return nil, cobra.ShellCompDirectiveNoFileComp
			}
			switch desc.Kind {
			case settings.KindString:
				return nil, cobra.ShellCompDirectiveDefault
			case settings.KindIntRange:
				return nil, cobra.ShellCompDirectiveNoFileComp
			default:
				return prefixMatchStrings(desc.Allowed, toComplete), cobra.ShellCompDirectiveNoFileComp
			}
		default:
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
	}
}

func settingsUnsetArgsCompletion() cobra.CompletionFunc {
	return func(_ *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		if len(args) != 0 {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		return prefixMatchStrings(settings.ActiveKeys(), toComplete), cobra.ShellCompDirectiveNoFileComp
	}
}

func backupIDArgsCompletion(o *options, userHomeDir func() (string, error)) cobra.CompletionFunc {
	return func(_ *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		if len(args) != 0 {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		res, err := hosts.ListBackups("", hosts.BackupOptions{
			Getenv:      o.getenv,
			UserHomeDir: userHomeDir,
		})
		if err != nil || res == nil {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		matches := make([]string, 0, len(res.Backups))
		for _, b := range res.Backups {
			if strings.HasPrefix(b.ID, toComplete) {
				matches = append(matches, b.ID)
			}
		}
		return matches, cobra.ShellCompDirectiveNoFileComp
	}
}

func completeAllTemplates(o *options, userHomeDir func() (string, error), toComplete string) []string {
	var list []templates.Template
	if snap, err := templates.Load(o.getenv, userHomeDir); err == nil && snap != nil {
		list = snap.List()
	} else {
		list = templates.Builtins()
	}
	var matches []string
	for _, tpl := range list {
		if strings.HasPrefix(tpl.Name, toComplete) {
			matches = append(matches, tpl.Name)
		}
	}
	return matches
}

func completeUserTemplates(o *options, userHomeDir func() (string, error), toComplete string) []string {
	snap, err := templates.Load(o.getenv, userHomeDir)
	if err != nil || snap == nil {
		return nil
	}
	var matches []string
	for _, name := range snap.ListUserNames() {
		if strings.HasPrefix(name, toComplete) {
			matches = append(matches, name)
		}
	}
	return matches
}

func templateFlagCompletion(o *options, userHomeDir func() (string, error)) cobra.CompletionFunc {
	return func(_ *cobra.Command, _ []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		return completeAllTemplates(o, userHomeDir, toComplete), cobra.ShellCompDirectiveNoFileComp
	}
}

func templateShowArgsCompletion(o *options, userHomeDir func() (string, error)) cobra.CompletionFunc {
	return func(_ *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		if len(args) != 0 {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		return completeAllTemplates(o, userHomeDir, toComplete), cobra.ShellCompDirectiveNoFileComp
	}
}

func templateRmArgsCompletion(o *options, userHomeDir func() (string, error)) cobra.CompletionFunc {
	return func(_ *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		if len(args) != 0 {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		return completeUserTemplates(o, userHomeDir, toComplete), cobra.ShellCompDirectiveNoFileComp
	}
}

func prefixMatchStrings(choices []string, prefix string) []string {
	var matches []string
	for _, choice := range choices {
		if strings.HasPrefix(choice, prefix) {
			matches = append(matches, choice)
		}
	}
	return matches
}

func registerCompletions(root *cobra.Command, o *options, userHomeDir func() (string, error)) {
	root.ValidArgsFunction = cobra.NoFileCompletions
	_ = root.RegisterFlagCompletionFunc("config", filePathCompletion)
	_ = root.RegisterFlagCompletionFunc("output", fixedPrefixCompletions([]string{"text", "json"}))
	_ = root.RegisterFlagCompletionFunc("lang", fixedPrefixCompletions([]string{"en", "zh-CN"}))
	_ = root.RegisterFlagCompletionFunc("color", fixedPrefixCompletions([]string{"auto", "always", "never"}))
	_ = root.RegisterFlagCompletionFunc("schema", fixedPrefixCompletions([]string{schema.VersionV1}))

	for _, sub := range root.Commands() {
		switch sub.Name() {
		case "show", "rm", "rename", "cp", "mv", "cmd", "code":
			sub.ValidArgsFunction = firstArgAliasCompletion(o, userHomeDir)
			if sub.Name() == "mv" {
				_ = sub.RegisterFlagCompletionFunc("from", filePathCompletion)
			}
		case "connect":
			sub.ValidArgsFunction = connectArgsCompletion(o, userHomeDir)
			_ = sub.RegisterFlagCompletionFunc("terminal", fixedPrefixCompletions(connect.SupportedTerminalNames()))
		case "tunnel":
			sub.ValidArgsFunction = tunnelArgsCompletion(o, userHomeDir)
			for _, child := range sub.Commands() {
				switch child.Name() {
				case "add", "ls":
					child.ValidArgsFunction = firstArgAliasCompletion(o, userHomeDir)
				case "rm":
					child.ValidArgsFunction = tunnelArgsCompletion(o, userHomeDir)
				}
			}
		case "set":
			sub.ValidArgsFunction = setArgsCompletion(o, userHomeDir)
		case "unset":
			sub.ValidArgsFunction = unsetArgsCompletion(o, userHomeDir)
		case "check":
			sub.ValidArgsFunction = checkArgsCompletion(o, userHomeDir)
		case "exec":
			sub.ValidArgsFunction = execArgsCompletion(o, userHomeDir)
		case "add", "export", "files", "ls", "undo", "version":
			sub.ValidArgsFunction = cobra.NoFileCompletions
		case "schema":
			sub.ValidArgsFunction = schemaArgsCompletion()
		case "import":
			sub.ValidArgsFunction = cobra.NoFileCompletions
			for _, child := range sub.Commands() {
				if child.Name() == "json" {
					child.ValidArgsFunction = func(_ *cobra.Command, args []string, _ string) ([]string, cobra.ShellCompDirective) {
						if len(args) == 0 {
							return nil, cobra.ShellCompDirectiveDefault
						}
						return nil, cobra.ShellCompDirectiveNoFileComp
					}
				}
			}
		case "include":
			sub.ValidArgsFunction = cobra.NoFileCompletions
			for _, child := range sub.Commands() {
				if child.Name() == "add" {
					child.ValidArgsFunction = func(_ *cobra.Command, args []string, _ string) ([]string, cobra.ShellCompDirective) {
						if len(args) == 0 {
							return nil, cobra.ShellCompDirectiveDefault
						}
						return nil, cobra.ShellCompDirectiveNoFileComp
					}
				}
			}
		case "settings":
			sub.ValidArgsFunction = cobra.NoFileCompletions
			for _, child := range sub.Commands() {
				switch child.Name() {
				case "set":
					child.ValidArgsFunction = settingsSetArgsCompletion()
				case "unset":
					child.ValidArgsFunction = settingsUnsetArgsCompletion()
				}
			}
		case "askpass":
			sub.ValidArgsFunction = cobra.NoFileCompletions
			for _, child := range sub.Commands() {
				if child.Name() == "init" {
					child.ValidArgsFunction = cobra.NoFileCompletions
					_ = child.RegisterFlagCompletionFunc("shell", fixedPrefixCompletions(askpass.SupportedShells()))
				}
			}
		case "pass":
			sub.ValidArgsFunction = cobra.NoFileCompletions
			for _, child := range sub.Commands() {
				switch child.Name() {
				case "set", "rm":
					child.ValidArgsFunction = firstArgAliasCompletion(o, userHomeDir)
				case "ls":
					child.ValidArgsFunction = cobra.NoFileCompletions
				}
			}
		case "backup":
			sub.ValidArgsFunction = cobra.NoFileCompletions
			for _, child := range sub.Commands() {
				switch child.Name() {
				case "ls":
					child.ValidArgsFunction = func(_ *cobra.Command, args []string, _ string) ([]string, cobra.ShellCompDirective) {
						if len(args) == 0 {
							return nil, cobra.ShellCompDirectiveDefault
						}
						return nil, cobra.ShellCompDirectiveNoFileComp
					}
				case "show", "restore":
					child.ValidArgsFunction = backupIDArgsCompletion(o, userHomeDir)
				}
			}
		case "template":
			sub.ValidArgsFunction = cobra.NoFileCompletions
			for _, child := range sub.Commands() {
				switch child.Name() {
				case "ls":
					child.ValidArgsFunction = cobra.NoFileCompletions
				case "save":
					child.ValidArgsFunction = cobra.NoFileCompletions
					_ = child.RegisterFlagCompletionFunc("from", func(_ *cobra.Command, _ []string, toComplete string) ([]string, cobra.ShellCompDirective) {
						return completeAliases(o, userHomeDir, toComplete, nil), cobra.ShellCompDirectiveNoFileComp
					})
				case "show":
					child.ValidArgsFunction = templateShowArgsCompletion(o, userHomeDir)
				case "rm":
					child.ValidArgsFunction = templateRmArgsCompletion(o, userHomeDir)
				}
			}
		case "key":
			sub.ValidArgsFunction = cobra.NoFileCompletions
			for _, child := range sub.Commands() {
				switch child.Name() {
				case "copy":
					child.ValidArgsFunction = connectArgsCompletion(o, userHomeDir)
					_ = child.RegisterFlagCompletionFunc("key", filePathCompletion)
				case "revoke":
					child.ValidArgsFunction = func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
						if len(args) > 0 || cmd.Flags().Changed("tag") {
							return nil, cobra.ShellCompDirectiveNoFileComp
						}
						return completeAliases(o, userHomeDir, toComplete, nil), cobra.ShellCompDirectiveNoFileComp
					}
					_ = child.RegisterFlagCompletionFunc("key", filePathCompletion)
				case "rotate":
					child.ValidArgsFunction = firstArgAliasCompletion(o, userHomeDir)
					_ = child.RegisterFlagCompletionFunc("type", fixedPrefixCompletions([]string{"ed25519", "rsa", "ecdsa"}))
					_ = child.RegisterFlagCompletionFunc("out", filePathCompletion)
				}
			}
		}
	}

	registerTreeFlagCompletions(root, o, userHomeDir)
}

func registerTreeFlagCompletions(cmd *cobra.Command, o *options, userHomeDir func() (string, error)) {
	if cmd.LocalFlags().Lookup("file") != nil {
		_ = cmd.RegisterFlagCompletionFunc("file", filePathCompletion)
	}
	if cmd.LocalFlags().Lookup("tag") != nil {
		_ = cmd.RegisterFlagCompletionFunc("tag", tagFlagCompletion(o, userHomeDir))
	}
	if cmd.LocalFlags().Lookup("group") != nil {
		_ = cmd.RegisterFlagCompletionFunc("group", groupFlagCompletion(o, userHomeDir))
	}
	if cmd.LocalFlags().Lookup("option") != nil {
		_ = cmd.RegisterFlagCompletionFunc("option", optionFlagCompletion(o, userHomeDir))
	}
	if cmd.LocalFlags().Lookup("template") != nil {
		_ = cmd.RegisterFlagCompletionFunc("template", templateFlagCompletion(o, userHomeDir))
	}
	for _, sub := range cmd.Commands() {
		registerTreeFlagCompletions(sub, o, userHomeDir)
	}
}
