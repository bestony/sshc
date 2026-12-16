package cli

import (
	"errors"
	"io"
	"slices"
	"sort"
	"strings"

	"github.com/bestony/sshc/internal/schema"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// FlagDoc holds read-only, bilingual metadata for one visible CLI flag.
type FlagDoc struct {
	Name      string
	Shorthand string
	Type      string
	Default   string
	DescEN    string
	DescZH    string
}

// CommandDoc holds read-only, bilingual metadata for one visible CLI command or subcommand.
type CommandDoc struct {
	Name           string
	CommandPath    string
	Use            string
	UsageEN        string
	UsageZH        string
	ShortEN        string
	ShortZH        string
	LongEN         string
	LongZH         string
	Example        string
	LocalFlags     []FlagDoc
	InheritedFlags []FlagDoc
	Subcommands    []CommandDoc
	SupportsJSON   bool
	SchemaKey      string
}

// ReferenceCatalog is the deterministic, read-only snapshot of sshc's visible CLI tree.
type ReferenceCatalog struct {
	Root        CommandDoc
	GlobalFlags []FlagDoc
	Commands    []CommandDoc
}

// ExportReferenceCatalog builds sshc's Cobra command tree using isolated in-memory stubs
// (never reading ~/.ssh, ~/.config/sshc, ~/.local/state/sshc, or invoking system ssh)
// and exports bilingual reference metadata for every visible command and flag.
func ExportReferenceCatalog() ReferenceCatalog {
	var captured *cobra.Command
	rc := runConfig{
		getenv: func(string) string { return "" },
		userHomeDir: func() (string, error) {
			return "", errors.New("home directory disabled during reference export")
		},
		lookPath: func(string) (string, error) {
			return "", errors.New("lookPath disabled during reference export")
		},
		verifyLookPath: func(string) (string, error) {
			return "", errors.New("verifyLookPath disabled during reference export")
		},
		inspectOnly: true,
		onCommandTree: func(root *cobra.Command) {
			captured = root
		},
	}
	_ = runWithConfig(nil, io.Discard, io.Discard, rc)
	if captured == nil {
		return ReferenceCatalog{}
	}

	globalSet := make(map[string]bool)
	var globalFlags []FlagDoc
	captured.PersistentFlags().VisitAll(func(f *pflag.Flag) {
		if f.Hidden {
			return
		}
		globalSet[f.Name] = true
		globalFlags = append(globalFlags, buildFlagDoc(captured, f))
	})
	sort.Slice(globalFlags, func(i, j int) bool { return globalFlags[i].Name < globalFlags[j].Name })

	rootDoc := buildCommandDoc(captured, globalSet)
	return ReferenceCatalog{
		Root:        rootDoc,
		GlobalFlags: globalFlags,
		Commands:    rootDoc.Subcommands,
	}
}

func buildCommandDoc(cmd *cobra.Command, globalSet map[string]bool) CommandDoc {
	cmd.InitDefaultHelpFlag()
	shortEN, shortZH := commandReferenceSummary(cmd)
	longEN := strings.TrimSpace(cmd.Long)
	longZH := strings.TrimSpace(cmd.Annotations["long_zh"])

	subs := visibleSubcommands(cmd)
	subDocs := make([]CommandDoc, 0, len(subs))
	for _, sub := range subs {
		if isHiddenInternalCommand(sub) || sub.Hidden {
			continue
		}
		subDocs = append(subDocs, buildCommandDoc(sub, globalSet))
	}

	var usageEN, usageZH string
	if cmd.Parent() == nil {
		usageEN = cmd.Name() + " [command] [flags]"
		usageZH = cmd.Name() + " [命令] [选项]"
	} else {
		usageEN = cmd.Parent().CommandPath() + " " + cmd.Use + " [flags]"
		usageZH = cmd.Parent().CommandPath() + " " + cmd.Use + " [选项]"
	}

	visibleFlags := collectVisibleFlags(cmd)
	var localFlags, inheritedFlags []FlagDoc
	for _, f := range visibleFlags {
		fd := buildFlagDoc(cmd, f)
		if cmd.Parent() == nil {
			if globalSet[f.Name] {
				inheritedFlags = append(inheritedFlags, fd)
			} else {
				localFlags = append(localFlags, fd)
			}
		} else {
			if globalSet[f.Name] || f.Name == "help" {
				inheritedFlags = append(inheritedFlags, fd)
			} else {
				localFlags = append(localFlags, fd)
			}
		}
	}

	schemaKey := ""
	supportsJSON := false
	if cmd.Parent() != nil {
		candidate := strings.TrimPrefix(cmd.CommandPath(), "sshc ")
		if _, ok, err := schema.Get(schema.VersionV1, candidate); err == nil && ok {
			schemaKey = candidate
			supportsJSON = true
		}
	}

	return CommandDoc{
		Name:           cmd.Name(),
		CommandPath:    cmd.CommandPath(),
		Use:            cmd.Use,
		UsageEN:        usageEN,
		UsageZH:        usageZH,
		ShortEN:        shortEN,
		ShortZH:        shortZH,
		LongEN:         longEN,
		LongZH:         longZH,
		Example:        strings.TrimSpace(cmd.Example),
		LocalFlags:     localFlags,
		InheritedFlags: inheritedFlags,
		Subcommands:    subDocs,
		SupportsJSON:   supportsJSON,
		SchemaKey:      schemaKey,
	}
}

func commandReferenceSummary(cmd *cobra.Command) (en, zh string) {
	if cmd.Parent() == nil {
		return "Manage SSH configuration.", "管理 SSH 配置。"
	}
	if cmd.Name() == "version" {
		return "Show version information", "显示版本信息"
	}
	en = strings.TrimSpace(cmd.Short)
	zh = strings.TrimSpace(commandSummaryZH(cmd))
	return en, zh
}

func buildFlagDoc(cmd *cobra.Command, f *pflag.Flag) FlagDoc {
	defVal := f.DefValue
	if f.Value.Type() == "bool" && defVal == "false" {
		defVal = ""
	}
	if slices.Contains([]string{"stringArray", "stringSlice"}, f.Value.Type()) && defVal == "[]" {
		defVal = ""
	}
	return FlagDoc{
		Name:      f.Name,
		Shorthand: f.Shorthand,
		Type:      f.Value.Type(),
		Default:   defVal,
		DescEN:    strings.TrimSpace(f.Usage),
		DescZH:    strings.TrimSpace(flagDescriptionZH(cmd, f)),
	}
}
