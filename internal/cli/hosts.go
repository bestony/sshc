package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/bestony/sshc/internal/hosts"
	sc "github.com/bestony/sshc/internal/sshconfig"
	"github.com/bestony/sshc/internal/version"
	"github.com/spf13/cobra"
)

func prettyPath(path string) string {
	home, e := os.UserHomeDir()
	if e == nil {
		rel, err := filepath.Rel(home, path)
		if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return "~/" + filepath.ToSlash(rel)
		}
	}
	return path
}

func result(w io.Writer, fields map[string]any) error {
	fields["schema"] = version.SchemaVersion
	return json.NewEncoder(w).Encode(fields)
}

func loadCatalogRaw(o *options) (*hosts.Catalog, error) {
	var loadOpts []sc.LoadOption
	if o.userHomeDir != nil {
		if home, err := o.userHomeDir(); err == nil && home != "" {
			loadOpts = append(loadOpts, sc.WithHomeDir(home))
		}
	}
	var (
		tree *sc.ConfigTree
		err  error
	)
	if o.config != "" {
		tree, err = sc.LoadFile(o.config, loadOpts...)
	} else {
		tree, err = sc.LoadDefault(loadOpts...)
	}
	if err != nil {
		return nil, &hosts.Error{Code: "read_failed", Detail: err.Error()}
	}
	return hosts.Index(tree), nil
}

func formatMetaWarningItems(o options, warnings []hosts.MetaWarning) []WarningItem {
	out := make([]WarningItem, 0, len(warnings))
	for _, warning := range warnings {
		msg := hostMessages[warning.Code]
		out = append(out, WarningItem{
			Code:    warning.Code,
			Message: fmt.Sprintf("%s: %s [%s]", warning.Pos.String(), o.local(msg.en, msg.zh), warning.Code),
		})
	}
	return out
}

func emitMetaWarnings(stderr io.Writer, o *options, warnings []hosts.MetaWarning) {
	for _, warning := range warnings {
		msg := hostMessages[warning.Code]
		fmt.Fprintf(stderr, "%s: %s [%s]\n", warning.Pos.String(), o.local(msg.en, msg.zh), warning.Code)
	}
}

func loadCatalog(stderr io.Writer, o *options) (*hosts.Catalog, error) {
	catalog, err := loadCatalogRaw(o)
	if err != nil {
		return nil, err
	}
	emitMetaWarnings(stderr, o, catalog.Warnings)
	return catalog, nil
}

func listCommand(o *options, w io.Writer, validate func(*cobra.Command) error) *cobra.Command {
	var all bool
	var tags []string
	var group string
	cmd := &cobra.Command{Use: "ls [KEYWORD]", Short: "List hosts", Annotations: map[string]string{"zh": "列出主机"}}
	cmd.Flags().BoolVar(&all, "all", false, "Show pattern blocks")
	cmd.Flags().StringArrayVar(&tags, "tag", nil, "Filter hosts by tag (repeatable, AND)")
	cmd.Flags().StringVar(&group, "group", "", "Filter hosts by group")
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		if err := validate(cmd); err != nil {
			return err
		}
		if len(args) > 1 {
			return fmt.Errorf("%s %q", o.local("Unknown argument", "未知参数"), args[1])
		}
		for _, tag := range tags {
			if err := hosts.ValidateFilterTag(tag); err != nil {
				return err
			}
		}
		if cmd.Flags().Changed("group") {
			if err := hosts.ValidateFilterGroup(group); err != nil {
				return err
			}
		}
		keyword := ""
		if len(args) == 1 {
			keyword = args[0]
		}
		c, err := loadCatalogRaw(o)
		if err != nil {
			return err
		}
		missingDefault := isDefaultConfigMissing(o, c.Tree)
		rows := c.FilteredRows(hosts.Context(), hosts.Filter{Keyword: keyword, Tags: tags, Group: group})
		hidden := len(c.Patterns)
		if all {
			hidden = 0
		}
		if o.jsonMode() {
			warnings := o.structuredConfigWarnings()
			warnings = append(warnings, formatMetaWarningItems(*o, c.Warnings)...)
			if missingDefault {
				warnings = append(warnings, configMissingWarning(*o))
			}
			out := map[string]any{
				"hosts":               rows,
				"hiddenPatternBlocks": hidden,
				"warnings":            warnings,
			}
			if all {
				out["patterns"] = c.Patterns
			}
			return result(w, out)
		}
		emitMetaWarnings(cmd.ErrOrStderr(), o, c.Warnings)
		if missingDefault {
			_, err = fmt.Fprintln(w, configMissingMessage(*o))
			return err
		}
		table := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
		fmt.Fprintln(table, o.local("ALIAS\tHOSTNAME\tUSER\tPORT\tTAGS\tFILE", "别名\t主机名\t用户\t端口\t标签\t文件"))
		for _, r := range rows {
			port := "-"
			if r.Port != nil {
				port = strconv.Itoa(*r.Port)
			}
			fmt.Fprintf(table, "%s\t%s\t%s\t%s\t%s\t%s\n", o.outTheme.Alias(r.Alias), r.HostName, r.User, port, o.outTheme.TagText(strings.Join(r.Tags, ",")), o.outTheme.SourceText(prettyPath(r.File)))
		}
		if err := table.Flush(); err != nil {
			return err
		}
		if all {
			for _, p := range c.Patterns {
				fmt.Fprintln(w, "Host", strings.Join(p, " "))
			}
		}
		fmt.Fprintf(w, o.local("%d hosts", "%d 台主机"), len(rows))
		if hidden > 0 {
			fmt.Fprintf(w, o.local(" (%d pattern blocks hidden, use --all)", "（已隐藏 %d 个模式块，使用 --all 查看）"), hidden)
		}
		_, err = fmt.Fprintln(w)
		return err
	}
	return cmd
}

func tagsCommand(o *options, w io.Writer, validate func(*cobra.Command) error) *cobra.Command {
	cmd := &cobra.Command{Use: "tags", Short: "List tags and host counts", Annotations: map[string]string{"zh": "列出标签和主机数"}}
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		if err := validate(cmd); err != nil {
			return err
		}
		if len(args) > 0 {
			return fmt.Errorf("%s %q", o.local("Unknown argument", "未知参数"), args[0])
		}
		c, err := loadCatalog(cmd.ErrOrStderr(), o)
		if err != nil {
			return err
		}
		counts := c.TagCounts()
		if o.jsonMode() {
			return result(w, map[string]any{"tags": counts})
		}
		if len(counts) == 0 {
			_, err = fmt.Fprintln(w, o.local("No tags", "暂无标签"))
			return err
		}
		table := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
		fmt.Fprintln(table, o.local("TAG\tHOSTS", "标签\t主机数"))
		for _, tc := range counts {
			fmt.Fprintf(table, "%s\t%d\n", o.outTheme.TagText(tc.Tag), tc.Hosts)
		}
		return table.Flush()
	}
	return cmd
}

var hostMessages = map[string]struct{ en, zh string }{
	"duplicate_meta":          {"Duplicate host metadata", "重复的主机元数据"},
	"invalid_meta":            {"Invalid host metadata", "无效的主机元数据"},
	"invalid_value":           {"Invalid value", "值无效"},
	"invalid_usage":           {"Invalid arguments", "参数无效"},
	"host_exists":             {"Host already exists", "主机已存在"},
	"multi_alias_block":       {"Shared Host block", "多个别名共享主机块"},
	"nothing_to_undo":         {"No change to undo", "没有可撤销的修改"},
	"confirmation_required":   {"Confirmation required", "需要确认"},
	"write_failed":            {"Cannot save configuration or backup", "无法保存配置或备份"},
	"concurrent_modification": {"Configuration changed since inspection", "配置在读取后已更改"},
	"host_not_found":          {"Host not found", "找不到主机"},
	"template_not_found":      {"Template not found", "找不到模板"},
	"ambiguous_host":          {"Multiple definitions for host", "主机存在多处定义"},
	"read_failed":             {"Cannot read configuration", "无法读取配置"},
}
