package cli

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/bestony/sshc/internal/hosts"
	"github.com/bestony/sshc/internal/schema"
	sc "github.com/bestony/sshc/internal/sshconfig"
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

func loadCatalogRaw(o *options) (*hosts.Catalog, error) {
	return loadCatalogRawWithOptions(o, false)
}

func loadCatalogRawAllowMissing(o *options) (*hosts.Catalog, error) {
	return loadCatalogRawWithOptions(o, true)
}

func loadCatalogRawWithOptions(o *options, allowMissing bool) (*hosts.Catalog, error) {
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
	if cfg := o.effectiveConfig(); cfg != "" {
		if allowMissing {
			tree, err = sc.LoadFileAllowMissing(cfg, loadOpts...)
		} else {
			tree, err = sc.LoadFile(cfg, loadOpts...)
		}
	} else {
		tree, err = sc.LoadDefault(loadOpts...)
	}
	if err != nil {
		return nil, &hosts.Error{Code: "read_failed", Detail: err.Error()}
	}
	cat := hosts.Index(tree)
	cat.BackupKeep = o.settings.Backup
	return cat, nil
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

func mapHostsEnvelopeError(o options, command string, err error) *cmdError {
	var he *hosts.Error
	if errors.As(err, &he) {
		msg := hostMessages[he.Code]
		status := exitError
		if he.Code == "invalid_value" || he.Code == "invalid_usage" {
			status = exitInvalidUsage
		}
		return &cmdError{
			command:  command,
			code:     he.Code,
			message:  strings.TrimSpace(o.local(msg.en, msg.zh) + " " + he.Detail),
			exitCode: status,
		}
	}
	return &cmdError{
		command:  command,
		code:     "invalid_usage",
		message:  err.Error(),
		exitCode: exitInvalidUsage,
	}
}

func validateEnvelopeCommandFlags(cmd *cobra.Command, _ string, validate func(*cobra.Command) error) error {
	return validate(cmd)
}

func parseHostFilterArgs(cmd *cobra.Command, args []string, tags []string, group string, o *options, command string) (hosts.Filter, error) {
	if len(args) > 1 {
		return hosts.Filter{}, &cmdError{
			command:  command,
			code:     "invalid_usage",
			message:  fmt.Sprintf("%s %q", o.local("Unknown argument", "未知参数"), args[1]),
			exitCode: exitInvalidUsage,
		}
	}
	for _, tag := range tags {
		if err := hosts.ValidateFilterTag(tag); err != nil {
			return hosts.Filter{}, mapHostsEnvelopeError(*o, command, err)
		}
	}
	if cmd.Flags().Changed("group") {
		if err := hosts.ValidateFilterGroup(group); err != nil {
			return hosts.Filter{}, mapHostsEnvelopeError(*o, command, err)
		}
	}
	keyword := ""
	if len(args) == 1 {
		keyword = args[0]
	}
	return hosts.Filter{Keyword: keyword, Tags: tags, Group: group}, nil
}

func loadCatalogForEnvelopeCommand(o *options, command string) (*hosts.Catalog, error) {
	return loadCatalogForEnvelopeCommandWithOptions(o, command, false)
}

func loadCatalogForEnvelopeCommandAllowMissing(o *options, command string) (*hosts.Catalog, error) {
	return loadCatalogForEnvelopeCommandWithOptions(o, command, true)
}

func loadCatalogForEnvelopeCommandWithOptions(o *options, command string, allowMissing bool) (*hosts.Catalog, error) {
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
	if cfg := o.effectiveConfig(); cfg != "" {
		if allowMissing {
			tree, err = sc.LoadFileAllowMissing(cfg, loadOpts...)
		} else {
			tree, err = sc.LoadFile(cfg, loadOpts...)
		}
	} else {
		tree, err = sc.LoadDefault(loadOpts...)
	}
	if err != nil {
		if errors.Is(err, fs.ErrPermission) || hasDiagnosticCode(tree, sc.ErrFilePermissionDenied) {
			return nil, &cmdError{
				command: command,
				code:    "read_failed",
				message: o.local(
					fmt.Sprintf("Permission denied reading SSH configuration: %v", err),
					fmt.Sprintf("读取 SSH 配置权限不足：%v", err),
				),
				exitCode: exitError,
			}
		}
		return nil, &cmdError{
			command: command,
			code:    "read_failed",
			message: o.local(
				fmt.Sprintf("Cannot read SSH configuration: %v", err),
				fmt.Sprintf("无法读取 SSH 配置：%v", err),
			),
			exitCode: exitError,
		}
	}
	for _, diag := range tree.Diagnostics {
		if diag.Severity != sc.SeverityError {
			continue
		}
		switch diag.Code {
		case sc.ErrFilePermissionDenied:
			return nil, &cmdError{
				command: command,
				code:    "read_failed",
				message: o.local(
					fmt.Sprintf("Permission denied reading SSH configuration (%s): %s", diag.Pos.String(), diag.Message),
					fmt.Sprintf("读取 SSH 配置权限不足（%s）：%s", diag.Pos.String(), diag.Message),
				),
				exitCode: exitError,
			}
		case sc.ErrFileReadError, sc.ErrIncludeCycle, sc.ErrIncludeDepthExceeded:
			return nil, &cmdError{
				command: command,
				code:    "read_failed",
				message: o.local(
					fmt.Sprintf("Cannot read SSH configuration (%s): %s", diag.Pos.String(), diag.Message),
					fmt.Sprintf("无法读取 SSH 配置（%s）：%s", diag.Pos.String(), diag.Message),
				),
				exitCode: exitError,
			}
		default:
			return nil, &cmdError{
				command: command,
				code:    "read_failed",
				message: o.local(
					fmt.Sprintf("SSH configuration syntax error (%s): %s", diag.Pos.String(), diag.Message),
					fmt.Sprintf("SSH 配置语法错误（%s）：%s", diag.Pos.String(), diag.Message),
				),
				exitCode: exitError,
			}
		}
	}
	cat := hosts.Index(tree)
	cat.BackupKeep = o.settings.Backup
	return cat, nil
}

func collectCatalogWarnings(o *options, c *hosts.Catalog, missingDefault bool) []WarningItem {
	warnings := formatMetaWarningItems(*o, c.Warnings)
	if missingDefault {
		warnings = append(warnings, configMissingWarning(*o))
	}
	return warnings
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
		if err := validateEnvelopeCommandFlags(cmd, "ls", validate); err != nil {
			return err
		}
		filter, err := parseHostFilterArgs(cmd, args, tags, group, o, "ls")
		if err != nil {
			return err
		}
		c, err := loadCatalogForEnvelopeCommand(o, "ls")
		if err != nil {
			return err
		}
		missingDefault := isDefaultConfigMissing(o, c.Tree)
		hidden := len(c.Patterns)
		if all {
			hidden = 0
		}
		if o.jsonMode() {
			records := c.FilteredHostRecords(hosts.Context(), filter)
			patterns := [][]string{}
			if all && len(c.Patterns) > 0 {
				patterns = c.Patterns
			}
			return writeEnvelopeOK(w, o, "ls", schema.ListData{
				Hosts:               schema.NonNilSlice(records),
				HiddenPatternBlocks: hidden,
				Patterns:            patterns,
			}, collectCatalogWarnings(o, c, missingDefault))
		}
		rows := c.FilteredRows(hosts.Context(), filter)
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

func exportCommand(o *options, w io.Writer, validate func(*cobra.Command) error) *cobra.Command {
	var tags []string
	var group string
	cmd := &cobra.Command{
		Use:     "export [KEYWORD]",
		Short:   "Export hosts as JSON",
		Long:    "Export matching concrete hosts, options, and # sshc: metadata as sshc/v1 JSON. Pattern blocks (such as Host *) and Match blocks are not exported, and credential stores are never accessed.",
		Example: "sshc export --tag prod > prod-hosts.json\nsshc export --group work --json",
		Annotations: map[string]string{
			"zh":      "将主机导出为 JSON",
			"long_zh": "按与 ls 相同的筛选规则将具体主机、全部选项与 # sshc: 元数据导出为 sshc/v1 JSON。不导出 Host * 等模式块或 Match 块，且绝不访问凭据库。",
		},
	}
	cmd.Flags().StringArrayVar(&tags, "tag", nil, "Filter hosts by tag (repeatable, AND)")
	cmd.Flags().StringVar(&group, "group", "", "Filter hosts by group")
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		if err := validateEnvelopeCommandFlags(cmd, "export", validate); err != nil {
			return err
		}
		filter, err := parseHostFilterArgs(cmd, args, tags, group, o, "export")
		if err != nil {
			return err
		}
		c, err := loadCatalogForEnvelopeCommand(o, "export")
		if err != nil {
			return err
		}
		missingDefault := isDefaultConfigMissing(o, c.Tree)
		records := c.FilteredHostRecords(hosts.Context(), filter)
		if err := writeEnvelopeOK(w, o, "export", schema.ExportData{
			Hosts: schema.NonNilSlice(records),
		}, collectCatalogWarnings(o, c, missingDefault)); err != nil {
			return err
		}
		if !o.jsonMode() {
			var summary string
			if len(records) == 1 {
				summary = o.local("Exported 1 host", "已导出 1 台主机")
			} else {
				summary = o.local(
					fmt.Sprintf("Exported %d hosts", len(records)),
					fmt.Sprintf("已导出 %d 台主机", len(records)),
				)
			}
			if o.errTheme != nil {
				summary = o.errTheme.SourceText(summary)
			}
			_, _ = fmt.Fprintln(cmd.ErrOrStderr(), summary)
		}
		return nil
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
		c, err := loadCatalogRaw(o)
		if err != nil {
			return err
		}
		counts := c.TagCounts()
		if o.jsonMode() {
			return writeEnvelopeOK(w, o, "tags", schema.TagsData{
				Tags: schema.NonNilSlice(counts),
			}, collectCatalogWarnings(o, c, isDefaultConfigMissing(o, c.Tree)))
		}
		emitMetaWarnings(cmd.ErrOrStderr(), o, c.Warnings)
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
	"config_rejected":         {"Configuration rejected by ssh", "配置被 ssh 拒绝"},
	"concurrent_modification": {"Configuration changed since inspection", "配置在读取后已更改"},
	"host_not_found":          {"Host not found", "找不到主机"},
	"backup_not_found":        {"Backup not found", "找不到备份"},
	"template_not_found":      {"Template not found", "找不到模板"},
	"template_readonly":       {"Built-in template is read-only", "内置模板为只读"},
	"unsupported_platform":    {"Unsupported platform", "当前平台不支持"},
	"tunnel_not_found":        {"Tunnel preset not found", "找不到端口转发预设"},
	"tunnel_exists":           {"Tunnel preset already exists", "端口转发预设已存在"},
	"ambiguous_host":          {"Multiple definitions for host", "主机存在多处定义"},
	"read_failed":             {"Cannot read configuration", "无法读取配置"},
}
