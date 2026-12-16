package cli

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/bestony/sshc/internal/safewrite"
	"github.com/bestony/sshc/internal/settings"
	sc "github.com/bestony/sshc/internal/sshconfig"
	"github.com/bestony/sshc/internal/ui"
	"github.com/spf13/cobra"
)

// ConfigSource identifies where the active SSH configuration path came from.
type ConfigSource string

const (
	ConfigSourceFlag    ConfigSource = "flag"
	ConfigSourceEnv     ConfigSource = "env"
	ConfigSourceDefault ConfigSource = "default"
)

// ResolvedConfig describes the active SSH configuration path and its source.
type ResolvedConfig struct {
	Path   string
	Source ConfigSource
}

// WarningItem represents a structured JSON warning with a stable English code and localized message.
type WarningItem struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type structuredEnvelope struct {
	Schema   string        `json:"schema"`
	Command  string        `json:"command"`
	OK       bool          `json:"ok"`
	Data     any           `json:"data"`
	Error    *errorDetail  `json:"error,omitempty"`
	Warnings []WarningItem `json:"warnings"`
}

func usesStructuredWarningsName(command string) bool {
	return command == "check" || command == "doctor" || command == "files" || command == "mv" || command == "ls" || command == "export" || command == "include" || command == "include add" || command == "settings set" || command == "settings unset"
}

func suppressesStderrConfigWarnings(cmd *cobra.Command, jsonMode bool) bool {
	if cmd == nil {
		return false
	}
	switch cmd.CommandPath() {
	case "sshc export", "sshc settings set", "sshc settings unset":
		return true
	}
	if !jsonMode {
		return false
	}
	if isEnvelopeJSONCommand(cmd) {
		return true
	}
	switch cmd.CommandPath() {
	case "sshc ls", "sshc show", "sshc tags", "sshc add":
		return true
	default:
		return false
	}
}

func (o options) targetOS() string {
	if o.goos != "" {
		return o.goos
	}
	return runtime.GOOS
}

func (o options) homeDir() string {
	fn := o.userHomeDir
	if fn == nil {
		fn = os.UserHomeDir
	}
	home, err := fn()
	if err != nil {
		return ""
	}
	return home
}

func (o options) resolveSSHConfig() ResolvedConfig {
	home := o.homeDir()
	if o.configFlagSet {
		return ResolvedConfig{
			Path:   expandConfigPath(o.config, home),
			Source: ConfigSourceFlag,
		}
	}
	if envCfg := o.env("SSHC_CONFIG"); envCfg != "" {
		return ResolvedConfig{
			Path:   expandConfigPath(envCfg, home),
			Source: ConfigSourceEnv,
		}
	}
	if home == "" {
		return ResolvedConfig{Source: ConfigSourceDefault}
	}
	return ResolvedConfig{
		Path:   filepath.Join(home, ".ssh", "config"),
		Source: ConfigSourceDefault,
	}
}

func expandConfigPath(p, home string) string {
	if p == "" {
		return ""
	}
	expanded := p
	if home != "" {
		switch {
		case p == "~":
			expanded = home
		case strings.HasPrefix(p, "~/"):
			expanded = filepath.Join(home, filepath.FromSlash(p[2:]))
		case strings.HasPrefix(p, `~\`):
			expanded = filepath.Join(home, filepath.FromSlash(strings.ReplaceAll(p[2:], `\`, "/")))
		}
	}
	if abs, err := filepath.Abs(expanded); err == nil {
		return abs
	}
	return filepath.Clean(expanded)
}

func isDefaultConfigMissing(o *options, tree *sc.ConfigTree) bool {
	return o.effectiveConfig() == "" && tree != nil && !tree.Exists
}

func configMissingMessage(o options) string {
	return o.local(
		`No ~/.ssh/config yet; run "sshc add" to add your first host`,
		"还没有 ~/.ssh/config，用 sshc add 新增第一个主机",
	)
}

func configMissingWarning(o options) WarningItem {
	return WarningItem{
		Code:    "config_missing",
		Message: configMissingMessage(o),
	}
}

func formatHostNotFoundWithMissingConfig(o options, alias string) string {
	return o.local(
		fmt.Sprintf("Host not found %s (%s)", alias, configMissingMessage(o)),
		fmt.Sprintf("找不到主机 %s（%s）", alias, configMissingMessage(o)),
	)
}

func formatSettingsWarningItems(o options, warnings []settings.Warning) []WarningItem {
	out := make([]WarningItem, 0, len(warnings))
	for _, w := range warnings {
		out = append(out, WarningItem{
			Code:    string(w.Code),
			Message: formatSettingsWarning(o, w),
		})
	}
	return out
}

func (o options) structuredConfigWarnings() []WarningItem {
	return formatSettingsWarningItems(o, o.configWarnings)
}

func missingSSHHint(o options, goos string) string {
	if goos == "" {
		goos = o.targetOS()
	}
	text := o.local("System ssh not found in PATH", "在 PATH 中找不到系统 ssh")
	if goos == "windows" {
		text += o.local(". Install OpenSSH Client in Optional features", "。请在可选功能中安装 OpenSSH 客户端")
	}
	return text
}

func formatPermissionIssue(o options, issue safewrite.PermissionIssue, home string) string {
	display := prettyPathWithHome(issue.Target, home)
	if display == "" {
		display = issue.Path
	}
	if issue.Mode != 0 {
		return o.local(
			fmt.Sprintf("Permissions %04o for %s are too open; run: %s", issue.Mode, display, issue.FixCmd),
			fmt.Sprintf("%s 权限过宽（%04o），请运行：%s", display, issue.Mode, issue.FixCmd),
		)
	}
	return o.local(
		fmt.Sprintf("Permissions for %s are too open; run: %s", display, issue.FixCmd),
		fmt.Sprintf("%s 权限过宽，请运行：%s", display, issue.FixCmd),
	)
}

type rootHelpPayload struct {
	Schema       string   `json:"schema"`
	Name         string   `json:"name"`
	Usage        string   `json:"usage"`
	Commands     []string `json:"commands,omitempty"`
	Flags        []string `json:"flags"`
	ConfigFile   *string  `json:"config_file"`
	ConfigSource string   `json:"config_source"`
}

func formatConfigSourceTag(o options, src ConfigSource) string {
	switch src {
	case ConfigSourceFlag:
		return o.local("(--config)", "（--config）")
	case ConfigSourceEnv:
		return o.local("(SSHC_CONFIG)", "（SSHC_CONFIG）")
	default:
		return o.local("(default)", "（默认）")
	}
}

func (o options) shortHelp(out io.Writer) error {
	resolved := o.resolveSSHConfig()
	home := o.homeDir()
	displayPath := prettyPathWithHome(resolved.Path, home)
	if displayPath == "" {
		displayPath = "~/.ssh/config"
	}
	sourceTag := formatConfigSourceTag(o, resolved.Source)
	if o.outTheme != nil {
		sourceTag = o.outTheme.SourceText(sourceTag)
	}
	header := o.local("sshc - Manage SSH configuration", "sshc - 管理 SSH 配置")
	if o.outTheme != nil {
		header = o.outTheme.HeadingText(header)
	}

	var b strings.Builder
	fmt.Fprintf(&b, "%s\n", header)
	fmt.Fprintf(&b, "  %-11s %s\n", "ls", o.local("List hosts", "列出主机"))
	fmt.Fprintf(&b, "  %-11s %s\n", "show", o.local("Compare configured and effective options", "对照文件值和生效值"))
	fmt.Fprintf(&b, "  %-11s %s\n", "add", o.local("Add a host", "新增主机"))
	fmt.Fprintf(&b, "  %-11s %s\n", "set", o.local("Set host options", "设置主机选项"))
	fmt.Fprintf(&b, "  %-11s %s\n", "connect", o.local("Connect using system ssh", "使用系统 ssh 连接"))
	fmt.Fprintf(&b, "  %-11s %s\n", "sshc --tui", o.local("Browse hosts and preview configuration", "浏览主机并预览配置"))
	fmt.Fprintf(&b, "  %-11s %s\n", "sshc help", o.local("Show all commands and options", "查看全部命令和选项"))
	if o.chinese() {
		fmt.Fprintf(&b, "配置文件：%s%s\n", displayPath, sourceTag)
	} else {
		fmt.Fprintf(&b, "Config: %s %s\n", displayPath, sourceTag)
	}
	_, err := io.WriteString(out, b.String())
	return err
}

func (o *options) emitPermissionWarnings(stderr io.Writer) {
	if o.permWarningsEmitted || stderr == nil {
		return
	}
	o.permWarningsEmitted = true
	home := o.homeDir()
	sshDir := ""
	if home != "" {
		sshDir = filepath.Join(home, ".ssh")
	}
	resolved := o.resolveSSHConfig()
	issues := safewrite.AuditSSHPermissions(resolved.Path, sshDir, home)
	for _, issue := range issues {
		msg := formatPermissionIssue(*o, issue, home)
		if o.errTheme != nil {
			_, _ = fmt.Fprintln(stderr, o.errTheme.WarnText(msg))
		} else {
			_, _ = fmt.Fprintln(stderr, ui.SymbolWarning+" "+msg)
		}
	}
}
