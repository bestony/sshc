package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/bestony/sshc/internal/deprecation"
	"github.com/bestony/sshc/internal/hosts"
	"github.com/bestony/sshc/internal/netprobe"
	sc "github.com/bestony/sshc/internal/sshconfig"
	"github.com/bestony/sshc/internal/version"
	"github.com/spf13/cobra"
)

const (
	exitUnreachable = 10
)

type silentExitError struct {
	code int
}

func (e *silentExitError) Error() string { return "" }

type cmdError struct {
	command  string
	code     string
	message  string
	exitCode int
}

func (e *cmdError) Error() string { return e.message }

type commandEnvelope struct {
	Schema   string       `json:"schema"`
	Command  string       `json:"command"`
	OK       bool         `json:"ok"`
	Data     any          `json:"data"`
	Error    *errorDetail `json:"error,omitempty"`
	Warnings []string     `json:"warnings"`
}

type checkData struct {
	Results []netprobe.Result `json:"results"`
	Summary netprobe.Summary  `json:"summary"`
}

func checkCommand(
	o *options,
	w io.Writer,
	validate func(*cobra.Command) error,
	userHomeDir func() (string, error),
	dialContext func(ctx context.Context, network, address string) (net.Conn, error),
) *cobra.Command {
	var tags []string
	var group string
	var portStr string
	var timeoutStr string

	cmd := &cobra.Command{
		Use:         "check [ALIAS...]",
		Short:       "Check TCP port reachability for SSH hosts",
		Annotations: map[string]string{"zh": "检查主机 TCP 端口连通性"},
	}
	flags := cmd.Flags()
	flags.StringArrayVar(&tags, "tag", nil, "Filter hosts by tag (repeatable, AND)")
	flags.StringVar(&group, "group", "", "Filter hosts by group")
	flags.StringVar(&portStr, "port", "", "Override target TCP port (1-65535)")
	flags.StringVar(&timeoutStr, "timeout", "3s", "Per-host connection timeout (e.g. 2s, 500ms)")

	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		if err := validate(cmd); err != nil {
			var depErr *deprecation.DeprecatedOptionError
			if errors.As(err, &depErr) {
				return err
			}
			return &cmdError{
				command:  "check",
				code:     "invalid_usage",
				message:  err.Error(),
				exitCode: exitInvalidUsage,
			}
		}

		timeout, err := time.ParseDuration(timeoutStr)
		if err != nil || timeout <= 0 {
			return &cmdError{
				command: "check",
				code:    "invalid_value",
				message: o.local(
					fmt.Sprintf("Invalid --timeout value %q: expected a positive duration such as 2s or 500ms", timeoutStr),
					fmt.Sprintf("--timeout 的值无效 %q：需要正时长（如 2s、500ms）", timeoutStr),
				),
				exitCode: exitInvalidUsage,
			}
		}

		portOverride := 0
		if flags.Changed("port") {
			n, parseErr := strconv.Atoi(portStr)
			if parseErr != nil || n < 1 || n > 65535 {
				return &cmdError{
					command: "check",
					code:    "invalid_value",
					message: o.local(
						fmt.Sprintf("Invalid --port value %q: expected an integer between 1 and 65535", portStr),
						fmt.Sprintf("--port 的值无效 %q：需要 1 至 65535 之间的整数", portStr),
					),
					exitCode: exitInvalidUsage,
				}
			}
			portOverride = n
		}

		// Validate positional + filter combination before loading config or dialing.
		if len(args) > 0 && (len(tags) > 0 || flags.Changed("group")) {
			return &cmdError{
				command: "check",
				code:    "invalid_usage",
				message: o.local(
					"Explicit host aliases cannot be combined with --tag or --group",
					"显式主机别名不能与 --tag 或 --group 同时使用",
				),
				exitCode: exitInvalidUsage,
			}
		}
		if flags.Changed("group") && strings.TrimSpace(group) == "" {
			return &cmdError{
				command: "check",
				code:    "invalid_value",
				message: o.local(
					"Invalid --group value \"\": group name must not be empty",
					"--group 的值无效 \"\"：分组名不能为空",
				),
				exitCode: exitInvalidUsage,
			}
		}
		for _, tag := range tags {
			if strings.TrimSpace(tag) == "" {
				return &cmdError{
					command: "check",
					code:    "invalid_value",
					message: o.local(
						"Invalid --tag value \"\": tag must not be empty",
						"--tag 的值无效 \"\"：标签不能为空",
					),
					exitCode: exitInvalidUsage,
				}
			}
		}

		cat, err := loadCheckCatalog(o, userHomeDir)
		if err != nil {
			return err
		}
		missingDefault := isDefaultConfigMissing(o, cat.Tree)

		sel, err := cat.SelectCheckTargets(args, hosts.Filter{Tags: tags, Group: group}, portOverride, hosts.Context())
		if err != nil {
			return mapCheckHostError(o, err, missingDefault)
		}

		warnings := collectCheckWarnings(o, missingDefault, cat.Warnings, sel.Warnings)
		results := netprobe.CheckAll(cmd.Context(), sel.Targets, netprobe.Options{
			Timeout:        timeout,
			MaxConcurrency: netprobe.DefaultMaxConcurrency,
			DialContext:    dialContext,
		})
		summary := netprobe.Summarize(results)

		if o.jsonMode() {
			jsonWarnings := append(o.structuredConfigWarnings(), warnings...)
			env := structuredEnvelope{
				Schema:   version.SchemaVersion,
				Command:  "check",
				OK:       true,
				Data:     checkData{Results: results, Summary: summary},
				Warnings: jsonWarnings,
			}
			if err := json.NewEncoder(w).Encode(env); err != nil {
				return err
			}
			if summary.Unreachable > 0 {
				return &silentExitError{code: exitUnreachable}
			}
			return nil
		}

		stderr := cmd.ErrOrStderr()
		for _, warn := range warnings {
			if o.errTheme != nil {
				fmt.Fprintln(stderr, o.errTheme.WarnText(warn.Message))
			} else {
				fmt.Fprintln(stderr, "! "+warn.Message)
			}
		}

		if err := renderCheckText(w, o, results, summary); err != nil {
			return err
		}
		if summary.Unreachable > 0 {
			return &silentExitError{code: exitUnreachable}
		}
		return nil
	}

	return cmd
}

func loadCheckCatalog(o *options, userHomeDir func() (string, error)) (*hosts.Catalog, error) {
	var loadOpts []sc.LoadOption
	if userHomeDir != nil {
		home, err := userHomeDir()
		if err != nil {
			return nil, &cmdError{
				command: "check",
				code:    "read_failed",
				message: o.local(
					fmt.Sprintf("Cannot determine user home directory: %v", err),
					fmt.Sprintf("无法确定用户主目录：%v", err),
				),
				exitCode: exitError,
			}
		}
		loadOpts = append(loadOpts, sc.WithHomeDir(home))
	}

	var tree *sc.ConfigTree
	var err error
	if o.config != "" {
		tree, err = sc.LoadFile(o.config, loadOpts...)
	} else {
		tree, err = sc.LoadDefault(loadOpts...)
	}
	if err != nil {
		if errors.Is(err, fs.ErrPermission) || hasDiagnosticCode(tree, sc.ErrFilePermissionDenied) {
			return nil, &cmdError{
				command: "check",
				code:    "read_failed",
				message: o.local(
					fmt.Sprintf("Permission denied reading SSH configuration: %v", err),
					fmt.Sprintf("读取 SSH 配置权限不足：%v", err),
				),
				exitCode: exitError,
			}
		}
		return nil, &cmdError{
			command: "check",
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
				command: "check",
				code:    "read_failed",
				message: o.local(
					fmt.Sprintf("Permission denied reading SSH configuration (%s): %s", diag.Pos.String(), diag.Message),
					fmt.Sprintf("读取 SSH 配置权限不足（%s）：%s", diag.Pos.String(), diag.Message),
				),
				exitCode: exitError,
			}
		case sc.ErrFileReadError, sc.ErrIncludeCycle, sc.ErrIncludeDepthExceeded:
			return nil, &cmdError{
				command: "check",
				code:    "read_failed",
				message: o.local(
					fmt.Sprintf("Cannot read SSH configuration (%s): %s", diag.Pos.String(), diag.Message),
					fmt.Sprintf("无法读取 SSH 配置（%s）：%s", diag.Pos.String(), diag.Message),
				),
				exitCode: exitError,
			}
		default:
			return nil, &cmdError{
				command: "check",
				code:    "read_failed",
				message: o.local(
					fmt.Sprintf("SSH configuration syntax error (%s): %s", diag.Pos.String(), diag.Message),
					fmt.Sprintf("SSH 配置语法错误（%s）：%s", diag.Pos.String(), diag.Message),
				),
				exitCode: exitError,
			}
		}
	}

	return hosts.Index(tree), nil
}

func hasDiagnosticCode(tree *sc.ConfigTree, code sc.ErrorCode) bool {
	if tree == nil {
		return false
	}
	for _, d := range tree.Diagnostics {
		if d.Code == code {
			return true
		}
	}
	return false
}

func mapCheckHostError(o *options, err error, missingDefault bool) error {
	var he *hosts.Error
	if !errors.As(err, &he) {
		return err
	}
	switch he.Code {
	case "host_not_found":
		msg := strings.TrimSpace(o.local("Host not found", "找不到主机") + " " + he.Detail)
		if missingDefault {
			msg = formatHostNotFoundWithMissingConfig(*o, he.Detail)
		}
		return &cmdError{
			command:  "check",
			code:     "host_not_found",
			message:  msg,
			exitCode: exitError,
		}
	case "ambiguous_host":
		return &cmdError{
			command:  "check",
			code:     "ambiguous_host",
			message:  strings.TrimSpace(o.local("Multiple definitions for host", "主机存在多处定义") + " " + he.Detail),
			exitCode: exitError,
		}
	case "invalid_value":
		return &cmdError{
			command:  "check",
			code:     "invalid_value",
			message:  strings.TrimSpace(o.local("Invalid value", "值无效") + " " + he.Detail),
			exitCode: exitInvalidUsage,
		}
	case "invalid_usage":
		return &cmdError{
			command:  "check",
			code:     "invalid_usage",
			message:  strings.TrimSpace(o.local("Invalid arguments", "参数无效") + " " + he.Detail),
			exitCode: exitInvalidUsage,
		}
	default:
		return &cmdError{
			command:  "check",
			code:     "read_failed",
			message:  he.Error(),
			exitCode: exitError,
		}
	}
}

func collectCheckWarnings(o *options, missingDefault bool, metaWarnings []hosts.MetaWarning, selWarnings []hosts.CheckWarning) []WarningItem {
	out := make([]WarningItem, 0, len(metaWarnings)+len(selWarnings)+1)
	for _, mw := range metaWarnings {
		msg := hostMessages[mw.Code]
		out = append(out, WarningItem{
			Code:    mw.Code,
			Message: fmt.Sprintf("%s: %s [%s]", mw.Pos.String(), o.local(msg.en, msg.zh), mw.Code),
		})
	}
	if missingDefault {
		out = append(out, configMissingWarning(*o))
	}
	for _, sw := range selWarnings {
		switch sw.Code {
		case "no_matching_hosts":
			if missingDefault {
				continue
			}
			out = append(out, WarningItem{
				Code:    "no_matching_hosts",
				Message: o.local("No matching hosts found", "没有匹配的主机"),
			})
		case "proxy_jump":
			out = append(out, WarningItem{
				Code: "proxy_jump",
				Message: o.local(
					fmt.Sprintf("Host %s uses ProxyJump (%s); probing its HostName directly", sw.Alias, sw.Detail),
					fmt.Sprintf("主机 %s 配置了 ProxyJump（%s）；将直接检查其 HostName 端口", sw.Alias, sw.Detail),
				),
			})
		case "match_affected":
			out = append(out, WarningItem{
				Code: "match_affected",
				Message: o.local(
					fmt.Sprintf("Host %s may be affected by Match blocks (%s); static evaluation used", sw.Alias, sw.Detail),
					fmt.Sprintf("主机 %s 受 Match 块影响（%s）；已使用静态求值结果", sw.Alias, sw.Detail),
				),
			})
		case "duplicate_alias":
			out = append(out, WarningItem{
				Code: "duplicate_alias",
				Message: o.local(
					fmt.Sprintf("Host %s is defined multiple times (%s)", sw.Alias, sw.Detail),
					fmt.Sprintf("主机 %s 存在多处定义（%s）", sw.Alias, sw.Detail),
				),
			})
		}
	}
	return out
}

func renderCheckText(w io.Writer, o *options, results []netprobe.Result, summary netprobe.Summary) error {
	if len(results) == 0 {
		return nil
	}

	styleStatus := func(st netprobe.Status, padded string) string {
		if o.outTheme == nil || !o.outTheme.Enabled() {
			return padded
		}
		switch st {
		case netprobe.StatusOpen:
			return o.outTheme.Render(o.outTheme.Success, padded)
		case netprobe.StatusTimeout:
			return o.outTheme.Render(o.outTheme.Warning, padded)
		default:
			return o.outTheme.Render(o.outTheme.Error, padded)
		}
	}

	knockSuffix := func(r netprobe.Result) string {
		if !r.KnockConfigured {
			return ""
		}
		return o.local("  (knock configured)", "  （已设敲门）")
	}

	if len(results) == 1 {
		r := results[0]
		target := netprobe.FormatTarget(r.Host, r.Port)
		dur := netprobe.FormatDuration(time.Duration(r.LatencyMS) * time.Millisecond)
		targetWidth := max(len(target)+3, 19)
		statusPad := fmt.Sprintf("%-9s", string(r.Status))
		_, err := fmt.Fprintf(w, "%-*s%s%s%s\n", targetWidth, target, styleStatus(r.Status, statusPad), dur, knockSuffix(r))
		return err
	}

	aliasHead := o.local("ALIAS", "别名")
	targetHead := o.local("TARGET", "目标")
	statusHead := o.local("STATUS", "状态")
	timeHead := o.local("TIME", "耗时")

	aliasW := displayWidth(aliasHead)
	targetW := displayWidth(targetHead)
	statusW := max(displayWidth(statusHead), len("dns_error"))

	targets := make([]string, len(results))
	for i, r := range results {
		targets[i] = netprobe.FormatTarget(r.Host, r.Port)
		aliasW = max(aliasW, displayWidth(r.Alias))
		targetW = max(targetW, displayWidth(targets[i]))
		statusW = max(statusW, len(r.Status))
	}

	pad := func(s string, width int) string {
		gap := max(width-displayWidth(s), 0)
		return s + strings.Repeat(" ", gap)
	}

	fmt.Fprintf(w, "%s  %s  %s  %s\n", pad(aliasHead, aliasW), pad(targetHead, targetW), pad(statusHead, statusW), timeHead)
	for i, r := range results {
		dur := netprobe.FormatDuration(time.Duration(r.LatencyMS) * time.Millisecond)
		aliasText := pad(r.Alias, aliasW)
		if o.outTheme != nil {
			aliasText = o.outTheme.Alias(r.Alias) + strings.Repeat(" ", max(aliasW-displayWidth(r.Alias), 0))
		}
		statusText := styleStatus(r.Status, pad(string(r.Status), statusW))
		fmt.Fprintf(w, "%s  %s  %s  %s%s\n", aliasText, pad(targets[i], targetW), statusText, dur, knockSuffix(r))
	}

	if summary.Unreachable > 0 {
		msg := o.local(
			fmt.Sprintf("%d of %d unreachable", summary.Unreachable, summary.Total),
			fmt.Sprintf("%d 台中有 %d 台不可达", summary.Total, summary.Unreachable),
		)
		_, err := fmt.Fprintln(w, msg)
		return err
	}
	msg := o.local(
		fmt.Sprintf("%d of %d open", summary.Open, summary.Total),
		fmt.Sprintf("%d 台全部可达", summary.Total),
	)
	_, err := fmt.Fprintln(w, msg)
	return err
}

func displayWidth(s string) int {
	w := 0
	for _, r := range s {
		if r > 0x7f {
			w += 2
		} else {
			w++
		}
	}
	return w
}
