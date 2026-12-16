package cli

import (
	"errors"
	"fmt"
	"io"

	"github.com/bestony/sshc/internal/schema"
	"github.com/bestony/sshc/internal/ui"
	"github.com/bestony/sshc/internal/version"
	"github.com/spf13/cobra"
)

func newVersionCommand(checkUpdate *bool) *cobra.Command {
	cmd := &cobra.Command{
		Use:           "version",
		Short:         "Show version information",
		Annotations:   map[string]string{"zh": "显示版本信息"},
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	cmd.Flags().BoolVar(checkUpdate, "check", false, "Check GitHub for the latest stable release")
	cmd.Flags().BoolP("help", "h", false, "Show help")
	return cmd
}

func (o options) renderVersion(v version.SemVer, out io.Writer) error {
	if o.jsonMode() {
		return writeEnvelopeOK(out, &o, "version", schema.VersionData{
			Name:    "sshc",
			Version: v.String(),
		}, nil)
	}
	_, err := fmt.Fprintf(out, "sshc %s\n%s: %s\n",
		v.String(),
		o.local("JSON schema", "JSON schema 版本"),
		version.SchemaVersion,
	)
	return err
}

func (o options) renderVersionCheck(res *version.CheckResult, upgradeCmd string, out io.Writer) error {
	if o.jsonMode() {
		avail := schema.Null[bool]()
		if res.UpdateAvailable != nil {
			avail = schema.Some(*res.UpdateAvailable)
		}
		return writeEnvelopeOK(out, &o, "version", schema.VersionData{
			Name:            "sshc",
			Version:         res.Current.String(),
			Latest:          res.Latest.String(),
			UpdateAvailable: avail,
			ReleaseURL:      res.ReleaseURL,
		}, nil)
	}

	var statusLine string
	switch {
	case res.UpdateAvailable == nil:
		msg := o.local("Development build; skipping version comparison", "开发版；跳过版本比较")
		if o.outTheme != nil {
			statusLine = o.outTheme.SourceText(msg)
		} else {
			statusLine = msg
		}
	case *res.UpdateAvailable:
		msg := o.local(
			fmt.Sprintf("Update available (%s -> %s)", res.Current.String(), res.Latest.String()),
			fmt.Sprintf("发现新版本（%s -> %s）", res.Current.String(), res.Latest.String()),
		)
		if o.outTheme != nil {
			statusLine = o.outTheme.WarnText(msg)
		} else {
			statusLine = ui.SymbolWarning + " " + msg
		}
	default:
		msg := o.local("Already up to date", "已是最新版本")
		if o.outTheme != nil {
			statusLine = o.outTheme.SuccessText(msg)
		} else {
			statusLine = ui.SymbolSuccess + " " + msg
		}
	}

	if o.chinese() {
		if upgradeCmd != "" {
			_, err := fmt.Fprintf(out, "当前版本: %s\n最新版本: %s\n%s\n发布页:   %s\n升级命令: %s\n",
				res.Current.String(),
				res.Latest.String(),
				statusLine,
				res.ReleaseURL,
				upgradeCmd,
			)
			return err
		}
		_, err := fmt.Fprintf(out, "当前版本: %s\n最新版本: %s\n%s\n发布页:   %s\n",
			res.Current.String(),
			res.Latest.String(),
			statusLine,
			res.ReleaseURL,
		)
		return err
	}
	if upgradeCmd != "" {
		_, err := fmt.Fprintf(out, "Current version: %s\nLatest version:  %s\n%s\nRelease:         %s\nUpgrade:         %s\n",
			res.Current.String(),
			res.Latest.String(),
			statusLine,
			res.ReleaseURL,
			upgradeCmd,
		)
		return err
	}
	_, err := fmt.Fprintf(out, "Current version: %s\nLatest version:  %s\n%s\nRelease:         %s\n",
		res.Current.String(),
		res.Latest.String(),
		statusLine,
		res.ReleaseURL,
	)
	return err
}

func mapVersionCheckError(o options, err error) *cmdError {
	var ce *version.CheckError
	if errors.As(err, &ce) && ce != nil {
		if ce.Code == version.ErrCodeUnreachable {
			msg := o.local(
				fmt.Sprintf("Unable to reach GitHub release API: %s", ce.Detail),
				fmt.Sprintf("无法连接 GitHub 发布接口：%s", ce.Detail),
			)
			return &cmdError{
				command:  "version",
				code:     version.ErrCodeUnreachable,
				message:  msg,
				exitCode: exitUnreachable,
			}
		}
		var msg string
		if ce.StatusCode != 0 {
			msg = o.local(
				fmt.Sprintf("Failed to check latest release (HTTP %d)", ce.StatusCode),
				fmt.Sprintf("检查最新版本失败（HTTP %d）", ce.StatusCode),
			)
		} else {
			msg = o.local(
				fmt.Sprintf("Failed to parse latest release response: %s", ce.Detail),
				fmt.Sprintf("解析最新版本响应失败：%s", ce.Detail),
			)
		}
		return &cmdError{
			command:  "version",
			code:     version.ErrCodeUpdateCheckFailed,
			message:  msg,
			exitCode: exitError,
		}
	}
	return &cmdError{
		command:  "version",
		code:     version.ErrCodeUpdateCheckFailed,
		message:  o.local(fmt.Sprintf("Update check failed: %v", err), fmt.Sprintf("检查最新版本失败：%v", err)),
		exitCode: exitError,
	}
}
