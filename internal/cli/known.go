package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/bestony/sshc/internal/hosts"
	"github.com/bestony/sshc/internal/knownhosts"
	"github.com/bestony/sshc/internal/schema"
	sc "github.com/bestony/sshc/internal/sshconfig"
	"github.com/bestony/sshc/internal/terminal"
	"github.com/spf13/cobra"
)

func commandPathLabel(cmd *cobra.Command) string {
	if cmd == nil {
		return ""
	}
	p := cmd.CommandPath()
	p = strings.TrimPrefix(p, "sshc ")
	if p == "sshc" {
		return ""
	}
	return p
}

func emitUnifiedDiff(w io.Writer, o *options, diff string) {
	for line := range strings.SplitAfterSeq(diff, "\n") {
		body := strings.TrimSuffix(line, "\n")
		ending := line[len(body):]
		switch {
		case strings.HasPrefix(body, "+") && !strings.HasPrefix(body, "+++"):
			if o.outTheme != nil {
				body = o.outTheme.DiffAddLine(body)
			}
		case strings.HasPrefix(body, "-") && !strings.HasPrefix(body, "---"):
			if o.outTheme != nil {
				body = o.outTheme.DiffDelLine(body)
			}
		}
		_, _ = fmt.Fprint(w, body, ending)
	}
}

func emitTextWarnings(stderr io.Writer, o *options, warnings []WarningItem) {
	for _, warn := range warnings {
		if o.errTheme != nil {
			_, _ = fmt.Fprintln(stderr, o.errTheme.WarnText(warn.Message))
		} else {
			_, _ = fmt.Fprintln(stderr, "! "+warn.Message)
		}
	}
}

func isPermissionErr(err error, detail string) bool {
	if errors.Is(err, fs.ErrPermission) {
		return true
	}
	low := strings.ToLower(detail)
	return strings.Contains(low, "permission denied") || strings.Contains(low, "access is denied")
}

func loadConfigTreeForCommand(o *options, command string, userHomeDir func() (string, error), extraLoadOpts []sc.LoadOption) (*sc.ConfigTree, []sc.LoadOption, error) {
	return loadConfigTreeForCommandWithOptions(o, command, userHomeDir, extraLoadOpts, false)
}

func loadConfigTreeForCommandAllowMissing(o *options, command string, userHomeDir func() (string, error), extraLoadOpts []sc.LoadOption) (*sc.ConfigTree, []sc.LoadOption, error) {
	return loadConfigTreeForCommandWithOptions(o, command, userHomeDir, extraLoadOpts, true)
}

func loadConfigTreeForCommandWithOptions(o *options, command string, userHomeDir func() (string, error), extraLoadOpts []sc.LoadOption, allowMissing bool) (*sc.ConfigTree, []sc.LoadOption, error) {
	loadOpts := append([]sc.LoadOption(nil), extraLoadOpts...)
	if userHomeDir != nil {
		home, err := userHomeDir()
		if err != nil {
			return nil, nil, &cmdError{
				command: command,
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
			return nil, nil, &cmdError{
				command: command,
				code:    "read_failed",
				message: o.local(
					fmt.Sprintf("Permission denied reading SSH configuration: %v", err),
					fmt.Sprintf("读取 SSH 配置权限不足：%v", err),
				),
				exitCode: exitError,
			}
		}
		return nil, nil, &cmdError{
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
			return nil, nil, &cmdError{
				command: command,
				code:    "read_failed",
				message: o.local(
					fmt.Sprintf("Permission denied reading SSH configuration (%s): %s", diag.Pos.String(), diag.Message),
					fmt.Sprintf("读取 SSH 配置权限不足（%s）：%s", diag.Pos.String(), diag.Message),
				),
				exitCode: exitError,
			}
		case sc.ErrFileReadError, sc.ErrIncludeCycle, sc.ErrIncludeDepthExceeded:
			return nil, nil, &cmdError{
				command: command,
				code:    "read_failed",
				message: o.local(
					fmt.Sprintf("Cannot read SSH configuration (%s): %s", diag.Pos.String(), diag.Message),
					fmt.Sprintf("无法读取 SSH 配置（%s）：%s", diag.Pos.String(), diag.Message),
				),
				exitCode: exitError,
			}
		default:
			return nil, nil, &cmdError{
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
	return tree, loadOpts, nil
}

func evalContextForCommand(o *options, userHomeDir func() (string, error)) sc.EvalContext {
	ctx := hosts.Context()
	if userHomeDir != nil {
		if home, err := userHomeDir(); err == nil && home != "" {
			ctx.HomeDir = home
		}
	}
	if o.getenv != nil {
		ctx.Env = func(k string) (string, bool) {
			v := o.getenv(k)
			return v, v != ""
		}
	}
	return ctx
}

func knownCommand(
	o *options,
	stdout io.Writer,
	validate func(*cobra.Command) error,
	prober terminal.Prober,
	userHomeDir func() (string, error),
	extraLoadOpts []sc.LoadOption,
	runKeyscan func(ctx context.Context, args []string) ([]byte, []byte, error),
) *cobra.Command {
	root := &cobra.Command{
		Use:         "known",
		Short:       "Manage known_hosts fingerprints",
		Annotations: map[string]string{"zh": "管理 known_hosts 主机指纹"},
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) > 0 {
				return &cmdError{
					command:  "known",
					code:     "invalid_usage",
					message:  fmt.Sprintf("%s %q", o.local("Unknown subcommand", "未知子命令"), args[0]),
					exitCode: exitInvalidUsage,
				}
			}
			if err := validate(cmd); err != nil {
				return err
			}
			return o.help(cmd, stdout)
		},
	}

	// known ls [ALIAS]
	lsCmd := &cobra.Command{
		Use:         "ls [ALIAS]",
		Short:       "List known_hosts fingerprints",
		Annotations: map[string]string{"zh": "列出 known_hosts 主机指纹"},
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := validate(cmd); err != nil {
				return err
			}
			if len(args) > 1 {
				return &cmdError{
					command:  "known ls",
					code:     "invalid_usage",
					message:  fmt.Sprintf("%s: sshc known ls [ALIAS]", o.local("Usage", "用法")),
					exitCode: exitInvalidUsage,
				}
			}
			alias := ""
			if len(args) == 1 {
				alias = args[0]
			}
			tree, loadOpts, err := loadConfigTreeForCommand(o, "known ls", userHomeDir, extraLoadOpts)
			if err != nil {
				return err
			}
			evalCtx := evalContextForCommand(o, userHomeDir)
			res, err := knownhosts.List(tree, evalCtx, alias, knownhosts.Options{
				LoadOptions: loadOpts,
				Getenv:      o.getenv,
				UserHomeDir: userHomeDir,
			})
			if err != nil {
				return err
			}
			warnings := formatKnownWarnings(o, res.Warnings)
			if o.jsonMode() {
				out := *res
				out.Entries = schema.NonNilSlice(out.Entries)
				return writeEnvelopeOK(stdout, o, "known ls", out, warnings)
			}
			emitTextWarnings(cmd.ErrOrStderr(), o, warnings)
			return renderKnownListText(stdout, o, res)
		},
	}

	// known rm ALIAS [--yes] [--dry-run]
	var rmYes, rmDry bool
	rmCmd := &cobra.Command{
		Use:         "rm ALIAS",
		Short:       "Remove known_hosts entries for a host",
		Annotations: map[string]string{"zh": "删除主机的 known_hosts 指纹"},
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := validate(cmd); err != nil {
				return err
			}
			if len(args) != 1 {
				return &cmdError{
					command:  "known rm",
					code:     "invalid_usage",
					message:  fmt.Sprintf("%s: sshc known rm ALIAS [--yes] [--dry-run]", o.local("Usage", "用法")),
					exitCode: exitInvalidUsage,
				}
			}
			alias := args[0]
			tree, loadOpts, err := loadConfigTreeForCommand(o, "known rm", userHomeDir, extraLoadOpts)
			if err != nil {
				return err
			}
			evalCtx := evalContextForCommand(o, userHomeDir)
			plan, err := knownhosts.PlanRemove(tree, evalCtx, alias, knownhosts.Options{
				LoadOptions: loadOpts,
				Getenv:      o.getenv,
				UserHomeDir: userHomeDir,
			})
			if err != nil {
				return err
			}
			plan.BackupKeep = o.settings.Backup

			removed, _, _, _ := plan.Totals()
			warnings := formatKnownWarnings(o, plan.Warnings)
			files := make([]string, 0, len(plan.Edits))
			for _, e := range plan.Edits {
				files = append(files, e.File)
			}

			if rmDry {
				diff := plan.Diff()
				if o.jsonMode() {
					return writeEnvelopeOK(stdout, o, "known rm", schema.KnownRemoveData{
						Alias:   plan.Alias,
						Target:  plan.Target,
						Files:   schema.NonNilSlice(files),
						Removed: removed,
						Changed: false,
						DryRun:  true,
						Backup:  nil,
						Diff:    diff,
					}, warnings)
				}
				emitTextWarnings(cmd.ErrOrStderr(), o, warnings)
				if diff != "" {
					emitUnifiedDiff(stdout, o, diff)
				}
				_, err = fmt.Fprintln(stdout, o.local("Dry run, nothing written", "预览完成，未写入文件"))
				return err
			}

			if !plan.Changed() {
				if o.jsonMode() {
					return writeEnvelopeOK(stdout, o, "known rm", schema.KnownRemoveData{
						Alias:   plan.Alias,
						Target:  plan.Target,
						Files:   schema.NonNilSlice(files),
						Removed: 0,
						Changed: false,
						DryRun:  false,
						Backup:  nil,
						Diff:    "",
					}, warnings)
				}
				emitTextWarnings(cmd.ErrOrStderr(), o, warnings)
				_, err = fmt.Fprintf(stdout, "%s\n", o.local(
					fmt.Sprintf("No known_hosts entries found for %s", plan.Target),
					fmt.Sprintf("未找到 %s 的 known_hosts 记录", plan.Target),
				))
				return err
			}

			if !rmYes {
				stdin := cmd.InOrStdin()
				if o.jsonMode() || !(prober.IsTerminal(stdin) || prober.IsCygwinTerminal(stdin)) {
					return &cmdError{
						command:  "known rm",
						code:     "confirmation_required",
						message:  o.local("Confirmation required: pass --yes in non-interactive or JSON mode", "需要确认：非交互或 JSON 模式下请传入 --yes"),
						exitCode: exitError,
					}
				}
				emitTextWarnings(cmd.ErrOrStderr(), o, warnings)
				warnings = nil
				fmt.Fprintf(cmd.ErrOrStderr(), o.local(
					"Remove %d entries for %s from %s? [y/N] ",
					"从 %s 删除 %s 的 %d 条记录？[y/N] ",
				), removed, plan.Target, prettyPath(files[0]))
				answer, readErr := bufio.NewReader(stdin).ReadString('\n')
				if readErr != nil || (!strings.EqualFold(strings.TrimSpace(answer), "y") && !strings.EqualFold(strings.TrimSpace(answer), "yes")) {
					_, err = fmt.Fprintln(stdout, o.local("Cancelled", "已取消"))
					return err
				}
			}

			commitRes, err := plan.Commit()
			if err != nil {
				return err
			}
			var backupPtr *string
			if commitRes.Backup != "" {
				b := commitRes.Backup
				backupPtr = &b
			}
			if o.jsonMode() {
				return writeEnvelopeOK(stdout, o, "known rm", schema.KnownRemoveData{
					Alias:   plan.Alias,
					Target:  plan.Target,
					Files:   schema.NonNilSlice(commitRes.Files),
					Removed: removed,
					Changed: commitRes.Changed,
					DryRun:  false,
					Backup:  backupPtr,
					Diff:    "",
				}, warnings)
			}
			emitTextWarnings(cmd.ErrOrStderr(), o, warnings)
			msg := o.local(
				fmt.Sprintf("Removed %d entries for %s (backup saved)", removed, plan.Target),
				fmt.Sprintf("已删除 %s 的 %d 条记录（已备份）", plan.Target, removed),
			)
			if o.outTheme != nil {
				msg = o.outTheme.SuccessText(msg)
			}
			_, err = fmt.Fprintln(stdout, msg)
			return err
		},
	}
	rmCmd.Flags().BoolVar(&rmYes, "yes", false, "Confirm removal without prompting")
	rmCmd.Flags().BoolVar(&rmDry, "dry-run", false, "Preview without writing")

	// known scan ALIAS [--yes] [--replace] [--dry-run] [--timeout 5s]
	var scanYes, scanReplace, scanDry bool
	var scanTimeoutStr string
	scanCmd := &cobra.Command{
		Use:         "scan ALIAS",
		Short:       "Scan remote host keys and add to known_hosts",
		Annotations: map[string]string{"zh": "扫描远端主机公钥并写入 known_hosts"},
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := validate(cmd); err != nil {
				return err
			}
			if len(args) != 1 {
				return &cmdError{
					command:  "known scan",
					code:     "invalid_usage",
					message:  fmt.Sprintf("%s: sshc known scan ALIAS [--yes] [--replace] [--dry-run] [--timeout 5s]", o.local("Usage", "用法")),
					exitCode: exitInvalidUsage,
				}
			}
			timeout, err := time.ParseDuration(scanTimeoutStr)
			if err != nil || timeout <= 0 {
				return &cmdError{
					command: "known scan",
					code:    "invalid_value",
					message: o.local(
						fmt.Sprintf("Invalid --timeout value %q: expected a positive duration such as 5s", scanTimeoutStr),
						fmt.Sprintf("--timeout 的值无效 %q：需要正时长（如 5s）", scanTimeoutStr),
					),
					exitCode: exitInvalidUsage,
				}
			}

			alias := args[0]
			tree, loadOpts, err := loadConfigTreeForCommand(o, "known scan", userHomeDir, extraLoadOpts)
			if err != nil {
				return err
			}
			evalCtx := evalContextForCommand(o, userHomeDir)
			scanRes, err := knownhosts.Scan(cmd.Context(), tree, evalCtx, alias, knownhosts.ScanOptions{
				Options: knownhosts.Options{
					LoadOptions: loadOpts,
					Getenv:      o.getenv,
					UserHomeDir: userHomeDir,
				},
				Timeout:    timeout,
				RunKeyscan: runKeyscan,
			})
			if err != nil {
				return err
			}
			plan, err := knownhosts.PlanScanWrite(scanRes, scanReplace)
			if err != nil {
				return err
			}
			plan.BackupKeep = o.settings.Backup

			_, added, skipped, replaced := plan.Totals()
			warnings := formatKnownWarnings(o, plan.Warnings)

			if scanDry {
				diff := plan.Diff()
				if o.jsonMode() {
					return writeEnvelopeOK(stdout, o, "known scan", schema.KnownScanData{
						Alias:    plan.Alias,
						Target:   plan.Target,
						File:     scanRes.TargetFile,
						Hashed:   plan.Hashed,
						Fetched:  schema.NonNilSlice(scanRes.Fetched),
						Added:    added,
						Skipped:  skipped,
						Replaced: replaced,
						Changed:  false,
						DryRun:   true,
						Backup:   nil,
						Diff:     diff,
					}, warnings)
				}
				emitTextWarnings(cmd.ErrOrStderr(), o, warnings)
				renderFetchedKeys(stdout, o, scanRes)
				if diff != "" {
					emitUnifiedDiff(stdout, o, diff)
				}
				_, err = fmt.Fprintln(stdout, o.local("Dry run, nothing written", "预览完成，未写入文件"))
				return err
			}

			if !plan.Changed() {
				if o.jsonMode() {
					return writeEnvelopeOK(stdout, o, "known scan", schema.KnownScanData{
						Alias:    plan.Alias,
						Target:   plan.Target,
						File:     scanRes.TargetFile,
						Hashed:   plan.Hashed,
						Fetched:  schema.NonNilSlice(scanRes.Fetched),
						Added:    0,
						Skipped:  skipped,
						Replaced: replaced,
						Changed:  false,
						DryRun:   false,
						Backup:   nil,
						Diff:     "",
					}, warnings)
				}
				emitTextWarnings(cmd.ErrOrStderr(), o, warnings)
				renderFetchedKeys(stdout, o, scanRes)
				_, err = fmt.Fprintln(stdout, o.local("All fetched host keys are already present", "所有扫描到的主机密钥均已存在"))
				return err
			}

			if !scanYes {
				stdin := cmd.InOrStdin()
				if o.jsonMode() || !(prober.IsTerminal(stdin) || prober.IsCygwinTerminal(stdin)) {
					return &cmdError{
						command:  "known scan",
						code:     "confirmation_required",
						message:  o.local("Confirmation required: pass --yes in non-interactive or JSON mode", "需要确认：非交互或 JSON 模式下请传入 --yes"),
						exitCode: exitError,
					}
				}
				emitTextWarnings(cmd.ErrOrStderr(), o, warnings)
				warnings = nil
				renderFetchedKeys(stdout, o, scanRes)
				fmt.Fprintf(cmd.ErrOrStderr(), o.local(
					"Add to %s? [y/N] ",
					"添加到 %s？[y/N] ",
				), prettyPath(scanRes.TargetFile))
				answer, readErr := bufio.NewReader(stdin).ReadString('\n')
				if readErr != nil || (!strings.EqualFold(strings.TrimSpace(answer), "y") && !strings.EqualFold(strings.TrimSpace(answer), "yes")) {
					_, err = fmt.Fprintln(stdout, o.local("Cancelled", "已取消"))
					return err
				}
			} else if !o.jsonMode() {
				renderFetchedKeys(stdout, o, scanRes)
			}

			commitRes, err := plan.Commit()
			if err != nil {
				return err
			}
			var backupPtr *string
			if commitRes.Backup != "" {
				b := commitRes.Backup
				backupPtr = &b
			}
			if o.jsonMode() {
				return writeEnvelopeOK(stdout, o, "known scan", schema.KnownScanData{
					Alias:    plan.Alias,
					Target:   plan.Target,
					File:     scanRes.TargetFile,
					Hashed:   plan.Hashed,
					Fetched:  schema.NonNilSlice(scanRes.Fetched),
					Added:    added,
					Skipped:  skipped,
					Replaced: replaced,
					Changed:  commitRes.Changed,
					DryRun:   false,
					Backup:   backupPtr,
					Diff:     "",
				}, warnings)
			}
			emitTextWarnings(cmd.ErrOrStderr(), o, warnings)
			msg := o.local(
				fmt.Sprintf("Added %d host key(s) for %s to %s", added, plan.Target, prettyPath(scanRes.TargetFile)),
				fmt.Sprintf("已将 %s 的 %d 条主机密钥写入 %s", plan.Target, added, prettyPath(scanRes.TargetFile)),
			)
			if replaced > 0 {
				msg += o.local(
					fmt.Sprintf(" (replaced %d old entries)", replaced),
					fmt.Sprintf("（替换 %d 条旧记录）", replaced),
				)
			}
			if o.outTheme != nil {
				msg = o.outTheme.SuccessText(msg)
			}
			_, err = fmt.Fprintln(stdout, msg)
			return err
		},
	}
	scanCmd.Flags().BoolVar(&scanYes, "yes", false, "Confirm adding host keys without prompting")
	scanCmd.Flags().BoolVar(&scanReplace, "replace", false, "Replace existing known_hosts entries for this host")
	scanCmd.Flags().BoolVar(&scanDry, "dry-run", false, "Preview without writing")
	scanCmd.Flags().StringVar(&scanTimeoutStr, "timeout", "5s", "Scan timeout (e.g. 5s)")

	root.AddCommand(lsCmd, rmCmd, scanCmd)
	return root
}

func renderFetchedKeys(w io.Writer, o *options, scanRes *knownhosts.ScanResult) {
	fmt.Fprintf(w, o.local("Fetched host keys for %s:\n", "已获取 %s 的主机密钥：\n"), scanRes.Target)
	for _, k := range scanRes.Fetched {
		fmt.Fprintf(w, "  %-10s %s\n", k.ShortKeyType, k.Fingerprint)
	}
}

func renderKnownListText(w io.Writer, o *options, res *knownhosts.ListResult) error {
	if len(res.Entries) == 0 {
		if res.Target != nil {
			_, err := fmt.Fprintln(w, o.local(
				fmt.Sprintf("No known_hosts entries found for %s", *res.Target),
				fmt.Sprintf("未找到 %s 的 known_hosts 记录", *res.Target),
			))
			return err
		}
		_, err := fmt.Fprintln(w, o.local("No known_hosts entries found", "未找到任何 known_hosts 记录"))
		return err
	}

	fileHead := o.local("FILE", "文件")
	lineHead := o.local("LINE", "行号")
	hostHead := o.local("HOST", "主机")
	typeHead := o.local("TYPE", "类型")
	fpHead := o.local("FINGERPRINT", "指纹")

	fileW := displayWidth(fileHead)
	lineW := displayWidth(lineHead)
	hostW := displayWidth(hostHead)
	typeW := displayWidth(typeHead)

	type rowText struct {
		file, line, host, keyType, fp string
	}
	rows := make([]rowText, len(res.Entries))
	for i, e := range res.Entries {
		f := prettyPath(e.File)
		l := strconv.Itoa(e.Line)
		h := e.Host
		if e.Marker != "" {
			h = e.Marker + " " + h
		}
		rows[i] = rowText{file: f, line: l, host: h, keyType: e.ShortKeyType, fp: e.Fingerprint}
		fileW = max(fileW, displayWidth(f))
		lineW = max(lineW, displayWidth(l))
		hostW = max(hostW, displayWidth(h))
		typeW = max(typeW, displayWidth(e.ShortKeyType))
	}

	pad := func(s string, width int) string {
		gap := max(width-displayWidth(s), 0)
		return s + strings.Repeat(" ", gap)
	}

	fmt.Fprintf(w, "%s  %s  %s  %s  %s\n",
		pad(fileHead, fileW), pad(lineHead, lineW), pad(hostHead, hostW), pad(typeHead, typeW), fpHead)
	for _, r := range rows {
		fileCell := pad(r.file, fileW)
		if o.outTheme != nil {
			fileCell = o.outTheme.SourceText(r.file) + strings.Repeat(" ", max(fileW-displayWidth(r.file), 0))
		}
		fmt.Fprintf(w, "%s  %s  %s  %s  %s\n",
			fileCell, pad(r.line, lineW), pad(r.host, hostW), pad(r.keyType, typeW), r.fp)
	}
	return nil
}

func formatKnownWarnings(o *options, warnings []knownhosts.Warning) []WarningItem {
	out := make([]WarningItem, 0, len(warnings))
	for _, w := range warnings {
		var msg string
		switch w.Code {
		case string(sc.ErrKnownHostsCommandSkipped):
			msg = o.local(
				fmt.Sprintf("Skipped KnownHostsCommand (%s:%d); results may be incomplete", prettyPath(w.File), w.Line),
				fmt.Sprintf("已跳过 KnownHostsCommand（%s:%d）；结果可能不完整", prettyPath(w.File), w.Line),
			)
		case "global_known_hosts_readonly":
			msg = o.local(
				fmt.Sprintf("Matching entry in global known_hosts %s was left unmodified", prettyPath(w.File)),
				fmt.Sprintf("全局 known_hosts %s 中存在匹配记录，未自动修改", prettyPath(w.File)),
			)
		case "wildcard_known_host_skipped":
			msg = o.local(
				fmt.Sprintf("Skipped wildcard entry %q at %s:%d; edit manually if needed", w.Detail, prettyPath(w.File), w.Line),
				fmt.Sprintf("已跳过通配条目 %q（%s:%d）；如需修改请手动编辑", w.Detail, prettyPath(w.File), w.Line),
			)
		case "existing_host_key_mismatch":
			msg = o.local(
				fmt.Sprintf("Different host key(s) already exist for %s in %s; run 'sshc known rm' or pass --replace to replace old entries", w.Detail, prettyPath(w.File)),
				fmt.Sprintf("%s 中已存在 %s 的不同旧指纹；请运行 'sshc known rm' 或使用 --replace 替换旧条目", prettyPath(w.File), w.Detail),
			)
		default:
			if w.File != "" && w.Line > 0 {
				msg = fmt.Sprintf("%s:%d: %s [%s]", prettyPath(w.File), w.Line, w.Detail, w.Code)
			} else if w.File != "" {
				msg = fmt.Sprintf("%s: %s [%s]", prettyPath(w.File), w.Detail, w.Code)
			} else {
				msg = fmt.Sprintf("%s [%s]", w.Detail, w.Code)
			}
		}
		code := w.Code
		if code == "" {
			code = "warning"
		}
		out = append(out, WarningItem{Code: code, Message: msg})
	}
	return out
}

func mapKnownError(o options, command string, err *knownhosts.Error) *cmdError {
	if command == "" {
		command = "known"
	}
	switch err.Code {
	case "invalid_usage":
		return &cmdError{command: command, code: "invalid_usage", message: strings.TrimSpace(o.local("Invalid arguments", "参数无效") + " " + err.Detail), exitCode: exitInvalidUsage}
	case "confirmation_required":
		return &cmdError{command: command, code: "confirmation_required", message: o.local("Confirmation required: pass --yes", "需要确认：请传入 --yes"), exitCode: exitError}
	case "host_not_found":
		return &cmdError{command: command, code: "host_not_found", message: strings.TrimSpace(o.local("Host not found", "找不到主机") + " " + err.Detail), exitCode: exitError}
	case "ambiguous_host":
		return &cmdError{command: command, code: "ambiguous_host", message: strings.TrimSpace(o.local("Multiple definitions for host", "主机存在多处定义") + " " + err.Detail), exitCode: exitError}
	case "invalid_value":
		return &cmdError{command: command, code: "invalid_value", message: strings.TrimSpace(o.local("Invalid value", "值无效") + " " + err.Detail), exitCode: exitInvalidUsage}
	case "concurrent_modification":
		return &cmdError{command: command, code: "concurrent_modification", message: strings.TrimSpace(o.local("File changed concurrently since inspection", "文件在读取后已被外部修改") + " " + prettyPath(err.Detail)), exitCode: exitError}
	case "read_failed":
		if isPermissionErr(err, err.Detail) {
			return &cmdError{command: command, code: "read_failed", message: strings.TrimSpace(o.local("Permission denied reading file", "读取文件权限不足") + " " + prettyPath(err.Detail)), exitCode: exitError}
		}
		return &cmdError{command: command, code: "read_failed", message: strings.TrimSpace(o.local("Cannot read file", "无法读取文件") + " " + err.Detail), exitCode: exitError}
	case "write_failed":
		if isPermissionErr(err, err.Detail) {
			return &cmdError{command: command, code: "write_failed", message: strings.TrimSpace(o.local("Permission denied writing file", "写入文件权限不足") + " " + prettyPath(err.Detail)), exitCode: exitError}
		}
		return &cmdError{command: command, code: "write_failed", message: strings.TrimSpace(o.local("Cannot write file", "无法写入文件") + " " + err.Detail), exitCode: exitError}
	case "ssh_keyscan_not_found":
		msg := o.local("System ssh-keyscan not found in PATH", "在 PATH 中找不到系统 ssh-keyscan")
		if runtime.GOOS == "windows" {
			msg += o.local(". Install OpenSSH Client in Optional features", "。请在可选功能中安装 OpenSSH 客户端")
		}
		return &cmdError{command: command, code: "ssh_keyscan_not_found", message: msg, exitCode: exitToolNotFound}
	case "scan_failed":
		return &cmdError{command: command, code: "scan_failed", message: strings.TrimSpace(o.local("Failed to scan host keys:", "扫描主机密钥失败：") + " " + err.Detail), exitCode: exitError}
	default:
		return &cmdError{command: command, code: "internal_error", message: err.Error(), exitCode: exitError}
	}
}

var _ = os.Stdin
