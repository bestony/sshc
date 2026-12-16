package cli

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/bestony/sshc/internal/hosts"
	"github.com/bestony/sshc/internal/safewrite"
	sc "github.com/bestony/sshc/internal/sshconfig"
	"github.com/charmbracelet/x/ansi"
	"github.com/spf13/cobra"
)

func isDoctorInvocation(args []string) bool {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			return false
		}
		switch arg {
		case "--config", "--color", "--output", "--lang", "--schema", "--tag", "--group":
			i++
			continue
		}
		if strings.HasPrefix(arg, "-") {
			continue
		}
		return arg == "doctor"
	}
	return false
}

func doctorCommand(o *options, w io.Writer, validate func(*cobra.Command) error, rc runConfig) *cobra.Command {
	var strict bool

	cmd := &cobra.Command{
		Use:   "doctor",
		Short: "Check SSH configuration for problems",
		Long: "Statically inspect ~/.ssh/config and included files for issues that cause ssh to fail or sshc results to be inaccurate.\n" +
			"Read-only: never modifies files, never invokes ssh -G, and never executes Match exec.\n" +
			"Exit code is 0 when no error-level findings exist (or no errors/warnings with --strict), and 1 when failing findings are reported (with ok: true in JSON).",
		Annotations: map[string]string{
			"zh": "静态检查 SSH 配置问题",
			"long_zh": "静态检查 ~/.ssh/config 与所有 Include 子文件中会让 ssh 出错或让 sshc 结果不准的问题。\n" +
				"严格只读：不修改任何文件，不调用 ssh -G，也不会执行 Match exec。\n" +
				"没有 error 级诊断时退出码为 0（--strict 下同时要求无 warn 级诊断）；存在失败级诊断时退出码为 1（JSON 中 ok 仍为 true）。",
		},
		Args: cobra.ArbitraryArgs,
	}
	cmd.Flags().BoolVar(&strict, "strict", false, "Treat warning-level findings as failures (exit 1)")

	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		if err := validate(cmd); err != nil {
			return err
		}
		if len(args) > 0 {
			return &cmdError{
				command:  "doctor",
				code:     "invalid_usage",
				message:  fmt.Sprintf("%s %q", o.local("Unknown argument", "未知参数"), args[0]),
				exitCode: exitInvalidUsage,
			}
		}

		home := ""
		var loadOpts []sc.LoadOption
		if rc.userHomeDir != nil {
			h, err := rc.userHomeDir()
			if err != nil {
				return &cmdError{
					command: "doctor",
					code:    "read_failed",
					message: o.local(
						fmt.Sprintf("Cannot determine user home directory: %v", err),
						fmt.Sprintf("无法确定用户主目录：%v", err),
					),
					exitCode: exitError,
				}
			}
			home = h
			loadOpts = append(loadOpts, sc.WithHomeDir(h))
		} else if h, err := os.UserHomeDir(); err == nil {
			home = h
		}
		loadOpts = append(loadOpts, rc.filesLoadOpts...)

		var (
			tree *sc.ConfigTree
			err  error
		)
		if cfg := o.effectiveConfig(); cfg != "" {
			tree, err = sc.LoadFile(cfg, loadOpts...)
		} else {
			tree, err = sc.LoadDefault(loadOpts...)
		}
		if err != nil {
			return &cmdError{
				command: "doctor",
				code:    "read_failed",
				message: o.local(
					fmt.Sprintf("Cannot read SSH configuration: %v", err),
					fmt.Sprintf("无法读取 SSH 配置：%v", err),
				),
				exitCode: exitError,
			}
		}

		sshDir := ""
		if home != "" {
			sshDir = filepath.Join(home, ".ssh")
		}
		report := hosts.Diagnose(tree, hosts.DoctorOptions{
			Context:          cmd.Context(),
			ConfigFile:       tree.RootPath,
			HomeDir:          home,
			SSHDir:           sshDir,
			Strict:           strict,
			TargetOS:         o.targetOS(),
			SSH:              o.settings.SSHSpec(),
			UserHomeDir:      o.userHomeDir,
			LookPath:         rc.lookPath,
			DetectSSHVersion: rc.detectSSHVersion,
			AuditPermissions: rc.auditPermissions,
		})
		for i := range report.Findings {
			localizeDoctorFinding(o, &report.Findings[i], home)
		}

		missingDefault := isDefaultConfigMissing(o, tree)
		if o.jsonMode() {
			var extraWarnings []WarningItem
			if missingDefault {
				extraWarnings = append(extraWarnings, configMissingWarning(*o))
			}
			if err := writeEnvelopeOK(w, o, "doctor", *report, extraWarnings); err != nil {
				return err
			}
			if report.HasFailure() {
				return &silentExitError{code: exitError}
			}
			return nil
		}

		if err := renderDoctorText(w, o, report, home, missingDefault); err != nil {
			return err
		}
		if report.HasFailure() {
			return &silentExitError{code: exitError}
		}
		return nil
	}

	return cmd
}

func localizeDoctorFinding(o *options, f *hosts.DoctorFinding, home string) {
	d := f.Detail
	prefix := ""
	if len(f.Aliases) > 0 {
		prefix = strings.Join(f.Aliases, ", ") + ": "
	}

	switch f.Code {
	case "missing_identity_file":
		prettyExp := prettyPathWithHome(d.ExpandedPath, home)
		if prettyExp == "" {
			prettyExp = d.Value
		}
		f.Message = o.local(
			fmt.Sprintf("%sIdentityFile %s does not exist", prefix, d.Value),
			fmt.Sprintf("%sIdentityFile %s 不存在", prefix, d.Value),
		)
		f.Hint = o.local(
			fmt.Sprintf("Create %s, update IdentityFile to an existing key, or remove the directive", prettyExp),
			fmt.Sprintf("请创建 %s、将 IdentityFile 更新为已有密钥路径，或删除该指令", prettyExp),
		)

	case "insecure_permissions":
		target := ""
		if f.File != nil {
			target = prettyPathWithHome(*f.File, home)
		}
		wantMode := "0600"
		if d.PermKind == safewrite.PermKindDir {
			wantMode = "0700"
		}
		switch {
		case d.BadOwner:
			f.Message = o.local(
				fmt.Sprintf("owner of %s is neither current user nor root, ssh may reject it", target),
				fmt.Sprintf("%s 的所有者既不是当前用户也不是 root，ssh 可能会拒绝读取", target),
			)
		case d.PermMode != 0:
			f.Message = o.local(
				fmt.Sprintf("permissions %04o on %s are too open, ssh wants %s or stricter", d.PermMode, target, wantMode),
				fmt.Sprintf("%s 权限过宽（%04o），ssh 要求 %s 或更严格", target, d.PermMode, wantMode),
			)
		default:
			f.Message = o.local(
				fmt.Sprintf("Windows ACL on %s grants write access to other users or groups", target),
				fmt.Sprintf("%s 的 Windows ACL 允许其他用户或组写入", target),
			)
		}
		f.Hint = o.local(
			fmt.Sprintf("Run: %s", d.FixCmd),
			fmt.Sprintf("请运行：%s", d.FixCmd),
		)

	case "sshc_not_in_path":
		binName := "sshc"
		if d.TargetOS == "windows" {
			binName = "sshc.exe"
		}
		f.Message = o.local(
			fmt.Sprintf("%s%s not found in PATH (required for port knocking ProxyCommand)", prefix, binName),
			fmt.Sprintf("%s在 PATH 中找不到 %s（端口敲门的 ProxyCommand 需要它）", prefix, binName),
		)
		f.Hint = o.local(
			fmt.Sprintf("Install %s in a directory listed in PATH so ssh can run ProxyCommand", binName),
			fmt.Sprintf("请将 %s 放入 PATH 目录中，以便 ssh 执行 ProxyCommand", binName),
		)

	case "shadowed_option":
		winLoc := formatDoctorLocation(d.WinnerFile, d.WinnerLine, home)
		winSec := d.WinnerSection
		if winSec == "global" {
			winSec = o.local("global preamble", "全局前置区")
		}
		if d.PossibleMatch {
			f.Message = o.local(
				fmt.Sprintf("%s%s (%s) may override %s %s", prefix, winSec, winLoc, d.Option, d.Value),
				fmt.Sprintf("%s%s（%s）可能覆盖 %s %s", prefix, winSec, winLoc, d.Option, d.Value),
			)
			f.Hint = o.local(
				fmt.Sprintf("Review %s order relative to this Host block, or verify effective options with ssh -G when safe", winSec),
				fmt.Sprintf("请检查 %s 与当前 Host 块的先后顺序，或在确认安全时用 ssh -G 核对生效值", winSec),
			)
		} else if d.WinnerOption != "" && d.WinnerOption != d.Option {
			f.Message = o.local(
				fmt.Sprintf("%s%s (%s) sets %s before this block, so %s never applies", prefix, winSec, winLoc, d.WinnerOption, d.Option),
				fmt.Sprintf("%s%s（%s）已先设置 %s，此处的 %s 不会生效", prefix, winSec, winLoc, d.WinnerOption, d.Option),
			)
			f.Hint = o.local(
				fmt.Sprintf("Move this Host block above %s or remove the overridden %s", winSec, d.Option),
				fmt.Sprintf("请将该 Host 块移到 %s 之前，或删除不会生效的 %s", winSec, d.Option),
			)
		} else {
			f.Message = o.local(
				fmt.Sprintf("%s%s (%s) sets %s %s before this block, so %s %s never applies", prefix, winSec, winLoc, d.Option, d.WinnerValue, d.Option, d.Value),
				fmt.Sprintf("%s%s（%s）已先设置 %s %s，此处的 %s %s 不会生效", prefix, winSec, winLoc, d.Option, d.WinnerValue, d.Option, d.Value),
			)
			f.Hint = o.local(
				fmt.Sprintf("Move this Host block above %s or remove the overridden %s", winSec, d.Option),
				fmt.Sprintf("请将该 Host 块移到 %s 之前，或删除不会生效的 %s", winSec, d.Option),
			)
		}

	case "duplicate_option":
		line := 0
		if f.Line != nil {
			line = *f.Line
		}
		if d.WinnerOption != "" && d.WinnerOption != d.Option {
			f.Message = o.local(
				fmt.Sprintf("%s%s at line %d takes precedence in this block, so %s at line %d never applies", prefix, d.WinnerOption, d.WinnerLine, d.Option, line),
				fmt.Sprintf("%s当前块第 %d 行的 %s 先生效，第 %d 行的 %s 不会生效", prefix, d.WinnerLine, d.WinnerOption, line, d.Option),
			)
		} else {
			f.Message = o.local(
				fmt.Sprintf("%s%s is set more than once in this block (line %d wins, line %d never applies)", prefix, d.Option, d.WinnerLine, line),
				fmt.Sprintf("%s当前块重复设置了 %s（第 %d 行生效，第 %d 行不会生效）", prefix, d.Option, d.WinnerLine, line),
			)
		}
		f.Hint = o.local(
			fmt.Sprintf("Remove the redundant %s line or keep only the intended setting", d.Option),
			fmt.Sprintf("请删除冗余的 %s 行，仅保留希望生效的设置", d.Option),
		)

	case "proxy_conflict":
		line := 0
		if f.Line != nil {
			line = *f.Line
		}
		winLoc := formatDoctorLocation(d.WinnerFile, d.WinnerLine, home)
		winSec := d.WinnerSection
		if winSec == "global" {
			winSec = o.local("global preamble", "全局前置区")
		}
		if d.SameBlock {
			f.Message = o.local(
				fmt.Sprintf("%sboth %s (line %d) and %s (line %d) are set in this block; OpenSSH ignores %s", prefix, d.WinnerOption, d.WinnerLine, d.Option, line, d.Option),
				fmt.Sprintf("%s当前块同时设置了 %s（第 %d 行）和 %s（第 %d 行），OpenSSH 会忽略 %s", prefix, d.WinnerOption, d.WinnerLine, d.Option, line, d.Option),
			)
		} else {
			f.Message = o.local(
				fmt.Sprintf("%s%s (%s) sets %s while this block sets %s; OpenSSH only uses the first one", prefix, winSec, winLoc, d.WinnerOption, d.Option),
				fmt.Sprintf("%s%s（%s）已设置 %s，当前块又设置了 %s；OpenSSH 仅生效先出现的一项", prefix, winSec, winLoc, d.WinnerOption, d.Option),
			)
		}
		f.Hint = o.local(
			"Keep either ProxyJump or ProxyCommand, or explicitly disable one with \"none\"",
			"请仅保留 ProxyJump 或 ProxyCommand 其一，或显式用 \"none\" 关闭另一项",
		)

	case "jump_host_missing":
		target := d.JumpTarget
		if target == "" {
			target = d.Value
		}
		f.Message = o.local(
			fmt.Sprintf("%sProxyJump target %q is not defined in SSH config", prefix, target),
			fmt.Sprintf("%sProxyJump 目标 %q 未在 SSH 配置中定义", prefix, target),
		)
		f.Hint = o.local(
			fmt.Sprintf("Define \"Host %s\", fix the ProxyJump alias spelling, or specify a direct address (e.g. user@host:port)", target),
			fmt.Sprintf("请新增 \"Host %s\"、修正 ProxyJump 别名拼写，或改用直接地址（如 user@host:port）", target),
		)

	case "jump_cycle":
		path := strings.Join(d.JumpChain, " → ")
		f.Message = o.local(
			fmt.Sprintf("%sProxyJump cycle detected: %s", prefix, path),
			fmt.Sprintf("%s检测到 ProxyJump 循环跳板：%s", prefix, path),
		)
		if d.InheritedLoop && len(f.Aliases) > 0 {
			f.Hint = o.local(
				fmt.Sprintf("Add \"ProxyJump none\" inside Host %s so it does not inherit this ProxyJump and loop back to itself", f.Aliases[0]),
				fmt.Sprintf("请在 Host %s 中添加 \"ProxyJump none\"，避免继承该 ProxyJump 导致自环", f.Aliases[0]),
			)
		} else {
			f.Hint = o.local(
				fmt.Sprintf("Break the ProxyJump loop by removing or redirecting one of the jumps in %s", path),
				fmt.Sprintf("请移除或修改 %s 中的某一跳 ProxyJump 以解除循环", path),
			)
		}

	case "jump_depth_exceeded":
		path := strings.Join(d.JumpChain, " → ")
		f.Message = o.local(
			fmt.Sprintf("%sProxyJump chain has %d hops (exceeds recommended limit of %d): %s", prefix, d.JumpDepth, hosts.MaxRecommendedJumpHops, path),
			fmt.Sprintf("%sProxyJump 跳板链共 %d 级（超过建议上限 %d 级）：%s", prefix, d.JumpDepth, hosts.MaxRecommendedJumpHops, path),
		)
		f.Hint = o.local(
			fmt.Sprintf("Simplify the ProxyJump chain to %d hops or fewer to reduce latency and failure points", hosts.MaxRecommendedJumpHops),
			fmt.Sprintf("请精简 ProxyJump 跳板链至 %d 级以内，以降低延迟和排查复杂度", hosts.MaxRecommendedJumpHops),
		)

	case string(sc.ErrUnknownKeyword):
		if d.Suggestion != "" {
			f.Message = o.local(
				fmt.Sprintf("%sunknown option %q (did you mean %s?)", prefix, d.Option, d.Suggestion),
				fmt.Sprintf("%s未知选项 %q（是不是想写 %s？）", prefix, d.Option, d.Suggestion),
			)
			f.Hint = o.local(
				fmt.Sprintf("Replace %q with %q, or add \"IgnoreUnknown %s\" if intentional", d.Option, d.Suggestion, d.Option),
				fmt.Sprintf("请将 %q 改为 %q；若为刻意扩展请添加 \"IgnoreUnknown %s\"", d.Option, d.Suggestion, d.Option),
			)
		} else {
			f.Message = o.local(
				fmt.Sprintf("%sunknown option %q", prefix, d.Option),
				fmt.Sprintf("%s未知选项 %q", prefix, d.Option),
			)
			f.Hint = o.local(
				fmt.Sprintf("Check option spelling, or add \"IgnoreUnknown %s\" if this is a custom extension", d.Option),
				fmt.Sprintf("请检查选项拼写；若为自定义扩展请添加 \"IgnoreUnknown %s\"", d.Option),
			)
		}

	case "duplicate_alias":
		alias := ""
		if len(f.Aliases) > 0 {
			alias = f.Aliases[0]
		}
		firstLoc := formatDoctorLocation(d.FirstFile, d.FirstLine, home)
		f.Message = o.local(
			fmt.Sprintf("Host %s is defined %d times (first at %s)", alias, d.OccurrenceCount, firstLoc),
			fmt.Sprintf("主机 %s 被重复定义了 %d 次（首次定义在 %s）", alias, d.OccurrenceCount, firstLoc),
		)
		f.Hint = o.local(
			fmt.Sprintf("Merge duplicate Host %s blocks or rename one of the aliases", alias),
			fmt.Sprintf("请合并重复的 Host %s 块，或重命名其中一个别名", alias),
		)

	case "include_no_match":
		f.Message = o.local(
			fmt.Sprintf("Include %s matches no files", d.IncludePattern),
			fmt.Sprintf("Include %s 未匹配到任何文件", d.IncludePattern),
		)
		f.Hint = o.local(
			"Create the included file, verify the Include path/glob, or remove the unused Include line",
			"请创建对应文件、核对 Include 路径/通配符，或删除不再使用的 Include 行",
		)

	case "include_backup_file":
		matched := prettyPathWithHome(d.MatchedFile, home)
		f.Message = o.local(
			fmt.Sprintf("Include %s loads backup file %s", d.IncludePattern, matched),
			fmt.Sprintf("Include %s 会读入备份文件 %s", d.IncludePattern, matched),
		)
		f.Hint = o.local(
			fmt.Sprintf("Move backups out of the Include directory (e.g. ~/.local/state/sshc/backups), remove %s, or narrow the glob pattern", matched),
			fmt.Sprintf("请将备份移出 Include 目录（如 ~/.local/state/sshc/backups）、删除 %s，或收窄 Include 通配符", matched),
		)

	case "duplicate_meta":
		f.Message = o.local(
			fmt.Sprintf("%sduplicate # sshc: metadata line (only the line closest to Host applies)", prefix),
			fmt.Sprintf("%s存在重复的 # sshc: 元数据行（仅最靠近 Host 的一行生效）", prefix),
		)
		f.Hint = o.local(
			"Merge metadata fields into a single # sshc: line and delete earlier duplicates",
			"请将元数据合并到同一行 # sshc: 并删除较早的重复行",
		)

	case "invalid_meta":
		f.Message = o.local(
			fmt.Sprintf("%sinvalid # sshc: metadata line (ignored by sshc)", prefix),
			fmt.Sprintf("%s无效的 # sshc: 元数据行（将被 sshc 忽略）", prefix),
		)
		f.Hint = o.local(
			"Fix the # sshc: key=value syntax (run \"sshc help meta\" for rules)",
			"请修正 # sshc: 的 key=value 语法（可运行 \"sshc help meta\" 查看规范）",
		)

	case string(sc.ErrCompatOpenSSHVersion):
		f.Message = o.local(
			fmt.Sprintf("%s%s requires OpenSSH %s+ (local ssh is %s)", prefix, d.Option, d.MinVersion, d.LocalVersion),
			fmt.Sprintf("%s%s 需要 OpenSSH %s+（本机 ssh 版本为 %s）", prefix, d.Option, d.MinVersion, d.LocalVersion),
		)
		if d.IsMatchHeader {
			f.Hint = o.local(
				fmt.Sprintf("Upgrade OpenSSH to %s+ or rewrite/remove %s", d.MinVersion, d.Option),
				fmt.Sprintf("请将 OpenSSH 升级至 %s+，或调整/移除 %s", d.MinVersion, d.Option),
			)
		} else {
			f.Hint = o.local(
				fmt.Sprintf("Upgrade OpenSSH to %s+, remove %s, or add \"IgnoreUnknown %s\"", d.MinVersion, d.Option, d.Option),
				fmt.Sprintf("请将 OpenSSH 升级至 %s+、移除 %s，或添加 \"IgnoreUnknown %s\"", d.MinVersion, d.Option, d.Option),
			)
		}

	case string(sc.ErrCompatOpenSSH81InlineComment):
		f.Message = o.local(
			fmt.Sprintf("%sinline '#' comment on %s requires OpenSSH %s+ (local ssh is %s)", prefix, d.Option, d.MinVersion, d.LocalVersion),
			fmt.Sprintf("%s%s 上的行尾 '#' 注释需要 OpenSSH %s+（本机 ssh 版本为 %s）", prefix, d.Option, d.MinVersion, d.LocalVersion),
		)
		f.Hint = o.local(
			fmt.Sprintf("Move the '#' comment to its own line or upgrade OpenSSH to %s+", d.MinVersion),
			fmt.Sprintf("请将 '#' 注释移到独立注释行，或将 OpenSSH 升级至 %s+", d.MinVersion),
		)

	case string(sc.ErrCompatUTF8BOM):
		f.Message = o.local(
			"file starts with a UTF-8 BOM (OpenSSH rejects files with a leading BOM)",
			"文件包含 UTF-8 BOM 头（OpenSSH 会拒绝读取带 BOM 的配置文件）",
		)
		f.Hint = o.local(
			"Re-save the file as UTF-8 without BOM",
			"请将文件另存为无 BOM 的 UTF-8 编码",
		)

	case string(sc.ErrIncludeCycle):
		f.Message = o.local(
			fmt.Sprintf("cyclic Include detected: %s", d.RawMessage),
			fmt.Sprintf("检测到循环 Include：%s", d.RawMessage),
		)
		f.Hint = o.local(
			"Remove the cyclic Include directive or symlink loop",
			"请移除构成循环的 Include 指令或符号链接循环",
		)

	case string(sc.ErrIncludeDepthExceeded):
		f.Message = o.local(
			fmt.Sprintf("Include nesting exceeds OpenSSH limit of %d levels", sc.DefaultMaxIncludeDepth),
			fmt.Sprintf("Include 嵌套超过 OpenSSH 最大 %d 层限制", sc.DefaultMaxIncludeDepth),
		)
		f.Hint = o.local(
			fmt.Sprintf("Flatten nested Include chains to at most %d levels", sc.DefaultMaxIncludeDepth),
			fmt.Sprintf("请压平嵌套 Include 链，使其不超过 %d 层", sc.DefaultMaxIncludeDepth),
		)

	case string(sc.ErrFilePermissionDenied):
		f.Message = o.local(
			fmt.Sprintf("permission denied reading included file: %s", d.RawMessage),
			fmt.Sprintf("读取 Include 子文件权限不足：%s", d.RawMessage),
		)
		f.Hint = o.local(
			"Adjust file permissions/ACL so the current user can read the included file",
			"请调整文件权限或 ACL，确保当前用户可读该 Include 子文件",
		)

	case string(sc.ErrFileReadError):
		f.Message = o.local(
			fmt.Sprintf("cannot read included file or glob: %s", d.RawMessage),
			fmt.Sprintf("无法读取 Include 子文件或通配模式：%s", d.RawMessage),
		)
		f.Hint = o.local(
			"Fix the Include glob syntax or verify the target file is readable",
			"请修正 Include 通配语法或确认目标文件可读",
		)

	default:
		// Syntax errors: unterminated_quote, invalid_equals_separator, missing_argument, extra_arguments, invalid_match_syntax
		f.Message = o.local(
			fmt.Sprintf("%ssyntax error: %s", prefix, d.RawMessage),
			fmt.Sprintf("%s语法错误：%s", prefix, d.RawMessage),
		)
		f.Hint = o.local(
			"Fix the ssh_config syntax on this line",
			"请修正该行的 ssh_config 语法",
		)
	}
}

func formatDoctorLocation(file string, line int, home string) string {
	loc := prettyPathWithHome(file, home)
	if line > 0 {
		if loc != "" {
			return fmt.Sprintf("%s:%d", loc, line)
		}
		return fmt.Sprintf(":%d", line)
	}
	return loc
}

func renderDoctorText(w io.Writer, o *options, report *hosts.DoctorReport, home string, missingDefault bool) error {
	if len(report.Findings) == 0 {
		msg := o.local("No problems found", "未发现问题")
		if o.outTheme != nil && o.outTheme.Enabled() {
			msg = o.outTheme.Render(o.outTheme.Success, msg)
		}
		if _, err := fmt.Fprintln(w, msg); err != nil {
			return err
		}
		if missingDefault {
			_, err := fmt.Fprintln(w, configMissingMessage(*o))
			return err
		}
		return nil
	}

	locs := make([]string, len(report.Findings))
	maxLocW := 0
	for i, f := range report.Findings {
		file := ""
		if f.File != nil {
			file = *f.File
		}
		line := 0
		if f.Line != nil {
			line = *f.Line
		}
		locs[i] = formatDoctorLocation(file, line, home)
		if lw := ansi.StringWidth(locs[i]); lw > maxLocW {
			maxLocW = lw
		}
	}

	var b strings.Builder
	for i, f := range report.Findings {
		sevRaw := fmt.Sprintf("%-5s", string(f.Severity))
		sevText := sevRaw
		if o.outTheme != nil && o.outTheme.Enabled() {
			switch f.Severity {
			case hosts.SeverityError:
				sevText = o.outTheme.Render(o.outTheme.Error, sevRaw)
			case hosts.SeverityWarn:
				sevText = o.outTheme.Render(o.outTheme.Warning, sevRaw)
			default:
				sevText = o.outTheme.Render(o.outTheme.Tag, sevRaw)
			}
		}

		loc := locs[i]
		locPad := strings.Repeat(" ", max(maxLocW-ansi.StringWidth(loc), 0))
		locText := loc
		if o.outTheme != nil && o.outTheme.Enabled() {
			locText = o.outTheme.SourceText(loc)
		}
		codeTag := "[" + f.Code + "]"
		if o.outTheme != nil && o.outTheme.Enabled() {
			codeTag = o.outTheme.SourceText(codeTag)
		}

		fmt.Fprintf(&b, "%s  %s%s  %s %s\n", sevText, locText, locPad, f.Message, codeTag)
		if f.Hint != "" {
			hintLine := o.local("hint: "+f.Hint, "修复建议："+f.Hint)
			if o.outTheme != nil && o.outTheme.Enabled() {
				hintLine = o.outTheme.SourceText(hintLine)
			}
			fmt.Fprintf(&b, "       %s\n", hintLine)
		}
	}

	fmt.Fprintln(&b, formatDoctorSummary(o, report.Summary))
	if missingDefault {
		fmt.Fprintln(&b, configMissingMessage(*o))
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func formatDoctorSummary(o *options, sum hosts.DoctorSummary) string {
	var parts []string
	if o.chinese() {
		if sum.Error > 0 {
			parts = append(parts, fmt.Sprintf("%d 个错误", sum.Error))
		}
		if sum.Warn > 0 {
			parts = append(parts, fmt.Sprintf("%d 个警告", sum.Warn))
		}
		if sum.Info > 0 {
			parts = append(parts, fmt.Sprintf("%d 条提示", sum.Info))
		}
		return strings.Join(parts, "，")
	}
	if sum.Error > 0 {
		word := "errors"
		if sum.Error == 1 {
			word = "error"
		}
		parts = append(parts, fmt.Sprintf("%d %s", sum.Error, word))
	}
	if sum.Warn > 0 {
		word := "warnings"
		if sum.Warn == 1 {
			word = "warning"
		}
		parts = append(parts, fmt.Sprintf("%d %s", sum.Warn, word))
	}
	if sum.Info > 0 {
		parts = append(parts, fmt.Sprintf("%d info", sum.Info))
	}
	return strings.Join(parts, ", ")
}
