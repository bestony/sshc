package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/bestony/sshc/internal/deprecation"
	"github.com/bestony/sshc/internal/hosts"
	sc "github.com/bestony/sshc/internal/sshconfig"
	"github.com/bestony/sshc/internal/ui"
	"github.com/bestony/sshc/internal/version"
	"github.com/charmbracelet/x/ansi"
	"github.com/spf13/cobra"
)

func filesCommand(
	o *options,
	w io.Writer,
	validate func(*cobra.Command) error,
	userHomeDir func() (string, error),
	extraLoadOpts []sc.LoadOption,
) *cobra.Command {
	cmd := &cobra.Command{
		Use:         "files",
		Short:       "Show Include file tree",
		Annotations: map[string]string{"zh": "显示 Include 文件结构"},
		Args:        cobra.ArbitraryArgs,
	}

	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		if err := validate(cmd); err != nil {
			var depErr *deprecation.DeprecatedOptionError
			if errors.As(err, &depErr) {
				return err
			}
			return &cmdError{
				command:  "files",
				code:     "invalid_usage",
				message:  err.Error(),
				exitCode: exitInvalidUsage,
			}
		}
		if len(args) > 0 {
			return &cmdError{
				command:  "files",
				code:     "invalid_usage",
				message:  fmt.Sprintf("%s %q", o.local("Unknown argument", "未知参数"), args[0]),
				exitCode: exitInvalidUsage,
			}
		}

		home := ""
		var loadOpts []sc.LoadOption
		if userHomeDir != nil {
			h, err := userHomeDir()
			if err != nil {
				return &cmdError{
					command: "files",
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
		} else {
			if h, err := os.UserHomeDir(); err == nil {
				home = h
			}
		}
		loadOpts = append(loadOpts, extraLoadOpts...)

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
			return &cmdError{
				command: "files",
				code:    "read_failed",
				message: o.local(
					fmt.Sprintf("Cannot read SSH configuration: %v", err),
					fmt.Sprintf("无法读取 SSH 配置：%v", err),
				),
				exitCode: exitError,
			}
		}

		ft := hosts.BuildFileTree(tree)
		missingDefault := isDefaultConfigMissing(o, tree)
		if o.jsonMode() {
			warnings := o.structuredConfigWarnings()
			if missingDefault {
				warnings = append(warnings, configMissingWarning(*o))
			}
			return json.NewEncoder(w).Encode(structuredEnvelope{
				Schema:   version.SchemaVersion,
				Command:  "files",
				OK:       true,
				Data:     ft,
				Warnings: warnings,
			})
		}

		if err := renderFilesText(w, o, ft, home); err != nil {
			return err
		}
		if missingDefault {
			_, err = fmt.Fprintln(w, configMissingMessage(*o))
			return err
		}
		return nil
	}

	return cmd
}

type fileTreeRow struct {
	plainLeft  string
	styledLeft string
	right      string
}

func renderFilesText(w io.Writer, o *options, ft *hosts.FileTree, home string) error {
	if ft == nil || ft.Root == nil {
		return nil
	}

	var rows []fileTreeRow
	var appendFile func(node hosts.FileNode, prefix string, childPrefix string)
	var appendInclude func(inc hosts.IncludeNode, prefix string, childPrefix string)

	appendFile = func(node hosts.FileNode, prefix string, childPrefix string) {
		displayPath := prettyPathWithHome(node.Path, home)
		left := prefix + displayPath
		rows = append(rows, fileTreeRow{
			plainLeft:  left,
			styledLeft: left,
			right:      formatFileNodeRight(o, node),
		})
		for i, inc := range node.Includes {
			last := i == len(node.Includes)-1
			conn := "├─ "
			nextChildPrefix := childPrefix + "│  "
			if last {
				conn = "└─ "
				nextChildPrefix = childPrefix + "   "
			}
			appendInclude(inc, childPrefix+conn, nextChildPrefix)
		}
	}

	appendInclude = func(inc hosts.IncludeNode, prefix string, childPrefix string) {
		base := prefix + "Include " + inc.Pattern
		plainLeft := base
		styledLeft := base
		if inc.Conditional {
			if o.chinese() {
				cond := "（条件生效）"
				plainLeft += cond
				styledLeft += styleSource(o, cond)
			} else {
				cond := "(conditional)"
				plainLeft += " " + cond
				styledLeft += " " + styleSource(o, cond)
			}
		}

		right := ""
		if len(inc.Files) == 0 {
			right = formatIncludeNodeRight(o, inc)
		}
		rows = append(rows, fileTreeRow{
			plainLeft:  plainLeft,
			styledLeft: styledLeft,
			right:      right,
		})

		for i, child := range inc.Files {
			last := i == len(inc.Files)-1
			conn := "├─ "
			nextChildPrefix := childPrefix + "│  "
			if last {
				conn = "└─ "
				nextChildPrefix = childPrefix + "   "
			}
			appendFile(child, childPrefix+conn, nextChildPrefix)
		}
	}

	appendFile(*ft.Root, "", "")

	maxLeftWidth := 0
	for _, r := range rows {
		if r.right == "" {
			continue
		}
		if w := ansi.StringWidth(r.plainLeft); w > maxLeftWidth {
			maxLeftWidth = w
		}
	}

	var b strings.Builder
	for _, r := range rows {
		if r.right == "" {
			b.WriteString(r.styledLeft)
			b.WriteByte('\n')
			continue
		}
		gap := max(maxLeftWidth-ansi.StringWidth(r.plainLeft), 0) + 2
		b.WriteString(r.styledLeft)
		b.WriteString(strings.Repeat(" ", gap))
		b.WriteString(r.right)
		b.WriteByte('\n')
	}

	_, err := io.WriteString(w, b.String())
	return err
}

func formatFileNodeRight(o *options, node hosts.FileNode) string {
	switch node.Status {
	case string(sc.IncludeLoaded):
		countText := formatHostCount(o, node.Hosts)
		if !node.Empty {
			return countText
		}
		if o.chinese() {
			return countText + styleSource(o, "（空文件）")
		}
		return countText + " " + styleSource(o, "(file empty)")
	case string(sc.IncludeNotFound):
		return formatWarnBadge(o, "(not found)", "（未找到）")
	case string(sc.IncludeCycle):
		return formatErrorBadge(o, "(include cycle)", "（循环 Include）")
	default:
		if node.ErrorCode != nil && *node.ErrorCode == string(sc.ErrFilePermissionDenied) {
			return formatErrorBadge(o, "(permission denied)", "（权限不足）")
		}
		return formatErrorBadge(o, "(read error)", "（读取失败）")
	}
}

func formatIncludeNodeRight(o *options, inc hosts.IncludeNode) string {
	switch inc.Status {
	case string(sc.IncludeNotFound):
		return formatWarnBadge(o, "(not found)", "（未找到）")
	case string(sc.IncludeNoMatch):
		return formatWarnBadge(o, "(no matching files)", "（未匹配到任何文件）")
	case string(sc.IncludeDepthExceeded):
		return formatErrorBadge(
			o,
			fmt.Sprintf("(max include depth %d exceeded)", sc.DefaultMaxIncludeDepth),
			fmt.Sprintf("（超过最大 %d 层 Include 限制）", sc.DefaultMaxIncludeDepth),
		)
	case string(sc.IncludeCycle):
		return formatErrorBadge(o, "(include cycle)", "（循环 Include）")
	default:
		if inc.ErrorCode != nil && *inc.ErrorCode == string(sc.ErrFilePermissionDenied) {
			return formatErrorBadge(o, "(permission denied)", "（权限不足）")
		}
		return formatErrorBadge(o, "(read error)", "（读取失败）")
	}
}

func formatHostCount(o *options, n int) string {
	if o.chinese() {
		return fmt.Sprintf("%d 台主机", n)
	}
	if n == 1 {
		return "1 host"
	}
	return fmt.Sprintf("%d hosts", n)
}

func styleSource(o *options, text string) string {
	if o.outTheme == nil {
		return text
	}
	return o.outTheme.SourceText(text)
}

func formatWarnBadge(o *options, en, zh string) string {
	text := ui.SymbolWarning + " " + en
	if o.chinese() {
		text = ui.SymbolWarning + zh
	}
	if o.outTheme == nil {
		return text
	}
	return o.outTheme.Render(o.outTheme.Warning, text)
}

func formatErrorBadge(o *options, en, zh string) string {
	text := ui.SymbolError + " " + en
	if o.chinese() {
		text = ui.SymbolError + zh
	}
	if o.outTheme == nil {
		return text
	}
	return o.outTheme.Render(o.outTheme.Error, text)
}

func prettyPathWithHome(p, home string) string {
	if p == "" || home == "" {
		return p
	}
	if shortened, ok := shortenWithHome(p, home); ok {
		return shortened
	}
	if resolvedHome, err := filepath.EvalSymlinks(home); err == nil && resolvedHome != "" {
		if resolvedHome != home {
			if shortened, ok := shortenWithHome(p, resolvedHome); ok {
				return shortened
			}
		}
		if resolvedDir, err := filepath.EvalSymlinks(filepath.Dir(p)); err == nil && resolvedDir != "" {
			if shortened, ok := shortenWithHome(filepath.Join(resolvedDir, filepath.Base(p)), resolvedHome); ok {
				return shortened
			}
		}
	}
	return p
}

func shortenWithHome(p, home string) (string, bool) {
	if isWindowsStylePath(home) || isWindowsStylePath(p) {
		normHome := strings.TrimRight(strings.ReplaceAll(home, `\`, `/`), "/")
		normP := strings.ReplaceAll(p, `\`, `/`)
		if strings.EqualFold(normP, normHome) {
			return "~", true
		}
		if len(normP) > len(normHome) && normP[len(normHome)] == '/' && strings.EqualFold(normP[:len(normHome)], normHome) {
			return "~/" + normP[len(normHome)+1:], true
		}
		return "", false
	}
	if strings.HasPrefix(home, "/") && strings.HasPrefix(p, "/") {
		cleanHome := strings.TrimRight(path.Clean(home), "/")
		cleanP := path.Clean(p)
		if cleanP == cleanHome {
			return "~", true
		}
		if cleanHome != "" && strings.HasPrefix(cleanP, cleanHome+"/") {
			return "~/" + strings.TrimPrefix(cleanP, cleanHome+"/"), true
		}
		return "", false
	}
	rel, err := filepath.Rel(home, p)
	if err == nil {
		if rel == "." {
			return "~", true
		}
		if rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return "~/" + filepath.ToSlash(rel), true
		}
	}
	return "", false
}

func isWindowsStylePath(p string) bool {
	if strings.HasPrefix(p, `\\`) {
		return true
	}
	if len(p) >= 3 && ((p[0] >= 'a' && p[0] <= 'z') || (p[0] >= 'A' && p[0] <= 'Z')) && p[1] == ':' && (p[2] == '\\' || p[2] == '/') {
		return true
	}
	return false
}
