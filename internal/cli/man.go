package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/bestony/sshc/internal/manpages"
	"github.com/bestony/sshc/internal/version"
	"github.com/spf13/cobra"
)

type manEnvelope struct {
	Schema   string   `json:"schema"`
	Command  string   `json:"command"`
	OK       bool     `json:"ok"`
	Data     manData  `json:"data"`
	Warnings []string `json:"warnings"`
}

type manData struct {
	Dir      string   `json:"dir"`
	DryRun   bool     `json:"dry_run"`
	Count    int      `json:"count"`
	Sections []string `json:"sections"`
	Files    []string `json:"files"`
}

func manCommand(root *cobra.Command, o *options, w io.Writer, currentVer version.SemVer, validate func(*cobra.Command) error) *cobra.Command {
	var dir string
	var dryRun bool

	cmd := &cobra.Command{
		Use:     "man --dir DIR",
		Short:   "Generate man pages",
		Long:    "Generate English man pages (sshc(1), sshc-<command>(1), and sshc-meta(5)) into DIR/man1 and DIR/man5 from the command definitions.",
		Example: "sshc man --dir ~/.local/share/man\nsshc man --dir ~/.local/share/man --dry-run",
		Annotations: map[string]string{
			"zh":      "生成 man 手册页",
			"long_zh": "从命令定义自动生成英文 man 手册页（sshc(1)、sshc-<子命令>(1) 与 sshc-meta(5)）并写入 <目录>/man1 与 <目录>/man5。",
		},
		Args: cobra.ArbitraryArgs,
	}

	flags := cmd.Flags()
	flags.StringVar(&dir, "dir", "", "Target root directory for generated man pages (man1 and man5)")
	flags.BoolVar(&dryRun, "dry-run", false, "Preview generated files without writing")

	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		if err := validate(cmd); err != nil {
			return err
		}
		if len(args) > 0 {
			return &cmdError{
				command: "man",
				code:    "invalid_usage",
				message: fmt.Sprintf("%s %q", o.local("Unknown argument", "未知参数"), args[0]),
				exitCode: exitInvalidUsage,
			}
		}
		if !flags.Changed("dir") || strings.TrimSpace(dir) == "" {
			return &cmdError{
				command: "man",
				code:    "invalid_usage",
				message: o.local(
					"--dir is required: sshc man --dir <directory>",
					"必须指定 --dir 参数：sshc man --dir <目录>",
				),
				exitCode: exitInvalidUsage,
			}
		}

		date := resolveManDate(o.env)
		plan, err := manpages.Plan(root, manpages.Options{
			Dir:     dir,
			Version: currentVer.String(),
			Date:    date,
		})
		if err != nil {
			return &cmdError{
				command: "man",
				code:    "write_failed",
				message: o.local(
					fmt.Sprintf("Failed to prepare man pages: %v", err),
					fmt.Sprintf("无法准备 man 手册页：%v", err),
				),
				exitCode: exitError,
			}
		}

		if !dryRun {
			if err := manpages.Write(plan); err != nil {
				return &cmdError{
					command: "man",
					code:    "write_failed",
					message: o.local(
						fmt.Sprintf("Cannot write man pages to %s: %v", plan.Dir, err),
						fmt.Sprintf("无法将 man 手册页写入 %s：%v", plan.Dir, err),
					),
					exitCode: exitError,
				}
			}
		}

		files := make([]string, 0, len(plan.Pages))
		for _, page := range plan.Pages {
			files = append(files, page.AbsPath)
		}

		if o.jsonMode() {
			return json.NewEncoder(w).Encode(manEnvelope{
				Schema:  version.SchemaVersion,
				Command: "man",
				OK:      true,
				Data: manData{
					Dir:      plan.Dir,
					DryRun:   dryRun,
					Count:    len(files),
					Sections: plan.Sections,
					Files:    files,
				},
				Warnings: []string{},
			})
		}

		if dryRun {
			for _, f := range files {
				if _, err := fmt.Fprintln(w, f); err != nil {
					return err
				}
			}
			msg := o.local(
				fmt.Sprintf("Dry run: would write %d man pages to %s (%s), nothing written", len(files), plan.Dir, strings.Join(plan.Sections, ", ")),
				fmt.Sprintf("预览完成：将向 %s 写入 %d 页 man 手册（%s），未写入文件", plan.Dir, len(files), strings.Join(plan.Sections, "、")),
			)
			_, err := fmt.Fprintln(w, msg)
			return err
		}

		msg := o.local(
			fmt.Sprintf("Wrote %d man pages to %s (%s)", len(files), plan.Dir, strings.Join(plan.Sections, ", ")),
			fmt.Sprintf("已将 %d 页 man 手册写入 %s（%s）", len(files), plan.Dir, strings.Join(plan.Sections, "、")),
		)
		if o.outTheme != nil {
			msg = o.outTheme.SuccessText(msg)
		}
		_, err = fmt.Fprintln(w, msg)
		return err
	}

	return cmd
}

func resolveManDate(getenv func(string) string) time.Time {
	if raw := strings.TrimSpace(getenv("SOURCE_DATE_EPOCH")); raw != "" {
		if epoch, err := strconv.ParseInt(raw, 10, 64); err == nil {
			return time.Unix(epoch, 0).UTC()
		}
	}
	return time.Now().UTC()
}
