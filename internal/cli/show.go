package cli

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/bestony/sshc/internal/hosts"
	"github.com/bestony/sshc/internal/schema"
	"github.com/spf13/cobra"
)

func showCommand(o *options, w io.Writer, validate func(*cobra.Command) error, lookPath func(string) (string, error)) *cobra.Command {
	var allow bool
	var noEffective bool
	cmd := &cobra.Command{Use: "show ALIAS", Short: "Compare configured and effective options", Annotations: map[string]string{"zh": "对照文件值和生效值"}}
	cmd.Flags().BoolVar(&allow, "allow-exec", false, "Allow Match exec when querying OpenSSH")
	cmd.Flags().BoolVar(&noEffective, "no-effective", false, "Show only options written in config files without running ssh")
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		if e := validate(cmd); e != nil {
			return e
		}
		if noEffective && allow {
			return &cmdError{
				command:  "show",
				code:     "invalid_usage",
				message:  o.local("--no-effective cannot be used with --allow-exec", "--no-effective 不能与 --allow-exec 同时使用"),
				exitCode: exitInvalidUsage,
			}
		}
		if len(args) != 1 {
			return fmt.Errorf("%s: sshc show ALIAS", o.local("Usage", "用法"))
		}
		c, e := loadCatalogRaw(o)
		if e != nil {
			return e
		}
		effectiveAllowExec := allow || (!noEffective && o.settings.AllowExec)
		r, e := c.Show(cmd.Context(), args[0], hosts.ShowOptions{
			AllowExec:    effectiveAllowExec,
			CustomConfig: o.effectiveConfig() != "",
			NoEffective:  noEffective,
			SSH:          o.settings.SSHSpec(),
			LookPath:     lookPath,
			UserHomeDir:  o.userHomeDir,
		})
		if e != nil {
			var he *hosts.Error
			if errors.As(e, &he) && he.Code == "host_not_found" && isDefaultConfigMissing(o, c.Tree) {
				detail := o.local(
					fmt.Sprintf("%s (%s)", args[0], configMissingMessage(*o)),
					fmt.Sprintf("%s（%s）", args[0], configMissingMessage(*o)),
				)
				return &hosts.Error{Code: "host_not_found", Detail: detail}
			}
			return e
		}
		b := r.Block
		line := b.Section.Header.Pos().Line
		if o.jsonMode() {
			warnings := formatMetaWarningItems(*o, c.Warnings)
			if r.Reason == "ssh_not_found" {
				warnings = append(warnings, WarningItem{
					Code:    "ssh_not_found",
					Message: missingSSHMessage(*o, o.settings.SSHSpec(), o.targetOS()),
				})
			}
			return writeEnvelopeOK(w, o, "show", schema.ShowData{
				Alias:         args[0],
				File:          b.Doc.Path,
				Line:          line,
				Tags:          schema.NonNilSlice(b.Tags),
				Group:         b.Group,
				Knock:         b.Knock,
				KnockDelay:    b.KnockDelay,
				Tunnels:       schema.NonNilSlice(b.Tunnels),
				JumpChain:     schema.NonNilSlice(r.JumpChain),
				EffectiveMode: r.Mode,
				Reason:        r.Reason,
				Options:       schema.NonNilSlice(r.Options),
			}, warnings)
		}
		emitMetaWarnings(cmd.ErrOrStderr(), o, c.Warnings)
		if r.Reason == "ssh_not_found" {
			emitTextWarnings(cmd.ErrOrStderr(), o, []WarningItem{{
				Code:    "ssh_not_found",
				Message: missingSSHMessage(*o, o.settings.SSHSpec(), o.targetOS()),
			}})
		}
		home := o.homeDir()
		fmt.Fprintf(w, "Host %s   # %s:%d\n", o.outTheme.Alias(args[0]), o.outTheme.SourceText(prettyPathWithHome(b.Doc.Path, home)), line)
		fmt.Fprintf(w, o.local("  tags: %s   group: %s\n", "  标签：%s   分组：%s\n"), strings.Join(b.Tags, ","), b.Group)
		if b.Knock != nil {
			var knockSummary string
			if b.Knock.Store == "keyring" {
				knockSummary = o.local("keyring (stored in credential store)", "keyring（存于凭据库）")
			} else {
				knockSummary = strings.Join(b.Knock.Sequence, ",")
			}
			if b.KnockDelay != nil {
				fmt.Fprintf(w, o.local("  knock: %s   knock-delay: %s\n", "  敲门：%s   间隔：%s\n"), knockSummary, *b.KnockDelay)
			} else {
				fmt.Fprintf(w, o.local("  knock: %s\n", "  敲门：%s\n"), knockSummary)
			}
		}
		if len(b.Tunnels) > 0 {
			parts := make([]string, len(b.Tunnels))
			for i, tm := range b.Tunnels {
				parts[i] = fmt.Sprintf("%s (-%s %s)", tm.Name, tm.Type, tm.Spec)
			}
			fmt.Fprintf(w, o.local("  tunnels: %s\n", "  隧道：%s\n"), strings.Join(parts, ", "))
		}
		if len(r.JumpChain) > 0 {
			chainText := strings.Join(r.JumpChain, " → ")
			if r.JumpHasCycle {
				chainText += o.local(" (cycle)", "（成环）")
			}
			fmt.Fprintf(w, o.local("  jump chain: %s\n", "  跳板链：%s\n"), chainText)
		}
		if noEffective {
			if len(r.Options) == 0 {
				fmt.Fprintln(w, o.local("  (no options in this Host block)", "  （本块未写入选项）"))
			} else {
				tab := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
				fmt.Fprintln(tab, o.local("OPTION\tIN FILE", "选项\t文件值"))
				for _, v := range r.Options {
					for i, raw := range v.InFile {
						key := ""
						if i == 0 {
							key = v.Key
						}
						fmt.Fprintf(tab, "%s\t%s\n", key, raw)
					}
				}
				if err := tab.Flush(); err != nil {
					return err
				}
			}
			if len(r.AppliedBlocks) > 0 {
				fmt.Fprintf(w, "\n%s\n", o.outTheme.HeadingText(o.local("Applied pattern / Match blocks:", "作用的模式块与 Match 块：")))
				for _, blk := range r.AppliedBlocks {
					loc := fmt.Sprintf("# %s:%d", prettyPathWithHome(blk.File, home), blk.Line)
					suffix := ""
					if blk.Dynamic {
						suffix = o.local(" (not evaluated)", "（未求值）")
					}
					fmt.Fprintf(w, "  %s   %s%s\n", blk.Header, o.outTheme.SourceText(loc), suffix)
				}
			}
			return nil
		}
		if r.Mode == "static" {
			fmt.Fprintf(w, o.local("  Static estimate (%s)\n", "  静态估算（%s）\n"), reasonText(*o, r.Reason))
		}
		tab := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tab, o.local("OPTION\tIN FILE\tEFFECTIVE", "选项\t文件值\t生效值"))
		for _, v := range r.Options {
			for i := 0; i < max(len(v.InFile), len(v.Effective), 1); i++ {
				key := ""
				if i == 0 {
					key = v.Key
				}
				raw, actual := "-", "-"
				if i < len(v.InFile) {
					raw = v.InFile[i]
				}
				if i < len(v.Effective) {
					actual = v.Effective[i]
				}
				if i < len(v.Sources) && v.Sources[i] != nil {
					s := v.Sources[i]
					if s.File != b.Doc.Path || s.SectionLine != line {
						actual += fmt.Sprintf(o.local(" (from %s in %s:%d)", "（来自 %s，%s:%d）"), s.Section, prettyPathWithHome(s.File, home), s.SectionLine)
					}
				}
				fmt.Fprintf(tab, "%s\t%s\t%s\n", key, raw, actual)
			}
		}
		return tab.Flush()
	}
	return cmd
}
func reasonText(o options, reason string) string {
	switch reason {
	case "no_effective":
		return o.local("effective value lookup disabled (--no-effective)", "已禁用生效值查询（--no-effective）")
	case "match_exec", "dynamic_match":
		return o.local("Match condition requires --allow-exec", "Match 条件需要 --allow-exec")
	case "timeout":
		return o.local("ssh -G timed out", "ssh -G 超时")
	case "ssh_not_found":
		return missingSSHMessage(o, o.settings.SSHSpec(), o.targetOS())
	case "ssh_unavailable":
		return o.local("system ssh unavailable or rejected configuration", "系统 ssh 不可用或拒绝配置")
	case "bom":
		return o.local("configuration has a UTF-8 BOM", "配置含 UTF-8 BOM")
	default:
		return o.local("configuration could not be reproduced safely", "无法安全重现配置")
	}
}
