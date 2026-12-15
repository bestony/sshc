package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/bestony/sshc/internal/manpages"
	"github.com/bestony/sshc/internal/version"
	"github.com/spf13/cobra"
)

type metaHelpPayload struct {
	Schema   string            `json:"schema"`
	Name     string            `json:"name"`
	Section  string            `json:"section"`
	Summary  string            `json:"summary"`
	Sections []metaHelpSection `json:"sections"`
	SeeAlso  []string          `json:"see_also"`
}

type metaHelpSection struct {
	Heading    string         `json:"heading"`
	Paragraphs []string       `json:"paragraphs,omitempty"`
	Items      []metaHelpItem `json:"items,omitempty"`
	Examples   []string       `json:"examples,omitempty"`
}

type metaHelpItem struct {
	Term        string `json:"term"`
	Description string `json:"description"`
}

func helpCommand(root *cobra.Command, o *options, w io.Writer, validate func(*cobra.Command) error) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "help [COMMAND|meta]",
		Short:   "Show help for a command or topic",
		Long:    "Show usage and documentation for sshc, a subcommand, or the meta reference topic (equivalent to sshc-meta(5)).",
		Example: "sshc help\nsshc help set\nsshc help man\nsshc help meta",
		Annotations: map[string]string{
			"zh":      "显示命令或主题帮助",
			"long_zh": "查看 sshc、指定子命令或 meta 主题（对应 sshc-meta(5)）的用法与格式参考。",
		},
		Args: cobra.ArbitraryArgs,
	}

	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		if err := validate(cmd); err != nil {
			return err
		}
		if len(args) == 0 {
			return o.help(root, w)
		}
		if len(args) > 1 {
			return fmt.Errorf("%s %q", o.local("Unknown argument", "未知参数"), args[1])
		}
		topic := args[0]
		if topic == "meta" {
			return o.renderMetaHelp(w)
		}
		for _, sub := range visibleSubcommands(root) {
			if sub.Name() == topic {
				return o.help(sub, w)
			}
		}
		return fmt.Errorf("%s %q", o.local("Unknown help topic", "未知帮助主题"), topic)
	}

	return cmd
}

func (o options) renderMetaHelp(out io.Writer) error {
	doc := manpages.MetaReference()
	zh := o.chinese()

	summary := doc.Summary
	if zh && doc.SummaryZH != "" {
		summary = doc.SummaryZH
	}

	sections := make([]metaHelpSection, 0, len(doc.Sections))
	for _, sec := range doc.Sections {
		heading := sec.Heading
		if zh && sec.HeadingZH != "" {
			heading = sec.HeadingZH
		}
		paras := sec.Paragraphs
		if zh && len(sec.ParagraphsZH) > 0 {
			paras = sec.ParagraphsZH
		}
		items := make([]metaHelpItem, 0, len(sec.Items))
		for _, it := range sec.Items {
			desc := it.Description
			if zh && it.DescZH != "" {
				desc = it.DescZH
			}
			items = append(items, metaHelpItem{
				Term:        it.Term,
				Description: desc,
			})
		}
		examples := make([]string, 0, len(sec.Examples))
		for _, ex := range sec.Examples {
			title := ex.Title
			if zh && ex.TitleZH != "" {
				title = ex.TitleZH
			}
			if title != "" {
				examples = append(examples, title+"\n"+ex.Body)
			} else {
				examples = append(examples, ex.Body)
			}
		}
		sections = append(sections, metaHelpSection{
			Heading:    heading,
			Paragraphs: paras,
			Items:      items,
			Examples:   examples,
		})
	}

	if o.jsonMode() {
		return json.NewEncoder(out).Encode(metaHelpPayload{
			Schema:   version.SchemaVersion,
			Name:     doc.Name,
			Section:  doc.Section,
			Summary:  summary,
			Sections: sections,
			SeeAlso:  doc.SeeAlso,
		})
	}

	var b strings.Builder
	title := fmt.Sprintf("%s(%s) - %s", doc.Name, doc.Section, summary)
	if o.outTheme != nil {
		title = o.outTheme.HeadingText(title)
	}
	fmt.Fprintf(&b, "%s\n", title)

	for _, sec := range sections {
		heading := sec.Heading + ":"
		if o.outTheme != nil {
			heading = o.outTheme.HeadingText(heading)
		}
		fmt.Fprintf(&b, "\n%s\n", heading)
		for _, p := range sec.Paragraphs {
			fmt.Fprintf(&b, "  %s\n", p)
		}
		for _, it := range sec.Items {
			fmt.Fprintf(&b, "  %-18s %s\n", it.Term, it.Description)
		}
		for i, ex := range sec.Examples {
			if i > 0 {
				b.WriteByte('\n')
			}
			for _, line := range strings.Split(ex, "\n") {
				fmt.Fprintf(&b, "  %s\n", line)
			}
		}
	}

	if len(doc.SeeAlso) > 0 {
		seeHeading := o.local("See Also:", "另见:")
		if o.outTheme != nil {
			seeHeading = o.outTheme.HeadingText(seeHeading)
		}
		fmt.Fprintf(&b, "\n%s %s\n", seeHeading, strings.Join(doc.SeeAlso, ", "))
	}

	_, err := io.WriteString(out, b.String())
	return err
}
