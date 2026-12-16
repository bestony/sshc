package manpages

import (
	"bytes"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/cobra/doc"
)

// Plan computes all section-1 and section-5 man pages for the given Cobra command tree without touching disk.
func Plan(root *cobra.Command, opts Options) (*PlanResult, error) {
	if root == nil {
		return nil, fmt.Errorf("root command is required")
	}
	if strings.TrimSpace(opts.Dir) == "" {
		return nil, fmt.Errorf("target directory is required")
	}
	absDir, err := filepath.Abs(opts.Dir)
	if err != nil {
		return nil, &WriteError{Path: opts.Dir, Op: "abs", Err: err}
	}

	date := opts.Date
	if date.IsZero() {
		date = time.Now().UTC()
	} else {
		date = date.UTC()
	}
	dateISO := date.Format("2006-01-02")

	// Temporarily sanitize dynamic env defaults on persistent flags so generated man pages
	// never leak caller-specific SSHC_CONFIG or SSHC_OUTPUT values.
	restoreFlags := sanitizePersistentFlagDefaults(root)
	defer restoreFlags()

	cmds := collectAvailableCommands(root)
	topSummaries := collectDirectSummaries(root)
	allSection1Refs := make([]seeAlsoRef, 0, len(cmds))
	for _, c := range cmds {
		if c == root {
			continue
		}
		allSection1Refs = append(allSection1Refs, seeAlsoRef{
			Name:    dashedCommandName(c),
			Section: SectionCommands,
		})
	}

	pages := make([]Page, 0, len(cmds)+1)
	for _, c := range cmds {
		page, err := renderCommandPage(root, c, absDir, opts.Version, date, dateISO, topSummaries, allSection1Refs)
		if err != nil {
			return nil, err
		}
		pages = append(pages, page)
	}

	metaDoc := MetaReference()
	metaContent := renderTopicManPage(metaDoc, opts.Version, dateISO)
	metaFilename := metaDoc.Name + "." + metaDoc.Section
	pages = append(pages, Page{
		Name:     metaDoc.Name,
		Section:  metaDoc.Section,
		Subdir:   "man" + metaDoc.Section,
		Filename: metaFilename,
		AbsPath:  filepath.Join(absDir, "man"+metaDoc.Section, metaFilename),
		Content:  metaContent,
	})

	sort.Slice(pages, func(i, j int) bool {
		if pages[i].Subdir != pages[j].Subdir {
			return pages[i].Subdir < pages[j].Subdir
		}
		return pages[i].Filename < pages[j].Filename
	})

	return &PlanResult{
		Dir:      absDir,
		Sections: []string{"man1", "man5"},
		Pages:    pages,
	}, nil
}

func renderCommandPage(
	root, cmd *cobra.Command,
	absDir, versionStr string,
	date time.Time,
	dateISO string,
	topSummaries []subcommandSummary,
	allSection1Refs []seeAlsoRef,
) (Page, error) {
	dashed := dashedCommandName(cmd)
	prevAutoGen := cmd.DisableAutoGenTag
	prevShort := cmd.Short
	prevLong := cmd.Long
	cmd.DisableAutoGenTag = true
	cmd.Short = escapeMarkdownAngles(cmd.Short)
	cmd.Long = escapeMarkdownAngles(cmd.Long)
	defer func() {
		cmd.DisableAutoGenTag = prevAutoGen
		cmd.Short = prevShort
		cmd.Long = prevLong
	}()

	header := &doc.GenManHeader{
		Title:   strings.ToUpper(dashed),
		Section: SectionCommands,
		Date:    &date,
		Source:  strings.TrimSpace("sshc " + versionStr),
		Manual:  "General Commands Manual",
	}

	var raw bytes.Buffer
	if err := doc.GenMan(cmd, header, &raw); err != nil {
		return Page{}, err
	}

	var refs []seeAlsoRef
	if cmd == root {
		refs = append(refs, allSection1Refs...)
		refs = append(refs, seeAlsoRef{Name: "sshc-meta", Section: SectionFileFormats})
	} else {
		refs = append(refs, seeAlsoRef{Name: dashedCommandName(root), Section: SectionCommands})
		if p := cmd.Parent(); p != nil && p != root {
			refs = append(refs, seeAlsoRef{Name: dashedCommandName(p), Section: SectionCommands})
		}
		for _, child := range directAvailableChildren(cmd) {
			refs = append(refs, seeAlsoRef{Name: dashedCommandName(child), Section: SectionCommands})
		}
	}

	normalized := normalizeCommandMan(raw.Bytes(), commandPageMeta{
		Name:        dashed,
		Short:       prevShort,
		Version:     versionStr,
		DateISO:     dateISO,
		IsRoot:      cmd == root,
		Subcommands: topSummaries,
		SeeAlso:     refs,
	})

	filename := dashed + "." + SectionCommands
	return Page{
		Name:     dashed,
		Section:  SectionCommands,
		Subdir:   "man" + SectionCommands,
		Filename: filename,
		AbsPath:  filepath.Join(absDir, "man"+SectionCommands, filename),
		Content:  normalized,
	}, nil
}

func collectAvailableCommands(root *cobra.Command) []*cobra.Command {
	var out []*cobra.Command
	var walk func(*cobra.Command)
	walk = func(cmd *cobra.Command) {
		out = append(out, cmd)
		children := directAvailableChildren(cmd)
		for _, c := range children {
			walk(c)
		}
	}
	walk(root)
	return out
}

func directAvailableChildren(cmd *cobra.Command) []*cobra.Command {
	var children []*cobra.Command
	for _, c := range cmd.Commands() {
		if c.Hidden || len(c.Deprecated) != 0 || c.IsAdditionalHelpTopicCommand() {
			continue
		}
		if !c.Runnable() && !c.HasAvailableSubCommands() {
			continue
		}
		children = append(children, c)
	}
	sort.Slice(children, func(i, j int) bool { return children[i].Name() < children[j].Name() })
	return children
}

func collectDirectSummaries(root *cobra.Command) []subcommandSummary {
	children := directAvailableChildren(root)
	out := make([]subcommandSummary, 0, len(children))
	for _, c := range children {
		out = append(out, subcommandSummary{Name: c.Name(), Short: c.Short})
	}
	return out
}

func dashedCommandName(cmd *cobra.Command) string {
	return strings.ReplaceAll(cmd.CommandPath(), " ", "-")
}

// escapeMarkdownAngles prevents go-md2man's blackfriday parser from stripping CLI placeholders
// like <command> or <file> as raw HTML tags.
func escapeMarkdownAngles(s string) string {
	if !strings.ContainsAny(s, "<>") {
		return s
	}
	replacer := strings.NewReplacer("<", `\<`, ">", `\>`)
	return replacer.Replace(s)
}

func sanitizePersistentFlagDefaults(root *cobra.Command) func() {
	type saved struct {
		name string
		def  string
	}
	defaults := map[string]string{
		"config": "",
		"output": "text",
	}
	var originals []saved
	pf := root.PersistentFlags()
	for name, clean := range defaults {
		if f := pf.Lookup(name); f != nil && f.DefValue != clean {
			originals = append(originals, saved{name: name, def: f.DefValue})
			f.DefValue = clean
		}
	}
	return func() {
		for _, orig := range originals {
			if f := pf.Lookup(orig.name); f != nil {
				f.DefValue = orig.def
			}
		}
	}
}
