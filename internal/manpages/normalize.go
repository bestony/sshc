package manpages

import (
	"bytes"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode"
)

type seeAlsoRef struct {
	Name    string
	Section string
}

type commandPageMeta struct {
	Name        string // e.g. "sshc", "sshc-set"
	Short       string
	Version     string
	DateISO     string
	IsRoot      bool
	Subcommands []subcommandSummary
	SeeAlso     []seeAlsoRef
}

type subcommandSummary struct {
	Name  string
	Short string
}

type roffSection struct {
	Heading string
	Lines   []string
}

var (
	// Matches known Latin abbreviations followed by a space so mandoc does not treat them as end-of-sentence.
	abbrevPattern = regexp.MustCompile(`\b(e\.g\.|i\.e\.|etc\.|vs\.) `)
	// Matches ellipsis (optionally followed by closing punctuation) before whitespace so mandoc
	// does not treat SYNOPSIS placeholders like `[ALIAS...] [flags]` as end-of-sentence.
	ellipsisPattern = regexp.MustCompile(`(\.\.\.["')\]]*) `)
)

func normalizeCommandMan(raw []byte, meta commandPageMeta) []byte {
	text := normalizeLineEndings(raw)
	sections := parseRoffSections(text)

	var out []string
	source := "sshc"
	if meta.Version != "" {
		source = "sshc " + meta.Version
	}
	out = append(out,
		fmt.Sprintf(`.TH %q %q %q %q %q`, strings.ToUpper(meta.Name), SectionCommands, meta.DateISO, source, "General Commands Manual"),
		".nh",
	)

	// 1. NAME
	short := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(meta.Short), "."))
	if short == "" {
		short = extractNameDesc(sections["NAME"], meta.Name)
	}
	out = append(out, ".SH NAME")
	out = append(out, wrapRoffTextLine(fmt.Sprintf(`%s \- %s`, meta.Name, escapeRoffText(short)), 78)...)

	// 2. SYNOPSIS
	if meta.IsRoot && len(meta.Subcommands) > 0 {
		out = append(out,
			".SH SYNOPSIS",
			fmt.Sprintf(`\fB%s [command] [flags]\fP`, escapeRoffText(meta.Name)),
		)
	} else if syn := cleanGenericBlock(sections["SYNOPSIS"], false); len(syn) > 0 {
		out = append(out, ".SH SYNOPSIS")
		out = append(out, syn...)
	}

	// 3. DESCRIPTION
	descLines := cleanGenericBlock(sections["DESCRIPTION"], true)
	if len(descLines) > 0 || (meta.IsRoot && len(meta.Subcommands) > 0) {
		out = append(out, ".SH DESCRIPTION")
		if len(descLines) > 0 {
			out = append(out, descLines...)
		} else if short != "" {
			out = append(out, formatProse(short+".")...)
		}
		if meta.IsRoot && len(meta.Subcommands) > 0 {
			out = append(out, `.SS "Commands"`)
			for _, sub := range meta.Subcommands {
				out = append(out,
					".TP",
					fmt.Sprintf(`\fB%s\fR`, escapeRoffText(sub.Name)),
				)
				subDesc := strings.TrimSpace(sub.Short)
				if subDesc == "" {
					subDesc = sub.Name
				}
				if !strings.HasSuffix(subDesc, ".") {
					subDesc += "."
				}
				out = append(out, formatProse(subDesc)...)
			}
		}
	}

	// 4. OPTIONS (combining local and inherited parent options under standard man(7) structure)
	localOpts := convertCobraOptions(sections["OPTIONS"])
	inheritedOpts := convertCobraOptions(sections["OPTIONS INHERITED FROM PARENT COMMANDS"])
	if len(localOpts) > 0 || len(inheritedOpts) > 0 {
		out = append(out, ".SH OPTIONS")
		if len(localOpts) > 0 {
			out = append(out, localOpts...)
			if len(inheritedOpts) > 0 {
				out = append(out, `.SS "Global Options"`)
				out = append(out, inheritedOpts...)
			}
		} else {
			out = append(out, inheritedOpts...)
		}
	}

	// 5. ENVIRONMENT, 6. FILES, 7. EXIT STATUS (root sshc(1) only)
	if meta.IsRoot {
		out = append(out, renderEnvironmentSection()...)
		out = append(out, renderFilesSection()...)
		out = append(out, renderExitStatusSection()...)
	}

	// 8. EXAMPLES (Cobra emits singular EXAMPLE)
	exampleSrc := sections["EXAMPLES"]
	if len(exampleSrc) == 0 {
		exampleSrc = sections["EXAMPLE"]
	}
	if exLines := cleanGenericBlock(exampleSrc, false); len(exLines) > 0 {
		out = append(out, ".SH EXAMPLES")
		out = append(out, exLines...)
	}

	// 9. SEE ALSO
	if len(meta.SeeAlso) > 0 {
		out = append(out, renderSeeAlsoSection(meta.SeeAlso)...)
	}

	return finalizeRoff(out)
}

func renderTopicManPage(doc TopicDoc, versionStr, dateISO string) []byte {
	source := "sshc"
	if versionStr != "" {
		source = "sshc " + versionStr
	}

	var out []string
	out = append(out,
		fmt.Sprintf(`.TH %q %q %q %q %q`, strings.ToUpper(doc.Name), doc.Section, dateISO, source, "File Formats Manual"),
		".nh",
		".SH NAME",
	)
	out = append(out, wrapRoffTextLine(fmt.Sprintf(`%s \- %s`, doc.Name, escapeRoffText(strings.TrimSuffix(strings.TrimSpace(doc.Summary), "."))), 78)...)
	out = append(out, ".SH DESCRIPTION")
	out = append(out, formatProse(ensureSentencePeriod(doc.Summary))...)

	var examplesSection *TopicSection
	for i := range doc.Sections {
		sec := &doc.Sections[i]
		if strings.EqualFold(sec.Heading, "EXAMPLES") {
			examplesSection = sec
			continue
		}
		out = append(out, fmt.Sprintf(`.SS %q`, sec.Heading))
		for pIdx, para := range sec.Paragraphs {
			if pIdx > 0 {
				out = append(out, ".PP")
			}
			out = append(out, formatProse(para)...)
		}
		for _, item := range sec.Items {
			out = append(out,
				".TP",
				fmt.Sprintf(`\fB%s\fR`, escapeRoffText(item.Term)),
			)
			out = append(out, formatProse(item.Description)...)
		}
	}

	if examplesSection != nil && len(examplesSection.Examples) > 0 {
		out = append(out, ".SH EXAMPLES")
		for idx, ex := range examplesSection.Examples {
			if idx > 0 {
				out = append(out, ".PP")
			}
			if title := strings.TrimSpace(ex.Title); title != "" {
				out = append(out, formatProse(title)...)
			}
			out = append(out, ".EX")
			for _, line := range strings.Split(strings.ReplaceAll(ex.Body, "\r\n", "\n"), "\n") {
				out = append(out, escapeRoffLiteralLine(line))
			}
			out = append(out, ".EE")
		}
	}

	var refs []seeAlsoRef
	for _, ref := range doc.SeeAlso {
		if parsed, ok := parseSeeAlsoString(ref); ok {
			refs = append(refs, parsed)
		}
	}
	if len(refs) > 0 {
		out = append(out, renderSeeAlsoSection(refs)...)
	}

	return finalizeRoff(out)
}

func renderEnvironmentSection() []string {
	out := []string{".SH ENVIRONMENT"}
	for _, env := range EnvironmentVars() {
		out = append(out,
			".TP",
			fmt.Sprintf(`\fB%s\fR`, escapeRoffText(env.Name)),
		)
		out = append(out, formatProse(env.Description)...)
	}
	return out
}

func renderFilesSection() []string {
	out := []string{".SH FILES"}
	for _, f := range RelatedFiles() {
		out = append(out,
			".TP",
			fmt.Sprintf(`\fI%s\fR`, escapeRoffText(f.Path)),
		)
		out = append(out, formatProse(f.Description)...)
	}
	return out
}

func renderExitStatusSection() []string {
	out := []string{`.SH "EXIT STATUS"`}
	for _, entry := range ExitCodes() {
		out = append(out,
			".TP",
			fmt.Sprintf(`\fB%d\fR`, entry.Code),
		)
		desc := entry.Meaning
		if len(entry.ErrorCodes) > 0 {
			desc = strings.TrimSuffix(desc, ".") + " (" + strings.Join(entry.ErrorCodes, ", ") + ")."
		}
		out = append(out, formatProse(desc)...)
	}
	noteEN, _ := ExitStatusNote()
	out = append(out, ".PP")
	out = append(out, formatProse(noteEN)...)
	return out
}

func renderSeeAlsoSection(refs []seeAlsoRef) []string {
	seen := make(map[string]seeAlsoRef, len(refs))
	for _, r := range refs {
		key := r.Section + "/" + r.Name
		seen[key] = r
	}
	sorted := make([]seeAlsoRef, 0, len(seen))
	for _, r := range seen {
		sorted = append(sorted, r)
	}
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].Section != sorted[j].Section {
			return sorted[i].Section < sorted[j].Section
		}
		return sorted[i].Name < sorted[j].Name
	})

	out := []string{`.SH "SEE ALSO"`}
	for i, r := range sorted {
		line := fmt.Sprintf(`\fB%s\fR(%s)`, escapeRoffText(r.Name), r.Section)
		if i < len(sorted)-1 {
			line += ","
		}
		out = append(out, line)
	}
	return out
}

func parseSeeAlsoString(raw string) (seeAlsoRef, bool) {
	openIdx := strings.LastIndex(raw, "(")
	closeIdx := strings.LastIndex(raw, ")")
	if openIdx <= 0 || closeIdx != len(raw)-1 || closeIdx <= openIdx+1 {
		return seeAlsoRef{}, false
	}
	return seeAlsoRef{
		Name:    strings.TrimSpace(raw[:openIdx]),
		Section: strings.TrimSpace(raw[openIdx+1 : closeIdx]),
	}, true
}

func normalizeLineEndings(raw []byte) string {
	raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	raw = bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n"))
	raw = bytes.ReplaceAll(raw, []byte("\r"), []byte("\n"))
	return string(raw)
}

func parseRoffSections(text string) map[string][]string {
	sections := make(map[string][]string)
	var current string
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, ".SH ") {
			heading := strings.TrimSpace(strings.TrimPrefix(line, ".SH "))
			heading = strings.Trim(heading, `"`)
			current = strings.ToUpper(heading)
			continue
		}
		if current != "" {
			sections[current] = append(sections[current], line)
		}
	}
	return sections
}

func extractNameDesc(lines []string, name string) string {
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, ".") {
			continue
		}
		if _, after, ok := strings.Cut(trimmed, `\-`); ok {
			return strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(after), "."))
		}
		if _, after, ok := strings.Cut(trimmed, " - "); ok {
			return strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(after), "."))
		}
	}
	return name
}

func convertCobraOptions(lines []string) []string {
	var out []string
	var curTag string
	var curDesc []string

	flush := func() {
		if curTag == "" {
			return
		}
		out = append(out, ".TP", strings.TrimRight(curTag, " \t"))
		body := strings.TrimSpace(strings.Join(curDesc, " "))
		if body != "" {
			out = append(out, formatRoffProseLine(body)...)
		}
		curTag = ""
		curDesc = nil
	}

	for _, raw := range lines {
		trimmedRight := strings.TrimRight(raw, " \t")
		trimmed := strings.TrimSpace(trimmedRight)
		if trimmed == "" || trimmed == ".PP" {
			continue
		}
		if strings.HasPrefix(trimmed, `\fB-`) {
			flush()
			curTag = trimmed
			continue
		}
		if curTag != "" {
			curDesc = append(curDesc, strings.TrimSpace(strings.TrimLeft(trimmedRight, "\t")))
		}
	}
	flush()
	return out
}

func cleanGenericBlock(lines []string, splitSentences bool) []string {
	var out []string
	inExample := false
	for _, raw := range lines {
		line := strings.TrimRight(raw, " \t")
		if line == ".EX" {
			inExample = true
			out = append(out, line)
			continue
		}
		if line == ".EE" {
			inExample = false
			out = append(out, line)
			continue
		}
		if inExample {
			if line == "" {
				continue
			}
			out = append(out, escapeLeadingControl(line))
			continue
		}
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, ".") {
			out = append(out, line)
			continue
		}
		if splitSentences {
			out = append(out, formatRoffProseLine(line)...)
		} else {
			out = append(out, wrapRoffTextLine(protectEllipsisEOS(line), 78)...)
		}
	}
	return out
}

// formatProse escapes plain text for man(7) and splits sentences onto separate lines.
func formatProse(s string) []string {
	escaped := escapeRoffText(strings.TrimSpace(s))
	return formatRoffProseLine(escaped)
}

// formatRoffProseLine cleans already-roff-escaped prose so mandoc -T lint never warns about
// "new sentence, new line" or unescaped leading control characters.
func formatRoffProseLine(line string) []string {
	line = strings.TrimSpace(line)
	if line == "" {
		return nil
	}
	// Protect common abbreviations (e.g., i.e., etc., vs.) and mid-line ellipses with zero-width break \&.
	line = abbrevPattern.ReplaceAllString(line, `$1\& `)
	line = protectEllipsisEOS(line)

	parts := splitProseSentences(line)
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		out = append(out, wrapRoffTextLine(part, 78)...)
	}
	return out
}

// wrapRoffTextLine wraps a filled roff text line on word boundaries so mandoc -T lint
// never emits "STYLE: input text line longer than 80 bytes".
func wrapRoffTextLine(line string, limit int) []string {
	line = strings.TrimSpace(line)
	if line == "" {
		return nil
	}
	escaped := escapeLeadingControl(line)
	if len(escaped) <= limit {
		return []string{escaped}
	}
	words := strings.Fields(line)
	if len(words) == 0 {
		return nil
	}
	var lines []string
	cur := escapeLeadingControl(words[0])
	for _, w := range words[1:] {
		if len(cur)+1+len(w) <= limit {
			cur += " " + w
			continue
		}
		lines = append(lines, cur)
		cur = escapeLeadingControl(w)
	}
	if cur != "" {
		lines = append(lines, cur)
	}
	return lines
}

// splitProseSentences splits a line at ". ", "! ", or "? " boundaries in fill mode so mandoc
// never emits "STYLE: new sentence, new line".
func splitProseSentences(s string) []string {
	var parts []string
	start := 0
	for i := 0; i < len(s)-1; i++ {
		ch := s[i]
		if (ch == '.' || ch == '!' || ch == '?') && s[i+1] == ' ' {
			// Skip if immediately preceded by \& (already protected abbreviation) or part of "...".
			if i+2 < len(s) && s[i+1] == '\\' {
				continue
			}
			if ch == '.' && ((i > 0 && s[i-1] == '.') || (i+1 < len(s) && s[i+1] == '.')) {
				continue
			}
			nextIdx := i + 2
			for nextIdx < len(s) && s[nextIdx] == ' ' {
				nextIdx++
			}
			if nextIdx >= len(s) {
				break
			}
			// Check whether the remaining text starts a new clause/sentence.
			// In mandoc, ANY period/!/? followed by space and more text triggers "new sentence, new line".
			parts = append(parts, strings.TrimSpace(s[start:i+1]))
			start = nextIdx
			i = nextIdx - 1
		}
	}
	if rest := strings.TrimSpace(s[start:]); rest != "" {
		parts = append(parts, rest)
	}
	return parts
}

func protectEllipsisEOS(line string) string {
	return ellipsisPattern.ReplaceAllString(line, `$1\& `)
}

func escapeRoffText(s string) string {
	// Use \e for literal backslashes so roff/mandoc never interprets them as escape sequences.
	return strings.ReplaceAll(s, `\`, `\e`)
}

func escapeRoffLiteralLine(s string) string {
	s = strings.TrimRight(s, " \t")
	s = escapeRoffText(s)
	return escapeLeadingControl(s)
}

func escapeLeadingControl(line string) string {
	if line == "" {
		return line
	}
	if line[0] == '.' || line[0] == '\'' {
		return `\&` + line
	}
	return line
}

func ensureSentencePeriod(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return s
	}
	last := rune(s[len(s)-1])
	if last == '.' || last == '!' || last == '?' || !unicode.IsPrint(last) {
		return s
	}
	return s + "."
}

func finalizeRoff(lines []string) []byte {
	// First pass: trim trailing whitespace and drop empty lines outside .EX/.EE.
	cleaned := make([]string, 0, len(lines))
	inExample := false
	for _, raw := range lines {
		line := strings.TrimRight(raw, " \t")
		if line == ".EX" {
			inExample = true
			cleaned = append(cleaned, line)
			continue
		}
		if line == ".EE" {
			inExample = false
			cleaned = append(cleaned, line)
			continue
		}
		if !inExample && line == "" {
			continue
		}
		cleaned = append(cleaned, line)
	}

	// Second pass: drop redundant or invalid .PP macros (after headings/blocks or before headings/blocks/EOF).
	filtered := make([]string, 0, len(cleaned))
	for i, line := range cleaned {
		if line == ".PP" {
			if len(filtered) == 0 {
				continue
			}
			prev := filtered[len(filtered)-1]
			if isNoPPAfter(prev) {
				continue
			}
			if i+1 >= len(cleaned) || isNoPPBefore(cleaned[i+1]) {
				continue
			}
		}
		filtered = append(filtered, line)
	}

	var buf bytes.Buffer
	for _, line := range filtered {
		buf.WriteString(line)
		buf.WriteByte('\n')
	}
	return buf.Bytes()
}

func isNoPPAfter(line string) bool {
	return line == ".PP" ||
		line == ".nh" ||
		line == ".TP" ||
		line == ".IP" ||
		line == ".RS" ||
		line == ".br" ||
		strings.HasPrefix(line, ".TH ") ||
		strings.HasPrefix(line, ".SH ") ||
		strings.HasPrefix(line, ".SS ")
}

func isNoPPBefore(line string) bool {
	return line == ".PP" ||
		line == ".TP" ||
		line == ".IP" ||
		line == ".RE" ||
		line == ".EX" ||
		line == ".EE" ||
		strings.HasPrefix(line, ".SH ") ||
		strings.HasPrefix(line, ".SS ")
}
