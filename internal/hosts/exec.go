package hosts

import (
	"fmt"
	"strings"
	"unicode"
)

// ExecWarning captures a non-fatal advisory discovered while selecting exec targets.
type ExecWarning struct {
	Code   string
	Alias  string
	Detail string
}

// ExecSelection holds deduplicated concrete exec target entries in execution order plus warnings.
type ExecSelection struct {
	Entries  []Entry
	Warnings []ExecWarning
}

// SelectExecTargets resolves concrete host targets for `sshc exec` using static catalog
// indexing only. It never invokes ssh -G or executes Match exec commands.
func (c *Catalog) SelectExecTargets(aliases []string, filter Filter) (ExecSelection, error) {
	hasAliases := len(aliases) > 0
	hasFilter := len(filter.Tags) > 0 || filter.Group != ""

	if hasAliases && hasFilter {
		return ExecSelection{}, &Error{Code: "invalid_usage", Detail: "aliases cannot be combined with --tag or --group"}
	}
	if !hasAliases && !hasFilter {
		return ExecSelection{}, &Error{Code: "invalid_usage", Detail: "at least one alias, --tag, or --group is required"}
	}

	for _, tag := range filter.Tags {
		if err := ValidateFilterTag(tag); err != nil {
			return ExecSelection{}, err
		}
	}
	if filter.Group != "" {
		if err := ValidateFilterGroup(filter.Group); err != nil {
			return ExecSelection{}, err
		}
	}

	if hasAliases {
		entries := make([]Entry, 0, len(aliases))
		seen := make(map[string]bool, len(aliases))
		for _, alias := range aliases {
			if alias == "" || strings.HasPrefix(alias, "-") || strings.IndexFunc(alias, unicode.IsControl) >= 0 {
				return ExecSelection{}, &Error{Code: "invalid_usage", Detail: alias}
			}
			block, err := c.Find(alias)
			if err != nil {
				return ExecSelection{}, err
			}
			if seen[alias] {
				continue
			}
			seen[alias] = true
			entries = append(entries, Entry{Alias: alias, Block: block})
		}
		return ExecSelection{Entries: entries}, nil
	}

	matched := c.FilterEntries(filter)
	if len(matched) == 0 {
		return ExecSelection{}, &Error{Code: "no_hosts_matched"}
	}

	entries := make([]Entry, 0, len(matched))
	var warnings []ExecWarning
	seen := make(map[string]bool, len(matched))
	warnedDup := make(map[string]bool)
	for _, entry := range matched {
		if blocks := c.byAlias[entry.Alias]; len(blocks) > 1 && !warnedDup[entry.Alias] {
			warnedDup[entry.Alias] = true
			places := make([]string, 0, len(blocks))
			for _, b := range blocks {
				places = append(places, fmt.Sprintf("%s:%d", b.Doc.Path, b.Section.Header.Pos().Line))
			}
			warnings = append(warnings, ExecWarning{
				Code:   "duplicate_alias",
				Alias:  entry.Alias,
				Detail: strings.Join(places, ", "),
			})
		}
		if seen[entry.Alias] {
			continue
		}
		seen[entry.Alias] = true
		entries = append(entries, entry)
	}

	return ExecSelection{Entries: entries, Warnings: warnings}, nil
}
