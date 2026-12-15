package knownhosts

import (
	"bytes"
	"io/fs"
	"strings"

	sc "github.com/bestony/sshc/internal/sshconfig"
)

var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

// PlanRemove builds a lossless removal plan for alias across all existing user-level
// UserKnownHostsFile entries. GlobalKnownHostsFile entries are never modified and instead
// produce localized warnings. Comma-separated multi-host lines follow OpenSSH ssh-keygen -R
// rules by stripping only the matching host token while preserving untouched bytes.
func PlanRemove(tree *sc.ConfigTree, evalCtx sc.EvalContext, alias string, opts Options) (*EditPlan, error) {
	if _, err := findHostBlock(tree, alias); err != nil {
		return nil, err
	}

	resolved := tree.Resolve(alias, evalCtx)
	col := sc.LoadKnownHostsForConfig(resolved, opts.LoadOptions...)
	target := col.Plan.PrimaryTarget

	plan := &EditPlan{
		Command:     "known rm",
		Alias:       alias,
		Target:      target,
		Warnings:    collectCollectionWarnings(col),
		Tree:        tree,
		Getenv:      opts.Getenv,
		UserHomeDir: opts.UserHomeDir,
	}

	seenCanonical := make(map[string]bool)
	for _, fr := range col.Files {
		if !fr.Exists || fr.Document == nil {
			if fr.ErrorCode != "" && fr.Spec.Scope == sc.KnownHostsScopeUser {
				if fr.ErrorCode == sc.ErrFilePermissionDenied {
					return nil, &Error{Code: "read_failed", Detail: fr.Spec.Path, Err: fs.ErrPermission}
				}
				return nil, &Error{Code: "read_failed", Detail: fr.Spec.Path}
			}
			continue
		}

		if fr.Spec.Scope == sc.KnownHostsScopeGlobal {
			if matches := fr.Document.MatchTargets([]string{target}, fr.Spec.Scope); len(matches) > 0 {
				plan.Warnings = append(plan.Warnings, Warning{
					Code:   "global_known_hosts_readonly",
					File:   fr.Document.Path,
					Detail: target,
				})
			}
			continue
		}

		key := fr.Document.Canonical
		if key == "" {
			key = fr.Document.Path
		}
		if seenCanonical[key] {
			continue
		}
		seenCanonical[key] = true

		before := fr.Document.Bytes()
		after, removed, warns := removeTargetFromDocument(fr.Document, target)
		plan.Warnings = append(plan.Warnings, warns...)
		if removed > 0 {
			plan.Edits = append(plan.Edits, &FileEdit{
				File:      fr.Document.Path,
				Canonical: fr.Document.Canonical,
				Before:    before,
				After:     after,
				Existed:   true,
				Removed:   removed,
			})
		}
	}

	if err := plan.Capture(); err != nil {
		return nil, err
	}
	return plan, nil
}

// removeTargetFromDocument surgically removes target from doc, returning the exact
// byte-level replacement, the number of modified/deleted entries, and any warnings
// (such as wildcard entries preserved without modification).
func removeTargetFromDocument(doc *sc.KnownHostsDocument, target string) ([]byte, int, []Warning) {
	normTarget := strings.ToLower(strings.TrimSpace(target))
	if doc == nil || normTarget == "" {
		return doc.Bytes(), 0, nil
	}

	var buf bytes.Buffer
	if doc.HasBOM {
		buf.Write(utf8BOM)
	}

	removed := 0
	var warnings []Warning

	for _, line := range doc.Lines {
		entry, ok := line.(*sc.KnownHostsEntry)
		if !ok || entry.Invalid {
			buf.WriteString(line.RawLine())
			continue
		}

		_, matched := entry.MatchTarget(normTarget)
		if !matched {
			buf.WriteString(entry.RawLine())
			continue
		}

		if entry.IsHashed {
			removed++
			continue
		}

		// Plain pattern line: surgically strip exact positive matches to normTarget
		// (matching OpenSSH ssh-keygen -R behavior). Wildcard-only matches are kept with a warning.
		exactHit := false
		hasRemainingPositive := false
		kept := make([]string, 0, len(entry.Patterns))
		for _, p := range entry.Patterns {
			if !p.Negated && !p.HasWildcard && strings.EqualFold(p.Pattern, normTarget) {
				exactHit = true
				continue
			}
			kept = append(kept, p.Raw)
			if !p.Negated {
				hasRemainingPositive = true
			}
		}

		if !exactHit {
			buf.WriteString(entry.RawLine())
			warnings = append(warnings, Warning{
				Code:   "wildcard_known_host_skipped",
				File:   doc.Path,
				Line:   entry.Position.Line,
				Detail: entry.RawHosts,
			})
			continue
		}

		removed++
		if !hasRemainingPositive {
			// Entire line removed.
			continue
		}

		updatedLine := replaceRawHostsColumn(entry, strings.Join(kept, ","))
		buf.WriteString(updatedLine)
	}

	return buf.Bytes(), removed, warnings
}

// replaceRawHostsColumn replaces only the exact host column slice inside entry.Format.RawText,
// preserving leading indentation, optional @marker, field separator spaces/tabs, key data,
// trailing comments, and original line ending byte-for-byte.
func replaceRawHostsColumn(entry *sc.KnownHostsEntry, newRawHosts string) string {
	s := entry.Format.RawText
	n := len(s)
	i := 0
	for i < n && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	if entry.RawMarker != "" && strings.HasPrefix(s[i:], entry.RawMarker) {
		i += len(entry.RawMarker)
		for i < n && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
	}
	start := i
	end := start + len(entry.RawHosts)
	if end <= n && s[start:end] == entry.RawHosts {
		return s[:start] + newRawHosts + s[end:] + entry.Format.LineEnding
	}
	return entry.RawLine()
}
