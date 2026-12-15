package knownhosts

import (
	sc "github.com/bestony/sshc/internal/sshconfig"
)

// List returns known_hosts entries either matching alias (using static ssh_config
// resolution for HostName, Port, HostKeyAlias, UserKnownHostsFile, GlobalKnownHostsFile,
// and FingerprintHash) or all entries across applicable known_hosts files when alias is empty.
// It is strictly read-only, never executes KnownHostsCommand or ssh -G, and never creates directories.
func List(tree *sc.ConfigTree, evalCtx sc.EvalContext, alias string, opts Options) (*ListResult, error) {
	if err := validateTree(tree); err != nil {
		return nil, err
	}

	if alias != "" {
		if _, err := findHostBlock(tree, alias); err != nil {
			return nil, err
		}
		resolved := tree.Resolve(alias, evalCtx)
		col := sc.LoadKnownHostsForConfig(resolved, opts.LoadOptions...)
		matches := col.Match()
		entries := make([]EntryView, 0, len(matches))
		for _, m := range matches {
			hostDisp := m.Entry.RawHosts
			if m.IsHashed {
				hostDisp = "|1|hashed (matches)"
			}
			entries = append(entries, EntryView{
				File:              m.File,
				Scope:             string(m.Scope),
				Line:              m.Line,
				Host:              hostDisp,
				RawHost:           m.Entry.RawHosts,
				Hashed:            m.IsHashed,
				Marker:            string(m.Marker),
				KeyType:           m.Entry.KeyType,
				ShortKeyType:      m.Entry.ShortKeyType,
				Fingerprint:       m.Entry.Fingerprint(col.Plan.FingerprintHash),
				FingerprintSHA256: m.Entry.FingerprintSHA256,
				FingerprintMD5:    m.Entry.FingerprintMD5,
				Comment:           m.Entry.Comment,
			})
		}
		aliasCopy := alias
		targetCopy := col.Plan.PrimaryTarget
		return &ListResult{
			Alias:           &aliasCopy,
			Target:          &targetCopy,
			FingerprintHash: string(col.Plan.FingerprintHash),
			Incomplete:      col.Incomplete,
			Entries:         entries,
			Warnings:        collectCollectionWarnings(col),
		}, nil
	}

	var resolved *sc.ResolvedConfig
	if tree != nil && tree.Exists {
		resolved = tree.Resolve("*", evalCtx)
	}
	plan := sc.PlanKnownHosts(resolved, opts.LoadOptions...)
	col := sc.LoadKnownHosts(plan, opts.LoadOptions...)
	entries := make([]EntryView, 0)
	for _, fr := range col.Files {
		if fr.Document == nil {
			continue
		}
		for _, entry := range fr.Document.Entries() {
			hostDisp := entry.RawHosts
			if entry.IsHashed {
				hostDisp = "|1|hashed"
			}
			entries = append(entries, EntryView{
				File:              fr.Document.Path,
				Scope:             string(fr.Spec.Scope),
				Line:              entry.Position.Line,
				Host:              hostDisp,
				RawHost:           entry.RawHosts,
				Hashed:            entry.IsHashed,
				Marker:            string(entry.Marker),
				KeyType:           entry.KeyType,
				ShortKeyType:      entry.ShortKeyType,
				Fingerprint:       entry.Fingerprint(col.Plan.FingerprintHash),
				FingerprintSHA256: entry.FingerprintSHA256,
				FingerprintMD5:    entry.FingerprintMD5,
				Comment:           entry.Comment,
			})
		}
	}

	return &ListResult{
		Alias:           nil,
		Target:          nil,
		FingerprintHash: string(col.Plan.FingerprintHash),
		Incomplete:      col.Incomplete,
		Entries:         entries,
		Warnings:        collectCollectionWarnings(col),
	}, nil
}
