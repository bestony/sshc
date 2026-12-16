package tui

import (
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode"

	"github.com/bestony/sshc/internal/connect"
	"github.com/bestony/sshc/internal/hosts"
	"github.com/bestony/sshc/internal/sshconfig"
	"github.com/charmbracelet/bubbles/list"
	"github.com/sahilm/fuzzy"
)

type host struct {
	alias           string
	address         string
	rawHost         string
	user            string
	port            string
	portNum         int
	portErr         string
	knockConfigured bool
	file            string
	line            int
	tags            []string
	group           string
	shared          bool
	splittable      bool
	ambiguous       bool
	directives      []hosts.DirectiveEntry
}

func (h host) FilterValue() string { return h.alias }

type groupHeader struct {
	name  string
	count int
}

func (g groupHeader) FilterValue() string { return "" }

func prettyPath(path string) string {
	home, err := os.UserHomeDir()
	if err == nil && home != "" {
		rel, relErr := filepath.Rel(home, path)
		if relErr == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return "~/" + filepath.ToSlash(rel)
		}
	}
	return path
}

func loadCatalogForConfig(config string, allowMissing bool, userHomeDir func() (string, error)) (*hosts.Catalog, error) {
	var loadOpts []sshconfig.LoadOption
	if userHomeDir != nil {
		if home, err := userHomeDir(); err == nil && home != "" {
			loadOpts = append(loadOpts, sshconfig.WithHomeDir(home))
		}
	}
	var (
		tree *sshconfig.ConfigTree
		err  error
	)
	if config != "" {
		if allowMissing {
			tree, err = sshconfig.LoadFileAllowMissing(config, loadOpts...)
		} else {
			tree, err = sshconfig.LoadFile(config, loadOpts...)
		}
	} else {
		tree, err = sshconfig.LoadDefault(loadOpts...)
	}
	if err != nil {
		return nil, &hosts.Error{Code: "read_failed", Detail: err.Error()}
	}
	return hosts.Index(tree), nil
}

func readHosts(config string, initialFilter hosts.Filter) (rows []host, totalConfigured int, err error) {
	return readHostsWithOptions(config, initialFilter, false, nil)
}

func readHostsWithOptions(config string, initialFilter hosts.Filter, allowMissing bool, userHomeDir func() (string, error)) (rows []host, totalConfigured int, err error) {
	var loadOpts []sshconfig.LoadOption
	if userHomeDir != nil {
		if home, herr := userHomeDir(); herr == nil && home != "" {
			loadOpts = append(loadOpts, sshconfig.WithHomeDir(home))
		}
	}
	var tree *sshconfig.ConfigTree
	if config != "" && allowMissing {
		tree, err = sshconfig.LoadFileAllowMissing(config, loadOpts...)
	} else {
		tree, err = connect.LoadWithOptions(config, loadOpts...)
	}
	if err != nil {
		return nil, 0, err
	}
	cat := hosts.Index(tree)
	totalConfigured = len(cat.Aliases())
	return buildHostRows(tree, cat, initialFilter, true), totalConfigured, nil
}

func buildHostRows(tree *sshconfig.ConfigTree, cat *hosts.Catalog, initialFilter hosts.Filter, dedup bool) []host {
	if tree == nil || cat == nil {
		return nil
	}
	home, _ := os.UserHomeDir()
	localUser := os.Getenv("USER")
	if localUser == "" {
		localUser = os.Getenv("USERNAME")
	}
	localHost, _ := os.Hostname()
	ctx := sshconfig.EvalContext{LocalUser: localUser, HomeDir: home, LocalHost: localHost}

	var rows []host
	seen := make(map[string]bool)
	for _, entry := range cat.FilterEntries(initialFilter) {
		alias := entry.Alias
		if alias == "" {
			continue
		}
		if dedup {
			if seen[alias] {
				continue
			}
			seen[alias] = true
		}

		resolved := tree.Resolve(alias, ctx)
		getRaw := func(key, fallback string) string {
			if v, ok := resolved.Get(key); ok {
				return v.Expanded
			}
			return fallback
		}
		rawHost := getRaw("HostName", alias)
		rawUser := getRaw("User", localUser)
		rawPort := "22"
		portNum := 22
		portErr := ""
		if v, ok := resolved.Get("Port"); ok {
			rawPort = v.Expanded
			n, parseErr := hosts.ResolvePort(rawPort)
			if parseErr != nil {
				portNum = 0
				portErr = parseErr.Error()
			} else {
				portNum = n
			}
		}
		tags := make([]string, len(entry.Block.Tags))
		copy(tags, entry.Block.Tags)
		file := ""
		line := 0
		if entry.Block != nil && entry.Block.Doc != nil {
			file = entry.Block.Doc.Path
		}
		if entry.Block != nil && entry.Block.Section != nil && entry.Block.Section.Header != nil {
			line = entry.Block.Section.Header.Pos().Line
		}
		h := host{
			alias:           alias,
			address:         display(rawHost),
			rawHost:         rawHost,
			user:            display(rawUser),
			port:            display(rawPort),
			portNum:         portNum,
			portErr:         portErr,
			file:            file,
			line:            line,
			tags:            tags,
			group:           entry.Block.Group,
			knockConfigured: entry.Block.HasKnock,
			ambiguous:       cat.AliasCount(alias) > 1,
		}
		if dedup {
			info, inspectErr := cat.InspectBlock(alias)
			if inspectErr == nil {
				h.file = info.File
				h.line = info.Line
				h.tags = info.Tags
				h.group = info.Group
				h.shared = info.Shared
				h.splittable = info.Splittable
				h.directives = info.Directives
			} else {
				var he *hosts.Error
				if errors.As(inspectErr, &he) && he.Code == "ambiguous_host" {
					h.ambiguous = true
					h.file = ""
					h.line = 0
				}
			}
		}
		rows = append(rows, h)
	}
	return rows
}

// Configuration text is data, including any embedded terminal controls.
func display(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return '\uFFFD'
		}
		return r
	}, s)
}

func filter(rows []host, query string) []host {
	if query == "" {
		return rows
	}
	aliases := make([]string, len(rows))
	addresses := make([]string, len(rows))
	for i, h := range rows {
		aliases[i] = h.alias
		addresses[i] = h.address
	}
	scores := map[int]int{}
	record := func(idx, score int) {
		if prev, ok := scores[idx]; !ok || score > prev {
			scores[idx] = score
		}
	}
	for _, column := range [][]string{aliases, addresses} {
		for _, match := range fuzzy.FindNoSort(query, column) {
			record(match.Index, match.Score)
		}
	}
	for i, h := range rows {
		if len(h.tags) == 0 {
			continue
		}
		for _, match := range fuzzy.FindNoSort(query, h.tags) {
			record(i, match.Score)
		}
	}
	indices := make([]int, 0, len(scores))
	for i := range rows {
		if _, ok := scores[i]; ok {
			indices = append(indices, i)
		}
	}
	sort.SliceStable(indices, func(i, j int) bool { return scores[indices[i]] > scores[indices[j]] })
	result := make([]host, 0, len(indices))
	for _, i := range indices {
		result = append(result, rows[i])
	}
	return result
}

func buildGroupedItems(rows []host, l localize) []list.Item {
	if len(rows) == 0 {
		return nil
	}
	type bucket struct {
		key         string
		displayName string
		hosts       []host
	}
	byKey := make(map[string]*bucket)
	var keys []string
	var ungrouped []host
	for _, h := range rows {
		if h.group == "" {
			ungrouped = append(ungrouped, h)
			continue
		}
		key := strings.ToLower(h.group)
		b, ok := byKey[key]
		if !ok {
			b = &bucket{key: key, displayName: h.group}
			byKey[key] = b
			keys = append(keys, key)
		}
		b.hosts = append(b.hosts, h)
	}
	sort.Strings(keys)

	items := make([]list.Item, 0, len(rows)+len(keys)+1)
	for _, key := range keys {
		b := byKey[key]
		items = append(items, groupHeader{name: b.displayName, count: len(b.hosts)})
		for _, h := range b.hosts {
			items = append(items, h)
		}
	}
	if len(ungrouped) > 0 {
		items = append(items, groupHeader{name: l("Ungrouped", "未分组"), count: len(ungrouped)})
		for _, h := range ungrouped {
			items = append(items, h)
		}
	}
	return items
}
