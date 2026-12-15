package tui

import (
	"os"
	"sort"
	"strings"
	"unicode"

	"github.com/bestony/sshc/internal/connect"
	"github.com/bestony/sshc/internal/hosts"
	"github.com/bestony/sshc/internal/sshconfig"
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
}

func (h host) FilterValue() string { return h.alias }

func readHosts(config string) (rows []host, err error) {
	tree, err := connect.Load(config)
	if err != nil {
		return nil, err
	}
	cat := hosts.Index(tree)
	knockByAlias := make(map[string]bool, len(cat.Entries))
	for _, entry := range cat.Entries {
		if entry.Block.HasKnock {
			knockByAlias[entry.Alias] = true
		}
	}

	home, _ := os.UserHomeDir()
	localUser := os.Getenv("USER")
	if localUser == "" {
		localUser = os.Getenv("USERNAME")
	}
	localHost, _ := os.Hostname()
	ctx := sshconfig.EvalContext{LocalUser: localUser, HomeDir: home, LocalHost: localHost}
	for _, alias := range tree.HostAliases() {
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
		rows = append(rows, host{
			alias:           alias,
			address:         display(rawHost),
			rawHost:         rawHost,
			user:            display(rawUser),
			port:            display(rawPort),
			portNum:         portNum,
			portErr:         portErr,
			knockConfigured: knockByAlias[alias],
		})
	}
	return rows, nil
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
	for _, column := range [][]string{aliases, addresses} {
		for _, match := range fuzzy.FindNoSort(query, column) {
			if score, ok := scores[match.Index]; !ok || match.Score > score {
				scores[match.Index] = match.Score
			}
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
