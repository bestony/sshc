package tui

import (
	"github.com/bestony/sshc/internal/connect"
	"os"
	"sort"
	"strings"
	"unicode"

	"github.com/bestony/sshc/internal/sshconfig"
	"github.com/sahilm/fuzzy"
)

type host struct{ alias, address, user, port string }

func (h host) FilterValue() string { return h.alias }

func readHosts(config string) (rows []host, err error) {
	tree, err := connect.Load(config)
	if err != nil {
		return nil, err
	}
	home, _ := os.UserHomeDir()
	localUser := os.Getenv("USER")
	if localUser == "" {
		localUser = os.Getenv("USERNAME")
	}
	localHost, _ := os.Hostname()
	ctx := sshconfig.EvalContext{LocalUser: localUser, HomeDir: home, LocalHost: localHost}
	for _, alias := range tree.HostAliases() {
		config := tree.Resolve(alias, ctx)
		get := func(key, fallback string) string {
			if v, ok := config.Get(key); ok {
				return display(v.Expanded)
			}
			return display(fallback)
		}
		rows = append(rows, host{alias, get("HostName", alias), get("User", localUser), get("Port", "22")})
	}
	return rows, nil
}

// Configuration text is data, including any embedded terminal controls.
func display(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return '�'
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
