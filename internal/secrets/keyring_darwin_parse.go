package secrets

import (
	"encoding/hex"
	"slices"
	"sort"
	"strings"
)

// ParseDarwinDumpKeychain extracts deduplicated, sorted account names for generic password
// items matching targetService from `security dump-keychain` output without reading secrets.
// It supports both ASCII quoted values (="...") and hex-encoded UTF-8 values (=0x...).
func ParseDarwinDumpKeychain(raw, targetService string) []string {
	if targetService == "" || raw == "" {
		return []string{}
	}

	var (
		users       []string
		inGenp      bool
		currentSvc  string
		currentAcct string
	)
	flush := func() {
		if inGenp && currentSvc == targetService && currentAcct != "" {
			users = append(users, currentAcct)
		}
		inGenp = false
		currentSvc = ""
		currentAcct = ""
	}

	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trimmed, "keychain:"):
			flush()
		case strings.HasPrefix(trimmed, "class:"):
			if strings.Contains(trimmed, `"genp"`) {
				inGenp = true
			} else {
				inGenp = false
			}
		case strings.Contains(trimmed, `"svce"`):
			currentSvc = parseKeychainBlobValue(trimmed)
		case strings.Contains(trimmed, `"acct"`):
			currentAcct = parseKeychainBlobValue(trimmed)
		}
	}
	flush()

	sort.Strings(users)
	return slices.Compact(users)
}

func parseKeychainBlobValue(line string) string {
	idx := strings.Index(line, "=")
	if idx < 0 {
		return ""
	}
	rhs := strings.TrimSpace(line[idx+1:])
	if strings.HasPrefix(rhs, "0x") {
		fields := strings.Fields(rhs)
		if len(fields) == 0 {
			return ""
		}
		hexStr := strings.TrimPrefix(fields[0], "0x")
		if b, err := hex.DecodeString(hexStr); err == nil {
			return string(b)
		}
		return ""
	}
	if strings.HasPrefix(rhs, `"`) {
		rest := rhs[1:]
		if end := strings.LastIndexByte(rest, '"'); end >= 0 {
			return rest[:end]
		}
	}
	return ""
}
