package askpass

import (
	"fmt"
	"net/netip"
	"strings"
	"unicode"
)

// ClassifyPrompt interprets OpenSSH's SSH_ASKPASS_PROMPT environment variable.
func ClassifyPrompt(promptEnv string) PromptKind {
	switch strings.ToLower(strings.TrimSpace(promptEnv)) {
	case "confirm":
		return PromptConfirm
	case "none":
		return PromptNone
	default:
		return PromptSecret
	}
}

// ParsePasswordPrompt strictly matches OpenSSH's "<user>@<host>'s password:" prompt
// (allowing trailing horizontal whitespace) when promptEnv does not indicate a confirm/none prompt.
// It returns the raw user and host (normalized without surrounding IPv6 brackets) and true on match.
func ParsePasswordPrompt(prompt, promptEnv string) (user, host string, ok bool) {
	if ClassifyPrompt(promptEnv) != PromptSecret {
		return "", "", false
	}
	if strings.ContainsAny(prompt, "\r\n") {
		return "", "", false
	}
	trimmed := strings.TrimRight(prompt, " \t")
	prefix, found := strings.CutSuffix(trimmed, "'s password:")
	if !found || prefix == "" {
		return "", "", false
	}
	// Reject leading/internal whitespace or control characters so arbitrary sentences
	// containing "'s password:" cannot spoof a prompt.
	for _, r := range prefix {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return "", "", false
		}
	}
	at := strings.LastIndexByte(prefix, '@')
	if at <= 0 || at == len(prefix)-1 {
		return "", "", false
	}
	u := prefix[:at]
	h := NormalizeHost(prefix[at+1:])
	if u == "" || h == "" {
		return "", "", false
	}
	return u, h, true
}

// NormalizeHost strips optional IPv6 brackets and lowercases hostnames for comparison.
func NormalizeHost(host string) string {
	h := strings.TrimSpace(host)
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") && len(h) > 2 {
		h = h[1 : len(h)-1]
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		return addr.String()
	}
	return strings.ToLower(h)
}

// FormatAccount constructs the canonical credential store account key "<user>@<hostname>:<port>",
// wrapping IPv6 literal hosts in square brackets to match `sshc pass`.
func FormatAccount(user, host string, port int) string {
	h := strings.TrimSpace(host)
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") && len(h) > 2 {
		h = h[1 : len(h)-1]
	}
	if strings.Contains(h, ":") {
		h = "[" + h + "]"
	}
	return fmt.Sprintf("%s@%s:%d", user, h, port)
}
