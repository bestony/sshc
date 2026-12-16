package hosts

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	sc "github.com/bestony/sshc/internal/sshconfig"
)

const metaPrefix = "# sshc:"

// Capture a key and either a quoted or a bare value, consuming exactly one field.
// Keys start with an ASCII letter, continue with ASCII letters/digits/hyphens/underscores,
// and may contain single dot-separated non-empty segments (e.g. tunnel.db, x.team.owner).
var fieldPattern = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9_-]*(?:\.[A-Za-z0-9_-]+)*)=("([^"\\]|\\["\\])*"|[^ \t"]*)([ \t]+|$)`)

type metaField struct{ key, value, raw string }

var quoteMeta = strings.NewReplacer("\\", "\\\\", "\"", "\\\"")
var unquoteMeta = strings.NewReplacer("\\\\", "\\", "\\\"", "\"")

// IsValidMetaToken reports whether s is a non-empty ASCII [A-Za-z0-9._-]+ token.
func IsValidMetaToken(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		isLower := b >= 'a' && b <= 'z'
		isUpper := b >= 'A' && b <= 'Z'
		isDigit := b >= '0' && b <= '9'
		if !isLower && !isUpper && !isDigit && b != '.' && b != '_' && b != '-' {
			return false
		}
	}
	return true
}

// NormalizeTag validates a newly written tag against ASCII [A-Za-z0-9._-]+
// and returns its lowercase form.
func NormalizeTag(s string) (string, error) {
	if !IsValidMetaToken(s) {
		return "", &Error{Code: "invalid_value", Detail: "--tag"}
	}
	return strings.ToLower(s), nil
}

// ValidateGroupValue validates a newly written non-empty group against ASCII [A-Za-z0-9._-]+
// while preserving its original case.
func ValidateGroupValue(s string) (string, error) {
	if !IsValidMetaToken(s) {
		return "", &Error{Code: "invalid_value", Detail: "--group"}
	}
	return s, nil
}

// ValidateDesc validates a newly written # sshc: desc value.
// Spaces, quotes, backslashes, and Unicode are permitted; empty, whitespace-only,
// or control-character values are rejected.
func ValidateDesc(s string) (string, error) {
	if strings.TrimSpace(s) == "" || strings.IndexFunc(s, unicode.IsControl) >= 0 {
		return "", &Error{Code: "invalid_value", Detail: "--desc"}
	}
	return s, nil
}

// ValidateFilterTag validates a tag used for read-only filtering or removal.
// Legacy hand-written values (such as spaces, quotes, or Unicode) are permitted;
// empty, whitespace-only, comma-containing, or control-character values are rejected.
func ValidateFilterTag(s string) error {
	if strings.TrimSpace(s) == "" || strings.Contains(s, ",") || strings.IndexFunc(s, unicode.IsControl) >= 0 {
		return &Error{Code: "invalid_value", Detail: "--tag"}
	}
	return nil
}

// ValidateFilterGroup validates a group used for read-only filtering.
// Legacy hand-written values (such as spaces or Unicode) are permitted;
// empty, whitespace-only, or control-character values are rejected.
func ValidateFilterGroup(s string) error {
	if strings.TrimSpace(s) == "" || strings.IndexFunc(s, unicode.IsControl) >= 0 {
		return &Error{Code: "invalid_value", Detail: "--group"}
	}
	return nil
}

func encodeField(key, value string) string {
	if strings.ContainsAny(value, " \t\"\\") {
		value = "\"" + quoteMeta.Replace(value) + "\""
	}
	return key + "=" + value
}

func parseMetadata(line string) ([]metaField, bool) {
	body, ok := strings.CutPrefix(line, metaPrefix)
	if !ok || len(body) == 0 || (body[0] != ' ' && body[0] != '\t') {
		return nil, false
	}
	body = strings.Trim(body, " \t")
	seen := make(map[string]bool)
	var fields []metaField
	for body != "" {
		m := fieldPattern.FindStringSubmatch(body)
		if m == nil || seen[m[1]] {
			return nil, false
		}
		key, value := m[1], m[2]
		if strings.HasPrefix(value, "\"") {
			value = unquoteMeta.Replace(value[1 : len(value)-1])
		}
		if key == "tags" && slices.Contains(strings.Split(value, ","), "") {
			return nil, false
		}
		fields = append(fields, metaField{key, value, strings.TrimRight(m[0], " \t")})
		seen[key] = true
		body = body[len(m[0]):]
	}
	return fields, len(fields) > 0
}

type MetaWarning struct {
	Code string
	Pos  sc.SourcePos
}

// A Host's prelude is physically stored at the end of the previous CST section.
func trailingComments(nodes []sc.Node) []sc.Node {
	i := len(nodes)
	for i > 0 {
		if _, ok := nodes[i-1].(*sc.CommentLine); !ok {
			break
		}
		i--
	}
	return nodes[i:]
}

func isMeta(n sc.Node) bool {
	c, ok := n.(*sc.CommentLine)
	return ok && strings.HasPrefix(c.Text, metaPrefix)
}

func (c *Catalog) readMetadata(b *Block) {
	if b.Extra == nil {
		b.Extra = map[string]string{}
	}
	if b.Tunnels == nil {
		b.Tunnels = []TunnelMeta{}
	}
	var candidate *sc.CommentLine
	for _, n := range b.prelude {
		if isMeta(n) {
			if candidate != nil {
				c.Warnings = append(c.Warnings, MetaWarning{"duplicate_meta", candidate.Pos()})
			}
			candidate = n.(*sc.CommentLine)
		}
	}
	if candidate == nil {
		return
	}
	fields, ok := parseMetadata(candidate.Text)
	if !ok {
		b.InvalidMeta = true
		b.invalidMetaPos = candidate.Pos()
		c.Warnings = append(c.Warnings, MetaWarning{"invalid_meta", candidate.Pos()})
		return
	}
	b.effective = candidate
	line := candidate.Pos().Line
	b.MetaLine = &line
	b.fields = fields
	invalidEmitted := false
	markInvalid := func() {
		b.InvalidMeta = true
		b.invalidMetaPos = candidate.Pos()
		if !invalidEmitted {
			c.Warnings = append(c.Warnings, MetaWarning{"invalid_meta", candidate.Pos()})
			invalidEmitted = true
		}
	}
	for _, f := range fields {
		switch f.key {
		case "tags":
			b.Tags = strings.Split(f.value, ",")
		case "group":
			b.Group = f.value
		case "desc":
			if f.value != "" {
				v := f.value
				b.Desc = &v
			}
		case "auth":
			if f.value != "" {
				v := f.value
				b.Auth = &v
			}
		case "knock":
			if f.value == "" {
				markInvalid()
				continue
			}
			b.HasKnock = true
			if f.value == "keyring" {
				b.Knock = &KnockMeta{Store: "keyring", Sequence: nil}
				continue
			}
			seq, err := ParseKnockSequence(strings.Split(f.value, ","))
			if err != nil {
				markInvalid()
				continue
			}
			b.Knock = &KnockMeta{Store: "config", Sequence: seq}
		case "knock-delay":
			d, err := time.ParseDuration(f.value)
			if err != nil || d <= 0 {
				markInvalid()
				continue
			}
			v := f.value
			b.KnockDelay = &v
		default:
			if strings.HasPrefix(f.key, "tunnel.") {
				tm, err := ParseTunnelMetaField(f.key, f.value)
				if err != nil {
					markInvalid()
					continue
				}
				b.Tunnels = append(b.Tunnels, tm)
				continue
			}
			b.Extra[f.key] = f.value
		}
	}
}

// MaxKnockSteps caps the number of ports in a single knock sequence.
const MaxKnockSteps = 16

// ParseKnockSequence validates and normalizes 1..16 tcp:PORT or udp:PORT steps.
func ParseKnockSequence(items []string) ([]string, error) {
	if len(items) == 0 || len(items) > MaxKnockSteps {
		return nil, fmt.Errorf("knock sequence must contain 1 to %d items", MaxKnockSteps)
	}
	out := make([]string, 0, len(items))
	for _, raw := range items {
		proto, portStr, ok := strings.Cut(raw, ":")
		if !ok {
			return nil, fmt.Errorf("invalid knock step %q", raw)
		}
		proto = strings.ToLower(proto)
		if proto != "tcp" && proto != "udp" {
			return nil, fmt.Errorf("unsupported knock protocol %q", raw)
		}
		if portStr == "" || strings.HasPrefix(portStr, "+") || strings.HasPrefix(portStr, "-") {
			return nil, fmt.Errorf("invalid knock port %q", raw)
		}
		n, err := strconv.Atoi(portStr)
		if err != nil || n < 1 || n > 65535 {
			return nil, fmt.Errorf("knock port out of range in %q", raw)
		}
		out = append(out, fmt.Sprintf("%s:%d", proto, n))
	}
	return out, nil
}

// Check the join rather than changing either original comment run.
func joinHost(left, host, eol string) string {
	if endsInMetadata(left) {
		host = eol + host
	}
	return joinLines(left, host, eol)
}

func endsInMetadata(s string) bool {
	for s != "" {
		s = strings.TrimSuffix(strings.TrimSuffix(s, "\n"), "\r")
		n := strings.LastIndexAny(s, "\r\n") + 1
		line := strings.TrimLeft(strings.TrimPrefix(s[n:], "\ufeff"), " \t")
		if strings.HasPrefix(line, metaPrefix) {
			return true
		}
		if !strings.HasPrefix(line, "#") {
			return false
		}
		s = s[:n]
	}
	return false
}
