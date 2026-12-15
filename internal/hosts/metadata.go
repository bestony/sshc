package hosts

import (
	"regexp"
	"slices"
	"strings"

	sc "github.com/bestony/sshc/internal/sshconfig"
)

const metaPrefix = "# sshc:"

// Capture a key and either a quoted or a bare value, consuming exactly one field.
var fieldPattern = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9_-]*)=("([^"\\]|\\["\\])*"|[^ \t"]*)([ \t]+|$)`)

type metaField struct{ key, value, raw string }

var quoteMeta = strings.NewReplacer("\\", "\\\\", "\"", "\\\"")
var unquoteMeta = strings.NewReplacer("\\\\", "\\", "\\\"", "\"")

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
		c.Warnings = append(c.Warnings, MetaWarning{"invalid_meta", candidate.Pos()})
		return
	}
	b.effective = candidate
	b.fields = fields
	for _, f := range fields {
		switch f.key {
		case "tags":
			b.Tags = strings.Split(f.value, ",")
		case "group":
			b.Group = f.value
		case "knock":
			b.HasKnock = f.value != ""
		}
	}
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
