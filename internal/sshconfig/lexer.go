package sshconfig

import (
	"bytes"
	"strings"
)

type rawLine struct {
	lineNum    int
	text       string
	lineEnding string
}

// splitLines splits raw bytes into lines while detecting UTF-8 BOM and preserving exact line endings.
func splitLines(data []byte) (bool, []rawLine) {
	hasBOM := bytes.HasPrefix(data, utf8BOM)
	if hasBOM {
		data = data[len(utf8BOM):]
	}
	if len(data) == 0 {
		return hasBOM, nil
	}

	var lines []rawLine
	lineNum := 1
	start := 0
	for i := 0; i < len(data); i++ {
		if data[i] == '\n' {
			if i > start && data[i-1] == '\r' {
				lines = append(lines, rawLine{
					lineNum:    lineNum,
					text:       string(data[start : i-1]),
					lineEnding: "\r\n",
				})
			} else {
				lines = append(lines, rawLine{
					lineNum:    lineNum,
					text:       string(data[start:i]),
					lineEnding: "\n",
				})
			}
			lineNum++
			start = i + 1
		}
	}
	if start < len(data) {
		lines = append(lines, rawLine{
			lineNum:    lineNum,
			text:       string(data[start:]),
			lineEnding: "",
		})
	}
	return hasBOM, lines
}

type lexKind uint8

const (
	lexBlank lexKind = iota
	lexComment
	lexDirective
)

type lexResult struct {
	kind          lexKind
	indent        string
	commentText   string
	rawKeyword    string
	keyword       string
	separator     string
	rawValue      string
	args          []Arg
	inlineComment string
	trailingWS    string
	hasEquals     bool
	doubleEquals  bool
	unterminatedQ bool
	untermCol     int
	equalsCol     int
}

func isSpaceByte(b byte) bool {
	return b == ' ' || b == '\t' || b == '\f' || b == '\v'
}

func lexLine(line rawLine, reg *Registry) lexResult {
	s := line.text
	n := len(s)

	// 1. Leading indentation.
	i := 0
	for i < n && isSpaceByte(s[i]) {
		i++
	}
	indent := s[:i]
	if i == n {
		return lexResult{kind: lexBlank, indent: indent}
	}
	if s[i] == '#' {
		return lexResult{kind: lexComment, indent: indent, commentText: s[i:]}
	}

	res := lexResult{kind: lexDirective, indent: indent}

	// 2. Keyword extraction (supports quoted keyword like OpenSSH argv_split, e.g., "Host").
	kwStart := i
	var kwBuf strings.Builder
	var kwQuote byte
	for i < n {
		ch := s[i]
		if kwQuote != 0 {
			if ch == kwQuote {
				kwQuote = 0
				i++
				continue
			}
			if kwQuote == '"' && ch == '\\' && i+1 < n && (s[i+1] == '"' || s[i+1] == '\\') {
				kwBuf.WriteByte(s[i+1])
				i += 2
				continue
			}
			kwBuf.WriteByte(ch)
			i++
			continue
		}
		if isSpaceByte(ch) || ch == '=' {
			break
		}
		if ch == '"' || ch == '\'' {
			kwQuote = ch
			i++
			continue
		}
		kwBuf.WriteByte(ch)
		i++
	}
	if kwQuote != 0 {
		res.rawKeyword = s[kwStart:]
		res.keyword = kwBuf.String()
		res.unterminatedQ = true
		res.untermCol = kwStart + 1
		return res
	}
	res.rawKeyword = s[kwStart:i]
	res.keyword = kwBuf.String()

	// 3. Separator between keyword and value: whitespace OR optional whitespace + single '=' + optional whitespace.
	sepStart := i
	for i < n && isSpaceByte(s[i]) {
		i++
	}
	if i < n && s[i] == '=' {
		res.hasEquals = true
		i++
		for i < n && isSpaceByte(s[i]) {
			i++
		}
		if i < n && s[i] == '=' {
			res.doubleEquals = true
			res.equalsCol = i + 1
		}
	}
	res.separator = s[sepStart:i]

	if i == n {
		return res
	}

	// Check whether this directive uses OpenSSH rest-of-line shell command parsing.
	spec, known := reg.Lookup(res.keyword)
	if known && spec.Kind == ValueRestOfLine {
		rest := s[i:]
		trimmed := strings.TrimRight(rest, " \t\f\v")
		res.trailingWS = rest[len(trimmed):]
		res.rawValue = trimmed
		if trimmed != "" {
			res.args = []Arg{{Raw: trimmed, Value: trimmed}}
		}
		return res
	}

	// 4. Standard OpenSSH argv_split-compatible argument tokenization.
	valStart := i
	lastTokenEnd := i
	for i < n {
		wsStart := i
		for i < n && isSpaceByte(s[i]) {
			i++
		}
		if i == n {
			res.trailingWS = s[wsStart:n]
			break
		}
		// Unquoted '#' only starts an inline comment at the beginning of a token.
		if s[i] == '#' {
			res.trailingWS = s[wsStart:i]
			res.inlineComment = s[i:]
			break
		}

		tokStart := i
		var tokBuf strings.Builder
		var quote byte
		for i < n {
			ch := s[i]
			if quote != 0 {
				if ch == quote {
					quote = 0
					i++
					continue
				}
				if quote == '"' && ch == '\\' && i+1 < n && (s[i+1] == '"' || s[i+1] == '\\') {
					tokBuf.WriteByte(s[i+1])
					i += 2
					continue
				}
				tokBuf.WriteByte(ch)
				i++
				continue
			}

			if isSpaceByte(ch) {
				break
			}
			if ch == '"' || ch == '\'' {
				quote = ch
				i++
				continue
			}
			if ch == '\\' && i+1 < n && isSelectiveEscape(s[i+1]) {
				tokBuf.WriteByte(s[i+1])
				i += 2
				continue
			}
			tokBuf.WriteByte(ch)
			i++
		}
		if quote != 0 {
			res.unterminatedQ = true
			res.untermCol = tokStart + 1
			res.rawValue = strings.TrimRight(s[valStart:], " \t\f\v")
			return res
		}

		rawTok := s[tokStart:i]
		var outerQuote byte
		if len(rawTok) >= 2 && ((rawTok[0] == '"' && rawTok[len(rawTok)-1] == '"') || (rawTok[0] == '\'' && rawTok[len(rawTok)-1] == '\'')) {
			outerQuote = rawTok[0]
		}
		res.args = append(res.args, Arg{
			Raw:    rawTok,
			Value:  tokBuf.String(),
			Quoted: outerQuote,
		})
		lastTokenEnd = i
	}

	if lastTokenEnd > valStart {
		res.rawValue = s[valStart:lastTokenEnd]
	}
	return res
}

// isSelectiveEscape matches OpenSSH argv_split behavior: only quotes, backslash, whitespace,
// and '#' are escaped by a leading backslash; sequences like '\U' in Windows paths remain literal.
func isSelectiveEscape(b byte) bool {
	switch b {
	case '\\', '"', '\'', ' ', '\t', '#':
		return true
	default:
		return false
	}
}
